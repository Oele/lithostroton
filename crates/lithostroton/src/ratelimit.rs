//! Token buckets in memory, by key (a client address, a username).

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::Mutex,
    time::{Duration, SystemTime},
};

use sha2::{Digest, Sha256};

use crate::{clock::Clock, config::RateLimit};

/// How many keys a limiter keeps before it drops the buckets that have refilled without
/// waiting for the next [`Limiter::prune`].
const PRUNE_AT: usize = 10_000;

pub(crate) struct Limiter {
    limit: RateLimit,
    clock: Clock,
    /// By the SHA-256 of the key: a key may be what someone typed, of any length.
    buckets: Mutex<HashMap<[u8; 32], Bucket>>,
}

struct Bucket {
    tokens: f64,
    at: SystemTime,
}

impl Limiter {
    pub fn new(limit: RateLimit, clock: Clock) -> Limiter {
        Limiter {
            limit,
            clock,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Takes one token for `key`: `Ok` if there was one, `Err(wait)` with the time until there
    /// is one.
    pub fn check(&self, key: &str) -> Result<(), Duration> {
        self.with_bucket(key, |tokens| {
            if tokens >= 1.0 {
                (tokens - 1.0, true)
            } else {
                (tokens, false)
            }
        })
    }

    /// Gives back the token [`Limiter::check`] took for `key`: for requests that cost one only
    /// when they fail. Taken beforehand, so that of requests at the same time no more are let
    /// through than there are tokens.
    pub fn give_back(&self, key: &str) {
        let burst = f64::from(self.limit.burst.max(1));
        let _ = self.with_bucket(key, |tokens| ((tokens + 1.0).min(burst), true));
    }

    /// Forgets the buckets that have refilled: a new one is the same.
    pub fn prune(&self) {
        let burst = f64::from(self.limit.burst.max(1));
        let every = self.limit.every.as_secs_f64();
        let now = self.clock.now();
        let mut buckets = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        buckets.retain(|_, b| refill(b, now, every, burst) < burst);
        buckets.shrink_to_fit();
    }

    /// Refills `key`'s bucket and applies `f` to its tokens; `f` gives the new count and whether
    /// the request may go ahead.
    fn with_bucket(&self, key: &str, f: impl FnOnce(f64) -> (f64, bool)) -> Result<(), Duration> {
        if self.limit.every.is_zero() {
            return Ok(());
        }
        let burst = f64::from(self.limit.burst.max(1));
        let every = self.limit.every.as_secs_f64();
        let now = self.clock.now();
        let mut buckets = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        if buckets.len() >= PRUNE_AT {
            buckets.retain(|_, b| refill(b, now, every, burst) < burst);
        }
        let b = buckets.entry(Sha256::digest(key).into()).or_insert(Bucket {
            tokens: burst,
            at: now,
        });
        let (tokens, ok) = f(refill(b, now, every, burst));
        b.tokens = tokens;
        b.at = now;
        if ok {
            Ok(())
        } else {
            Err(Duration::from_secs_f64((1.0 - tokens) * every))
        }
    }
}

fn refill(b: &Bucket, now: SystemTime, every: f64, burst: f64) -> f64 {
    let elapsed = now
        .duration_since(b.at)
        .unwrap_or(Duration::ZERO)
        .as_secs_f64();
    (b.tokens + elapsed / every).min(burst)
}

/// The key an address is limited under: the address itself, or its /64 for IPv6 (one
/// subscriber usually has a whole /64).
pub(crate) fn address_key(ip: Option<IpAddr>) -> String {
    match ip {
        Some(IpAddr::V4(v4)) => v4.to_string(),
        Some(IpAddr::V6(v6)) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.to_string(),
            None => {
                let s = v6.segments();
                format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
            }
        },
        None => "unknown".to_owned(),
    }
}

/// The network of an [`address_key`]: the /24 of an IPv4 address, the /48 of an IPv6 one. One
/// party easily has all addresses of such a network, and seldom those of many.
pub(crate) fn network_key(address: &str) -> &str {
    let parts = match address.strip_suffix("::/64") {
        Some(v6) => v6.rsplit_once(':'),
        None => address.rsplit_once('.'),
    };
    parts.map_or(address, |(network, _)| network)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::sync::Arc;

    use super::*;

    #[test]
    fn bucket_empties_and_refills() {
        let now = Arc::new(Mutex::new(SystemTime::UNIX_EPOCH));
        let n = now.clone();
        let clock = Clock::from_fn(move || *n.lock().unwrap());
        let l = Limiter::new(RateLimit::new(2, Duration::from_secs(10)), clock);
        assert!(l.check("a").is_ok());
        assert!(l.check("a").is_ok());
        let wait = l.check("a").unwrap_err();
        assert!(wait <= Duration::from_secs(10) && wait > Duration::from_secs(9));
        assert!(l.check("b").is_ok(), "keys are separate");
        *now.lock().unwrap() += Duration::from_secs(10);
        assert!(l.check("a").is_ok());
        assert!(l.check("a").is_err());
    }

    #[test]
    fn a_token_given_back_can_be_taken_again() {
        let now = Arc::new(Mutex::new(SystemTime::UNIX_EPOCH));
        let n = now.clone();
        let clock = Clock::from_fn(move || *n.lock().unwrap());
        let l = Limiter::new(RateLimit::new(2, Duration::from_secs(10)), clock);
        for _ in 0..5 {
            assert!(l.check("a").is_ok());
            l.give_back("a");
        }
        // never more than the burst, also when the bucket refilled in between
        assert!(l.check("a").is_ok());
        *now.lock().unwrap() += Duration::from_secs(60);
        l.give_back("a");
        assert!(l.check("a").is_ok());
        assert!(l.check("a").is_ok());
        assert!(l.check("a").is_err());
    }

    #[test]
    fn prune_forgets_only_refilled_buckets() {
        let now = Arc::new(Mutex::new(SystemTime::UNIX_EPOCH));
        let n = now.clone();
        let clock = Clock::from_fn(move || *n.lock().unwrap());
        let l = Limiter::new(RateLimit::new(2, Duration::from_secs(10)), clock);
        let kept = || l.buckets.lock().unwrap().len();
        assert!(l.check("once").is_ok());
        assert!(l.check("twice").is_ok());
        assert!(l.check("twice").is_ok());
        l.prune();
        assert_eq!(kept(), 2);
        *now.lock().unwrap() += Duration::from_secs(10);
        l.prune();
        assert_eq!(kept(), 1);
        assert!(l.check("twice").is_ok());
        assert!(l.check("twice").is_err(), "pruning gives no tokens back");
        *now.lock().unwrap() += Duration::from_secs(20);
        l.prune();
        assert_eq!(kept(), 0);
    }

    #[test]
    fn zero_interval_is_no_limit() {
        let l = Limiter::new(RateLimit::unlimited(), Clock::system());
        for _ in 0..10_000 {
            assert!(l.check("a").is_ok());
        }
        l.give_back("a");
        assert!(l.check("a").is_ok());
    }

    #[test]
    fn ipv6_counts_per_64() {
        let a: IpAddr = "2001:db8:1:2:3::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:ffff::9".parse().unwrap();
        assert_eq!(address_key(Some(a)), address_key(Some(b)));
        let m: IpAddr = "::ffff:192.0.2.1".parse().unwrap();
        assert_eq!(address_key(Some(m)), "192.0.2.1");
        assert_eq!(network_key("192.0.2.1"), "192.0.2");
        assert_eq!(network_key(&address_key(Some(a))), "2001:db8:1");
        assert_eq!(network_key(&address_key(None)), "unknown");
    }
}
