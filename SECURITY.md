# Security

lithostroton signs people in to their Matrix accounts and issues the tokens that let apps use
them. If you find a way to sign in as someone else, to get or keep a token you should not have,
to make someone approve something they did not mean to, or to get past a CAPTCHA, a rate
limit or an email check, please report it privately. Then it can be fixed before it is known.

**How:** use "Report a vulnerability" under the
[Security tab](https://github.com/Oele/lithostroton/security) of this repository (GitHub's
private vulnerability reporting). Please do not open a public issue. Say what you did, what
happened, and which commit you tried it on. A request or a short test that shows the problem is
the best report.

**What it covers:** the code in this repository. A problem in how a homeserver embeds
lithostroton, for example in its `Host` implementation, its reverse proxy or its configuration,
belongs to that homeserver. If you are not sure, report it here and it will be passed on.
lithostroton is embedded in [asaroton](https://github.com/Oele/asaroton), and fixes are
coordinated with it.

**What to expect:** an answer within a week. This is a small project without a security team,
so a fix may take longer than that, and you will be told what is being done. Reports are
credited in the fix unless you would rather not be named.

Only the latest commit on `main` is maintained. There are no releases or supported older
versions yet.
