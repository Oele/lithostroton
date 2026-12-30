//! The Dutch texts of the pages, each after its English, in the order of the code.

pub(super) const TEXTS: &[(&str, &str)] = &[
    ("Overview", "Overzicht"),
    ("Profile", "Profiel"),
    ("Sessions", "Sessies"),
    ("Password", "Wachtwoord"),
    ("Reset cross-signing", "Nieuwe identiteit"),
    ("Account", "Account"),
    ("External sign-in", "Extern aanmelden"),
    ("Email addresses", "E-mailadressen"),
    (
        "Your Matrix ID is <strong class=\"uri\">{user}</strong>{name}.",
        "Je Matrix-ID is <strong class=\"uri\">{user}</strong>{name}.",
    ),
    (
        "You signed in to these pages on {at}.",
        "Je hebt je bij deze pagina's aangemeld op {at}.",
    ),
    (
        "Here you can change your display name, see the sessions signed in to your account and sign them out, change your password, and allow a reset of your cross-signing keys.",
        "Hier kun je je weergavenaam wijzigen, zien welke sessies bij je account zijn aangemeld en ze afmelden, je wachtwoord wijzigen, en toestaan dat je opnieuw begint met een nieuwe identiteit.",
    ),
    ("Deactivate your account", "Je account opheffen"),
    ("Your account", "Je account"),
    ("Display name", "Weergavenaam"),
    (
        "Others see this name beside your messages. Leave it empty to show your Matrix ID instead.",
        "Anderen zien deze naam bij je berichten. Laat je hem leeg, dan zien ze je Matrix-ID.",
    ),
    ("Save", "Opslaan"),
    ("Saved.", "Opgeslagen."),
    ("Back to your profile", "Terug naar je profiel"),
    (
        "That display name cannot be used.",
        "Die weergavenaam kan niet worden gebruikt.",
    ),
    ("A session without a name", "Een sessie zonder naam"),
    ("Device ID", "Apparaat-ID"),
    ("Signed in through", "Aangemeld via"),
    (
        "(the name the app gave itself)",
        "(zo noemt de app zichzelf)",
    ),
    ("Last active", "Laatst actief"),
    ("Last address", "Laatste adres"),
    ("Sign out this session", "Deze sessie afmelden"),
    (
        "No sessions are signed in to your account.",
        "Er zijn geen sessies bij je account aangemeld.",
    ),
    (
        "These sessions are signed in to your account. Sign out any you do not recognise.",
        "Deze sessies zijn bij je account aangemeld. Meld een sessie af als je die niet herkent.",
    ),
    ("No such session", "Die sessie is er niet"),
    (
        "That session is not signed in to your account (any more).",
        "Die sessie is niet (meer) bij je account aangemeld.",
    ),
    ("Session", "Sessie"),
    (
        "Signing out ends this session: the device will need to sign in again, and it can no longer read new encrypted messages until it does.",
        "Met afmelden eindigt deze sessie. Het apparaat moet zich opnieuw aanmelden en kan tot die tijd geen nieuwe versleutelde berichten lezen.",
    ),
    ("Keep it", "Laten staan"),
    ("Reserve device", "Reserveapparaat"),
    ("Remove this device", "Dit apparaat verwijderen"),
    (
        "This is not a session. An app of yours keeps this device on the server, so that you can read messages that arrive while you are signed out everywhere. The app replaces it by itself.",
        "Dit is geen sessie. Een app van jou bewaart dit apparaat op de server. Daarmee kun je later ook berichten lezen die binnenkomen terwijl je nergens aangemeld bent. De app vervangt het vanzelf.",
    ),
    (
        "Remove the reserve device?",
        "Het reserveapparaat verwijderen?",
    ),
    (
        "You may then be unable to read messages that arrive while you are signed out everywhere, until an app makes a new one.",
        "Berichten die binnenkomen terwijl je nergens aangemeld bent, kun je dan later misschien niet lezen. Dat geldt tot een app een nieuw reserveapparaat maakt.",
    ),
    ("Sign out a session?", "Een sessie afmelden?"),
    ("Back to your sessions", "Terug naar je sessies"),
    ("Current password", "Huidig wachtwoord"),
    ("New password", "Nieuw wachtwoord"),
    ("New password again", "Nieuw wachtwoord nog eens"),
    (
        "Also sign out all your sessions",
        "Ook al je sessies afmelden",
    ),
    (
        "Every app and device signed in to your account will have to sign in again, with the new password. Do this if someone else may know your password. A device whose keys are not backed up can lose access to older encrypted messages.",
        "Elke app en elk apparaat moet zich dan opnieuw aanmelden, met het nieuwe wachtwoord. Doe dit als iemand anders je wachtwoord misschien kent. Een apparaat waarvan de sleutels niet in een back-up staan, kan oudere versleutelde berichten daarna misschien niet meer lezen.",
    ),
    ("Change password", "Wachtwoord wijzigen"),
    ("Change your password", "Je wachtwoord wijzigen"),
    ("Enter your password.", "Vul je wachtwoord in."),
    (
        "Too many attempts. Wait a minute and try again.",
        "Te veel pogingen. Wacht een minuut en probeer het opnieuw.",
    ),
    ("That password is not right.", "Dat wachtwoord klopt niet."),
    (
        "Back to the password form",
        "Terug naar het wachtwoordformulier",
    ),
    ("Choose a new password.", "Kies een nieuw wachtwoord."),
    (
        "The new passwords are not the same.",
        "De twee nieuwe wachtwoorden zijn niet hetzelfde.",
    ),
    (
        "This server does not let you change your password here.",
        "Op deze server kun je je wachtwoord hier niet wijzigen.",
    ),
    (
        "Your password is changed. Use the new one from now on. Other browsers signed in to these pages are signed out.",
        "Je wachtwoord is gewijzigd. Gebruik vanaf nu het nieuwe. Andere browsers die bij deze pagina's waren aangemeld, zijn afgemeld.",
    ),
    ("Password changed", "Wachtwoord gewijzigd"),
    (
        "Your sessions could not be signed out. Sign them out on the {link} page.",
        "Je sessies konden niet worden afgemeld. Meld ze af op de pagina {link}.",
    ),
    (
        "No sessions were signed in.",
        "Er waren geen sessies aangemeld.",
    ),
    (
        "Your one session is signed out.",
        "Je enige sessie is afgemeld.",
    ),
    (
        "All your {n} sessions are signed out.",
        "Al je {n} sessies zijn afgemeld.",
    ),
    (
        "{n} of your sessions could not be signed out. Sign them out on the {link} page.",
        "Niet al je sessies konden worden afgemeld; het aantal dat overbleef is {n}. Meld ze af op de pagina {link}.",
    ),
    (
        "Deactivating <strong>{user}</strong> ends all its sessions. You will no longer be able to sign in or register this Matrix ID again.",
        "Als je <strong>{user}</strong> opheft, eindigen alle sessies. Je kunt je daarna niet meer aanmelden, en dit Matrix-ID kan niet opnieuw worden aangemaakt.",
    ),
    (
        "Your password, to confirm",
        "Je wachtwoord, om te bevestigen",
    ),
    (
        "Also request erasure of my content",
        "Vraag ook om mijn berichten te wissen",
    ),
    (
        "This server will hide your message content from people who join your rooms later. Existing members and other servers may keep copies.",
        "Deze server verbergt de inhoud van je berichten dan voor mensen die later in je kamers komen. Wie er al in zit, en andere servers, kunnen kopieën houden.",
    ),
    ("Deactivate my account", "Mijn account opheffen"),
    ("Keep my account", "Mijn account houden"),
    ("Deactivate your account?", "Je account opheffen?"),
    ("Back to the deactivation form", "Terug naar het formulier"),
    ("Account deactivated", "Account opgeheven"),
    (
        "Your account has been deactivated and all its sessions have ended.",
        "Je account is opgeheven en alle sessies zijn beëindigd.",
    ),
    (
        "Your cross-signing keys are your identity for encrypted messages: other people and your own devices trust you through them. Reset them only if you lost them, for instance because you no longer have any signed-in device or your recovery key.",
        "Je identiteit bestaat uit de sleutels waaraan anderen en je eigen apparaten zien dat versleutelde berichten echt van jou komen. Begin alleen met een nieuwe als je die sleutels kwijt bent, bijvoorbeeld omdat je geen aangemeld apparaat en geen herstelsleutel meer hebt.",
    ),
    (
        "People you talk to will see that your identity changed, and may have to verify you again.",
        "Mensen met wie je praat, zien dat je identiteit is veranderd en moeten je misschien opnieuw verifiëren.",
    ),
    (
        "Your other sessions will have to be verified again.",
        "Je andere sessies moeten opnieuw worden bevestigd.",
    ),
    (
        "Messages you cannot read now stay unreadable.",
        "Berichten die je nu niet kunt lezen, blijven onleesbaar.",
    ),
    (
        "If an app sent you here and you did not just ask to reset your identity, stop here.",
        "Heeft een app je hierheen gestuurd en heb je niet net zelf om een nieuwe identiteit gevraagd? Ga dan niet verder.",
    ),
    ("Allow the reset", "Nieuwe identiteit toestaan"),
    (
        "Reset your cross-signing keys?",
        "Opnieuw beginnen met een nieuwe identiteit?",
    ),
    (
        "Back to the cross-signing reset",
        "Terug naar de nieuwe identiteit",
    ),
    ("Reset allowed", "Nieuwe identiteit toegestaan"),
    (
        "Go back to your app and finish the reset there. It is allowed for a few minutes.",
        "Ga terug naar je app en maak het daar af. Dat kan een paar minuten lang.",
    ),
    (
        "<strong>Administrator access requested.</strong> This app will be able to administer the homeserver on your behalf, including managing other users and rooms.",
        "<strong>Deze app vraagt beheerderstoegang.</strong> De app kan dan namens jou de server beheren, ook andere gebruikers en kamers.",
    ),
    (
        "This sign-in request is not valid",
        "Dit verzoek om aan te melden klopt niet",
    ),
    (
        "{problem} Go back to the application and start signing in again. If this keeps happening, the application has a problem that its developers need to fix.",
        "{problem} Ga terug naar de app en begin opnieuw met aanmelden. Blijft dit gebeuren, dan zit er een fout in de app die de makers moeten oplossen.",
    ),
    (
        "Too many sign-in attempts",
        "Te veel pogingen om aan te melden",
    ),
    (
        "Wait a minute, then go back to the application and start again.",
        "Wacht een minuut, ga dan terug naar de app en begin opnieuw.",
    ),
    ("The request is too long.", "Het verzoek is te lang."),
    (
        "A parameter of the request appears twice.",
        "Een onderdeel van het verzoek staat er twee keer in.",
    ),
    (
        "The application did not say who it is (client_id).",
        "De app heeft niet gezegd welke app het is (client_id).",
    ),
    (
        "The application is not registered here.",
        "De app is hier niet geregistreerd.",
    ),
    (
        "The application did not say where to return (redirect_uri).",
        "De app heeft niet gezegd waar je daarna heen moet (redirect_uri).",
    ),
    (
        "The application asked to return to an address it did not register.",
        "De app wil je terugsturen naar een adres dat niet is geregistreerd.",
    ),
    (
        "Your account <strong class=\"uri\">{user}</strong> has been created.",
        "Je account <strong class=\"uri\">{user}</strong> is gemaakt.",
    ),
    (
        "The app can then read and send your messages, and do everything else your account can do on {server}, until you sign out of it.",
        "De app kan dan je berichten lezen en versturen, en alles doen wat je account op {server} kan, tot je je in de app afmeldt.",
    ),
    (
        "Go on if you came here from this app. If you did not, choose Cancel: your account stays.",
        "Ga verder als je vanuit deze app hier kwam. Zo niet, kies dan Annuleren: je account blijft bestaan.",
    ),
    (
        "Go on if you came here from this app. If a link in a message brought you straight to this page, choose Cancel.",
        "Ga verder als je vanuit deze app hier kwam. Bracht een link in een bericht je rechtstreeks naar deze pagina, kies dan Annuleren.",
    ),
    ("Cancel", "Annuleren"),
    (
        "The list of your sessions will show it with the device ID <span class=\"uri\">{device}</span>.",
        "In de lijst met je sessies staat deze aanmelding straks met apparaat-ID <span class=\"uri\">{device}</span>.",
    ),
    (
        "You already have a session with the same device ID. Signing in ends that session, and this app takes its place.",
        "Je hebt al een sessie met hetzelfde apparaat-ID. Als je je aanmeldt, eindigt die sessie en komt deze app ervoor in de plaats.",
    ),
    ("Allow administrator access", "Beheerderstoegang toestaan"),
    ("Sign in", "Aanmelden"),
    ("Sign in to this app?", "Aanmelden bij deze app?"),
    (
        "One more step: sign in to the app",
        "Nog één stap: aanmelden bij de app",
    ),
    (
        "This sign-in request has expired",
        "Dit verzoek om aan te melden is verlopen",
    ),
    (
        "Go back to the application and start signing in again.",
        "Ga terug naar de app en begin opnieuw met aanmelden.",
    ),
    (
        "Back to the application's request",
        "Terug naar het verzoek van de app",
    ),
    (
        "Enable JavaScript to complete this registration check.",
        "Zet JavaScript aan om deze controle te doen.",
    ),
    ("Continue", "Doorgaan"),
    ("Complete the registration check", "Doe eerst deze controle"),
    ("Back to registration", "Terug naar account aanmaken"),
    (
        "Too many attempts. Wait a minute, then complete the check again.",
        "Te veel pogingen. Wacht een minuut en doe de controle dan opnieuw.",
    ),
    (
        "The registration check was not completed. Complete it again.",
        "De controle is niet afgemaakt. Doe hem opnieuw.",
    ),
    (
        "Enter the code your other device shows.",
        "Vul de code in die je andere apparaat toont.",
    ),
    ("Code", "Code"),
    ("Sign in a device", "Een apparaat aanmelden"),
    (
        "Too many codes tried. Wait a minute and try again.",
        "Te veel codes geprobeerd. Wacht een minuut en probeer het opnieuw.",
    ),
    (
        "This code is not valid, or it has expired. Check the code on your device.",
        "Deze code klopt niet of is verlopen. Kijk de code na op je apparaat.",
    ),
    (
        "A device asks to sign in to your Matrix account.",
        "Een apparaat wil zich aanmelden bij je Matrix-account.",
    ),
    (
        "Check that the device shows this code:",
        "Controleer of het apparaat deze code toont:",
    ),
    (
        "If you allow it, the device can",
        "Als je dit toestaat, kan het apparaat",
    ),
    (
        "read and send your messages, and everything else your account can do on {server}, for as long as it stays signed in,",
        "je berichten lezen en versturen, en alles doen wat je account op {server} kan, zolang het aangemeld blijft,",
    ),
    (
        "as a new session with the device ID <strong class=\"uri\">{device}</strong>.",
        "als nieuwe sessie met apparaat-ID <strong class=\"uri\">{device}</strong>.",
    ),
    (
        "<strong>Only allow it if the device is in front of you and you started signing it in yourself.</strong> Nobody else needs this code: if someone sent you this link or the code, deny.",
        "<strong>Sta dit alleen toe als je het apparaat voor je hebt en het zelf aan het aanmelden bent.</strong> Niemand anders heeft deze code nodig. Heeft iemand je deze link of de code gestuurd? Weiger dan.",
    ),
    ("Allow", "Toestaan"),
    ("Deny", "Weigeren"),
    (
        "You already have a session with this device ID. Allowing this signs that session out and gives its device to the new device.",
        "Je hebt al een sessie met dit apparaat-ID. Als je dit toestaat, wordt die sessie afgemeld en komt het nieuwe apparaat ervoor in de plaats.",
    ),
    ("Sign in a device?", "Een apparaat aanmelden?"),
    (
        "Back to Sign in a device",
        "Terug naar Een apparaat aanmelden",
    ),
    (
        "This code has expired, or it was already answered. Start signing in again on your device, then enter the new code it shows.",
        "Deze code is verlopen of al gebruikt. Begin op je apparaat opnieuw met aanmelden en vul de nieuwe code in die het toont.",
    ),
    (
        "Your device is being signed in",
        "Je apparaat wordt aangemeld",
    ),
    (
        "Go back to your device: it will finish signing in by itself in a few seconds. You can close this page.",
        "Ga terug naar je apparaat: dat is binnen een paar seconden vanzelf aangemeld. Je kunt deze pagina sluiten.",
    ),
    (
        "The device was not signed in",
        "Het apparaat is niet aangemeld",
    ),
    (
        "Access was denied. The device cannot use your account.",
        "Je hebt geweigerd. Het apparaat kan je account niet gebruiken.",
    ),
    ("Email address", "E-mailadres"),
    (
        "Check the inbox of <strong>{address}</strong> for a verification code, and enter it below.",
        "Kijk in de mail van <strong>{address}</strong>. Daar staat een code in die je hieronder invult.",
    ),
    (
        "You have no verified email addresses.",
        "Je hebt geen bevestigde e-mailadressen.",
    ),
    ("Verified email addresses", "Bevestigde e-mailadressen"),
    ("Remove selected address", "Gekozen adres verwijderen"),
    ("Your addresses", "Je adressen"),
    ("Add an address", "Een adres toevoegen"),
    (
        "A verified address lets you sign in and recover your account.",
        "Met een bevestigd adres kun je je aanmelden en je account herstellen.",
    ),
    ("Send verification code", "Code versturen"),
    ("Verify an address", "Een adres bevestigen"),
    ("Verification code", "Code uit de mail"),
    ("Verify email address", "E-mailadres bevestigen"),
    ("Back to Email addresses", "Terug naar E-mailadressen"),
    (
        "Enter a valid email address.",
        "Vul een geldig e-mailadres in.",
    ),
    (
        "This server does not accept that email address.",
        "Deze server accepteert dat e-mailadres niet.",
    ),
    (
        "Too many codes were requested. Wait a few minutes before requesting another.",
        "Er zijn te veel codes aangevraagd. Wacht een paar minuten voor je een nieuwe aanvraagt.",
    ),
    (
        "The verification code is invalid or has expired.",
        "De code klopt niet of is verlopen.",
    ),
    (
        "The address could not be verified. Check the address and the code, or request a new code.",
        "Het adres kon niet worden bevestigd. Kijk het adres en de code na, of vraag een nieuwe code aan.",
    ),
    (
        "If <strong>{address}</strong> can recover an account, check its inbox for a recovery code.",
        "Kan <strong>{address}</strong> een account herstellen, dan staat er een herstelcode in de mail van dat adres.",
    ),
    (
        "Enter an email address you verified on your account.",
        "Vul een e-mailadres in dat je bij je account hebt bevestigd.",
    ),
    ("Verified email address", "Bevestigd e-mailadres"),
    ("Send recovery code", "Herstelcode versturen"),
    ("Use a recovery code", "Een herstelcode gebruiken"),
    ("Recovery code", "Herstelcode"),
    (
        "Resetting your password signs out your browsers and devices. A device without a key backup can lose access to older encrypted messages.",
        "Met een nieuw wachtwoord worden je browsers en apparaten afgemeld. Een apparaat zonder back-up van de sleutels kan oudere versleutelde berichten daarna misschien niet meer lezen.",
    ),
    (
        "Reset password and sign out devices",
        "Nieuw wachtwoord instellen en apparaten afmelden",
    ),
    ("Recover your account", "Je account herstellen"),
    ("Back to account recovery", "Terug naar account herstellen"),
    (
        "The recovery code is invalid or has expired. Request a new code.",
        "De herstelcode klopt niet of is verlopen. Vraag een nieuwe code aan.",
    ),
    (
        "Your password has changed. <a href=\"{link}\">Sign in</a> using your new password.",
        "Je wachtwoord is gewijzigd. <a href=\"{link}\">Meld je aan</a> met je nieuwe wachtwoord.",
    ),
    ("Password reset", "Nieuw wachtwoord ingesteld"),
    (
        "{reason} Request a new code to try again.",
        "{reason} Vraag een nieuwe code aan om het opnieuw te proberen.",
    ),
    (
        "Check which external accounts can sign in to your account.",
        "Kijk na welke externe accounts zich bij je account kunnen aanmelden.",
    ),
    (
        "These external accounts can still sign in to your account without the password:",
        "Met deze externe accounts kan iemand zich nog zonder wachtwoord bij je account aanmelden:",
    ),
    (
        "If you do not recognise one, <a href=\"{link}\">sign in and disconnect it</a>.",
        "Herken je er een niet? <a href=\"{link}\">Meld je aan en ontkoppel het</a>.",
    ),
    (
        "Username or verified email address",
        "Gebruikersnaam of bevestigd e-mailadres",
    ),
    ("Forgot your password?", "Wachtwoord vergeten?"),
    ("Username", "Gebruikersnaam"),
    (
        "No account yet? <a href=\"{link}\">Create one</a>.",
        "Nog geen account? <a href=\"{link}\">Maak er een aan</a>.",
    ),
    (
        "Your username is the part of your Matrix ID between @ and :{server}.",
        "Je gebruikersnaam is het deel van je Matrix-ID tussen @ en :{server}.",
    ),
    ("Sign in to {server}", "Aanmelden bij {server}"),
    (
        "The form had expired. Please try again.",
        "Het formulier was verlopen. Probeer het opnieuw.",
    ),
    (
        "Enter your username and password.",
        "Vul je gebruikersnaam en wachtwoord in.",
    ),
    (
        "Wrong username or password. After several failed attempts, wait a minute before trying again.",
        "De gebruikersnaam of het wachtwoord klopt niet. Wacht na een paar mislukte pogingen een minuut voor je het opnieuw probeert.",
    ),
    (
        "Back to the page you were on",
        "Terug naar de pagina waar je was",
    ),
    (
        "Use at least {n} characters.",
        "Gebruik minstens {n} tekens.",
    ),
    ("Create your account", "Maak je account aan"),
    (
        "Use only the letters a to z, digits and . _ = - / +, without spaces. For example: anna.smith",
        "Gebruik alleen de letters a tot en met z, cijfers en . _ = - / +, zonder spaties. Bijvoorbeeld: anna.smit",
    ),
    (
        "Your Matrix ID will be @username:{server}. It is the address by which others find you.",
        "Je Matrix-ID wordt @gebruikersnaam:{server}. Dat is het adres waarmee anderen je vinden.",
    ),
    ("Password again", "Wachtwoord nog eens"),
    ("Create account", "Account aanmaken"),
    (
        "Have an account? <a href=\"{link}\">Sign in</a>.",
        "Heb je al een account? <a href=\"{link}\">Meld je aan</a>.",
    ),
    (
        "Create an account on {server}",
        "Account aanmaken op {server}",
    ),
    (
        "Registration is closed",
        "Je kunt hier geen account aanmaken",
    ),
    (
        "This server does not take new accounts here. If you have an account, sign in.",
        "Deze server neemt hier geen nieuwe accounts aan. Heb je al een account, meld je dan aan.",
    ),
    (
        "Choose a username and a password.",
        "Kies een gebruikersnaam en een wachtwoord.",
    ),
    (
        "The passwords are not the same.",
        "De twee wachtwoorden zijn niet hetzelfde.",
    ),
    (
        "Too many accounts were created from your address. Try again later.",
        "Er zijn vanaf jouw adres te veel accounts aangemaakt. Probeer het later opnieuw.",
    ),
    (
        "The username {name} is taken. Choose another one.",
        "De gebruikersnaam {name} is al bezet. Kies een andere.",
    ),
    (
        "This is a page of {server}, the server that your account is on. When you are done, you go back to {app}.",
        "Dit is een pagina van {server}, de server van je account. Als je klaar bent, ga je terug naar {app}.",
    ),
    (
        "This is a page of {server}, the server that your account will be on. When you are done, you go back to {app}.",
        "Dit is een pagina van {server}, de server waarop je account komt. Als je klaar bent, ga je terug naar {app}.",
    ),
    (
        "Complete the registration check again.",
        "Doe de controle opnieuw.",
    ),
    (
        "Request a new email code before submitting the form again.",
        "Vraag een nieuwe code per e-mail aan voor je het formulier weer verstuurt.",
    ),
    ("Return to registration", "Terug naar account aanmaken"),
    (
        "Registration could not be completed",
        "Het account is niet aangemaakt",
    ),
    (
        "The server could not complete registration. Try again in a moment.",
        "De server kon het account niet aanmaken. Probeer het zo opnieuw.",
    ),
    ("Something went wrong", "Er ging iets mis"),
    (
        "The form was not accepted. Go back, reload the page and try again.",
        "Het formulier is niet aangenomen. Ga terug, laad de pagina opnieuw en probeer het nog eens.",
    ),
    (
        "The form was not accepted",
        "Het formulier is niet aangenomen",
    ),
    (
        "The form may have expired. Open it again and try once more.",
        "Het formulier is misschien verlopen. Open het opnieuw en probeer het nog eens.",
    ),
    (
        "The server could not complete this. Try again in a moment.",
        "Dit is de server niet gelukt. Probeer het zo opnieuw.",
    ),
    (
        "Link an account at {provider}",
        "Een account bij {provider} koppelen",
    ),
    ("Sign in with {provider}", "Aanmelden met {provider}"),
    ("Current Matrix password", "Huidig Matrix-wachtwoord"),
    ("Back to External sign-in", "Terug naar Extern aanmelden"),
    (
        "You have no linked external accounts.",
        "Je hebt geen externe accounts gekoppeld.",
    ),
    ("Disconnect this account", "Dit account ontkoppelen"),
    (
        "That external account could not be disconnected. It may be disconnected already: check the list and try again.",
        "Dat externe account kon niet worden ontkoppeld. Misschien is dat al gebeurd: kijk de lijst na en probeer het opnieuw.",
    ),
    ("Back to sign-in", "Terug naar aanmelden"),
    (
        "Too many requests. Wait a minute and try again.",
        "Te veel verzoeken. Wacht een minuut en probeer het opnieuw.",
    ),
    ("Too many requests", "Te veel verzoeken"),
    ("This sign-in has expired", "Deze aanmelding is verlopen"),
    (
        "This sign-in request has expired or is not valid. Go back to the application or page where you started, and try again.",
        "Dit verzoek om aan te melden is verlopen of klopt niet. Ga terug naar de app of pagina waar je begon en probeer het opnieuw.",
    ),
    (
        "Sign-in is temporarily unavailable",
        "Aanmelden kan nu even niet",
    ),
    ("Sign-in was not completed", "Het aanmelden is niet gelukt"),
    (
        "Start again from the sign-in page.",
        "Begin opnieuw vanaf de aanmeldpagina.",
    ),
    (
        "The account was not linked",
        "Het account is niet gekoppeld",
    ),
    (
        "Start again from the External sign-in page of your account.",
        "Begin opnieuw op de pagina Extern aanmelden van je account.",
    ),
    (
        "The answer of the identity provider was refused, or it came too late. {again}",
        "Het antwoord van de externe aanmelddienst is geweigerd of kwam te laat. {again}",
    ),
    (
        "The identity provider did not confirm who you are. {again}",
        "De externe aanmelddienst heeft niet bevestigd wie je bent. {again}",
    ),
    (
        "This identity could not be linked to your account. {again} If it fails again, the identity may be linked to another account.",
        "Dit externe account kon niet aan je account worden gekoppeld. {again} Lukt het weer niet, dan is het misschien al aan een ander account gekoppeld.",
    ),
    (
        "This identity is not linked",
        "Dit externe account is niet gekoppeld",
    ),
    (
        "This identity is not linked to an active account. Sign in with your password, then link it on the External sign-in page of your account.",
        "Dit externe account is niet aan een actief account gekoppeld. Meld je aan met je wachtwoord en koppel het dan op de pagina Extern aanmelden van je account.",
    ),
    ("Error: ", "Fout: "),
    ("Not found", "Niet gevonden"),
    (
        "There is nothing at this address. Check the address, or go back to the page or application you came from.",
        "Op dit adres staat niets. Kijk het adres na, of ga terug naar de pagina of app waar je vandaan kwam.",
    ),
    ("An app without a name", "Een app zonder naam"),
    ("Website", "Website"),
    ("Returns to", "Stuurt je terug naar"),
    ("Terms of service", "Voorwaarden"),
    ("Privacy policy", "Privacybeleid"),
    ("The app's documents", "Documenten van de app"),
    (
        "The name and website are what the app says about itself. Check that this is the app you want to use.",
        "De naam en website geeft de app zelf op. Kijk of dit de app is die je wilt gebruiken.",
    ),
    ("an app on this device", "een app op dit apparaat"),
    ("the app {scheme}:", "de app {scheme}:"),
    (
        "Signed in as <strong class=\"uri\">{user}</strong>.",
        "Aangemeld als <strong class=\"uri\">{user}</strong>.",
    ),
    ("Not you? Sign out", "Ben je dit niet? Meld af"),
    (
        "Choose a password with at least {n} characters.",
        "Kies een wachtwoord van minstens {n} tekens.",
    ),
    ("Invitation code", "Uitnodigingscode"),
    (
        "I accept the <a href=\"{url}\" target=\"_blank\" rel=\"noopener noreferrer\">server terms of service</a> (version {version}).",
        "Ik ga akkoord met de <a href=\"{url}\" target=\"_blank\" rel=\"noopener noreferrer\">voorwaarden van deze server</a> (versie {version}).",
    ),
    (
        "This username cannot be registered here.",
        "Deze gebruikersnaam kan hier niet worden gebruikt.",
    ),
    (
        "Read and accept the current server terms of service.",
        "Lees de huidige voorwaarden van deze server en ga ermee akkoord.",
    ),
    (
        "Enter a valid invitation code.",
        "Vul een geldige uitnodigingscode in.",
    ),
    (
        "Check the inbox of <strong>{address}</strong> for a registration code, and enter it below in this browser. If you ask for another code, use the most recent one.",
        "Kijk in de mail van <strong>{address}</strong>. Vul de code die daarin staat hieronder in, in deze browser. Vraag je een nieuwe code aan, gebruik dan de nieuwste.",
    ),
    ("Verify your email address", "Bevestig je e-mailadres"),
    ("Send registration code", "Code versturen"),
    ("Registration code from email", "Code uit de mail"),
    (
        "Too many registration codes were requested. Wait a few minutes before requesting another.",
        "Er zijn te veel codes aangevraagd. Wacht een paar minuten voor je een nieuwe aanvraagt.",
    ),
    (
        "Enter the latest email code in the browser that requested it, or request a new code.",
        "Vul de nieuwste code uit de mail in, in de browser waarin je hem hebt aangevraagd, of vraag een nieuwe code aan.",
    ),
];
