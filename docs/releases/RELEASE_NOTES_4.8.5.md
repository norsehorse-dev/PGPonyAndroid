# PGPony 4.8.5

A patch release with fixes for decryption, mail apps and key imports, a security key fix contributed in #131,
Arabic contributed in #138, a setting that blocks screenshots, and two features brought forward from 4.9.0. 4.8.5
carries versionCode 485 and installs in place over 4.8.4. 4.8.5 RC1, RC2 and RC3 came before it, as GitHub
pre-releases. The Bouncy Castle update and the password keyboard change below were not in a release candidate.

## Decrypt

A message encrypted only to a v4 key's ML-KEM-768 subkey decrypts in the Decrypt tab, as a file and when shared
into PGPony (#134). PGPony said it held no key that could open it. That subkey opens only from the key as PGPony
stores it, and the Decrypt tab handed the stored key over for ML-DSA keys only. Mail apps were not affected, since
4.8.4 fixed the same path there.

A key whose encryption flag was removed still decrypts what was sent to it (#136). PGPony read only the newest
self-signature, so an RSA subkey replaced by an ML-KEM-768 subkey for new mail stopped opening the old mail, though
revoking or expiring it never did. A key that was never marked for encryption still can't decrypt.

A secret key exported by GnuPG 2.5 with a ky768_cv25519 subkey decrypts (#140). It imported, but every message to
that subkey failed with "checksum failed". gpg keeps that subkey's X25519 secret in the opposite byte order to the
one PGPony used, and PGPony read it as it was. ky1024_cv448 keys were not affected. Exporting such a key in GnuPG
format now writes the secret the way gpg does too, so gpg can use the X25519 half; a ky768_cv25519 key exported from
PGPony to gpg before 4.8.5 needs exporting again.

## Mail apps

With "Ask which key to sign with" on, choosing the key now sends the message (#133). The choice reached PGPony only
through the request the mail app sends next, and a mail app that sent a fresh request lost it, so PGPony asked again,
every time. PGPony now also keeps the choice for that app's next request for two minutes.

A key whose second identity is the mail account's address can be chosen for that account in Thunderbird and signs
its mail (#143). The key picker showed only a key's first identity, and PGPony told the mail app that identity's
name, so Thunderbird refused to send with "the end-to-end key does not match the sender".

A passphrase or security key PIN kept "until I clear it" is held in memory, so restarting the phone clears it too.
The dialog and Settings now say so (#135).

Tapping the sender of a message signed by a key PGPony doesn't have now looks that key up, in K-9 Mail and
Thunderbird. PGPony searches the key servers for the signature's key ID, then WKD and the key servers for the
sender's address when the mail app gives it, shows what it found and imports it when you confirm. The mail app then
checks the signature again. The tap did nothing before, because PGPony gave the mail app nothing to open. Offline
mode and the proxy settings apply as for every other lookup.

## Keys

Subkeys only. Export Private Key has a switch that leaves the primary key's secret out of the file and keeps the
subkeys' secrets, as gpg --export-secret-subkeys does. gpg imports the file as sec#, and PGPony as a key pair with an
offline primary. The switch works together with the export passphrase and the GnuPG format, for v4 and v6 keys and
v4 keys with an ML-KEM-768 subkey. ML-DSA keys don't offer it yet, and neither does a key whose primary is already
offline or on a security key. The file is saved with `_private_subkeys` in its name.

An expiry changed outside PGPony shows once the key is imported again. An ML-DSA key kept the expiry it had when it
was first imported, and a public key whose owner removed the expiry kept the old date, so a key given
`sq key expire --expiration never` still showed its 3 years. PGPony now takes the expiry from the key's newest
self-signature. A stale copy from a key server still can't remove an expiry the key has.

Importing your own public key adds the subkeys it has that PGPony doesn't. Only a secret export added them before, so
a subkey made in gpg, or moved to a security key and shared as the public key alone, never reached the phone. Each
new subkey still needs a binding your primary key made. A key server refresh and an Autocrypt header still add no
subkeys to your own key.

The Algorithm row in Key Details and the badge on the Keyring name the primary key as well as the encryption subkey.
A key with an ML-KEM subkey, or a v6 key labelled by its X25519 or X448 subkey, showed only the subkey's type, so an
Ed25519 key with an ML-KEM-768 subkey read "ML-KEM-768+X25519 (v4)" and now reads "Ed25519 + ML-KEM-768+X25519
(v4)". The primary, which certifies and usually signs, appeared only in the subkey list.

## Signatures

An ML-DSA-87 + Ed448 key signs with SHA-512, to match its strength (#141). It signed with SHA-256 like ML-DSA-65.
Both are valid under RFC 9980, which asks for a digest of at least 256 bits, and signatures already made still
verify. ML-DSA-65 + Ed25519 keys keep SHA-256.

## Security keys

A security key with an offline primary and only its subkeys on the card pairs onto the one keyring entry of its key
(#131). It made a second entry named after the signing subkey, and deleting it and pairing again kept both. Scanning
a card that no key in the keyring matches now offers to look up its public key, from the URL stored on the card or
from the key servers that have Lookup turned on in Settings. Nothing is looked up until you choose, and nothing at all
in offline mode. A key that is found is used only when it holds every key on the card.

## Privacy

The screen that shows the backup recovery code now blocks screenshots, screen recording and screen sharing. The code
is the only thing protecting the backup file, which holds your whole keyring, and a screenshot of it can end up in a
photo library or a cloud backup. The screen where you type the code to restore is blocked the same way.

Settings, Security has a new switch, Block screenshots, that does the same for every PGPony window. It is off by
default, since it also blocks screenshots of a QR code you may want to share. The screens mail apps open through
the OpenPGP API (passphrase, PIN, consent) were already blocked and still are.

The passphrase fields for exporting a private key, for the backup made when deleting a key, for a batch of files
and for importing an SSH key now ask for the password keyboard.

## Bouncy Castle 1.87

Bouncy Castle, the library under PGPony's cryptography, moves from 1.85 to 1.87. That brings in its OpenPGP fixes:
CVE-2026-85515 (a truncated message was not reported, which bypassed the integrity check of older-format messages),
CVE-2026-71886 and CVE-2026-71887 (a certification or a data signature accepted from a subkey that had no authority
to make it), and CVE-2026-103607 and CVE-2026-103608 (in merging copies of a key). PGPony checks signing subkeys and
merges keys with its own code and does not call the classes the last four are in, so those four are not known to
affect 4.8.4.

Bouncy Castle 1.87 also reads post-quantum keys and messages itself. PGPony keeps handling those with its own code,
as it did before, so ML-KEM and ML-DSA keys behave the same as in RC3.

## Languages

PGPony is now in Arabic, contributed in #138, with the layout mirrored for right-to-left. That makes 12 languages
besides English.

## Verify this build

Whole-file SHA-256 (is this download the published file):

```
64cc92dca1fc0dc334bd06706cd7fd69c174a8062233b81a76b4c1468a8807f0
```

Content hash (for rebuilders; excludes signature, see docs/REPRODUCIBLE_BUILDS_PLAYBOOK.md):

```
54e3fef5092ba34dfc6b599d8e38d193d003c37a84f8e81d1f343f170fef8be7
```

The APK is signed with the NorseHorse release key
(A0CBC8F65AACE56F1C5B767753F9798E4919DE62); the detached signature is attached to
this release, along with the armored release key (NorseHorse-release-key.asc) and
PGPony-4.8.5-signing-keys.txt with the OpenPGP fingerprint and the APK signing certificate's SHA-256. Check the
fingerprint against pgpony.app, keys.openpgp.org or keys.pgpony.app rather than trusting the copy in the release
alone.
