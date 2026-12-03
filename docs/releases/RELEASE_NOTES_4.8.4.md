# PGPony 4.8.4

A patch release with the mail app fix 4.8.3 missed, more fixes, and three small features brought forward from
4.9.0. 4.8.4 carries versionCode 484 and installs in place over 4.8.3. No release candidate came before it; it was
tested on a device before the tag.

## Mail apps

A message encrypted to an ML-DSA key decrypts when a mail app asks PGPony for it (#116). 4.8.3 shipped this as
fixed, and it was not: on a phone with any other key pair, FairEmail, K-9 Mail and Thunderbird were still told no
key could open it. These messages name their key in a way the usual reader can't see, so every other key pair
looked like the right one and the ML-DSA key was never tried. PGPony now finds the key the message names first. A
message to a v4 key with an ML-KEM-768 subkey goes through the same path.

Encrypting from a mail app to a v4 key with an ML-KEM-768 subkey uses that subkey (#116). The mail app's request
encrypted to the key's classical subkey, or failed when it had none. It now sends these keys the way the Encrypt
tab does, also when signing with an ML-DSA key or a security key.

When a mail app asks for a key PGPony doesn't have, the error names the key ID and says what to do. FairEmail asks
for the signing key it saved for an identity before each signed send, and if that key was deleted or replaced in
PGPony, the send failed once with a message about a keyserver download, then worked when sent again.

## Security keys

A security key PIN can contain letters and other characters everywhere PGPony asks for one. The Card PIN field on
a Password Store entry, changing the admin PIN, unblocking the user PIN and Generate on Card took only digits, so a
YubiKey with an alphanumeric PIN couldn't open a Password Store entry. The minimum lengths count bytes, as the card
does, and the hints say characters instead of digits.

## Verify

When PGPony can't read a signature file picked on Verify, it says so and gives the reason. It said the file was
too large to be a signature, also for a signature of a few hundred bytes. Picking several files at once names any
file it couldn't read.

## Keys

Use for SSH (#124). A key pair with more than one authentication subkey can choose which one SSH uses, in Key
Details, as Use for signing does for signatures. The SSH public key line follows the choice. When the chosen subkey
expires or is revoked, SSH goes back to the newest one. Full backups and pairing don't carry the choice yet, the
same as Use for signing.

A Kyber subkey imported from GnuPG 2.5 reads as a secret on the device in Key Details, with or without a
passphrase. It read "Secret offline (gpg stub)", because every subkey in gpg's own secret format was taken for an
offline stub.

A v4 key with a LibrePGP v5 ML-KEM subkey, as GnuPG 2.5 and PGPony's LibrePGP keys are made, reads "OpenPGP v4 ·
LibrePGP v5 subkey" on the Format row, where it read plain v4.

## Settings

Bottom bar tabs (#127). Settings, Appearance lists Encrypt, Decrypt and Exchange with a switch each. Keyring and
Settings always show, and the order stays the same.

Signature hash. Settings, PGP output chooses SHA-256 (the default, as before) or SHA-512 for the clear-signed,
detached and inline signatures a key on the phone makes, in PGPony, Quick Action and mail apps. ECDSA and Ed448 keys
still use a longer hash when they need one. Signatures in encrypted messages keep following the recipients'
preferences. Keys on a security key sign with SHA-256 until SHA-512 is checked on each card type.

## Password Store

PGPony's Password Store reads pass stores and stays as it is. For autofill, editing, sync and one-time codes,
PassPony is the pass app, and it can use the keys you already have in PGPony. The Password Store now says so: a
line in Settings, a note the first time it is turned on, and a card on the store list that can be hidden. The
button opens PassPony when it is installed, and passpony.app otherwise.

## Verify this build

Whole-file SHA-256 (is this download the published file):

```
ba08c4d866680ceec51176fd2c91be0e763baf3f8a0dbc47a04278daa9cd1697
```

Content hash (for rebuilders; excludes signature, see docs/REPRODUCIBLE_BUILDS_PLAYBOOK.md):

```
550ee5bf00c01ae65e8670cb4fb8578c21b7e0548d4f8534277d086e05fd2006
```

The APK is signed with the NorseHorse release key
(A0CBC8F65AACE56F1C5B767753F9798E4919DE62); the detached signature is attached to
this release, along with the armored release key (NorseHorse-release-key.asc) and
PGPony-4.8.4-signing-keys.txt with the OpenPGP fingerprint and the APK signing certificate's SHA-256. Check the
fingerprint against pgpony.app, keys.openpgp.org or keys.pgpony.app rather than trusting the copy in the release
alone.
