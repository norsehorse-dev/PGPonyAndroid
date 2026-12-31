# PGPony 4.8.6

A patch release: two decrypt bugs that involve a security key, fixes for ML-DSA keys, linked apps and shared files,
stronger protection for new v6 keys, and subkey management for keys whose primary is on a security key, contributed
in #146. 4.8.6 carries versionCode 486 and installs in place over 4.8.5.

## Decrypt

A message encrypted to a security key and to a key pair on the phone opens with the key on the phone. Up to 4.8.5
the Decrypt tab looked for a paired security key among the recipients first, asked for its PIN and a tap, and took
the "Decrypt with" picker away, so the key on the phone could not be chosen at all. PGPony now looks for both. When
the phone holds a key for the message, that key is selected and nothing is asked of the security key. The security
key is still in the picker: choosing it switches to the PIN and tap, and the picker stays so the choice can be
changed back. A message to the security key alone behaves as before. The same order applies to files and to a
message shared into PGPony. A key pair imported with its subkeys on a card does not count as held on the phone.

A security key is offered for a message that also has a post-quantum recipient. A message to a key on a security
key and to an ML-KEM key (ML-KEM-768 or ML-KEM-1024) read as having no recipients PGPony could name, so the
security key was never offered, and choosing it by hand failed. This came with Bouncy Castle 1.87 in 4.8.5. The
classical recipients of such a message are now read, in the Decrypt tab, for mail apps, for shared messages and
for Password Store entries, and the security key opens it. When the phone holds the ML-KEM key, that key opens
the message, as above.

A passphrase-only file or message shared into PGPony asks for its passphrase. The share screen went to "choose
decryption key" instead, so such a file could only be opened from the Decrypt tab. It also opens with no key pair in
the keyring.

## Verify

Text pasted into the Decrypt tab with its detached signature block under it is verified (#148). This is how signed
canaries and statements are often published, and PGPony said it was a signature on its own. A paste does not keep
the file's line endings or the blank lines before the signature, so PGPony tries the forms the file could have had.
Any other difference in the text fails the check. A text file holding both parts works too.

A signed message copied from a web page that the browser read in the wrong text encoding verifies (#148). A page
served as UTF-8 and read as Shift_JIS or windows-1252 garbles characters such as a curly apostrophe, and the copied
text is then not what was signed. When the check fails over the text as pasted, PGPony repairs those characters and
checks again, for a clear-signed message and for text with its signature block under it. The repaired text is shown,
with a note saying it was repaired. The signature still has to match, so a changed letter fails as before.

## Linked apps

"Require fingerprint to sign" and "Require for Decryption" now apply to apps linked through the OpenPGP API, such as
mail apps. They were only asked for on PGPony's own screens. A security key keeps its PIN and tap.

A mail account on a second identity of an ML-DSA key gets that identity (#143). 4.8.5 fixed this for other keys, but
PGPony still found ML-DSA keys by their first identity only, for signing and for encrypting to them.

## Keys

A new v6 key with a passphrase is protected with AES-256 in OCB mode and Argon2id (#149), as a key already was after
a passphrase change. New v6 keys were still protected with CFB and an iterated and salted S2K. This covers v6
Ed25519 keys and the ML-KEM v6 keys built on them. v4 keys are unchanged. A v6 key made before 4.8.6 moves to the new
protection when its passphrase is changed.

An ML-DSA key with a passphrase can be unlocked in other apps after an export. PGPony bound the protection of its
primary to the wrong packet type (RFC 9580, section 5.5.3), so only PGPony on Android could open it, and other apps
reported a wrong passphrase. This covers ML-DSA-65 + Ed25519 and ML-DSA-87 + Ed448 keys. Keys already in PGPony keep
working. An ML-DSA key exported with a passphrase before 4.8.6 can't be unlocked in other apps: change its passphrase
in 4.8.6 and export it again, or generate a new key. Exporting it again without changing the passphrase does not
help. Backups made before the change have the same problem in other apps.

An ML-DSA key whose primary is kept offline imports as a key pair. Files with only the subkeys' secrets, as Sequoia
exports them, came in as a public key. A second file adds its subkey to the same key pair, and the edits that need
the primary are not offered.

Subkeys can be managed on a key whose primary is on a security key (#146, an outside contribution). A subkey can
be added to such a key when the phone holds no secret keys for it, each subkey shows whether its secret is on the
card or on the phone, and a subkey held on the phone can be removed.

Importing an SLH-DSA key says why it fails (#142): PGPony can't read SLH-DSA keys yet. The import screen said it
couldn't parse the key. Support for them is planned for a later release.

PGPony starts when its keyring database holds an algorithm or trust level name it doesn't know (#150, #151). Such a
row stopped the app at start, and it now reads as unknown. The reports came from rows written into the database by
hand; nothing in the app writes such a name.

## Verify this build

Whole-file SHA-256 (is this download the published file):

```
e7e7b974fd0924c71e4a3db04e5a8e67a7b11bf1204ce92e940d3a69ebd332c0
```

Content hash (for rebuilders; excludes signature, see docs/REPRODUCIBLE_BUILDS_PLAYBOOK.md):

```
674425ef21e12891133b17fedd86aaedd9f1a6c1b97ccafd1aa58609639f1a6c
```

The APK is signed with the NorseHorse release key
(A0CBC8F65AACE56F1C5B767753F9798E4919DE62); the detached signature is attached to
this release, along with the armored release key (NorseHorse-release-key.asc) and
PGPony-4.8.6-signing-keys.txt with the OpenPGP fingerprint and the APK signing certificate's SHA-256. Check the
fingerprint against pgpony.app, keys.openpgp.org or keys.pgpony.app rather than trusting the copy in the release
alone.
