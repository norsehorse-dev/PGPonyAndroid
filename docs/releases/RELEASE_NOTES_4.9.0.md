# PGPony 4.9.0

4.9.0 carries versionCode 490 and installs in place over 4.8.6. These notes grow with each release candidate; RC2
carries what is below.

## Security keys

Files of any size decrypt with a security key (#132). PGPony refused a file over 32 MiB, and read a smaller one whole
while the key was held to the phone. The key is only needed to open the message: PGPony now reads the start of the
file, asks for the PIN and one short tap, and decrypts the rest after the key has gone, with a progress bar. A file
shared into PGPony works the same way. A large shared file for a security key was not recognised at all before.

Files of any size can be encrypted and signed with a security key (#132). The limit was 4 MiB. PGPony encrypts the
file first and asks for the PIN and a tap at the end, for the signature. A wrong PIN or a key taken away too early
asks again, without encrypting the file again.

The security key code was compared with OpenKeychain and HWSecurity, two GPL projects that do the same job, after a
reader asked where it came from. No code from either was found. docs/CARD_CODE_PROVENANCE.md says what was compared
and how. A new test checks that a security key's serial number never reaches signatures, messages, decrypt results or
errors.

## Sharing

Sharing a second file into PGPony while the share screen is still open starts fresh. Until the new file had been
read, the screen kept what it knew about the first one, so Decrypt could ask for a key for a file that only has a
passphrase.

## Keys and certificates

ML-DSA keys can certify other keys and be certified. An ML-DSA key pair shows up in Certify with, and an ML-DSA key can
be certified by any of your keys, one on a security key included. Key Details checks these certifications, and they
count for trusted introducers. Other programs need to know both v6 keys and ML-DSA to check them; GnuPG doesn't.

Add subkey can take a key you already have. Next to New key there is now Existing key, which lists the keys of your
other key pairs that fit. The key keeps its fingerprint, so what was encrypted to it still opens, and the key pair it
comes from doesn't change. A v4 key goes into a v4 key and a v6 key into a v6 one, and both secrets have to be on the
phone. An ML-DSA key takes Ed25519, X25519 and RSA keys this way. Adding an existing ML-KEM or ML-DSA key isn't
possible yet.

RSA 3072 can be generated, as a key pair and as a subkey. It is about as strong as Ed25519, and smaller and faster than
RSA 4096.

Withdrawing a certification you made on one of your own key pairs now lasts. It was written to the public copy only,
so the next edit of that key brought the certification back.

## Keys from GnuPG (#152)

GnuPG 2.5.25, out since 9 December 2026, also encrypts the Kyber half of a key that has a passphrase. PGPony imported
such a key without an error and then could not decrypt Kyber messages with it. It can now, and changing or removing the
passphrase covers that half too. A key that was imported before this update works as it is.

Keys exported with `--export-options mode1003` import, whatever their type. They stay in GnuPG's own format until their
passphrase is changed, and an export gives that format back, which other OpenPGP programs don't read.

A LibrePGP v5 key whose primary is offline or on a security key imports with its subkeys. It was refused before.
Subkeys that were exported one at a time and joined into one file end up on one key.

Kyber-1024 works with NIST P-521 and brainpoolP512r1. Generating these isn't offered. When a key has several Kyber
subkeys from GnuPG, all of them can be chosen for encryption, not only the first.

## Signature hash

Settings offers SHA-384, SHA3-256 and SHA3-512 next to SHA-256 and SHA-512 for signatures on text and files. ML-DSA keys
have their own row, with SHA3-256 and SHA3-512 (#145). The defaults have not changed. GnuPG and many mail apps can't
check a SHA-3 signature, so choose one only when the people who get your signatures use a program that can. A key on a
security key still signs with SHA-256.
