# PGPony 4.9.0

4.9.0 carries versionCode 490 and installs in place over 4.8.6. These notes grow with each release candidate; RC1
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
