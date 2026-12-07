# PGPony Android 4.9.0

The next minor after 4.8.x. Opened Nov 16 2026 with one item; more get added as they come in. Items moved to 4.8.2 (Nov 26): certifying
your own key pair, the Ed25519 subkey fix on ML-DSA keys, and the LibrePGP switch. Version
numbers are set when the release is cut. PGPony iOS and PGPony Desktop pick this up for parity in their
own next releases.

## 1. Encrypt a whole folder

Request (Nov 2026, a tester on GrapheneOS): encrypt an entire directory. Sharing a folder into PGPony from a
file manager fails today with an "is a directory" error, because every entry point expects a single file.

OpenPGP encrypts one stream, so a folder is packed into an archive first and the archive is encrypted as one
file. GnuPG does the same with gpgtar, so the format should be one GnuPG users can open.

What it does:

- Encrypt tab: a "Folder" option next to the file picker (ACTION_OPEN_DOCUMENT_TREE). A folder shared in
  from another app goes to the same flow instead of the current error.
- The folder is packed as a tar archive and encrypted as `<folder>.tar.gpg` (or `.asc` when armored), with
  the literal data filename `<folder>.tar`. Recipients, signing, armor and the passphrase prompt work the
  same as for a single file.
- Streamed end to end: the tar writer feeds the existing streaming encrypt path directly, with no
  intermediate archive file, so memory stays flat for large folders (same rule as the batch and single-file
  paths).
- Decrypt: when the decrypted payload is a tar (literal filename ends in `.tar`, or the ustar magic at
  offset 257), offer "Extract to folder" (pick a destination with the tree picker) next to the usual
  "Save file", which keeps the .tar as is.
- Interop target: `gpg -d folder.tar.gpg | tar -x` and `gpgtar --decrypt folder.tar.gpg` both work on
  PGPony's output, and PGPony extracts a `gpgtar --encrypt` archive.

Security on extraction (treat every archive as hostile, including our own):

- Reject absolute paths, `..` segments, and anything that resolves outside the destination folder.
- Regular files and directories only. Skip symlinks, hard links, device and FIFO entries, with a count of
  what was skipped.
- Run names through LiteralFilename.sanitize. Never overwrite an existing file silently; number it like the
  batch does ("photo (1).jpg").
- Cap entry count and total extracted size against SecurityLimits, checked while streaming, not after.

Implementation notes:

- backup/UstarArchive.kt is the starting point but not enough as is: it builds the whole archive in memory,
  has no directory entries, and only takes names up to 100 bytes. Folder encryption needs a streaming
  writer and reader with directory entries and pax headers (or GNU long names) for long and non-ASCII
  paths. Keep it hand-rolled and dependency-free, as UstarArchive is, for the reproducible F-Droid build.
- Walking a SAF tree is slow on big folders. Collect the file list and total size first so the sheet can
  show progress, then stream.
- Check first whether the existing multi-file Bundle package format could carry a directory tree. Plain tar
  is still preferred because GnuPG can open it.

Testing:

- Round trip on nested folders with empty directories, long names, non-ASCII names and a multi-GB file.
- Interop both ways with gpg and gpgtar on desktop.
- Hostile archives: traversal, absolute paths, symlinks, oversized and over-count entries.

Strings: new UI text into every shipped language, planned as several agents split by language plus a
separate pass for missing keys.

## 2. Choosing the SSH authentication subkey (#124)

Moved to 4.8.4 (item 5).

## 3. Themes (#127)

Request (Nov 18 2026): import or customize app themes. Hiding bottom bar tabs, the other half of the request, moved
to 4.8.4 (item 6). Start from the existing light, dark and system choice; decide between a few built-in accent
palettes and an importable theme file (a small JSON of color tokens, validated, no code) before building. New
strings in every shipped language.

## 4. A gpg-agent bridge for Termux (#118)

Request (Nov 2026): let GnuPG in Termux (git commit -S, gpg --sign, --decrypt, pass) use PGPony's keys,
including keys on a card, through a gpg-agent compatible Assuan socket. Like SSH through OkcAgent, it is a small
Termux-side program that answers on the agent socket and forwards the private-key operations (PKSIGN, PKDECRYPT,
the key list) to PGPony over the OpenPGP API, which shows its own consent, passphrase and card prompts. gpg itself
keeps doing the OpenPGP packet work. Porting gpg-agent's own source doesn't fit, because gpg-agent expects to hold
the secret keys itself. Scope to settle first: which Assuan commands gpg 2.4 and 2.5 send for sign and decrypt,
how keygrips map to PGPony keys, and whether it lives in the OkcAgent fork or a new helper.

## 5. Choosing the signature hash

Moved to 4.8.4 (item 7).

## 6. Certifying with and certifying ML-DSA keys

Request (Nov 19 2026, by email). Both directions are off: KeyRepository.canBeCertified leaves out ML-DSA targets,
and certifierChoices leaves ML-DSA key pairs out of "Certify with" (the sheet says "ML-DSA keys can't certify yet"),
because Certify goes through Bouncy Castle, which can't load an ML-DSA primary.

- With an ML-DSA key: a certification (0x10 to 0x13) over the target's key and User ID, signed by PGPony's own
  ML-DSA signer, as signing and the 4.8.1 self-signature edits already do.
- Of an ML-DSA key: the hash covers the target's v6 key packet, built from the key's packets as the 4.8.1 edits
  do; a classical certifier signs it through Bouncy Castle, an ML-DSA certifier through PGPony's signer.
- Key Details lists and verifies these certifications, and trusted introducers (#115) count an ML-DSA certifier.
- Interop: GnuPG 2.5 verifies both directions. 4.8.2 item 5 loosened the same two gates for key pairs.

## 7. Exporting a key pair with only its subkeys' secrets

Moved to 4.8.5 (item 3).

## 8. Adding an existing key as a subkey of another primary

Request (Nov 22 2026, by email): gpg's addkey with "Existing key". Pick a key pair, or one of its subkeys, in the
keyring and bind it under the current primary: a new 0x18 binding by the target primary, with a 0x19 back-signature
from the borrowed key when it signs. Its Key Flags come from the use chosen (sign, encrypt, authenticate). The
source key stays as it is. v4 borrows into v4 and v6 into v6; a v4 key can't become a v6 subkey.

## 9. Large files with a security key (#132)

Single-file operations with a card stop at fixed sizes: encrypt and sign needs the file buffered at pick time (4
MiB, fileTooLargeForCard), and decrypt refuses a ciphertext over 32 MiB (CARD_BUFFER_LIMIT), reads the rest inside
the NFC operation, and buffers the decrypted packets under 128 MiB (CardDecryptService.readCapped). The card only
supplies a session key for decrypt and one signature for sign, so neither needs the file in memory:

- Decrypt: get the session key from the card for the PKESK, close the card operation, then stream the rest from
  the URI as a software key does.
- Encrypt and sign: stream and hash, and ask the card for the signature over the final hash, in a one-pass
  signature layout that puts the signature after the data.

Reported with the code references on GitHub (Nov 28 2026).

## 10. Pairing a card with an offline primary, and certificate lookup (PR #131)

Moved to 4.8.5 (item 2).

## 11. Looking up a sender's key from a mail app

Moved to 4.8.5 (item 4).

## 12. The NIST and brainpool post-quantum composites (experimental)

Request (6 December 2026, by email): the algorithms of draft-ietf-openpgp-nist-bp-comp, as experimental options. The
draft pairs ML-KEM with ECDH on NIST P-256 or P-384 or brainpoolP256r1 or brainpoolP384r1, and ML-DSA with ECDSA on
the same curves, as RFC 9980 pairs them with X25519, X448, Ed25519 and Ed448.

DECIDED (Kevin, 6 December 2026): 4.9.0, experimental.

Plan: read the draft's current version first for its algorithm IDs (provisional, not in the IANA registry yet), the
KEM combiner and the signature encoding, and pin the version in the code and the release notes. Generate, import,
encrypt, decrypt, sign and verify, behind the same experimental label as the other draft algorithms, with a warning
that keys made now may not open in a later version if the draft changes its IDs. Interop: whatever implements the
draft by then (GnuPG and Sequoia status to check when this starts). iOS follows once Android has it.

## 13. SSH authentication with ssh-mldsa87-p384 (experimental)

Request (6 December 2026, by email): OpenSSH's ML-DSA-87 + ECDSA P-384 key type (listed in ssh-keygen -t on
OpenBSD-current as mldsa87-p384), next to the experimental ssh-mldsa44-ed25519 keys from 4.8.0 (SshKeysScreen,
MlDsaEd25519Ssh). The reporter heard its wire name may not carry "@openssh.com"; 10.6 already did that for
mldsa44-ed25519 (MlDsaEd25519Ssh.kt).

DECIDED (Kevin, 6 December 2026): 4.9.0, experimental.

Plan: a second SSH-only key type beside mldsa44-ed25519: generate, export the OpenSSH public and private key, sign
for the agent. Take the wire name, the key and signature encodings and the hash from the OpenSSH source of the release
that ships it, not from the man page. Test against that OpenSSH (ssh-keygen -Y verify, and a login to a server
with it in authorized_keys). No OpenPGP form and no card support, as for mldsa44-ed25519.

