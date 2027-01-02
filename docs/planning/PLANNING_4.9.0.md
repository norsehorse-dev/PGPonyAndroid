# PGPony Android 4.9.0

The next minor after 4.8.x. Opened Nov 16 2026 with one item; more get added as they come in. Items moved to 4.8.2 (Nov 26): certifying
your own key pair, the Ed25519 subkey fix on ML-DSA keys, and the LibrePGP switch. Version
numbers are set when the release is cut. PGPony iOS and PGPony Desktop pick this up for parity in their
own next releases.

## Status (30 December 2026)

Checked against the code at aac3dbe and the 4.8.x release notes.

- Done: 2 (4.8.4), 7 (4.8.5, not for ML-DSA keys), 10 (4.8.5, PR #131), 11 (4.8.5).
- Published in RC1: 9, 17, 18. Written for RC2: 5, 6, 8, 15, 20.
- Partly done: 3 (hiding tabs shipped in 4.8.4, themes are open), 14 (4.8.6 only says why an SLH-DSA key doesn't import), 16 (linked apps follow the fingerprint
  settings since 4.8.6, the Keystore half is open).
- Open: 1, 4, 12, 13, 19.
- Left over from shipped items, not placed: backups and pairing don't carry the chosen signing and SSH subkeys (item
  2), and ML-DSA keys have no subkeys-only export (item 7).

## RC breakdown

DECIDED (30 December 2026). One RC at a time: the next one is started only when the one before is built, tested and
published.

- RC1, card code: 17, 9, 18. The hardware ID test goes in before the card paths change.
- RC2, certificates and signatures: 6, 8, 5, 15. Added 1 January 2027: 20.
- RC3, composite keys with NIST and brainpool curves: 12, 13. Both pair ML-DSA with ECDSA.
- RC4, SLH-DSA: 14.
- RC5, Keystore authentication: 16. After the key types, so one pass covers every path that opens a secret. It also
  settles whether the X25519 agreement for StegPony and the SSH agent follow the fingerprint settings (left open in
  4.8.6, item 5).
- RC6, folder encryption: 1.
- RC7, themes and UI: 3.
- RC8, languages: 19, and a check of every string added since RC1 in all the languages.
- Item 4 (the gpg-agent bridge) has its own track outside the RCs. 4.9.0 does not wait for it.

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

Added 18 December 2026: a user asked by email for a monochrome color scheme in both light and dark mode, as the
Cinny app has. Decided 18 December 2026: monochrome ships in 4.9.0 as one of the themes, and the user was told so.
Not decided: whether monochrome means no accent color at all or a grey accent, and how it shows state that the app
colors today (verified, expired, errors).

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

Follow-up request (a user's email, 9 December 2026): offer the whole SHA-2 family in the Signature hash setting, adding
SHA-224 and SHA-384 to SHA-256 and SHA-512.

DECIDED (9 December 2026): SHA-384 only, in 4.9.0.
- Add SHA-384 as a third choice in SignatureHashPref. It goes in as the requested hash to EcCurveOid.signatureHash
  like the other two, so P-521 and Ed448 are still raised to SHA-512, and ML-DSA-87 keeps SHA-512 (4.8.5 item 15).
- Leave SHA-224 out. Ed25519, the NIST and brainpool curves and the post-quantum composites all need a digest of 256
  bits or more, so it could only ever apply to RSA, where it is weaker than the default for no gain.
- The reply sent to the user says this (SHA-384 in a coming update, no SHA-224), with no version named.
- iOS and Desktop have no Signature hash setting yet; this is Android only until they do.

Second request (#145, 12 December 2026): SHA-3 for ML-DSA signatures.

DECIDED (12 December 2026): opt-in, in 4.9.0. The default stays SHA-2.
- SHA3-256 and SHA3-512 become choices in the Signature hash setting, applied to the post-quantum composites only.
  ML-DSA-87 + Ed448 takes SHA3-512 for either choice, since it keeps a 512-bit digest (4.8.5 item 15).
- Verifying needs nothing: `CompositeSigHash` and `SignaturePolicy` already take both.

DECIDED (30 December 2026):
- ML-DSA keys get their own row in Settings: Default, SHA3-256, SHA3-512.
- The other key types may sign with SHA-3 too, in the Signature hash row: SHA-256, SHA-384, SHA-512, SHA3-256,
  SHA3-512. A note about programs that can't check SHA-3 shows while one of them is chosen.

## 6. Certifying with and certifying ML-DSA keys

Request (Nov 19 2026, by email). Both directions are off: KeyRepository.canBeCertified leaves out ML-DSA targets,
and certifierChoices leaves ML-DSA key pairs out of "Certify with" (the sheet says "ML-DSA keys can't certify yet"),
because Certify goes through Bouncy Castle, which can't load an ML-DSA primary.

- With an ML-DSA key: a certification (0x10 to 0x13) over the target's key and User ID, signed by PGPony's own
  ML-DSA signer, as signing and the 4.8.1 self-signature edits already do.
- Of an ML-DSA key: the hash covers the target's v6 key packet, built from the key's packets as the 4.8.1 edits
  do; a classical certifier signs it through Bouncy Castle, an ML-DSA certifier through PGPony's signer.
- Key Details lists and verifies these certifications, and trusted introducers (#115) count an ML-DSA certifier.
- Interop: GnuPG has no v6 keys and no ML-DSA, so it can't check either direction. (This line said GnuPG 2.5 could.)
  4.8.2 item 5 loosened the same two gates for key pairs.

## 7. Exporting a key pair with only its subkeys' secrets

Moved to 4.8.5 (item 3).

## 8. Adding an existing key as a subkey of another primary

Request (Nov 22 2026, by email): gpg's addkey with "Existing key". Pick a key pair, or one of its subkeys, in the
keyring and bind it under the current primary: a new 0x18 binding by the target primary, with a 0x19 back-signature
from the borrowed key when it signs. Its Key Flags come from the use chosen (sign, encrypt, authenticate). The
source key stays as it is. v4 borrows into v4 and v6 into v6; a v4 key can't become a v6 subkey.

DECIDED (30 December 2026): classical and ML-DSA primaries can take an existing key. Both secrets have to be on the
phone.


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
draft (version 05) pairs ML-KEM-768 with ECDH on NIST P-384 or brainpoolP384r1 and ML-KEM-1024 with ECDH on NIST
P-521 or brainpoolP512r1, and ML-DSA-65 and ML-DSA-87 with ECDSA on the same curves in the same order, as RFC 9980
pairs them with X25519, X448, Ed25519 and Ed448. It has no P-256 or brainpoolP256r1 pairing (corrected 10 December
2026 after the requester pointed it out).

DECIDED (6 December 2026): 4.9.0, experimental.

Plan: read the draft's current version first for its algorithm IDs (provisional, not in the IANA registry yet), the
KEM combiner and the signature encoding, and pin the version in the code and the release notes. Generate, import,
encrypt, decrypt, sign and verify, behind the same experimental label as the other draft algorithms, with a warning
that keys made now may not open in a later version if the draft changes its IDs. Interop: whatever implements the
draft by then (GnuPG and Sequoia status to check when this starts). iOS follows once Android has it.

Update (30 December 2026): version 05 (24 September 2026) replaces the experimental IDs 100 to 107 with 37 to 44, for
v6 keys only, and has test vectors for all four pairs, detached signatures included. IANA's registry still lists 37 to
99 as unassigned, so the experimental label and the warning stay. Version 04 requires full validation of received EC
points.

## 13. SSH authentication with ssh-mldsa87-p384

Request (6 December 2026, by email): OpenSSH's ML-DSA-87 + ECDSA P-384 key type (listed in ssh-keygen -t on
OpenBSD-current as mldsa87-p384), next to the experimental ssh-mldsa44-ed25519 keys from 4.8.0 (SshKeysScreen,
MlDsaEd25519Ssh). The reporter heard its wire name may not carry "@openssh.com"; 10.6 already did that for
mldsa44-ed25519 (MlDsaEd25519Ssh.kt).

DECIDED (6 December 2026): 4.9.0, experimental. The label is dropped on 30 December 2026, below.

Plan: a second SSH-only key type beside mldsa44-ed25519: generate, export the OpenSSH public and private key, sign
for the agent. Take the wire name, the key and signature encodings and the hash from the OpenSSH source of the release
that ships it, not from the man page. Test against that OpenSSH (ssh-keygen -Y verify, and a login to a server
with it in authorized_keys). No OpenPGP form and no card support, as for mldsa44-ed25519.

Update (30 December 2026, by email from the same requester): OpenSSH 10.7, released 28 December 2026, ships the
type as ssh-mldsa87-p384 (and ssh-mldsa87-p384-cert), with no "@openssh.com", following
draft-ietf-sshm-composite-sigs-01, and puts it and ssh-mldsa44-ed25519 first in the default signature order. The
release notes do not call it experimental. The requester also sees the plain name in Termux's OpenSSH.

DECIDED (30 December 2026): ship ssh-mldsa87-p384 in 4.9.0 without the experimental label, and drop the label from
the ssh-mldsa44-ed25519 keys from 4.8.0 in the same release (SshKeysScreen and its strings in every language). Both
still follow a draft: if OpenSSH renames a type again, as 10.6 did for mldsa44-ed25519 with no alias, the old name
goes on being read on import (LEGACY_KEY_TYPE in MlDsaEd25519Ssh.kt is the pattern).


## 14. SLH-DSA signing keys (RFC 9980)

Request (8 December 2026, by email): standalone SLH-DSA, the third family in RFC 9980 beside composite ML-KEM and
composite ML-DSA. PGPony has neither the algorithm nor the packets today.

DECIDED (8 December 2026): planned. Release not fixed; listed here beside the other post-quantum work, and it
moves if 4.9.0 fills up.

Plan: read RFC 9980's SLH-DSA section first for the parameter sets it registers, their algorithm IDs, the key
versions and hashes it allows, and the signature packet layout, and take its test vectors as the first tests.
Generate, import, sign, verify and certify, as a primary and as a signing subkey. The signatures are large (several
kB to tens of kB) and signing is slow on a phone: measure both on a device before choosing which parameter sets the
key picker offers, and say so in the picker caption. No card support. Interop: check against a second
implementation before shipping (Sequoia and rPGP status to check when this starts). iOS and Desktop follow once
Android has it.


## 15. RSA-3072 in Generate Key Pair

Request (10 December 2026, by email): offer RSA-3072 when generating a key pair. Today RSA_3072 is an import label
only (4.4.1, #36), and the picker's Advanced group offers RSA 4096 and RSA 2048.

DECIDED (10 December 2026): 4.9.0. PGPony iOS 8.6.0 does the same (PGPony_8_6_0_Planning.md, item 1).

Plan:
- KeyAlgorithm: add RSA_3072 to generatableAdvanced between RSA_4096 and RSA_2048. Reword the 4.4.1 comment so
  only RSA_8192 stays import-only.
- PGPCryptoService: an RSA_3072 branch in generateKeyPair and in the composer's primary switch, both through
  buildRSAKeyRingGenerator with 3072 bits. The encryption subkey takes the primary's size, as for 2048 and 4096.
- Add Subkey: RSA 3072 sign, encrypt and authenticate types in ClassicalSubkeyGen with their strings, and
  SubkeyPick's size match (rsaBits and the primary rule) so a 3072 primary is offered 3072 subkeys. The default
  authentication subkey for an RSA_3072 primary becomes RSA_3072_AUTH (today it is RSA_4096_AUTH).
- Picker caption for RSA 3072 in KeygenAlgorithmPicker: the 128-bit security level, the same as Ed25519, smaller
  and faster than RSA 4096. New strings land in all locales, translator plus separate reviewer.
- CardAlgorithmAttributes labels a card's 3072-bit RSA slot RSA_2048 (anything under 4096). Label it RSA_3072.
  Moving an RSA-3072 key to a card is already allowed.
- Tests: generate RSA_3072 and check a 3072-bit modulus on the primary and the subkey, encrypt and decrypt, sign
  and verify, and the composer path. Interop: gpg --import and gpg --list-packets on the exported key. Time the
  generation on a device and check the progress state covers it.

## 16. Secret keys stored under a Keystore key that needs authentication (opt-in)

Request (19 December 2026, by email, from a FairEmail user): keys stored in PGPony should be encrypted at rest by
the Keystore so that their secret material cannot be opened without device authentication, and every signature,
in the app or through the OpenPGP API, should need that authentication. The API half (linked apps honoring
"Require fingerprint to sign" and "Require for Decryption") went into 4.8.6 RC2, item 5. The user keeps
passphrases on his keys today only to get an unlock step for API signing, with the passphrase in a password
manager, and would rather drop that.

Today (`SecureKeyStore`, 4.5.3, #57): each key's blobs are under a per-key data key, wrapped by a hardware
Keystore key with no user-authentication requirement, plus a second wrap under the key's own passphrase when it
has one. No authentication requirement was chosen on purpose: an authentication-bound Keystore key is
invalidated when the lock screen is removed and, for biometric-only keys, when a fingerprint is enrolled, and a
key with no passphrase would then be lost for good.

DECIDED (19 December 2026): 4.9.0, opt-in. Not decided yet:

- Per key or one global switch. Per key fits the existing per-key data key: an opted-in key gets a third wrap under
  an authentication-bound Keystore key and loses the plain hardware wrap.
- Require a passphrase on a key before it can opt in, so the passphrase wrap is the recovery when the
  authentication-bound key is invalidated. Without one, the opt-in has to warn that losing the lock screen or
  re-enrolling fingerprints loses the key.
- Per use (a CryptoObject on each prompt, timeout 0) or a short validity window
  (`setUserAuthenticationParameters`, BIOMETRIC_STRONG or DEVICE_CREDENTIAL). Per use is what was asked for; a
  window lets the OpenPGP API's request and retry go through on one prompt, as the 4.8.6 grant does.
- The public blob is sealed under the same data key today and is read with no user present (key list, encrypt to
  self, the API's key lookups). It has to move out from under the authentication-bound wrap.
- Every path that opens a secret with no screen in front: the API service, the SSH agent, the X25519 agreement for
  StegPony, background re-validation. Each needs the PendingIntent prompt the API already uses, or refuses.
- Backups and export keep working through the passphrase.

## 17. Where the security key code came from, and hardware IDs (Hacker News, 16 December 2026)

From a review in the Hacker News thread on pgpony.app (item 50872453). The commenter read the Kotlin source and
found the crypto a thin layer over Bouncy Castle, which they were fine with, and the security key code "mostly"
fine, but suggested the smart card layer may have been derived by an LLM from HWSecurity's GPL release, going by
names such as `CommandApdu`. They weren't sure it matters. It does here: PGPony Android is Apache-2.0, and code
taken from a GPL project (HWSecurity, or OpenKeychain's securitytoken package, which is GPLv3) can't sit in it.

- Compare `crypto/card/` (29 files, 5,873 lines; `CommandApdu.kt` and `Ccid.kt` first appear in the initial open
  source commit 77afcb6, 19 June 2026) against the HWSecurity SDK and OpenKeychain's securitytoken code. Names alone
  prove nothing: command APDU, response APDU and CCID are the ISO 7816-4 and USB CCID terms, and javax.smartcardio
  has `CommandAPDU` too. Compare structure, method bodies, constants tables and comments.
- If nothing matches, write the result down (a short provenance note in the repo, saying which code was compared
  and how) so it can be pointed to when this comes up again. If something does match, rewrite that part from the
  OpenPGP card spec and the CCID spec before 4.9.0 ships.
- The same commenter raised a poorly written card layer leaking hardware IDs into messages, and said they did not
  see that here. Make it a checked item, not an assumption: nothing from the card (AID serial, manufacturer,
  card fingerprints) may reach signatures, encrypted output, OpenPGP API results or logs. A first read of
  `CardPGPContentSigner.kt`, `CardSigningService.kt`, `CardSigningFormat.kt`, `CardPrimarySigner.kt` and the
  provider found no serial or AID in the signing path, and `cardManufacturer` is only a label in
  `ProviderCardOpActivity`. Add a test that signs and decrypts with a mock card and checks the card's serial bytes
  appear nowhere in the output.

Other comments in that thread, no work item from them: one commenter argues phone encryption can't be secure for
high-interest use and only a separate device with its own keyboard and display can (security keys cover part of
this today); one reads the website as LLM-made and passes on the app for that reason; one asks for the iOS app to be
as open as Android (iOS 8.6.0 plan, item 5).

## 18. A shared passphrase-only file still asks for a key (carried from 4.8.6)

From the end of PLANNING_4.8.6.md: a user says that sharing a file protected only by a passphrase still asks for a key.
Not reproduced, and the installed version is not known; on 4.8.6 RC1 and older it is the behaviour RC2 fixed. No answer
yet.

Read in the code on 30 December 2026:

- The question left open in 4.8.6, whether Decrypt can be tapped before the file has been read: on a first share it
  can't. The keys and the passphrase check land in one step, and Decrypt is greyed out until then.
- On a second share into a share screen that is still open it can. `onNewIntent` kept the keys, the card match and the
  passphrase flag of the previous share until the new content had been read, so Decrypt in that gap went to the key
  picker for a passphrase-only file. That is a bug of its own. Whether it is what the user saw is not known.

DECIDED (30 December 2026): RC1 fixes the second-share case. The item stays open until the user answers or the RC is
confirmed. Ask for the version again with the RC link.

## 19. Three more languages

DECIDED (30 December 2026): Italian, Czech and Traditional Chinese, in RC8, when every string of the release is final.
That makes 15 languages besides English.

- Traditional Chinese is a translation of its own, not a conversion of the Simplified one: the terms differ. Its
  resource directory is `values-b+zh+Hant`, and the picker names both.
- One translator and a separate reviewer per language, then a pass for missing keys and format arguments.
- F-Droid and Play listing texts in the three languages: not decided.

## 20. LibrePGP v5 secret keys with an offline primary (#152, RC2)

DECIDED (1 January 2027): RC2. Written, see the RC2 section.

The request asks for LibrePGP v5 private keys, saying only v5 public keys work. It names no version, key type or error.
Import has read them since 4.8.3 (Kyber subkeys from GnuPG 2.5), with the ky768_cv25519 fix in 4.8.5 and Curve 448
encryption, decryption and signatures in 4.7.3.

Checked 1 January 2027 with the Android engine as PGPony Desktop 4.0.1 builds it (v4.8.6-rc4), against GnuPG 2.4.4 and a
v5 Ed448 + X448 key under a passphrase:

- `gpg --export-secret-keys`: imports as a key pair, decrypts and verifies a gpg message, refuses a wrong passphrase,
  changes its passphrase, and gpg imports the result. gpg accepts PGPony's detached signature.
- `gpg --export-secret-subkeys`: the import fails with "public key ring doesn't start with public key tag: tag 0x5".

Cause of the second: gpg writes the offline primary as a GNU S2K stub (mode 1, "gnu-dummy") and nothing after it. On a v5
key Bouncy Castle 1.87 still reads the four-octet secret length, reaches the end of the packet and throws EOFException.
PGPCryptoService.importArmoredKey drops that exception and reports the public-key attempt's error. The same export of a v4
key parses. With four zero octets added after the stub, the same file imports with an offline primary and decrypts.

To do: add the four octets at the import boundary and take them out on export, in LibrePGPV5Interop.toBcFormat and
toLibrePGPFormat, where the Kyber subkeys are handled. Tests with a gpg export of this kind, and an export back into gpg.

Not checked: a v5 key with its primary on a card (GNU mode 2), a Kyber subkey in such an export (no GnuPG 2.5 was at
hand), and whether `CertificateBindings.needsStub`, which covers v4 and v6, should cover v5 too. PGPony for iOS was not
checked. Desktop has the same code and needs the fix at its next sync.

Asked on the issue: the PGPony version, the key's algorithms, how it was exported and the error shown.

### Update (1 January 2027, after the reply)

The reporter is on 4.8.6. The key is a v5 Ed448 primary with v5 Ed448, v4 P-521 and v4 brainpoolP512r1 subkeys for signing
and authentication, and three Kyber-1024 subkeys: X448, NIST P-521 and brainpoolP512r1. A script exports the primary and
then each subkey alone with `--export-options mode1003,backup`, and joins the pieces into one armor block. A second block
holds an all-P-521 and brainpoolP512r1 v4 key exported the same way.

Repeated with GnuPG 2.5.25 (libgcrypt 1.12.5), neutral test keys and the same engine. Five separate problems:

1. mode1003 writes every secret key as gpg-agent's S-expression behind the GNU S2K mode 3. GnuCompositeSecret reads that
   for algorithm 8 only. A v5 key is refused with the "tag 0x5" error. A v4 P-521 key imports and then does not unlock
   ("Exception constructing key", shown as a wrong passphrase).
2. The offline-primary stub above, which every joined subkey piece starts with. Without mode1003 the joined file imports
   as the primary alone.
3. GnuPG 2.5.25 (9 December 2026, its T8599) also protects the ML-KEM half of a composite. This is every export of a
   Kyber key under a passphrase, not only this one: it imports without an error, and decrypting fails with "unsupported
   gpg key: the ML-KEM part is protected". The protection is the one the ECC half has (openpgp-s2k3-ocb-aes, own salt and
   nonce, the kyber list without its protected element as associated data). Opened that way by hand with the key's
   passphrase: the 3168-octet expanded key and the 64-octet seed are both inside.
4. CompositeSuite has no Kyber-1024 with P-521 or brainpoolP512r1. gpg encrypts to the newest such subkey by default,
   brainpoolP512r1 on this key, so fixing the import alone would not open those messages.
5. The joined file repeats the primary once per subkey. Not checked: whether the import adds each piece's subkey to the
   key from the piece before it.

DECIDED (1 January 2027): 1, 2, 3 and 4 in RC2. Written, see the RC2 section.

Suggested:
- 3 first, since it reaches the most people. Passphrase change, removal and the export under a passphrase must cover the
  ML-KEM half too; reprotectBody keeps it octet for octet today.
- For 1, turning the S-expression into ordinary OpenPGP secret key material needs the passphrase, which import doesn't ask
  for. Keeping it as gpg wrote it and unlocking it on use matches the Kyber subkeys, but then every place that unlocks a
  classical key has to know the format.
- A GnuPG 2.5.25 fixture with a neutral user ID for each case. The reporter's key stays out of the repository.

Seen on the way, not explained: this GnuPG build skipped the P-521 and brainpoolP512r1 Kyber subkeys in a whole-key export
("Cannot allocate memory") and wrote them when each was exported alone.

PGPony for iOS was not checked. Desktop 4.0.1 has problems 1 to 4, since the tests above ran on its build.

# RC1 (30 December 2026)

Written, item by item. Both unit test suites pass, and the device checks at the end of this section passed on 30 December
2026, with one left out: gpg opening a file that PGPony signed with a security key at the end. PGPony decrypts those files
and shows the signature. The RC1 notes ask testers for the gpg check.

## Item 17

- `docs/CARD_CODE_PROVENANCE.md`: the comparison with OpenKeychain and HWSecurity. No code from either was found, so
  nothing is rewritten.
- `CardHardwareIdTest` on `FakeCard` (new, a card in software with a known serial). Nothing leaked.
- DECIDED (30 December 2026): the card's serial stays in the gpg stub a private key export carries after Move to
  Security Key, and the provenance note documents it.

## Item 9 (#132)

- Decrypt: `CardDecryptService.openOnCard` reads the head of the message and has the card recover the session key;
  `finish` streams the body to a private file with the card gone, then checks integrity. `decryptBytes` uses the same
  first half. `CardOpenedFile` (new, `ui/util/`) ties both to a URI. Above 4 MiB the Decrypt tab and the share sheet use
  it; smaller files stay in memory as before. `CARD_BUFFER_LIMIT` is gone.
- The share sheet recognises a large file for a security key from its first 64 KiB. It read only files held in memory,
  so a large one was never offered to the card.
- Encrypt and sign: `encryptStream` takes `cardSignLater`, which is asked for the signature once the whole file is
  hashed. Above 4 MiB the Encrypt tab encrypts first, then asks for the PIN and a tap. A wrong PIN or a lost tag asks
  again without encrypting again; Cancel ends it. Another card than the selected key's is refused.
- `streamDecryptToFile`'s ending moved to `publishStreamedDecrypt`, shared by both kinds of key.
- The string `encdec_error_file_too_large_for_card` is removed in every language. No new strings.
- Tests: `CardLargeFileTest`, with a 40 MiB file.
- Not covered: mail apps keep their limit for a security key (`err_attachment_too_large_process_hardware_key`), and a
  Bundle signed with a card still runs whole inside the card operation.
- Seen on the way, not changed: a file of 4 MiB or less decrypted with a card from the share sheet is shown as text,
  whatever it is.

## Item 18

- `ShareTargetViewModel.initialize(newShare = true)` from `onNewIntent` starts from an empty state and cancels the read
  of the share before it.

## Device checks for RC1

- Decrypt tab, a file over 32 MiB for a security key, over NFC and USB: PIN, a short tap, the card can leave, the
  progress bar runs, the file opens and its signature is shown. The same file from the share sheet.
- Encrypt a file over 4 MiB and sign it with a security key: progress first, then PIN and tap. Once with a wrong PIN
  first, once with the card taken away too early, once with Cancel. `gpg --decrypt` opens the result and reports a good
  signature.
- A file under 4 MiB, both directions, and a text message: as in 4.8.6.
- Share a file for one of your keys, leave the share screen open, share a passphrase-only file into it: Decrypt asks for
  the passphrase.

# RC2 (1 January 2027)

Written, item by item. Both unit test suites pass. The device checks were split on 1 January 2027: the ones that rewrite
a stored secret key were done before the RC, and the rest are left to the testers.

## Item 15

- RSA 3072 in the Advanced group of Generate Key Pair, in the composer and in Add subkey (sign, encrypt,
  authenticate). An RSA 3072 primary gets subkeys of its own size. A security key's 3072-bit slot is labelled RSA 3072.
- GnuPG 2.4.4 imports the key and accepts its signatures.

## Item 5

- `SignatureHashPref` holds the choice for ML-DSA keys apart from the other one. ML-DSA-87 takes SHA3-512 for either
  SHA-3 choice. A curve too long for SHA3-256 (P-384 and up, Ed448) takes SHA3-512, and a v5 key keeps SHA-2.
- The choice covers signatures on text and files. Key signatures keep the hashes they had.
- Keys on a security key sign with SHA-256 as before.
- GnuPG 2.4.4 accepts SHA-256, SHA-384 and SHA-512, and answers "Invalid digest algorithm" to SHA-3. Which other RFC
  9980 implementations check a SHA-3 signature was not tested.

## Item 6

- `CertificationService.certifyComposite` and `revokeComposite` sign with an ML-DSA primary. An ML-DSA certificate is
  read through `BcPqcCompat.certificateRing`, so every certifier can certify one, a security key included.
- `verifyCertification` checks both kinds, for Key Details and for trusted introducers.
- Certifications on an ML-DSA key are added to the stored octets as they are, without a round trip through Bouncy
  Castle.
- Bouncy Castle 1.87's own ML-DSA verifier accepts the certifications. No other program was used.
- Fixed on the way: withdrawing a certification on one of your own key pairs changed the public copy only. The next edit
  rebuilt that copy from the secret ring, which still held the certification without its withdrawal.

## Item 8

- `ExistingSubkey` (new) and the choice New key / Existing key in the Add subkey sheet. Existing key shows only when
  one of your other key pairs has a key that fits.
- The key keeps its fingerprint. The expiry picked in the sheet goes into the new binding.
- An ML-DSA primary takes Ed25519, X25519 and RSA keys. ML-DSA and ML-KEM keys can't be added this way yet, and a
  primary on a security key isn't offered the choice.
- GnuPG 2.4.4 imports a key with added keys, reports the same fingerprints and accepts a signature by one of them.

## Item 20 (#152)

Checked both ways with GnuPG 2.5.25 and libgcrypt 1.12.5. The fixtures in `app/src/test/resources/gnupg2525/` are
neutral keys made for the test, one of them in the layout of the reporter's.

- `GnuSexp` (new) holds the S-expression and protection code that was in `GnuCompositeSecret`.
- Problem 3: both halves of a Kyber key are opened, and a passphrase change or removal moves both. A half that gpg left
  in the clear stays in the clear when a passphrase is set, since GnuPG before 2.5.25 can't read a protected one. So a
  key whose passphrase was removed and set again in PGPony has its Kyber half in the clear.
- Problem 1: `GnuAgentSecret` (new). An unprotected mode1003 key becomes an ordinary one at import. A protected one is
  stored as gpg wrote it and opened by the decryptor of `SecretKeyUnlock`, which every unlock uses, so no other place
  has to know the format. A passphrase change makes an ordinary key of it. An export before that returns gpg's format.
  gpg-agent's older CBC protection (openpgp-s2k3-sha1-aes-cbc) is refused at import, with the reason.
- Problem 2: gpg 2.5.25 does write the four-octet count after a v5 stub. Bouncy Castle adds two to it for S2K usage 255
  and runs past the end. The two octets are added at import and taken out on export. The same for a v5 primary on a
  card, checked with a packet built in the test, not with a real card.
- Problem 4: `LIBREPGP_1024_P521` and `LIBREPGP_1024_BP512`. gpg's messages open, and gpg opens PGPony's. gpg also pairs
  Kyber with NIST P-256 and P-384; those two are still not supported.
- Problem 5: the joined file imports as one key. The test runs the merge steps of `KeyRepository`, not the repository
  itself.
- Found on the way: the Encrypt to choice listed only the first LibrePGP Kyber subkey, and another one asked for was
  ignored. All of them are listed. The automatic pick is still the first one, while gpg picks the newest.
- PGPony for iOS was not checked. Desktop needs all of this at its next sync.

## Device checks for RC2

Passed on 1 January 2027, on a debug build on a phone:

- Over RC1: keys and settings are as they were.
- An Ed25519 key added to another Ed25519 key for signing, once with a wrong passphrase for it. The other key pair is
  unchanged.
- An Ed25519 key certified by an ML-DSA-65 key, the certification withdrawn, the expiry changed: it stays withdrawn.
- `layout.join.asc` (#152) imports as one key with six subkeys and decrypts with its P-521 and brainpoolP512r1 subkeys,
  P-521 again after a passphrase change.

Passed on the release build, on an emulator: `layout.join.asc` imports and decrypts, and an ML-DSA-65 key signs and
verifies. The RC1 checks were also run on a debug build.

Left to the testers:

- RSA 3072: sign, decrypt, and how long generating it takes.
- The Signature hash rows on a narrow screen, and a signature with each choice.
- Certifying an ML-DSA key, with a classical key and with a security key.
- Adding an existing key for encryption, and to an ML-DSA key.
- A Kyber key from GnuPG 2.5.25 made by someone else, mode1003 exports included.
