# PGPony Android 4.8.6

A patch release for two decrypt bugs that involve a security key, both from reports on 15 and 16 December 2026.
PR #146 goes in with them, and the release has RCs (both decided 16 December 2026). versionCode 486,
versionName 4.8.6.

## 1. A message to a security key and to a key on the phone always goes to the security key (a user's email, 16 December 2026)

Report (4.8.4, Android 17, with two screen recordings): a text encrypted to several recipients, one of them a key
on a hardware security key and another a key pair held on the phone. The Decrypt tab asks for the security key
and the "Decrypt with" picker is gone, so the key on the phone cannot be chosen. OpenKeychain opens the same
message on the same phone with the phone-held key. Told the reporter it is fixed in 4.8.6.

Cause, read in the code at v4.8.5: `EncryptDecryptViewModel.detectCardRecipientBlocking` looks for a paired card
key among the recipients first, and only looks for a software key when there is none:

    cardMatch = cardEntities.firstOrNull { ... }
    if (cardMatch == null) { softwareMatchFp = softwareCandidates.firstOrNull { ... } }

`detectCardRecipient` then sets `isCardMessage = match != null`, and the Decrypt screen (`Screens.kt`) draws the
card PIN block in place of the picker whenever `isCardMessage` is set. The file detectors (the two other places
that set `isCardMessage = match != null`) follow the same order.

Fix:

- Look for both. When the phone holds a secret key for a recipient, that key is selected and the screen stays in
  the normal mode with the picker shown. The card is used by default only when no phone-held key matches.
- When both match, the picker lists the card key too (its "Hardware Keys" group already exists), and choosing it
  switches to the PIN block. Choosing a phone key switches back.
- Same order in the text, byte and streaming file detectors, and in batch decrypt and the share decrypt if they
  route by `isCardMessage`.
- A key pair whose subkeys are on a card (sec + ssb>) counts as a card key for this, since its decryption
  subkey is not on the phone.

Test: unit tests on the detector for card only, phone only, both (phone wins, card still offered), and a hidden
recipient with a paired card. Device: a message to a YubiKey key and a phone key opens with the phone key with
no card prompt; picking the card key in the picker asks for the PIN and the tap and opens it too; a message to
the card key alone behaves as in 4.8.5.

## 2. A security key and a post-quantum recipient in the same message (from a PGPony Desktop report, 15 December 2026)

Found on Desktop 3.1.1, in code vendored from here: a message with a PKESK for an ML-KEM key (algorithm 35 or 36)
beside one for an RSA key on a card never reaches the card. The Desktop side is planned in its own 4.0.0 plan
(section 8.9). The shared part lives in this repo:

- `CardDecryptService.findEncryptedData` runs the recipient list through `BcPqcCompat.refuseCompositePkesk`,
  which throws for any algorithm 35 or 36 PKESK. The software path avoids this because `PGPCryptoService` runs
  `CompositePkeskStripper.strip` before Bouncy Castle reads the message. The card path does not.
- `PassDecryptCoordinator.messageRecipientKeyIds` has the same guard.

Read again on 16 December 2026: the Decrypt tab's detector is guarded too. `inspectEncryptedMessage` and
`recipientKeyIDs` both go through `PGPCryptoService.findEncryptedData`, which refuses the same way, so a mixed
message came back with no recipients at all. The Decrypt tab stayed in the normal mode, the share sheet and the
OpenPGP API never looked for a card, and a card picked by hand failed inside `CardDecryptService`.

Fix as written: Bouncy Castle 1.87 parses these packets, so the paths that only read who a message is for, and
the card decrypt, read the list as it comes and leave the composite PKESK out (`BcPqcCompat.classicalSessionKeys`).
Decrypting on the phone keeps `refuseCompositePkesk` and the stripper. A message to composite recipients only still
reads as naming nobody, as in 4.8.5, password or not. Desktop takes it with its next vendor sync.

Because the classical recipients are now seen, item 1's "is a key on the phone a recipient" also has to see an
ML-KEM recipient held on the phone, or a message to a card key and to the user's own ML-DSA key would newly go to
the card. `CompositeDecryptor.addressedRawRings` answers that from the message's own packets (the text, the file
bytes, or the first 64 KiB of a large file), as the OpenPGP API's decrypt has done since 4.8.3.

Test: a message to an RSA card key and an ML-KEM key (35 and 36), v6 and v3 PKESK, text and file, with the
post-quantum secret absent and present. Absent: the card is offered and decrypts. Present: per item 1, the
phone-held key opens it. Also a pass entry encrypted to both.

## 3. PR #146, subkey management on card-primary keys

An outside contributor's PR (3 commits, 10 files, tests included): add a subkey to a card-primary key that has no
secret ring on the phone, a per-subkey "On card" badge and secret location, and Remove for phone-held subkeys
under a card primary. Decided 16 December 2026: it goes into 4.8.6. Merged on GitHub so the contributor keeps
authorship, as with PR #131 in 4.8.5; any strings it adds get the other locales after the merge. Its comments are
stamped 4.8.5, which was already tagged, so they move to 4.8.6. Review notes to settle before or right after the
merge, from reading the diff only (not built):

- A key pair imported with `ssb>` stubs but not linked to a card used to offer Remove on those subkeys. With the
  PR the UI hides it and `removeSubkeyEdit` refuses any 1002 stub. Decide whether that is wanted, or scope the
  refusal to `isCardBacked`.
- `locationFor` no longer treats an empty set of slot fingerprints as "all on card". Check one existing linked
  key on a device.
- The card-stub refusal is only in the Bouncy Castle removal branch.
- `addSubkeyWith` is not exercised against a stub ring that leaves out a public subkey, the case the PR targets.

## 4. An ML-DSA key with its primary kept offline imports as a public key (a user's email, 19 December 2026)

The key was made with sq 1.5.1 (sequoia-openpgp 2.5.1): an ML-DSA-87+Ed448 primary, an ML-DSA-87+Ed448 signing
subkey and an ML-KEM-1024+X448 encryption subkey. The primary is kept offline and only the subkeys were exported
to the laptop, one secret subkey per file. Importing either file into PGPony gives a public key with three public
keys and no secret. Keys made in PGPony are fine.

Cause, read in the code: `sq key subkey export --key` writes the whole certificate with the primary as a public
packet and only the chosen subkey as a secret packet. The composite path (`CompositeKeyFacade`, which Bouncy Castle
cannot replace for algorithms 30 and 31) counted a key as holding secrets only when it had a secret primary packet
(`hasSecret` looked for tag 5), so the import stored the key as public. `CertificateBindings.stubStrippedPrimary`
already covers this shape for keys Bouncy Castle reads; the composite path never had an equivalent.

Decided 19 December 2026: fixed in RC2. Written:

- `CompositeKeyFacade.hasSecret` counts secret subkeys; `hasSecretPrimary` says whether the primary's secret is
  here. `isProtected` reads the subkeys when the primary is offline, so unlocking asks for their passphrase.
- An offline primary written as a GNU stub is stored as its public packet (`offlinePrimaryAsPublic`), the form sq
  writes, so a stub is never read as a locked primary.
- `parse` signs with the signing subkey whenever the primary's secret is not here, even if the primary's
  self-signature allows signing.
- The import preview and Key Details show the key as a key pair with an offline primary, so the edits that need
  the primary are not offered; those edits also refuse with the offline primary message.
- A second subkey file imported onto the key pair adds its secret (`mergeSecrets`), after the same proof as an
  upgrade to a key pair.
- `SecretKeyCheck` proves a subkeys-only key against the held certificate with the subkeys (sign and verify for
  ML-DSA, encapsulate and open for ML-KEM), and checks an export passphrase against them.
- The v4 interop key paths keep the old test (`hasSecretPrimaryPacket`); they are not part of this item.
- Tests: `CompositeOfflinePrimaryTest`, on the sq fixtures rewritten into sq's subkeys-only export and the stub
  form.

## 5. Linked apps sign and decrypt without the fingerprint the settings ask for (the same user, 19 December 2026)

The user signs mail in FairEmail with PGPony as the OpenPGP provider. In PGPony itself, signing asks for a
fingerprint; through FairEmail, signed mail goes out with no authentication once the app is linked. To get an
unlock step he put a passphrase on his keys and keeps it in a password manager.

Read in the code: "Require fingerprint to sign" (`biometric_sign`) and "Require for Decryption"
(`biometric_decrypt`) are only read by PGPony's own screens (`ui/encrypt/Screens.kt`). `PGPonyOpenPgpService` reads
neither, so every linked app signs and decrypts without the prompt. The Keystore half of the request (secrets
that cannot be opened at all without authentication) is 4.9.0, item 16.

Decided 19 December 2026: fixed in RC2. Written:

- A sign request whose signing key is on the phone (Bouncy Castle or ML-DSA) and a decrypt request that a key on
  the phone is about to open (the hidden-recipient trial included) return USER_INTERACTION_REQUIRED with a
  PendingIntent to the new `ProviderBiometricActivity`, as the passphrase prompt does, when the setting is on and
  the device can authenticate. A security key keeps its PIN and tap. A device with no fingerprint or screen lock is
  not blocked, as on PGPony's own screens.
- A successful prompt grants that app that operation for 30 seconds (`ProviderBiometricGrant`, in the
  `:remote_api` process, memory only). That covers the client's retry, a passphrase or key picker round trip after
  it, and a metadata call followed by a decrypt for one message. The next send or message after that asks again.
- The prompt reuses the in-app sign and decrypt prompt strings, so nothing new to translate.
- Tests: `ProviderBiometricGrantTest`. The prompt itself needs a device.

Not covered, open: the X25519 agreement StegPony uses (`ProviderX25519Activity` says the provider's decrypt has no
biometric step, so neither does it) and the SSH agent. Whether either should follow "Require for Decryption" is
not decided.

## 6. A passphrase-protected ML-DSA key opens only in PGPony Android (25 December 2026, RC3)

Found by exporting an ML-DSA-65 v6 key with a passphrase from Android and importing it into PGPony iOS, which reports a
wrong passphrase. The passphrase is right.

Cause, read in the code: the secret of a v6 composite ML-DSA primary (algorithms 30 and 31) is protected with AEAD, and
RFC 9580 section 5.5.3 puts the packet's own type in the HKDF info and in the OCB associated data: 0xC5 for a
Secret-Key packet (tag 5), 0xC7 for a Secret-Subkey packet (tag 7). `CompositeSecretProtection.protect` wraps the
material as a subkey for Bouncy Castle and hands the subkey's packet to the encryptor, so a primary gets 0xC7 in both
places. Its header says PGPony is the only reader of that secret; that stopped being true when these keys could be
exported. Readers that follow the RFC refuse the key. Android opens it, because `unlock` tries tag 7, then tag 5.

Decided 25 December 2026: RC3, this fix only.

- `CompositeSecretProtection.protect` takes the tag of the packet the secret goes into. `CompositeKeyFacade.reprotect`
  passes 5 for the primary and 7 for subkeys. Every path that protects a composite primary goes through it: key
  generation, a passphrase change, an export or backup with a passphrase, and the edits that re-protect the key.
- `unlock` keeps its order, 7 then 5, so keys already on phones open as before.
- Changing the passphrase re-protects with tag 5, which repairs an existing key. An export of a key that already has a
  passphrase is the stored bytes, so exporting again without that change does not repair it.
- `CompositePrimaryKeyGen.generate` has no callers. It is removed.
- Release notes and changelog: keys exported before RC3 can't be unlocked in other apps; change the passphrase, then
  export again, or generate a new key.
- Tests: the primary opens with 0xC5 in the info and the associated data and with nothing else; a key protected by RC2
  (tag 7) still opens; changing the passphrase on it gives a tag 5 key; subkeys stay on tag 7.

PGPony Desktop vendors this code, so Desktop 4.0.0 needs the same change before it is released. Desktop 4.0.0 is synced
to v4.8.5, and Desktop 3.1.1, the current release, has the old code too. Noted in the Desktop 4.0.0 plan, 8.12.

## Questions

- Q1. Does PR #146 go into 4.8.6, or wait for 4.9.0? Answered 16 December 2026: 4.8.6.
- Q2. RCs for 4.8.6, or straight to the tag? Answered 16 December 2026: RCs. One at a time, each a signed
  v4.8.6-rcN tag and a GitHub pre-release, as since 4.7.2. The item 1 reporter and the PR #146 contributor get
  the RC that carries their item.
- Q3. Which items go in RC1? Answered 16 December 2026: all of it. RC1 carries items 1 and 2 and PR #146.
- Q4. Where does item 4 go? Answered 19 December 2026: RC2, with the share sheet fix for passphrase-only files.
- Q5. Where does item 5 go? Answered 19 December 2026: RC2. The Keystore half is 4.9.0, item 16, opt-in.

## Device checks before the tag

- Item 1's three messages (card only, phone only, both) in the Decrypt tab, as text and as a file.
- Item 2's message once reproduced.
- A mail app decrypt through the provider for a message to a card key and a phone key.
- Item 4: an sq subkeys-only export of an ML-DSA-87 key (signing subkey alone, then the encryption subkey file on
  top) imports as a key pair with an offline primary, signs and decrypts.
- Item 5: with "Require fingerprint to sign" on, a signed FairEmail message asks for the fingerprint once and
  sends; cancelling the prompt keeps the draft. With "Require for Decryption" on, opening an encrypted message in
  FairEmail asks once. Both settings off: no prompt, as before. A security key still asks for its PIN and tap only.
- Item 6 (RC3): generate an ML-DSA-65 v6 key with a passphrase, export it, and import it into PGPony iOS 8.5.0 from the
  App Store. That build has no fallback, so it opens only a correctly protected key.
  Changed 25 December 2026: iOS 8.5.1 build 2 opens the old form too, so an import there proves nothing about RC3.
  Unless the iPhone has a build without that change, the exported file itself is checked instead: its primary has to
  open with 0xC5 and not with 0xC7.

## Status of this document

16 December 2026: written. Items 1 and 2 were planned, nothing built. Q1 and Q2 answered the same day: PR #146
is in, and 4.8.6 has RCs. Q3 answered too: RC1 carries items 1 and 2 and PR #146.


16 December 2026, later: items 1 and 2 are written. Not compiled, tests not run, nothing on a device.

- Item 1: `DecryptKeyRouting` (new, `crypto/`) with `DecryptKeyRoutingTest`. The three detectors in
  `EncryptDecryptViewModel` look for a phone-held recipient whether or not a card matched, select it, and keep
  `isCardMessage` off. `DecryptUiState.phoneRecipientFingerprint` keeps the picker on screen in the PIN and tap flow
  (`DecryptKeySelector` in `Screens.kt`, the old selector moved into a function). `ShareTargetViewModel` returns no
  card when the phone holds a recipient. The OpenPGP API and the Password Store already preferred a phone key.
  No new strings.
- Item 2: `BcPqcCompat.classicalSessionKeys`, used by `recipientKeyIDs`, `inspectEncryptedMessage`,
  `CardDecryptService` and `PassDecryptCoordinator`, with `MixedRecipientRoutingTest`.
- Not done: batch decrypt was not looked at. A card-primary key with its decryption subkey on the phone (what PR
  #146 allows) still counts as a card key in the detectors; settle after the merge, with the PR's `locationFor`.
- versionCode 486, `RELEASE_NOTES_4.8.6.md`, changelog `486.txt`. PR #146 is not merged yet.

16 December 2026, evening: the unit suite passes with items 1 and 2 (first compile). PR #146 merged on GitHub
(a70e550) and pulled; the suite passes with it. After the merge:

- The PR's "4.8.5:" comment stamps moved to "4.8.6:" (19 lines in 9 files). It adds no string resources. Two
  messages it adds are English in the code: "No security key is linked to this key" and "Subkeys can't be removed
  from a card-backed key from here".
- The Decrypt tab's detectors now count every key with secret material on the phone (`isKeyPair`), a key linked
  to a security key included, so a subkey held on the phone under a card primary opens its message with no tap.
  Picking that key in the picker stays on the phone path for that message. The share sheet still sends such a
  message to the card, as in 4.8.5: its decrypt was not read.
- Batch decrypt was read: it tries every key pair on the phone and never asks for a card, so the old order does
  not apply to it.
- Still open from the review notes: Remove is no longer offered on `ssb>` stubs of a key pair that is not linked
  to a card, and one existing linked key wants a look on a device for the `locationFor` change.

17 December 2026: two emails from one user. Neither changes 4.8.6.

- A question, answered from the code: sharing a decrypted file without saving it. The shared file sits in the app's
  private cache (`cacheDir/scratch` or `cacheDir/exports`, see `ui/util/ScratchFiles.kt`), is removed when the
  result sheet closes and again at app start, and the removal is an ordinary delete. No change planned.
- A report, not reproduced: a file encrypted with a passphrase and no recipient shows the key selection on the
  Decrypt tab and no passphrase field, so it cannot be opened. The same file opens in another OpenPGP tool. From
  the code, the Decrypt tab swaps the key selection for a passphrase field when it recognises such a file, so this
  file was not recognised. Asked for the PGPony version, what made the file, binary or armored, and whether it came
  through the file picker or a share. No answer yet. Not placed in a release until it is reproduced.

18 December 2026: the passphrase file report from 17 December is confirmed, and it is the share sheet.

- The user retested one binary file made with another OpenPGP tool on 4.8.5 RC2. Picked on the Decrypt tab it
  shows the passphrase field and opens. Shared into PGPony from another app, Decrypt goes to "choose decryption
  key" with no passphrase field.
- Read in the code: `ShareTargetViewModel.beginDecrypt()` goes to the card PIN, the passphrase of the one key pair,
  or the key picker. It never asks whether the message is passphrase-only. The Decrypt tab does, through
  `isSymmetricOnly` on the inspected message (`PGPCryptoService`).
- Decided 18 December 2026: fixed in 4.8.6 RC2. The user was told so, and told to use the Decrypt tab until then.
- To write: the share sheet inspects the message before choosing a phase and asks for the message passphrase when
  it is passphrase-only. A message with both a recipient and a passphrase needs a choice between the two; how
  the Decrypt tab handles that case was not read.
- The same user proposed a two-person key fragment scheme in six emails. Declined for PGPony and pointed to
  QuorumPony. Nothing to plan.

19 December 2026: #147 says PGPony holds the INTERNET permission with offline mode on. Working as built: the
manifest declares INTERNET for every flavor, and `OfflineMode` is a persisted switch checked where connections are
opened (`HttpClientFactory`) and by the background workers. Answered on the issue, with OS-level network blocking
as the way to have the system enforce it. No change planned.

21 December 2026: #148 asks to verify a signed message pasted as text, not only as files. A clear-signed message
already verifies in the Decrypt tab (`SignedInputType.CLEAR_SIGNED`); text with a separate detached signature
block is the case that only works through "Verify a file". Asked the reporter which one they mean. Not placed.

23 December 2026: #148 answered. The text is a signed canary: plain text with a detached signature block
(-----BEGIN PGP SIGNATURE-----) under it. Decided: the Decrypt tab verifies pasted text with its signature block,
in 4.8.6. RC1 is already tagged (v4.8.6-rc1), so it goes in RC2. Today `detectInputType` sees the signature block,
returns DETACHED_SIGNATURE and the tab shows `encdec_error_detached_signature`. The fix splits the paste into the
signed text and the armored signature and verifies them as "Verify a file" does with two files. Told the reporter
it comes in the next 4.8.6 RC.

23 December 2026: #149, newly generated v6 keys are protected with legacy CFB. Confirmed in the code:
`buildV6Ed25519X25519KeyRings` calls `OpenPGPKeyGenerator` with `aead=false`, so a passphrase on a new v6
Ed25519/X25519 key gives S2K usage 254, AES-128-CFB, iterated and salted SHA-256 (the report's values). Changing a
passphrase already re-protects v6 keys with OCB, AES-256 and Argon2id (`memoryConstrainedParameters`), and a new
composite ML-DSA primary is protected that way in `CompositePrimaryKeyGen.generate`. Decided: fixed in RC2. New v6
keys get OCB + Argon2id with the same parameters as the passphrase change; check whether `aead=true` gives exactly
that or the keys should go through the same encryptor after generation. v4 keys stay as they are. A key made
before RC2 moves over when its passphrase is changed. Test: generate a v6 key with a passphrase and assert S2K usage
253, AEAD OCB, S2K type Argon2 on the primary and both subkeys, then unlock it. Answered on the issue.

25 December 2026: #143 is not fixed for the reporter on 4.8.5. Choosing the key in Thunderbird still shows an identity
that doesn't match the account, and there is no way to pick one. Not reproduced, and the type of his key is not known
(asked on the issue). Read in the code: the 4.8.5 fix never applies to a key with an ML-DSA primary.
`KeyRepository.getByAnyUserEmail` and `userIdForEmail` both read the user IDs through `loadPublicKeyRing`, which is
null for algorithms 30 and 31 (`BcPqcCompat` refuses them), so `ProviderKeyPickerActivity` shows the first identity and
`getSignKeyId` returns it as RESULT_PRIMARY_USER_ID. Encrypting to a second identity of such a key goes through the same
lookup. Decided 25 December 2026: the ML-DSA case is fixed in RC2.
- Suggested: when the ring is null, read the user IDs with `CompositeKeyFacade.parse(...).userIds`, in both functions.
- Test: an ML-DSA-65 and an ML-DSA-87 key with two user IDs, both functions, each address. Device: a Thunderbird
  account on the second identity lists that address and sends signed without the mismatch error.
- Open: `sendIdentityEmail` takes the key's first address before the account's, so with several keys a send from a
  second identity is scoped to the wrong address. Not checked on a device.
- Open: the picker lists keys, and the identity follows the account's address. Whether it should also let the user
  choose an identity by hand is not decided. If his key isn't ML-DSA, the cause is something else.

25 December 2026: #142, the reporter attached a key file to the issue. Not opened or imported yet. 4.8.5 was meant to
refuse an SLH-DSA key with a message (`BcPqcCompat`, untested against a real key), so importing this file is the
missing test. Asked him whether 4.8.5 still crashes. Support itself is 4.9.0, item 14.

25 December 2026: RC2 is written: items 4 and 5 (19 December), the share sheet fix, #148, #149 and #143. In a
partial build without the Android parts, the new tests and the rest of the crypto suite pass (1224 tests). The app
itself is not compiled yet, the full suite has not been run, and nothing has been checked on a device.

- Share sheet: `ShareTargetViewModel` reads the message's session keys when it opens. A passphrase-only message goes
  straight to the passphrase, with the Decrypt tab's note. A message with both a recipient and a passphrase asks for
  a key as before when the user holds one, and for the passphrase when there is no key at all.
  `MessageEncryptionInfo.asksOnlyForPassphrase` decides, tested in `SymmetricEncryptionTest`.
- #148: `PastedSignature` (new, `crypto/`) splits the paste and tries the text with LF and CRLF line endings and the
  few possible counts of line endings before the block. Nothing else is varied. ML-DSA signatures go through
  `CompositeSignerGate`. A picked text file with both parts takes the same path. The message for a signature on its
  own said "Verify a file" was coming in a later update; that part is removed in every language. Tests:
  `PastedSignatureTest`.
- #149: `buildV6Ed25519X25519KeyRings` builds the key unprotected and protects it with `changePassphrase`, so both
  paths give the same result. The base is shared with the v6 ML-KEM keys and the v6 composer. Tests:
  `V6KeyProtectionTest`. Making such a key now runs Argon2id once per secret key.
- #143: `KeyRepository.storedUserIds` takes an ML-DSA key's user IDs from the packets
  (`CompositeKeyFacade.userIdsOf`), for `getByAnyUserEmail` and `userIdForEmail`. Tests: `CompositeUserIdsTest`.
  `sendIdentityEmail` is not changed.

Device checks for RC2, besides items 4 and 5 above:

- Share a `gpg -c` file (binary) and a passphrase-only text into PGPony: Decrypt asks for the passphrase and opens
  it. A wrong passphrase gives an error. A file for one of your keys still asks for the key.
- Paste a signed statement with its signature block under it: verified, with the text shown. Change one letter: it
  fails. Paste only the signature block: the old message.
- Generate a v6 Ed25519 key and an ML-KEM-768 v6 key with a passphrase: sign, decrypt, back up and restore. Note how
  long generating takes on the test Android.
- An ML-DSA key with two identities, a Thunderbird account on the second: the picker shows that address and a signed
  message sends.
- Import the key file from #142: a message, no crash.

Decided 25 December 2026: RC2 goes to the reporters for most of the device testing, since the cases are their own.
Checked here before the tag: a new v6 key with a passphrase through signing, decrypting, backup and restore; a linked
mail app with the fingerprint settings on and off; a shared passphrase-only file and a shared file for a held key.
Left to the reporters: #142, #143, #148, #149, the subkeys-only ML-DSA import (item 4), and their own runs of item 5
and of the shared passphrase file.

25 December 2026, evening: the unit suite passes with everything in RC2, and the three checks above pass on the test
Android. Next: tag v4.8.6-rc2 and the pre-release.

25 December 2026, later: v4.8.6-rc2 is out as a pre-release. RC3 is written: item 6 and nothing else. In a partial
build without the Android parts, the new tests and the rest of the crypto suite pass (1228 tests). The app itself is
not compiled yet, the full suite has not been run, and nothing has been checked on a device.

- `CompositePrimaryPacketTypeTest` derives the key and opens the secret by itself, with the packet type of the HKDF
  info and of the associated data given separately, so it does not share the fallback in `unlock`. The same check
  opens a key Sequoia protected. Two of its four tests fail on RC2's code, as they should.
- Fixtures: `pqc/pgpony-486rc2-mldsa65-sec-tag7.asc` and `pqc/pgpony-486rc2-mldsa87-sec-tag7.asc`, throwaway keys made
  with RC2's code.
- `protect` has no default for the packet tag, so a new caller has to name it.
- `CompositePrimaryKeyGen.generate` had bound the right type (Bouncy Castle takes it from the public key packet), but
  nothing called it and it left the ML-KEM subkey unprotected. Removed, with the imports only it used.
- An edit that re-protects the key (adding a user ID or a subkey, revoking a subkey) repairs it as well.
- Device check for RC3: item 6's, under "Device checks before the tag".

25 December 2026, evening: the app compiles and the full unit suite passes with RC3. Device check of item 6: an
ML-DSA-65 v6 key made on RC3 with a passphrase and exported from the test Android. Read outside the app, its primary
opens with 0xC5 in the info and the associated data and with no other combination, its ML-KEM subkey opens with 0xC7
only, and the opened secret gives the key's own public key. Next: tag v4.8.6-rc3 and the pre-release.

## From GitHub, 26 December 2026 (neither is placed in a release)

**#142: the crash is gone, but the message is the wrong one.** The reporter says an SLH-DSA key no longer crashes
and is called invalid instead. He didn't say which version he ran. Read in the code, not reproduced with his key:
`BcPqcCompat` does refuse it with "SLH-DSA keys (algorithm 34) are not supported yet", but the import screen asks
for a preview first. `KeyRepository.previewArmoredKey` returns null for any failure, and `KeyringViewModel` shows
`keyring_error_couldnt_parse_key` ("Couldn't parse key. Make sure the armored block is complete"), so the reason is
lost. Support itself stays in 4.9.0, item 14.

- Open: carry the reason from the preview to the import screen, at least for a key type PGPony knows and doesn't
  support. The sentence would also need an `ErrorTextRules` entry and a string in every language; there is none now.

**#150: an algorithm or trust level name the app doesn't know stops it from starting.** The converters in
`PGPKeyEntity.kt` (`toTrustLevel`, `toAlgorithm`) call `valueOf` with nothing around it, so the exception described
is possible. `RevocationReasonConverter` in the same file already falls back. Not reproduced, and the two causes the
report gives were not found: no enum name has been removed in the git history, a restore doesn't take trust levels
from the backup, and an import stores the app's own enum name. What would do it is a database written by a newer
build and opened by an older one, or one edited by hand. Asked on the issue for the stack trace and the way they got
such a value.

- Open: fall back to `UNKNOWN` in both converters, with a test that reads an unknown name. `PgpSubkeyEntity` uses the
  same algorithm converter. To settle first: a fallback value would be written back if the row is saved again.

26 December 2026, later: #150 is answered. The reporter wrote the rows into `pgp_keys` directly (algorithm `1`, trust
level `ultimate` in lowercase) on versionCode 485; nothing was restored or imported. The stack trace is the `valueOf`
in the converters. So no way for a user to get there is known, and the fallback is hardening against a damaged
database, not a fix for a crash users can hit. Still not placed in a release.

## From GitHub, 28 December 2026

**#149: done.** The reporter checked a new v6 key and says the protection is right. Closed by the reporter.

**#148: the pasted canary still doesn't verify on RC2.** The report gives no error text. The canary is VeraCrypt's, and
the file published on 30 November 2026 is a clear-signed message, not text with a detached signature block. It takes
`verifyClearSignedPath`, so `PastedSignature` in RC2 never sees it. The note of 23 December had the wrong format.

Likely cause, seen in a desktop browser, not on a phone and not run in PGPony: the browser reads the page with the wrong
encoding (Shift_JIS for UTF-8) and one character of the signed text comes out garbled. "Duterte’s" becomes "Duterte窶冱".
The pasted text is then not what was signed, so the signature can't match. Decoding the UTF-8 bytes of that word as
windows-31j gives exactly those characters. The other possible reason is that the signer's key isn't in the app, which
shows as "Unknown signer".

Decided 28 December 2026: PGPony tries to undo the garbling and checks again, in 4.8.6 RC4. Nothing is written yet.

- Suggested: only after a clear-signed or pasted check fails with "does not match". Encode the pasted text as
  windows-31j, then as windows-1252, decode each strictly as UTF-8, and check the signature again. Skip a form that
  doesn't convert cleanly. The signature still has to verify, so a wrong guess can't pass.
- Suggested: show the repaired text, since that is what was signed.
- Test: a clear-signed message with a curly apostrophe, garbled both ways, verifies; the same with one letter changed
  fails. Also the real canary, pasted from a browser on the test Android.
- Open: whether the same applies to `PastedSignature`, and whether other encodings are worth trying.
- Asked in the drafted reply: which of the two messages PGPony shows. Suggested opening the saved file in the meantime.

**#150 and #151: closed by the reporter.** #151 is the same crash as #150, with an algorithm name (`EDDSA_CV25519`) that
is not in `KeyAlgorithm`. An import stores the app's own name, so the steps given don't lead there. The fallback to
`UNKNOWN` in both converters was promised on #150 and is still not placed in a release.

## RC4 (28 December 2026)

Decided 28 December 2026: RC4 carries the #148 repair, the converter fallback promised on #150, and the reason on
#142's import screen. Written:

- #148: `GarbledText` (crypto) offers repaired forms of the text, lazily, likeliest first: windows-1252 as browsers
  read it (the five undefined bytes come back from the control characters browsers turn them into; Java's
  windows-1252 can't map those), then Shift_JIS (windows-31j, or Shift_JIS where the runtime lacks it), then Shift_JIS
  with each U+FFFD (at most two) filled with every byte the decoder could have dropped there, keeping only results that
  are valid UTF-8. All-ASCII text gives nothing to try. `runClearSignedVerify` and `verifyPastedSignature` retry only
  when the signature itself failed (Invalid with no signer status), and use a repaired form only when its signature
  checks out (Verified, or a signer that doesn't pass). The repaired text is the output, with a note under the banner
  (`decrypt_signed_text_repaired`, new state `signedTextRepaired`, cleared at the start of `decrypt()`).
  `PastedSignature.withText` gives the same signature over the repaired text, so the line ending forms are still
  tried. Answers the open questions above: the pasted-signature path gets it too.
- 28 December 2026, checked against the real file: the December canary (signed 29 December 01:38 UTC, SHA512) is
  valid UTF-8 and verifies with gpg once three v5 third-party signatures the keyserver copy carries are dropped (the
  VM's gpg can't read them). It has six non-ASCII characters: two curly apostrophes, "Saičić" and "Niño" twice. Read
  as Shift_JIS, the "ć" before a space loses its second byte for good (one U+FFFD), which the first RC4 draft could not
  undo; read as browsers' windows-1252, "č" gives the control character U+008D, which Java's windows-1252 refused.
  Simulated in Python: 32 of the 64 bytes tried at the U+FFFD give valid UTF-8, and exactly one of them verifies with
  gpg. The windows-1252 form round-trips byte for byte. On the test Android, Chrome showed "ñ" as two characters and the paste failed on the first RC4 draft.
- #150, #151: `TrustLevelConverter.parse` and `KeyAlgorithmConverter.parse` match the exact name, then the name in
  another case ("ultimate"), then fall back to `UNKNOWN`. A row saved again writes `UNKNOWN` back; the old value was
  not one this build could use.
- #142: `UnsupportedKeyType.isSlhDsa` reads the algorithm octet of each primary key packet. When the preview fails and
  it is 32 to 34, the import screen shows `err_slhdsa_keys_not_supported` instead of "Couldn't parse key". The same
  string has an `ErrorTextRules` entry for the `BcPqcCompat` message, so it shows translated wherever that message
  surfaces.
- New strings in all 12 non-English locales: `decrypt_signed_text_repaired`, `err_slhdsa_keys_not_supported`. Terms
  checked against the strings around them in each file; no second reviewer per locale yet.
- Tests: `GarbledTextTest` (the reported garbling, a lost Shift_JIS byte, windows-1252 control characters, a
  clear-signed message and a pasted detached signature garbled both ways verify, a changed letter still fails, more
  than two lost bytes are not searched, an unknown signer is not retried), `EnumConverterFallbackTest`,
  `UnsupportedKeyTypeTest` (hand-built SLH-DSA packets, no real key on hand), and the new example in `ErrorTextTest`.
- Release notes and changelog 486 updated (492 characters).

Device checks for RC4:

- #148: VeraCrypt's canary pasted from a browser on the test Android, and the same text pasted from a page that
  shows it correctly. Both verify; the garbled one shows the note.
- #142: no real SLH-DSA key on hand, so the reporter checks the message on RC4.

28 December 2026, evening: device check of #148 on the test Android. The December canary pasted from Chrome shows
"Signed, key not verified" (a good signature from a key whose trust is not set) with the repaired-text note under
it. The note only shows when a repaired form verified, so the repair worked; the yellow comes from the VeraCrypt key's
trust in the keyring, not from the signature.

28 December 2026, after RC4 was published: replies posted on #148 and #142. #150 and #151 now return 404 (the issues
or the reporter's account were removed), so the RC4 note promised on #150 could not be posted. The fallback ships in
RC4 regardless.

30 December 2026: the user with the shared passphrase file says sharing it still asks for a key to choose. Not
reproduced, and the installed version was not given. Read in the code at RC4: `beginDecrypt` goes straight to the
passphrase when `isPasswordMessage` is set, and that comes from the same inspection the Decrypt tab uses, which
recognises this file. On RC1 and older the report is the old behaviour. Asked for the version under Settings, and what the
screen says. If it is RC2 or later:

- Open: `detectPasswordMessage` turns any exception into "not a passphrase message", so a read failure looks the same
  as a file for a key.
- Open: Decrypt can be tapped before `initialize` has finished the detection. Whether that is reachable was not checked.

30 December 2026: no reports back on RC4. 4.8.6 is released from RC4's code: the release commit changes only
documents. The content hash still differs from RC4's, because BuildConfig.GIT_COMMIT (4.8.0 RC8, #114) puts the
commit hash in the dex, so a release tagged on a later commit than its RC can never match the RC byte for byte. The
release commit first carried RC4's hashes in the release notes on that wrong assumption; the next commit replaces
them with the release's own.
