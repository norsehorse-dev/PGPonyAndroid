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

## Questions

- Q1. Does PR #146 go into 4.8.6, or wait for 4.9.0? Answered 16 December 2026: 4.8.6.
- Q2. RCs for 4.8.6, or straight to the tag? Answered 16 December 2026: RCs. One at a time, each a signed
  v4.8.6-rcN tag and a GitHub pre-release, as since 4.7.2. The item 1 reporter and the PR #146 contributor get
  the RC that carries their item.
- Q3. Which items go in RC1? Answered 16 December 2026: all of it. RC1 carries items 1 and 2 and PR #146.

## Device checks before the tag

- Item 1's three messages (card only, phone only, both) in the Decrypt tab, as text and as a file.
- Item 2's message once reproduced.
- A mail app decrypt through the provider for a message to a card key and a phone key.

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
