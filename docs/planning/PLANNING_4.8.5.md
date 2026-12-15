# PGPony Android 4.8.5

A patch release for #134, with three items brought forward from 4.9.0: PR #131 (a security key whose primary stays
offline, and certificate lookup for a card), exporting a key pair with only its subkeys' secrets, and looking up an
unknown signer's key from a mail app. versionCode 485, versionName 4.8.5.

## 1. A v4 key's ML-KEM-768 subkey in the Decrypt tab (#134)

A message encrypted only to a v4 key's ML-KEM-768+X25519 subkey failed in the Decrypt tab with "no held composite
secret key for any of the 1 composite recipient(s)", with the subkey's secret on the device. Bouncy Castle loads
such a key without that subkey, so it opens only from the raw key (KeyRepository.loadCompositePrivateRing), and the
in-app decrypts handed raw keys over for the ML-DSA keys only (KeyAlgorithm.isCompositeSign). The mail-app path
loads raw keys for every key pair since 4.8.4, so it was not affected. Removing the ML-KEM subkey made PGPony
encrypt to the X25519 subkey, which is why the reporter's workaround worked.

Fix: KeyAlgorithm.decryptsWithRawKey (the ML-DSA keys and MLKEM768_X25519_V4) in the Decrypt tab's text, file and
batch decrypts and the share decrypt. V4MlKemInAppDecryptTest reproduces the error without the raw key and opens
the message with it.

## 2. A security key with an offline primary, and certificate lookup (PR #131)

An outside contributor's PR: pair a security key whose primary key stays offline (only subkeys on the card), and an
opt-in lookup of the certificate for a card that PGPony has no public key for. It merges cleanly onto main. Merged
on GitHub so the contributor keeps authorship; its 13 new strings exist only in English and Polish, so the other 9
locales are added after the merge.

## 3. Exporting a key pair with only its subkeys' secrets

Request (Nov 22 2026, by email): the offline-primary export gpg makes with --export-secret-subkeys. PGPony already
imports such a file ("Key Pair (offline primary)") but can't make one. An Export option leaves the primary's secret
out (a GNU dummy S2K stub, mode 1001, as gpg writes it) and keeps every subkey's secret.

Done: a "Subkeys only" switch on the Export Private Key sheet, shown when the key can be exported that way
(SubkeysOnlyExport.canExport). The export is made as usual (export passphrase, GnuPG format) and then the primary's
secret packet is cut to its public part plus the stub, on packets, so a v4 key with an ML-KEM-768 subkey works too.
v4 gets usage 255 exactly as gpg 2.4 writes it; v6 gets usage 254 with the v6 count and S2K length octets
(RFC 9580 forbids 255 on v6), the form Bouncy Castle reads back. The file is saved as `_private_subkeys`.

Not offered: a composite ML-DSA primary (PGPony can't yet use one whose secret is missing, and gpg reads no ML-DSA
keys), a v5 primary, a primary that is already a stub or on a card, and a key with no subkey secret here.

Checked: SubkeysOnlyExportTest (6 tests, harness). gpg 2.4.4 imports the v4 Ed25519 and RSA exports as `sec#`
with `ssb` and decrypts to the subkey.

## 4. Looking up an unknown signer's key from a mail app

Request (Oct 31 2026, by email): K-9 shows a message signed by a key PGPony doesn't have, and tapping the sender
should look that key up, as OpenKeychain does. OpenKeychain puts a PendingIntent in the decrypt or verify result
(RESULT_INTENT) when the signer's key is missing; K-9 starts it when the sender is tapped. PGPony's provider
answered KEY_MISSING with no intent, so the tap did nothing.

What it does: a decrypt or verify result whose signature is from a missing key carries RESULT_INTENT, a
PendingIntent to a lookup screen. The screen searches the configured key servers and WKD for the signer's key ID
or fingerprint (and the sender address when the mail app gave one), shows what it found, imports it when the user
confirms, and returns RESULT_OK so the mail app runs the verify again. Network use follows the existing settings
(offline mode, proxy).

Done: PGPonyOpenPgpService.withSignerLookup wraps DECRYPT_VERIFY and DECRYPT_METADATA. A success result whose
signature is KEY_MISSING with a key ID, and which carries no intent already, gets a PendingIntent (request code 8)
to ProviderSignerLookupActivity in :remote_api. The activity reuses the Decrypt tab's SignerLookupSheet: key ID on
the keyserver directory and keys.openpgp.org first, then the sender address (WKD first) with only a certificate
holding the key ID kept (KeyResponse.Query.KeyId). The signature result carries no fingerprint, so the key ID is
what it searches by. No new strings.

## 5. An expiry changed elsewhere and imported again

Request (Dec 4 2026, by email): a v6 ML-DSA key made with sq 1.4.1 with a 3-year expiry, then given
`sq key expire --expiration never` and imported again, still shows the 3 years. Changing the expiry inside PGPony
also fails on these keys (what it says is asked for in the reply).

Cause: an ML-DSA key's import of a key already held (KeyRepository.mergeImportedPublic) merged the new signatures
into the stored certificate and never read the expiry again. For a public certificate of any version, the item 24
guard (KeyDeduplicationService) turned away any copy without an expiry, the owner's newer self-signature that
removes it included.

Done: both take the expiry from the newest valid self-signature of the merged certificate
(CertificateBindings.analyze). The guard runs only when the merged certificate can't be verified here. A stale copy
whose older signature has no expiry still loses to the stored newer one. ExpiryFromNewestSelfSigTest (3 tests,
harness). Open: the failure of the in-app change on sq keys, waiting for the error and a test key.

## 6. A key whose encryption flag was dropped no longer decrypts (#136)

Report: a v4 RSA key given an ML-KEM-768+X25519 subkey, then the RSA key's encryption flag removed; mail encrypted
to the RSA key no longer decrypts through Thunderbird for Android, while Mailvelope and Thunderbird desktop open it.

Cause: CertificateBindings.Report.mayDecryptWith (3.0.0, 5d-1) reads only the newest self-signature's flags.
Revocation and expiry never stopped decryption, but dropping the flag did.

Done: a key decrypts when any of its verified self-signatures marked it for encryption (or an ADSK); a key never
marked for encryption is still refused, so a signing-only key never answers as a decryption key. Test: a case in
CertificateValidityTest (the primary and a subkey whose newer binding drops the flag; not a recipient any more, still
decrypts).

## 7. "Ask which key to sign with" asks again and again (#133)

Report (4.8.1, Android 12, mail app not named): with the switch on, the per-send picker keeps reopening.

Cause, as far as the code shows: the pick reaches the service only through the request the picker hands back
(EXTRA_SIGN_KEY_ID plus EXTRA_SIGN_CHOICE_MADE). A mail app that builds a fresh request instead of re-sending that one
drops the marker, so every request asked again.

Done: PerSendSignChoice keeps the pick in :remote_api for that app and action for two minutes; the next sign request
takes it once when the marker is missing, and a request carrying the marker clears it. PerSendSignChoiceTest (3).
The reply asks which mail app.

## 8. "Until I clear it" and a restart (#135)

Report: the passphrase kept "until I clear it" for Thunderbird is asked again after the phone restarts. It is held in
memory only (ProviderPassphraseCache, kept alive by PassphraseHoldService), by design. The words said only "until you
clear it". Done: four strings say a restart clears it too (provider dialog, Settings subtitle, the held lines for the
passphrase and the card PIN), in every language. The reply suggests removing the key's passphrase for never being
asked, since the key stays encrypted on the phone under the Android Keystore.

## 9. Your own public key adds no new subkeys (an iOS report, 4 December 2026)

Report (against PGPony iOS, by email): importing the public key of a key pair already in PGPony, with subkeys PGPony
does not have alongside ones it does, does not add the new ones. Android has the same rule: SubkeyAdmission.
newBoundSubkeys adds subkeys to your own key pair only from a secret export (4.7.0 item 40), and a subkey made elsewhere
or moved to a security key is usually shared as the public key alone. Added by choice, with the iOS fix
(8.5.0 build 8, plan 3h).

Done: `newBoundSubkeys(..., ownImport)` takes any import the user chose of their own key pair, and KeyRepository's
duplicate path adds the bound subkeys of a public export too (`addBoundSubkeysFromImport` with no secret to prove; a
security-key-paired key pair included). Each still needs a verified binding, and a signing subkey its back-signature.
An Autocrypt header (`userImport = !fromAutocrypt`) and a key server refresh add none, as before. The import result
says how many subkeys were added (`import_result_subkeys_added`). SubkeyAdmissionTest: the public-only case now adds
both subkeys of plus-two-public when the user imports it, and none otherwise.

## 10. The Algorithm row names only the subkey's type (RC2, a user's email, 5 December 2026)

Report (4.8.4): "for some keys, the algorithm is written only for the subkey itself, while the master key algorithm,
the one that signs, is not written at all." Key Details' Algorithm row and the keyring badge show the stored
KeyAlgorithm (KeyAlgorithmLabel.full and badge), and for a key with a post-quantum encryption subkey that label names
the subkey: ML-KEM-768+X25519 (v4) on an Ed25519 or RSA primary, the LibrePGP ML-KEM labels on a v4 primary, and the
v6 ML-KEM labels on an Ed25519 or Ed448 (v6) primary. The primary's own type, which certifies and usually signs, is
shown nowhere but the subkey list. iOS shows "Ed25519 + ML-KEM-768 v4" for these (PGPKeyModel.listAlgorithmName).

DECIDED (5 December 2026): RC2.

Fix (plan): for a label that names an encryption subkey (the ML-KEM labels, V6_X25519, V6_X448), full() reads
"<primary> + <label>" from the stored key ("RSA 4096 + ML-KEM-768+X25519 (v4)") and badge() "<primary short> +
<short>" ("Ed25519 + ML-KEM-768 v4"), with the primary labelled by KeyAlgorithmLabel.of; ML-DSA labels name the
primary and stay as they are. Cached by fingerprint like the UNKNOWN case. Test: the label for an Ed25519 key with a v4
ML-KEM-768 subkey, an RSA key with one, a v6 Ed25519 key with an ML-KEM-768 subkey, and an ML-DSA key (unchanged).
No new strings.

Follow-up (the reporter, 6 December 2026): asked that every key whose label leaves out the primary be fixed, not only
the v4 ML-KEM case; theirs is a LibrePGP ML-KEM-1024 key (v5 Ed448 primary), which this covers ("Ed448 +
ML-KEM-1024 v5"). The rule is any label that names an encryption subkey, checked against every KeyAlgorithm value
when it is built.

As built (6 December 2026): KeyAlgorithmLabel.NAMES_ENCRYPTION_SUBKEY holds the nine values whose label names an
encryption subkey (V6_X25519, V6_X448 and the seven ML-KEM composites). full() and badge() put the primary first for
those, labelled by of() (an ECDSA primary drops "ECDSA" in the badge), cached by fingerprint. The primary comes from
the parsed ring, or from the first key packet when the ring does not parse. Tests (KeyAlgorithmLabelTest): the v4
Ed25519 key with an ML-KEM-768 subkey (the RFC 9980 A.2 key), an RSA 2048 primary, the v6 Ed25519 key with an
ML-KEM-768 subkey, an ML-DSA key unchanged, the primary read from its packet, and every KeyAlgorithm value sorted one
way or the other.

## 11. Screenshots of the backup recovery code, and a switch to block them everywhere (RC2, a user's email, 6 December 2026)

Report (4.8.2, F-Droid, Android 17, through the security contact): the screen that shows the backup recovery code
("Your recovery code", Settings, Backup & Restore, Back up my keyring) does not set FLAG_SECURE, so a screenshot or a
screen recording captures it. The code is the only secret protecting the .pgpony file, which holds the whole keyring,
and screenshots are often synced to photo services or readable by apps with photo access. The reporter also suggests
the private key export and pairing screens. This is the second request of this kind.

Today FLAG_SECURE is set only on the pass entry screen (PassEntryScreen) and the SSH key passphrase dialogs
(SshKeysScreen.SecureWindowWhileShown, DialogProperties.securePolicy). The app switcher thumbnail is already hidden
everywhere (setRecentsScreenshotEnabled(false) in MainActivity, ShareTargetActivity and ProcessTextActivity), and
Export Private Key never shows the armored key on screen.

DECIDED (6 December 2026): RC2. The recovery code screen always blocks screenshots, and a new setting blocks
them in every PGPony window. The setting is off by default, for new and existing installs.

Fix (plan):
- A shared SecureWindow helper (ui/components), replacing SshKeysScreen's private one: a composable that adds
  FLAG_SECURE while shown and on dispose clears it only when the setting is off, so leaving a secure screen never
  turns the app-wide block off. PassEntryScreen and SshKeysScreen move to it.
- BackupScreen: the recovery code (state.recoveryGrouped, the display and the confirm step) shows inside it.
- Settings, Security: "Block screenshots", with a line saying it also blocks screen recording and screen sharing, and
  that the recovery code screen is always blocked. Stored with the other security settings; when on, MainActivity,
  ShareTargetActivity, ProcessTextActivity and every :remote_api activity (ProviderPassphraseActivity,
  ProviderKeyPickerActivity, ProviderCardOpActivity, ProviderX25519Activity, ProviderRecipientReviewActivity,
  ApiConsentActivity, ProviderSignerLookupActivity) set FLAG_SECURE in onCreate, and MainActivity applies a change at
  once. :remote_api reads the setting from the same store (another process: read on create, no cached copy).
- Strings: the setting's title and its line, in all 11 languages (translator agents plus a reviewer).
- Tests: the helper's clear rule (setting on: dispose leaves the flag; off: clears it). FLAG_SECURE itself is checked
  on a device.

Device check: back up the keyring with the setting off; a screenshot of the recovery code is refused and the screen
recorder shows it black, while other screens still screenshot. Turn the setting on: the keyring, Key Details, a QR
code, the Share sheet entry and a mail app's passphrase prompt all refuse screenshots, and leaving the pass entry
screen does not lift the block. Turn it off: screenshots work again outside the always-blocked screens.

As built (6 December 2026): ui/components/SecureWindow.kt holds ScreenshotBlock (the setting, key block_screenshots
in pgpony_prefs, off by default; apply() for an activity; clearsOnLeave()) and the SecureWindow composable.
PassEntryScreen and SshKeysScreen use it. BackupScreen shows the recovery code (ShowCodeBody, with the confirm step)
and the restore code entry (EnterCodeBody) inside it; the entry is the same secret typed in, so it is blocked too.
MainActivity, ShareTargetActivity and ProcessTextActivity apply the setting in onCreate, and the Settings switch
(Security, after "Hide destructive actions", behind the same confirm as the other security switches) applies it to
the window at once. The seven OpenPGP API activities already set FLAG_SECURE always (ProviderWindowGuard, 4.6.0),
so they need no change and the setting does not affect them. Compose dialogs and sheets inherit the window's flag.
Strings: settings_block_screenshots_title and _subtitle in all 12 languages (three translator agents and a reviewer).
Test: ScreenshotBlockTest (the clear rule).

## 12. #134 on RC1: the Decrypt tab opens it, a mail app on the same phone does not (RC2 candidate, 5 December 2026)

Report (#134, RC1): the Decrypt tab and Share now open messages to the reporter's ML-KEM-768 key. Through Thunderbird
(Android 26.0) on one phone, a message encrypted in PGPony Android and sent from another Outlook account fails with
"no held composite secret key for any of the 1 composite recipient(s) in this message", while the same ciphertext
opens in the Decrypt tab and through Share, and a message encrypted on iOS 8.4.1 to another of the reporter's accounts
opens in Thunderbird. gpg --list-packets shows the same shape for both messages (a v6 PKESK, algorithm 35). The phone
holds three key pairs under three User IDs.

Read from the code (not confirmed): the in-app decrypt tries each key pair in turn with its own passphrase
(decryptWithFallbackCascade). The provider path (PGPonyOpenPgpService, shape 3) picks its candidates once: the raw
key the message names (compositeTarget, CompositeDecryptor.addressedRawRings) when the key is an ML-DSA key or a v4 key
with an algorithm 35 subkey; otherwise the rings whose key IDs Bouncy Castle read from the message, and Bouncy Castle
reads no key ID from an algorithm 35 PKESK, so every key pair counts as addressed. All of them then go to
decryptStream together with one passphrase, the cached one for the first key pair (matchedEntity). If the message is
to a key that is not the first, or whose raw key loadCompositePrivateRing does not return (a v6 key with an ML-KEM
subkey), its ML-KEM secret is tried with another key's passphrase, cannot be opened, and the composite decryptor
reports no held key.

Next: ask which of the three keys the failing message is to (type and version, made in PGPony or imported) and
whether it has a passphrase.

Answer (6 December 2026): the key is the v4 ML-KEM-768+X25519 key, made in PGPony, with no passphrase, and Thunderbird
has one account. So the passphrase reading above does not fit. What does: only mail sent from Outlook on Android
fails; mail from Outlook on iOS, and Thunderbird to K-9 both ways, decrypts through the API, and the failing mail
decrypts when shared into PGPony or pasted into the Decrypt tab. The ciphertexts match under gpg --list-packets once
extracted, so the difference is probably in what Thunderbird hands the provider for that mail (an HTML body, a
quoted-printable or base64 part, changed line breaks around the armor), which the Decrypt tab and Share clean up
(ArmorExtractor) and the provider path may not; a damaged armor that still parses as a session-key packet would give
exactly this error. Next: asked for the raw source of one failing and one working mail (still encrypted to his key,
so nothing readable), to compare what reaches the provider.

Raw sources (the reporter, 7 December 2026, by email): one mail sent from Outlook on iOS (decrypts in Thunderbird
for Android) and one from Outlook on Android (fails), both to the same address, sent a minute apart. The PGP message in
the two is byte-identical (same armor, checksum =wQOP), in the same shape: multipart/alternative, a base64 text/plain
part in gb2312 that starts with the armor, CRLF line ends, one blank line after the header, 64-column lines, and an
HTML part with one div per line. So the ciphertext and the armor layout are ruled out. What differs: the failing mail's
From and To display names are Chinese (the working one has an ASCII From name and a plain address), its text part is
ASCII only (the working one ends in a Chinese footer), Content-Language en-US against zh-CN, and the HTML divs carry
dir="auto" against dir="ltr". Next: rebuild both mails around one ciphertext to a v4 ML-KEM key on the test phone,
change one of those at a time, and open each through Thunderbird for Android, logging what the provider receives
(the decrypt intent's extras and the input stream) to see which one changes the path. The reporter also asks for a
clearer error when the mail-app path can't match a message to a key.

## 13. Arabic (PR #138, RC2)

PR #138 (6 December 2026) adds Arabic: values-ar/strings.xml with all 2,580 translatable strings and 33 plurals in
all six Arabic forms, SupportedLanguage.AR (العربية) and "ar" in resolve(), ar in locales_config.xml,
SupportedLanguageArTest, and fastlane/metadata/android/ar (title, short and full description). It is based on the RC1
commit (564bc57), one commit ahead, and merges cleanly.

Checked (6 December 2026, by script against the PR head e0a6210): every translatable string and plural of values/ is
present, none extra; format arguments match in every string; no unescaped apostrophes; 8 strings left as in English
are names or codes (PGPony, PIN, HTTP and the like). The manifest already has android:supportsRtl. The em dashes in
the file (68) are the ones in the English source.

Spot check of meaning (about 20 strings): mostly sound, with errors a review should catch. "Hardware key" is rendered
"مفتاح الجهاز" (the device's key), so key_detail_offline_primary_body_card reads "on the device's key, not on this
device"; key_detail_offline_primary_body turns "revoking the key, need the primary" into "revoking the primary key";
revoke is "إبطال" in some strings and "إلغاء" in others; "the key's secret" is literal ("سر المفتاح").

DECIDED (6 December 2026): Arabic goes in. Plan: merge #138 as it is (credit stays with the PR), then one
review pass before RC2: a glossary (hardware key, security key, revoke, secret key, certification, passphrase,
subkey, primary key) and reviewer agents over the whole file for meaning and consistency, with the fixes in our own
commit, and the contributor asked on the PR to look them over. The RC2 strings (item 11's two) get Arabic too, which
makes 12 languages.

Merged 6 December 2026 (3393cb7). The contributor answered on the PR the same evening: hardware or security key is
«مفتاح الأمان» throughout («مفتاح الجهاز» reads as the phone's own key); revoke is «إبطال» everywhere, with «إلغاء»
kept for cancel only, so key, subkey, User ID and certification revocation read the same; and
key_detail_offline_primary_body becomes «وإبطال المفتاح… يحتاج المفتاح الأساسي». The review glossary uses those two
terms as given, plus the renderings already dominant in the file (passphrase «عبارة السر», subkey «المفتاح الفرعي»,
primary key «المفتاح الأساسي», fingerprint «بصمة», User ID «معرف المستخدم», keyring «سلسلة المفاتيح») and
certification «تصديق», keeping «شهادة» for certificate. Before the pass: 20 strings used «مفتاح الجهاز» and 28 of the
70 revoke strings used «إلغاء».

Review pass done (6 December 2026): eight reviewers over the whole file against values/, a sweep for consistency, then
two reviewers over every change. 448 strings changed (values-ar only; line count unchanged, 3,504):
- meaning, 256: "key" read as "main" (key servers as «الخوادم الرئيسية», 46 strings now «خوادم المفاتيح»), buttons
  translated as nouns ("Import Key" as "the import key"), literal headers and file names translated
  (-----BEGIN PGP MESSAGE-----, .sig, .gpg-id, authorized_keys, eval), library and host names (Bouncy Castle translated
  literally, key.openpgp.org and key.pgpony.app for keys.*), a sign-only explainer cut off before "No encryption.
  Anyone can read the text.", faq_a_algorithms missing its Bouncy Castle paragraph, the delete warning
  key_delete_sheet_body pointing at the wrong thing, and one-word mistranslations (Keep mine, Saving, Pair, Serial,
  Copied, Sign as, Theme).
- hardware key, 46; revoke, 28; certification, 26 («اعتماد»/«المصادقة»/«شهادة» for certify now «تصديق»); other
  terms, 16; placeholders and escapes, 13.
- Sweep: passphrase «عبارة مرور» to «عبارة سر» (37), keyring «حلقة مفاتيح» to «سلسلة مفاتيح» (15), "Keyring tab"
  left in English (7), quote marks escaped as \" in 19 more strings (Android stripped them), the Import Key help text
  matched to the corrected button, a placeholder address in Arabic letters back to alice@example.com.
- The second review corrected 24 of the 448 (pronoun gender after the term swaps, a dual, a number order) and rejected
  none.
After the pass: no «مفتاح الجهاز» for a hardware key, «إلغاء» left only where an Android folder permission is revoked;
placeholders, \n counts and escapes match values/ in every string.

Device check addition: keyring_tooltip_fab now says the + button is at the bottom left; confirm the button sits on the
left in Arabic.

Device check: switch to Arabic in Settings; the layout mirrors (navigation, back arrows, lists), fingerprints and key
IDs read left to right, and the Encrypt, Decrypt, Key Details, Backup and Settings screens have no clipped text.
Back to English afterwards.

## 14. GnuPG 2.5 ky768_cv25519 secret keys fail with "checksum failed" (#140, RC3, 9 December 2026)

Report: a v4 key with a `ky768_cv25519` subkey, exported with `gpg --export-secret-subkeys` (GnuPG 2.5.24,
libgcrypt 1.12.4), imports, and every message to the Kyber subkey fails with "checksum failed". ky1024_cv448 works.
The reporter traced it: gpg-agent's S-expression gives the Curve25519 secret as `(flags djb-tweak)` and `d`
big-endian, the OpenPGP MPI order, and `GnuCompositeSecret.unlock` passed it to X25519 as is. Reversing `d` in the
file makes it decrypt on an unmodified 4.8.4.

Cause on our side, both directions: `LibrePGPGnuSecretExport` wrote the X25519 `d` little-endian with no flags, and
the 4.8.3 import read it back the same way, so the unit tests round-tripped our own layout. The gpg check in 4.4.x was
done with ky1024_cv448, whose X448 secret has one byte order everywhere.

DECIDED (9 December 2026): RC3.
- Import: reverse `d` when the ecc list carries `(flags djb-tweak)`; without it (PGPony exports before RC3) keep it.
- Export: write `(flags djb-tweak)` after the curve and `d` big-endian for Curve25519, as gpg does, in the
  protected form too (the flag is part of the OCB associated data). X448 is unchanged.
- Tests (GnuCompositeSecretTest): the export carries the flag and the reversed secret and decrypts, protected and not;
  a pre-RC3 export still decrypts; X448 carries no flag. The reporter's own gpg files did not download here (the
  attachment needs a browser session); they belong in the tests as a fixture once saved.

## 15. ML-DSA-87 signs with SHA-256 (#141, RC3, 9 December 2026)

Report: a message signed with an ML-DSA-87 + Ed448 key says SHA-256; the reporter expected SHA3-512. RFC 9980 5.3.1
only requires a digest of at least 256 bits (and verifiers must reject shorter ones); no hash is tied to a suite, so
SHA-256 is valid. Every composite document signature here was SHA-256, with the Signature hash setting not applied.

DECIDED (9 December 2026): RC3. ML-DSA-87 + Ed448 document signatures use SHA-512 with a 32-octet v6 salt,
in every form (detached, streamed, cleartext with "Hash: SHA512", inline one-pass); ML-DSA-65 + Ed25519 keeps
SHA-256 (`CompositeSigPacket.documentHash`). Key self-signatures are unchanged. Verification already reads the hash
from the packet. iOS follows in 8.5.0 build 11. Test: CompositeSignatureHashTest.

## 16. A key with no passphrase cannot renew its self-signature or change its passphrase (a user's email, 9 December 2026)

Report, as written: create a key, delete its subkeys, add new encryption and signing subkeys with Add Subkey leaving the
passphrase empty (that works). Renew self-signature then asks for the passphrase and will not take an empty one, so the
key is stuck. Removing the passphrase fails the same way, since the current passphrase field refuses to be empty.
A second mail from the same user: PGPony asks for the Android screen unlock although no lock, PIN or biometric
setting is on in the app.

Not reproduced yet. The app version and install source are not known; the reply asks for them, and for the screen
that shows the unlock prompt.

Where to look first:
- `ui/keyring/ChangePassphraseSheet.kt` enables Save with `(!isProtected || current.isNotEmpty())`. If `isProtected`
  reads true for this key (for instance from a subkey added without a passphrase beside a primary that has one, or the
  other way round), an empty current passphrase can never be entered.
- The renew self-signature prompt, for the same test on an unprotected primary.
- Whether Add Subkey with an empty passphrase on a protected key leaves a key whose packets are protected
  differently, and what the rest of the app assumes about that.
- The device unlock prompt: find which path calls for device credentials with App lock and the biometric
  confirmations off.

DECIDED (9 December 2026): if it reproduces, it goes in the next RC of 4.8.5 after RC3. RC3 is items 14 and
15 and is already written, so this is not part of RC3, and nothing for it is written until RC3 is built and tested.

Device check once fixed: the report's steps on a fresh key; renew the self-signature and set, change and remove a
passphrase, each with an empty and a non-empty starting passphrase.

## 17. The signing key picker leaves out an Ed25519 signing subkey beside an ML-DSA-87 one (a tester's email, 9 December 2026)

Report (4.8.5 RC2): a composed v6 key with an Ed25519 certify-only primary and two signing subkeys, Ed25519 and
ML-DSA-87 + Ed448. The picker for which subkey signs lists only Automatic and the ML-DSA-87 subkey, so a signature
from the Ed25519 subkey cannot be made from the app.

Checked from the tester's public key: the Ed25519 subkey has a valid binding with the signing flag (0x02), as does
the ML-DSA-87 one. Its binding is 309 octets against 155 for the encryption subkey, so it carries the embedded primary
key binding. The key also has an X25519 and an ML-KEM-1024 + X448 encryption subkey and an Ed25519 authentication
subkey. So the key is as described and the picker is at fault.

Correction from the tester the same evening: only the picker on the sign screen leaves it out. Use for signing on
Key Details lists the Ed25519 subkey, and with it chosen there the signature comes from it. His sample from that
subkey checks out: v6, Ed25519, SHA-256, issued by the Ed25519 subkey, and it verifies against his public key.

So signing and `KeyRepository.signingSubkeyChoices` (Key Details, through `refreshSigningSubkeys`) are right, and the
fault is in what the sign screen builds for `SignAsSheet`'s `signingSubkeyOptions` (EncryptDecryptViewModel). That
sheet selects by a `Long` key ID where Key Details pins by fingerprint; check whether its list is filtered to
composite signers when the key has one, or drops a subkey on the key ID step. Both pickers should show the same list.

DECIDED (9 December 2026): the next RC of 4.8.5 after RC3, with item 16. Not RC3, and nothing for it is
written until RC3 is built and tested.

Test: compose a key with both signing subkeys; both are listed on the sign screen and on Key Details; choose each in
turn in each place and the signature's issuer is the chosen subkey, in the app and through a mail app.

## 18. Thunderbird offers only a key's first identity, and a secondary one "does not match the sender" (#143, RC3, 10 December 2026)

Report: choosing the key for a Thunderbird account lists only the key's first identity, which is not the one the
account uses, and sending then fails with Thunderbird's "end-to-end key does not match the sender".

Cause: the provider key picker (`ProviderKeyPickerActivity`) scoped, sorted and highlighted keys by the primary
user ID's address alone, and `getSignKeyId` returned that primary user ID as RESULT_PRIMARY_USER_ID. Encryption
already matched every user ID (#27, `getByAnyUserEmail`); the signing path never did.

DECIDED (10 December 2026): RC3. The picker matches the account's address on any user ID of a key and shows
that address on the row; RESULT_PRIMARY_USER_ID names the user ID that matches EXTRA_USER_ID when the key has one
(`KeyRepository.userIdForEmail`), the primary one otherwise. The send path matched the primary address alone too:
`countSigningKeysForEmail` now counts keys with the address on any user ID, and `validatedRememberedKey` keeps a
remembered pick for a secondary identity instead of dropping it and asking every send.

Device check note (10 December 2026): "Signing key not found in the PGPony keyring" on send came from the key ID
Thunderbird had saved for the account, a key no longer in the keyring. PGPony answers that way on purpose, as
OpenKeychain does. Choosing the key again in the account's end-to-end settings replaces the saved ID.

## 19. Importing an SLH-DSA-256s public key crashes (#142, 10 December 2026)

Report: PGPony crashes when importing an SLH-DSA-256s public key (RFC 9980, algorithm 34). SLH-DSA itself is
4.9.0 item 14.

DECIDED (10 December 2026): RC3 refuses such a key with a message instead of crashing. Not written yet: the
import path maps an unknown algorithm to UNKNOWN and catches exceptions, so the crash is somewhere a reading of the
code does not show. Needs the reporter's key (asked for on the issue) or a key made with another tool, and the
stack trace from importing it. If neither arrives before RC3 is built, it moves to the next RC.

## 20. Bouncy Castle 1.85 to 1.87 (12 December 2026; in the final release, no RC4)

A Desktop user asked whether a release carries the Bouncy Castle fixes for CVE-2026-71886, CVE-2026-71887,
CVE-2026-103607 and CVE-2026-103608. Android and Desktop were both on 1.85. DECIDED (12 December 2026): Desktop
3.1.1 moves first, Android takes the same versions in RC4.

- 1.86: CVE-2026-71886 and CVE-2026-71887 are in the high-level `OpenPGPCertificate` API, which PGPony uses to
  generate keys only; verification is `CertificateBindings.Report.signerValidityAt` (a verified binding, signing
  key flags and a verified back-signature). CVE-2026-85515 (a truncated message not reported, bypassing the
  SEIPDv1 integrity check) is on a decrypt path PGPony uses and is the practical reason to move.
- 1.87: CVE-2026-103607 and CVE-2026-103608 are in Bouncy Castle's key merge, which PGPony does not call.
  NOT checked: `CertificateMerge` against the altered-revocation case of 103607 and its cost on a certificate
  with thousands of certifications. Worth a test of its own.

Written: `bcprov-jdk18on` and `bcpg-jdk18on` 1.87 in `app/build.gradle.kts`, and "Bouncy Castle 1.87" in the
three strings that name the version, in all thirteen languages. Not compiled, tests not run.

The ML-KEM and ML-DSA classes moved between 1.85 and 1.87, from `org.bouncycastle.pqc.crypto.mlkem` and `.mldsa`
to `org.bouncycastle.crypto.params`, `.generators`, `.kems` and `.signers` (found when Desktop 3.1.1 failed to
compile). Same names, constructors and methods in the 1.87 source, so only the import lines change: 24 files.
bcpg 1.87 also has classes of its own for the composite keys, which 1.85 did not: where PGPony's composite layer
expects Bouncy Castle to refuse an algorithm 30, 31, 35 or 36 packet and then takes its own path, 1.87 may now
parse it. The whole suite, sq and gpg fixtures included, has to pass.

First run on 1.87 (12 December 2026): 16 of 1,858 tests failed, all from that. Three causes:

- A certificate with a composite ML-DSA primary (algorithm 30 or 31) now builds as a Bouncy Castle ring. The
  engine routes on that load failing (`loadPublicKeyRing` returning null sends encryption to
  `CompositeKeyFacade.encryptionSubkeyRing`), so encrypting to such a key gave "No encryption subkey found".
- A v4 ML-KEM subkey (algorithm 35 in a v4 packet) is now in the ring. On 1.85 it was left out and
  `V4Algo35Carry` and the v4 recipient and decrypt paths carried it; on 1.87 it was counted twice, reordered by
  an edit, and a message to it went to the v6 composite decryptor.
- A message with a PKESK for algorithm 35 or 36 now comes back from Bouncy Castle with that PKESK in the list.
  On 1.85 the reader threw, which is what `recipientKeyIDs` and the decrypt routing expect.

DECIDED (12 December 2026): fix the engine for 1.87, not stop at 1.86. Written, not compiled: `BcPqcCompat`
(new, `crypto/`). `publicRing` and `secretRing` refuse a composite primary with the IOException 1.85 gave and
leave a v4 algorithm 35 subkey out of the ring; `refuseCompositePkesk` throws for a composite PKESK. Applied
where key octets from outside or from storage become a ring (`importArmoredKey`, `importKeyData`, the key
splitter, `KeyAlgorithmLabel.ringOf`, `CertificateBindings.verified`, the merge check in `KeyRepository`, three
places in `KeyDeduplicationService`) and in the three `findEncryptedData` readers (`PGPCryptoService`,
`CardDecryptService`, `PassDecryptCoordinator`). Rings the engine builds itself are left alone. A v6 ML-KEM
subkey and a composite signing subkey under a classical primary stay in the ring as before; their octets read
the same from Bouncy Castle's new key classes. Two tests changed: one cast to `UnknownBCPGKey`, and the test
that pinned "Bouncy Castle rejects a top-level composite signature" now pins that a composite primary is never
handed on as a ring.

Second run: 6 failures left, all "No encryption subkey found" when encrypting to an ML-DSA key's ML-KEM subkey.
Cause: 1.87 counts algorithms 35 and 36 as encryption algorithms, and Bouncy Castle never calls an
encryption-only key a master key, so the bare ML-KEM ring `CompositeKeyFacade.encryptionSubkeyRing` builds for a
recipient was no longer its own primary and `SignerEvaluator.isUsableEncryptionKey` turned it away. The same
change makes ML-KEM subkeys show up wherever the engine asks Bouncy Castle for encryption keys, beside the
places that already list them by hand. Written, not compiled: `BcPqcCompat.isEncryptionKey` and `isMasterKey`
answer as 1.85 did (an ML-KEM key is not a Bouncy Castle encryption key; it is a master key when it sits in a
primary key packet), and every `isEncryptionKey` and `isMasterKey` read in the app goes through them (47 lines
in 15 files). Also changed in 1.87 and not looked at: `bitStrength` reports 192 or 256 for a post-quantum key.

Third run: all 1,858 tests pass on 1.87 (12 December 2026). `bitStrength` checked: it is only read for RSA, DSA
and ElGamal keys, so the new post-quantum values reach nothing.

Review of the paths no test covers (12 December 2026, read, not run):

- Signatures. Nothing routes on Bouncy Castle failing to read an algorithm 30 or 31 signature. Composite
  signatures are recognised from the packets first (`CompositeDocumentVerifier.isCompositeInline`,
  `isCompositeSignature`, `isCompositeCleartext`, in the Decrypt screen, the share target, the provider and
  both decrypt functions) and `MessageGrammar` decides which signature algorithms a message may carry from its
  own list. 1.87 reading those packets changes no route.
- Rings from stored octets that did not go through the import functions: `SecretKeyCheck` (two places) and
  `KeyRepository.replaceStoredSecrets` now go through `BcPqcCompat` as well. The others either build the ring
  from octets the engine made itself, or first cut a v4 ML-KEM subkey off (`v4Algo35BaseBytes`) or check
  `isCompositePrimary`, so they see the same thing on both versions.
- Messages: the composite decryptors hand Bouncy Castle only the encrypted body, never a composite PKESK, and
  the three readers that list recipients refuse one as 1.85 did.
- SLH-DSA (32 to 34): 1.87 builds a ring from an SLH-DSA primary. `BcPqcCompat` refuses it with "SLH-DSA keys
  are not supported yet", which is what item 19 asked for, but it is NOT tested against a real key and the crash
  #142 reported on 1.85 may sit earlier than the ring.
- Not reviewed: the text shown for a truncated message now that 1.86 reports it (CVE-2026-85515), and whether
  keys generated through Bouncy Castle's `OpenPGPKeyGenerator` carry different default subpackets on 1.87.

DECIDED (14 December 2026): no RC4. 4.8.5 final is RC3 plus this section, tagged straight away. The unit suite
passed on it on 12 December (`:app:testFossDebugUnitTest`); it has NOT been run on a device, and the release notes
say it was not in a release candidate. The same commit carries the password keyboard on five passphrase fields
(private key export, the delete backup, the file batch, SSH key import) and names taken out of older code
comments. Items 16, 17 and 19 and the chip key entry points Desktop 4.0.0 asked for are NOT in 4.8.5.

## Device checks before the tag

- Decrypt tab: a message encrypted only to a v4 key's ML-KEM-768 subkey (Encrypt tab, that key as the only
  recipient) decrypts; also as a file, and shared into PGPony.
- PR #131: pair a YubiKey whose primary is offline; the certificate lookup for a card with no public key in PGPony.
- Export with subkeys only: the switch shows for an Ed25519 key and a v6 key, not for an ML-DSA key or a key whose
  primary is already offline. Export with and without an export passphrase, and with GnuPG format on; import the
  file in gpg (sec#) and in PGPony (Key Pair, offline primary); decrypt with the subkey from the import, and sign
  where the key has a signing subkey. The saved file is named `..._private_subkeys.asc`.
- Expiry from elsewhere: import an ML-DSA key with an expiry, remove the expiry outside PGPony (or in PGPony on a copy
  of the key on another device) and import it again; Key Details and the key list show Never. Same for a v6 Ed25519
  key as a public key only.
- #136: an RSA subkey whose newest binding has no encryption flag (gpg --edit-key, change-usage) still decrypts a
  message sent to it, in the Decrypt tab and through Thunderbird.
- #133: "Ask which key to sign with" on, two signing keys, send a signed message from Thunderbird and FairEmail:
  one pick, one send.
- #140 (RC3): in gpg 2.5, add a ky768_cv25519 subkey to a key, `gpg --export-secret-subkeys` it, import it in PGPony
  and decrypt a message gpg encrypted to that subkey. Then export the key from PGPony with GnuPG format on, import it
  into a fresh gpg home and decrypt there.
- #143 (RC3): a key with two identities, the account on the second one. In Thunderbird's account settings choose
  the key: the picker lists it with the second address, and a signed message sends without the mismatch error.
  Same with the account on the first identity, and in FairEmail.
- #141 (RC3): sign a message with an ML-DSA-87 key. The signature says SHA-512 and verifies in PGPony and on iOS;
  an ML-DSA-65 signature still says SHA-256.
- Item 9: a key pair with an offline primary in PGPony. In gpg, add a signing subkey (or move one to the YubiKey with
  keytocard) and export the public key only. Import it in PGPony: the result says one subkey was added, Key Details
  lists it with its secret not on this device, and signing still uses the subkey whose secret is on the phone.
- K-9 or FairEmail: open a message signed by a key PGPony doesn't have, tap the sender, look the key up, import it;
  the signature then verifies. Also: Close without importing (the mail app shows the key as missing still), and
  the same tap with offline mode on (the sheet says so; nothing is fetched). The imported key shows in Keys in the
  main app without a restart.
