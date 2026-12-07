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
or moved to a security key is usually shared as the public key alone. Added on Kevin's choice, with the iOS fix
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

DECIDED (Kevin, 5 December 2026): RC2.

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

DECIDED (Kevin, 6 December 2026): RC2. The recovery code screen always blocks screenshots, and a new setting blocks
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

DECIDED (Kevin, 6 December 2026): Arabic goes in. Plan: merge #138 as it is (credit stays with the PR), then one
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
- Item 9: a key pair with an offline primary in PGPony. In gpg, add a signing subkey (or move one to the YubiKey with
  keytocard) and export the public key only. Import it in PGPony: the result says one subkey was added, Key Details
  lists it with its secret not on this device, and signing still uses the subkey whose secret is on the phone.
- K-9 or FairEmail: open a message signed by a key PGPony doesn't have, tap the sender, look the key up, import it;
  the signature then verifies. Also: Close without importing (the mail app shows the key as missing still), and
  the same tap with offline mode on (the sheet says so; nothing is fetched). The imported key shows in Keys in the
  main app without a restart.
