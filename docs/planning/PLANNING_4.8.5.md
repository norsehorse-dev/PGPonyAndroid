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
