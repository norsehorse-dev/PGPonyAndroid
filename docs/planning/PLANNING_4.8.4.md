# PGPony Android 4.8.4

A patch release for #116, which 4.8.3 shipped as fixed and was not: decrypting through the OpenPGP API with an
ML-DSA key still failed on a phone with any other key pair, and encrypting through the API to a v4 key with an
ML-KEM-768 subkey never used that subkey. It also fixes Verify calling an unreadable signature file too large,
and the security key PIN fields that took only digits, and brings three small 4.9.0 items forward: choosing the
SSH authentication subkey, hiding bottom bar tabs, and choosing the signature hash. The Password Store now points
to PassPony. versionCode 484, versionName 4.8.4.

## 1. Decrypting with ML-DSA and v4 ML-KEM-768 keys through the API (#116)

What 4.8.3 missed: Bouncy Castle reads no recipient key ID from these keys' session-key packets, so
recipientKeyIDs is empty for the message. With no IDs, the API's decrypt counted every ring as addressed, and 4.8.3
looked for the raw key the message names only when no ring was addressed. On a phone with any other key pair there
always was one, so the raw key was never tried and the mail app got an error. ApiCompositeDecryptTest tested the
lookup and the decrypt but not the routing in PGPonyOpenPgpService, and the release was not tried with a mail app
before the tag.

Fix: the raw key the message names (CompositeDecryptor.addressedRawRings) is found first. When there is one, it is
the matched key (its passphrase is the one asked for) and only its own classical rings ride along. The test now
pins that Bouncy Castle gives no key IDs for these messages, and covers ML-DSA-87 with ML-KEM-1024.

## 2. Encrypting through the API to a v4 ML-KEM-768 key (#116)

The reporter's table: a v4 Ed25519 key with an ML-KEM-768+X25519 encryption subkey failed through the API for
encryption too. Bouncy Castle loads such a key without that subkey, and the API put every recipient in the ring
list, so it encrypted to the classical subkey, or failed when the key had none. The Encrypt tab sends these keys on
the v4 channel. The API now does the same (ProviderRecipients, the same split as ShareRecipients), in the streaming
path, with an ML-DSA signer, and for sign-and-encrypt with a security key.

## 3. Verify says a signature file it couldn't read is too large

Reported by email (4.8.3, Redmi Note 13 5G), with screenshots: a 265-byte .asc picked on Verify gave
"That file is too large to be a detached signature." readAtMost returns null both when a file goes over the limit
and when the read throws, and Verify reads null as too large. The multi-file pick has the same gap: a signature
that can't be read is sorted as data, so the pick ends with "Pick both the original file and its signature."

Fix: readBounded returns Ok, TooLarge or Unreadable with the reason. Verify says it couldn't read the file and why
(verify_file_error_unreadable, all 11 locales). In a multi-file pick a file that can't be read is named in that
error when no signature is left. readAtMost keeps its null for the decrypt paths, which fall back to streaming.

## 4. Alphanumeric security key PINs

Reported Dec 2 2026 by email (4.8.2, OnePlus, Android 17): a YubiKey with an alphanumeric PIN can't be used. The
OpenPGP card takes any bytes as a PIN (GnuPG sends UTF-8), but some of PGPony's PIN fields drop everything that
isn't a digit:

- Card management (CardManagementScreen.PinField): change admin PIN, and unblock with the admin PIN plus the new
  user PIN. Every field filters with isDigit.
- Generate on card (CardKeygenScreen): the admin and user PIN fields filter with isDigit.
- Password Store entries (PassEntryScreen): the Card PIN (PW1) field's callback filters with isDigit, so a pass
  entry on a YubiKey with an alphanumeric PIN can't be decrypted. This is where the report came from.

Every other card PIN field already takes any text (checked for isDigit and digit filters across the app).
Fix: take any characters in those fields, on the password keyboard, and check the minimums (6 for PW1, 8 for PW3)
against the UTF-8 byte length the card counts. The hints and errors that say "digits" (card_mgmt_admin_hint,
card_mgmt_unblock_hint, card_mgmt_error_admin_short, card_mgmt_error_user_short) say "characters" in all 11
locales. Test: change a PIN to one with letters and a non-ASCII character in PGPony, then sign and decrypt with it
in PGPony and on the desktop with GnuPG.

## 5. Choosing the SSH authentication subkey (#124)

Request (Nov 17 2026, a tester who uses SSH through OkcAgent): choose which authentication subkey SSH uses.
SshAuth.authSubkey takes the newest authentication-only subkey that is bound, not revoked and not expired, so
today the only way to steer it is to let the others expire, which is what the tester does.

What it does: a per-key choice in Key Details, shown when the key has more than one usable authentication
subkey ("Use for SSH"), stored like the signing pin (SigningSubkeyPins, 4.7.0 #82) in its own pin file and read
by SshAuth.authSubkey, so SshAuthenticationService and the Key Details SSH line both follow it. When the chosen subkey stops being usable
(revoked, expired, removed) it falls back to today's rule. Like the signing pin, full backup and pairing don't
carry it yet; both pins get carried together in a later release. New strings in every shipped language.

## 6. Hiding bottom bar tabs (#127)

Request (Nov 18 2026): hide bottom bar tabs a user doesn't use (Contacts, for example). A Settings list of the
tabs with a switch each (Encrypt, Decrypt, Exchange) and the order kept. Keyring and Settings always show:
Keyring is home, and Settings is where a hidden tab comes back. Themes, the other half of the request, stay in 4.9.0. New strings in every
shipped language.

## 7. Choosing the signature hash

Request (Nov 19 2026, by email): an Ed25519 key's clear-signed text shows "Hash: SHA256", and the user would rather
sign with SHA-512.

Today SigningService signs with SHA-256 (DEFAULT_HASH_ALGORITHM) for clear-signed, detached and inline signatures,
and EcCurveOid.signatureHash raises it only where needed: SHA-384 or SHA-512 for ECDSA on the longer curves, SHA-512
for Ed448. Signatures inside encrypted messages take RecipientPreferences.hashFor, which already picks SHA-512 when
every recipient lists it. Keys made in PGPony list SHA-256 first in their hash preferences, so following the signer's
own preferences would not change anything for them. SHA-256 with Ed25519 is sound (RFC 9580 asks for at least 256
bits); this is a preference, not a fix.

What it does:

- Settings, PGP output: "Signature hash", SHA-256 (default) or SHA-512 (SignatureHashPref). Stored in its own
  file and read on every signature, so the app and the mail-app process agree.
- The choice goes in as the requested hash to EcCurveOid.signatureHash, so ECDSA and Ed448 are still raised when
  their curve needs more.
- Covers clear-signed, detached and inline signatures by a key on the phone: in the app, Quick Action, Process
  Text, sharing, and signing through the OpenPGP API for mail apps. The PGP/MIME micalg value is read from the
  signature (provider/Micalg.kt), so it follows.
- Sign and encrypt: unchanged. RecipientPreferences.hashFor already picks SHA-512 when every recipient lists it.
- Security keys keep SHA-256 in 4.8.4 (CardPGPContentSigner). SHA-512 on cards waits until Ed25519, ECDSA and RSA
  cards are each checked with a SHA-512 digest; the setting's help text says so.
- ML-DSA signatures keep their own fixed hash.

Testing: SignatureHashPrefTest (both settings for Ed25519, ECDSA P-384 still SHA-384, the stored value). On the
phone: a clear-signed message with each setting verifies in gpg with a matching Hash header, and a signed mail
from a mail app with SHA-512 verifies. New strings in every shipped language. PGPony iOS and PGPony Desktop get
the same setting for parity.

## 8. Pointing Password Store users to PassPony

PGPony's Password Store reads pass stores in place and stays as it is: no new pass features. PassPony is the pass
app (autofill, editing, git sync, one-time codes, and since 3.0 PGPony as its key app), but PGPony mentioned it only
in More from NorseHorse. Users kept asking PGPony for pass features (autofill, Dec 2 2026, by email).

What it does (PassPonyNotice.kt):

- Settings, Password Store: a short line with buttons under the toggle, always shown.
- The first time the Password Store is turned on: a dialog saying the same, with the PassPony button or "Keep using
  PGPony's reader". Shown once.
- The Password Store list (and its empty state): a card at the top, with Hide. A hidden card comes back after the
  next PGPony update.
- The button opens PassPony when it is installed (a manifest query for com.passpony.android), and passpony.app
  otherwise, which links to every place PassPony is published.
- No banner on an entry: someone opening an entry needs the password, not a pitch.
- The wording promises nothing about security keys through PassPony's key app, which isn't tested yet.

New strings in every shipped language.

## 9. A clearer error when a mail app asks for a key PGPony doesn't have

Found while testing 4.8.4: a signed send from FairEmail sometimes failed with "Key not found in the PGPony keyring.
Keyserver download through the provider arrives in a later release phase", and worked when sent again. FairEmail
asks for the signing key it saved for the identity (ACTION_GET_KEY with EXTRA_KEY_ID) before every signed send.
When that key is no longer in PGPony (deleted or replaced), it gets this error, clears the saved key, and on the
next try asks PGPony to pick one (ACTION_GET_SIGN_KEY_ID), so the retry works. The lookup was right; the message
was a leftover from development and said nothing about the cause. It now names the key ID and says to send again
and pick the key. A request by address that finds nothing says to import the key.

## Device checks before the tag

With at least one other key pair on the phone, from FairEmail or K-9:
- decrypt a message to an ML-DSA-65 key (protected), wrong passphrase first;
- decrypt a message to an ML-DSA-87 key;
- decrypt a message to a v4 ML-KEM-768 key;
- encrypt to the v4 ML-KEM-768 key from the mail app, then decrypt it in PGPony;
- a standard Ed25519 key still decrypts and encrypts.

In PGPony:
- Key Details on a key pair with two authentication subkeys shows Use for SSH; pick the older one, check the SSH
  public key line changes, and ssh through OkcAgent signs with it; revoke it and SSH goes back to the newest;
- Settings, Appearance: hide Exchange and Encrypt, the bar keeps the order; bring them back;
- Password Store: turn it on for the first time (dialog once), the Settings line, the store list card and Hide,
  with PassPony installed (Open PassPony) and not installed (passpony.app);
- Settings, PGP output: Signature hash SHA-512, clear-sign and check the Hash header in gpg; back to SHA-256;
- Verify with a signature file from a mail app's attachment, and from Files;
- change the security key's user PIN to one with letters, decrypt a Password Store entry with it, sign and decrypt
  with it, then change it back (also check the admin PIN change and Generate on Card take letters).
