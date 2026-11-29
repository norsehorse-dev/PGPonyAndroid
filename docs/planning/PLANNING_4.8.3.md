# PGPony Android 4.8.3

A patch release for two issues found while closing out the issue list after 4.8.2, and one from a Play review. versionCode 483,
versionName 4.8.3. Released straight from a device-tested build, as 4.8.2 was, through the reproducibility gate.

## 1. ML-DSA and v4 ML-KEM-768 keys through the OpenPGP API (#116)

A message to an ML-DSA key's ML-KEM subkey, or to a v4 key's ML-KEM-768 (algorithm 35) subkey, decrypted in
PGPony but failed when FairEmail, K-9 Mail or Thunderbird asked for it through the OpenPGP API. Neither key is a
Bouncy Castle ring. The in-app decrypt passes the raw key to the composite path (compositePrimaryRings); the API's
decrypt offered only the rings Bouncy Castle loads, so it found no key and answered "None of your PGPony keys can
decrypt this message".

Fix: the API's decrypt loads the same rings the in-app decrypt does (an ML-DSA key's classical encryption
subkeys through their carrier ring), and when no ring is addressed it picks the raw key the message's composite
PKESK names (CompositeDecryptor.addressedRawRings, by fingerprint or v3 key ID), asks for that key's passphrase
when it is protected, and passes the raw key to decryptStream. A wrong passphrase asks again, as for other keys.
Tests: ApiCompositeDecryptTest (an ML-DSA key among two, a v4 ML-KEM-768 key, a classical message naming none).

## 2. The Last checked row in Key Details (#90)

When a key server check found the key on none of the lookup servers, "not on" followed by every server took the
row's whole width and pushed the "Last checked" label off it. The answer now sits on its own lines under the
label.

## 3. Secret keys exported from GnuPG 2.5 with a Kyber subkey (Play review, then a report by email)

A LibrePGP v5 secret key from gpg 2.5.24 (Ed448 primary, ky1024_cv448 encryption subkey, Ed448 signing subkey,
v4 Ed25519 authentication subkey) imported as its primary alone, labelled Ed25519+Cv25519 and OpenPGP v4.

Cause: gpg does not export a composite secret as OpenPGP key material. It writes a GNU S2K (type 101, mode 3,
gpg's 1003) and gpg-agent's S-expression, with the ECC half under openpgp-s2k3-ocb-aes and the ML-KEM half in the
clear. After a GNU S2K Bouncy Castle still reads eight octets as an IV, four as the v5 octet count, then the
material and a two-octet checksum. On gpg's packet the count comes out of the middle of the S-expression, the
packet throws, and PGPSecretKeyRing drops that subkey and every packet after it without an error. The public half
of the same key imported whole, so a v4 subkey under a v5 primary is not part of the problem.

Fix (GnuCompositeSecret): at the import boundary the subkey is put in the layout Bouncy Castle parses (eight zero
octets before the length, two after the S-expression) and taken back out at the export boundary, as
LibrePGPV5Interop does for an unprotected composite. The stored subkey is gpg's S-expression, so:

- nothing is unlocked at import and no passphrase is asked for there;
- CompositeLibrePGPKeyMaterial.extractFromPacket reads it when a message is decrypted: the ECC scalar through
  AES-128-OCB (the framing LibrePGPGnuSecretExport already writes), the ML-KEM secret as the 64-octet seed when
  gpg gave one (2.5.24 with libgcrypt 1.12) and as the expanded key otherwise, which Bouncy Castle's ML-KEM
  private key also takes;
- changePassphrase and the export under a passphrase re-protect the ECC half in gpg's own protection and keep the
  rest of the S-expression octet for octet;
- the plain export and the export for gpg both give the subkey back as gpg wrote it.

Entry points covered: importArmoredKey, importKeyData (so stored keys reload), explodeToArmoredKeys (backups and
multi-key files), SecretKeyCheck through LibrePGPV5Interop.toBcFormat.

Labels: with its subkeys the key is detected as ML-KEM-1024+X448 (LibrePGP). KeyAlgorithmLabel names a stored
Ed25519+Cv25519 key with a 64-digit fingerprint from the key itself, since KeyAlgorithm maps legacy EdDSA to
Ed25519 whatever the curve. The Format row in Key Details reads "LibrePGP v5" for a v5 key (one string, not
translated).

Tests: GnuCompositeSecretTest (protected and unprotected, 768 and 1024, the seed, wrong and missing passphrase,
stored key reload, both exports packet for packet, a split file, passphrase change, removal and addition, export
under a passphrase). The reported key was run through the same paths by hand and is not in the repository.

Not in this release: PGPony for iOS and PGPony Desktop read the same file the old way. A v5 key shows the trailing
end of its fingerprint as its key ID (PGPKeyEntity.longKeyId goes by isV6Key), which is the v4 rule.

Device checks before the tag: import the gpg export, see all three subkeys in Key Details, decrypt a message gpg
encrypted to it, change the passphrase, export and import the result into gpg 2.5. Import the file again over a
copy that an earlier version imported as the primary alone and see whether the subkeys are added.
