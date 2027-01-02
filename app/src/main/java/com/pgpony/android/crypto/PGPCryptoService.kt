// PGPCryptoService.kt
// PGPony Android
//
// Core cryptographic service wrapping Bouncy Castle for all OpenPGP operations.
// This is the Android equivalent of iOS PGPService.swift + OpenPGPPacketParser +
// OpenPGPPacketBuilder + Cv25519ECDHService + AEADService + Argon2Service.
//
// Bouncy Castle handles natively what iOS needed 5+ custom services for:
//   - RSA, Ed25519, Cv25519 key gen/import/export
//   - SEIPD v1 (CFB) and SEIPDv2 (AEAD OCB) decrypt
//   - Argon2id S2K (type 4) for v6 keys
//   - Ed25519 signing with issuer fingerprint subpacket
//   - Cv25519 MPI byte ordering (no manual reversal needed)
//   - AES Key Wrap for ECDH session keys
//   - Zlib/BZip2 decompression

package com.pgpony.android.crypto

import org.bouncycastle.bcpg.ArmoredInputStream
import org.bouncycastle.bcpg.ArmoredOutputStream
import org.bouncycastle.bcpg.HashAlgorithmTags
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags
import org.bouncycastle.bcpg.sig.IssuerFingerprint
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.openpgp.*
import org.bouncycastle.openpgp.jcajce.JcaPGPObjectFactory
import org.bouncycastle.openpgp.operator.jcajce.JcaKeyFingerprintCalculator
import org.bouncycastle.openpgp.operator.jcajce.JcaPGPContentSignerBuilder
import org.bouncycastle.openpgp.operator.jcajce.JcaPGPDigestCalculatorProviderBuilder
import org.bouncycastle.openpgp.operator.jcajce.JcePBESecretKeyEncryptorBuilder
import org.bouncycastle.openpgp.operator.jcajce.JcePBESecretKeyDecryptorBuilder
import org.bouncycastle.openpgp.operator.jcajce.JcePublicKeyKeyEncryptionMethodGenerator
import org.bouncycastle.openpgp.operator.jcajce.JcePublicKeyDataDecryptorFactoryBuilder
import org.bouncycastle.openpgp.operator.jcajce.JcePGPDataEncryptorBuilder
import org.bouncycastle.openpgp.operator.jcajce.JcaPGPContentVerifierBuilderProvider
import org.bouncycastle.openpgp.operator.bc.BcPGPKeyPair
import com.pgpony.android.crypto.card.CardPGPContentSignerBuilder
import com.pgpony.android.crypto.card.OpenPgpCardSession
import com.pgpony.android.crypto.pqc.CompositeKeyGen
import com.pgpony.android.crypto.pqc.LibrePGPGnuSecretExport
import com.pgpony.android.crypto.pqc.LibrePGPV5Interop
import com.pgpony.android.data.ArmorCommentHeader
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.security.SecureRandom
import java.security.Security
import java.util.Date

// ── Phase A7 Fix: ASCII armor configuration ────────────────────────────

/**
 * Strip the default "Version: BCPG v@RELEASE_NAME@" header from an
 * ArmoredOutputStream and apply the user-configured "Comment:" header.
 *
 * Why the Version strip is needed: bcpg-jdk18on:1.78.1 emits a Version
 * header in every armored block, populated from its build-time
 * RELEASE_NAME substitution. That substitution doesn't actually run for
 * the published JAR, so the literal placeholder string ends up in our
 * output. GnuPG warns ("invalid armor header") but still accepts the
 * key; cosmetically it looks broken. We always remove it.
 *
 * The Comment header is now user-configurable (Settings → "Include
 * comment in PGP output"). ArmorCommentHeader.current holds the
 * already-validated value, or null when the user has turned the comment
 * off or cleared it — in which case no Comment header is written. RFC
 * 4880 §6.2 allows arbitrary Comment headers; GnuPG, Sequoia, and
 * ProtonMail all parse (and ignore) them without complaint, and the
 * blank-line separator after the headers is emitted unconditionally by
 * bcpg 1.78.1, so an empty header set is still valid armor.
 *
 * Applied at every MESSAGE-style ArmoredOutputStream construction site
 * in this file (encrypt / sign / encrypt-and-sign). Exported keys use
 * stripVersionClean() instead — they must stay comment-free.
 *
 * NOTE: RevocationService.kt keeps its own copy of the version-strip
 * extension to avoid an inter-file dependency for a small helper; that
 * path is not affected by this user setting.
 */
private fun ArmoredOutputStream.stripVersion(): ArmoredOutputStream = apply {
    setHeader("Version", null)
    val comment = ArmorCommentHeader.current
    if (!comment.isNullOrEmpty()) {
        setHeader("Comment", comment)
    } else {
        // Defensive: ensure no Comment header survives from any prior
        // configuration of this stream. A null value removes the entry.
        setHeader("Comment", null)
    }
}

/**
 * Strip BOTH the Version and Comment headers, producing clean armor with
 * no provenance metadata. Used only for EXPORTED keys (public + secret
 * key rings). Exported public keys frequently go to keyservers, so they
 * must never carry the user's message-comment setting — keep them
 * pristine. The blank-line separator after the (now empty) header block
 * is still written by bcpg 1.78.1, so GnuPG parses the result cleanly.
 */
private fun ArmoredOutputStream.stripVersionClean(): ArmoredOutputStream = apply {
    setHeader("Version", null)
    setHeader("Comment", null)
}

/**
 * 4.0.0 Phase 9b (iOS 7.1.x parity) — strip the Version header and apply
 * the user's PUBKEY-export Comment setting. Used ONLY by
 * [PGPCryptoService.exportArmoredPublicKeyForSharing], i.e. the
 * user-facing copy / share / save of a public key. Keyserver uploads, QR
 * codes, and internal armored caches keep stripVersionClean() so they
 * stay comment-free (matching the iOS footer: "Keyserver uploads and QR
 * codes stay comment-free").
 */
private fun ArmoredOutputStream.stripVersionShareComment(): ArmoredOutputStream = apply {
    setHeader("Version", null)
    val comment = ArmorCommentHeader.pubkeyCurrent
    if (!comment.isNullOrEmpty()) {
        setHeader("Comment", comment)
    } else {
        setHeader("Comment", null)
    }
}

// ── Error Types ────────────────────────────────────────────────────────

sealed class PGPCryptoError(message: String) : Exception(message) {
    class KeyGenerationFailed(msg: String) : PGPCryptoError("Key generation failed: $msg")
    class EncryptionFailed(msg: String) : PGPCryptoError("Encryption failed: $msg")
    class DecryptionFailed(msg: String) : PGPCryptoError("Decryption failed: $msg")
    /** item 23 (#55): a truncated or corrupted message (e.g. an incomplete paste). */
    class MessageIncomplete : PGPCryptoError("The message looks incomplete. Make sure you copied the whole block, from BEGIN to END.")
    class SigningFailed(msg: String) : PGPCryptoError("Signing failed: $msg")
    class VerificationFailed(msg: String) : PGPCryptoError("Verification failed: $msg")
    class KeyNotFound : PGPCryptoError("Key not found in keyring")
    class InvalidKeyData : PGPCryptoError("Invalid key data")
    class ImportFailed(msg: String) : PGPCryptoError("Key import failed: $msg")
    class ExportFailed(msg: String) : PGPCryptoError("Key export failed: $msg")
    // Finding A/B (11A/11B): a message bounded out by a resource ceiling
    // (Argon2 memory, decompression size/depth) surfaces as this typed error
    // rather than a crash or an OOM kill.
    class ResourceLimitExceeded(msg: String) : PGPCryptoError("Message exceeds a safety limit: $msg")
    class PassphraseRequired : PGPCryptoError("Passphrase is required for this key")
    class InvalidPassphrase : PGPCryptoError("Incorrect passphrase")
    // Raised when a decrypted message's integrity protection is absent or fails
    // (SEIPDv1 MDC mismatch, SEIPDv2 AEAD tag mismatch, or a legacy unprotected
    // packet). Kept distinct from DecryptionFailed so the symmetric-path
    // wrong-passphrase remapping never masks a genuine tamper/no-MDC result.
    class IntegrityCheckFailed(msg: String) : PGPCryptoError(msg)

    /**
     * 4.1.0 - nothing on the ring opened the message's session-key packets.
     *
     * Split out of [DecryptionFailed] because the UI has something useful to
     * do with it. [hiddenRecipient] is true when the message carried a
     * wildcard PKESK (`gpg -R`): the recipient is undisclosed, so the keys
     * were TRIALLED rather than looked up, and a card-backed key - which has
     * no local private material to trial with - is the only candidate left to
     * offer the user. Sibling of DecryptionFailed rather than a subclass, so
     * the symmetric wrong-passphrase remapping in [decrypt] leaves it alone;
     * any existing `catch (e: Exception)` behaves exactly as before.
     */
    class NoMatchingKey(val hiddenRecipient: Boolean = false) : PGPCryptoError(
        if (hiddenRecipient)
            "Decryption failed: this message hides its recipient, and none of your keys opened it"
        else
            "Decryption failed: No matching decryption key found"
    )
}

// ── Result Types ───────────────────────────────────────────────────────

data class GeneratedKeyResult(
    val fingerprint: String,
    val armoredPublicKey: String,
    val armoredPrivateKey: String,
    val publicKeyData: ByteArray,
    val privateKeyData: ByteArray,
    val keyPair: PGPKeyPair? = null
)

data class DecryptResult(
    val plaintext: String,
    val data: ByteArray,
    val signatureVerified: Boolean = false,
    val signerKeyID: String? = null,
    val filename: String? = null,
    // ── 4.0.0 Phase P2b-1 (additive) — provider signature-state fields ──
    //
    // The OpenPGP API's OpenPgpSignatureResult needs to distinguish
    // "message carries no signature" from "signed by a key we don't
    // hold" (RESULT_NO_SIGNATURE vs RESULT_KEY_MISSING — the unknown-
    // signer badge in Thunderbird), and needs the signing key id even
    // when the signer is unheld. The pre-existing fields can't express
    // that: signerKeyID is only set when the signer's key IS held.
    // Both fields default so every existing call site and consumer
    // compiles unchanged.
    /** True when the decrypted stream carried signature packets at all
     *  (OnePassSignature and/or Signature), verified or not. */
    val hasSignature: Boolean = false,
    /** Raw 64-bit key id from the signature packets — populated even
     *  when the signer's key is not in the keyring. */
    val signatureKeyIDRaw: Long? = null,
    /** #46: raw 64-bit key id of the secret (sub)key that actually
     *  unwrapped the session key. Null on the symmetric path and on the
     *  composite ML-KEM path, which do not report a recipient key id. */
    val decryptingKeyIdRaw: Long? = null,
    /** #30/#31: set when the decrypted inner payload is an inline one-pass
     *  COMPOSITE (ML-DSA + EdDSA) signed message. BouncyCastle cannot parse
     *  those, so [data] holds the extracted literal and the caller verifies the
     *  signature over [compositeInlineBytes] with CompositeSignerGate.verifyInline,
     *  which also grades the signer. */
    val compositeInline: Boolean = false,
    val compositeInlineBytes: ByteArray? = null,
    val compositeClaimedSignerFp: String? = null,
    /** item 11 (#54 Finding C): signer trust grade. VERIFIED only when the
     *  crypto check passed AND the signer key is unrevoked, unexpired, and
     *  sign-flagged. [signatureVerified] is now (signerStatus == VERIFIED). */
    val signerStatus: SignerStatus = SignerStatus.NONE,
    /** 4.7.0 (#64, SOP): every signature packet in the message, encoded, in
     *  order. The fields above grade only the first; a caller that reports each
     *  signature (the SOP wrapper) verifies these against [data] itself. */
    val signaturePackets: List<ByteArray> = emptyList(),
    /** 3.0.0 (5d-3): label of the signer key ("RSA 1024", "DSA") when the
     *  signature verified but the key is weak; the screen warns about it. */
    val signerWeakKey: String? = null,
    /** 3.0.0 (5d-3): label of the held key that decrypted the message when
     *  that key is weak; the screen warns about it. */
    val decryptionWeakKey: String? = null,
    /** Fingerprint (hex uppercase) of the exact key the graded signature
     *  verified under; null when no held key's signature verified. Identify
     *  the signer by this, not by [signerKeyID]. */
    val signingKeyFingerprint: String? = null,
    /** Primary fingerprint (hex uppercase) of the certificate that validly
     *  holds that key; null when unknown. */
    val signerPrimaryFingerprint: String? = null,
    /** 4.8.0 (desktop 3.1.0 plan 3d, SOP): the literal data fields a LibrePGP
     *  v5 signature hashes (LibrePgpV5Sig.literalExtra: format, raw file name,
     *  date), read from the decrypted literal packet. Lets a caller that checks
     *  each of [signaturePackets] itself verify a v5 one; null when the message
     *  had no literal packet the walk read (the composite paths). */
    val literalExtra: ByteArray? = null
)

/**
 * 4.0.0 Phase P2d — result of [PGPCryptoService.decryptStream]: the
 * plaintext went to the caller's OutputStream, so this carries only
 * the byte count plus the same metadata/signature fields as
 * [DecryptResult].
 */
data class DecryptStreamResult(
    val bytesWritten: Long,
    val filename: String?,
    val signatureVerified: Boolean,
    val signerKeyID: String?,
    val hasSignature: Boolean,
    val signatureKeyIDRaw: Long?,
    val signerStatus: SignerStatus = SignerStatus.NONE,
    /** #30/#31: set when the decrypted inner payload is an inline one-pass
     *  COMPOSITE (ML-DSA + EdDSA) signed message. BouncyCastle cannot parse
     *  those, so the streaming path (like [DecryptResult]) hands the extracted
     *  literal to [output] and the caller verifies the signature over
     *  [compositeInlineBytes] with CompositeSignerGate.verifyInline, which
     *  also grades the signer. */
    val compositeInline: Boolean = false,
    val compositeInlineBytes: ByteArray? = null,
    val compositeClaimedSignerFp: String? = null,
    /** 4.7.0 (item 23): a composite inline message read as it streamed; graded
     *  with CompositeSignerGate.verifyStreamed instead of [compositeInlineBytes]. */
    val compositeStreamed: com.pgpony.android.crypto.pqc.CompositeInlineStreamReader.Result? = null,
    /** 4.7.0 (#64, SOP): see [DecryptResult.signaturePackets]. */
    val signaturePackets: List<ByteArray> = emptyList(),
    /** 3.0.0 (5d-3): see [DecryptResult.signerWeakKey]. */
    val signerWeakKey: String? = null,
    /** See [DecryptResult.signingKeyFingerprint]. */
    val signingKeyFingerprint: String? = null,
    /** See [DecryptResult.signerPrimaryFingerprint]. */
    val signerPrimaryFingerprint: String? = null,
    /** 4.7.0 (item 48, #79): see [DecryptResult.decryptingKeyIdRaw]; set on
     *  the classical public-key path. */
    val decryptingKeyIdRaw: Long? = null,
    /** 4.8.0: see [DecryptResult.literalExtra]. */
    val literalExtra: ByteArray? = null
)


data class ImportResult(
    val fingerprint: String,
    val userID: String,
    val algorithm: KeyAlgorithm,
    val hasPrivateKey: Boolean,
    val creationDate: Date,
    val publicKeyRing: PGPPublicKeyRing?,
    val secretKeyRing: PGPSecretKeyRing?,
    /** 4.7.0 (item 22): set when the primary's secret is not in the data
     *  (GnuPG offline primary, or divert-to-card); null otherwise. */
    val primaryStub: OfflineStub.Kind? = null
)

// ── Crypto Service ─────────────────────────────────────────────────────

/** §4.5 (#22): a signing-capable key the user can choose in SignAsSheet. */
data class SigningKeyOption(
    val keyId: Long,
    val keyIdHex: String,
    val isPrimary: Boolean,
    val algorithmLabel: String,
    /** 4.7.0 (item 46): hex uppercase, what a Use for signing pin stores. */
    val fingerprint: String = "",
    /** 4.7.0 (item 46): creation time, epoch ms, shown in the chooser. */
    val createdAt: Long = 0L
)

/** item 13 (#36): one encryption-key choice for a recipient's subkey picker;
 *  the first option is the automatic pick [findEncryptionKey] uses. */
data class EncryptionKeyOption(
    val keyId: Long,
    val keyIdHex: String,
    val isPrimary: Boolean,
    val isPostQuantum: Boolean,
    val algorithmLabel: String
)

class PGPCryptoService private constructor() {

    companion object {
        val shared = PGPCryptoService()

        // 4.4.1 (#36, Umotas): OCB chunk size as a RAW power of two. BC's
        // setWithAEAD second arg is the exponent (block = 1 shl pow), minimum
        // 6, and BC writes the RFC 9580 chunk-size octet as (pow - 6). This
        // was 6, i.e. 64-byte chunks (RFC octet 0), so OCB appended a 16-byte
        // authentication tag every 64 bytes: ~25% size bloat on v6 encryption.
        // 16 = 64 KiB chunks (RFC octet 10), matching the streaming buffer and
        // dropping tag overhead to ~0.02%. Decrypt reads the size from the
        // packet, so older 64-byte-chunk files still open.
        private const val AEAD_CHUNK_POW = 16

        init {
            // Register Bouncy Castle as a security provider
            if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
                Security.addProvider(BouncyCastleProvider())
            }
        }
    }

    // ── Key Generation ─────────────────────────────────────────────────

    /**
     * Generate a PGP key pair.
     *
     * For RSA: generates RSA signing key + RSA encryption subkey.
     * For Ed25519: generates Ed25519 signing key + Cv25519 (X25519) encryption subkey.
     *
     * Matches iOS PGPService.generateKeyPair behavior.
     */
    fun generateKeyPair(
        name: String,
        email: String,
        algorithm: KeyAlgorithm,
        passphrase: String?,
        expirationSeconds: Long? = null,
        includeDefaultEncryptionSubkey: Boolean = true
    ): GeneratedKeyResult {
        val userID = com.pgpony.android.data.PGPKeyEntity.composeUserID(name, email)
        val creationDate = Date()

        // Each branch yields the (secret, public) key rings. RSA/Ed25519 (v4)
        // still go through their PGPKeyRingGenerator builders unchanged; v6
        // uses BC 1.84's high-level OpenPGPKeyGenerator and returns rings
        // directly (see buildV6Ed25519X25519KeyRings).
        val (secretKeyRing, publicKeyRing) = when (algorithm) {
            KeyAlgorithm.RSA_2048 ->
                buildRSAKeyRingGenerator(userID, 2048, passphrase, creationDate, expirationSeconds).let {
                    it.generateSecretKeyRing() to it.generatePublicKeyRing()
                }
            // 4.9.0 (item 15): the encryption subkey takes the primary's size, as below.
            KeyAlgorithm.RSA_3072 ->
                buildRSAKeyRingGenerator(userID, 3072, passphrase, creationDate, expirationSeconds).let {
                    it.generateSecretKeyRing() to it.generatePublicKeyRing()
                }
            KeyAlgorithm.RSA_4096 ->
                buildRSAKeyRingGenerator(userID, 4096, passphrase, creationDate, expirationSeconds).let {
                    it.generateSecretKeyRing() to it.generatePublicKeyRing()
                }
            KeyAlgorithm.ED25519_CV25519 ->
                buildEd25519KeyRingGenerator(userID, passphrase, creationDate, expirationSeconds).let {
                    it.generateSecretKeyRing() to it.generatePublicKeyRing()
                }
            // 4.8.0 (4l, #109): v4 ECDSA + ECDH on brainpool or secp256k1.
            // 4.8.0 RC8 (#109): and on NIST P-256, P-384 or P-521.
            KeyAlgorithm.ECDSA_NIST_P256,
            KeyAlgorithm.ECDSA_NIST_P384,
            KeyAlgorithm.ECDSA_NIST_P521,
            KeyAlgorithm.ECDSA_BRAINPOOL_P256,
            KeyAlgorithm.ECDSA_BRAINPOOL_P384,
            KeyAlgorithm.ECDSA_BRAINPOOL_P512,
            KeyAlgorithm.ECDSA_SECP256K1 ->
                buildEcdsaKeyRingGenerator(userID, algorithm, passphrase, creationDate, expirationSeconds).let {
                    it.generateSecretKeyRing() to it.generatePublicKeyRing()
                }
            KeyAlgorithm.V6_ED25519 ->
                buildV6Ed25519X25519KeyRings(userID, passphrase, creationDate, expirationSeconds)
            KeyAlgorithm.MLKEM768_X25519_V6 -> {
                // IETF composite (v6). CompositeKeyGen protects the composite
                // subkey when a passphrase is supplied (AEAD/OCB + Argon2id, S2K
                // usage 253) — round-trip tested — so protected keygen is
                // supported end to end.
                val base = buildV6Ed25519X25519KeyRings(userID, passphrase, creationDate, expirationSeconds)
                val ring = com.pgpony.android.crypto.pqc.CompositeKeyGen.addCompositeSubkey(
                    base.first, com.pgpony.android.crypto.pqc.CompositeKeyGen.Scheme.IETF_V6,
                    passphrase, creationTime = creationDate, expirationSeconds = expirationSeconds
                )
                ring to com.pgpony.android.crypto.pqc.CompositeKeyGen.publicRingOf(ring)
            }
            KeyAlgorithm.MLKEM768_X25519_LIBREPGP -> {
                // LibrePGP composite (v5): CompositeKeyGen protects the subkey
                // (AES-256-CFB, S2K usage 254) when a passphrase is supplied.
                val baseSec = librePgpBase(
                    buildEd25519KeyRingGenerator(userID, passphrase, creationDate, expirationSeconds)
                        .generateSecretKeyRing(),
                    includeDefaultEncryptionSubkey
                )
                val ring = com.pgpony.android.crypto.pqc.CompositeKeyGen.addCompositeSubkey(
                    baseSec, com.pgpony.android.crypto.pqc.CompositeKeyGen.Scheme.LIBREPGP_V5,
                    passphrase, creationTime = creationDate
                )
                ring to com.pgpony.android.crypto.pqc.CompositeKeyGen.publicRingOf(ring)
            }
            KeyAlgorithm.MLKEM1024_X448_V6 -> {
                // IETF composite (v6), ML-KEM-1024 + X448 (algo 36). Same graft
                // as the 768 case, driven by the IETF_1024 suite.
                val base = buildV6Ed25519X25519KeyRings(userID, passphrase, creationDate, expirationSeconds)
                val ring = com.pgpony.android.crypto.pqc.CompositeKeyGen.addCompositeSubkey(
                    base.first, com.pgpony.android.crypto.pqc.CompositeSuite.IETF_1024,
                    passphrase, creationTime = creationDate, expirationSeconds = expirationSeconds
                )
                ring to com.pgpony.android.crypto.pqc.CompositeKeyGen.publicRingOf(ring)
            }
            KeyAlgorithm.MLKEM768_BP256_LIBREPGP -> {
                // 4.6.0 (item 13): LibrePGP ML-KEM-768 + brainpoolP256r1.
                val baseSec = librePgpBase(
                    buildEd25519KeyRingGenerator(userID, passphrase, creationDate, expirationSeconds)
                        .generateSecretKeyRing(),
                    includeDefaultEncryptionSubkey
                )
                val ring = com.pgpony.android.crypto.pqc.CompositeKeyGen.addCompositeSubkey(
                    baseSec, com.pgpony.android.crypto.pqc.CompositeSuite.LIBREPGP_768_BP256,
                    passphrase, creationTime = creationDate
                )
                ring to com.pgpony.android.crypto.pqc.CompositeKeyGen.publicRingOf(ring)
            }
            KeyAlgorithm.MLKEM1024_X448_LIBREPGP -> {
                // LibrePGP composite (v5), Kyber-1024 + X448, driven by the
                // LIBREPGP_1024 suite (v4 EdDSA primary + v5 composite subkey).
                val baseSec = librePgpBase(
                    buildEd25519KeyRingGenerator(userID, passphrase, creationDate, expirationSeconds)
                        .generateSecretKeyRing(),
                    includeDefaultEncryptionSubkey
                )
                val ring = com.pgpony.android.crypto.pqc.CompositeKeyGen.addCompositeSubkey(
                    baseSec, com.pgpony.android.crypto.pqc.CompositeSuite.LIBREPGP_1024,
                    passphrase, creationTime = creationDate
                )
                ring to com.pgpony.android.crypto.pqc.CompositeKeyGen.publicRingOf(ring)
            }
            else -> throw PGPCryptoError.KeyGenerationFailed("Cannot generate ${algorithm.displayName} keys — import only")
        }

        val fingerprint = fingerprintHex(publicKeyRing.publicKey)
        val armoredPublic = armorPublicKeyRing(publicKeyRing)
        val armoredPrivate = armorSecretKeyRing(secretKeyRing)

        val publicBytes = publicKeyRing.encoded
        val privateBytes = secretKeyRing.encoded

        return GeneratedKeyResult(
            fingerprint = fingerprint,
            armoredPublicKey = armoredPublic,
            armoredPrivateKey = armoredPrivate,
            publicKeyData = publicBytes,
            privateKeyData = privateBytes
        )
    }

    private fun buildRSAKeyRingGenerator(
        userID: String,
        bits: Int,
        passphrase: String?,
        creationDate: Date,
        expirationSeconds: Long?,
        // 4.8.0 RC11 (#109): the composer's "Primary certifies only" passes CAN_CERTIFY alone.
        primaryKeyFlags: Int = PGPKeyFlags.CAN_SIGN or PGPKeyFlags.CAN_CERTIFY
    ): PGPKeyRingGenerator {
        val rsaGen = org.bouncycastle.crypto.generators.RSAKeyPairGenerator()
        rsaGen.init(org.bouncycastle.crypto.params.RSAKeyGenerationParameters(
            java.math.BigInteger.valueOf(65537), SecureRandom(), bits, 80
        ))

        val masterBcKeyPair = rsaGen.generateKeyPair()
        val masterKeyPair = BcPGPKeyPair(PublicKeyAlgorithmTags.RSA_GENERAL, masterBcKeyPair, creationDate)

        // Encryption subkey
        val encBcKeyPair = rsaGen.generateKeyPair()
        val encKeyPair = BcPGPKeyPair(PublicKeyAlgorithmTags.RSA_GENERAL, encBcKeyPair, creationDate)

        val sigHashGen = PGPSignatureSubpacketGenerator()
        sigHashGen.setKeyFlags(false, primaryKeyFlags) // 4.8.0 RC11 (#109)
        sigHashGen.setPreferredSymmetricAlgorithms(false, intArrayOf(
            SymmetricKeyAlgorithmTags.AES_256,
            SymmetricKeyAlgorithmTags.AES_192,
            SymmetricKeyAlgorithmTags.AES_128
        ))
        sigHashGen.setPreferredHashAlgorithms(false, intArrayOf(
            HashAlgorithmTags.SHA256,
            HashAlgorithmTags.SHA384,
            HashAlgorithmTags.SHA512
        ))
        if (expirationSeconds != null) {
            sigHashGen.setKeyExpirationTime(false, expirationSeconds)
        }

        val encHashGen = PGPSignatureSubpacketGenerator()
        encHashGen.setKeyFlags(false,
            PGPKeyFlags.CAN_ENCRYPT_COMMS or PGPKeyFlags.CAN_ENCRYPT_STORAGE)

        val encryptor = passphrase?.let {
            S2kPolicy.v4EncryptorBuilder() // 4.6.0 (item 17.6)
                .build(it.toCharArray())
        }

        val certSigGen = org.bouncycastle.openpgp.operator.bc.BcPGPContentSignerBuilder(
            masterKeyPair.publicKey.algorithm,
            HashAlgorithmTags.SHA256
        )

        val gen = PGPKeyRingGenerator(
            PGPSignature.POSITIVE_CERTIFICATION,
            masterKeyPair,
            userID,
            org.bouncycastle.openpgp.operator.bc.BcPGPDigestCalculatorProvider()
                .get(HashAlgorithmTags.SHA1),
            sigHashGen.generate(),
            null,
            certSigGen,
            encryptor
        )

        gen.addSubKey(encKeyPair, encHashGen.generate(), null, certSigGen)
        return gen
    }

    private fun buildEd25519KeyRingGenerator(
        userID: String,
        passphrase: String?,
        creationDate: Date,
        expirationSeconds: Long?,
        // item 14 (#56): optional Features octet on the primary self-sig. Only
        // the v4 interop key sets it (SEIPDv2), so senders will use a v6 PKESK +
        // SEIPDv2 and can reach the algo-35 subkey instead of downgrading to the
        // classical one. Left null for classical and LibrePGP keys, which must
        // NOT advertise SEIPDv2 (their subkeys pair with v3 PKESK + SEIPDv1).
        features: Byte? = null,
        // 4.8.0 RC11 (#109): the composer's "Primary certifies only" passes CAN_CERTIFY alone.
        primaryKeyFlags: Int = PGPKeyFlags.CAN_SIGN or PGPKeyFlags.CAN_CERTIFY
    ): PGPKeyRingGenerator {
        // Ed25519 signing key (primary) — BC lightweight + EDDSA_LEGACY (algo 22)
        val edGen = org.bouncycastle.crypto.generators.Ed25519KeyPairGenerator()
        edGen.init(org.bouncycastle.crypto.params.Ed25519KeyGenerationParameters(SecureRandom()))
        val masterKeyPair = BcPGPKeyPair(
            PublicKeyAlgorithmTags.EDDSA_LEGACY,  // 22
            edGen.generateKeyPair(),
            creationDate
        )

        // X25519 encryption subkey — BC lightweight + ECDH (algo 18)
        val xGen = org.bouncycastle.crypto.generators.X25519KeyPairGenerator()
        xGen.init(org.bouncycastle.crypto.params.X25519KeyGenerationParameters(SecureRandom()))
        val encKeyPair = BcPGPKeyPair(
            PublicKeyAlgorithmTags.ECDH,  // 18
            xGen.generateKeyPair(),
            creationDate
        )

        val sigHashGen = PGPSignatureSubpacketGenerator()
        sigHashGen.setKeyFlags(false, primaryKeyFlags) // 4.8.0 RC11 (#109)
        sigHashGen.setPreferredSymmetricAlgorithms(false, intArrayOf(
            SymmetricKeyAlgorithmTags.AES_256,
            SymmetricKeyAlgorithmTags.AES_192,
            SymmetricKeyAlgorithmTags.AES_128
        ))
        sigHashGen.setPreferredHashAlgorithms(false, intArrayOf(
            HashAlgorithmTags.SHA256,
            HashAlgorithmTags.SHA384,
            HashAlgorithmTags.SHA512
        ))
        sigHashGen.setIssuerFingerprint(false, masterKeyPair.publicKey)
        if (expirationSeconds != null) {
            sigHashGen.setKeyExpirationTime(false, expirationSeconds)
        }
        if (features != null) {
            sigHashGen.setFeature(false, features)
        }

        val encHashGen = PGPSignatureSubpacketGenerator()
        encHashGen.setKeyFlags(false,
            PGPKeyFlags.CAN_ENCRYPT_COMMS or PGPKeyFlags.CAN_ENCRYPT_STORAGE)

        // All-Bc operator stack for Ed25519
        val sha1Calc = org.bouncycastle.openpgp.operator.bc.BcPGPDigestCalculatorProvider()
            .get(HashAlgorithmTags.SHA1)
        val certSigGen = org.bouncycastle.openpgp.operator.bc.BcPGPContentSignerBuilder(
            masterKeyPair.publicKey.algorithm,
            HashAlgorithmTags.SHA256
        )
        val encryptor = passphrase?.let {
            S2kPolicy.v4EncryptorBuilder().build(it.toCharArray()) // 4.6.0 (item 17.6)
        }

        val gen = PGPKeyRingGenerator(
            PGPSignature.POSITIVE_CERTIFICATION,
            masterKeyPair,
            userID,
            sha1Calc,
            sigHashGen.generate(),
            null,
            certSigGen,
            encryptor
        )

        gen.addSubKey(encKeyPair, encHashGen.generate(), null)
        return gen
    }

    /**
     * 4.8.0 (4l, #109): a v4 key on brainpoolP256r1, brainpoolP384r1,
     * brainpoolP512r1 or secp256k1, in the shape gpg makes for these curves
     * (4.8.0 RC8, #109: and on NIST P-256, P-384 or P-521):
     *
     *   - ECDSA (algo 19) primary, certify + sign
     *   - ECDH (algo 18) encryption subkey on the same curve, with the RFC 6637
     *     KDF parameters gpg uses for the curve size (see EcdsaKeygen)
     *
     * The self-certification and the subkey binding use the hash that matches
     * the curve size (SHA-256, SHA-384 or SHA-512), as gpg does, so no
     * signature hash is shorter than the curve. Passphrase protection and the
     * subpackets follow the Ed25519 v4 builder above.
     */
    private fun buildEcdsaKeyRingGenerator(
        userID: String,
        algorithm: KeyAlgorithm,
        passphrase: String?,
        creationDate: Date,
        expirationSeconds: Long?,
        // 4.8.0 RC11 (#109): the composer's "Primary certifies only" passes CAN_CERTIFY alone.
        primaryKeyFlags: Int = PGPKeyFlags.CAN_SIGN or PGPKeyFlags.CAN_CERTIFY
    ): PGPKeyRingGenerator {
        val curve = EcdsaKeygen.curveFor(algorithm)
            ?: throw PGPCryptoError.KeyGenerationFailed("Cannot generate ${algorithm.displayName} keys")
        val random = SecureRandom()

        val masterKeyPair = BcPGPKeyPair(
            org.bouncycastle.bcpg.PublicKeyPacket.VERSION_4,
            PublicKeyAlgorithmTags.ECDSA,  // 19
            EcdsaKeygen.generateKeyPair(curve, random),
            creationDate
        )
        val encKeyPair = BcPGPKeyPair(
            org.bouncycastle.bcpg.PublicKeyPacket.VERSION_4,
            PublicKeyAlgorithmTags.ECDH,  // 18
            EcdsaKeygen.kdfParameters(curve),
            EcdsaKeygen.generateKeyPair(curve, random),
            creationDate
        )

        val sigHashGen = PGPSignatureSubpacketGenerator()
        sigHashGen.setKeyFlags(false, primaryKeyFlags) // 4.8.0 RC11 (#109)
        sigHashGen.setPreferredSymmetricAlgorithms(false, intArrayOf(
            SymmetricKeyAlgorithmTags.AES_256,
            SymmetricKeyAlgorithmTags.AES_192,
            SymmetricKeyAlgorithmTags.AES_128
        ))
        sigHashGen.setPreferredHashAlgorithms(false, intArrayOf(
            HashAlgorithmTags.SHA256,
            HashAlgorithmTags.SHA384,
            HashAlgorithmTags.SHA512
        ))
        sigHashGen.setIssuerFingerprint(false, masterKeyPair.publicKey)
        if (expirationSeconds != null) {
            sigHashGen.setKeyExpirationTime(false, expirationSeconds)
        }

        val encHashGen = PGPSignatureSubpacketGenerator()
        encHashGen.setKeyFlags(false,
            PGPKeyFlags.CAN_ENCRYPT_COMMS or PGPKeyFlags.CAN_ENCRYPT_STORAGE)

        val sha1Calc = org.bouncycastle.openpgp.operator.bc.BcPGPDigestCalculatorProvider()
            .get(HashAlgorithmTags.SHA1)
        val certSigGen = org.bouncycastle.openpgp.operator.bc.BcPGPContentSignerBuilder(
            masterKeyPair.publicKey.algorithm,
            curve.hashAlgorithm
        )
        val encryptor = passphrase?.let {
            S2kPolicy.v4EncryptorBuilder().build(it.toCharArray()) // 4.6.0 (item 17.6)
        }

        val gen = PGPKeyRingGenerator(
            PGPSignature.POSITIVE_CERTIFICATION,
            masterKeyPair,
            userID,
            sha1Calc,
            sigHashGen.generate(),
            null,
            certSigGen,
            encryptor
        )

        gen.addSubKey(encKeyPair, encHashGen.generate(), null)
        return gen
    }

    /**
     * Build an RFC 9580 v6 key using BouncyCastle 1.84's high-level
     * OpenPGPKeyGenerator (the same API that produced the v6 keys V6-2
     * decrypts and verifies against). The shape matches the modern Sequoia
     * layout MINUS the authentication subkey (deferred to the SSH-auth phase):
     *
     *   - Ed25519 (algo 27) certification-only primary key
     *   - Ed25519 (algo 27) dedicated signing subkey
     *   - X25519  (algo 25) dedicated encryption subkey
     *
     * Why the high-level API instead of hand-assembling packets like the v4
     * builders above: v6 keys carry details that are easy to get subtly wrong
     * by hand (salted v6 binding signatures, the v6 secret-key checksum,
     * subkey back-signatures). The high-level generator — written by the
     * author of BC's RFC 9580 support — handles those correctly.
     *
     * Passphrase: follows the v4 procedure — unprotected when `passphrase`
     * is null/blank (build()), otherwise protected via build(passphrase),
     * with a v6-appropriate S2K chosen by BC. aead=false keeps the SECRET
     * KEY's at-rest encryption CFB-based for portability if a user ever
     * exports the private key; this is independent of message encryption
     * (SEIPDv2 outbound is V6-4).
     *
     * Expiration: the high-level builder bakes a 5-year default into the
     * primary's direct-key self-signature. The primary-signature callback
     * below overrides it from `expirationSeconds` — setting the chosen
     * lifetime, or removing the Key Expiration Time subpacket entirely for
     * "never" (expirationSeconds null or <= 0). Per Utils.getPgpSignatureGenerator,
     * the callback's hashed-subpackets function runs AFTER the default 5-year
     * set, so setKeyExpirationTime / removePacketsOfType here is authoritative.
     */
    /**
     * 4.8.2 (item 4): the base a LibrePGP ML-KEM key is grafted onto, with or
     * without its classical Cv25519 encryption subkey. GnuPG's own
     * ky768_cv25519 keys have only the Kyber subkey, which already carries
     * X25519; with the classical one present, GnuPG and Kleopatra may encrypt
     * to it instead.
     */
    internal fun librePgpBase(ring: PGPSecretKeyRing, includeDefaultEncryptionSubkey: Boolean): PGPSecretKeyRing {
        if (includeDefaultEncryptionSubkey) return ring
        val defaultEnc = ring.secretKeys.asSequence().firstOrNull {
            !BcPqcCompat.isMasterKey(it.publicKey) && BcPqcCompat.isEncryptionKey(it.publicKey)
        } ?: return ring
        return ClassicalSubkeyGen.removeSubkey(ring, defaultEnc.keyID)
    }

    /**
     * item 14 (#56): a v4 Ed25519 + Cv25519 base secret ring for the interop
     * keygen, with a Features subpacket advertising SEIPDv1 (MDC) and SEIPDv2
     * (AEAD). The SEIPDv2 flag is what lets a sender use a v6 PKESK to reach the
     * grafted algo-35 subkey; without it senders would downgrade to the
     * classical Cv25519 subkey. CompositeKeyGen.addV4Algo35SubkeyRings then
     * grafts the algo-35 subkey onto this ring.
     */
    fun buildV4InteropBaseSecretRing(
        userID: String,
        passphrase: String?,
        creationDate: Date = Date(),
        expirationSeconds: Long? = null
    ): PGPSecretKeyRing =
        buildEd25519KeyRingGenerator(
            userID, passphrase, creationDate, expirationSeconds,
            features = (0x01 or 0x08).toByte()
        ).generateSecretKeyRing()

    /**
     * item 7 (#55): assemble an advanced granular v6 key. The primary is a v6
     * Ed25519 (sign + certify); its default X25519 encryption subkey is kept or
     * stripped per [includeDefaultEncryptionSubkey], then each spec in [subkeys]
     * is grafted on with its own expiry. Every shape here stays a BouncyCastle
     * ring (classical, v6 composite ML-KEM encryption, v6 composite ML-DSA
     * signing), so the result persists through the ordinary storage path. Returns
     * the finished secret ring; the caller stores it and builds the entity.
     */
    fun assembleGranularV6Ring(
        userID: String,
        includeDefaultEncryptionSubkey: Boolean,
        subkeys: List<GranularSubkeySpec>,
        passphrase: String?,
        creationDate: Date = Date(),
        expirationSeconds: Long? = null
    ): PGPSecretKeyRing {
        var ring = buildV6Ed25519X25519KeyRings(userID, passphrase, creationDate, expirationSeconds).first

        if (!includeDefaultEncryptionSubkey) {
            val defaultEnc = ring.secretKeys.asSequence().firstOrNull {
                !BcPqcCompat.isMasterKey(it.publicKey) && BcPqcCompat.isEncryptionKey(it.publicKey)
            }
            if (defaultEnc != null) {
                ring = ClassicalSubkeyGen.removeSubkey(ring, defaultEnc.keyID)
            }
        }

        for (spec in subkeys) {
            ring = when (val choice = spec.choice) {
                is AddSubkeyChoice.Classical -> {
                    val v6Type = when (choice.type) {
                        ClassicalSubkeyGen.ClassicalSubkeyType.ED25519_SIGN -> V6SubkeyGen.V6SubkeyType.ED25519_SIGN
                        ClassicalSubkeyGen.ClassicalSubkeyType.X25519_ENCRYPT -> V6SubkeyGen.V6SubkeyType.X25519_ENCRYPT
                        ClassicalSubkeyGen.ClassicalSubkeyType.ED25519_AUTH -> V6SubkeyGen.V6SubkeyType.ED25519_AUTH
                        else -> throw ClassicalSubkeyGen.SubkeyAddError(
                            "A v6 granular key takes Ed25519/X25519 classical subkeys only"
                        )
                    }
                    V6SubkeyGen.addSubkey(ring, v6Type, passphrase, spec.expirationSeconds)
                }
                is AddSubkeyChoice.PqEncryption ->
                    com.pgpony.android.crypto.pqc.CompositeKeyGen.addCompositeSubkey(
                        ring, choice.suite, passphrase, expirationSeconds = spec.expirationSeconds
                    )
                is AddSubkeyChoice.PqSigning ->
                    com.pgpony.android.crypto.pqc.CompositeSignSubkeyGen.addCompositeSigningSubkey(
                        ring, choice.suite, passphrase, expirationSeconds = spec.expirationSeconds
                    )
            }
        }
        return ring
    }

    /**
     * 4.8.0 (item 4i): a granular key on a v4 Ed25519 base. [secret] and
     * [public] are the stored octets; [publicRing] is set when the key has no
     * ML-KEM-768 subkey and stays an ordinary Bouncy Castle ring.
     */
    class GranularV4Key(
        val secret: ByteArray,
        val public: ByteArray,
        val fingerprintHex: String,
        val hasV4Algo35: Boolean,
        val publicRing: PGPPublicKeyRing?
    )

    /**
     * 4.8.0 (item 4i): assemble an advanced granular key on a v4 Ed25519 base
     * (sign + certify), the same primary the normal Ed25519 keygen makes. Its
     * default Cv25519 encryption subkey is kept or stripped per
     * [includeDefaultEncryptionSubkey], each classical spec (RSA included) is
     * added with its own expiry, and an ML-KEM-768 spec is grafted last as the
     * v4 algorithm 35 interop subkey, because Bouncy Castle can't carry that
     * subkey through a later edit. A key with that subkey advertises SEIPDv2,
     * as the v4 interop keygen does; a classical one doesn't. ML-DSA and
     * ML-KEM-1024 are v6 only, and a v4 key takes one ML-KEM-768 subkey here.
     *
     * 4.8.0 RC11 (#109): [primary] is the key type picked in Generate Key, so
     * the composer keeps it. Ed25519, RSA 2048 or 4096, or ECDSA on any
     * generated curve: the base is the key plain Generate makes for it (with
     * its default encryption subkey: Cv25519, RSA of the same size or ECDH on
     * the same curve), and the subkeys are added through ClassicalSubkeyGen as
     * Add subkey does. The whole key is built in memory, so a failure leaves
     * nothing stored. ML-KEM-768 stays Ed25519 only: its v4 binding is an
     * EdDSA signature (see AddSubkeyChoice.allowedOn).
     */
    fun assembleGranularV4(
        userID: String,
        includeDefaultEncryptionSubkey: Boolean,
        subkeys: List<GranularSubkeySpec>,
        passphrase: String?,
        creationDate: Date = Date(),
        expirationSeconds: Long? = null,
        primary: KeyAlgorithm = KeyAlgorithm.ED25519_CV25519,
        // 4.8.0 RC11 (#109): "Primary certifies only", for a security key: the
        // primary gets the Certify flag alone (kept offline, gpg's sec# shape) and
        // signing goes to a subkey. With no signing subkey composed, one of the
        // primary's own type is added (AddSubkeyChoice.signingFor), as the
        // composer's fixed chip says.
        certifyOnly: Boolean = false
    ): GranularV4Key {
        val base = AddSubkeyChoice.composerBaseFor(primary)
        require(base == AddSubkeyChoice.Base.V4 || base == AddSubkeyChoice.Base.V4_OTHER) {
            "Cannot compose a v4 key on ${primary.displayName}"
        }
        require(subkeys.all { AddSubkeyChoice.allowedOn(base, it.choice) }) {
            "A ${primary.displayName} key cannot hold some of these subkeys"
        }
        val pq = subkeys.filter { it.choice is AddSubkeyChoice.PqEncryption }
        require(subkeys.none { it.choice is AddSubkeyChoice.PqSigning }) { "ML-DSA signing subkeys need a v6 key" }
        require(pq.all { (it.choice as AddSubkeyChoice.PqEncryption).suite == com.pgpony.android.crypto.pqc.CompositeSuite.IETF_768 }) {
            "A v4 key takes ML-KEM-768 only"
        }
        require(pq.size <= 1) { "A v4 key takes one ML-KEM-768 subkey" }

        val primaryFlags = if (certifyOnly) PGPKeyFlags.CAN_CERTIFY else PGPKeyFlags.CAN_SIGN or PGPKeyFlags.CAN_CERTIFY
        var ring = when (primary) {
            KeyAlgorithm.RSA_2048 ->
                buildRSAKeyRingGenerator(userID, 2048, passphrase, creationDate, expirationSeconds, primaryFlags).generateSecretKeyRing()
            KeyAlgorithm.RSA_3072 ->
                buildRSAKeyRingGenerator(userID, 3072, passphrase, creationDate, expirationSeconds, primaryFlags).generateSecretKeyRing()
            KeyAlgorithm.RSA_4096 ->
                buildRSAKeyRingGenerator(userID, 4096, passphrase, creationDate, expirationSeconds, primaryFlags).generateSecretKeyRing()
            KeyAlgorithm.ED25519_CV25519 -> buildEd25519KeyRingGenerator(
                userID, passphrase, creationDate, expirationSeconds,
                features = if (pq.isEmpty()) null else (0x01 or 0x08).toByte(),
                primaryKeyFlags = primaryFlags
            ).generateSecretKeyRing()
            // 4.8.0 RC11 (#109): ECDSA on the picked curve, with its ECDH subkey.
            else -> buildEcdsaKeyRingGenerator(userID, primary, passphrase, creationDate, expirationSeconds, primaryFlags)
                .generateSecretKeyRing()
        }
        val toAdd = subkeys + AddSubkeyChoice.addedSigningSubkey(primary, certifyOnly, subkeys.map { it.choice })
            .map { GranularSubkeySpec(it, expirationSeconds) }

        if (!includeDefaultEncryptionSubkey) {
            val defaultEnc = ring.secretKeys.asSequence().firstOrNull {
                !BcPqcCompat.isMasterKey(it.publicKey) && BcPqcCompat.isEncryptionKey(it.publicKey)
            }
            if (defaultEnc != null) ring = ClassicalSubkeyGen.removeSubkey(ring, defaultEnc.keyID)
        }
        for (spec in toAdd) {
            val choice = spec.choice as? AddSubkeyChoice.Classical ?: continue
            ring = ClassicalSubkeyGen.addSubkey(ring, choice.type, passphrase, spec.expirationSeconds)
        }

        val pqSpec = pq.firstOrNull()
        if (pqSpec != null) {
            val rings = com.pgpony.android.crypto.pqc.CompositeKeyGen.addV4Algo35SubkeyRings(
                ring, passphrase, expirationSeconds = pqSpec.expirationSeconds
            )
            return GranularV4Key(rings.secretRaw, rings.publicRaw, rings.primaryFingerprintHex.uppercase(), true, null)
        }
        val publicRing = PGPPublicKeyRing(ring.publicKeys.asSequence().toList())
        val fp = ring.publicKey.fingerprint.joinToString("") { "%02X".format(it) }
        return GranularV4Key(ring.encoded, publicRing.encoded, fp, false, publicRing)
    }

    private fun buildV6Ed25519X25519KeyRings(
        userID: String,
        passphrase: String?,
        creationDate: Date,
        expirationSeconds: Long?
    ): Pair<PGPSecretKeyRing, PGPPublicKeyRing> {
        val implementation = org.bouncycastle.openpgp.api.bc.BcOpenPGPImplementation()
        val generator = org.bouncycastle.openpgp.api.OpenPGPKeyGenerator(
            implementation,
            org.bouncycastle.bcpg.PublicKeyPacket.VERSION_6,
            // Only read by build(passphrase), which is not called: the secrets
            // are protected below. false meant CFB, up to 4.8.6 RC1.
            false,
            creationDate
        )

        val expirationCallback =
            org.bouncycastle.openpgp.api.SignatureParameters.Callback.Util.modifyHashedSubpackets(
                org.bouncycastle.openpgp.api.SignatureSubpacketsFunction { subpackets ->
                    // Always drop the generator's default 5-year expiry FIRST.
                    // Otherwise setKeyExpirationTime appends a second
                    // KEY_EXPIRE_TIME subpacket and getValidSeconds() reads the
                    // stale default (the v6 custom-expiry bug). Then add our own
                    // only when a custom expiry is requested; "never" leaves none.
                    subpackets.removePacketsOfType(
                        org.bouncycastle.bcpg.SignatureSubpacketTags.KEY_EXPIRE_TIME
                    )
                    if (expirationSeconds != null && expirationSeconds > 0L) {
                        subpackets.setKeyExpirationTime(false, expirationSeconds)
                    }
                    subpackets
                }
            )

        // Mirrors OpenPGPKeyGenerator.ed25519x25519Key(userId), but routes the
        // primary through our expiration callback instead of the canned 5-year.
        val key = generator.withPrimaryKey(
            org.bouncycastle.openpgp.api.KeyPairGeneratorCallback { gen -> gen.generateEd25519KeyPair() },
            expirationCallback
        )
            // issue #4 (SecTec): the expiry must be written onto the subkey
            // binding signatures too. BC sets no Key Expiration Time on subkeys
            // by default, so without these callbacks the signing and encryption
            // subkeys carry no expiry of their own. addSigningSubkey takes a
            // binding-signature callback plus a back-signature callback (null =
            // BC default); addEncryptionSubkey takes the binding callback.
            .addSigningSubkey(
                org.bouncycastle.openpgp.api.KeyPairGeneratorCallback { gen -> gen.generateEd25519KeyPair() },
                expirationCallback,
                null
            )
            .addEncryptionSubkey(
                org.bouncycastle.openpgp.api.KeyPairGeneratorCallback { gen -> gen.generateX25519KeyPair() },
                expirationCallback
            )
            // getValidSeconds() reads the key expiration from the primary
            // User ID certification (the same place the v4 paths set it), so
            // the expiry MUST go here too — putting it only on the direct-key
            // signature above leaves getValidSeconds() reporting 0 for a
            // custom expiry. Apply the same callback to the UID cert.
            .addUserId(userID, expirationCallback)
            .build()

        // 4.8.6 RC2 (#149): a new v6 key gets the protection a passphrase
        // change gives it (OCB, AES-256, Argon2id), through the same code.
        val secret = key.getPGPSecretKeyRing().let {
            if (passphrase.isNullOrEmpty()) it else changePassphrase(it, "", passphrase)
        }
        return secret to key.toCertificate().getPGPPublicKeyRing()
    }

    // ── Import ─────────────────────────────────────────────────────────

    /**
     * Import an armored PGP key (public or private).
     * Handles RSA, Ed25519+Cv25519 (v4), and v6 keys.
     * Bouncy Castle parses all formats natively — no manual packet parsing needed.
     */
    fun importArmoredKey(armoredText: String): ImportResult {
        // De-armor once to raw binary so we can normalize a v5 LibrePGP
        // composite (algo-8) subkey — its on-the-wire framing (as emitted by
        // GnuPG / sq / PGPony-iOS) omits the condLen + checksum octets that
        // BouncyCastle requires internally. LibrePGPV5Interop.toBcFormat adds
        // them back; it's a byte-exact no-op for every other key type.
        // 3.0.0 (5d-1): a public primary with secret subkeys becomes a stub
        // secret primary (CertificateBindings.stubStrippedPrimary).
        val rawBytes = CertificateBindings.stubStrippedPrimary(dearmorToBytes(armoredText))
        val normalizedBytes = LibrePGPV5Interop.toBcFormat(rawBytes)

        // Try as secret key ring first
        try {
            val secretRing = BcPqcCompat.secretRing(PGPSecretKeyRing(
                ByteArrayInputStream(normalizedBytes), JcaKeyFingerprintCalculator()
            ))
            // 3.0.0 (5d-3): refuse a protection RFC 9580 forbids (KeyPolicy).
            KeyPolicy.requireAcceptableProtection(secretRing)
            val masterKey = secretRing.publicKey
            val fingerprint = fingerprintHex(masterKey)
            val userID = UserIdService.shared.shownUserId(masterKey) ?: "Unknown" // 4.7.0 (item 52)
            val publicRing = PGPPublicKeyRing(
                secretRing.publicKeys.asSequence().map { it }.toList()
            )
            val algorithm = detectAlgorithm(masterKey, publicRing)

            // 4.7.0 (item 22): a block in which every secret key is a stub (a
            // gpg export of a card key, say) holds no secret at all, so it
            // imports as the public key it is.
            if (OfflineStub.allStubs(secretRing)) {
                val sanitized = PGPPublicKeyRing(
                    ByteArrayInputStream(CertificateBindings.sanitized(publicRing.encoded)),
                    JcaKeyFingerprintCalculator()
                )
                return ImportResult(
                    fingerprint = fingerprint,
                    userID = userID,
                    algorithm = detectAlgorithm(sanitized.publicKey, sanitized),
                    hasPrivateKey = false,
                    creationDate = masterKey.creationTime,
                    publicKeyRing = sanitized,
                    secretKeyRing = null
                )
            }

            return ImportResult(
                fingerprint = fingerprint,
                userID = userID,
                algorithm = algorithm,
                hasPrivateKey = true,
                creationDate = masterKey.creationTime,
                publicKeyRing = publicRing,
                secretKeyRing = secretRing,
                primaryStub = OfflineStub.primaryKind(secretRing)
            )
        } catch (e: KeyPolicy.RefusedProtection) {
            throw PGPCryptoError.ImportFailed(e.message ?: "refused key protection")
        } catch (_: Exception) {
            // Not a secret key — try public
        }

        // Public key attempt — public material never needs normalization, so
        // parse the de-armored bytes directly. 4.6.0 (item 17.1): only the
        // components whose binding self-signatures verify are kept.
        try {
            val publicRing = BcPqcCompat.publicRing(PGPPublicKeyRing(
                ByteArrayInputStream(CertificateBindings.sanitized(rawBytes)), JcaKeyFingerprintCalculator()
            ))
            val masterKey = publicRing.publicKey
            val fingerprint = fingerprintHex(masterKey)
            val userID = UserIdService.shared.shownUserId(masterKey) ?: "Unknown" // 4.7.0 (item 52)
            val algorithm = detectAlgorithm(masterKey, publicRing)

            return ImportResult(
                fingerprint = fingerprint,
                userID = userID,
                algorithm = algorithm,
                hasPrivateKey = false,
                creationDate = masterKey.creationTime,
                publicKeyRing = publicRing,
                secretKeyRing = null
            )
        } catch (e: Exception) {
            throw PGPCryptoError.ImportFailed(e.message ?: "Unknown error")
        }
    }

    /**
     * Import raw (non-armored) key data.
     */
    fun importKeyData(data: ByteArray): ImportResult {
        val armored = isArmored(data)
        if (armored) {
            return importArmoredKey(String(data))
        }
        // 3.0.0 (5d-1): a public primary with secret subkeys is read as a key.
        // 4.8.3: a composite subkey as gpg 2.5 exports it is put in the layout
        // Bouncy Castle parses (a no-op for stored keys, which already are).
        val bytes = com.pgpony.android.crypto.pqc.GnuCompositeSecret.toBcFormat(CertificateBindings.stubStrippedPrimary(data))

        // Try binary secret key ring
        try {
            val secretRing = BcPqcCompat.secretRing(PGPSecretKeyRing(bytes, JcaKeyFingerprintCalculator()))
            // 3.0.0 (5d-3): refuse a protection RFC 9580 forbids (KeyPolicy).
            KeyPolicy.requireAcceptableProtection(secretRing)
            val masterKey = secretRing.publicKey
            val publicRing = PGPPublicKeyRing(
                secretRing.publicKeys.asSequence().map { it }.toList()
            )
            return ImportResult(
                fingerprint = fingerprintHex(masterKey),
                userID = UserIdService.shared.shownUserId(masterKey) ?: "Unknown", // 4.7.0 (item 52)
                algorithm = detectAlgorithm(masterKey, publicRing),
                hasPrivateKey = true,
                creationDate = masterKey.creationTime,
                publicKeyRing = publicRing,
                secretKeyRing = secretRing,
                primaryStub = OfflineStub.primaryKind(secretRing)
            )
        } catch (e: KeyPolicy.RefusedProtection) {
            throw PGPCryptoError.ImportFailed(e.message ?: "refused key protection")
        } catch (_: Exception) { }

        // Try binary public key ring (4.6.0 item 17.1: verified components only)
        try {
            val publicRing = BcPqcCompat.publicRing(PGPPublicKeyRing(CertificateBindings.sanitized(bytes), JcaKeyFingerprintCalculator()))
            val masterKey = publicRing.publicKey
            return ImportResult(
                fingerprint = fingerprintHex(masterKey),
                userID = UserIdService.shared.shownUserId(masterKey) ?: "Unknown", // 4.7.0 (item 52)
                algorithm = detectAlgorithm(masterKey, publicRing),
                hasPrivateKey = false,
                creationDate = masterKey.creationTime,
                publicKeyRing = publicRing,
                secretKeyRing = null
            )
        } catch (e: Exception) {
            throw PGPCryptoError.ImportFailed(e.message ?: "Unknown error")
        }
    }

    // ── Export ──────────────────────────────────────────────────────────

    fun exportArmoredPublicKey(publicKeyRing: PGPPublicKeyRing): String {
        return armorPublicKeyRing(publicKeyRing)
    }

    /**
     * 4.0.0 Phase 9b (iOS 7.1.x parity) — armor a public key for a
     * USER-FACING copy / share / save, honoring the "Include comment in
     * exported public keys" setting. Everything else (keyserver upload,
     * QR encode, entity armored cache, refresh merges) keeps calling
     * [exportArmoredPublicKey], which stays comment-free.
     */
    fun exportArmoredPublicKeyForSharing(publicKeyRing: PGPPublicKeyRing): String {
        val out = ByteArrayOutputStream()
        val armoredOut = ArmoredOutputStream(out).stripVersionShareComment()
        publicKeyRing.encode(armoredOut)
        armoredOut.close()
        return out.toString(Charsets.UTF_8.name())
    }

    /**
     * RC4 O5 (#16, CertainBot): true when the ring's secret material is
     * already passphrase-protected (S2K usage != 0). Such a ring exports
     * as-is — its own passphrase already guards the file, and we could
     * not re-encrypt it without knowing that passphrase anyway.
     */
    fun isPassphraseProtected(secretKeyRing: PGPSecretKeyRing): Boolean =
        // 4.7.0 (item 22): read the first key that has material. A stub
        // primary carries S2K usage 255 whatever its subkeys use.
        secretKeyRing.secretKeys.asSequence().firstOrNull { !OfflineStub.isStub(it) }
            ?.let { it.s2KUsage != 0 } ?: false

    /**
     * RC4 O5 (#16, CertainBot): export an UNPROTECTED secret ring
     * re-encrypted under [exportPassphrase] (AES-256, S2K usage 254 —
     * the same protection CompositeKeyGen applies at generation). The
     * stored ring is untouched; only the export copy is protected.
     * Throws PGPException if the ring is already protected — callers
     * gate on [isPassphraseProtected] first.
     */
    fun exportArmoredPrivateKeyWithPassphrase(
        secretKeyRing: PGPSecretKeyRing,
        exportPassphrase: String
    ): String {
        val digest = org.bouncycastle.openpgp.operator.bc.BcPGPDigestCalculatorProvider()
            .get(org.bouncycastle.bcpg.HashAlgorithmTags.SHA1)
        // 4.6.0 (item 17.6): calibrated SHA-256 S2K, not SHA-1 at 65,536 octets.
        val encryptor = S2kPolicy.v4EncryptorBuilder().build(exportPassphrase.toCharArray())
        // 4.7.0 (item 22): per key. A stub (offline primary, card) is kept
        // byte for byte: the ring-level copy would re-encrypt a divert-to-card
        // stub's serial as if it were key material. A key already under a
        // passphrase keeps its own (it cannot be unlocked here). The SHA-1
        // checksum gives S2K usage 254, as documented above.
        var protectedRing = secretKeyRing
        for (key in secretKeyRing.secretKeys.asSequence().toList()) {
            if (OfflineStub.isStub(key) || key.s2KUsage != 0) continue
            protectedRing = PGPSecretKeyRing.insertSecretKey(
                protectedRing, org.bouncycastle.openpgp.PGPSecretKey.copyWithNewPassword(key, null, encryptor, digest)
            )
        }
        // 4.8.3: an unprotected composite subkey from gpg gets the export
        // passphrase too, in gpg's own protection.
        val encoded = protectedRing.encoded
        val gnu = com.pgpony.android.crypto.pqc.GnuCompositeSecret.reprotect(encoded, null, exportPassphrase.toCharArray())
        if (gnu !== encoded) protectedRing = PGPSecretKeyRing(gnu, JcaKeyFingerprintCalculator())
        return exportArmoredPrivateKey(protectedRing)
    }

    /**
     * §1.1 (#26) Change a key's passphrase. Returns a NEW ring re-encrypted
     * under [newPassphrase]; the stored ring is left untouched until the
     * caller persists the result, so a failure mid-change can never leave the
     * key unreadable.
     *
     * Unlike exportArmoredPrivateKeyWithPassphrase (which re-encrypts an
     * UNPROTECTED ring, decryptor = null), this unlocks with [oldPassphrase]
     * first. An empty [oldPassphrase] means the ring is unprotected; an empty
     * [newPassphrase] strips protection (stored cleartext). Both are
     * deliberate directions the caller confirms before calling.
     *
     * Per-key on purpose. The ring-level copyWithNewPassword cannot be used
     * here: it applies one encryptor to every key and re-encodes the whole
     * ring, which breaks on the composite algo-35/36/8 subkeys (BC cannot
     * parse that key material). Instead each secret key is re-protected on its
     * own and re-inserted, exactly as CompositeKeyGen protects the composite
     * subkey at generation:
     *   - v6 keys (RFC 9580, including the IETF composite algos 35/36): AEAD
     *     OCB + Argon2id, S2K usage 253.
     *   - v4 keys and the v5 LibrePGP composite subkey (algo 8): CFB + SHA-1
     *     checksum, S2K usage 254.
     * copyWithNewPassword re-encrypts the raw secret material without parsing
     * the composite key, the property the keygen path already relies on.
     *
     * A wrong [oldPassphrase] makes BC throw PGPException; the caller surfaces
     * that as a retry, not a failure.
     *
     * NOTE (composite): the unlock direction here (a real decryptor on an
     * algo-35/8 subkey) is exercised nowhere else in the tree, so the
     * composite round trip must be proven on device (768 and 1024, both the
     * v6 IETF and v5 LibrePGP forms) before this ships. See the RC matrix.
     */
    fun changePassphrase(
        secretKeyRing: PGPSecretKeyRing,
        oldPassphrase: String,
        newPassphrase: String
    ): PGPSecretKeyRing {
        val oldDecryptor = if (oldPassphrase.isEmpty()) null else
            SecretKeyUnlock.decryptor(oldPassphrase.toCharArray())

        val sha1 = org.bouncycastle.openpgp.operator.bc.BcPGPDigestCalculatorProvider()
            .get(org.bouncycastle.bcpg.HashAlgorithmTags.SHA1)
        val random = SecureRandom()
        val newChars = newPassphrase.toCharArray()
        val strip = newPassphrase.isEmpty()

        // Read the key list off the ORIGINAL ring; accumulate into a separate
        // ring so insertSecretKey (replace-by-keyID) rebuilds it cleanly.
        val keys = secretKeyRing.secretKeys.asSequence().toList()
        var ring = secretKeyRing
        for (stored in keys) {
            // 4.9.0 (item 20): a key in gpg's mode1003 form becomes an ordinary
            // one first. Bouncy Castle would carry its S2K usage over (255, no
            // SHA-1 check) to the new protection.
            val fromAgent = GnuAgentSecret.isAgentKey(stored)
            val key = if (fromAgent) org.bouncycastle.openpgp.PGPSecretKey.copyWithNewPassword(stored, oldDecryptor, null) else stored
            // 4.7.0 (item 22): a stub has no secret to re-protect; it stays
            // byte for byte, so the key still goes back into gpg as sec#.
            if (OfflineStub.isStub(key)) continue
            // 4.8.3: a composite subkey from gpg holds gpg-agent's S-expression,
            // which Bouncy Castle cannot re-encrypt. It is done after the loop.
            if (com.pgpony.android.crypto.pqc.GnuCompositeSecret.isGnuKey(key)) continue
            enforceArgon2Policy(key.s2K)
            val reprotected = when {
                // Strip: null encryptor removes protection (BC handles v4, v6,
                // and composite alike; the round trip proves it).
                strip ->
                    org.bouncycastle.openpgp.PGPSecretKey.copyWithNewPassword(
                        key, if (fromAgent) null else oldDecryptor, null
                    )
                key.publicKey.version == org.bouncycastle.bcpg.PublicKeyPacket.VERSION_6 -> {
                    val encryptor = org.bouncycastle.openpgp.operator.bc.BcAEADSecretKeyEncryptorBuilder(
                        org.bouncycastle.bcpg.AEADAlgorithmTags.OCB,
                        org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags.AES_256,
                        org.bouncycastle.bcpg.S2K.Argon2Params.memoryConstrainedParameters()
                    ).setSecureRandom(random)
                        .build(newChars, key.publicKey.publicKeyPacket)
                    org.bouncycastle.openpgp.PGPSecretKey.copyWithNewPassword(
                        key, if (fromAgent) null else oldDecryptor, encryptor
                    )
                }
                else -> {
                    val encryptor = S2kPolicy.v4EncryptorBuilder() // 4.6.0 (item 17.6)
                        .setSecureRandom(random)
                        .build(newChars)
                    org.bouncycastle.openpgp.PGPSecretKey.copyWithNewPassword(
                        key, if (fromAgent) null else oldDecryptor, encryptor, sha1
                    )
                }
            }
            ring = PGPSecretKeyRing.insertSecretKey(ring, reprotected)
        }
        if (keys.any { com.pgpony.android.crypto.pqc.GnuCompositeSecret.isGnuKey(it) }) {
            val moved = try {
                com.pgpony.android.crypto.pqc.GnuCompositeSecret.reprotect(
                    ring.encoded,
                    if (oldPassphrase.isEmpty()) null else oldPassphrase.toCharArray(),
                    if (strip) null else newChars,
                    random
                )
            } catch (e: com.pgpony.android.crypto.pqc.CompositeLibrePGPKeyMaterial.ProtectedKeyException) {
                throw org.bouncycastle.openpgp.PGPException(e.message ?: "wrong passphrase")
            }
            ring = PGPSecretKeyRing(moved, JcaKeyFingerprintCalculator())
        }
        return ring
    }

    fun exportArmoredPrivateKey(secretKeyRing: PGPSecretKeyRing): String {
        // Translate a v5 LibrePGP composite (algo-8) subkey from BC's internal
        // framing to the on-the-wire LibrePGP layout GnuPG / sq / PGPony-iOS
        // expect (drop the condLen + checksum octets). No-op for other keys.
        val wireBytes = LibrePGPV5Interop.toLibrePGPFormat(secretKeyRing.encoded)
        return armorSecretKeyBytes(wireBytes)
    }

    /**
     * issue #2 symptom D: export a secret ring in a form GnuPG 2.5.x can
     * import. gpg does not accept a standard OpenPGP v5 algo-8 composite
     * secret; it only reads composite secrets as its native GNU S-expression
     * (full expanded ML-KEM key, not the 64-byte seed). This rewrites the
     * composite (sub)key to that form and leaves all other packets untouched.
     * Only unprotected composite keys are rewritten; pass [passphrase] to
     * unlock a protected composite subkey first. Non-gpg tools (Sequoia,
     * PGPony) read the standard [exportArmoredPrivateKey] output instead.
     */
    fun exportArmoredPrivateKeyGpgCompat(
        secretKeyRing: PGPSecretKeyRing,
        sourcePassphrase: String? = null,
        protectPassphrase: String? = null
    ): String {
        val gnuBytes = LibrePGPGnuSecretExport.toGnuComposite(
            secretKeyRing.encoded,
            sourcePassphrase?.toCharArray(),
            protectPassphrase?.toCharArray()
        )
        // 4.9.0 (item 20): the keys around it that are stored in Bouncy Castle's
        // layout of a gpg form (GnuAgentSecret) go out in gpg's.
        return armorSecretKeyBytes(com.pgpony.android.crypto.pqc.GnuCompositeSecret.toWireFormat(gnuBytes))
    }

    /**
     * 4.0.0 Phase 3 (Succession) — split a key blob into ONE re-armored
     * string per key ring it contains. A single armor block can hold
     * MANY rings (OpenKeychain's backup payload is a public ring + a
     * secret ring + … all under one BEGIN/END), which importArmoredKey
     * (one-ring) would truncate. Iterates the object stream and re-armors
     * each secret/public ring so the caller can merge-import them one by
     * one. Handles armored or binary input; returns [] on parse failure.
     */
    fun explodeToArmoredKeys(data: ByteArray): List<String> {
        return try {
            // 3.0.0 (5d-1): a certificate carrying an unknown critical packet is
            // left out; the object factory below would drop the packet and
            // hand back the rest as if it were sound.
            val binary = runCatching {
                if (isArmored(data)) ArmoredInputStream(ByteArrayInputStream(data)).readBytes() else data
            }.getOrDefault(data)
            val rejected = runCatching {
                CertificateBindings.certificatesWithCriticalUnknownPackets(binary)
            }.getOrDefault(emptySet())
            val stubbed = runCatching { CertificateBindings.stubStrippedPrimary(binary) }.getOrDefault(binary)
            // 4.8.3: Bouncy Castle drops a gpg 2.5 composite subkey and every
            // packet after it unless the subkey is in the layout it parses.
            val framed = runCatching { com.pgpony.android.crypto.pqc.GnuCompositeSecret.toBcFormat(stubbed) }.getOrDefault(stubbed)
            val input = when {
                framed !== binary -> ByteArrayInputStream(framed)
                isArmored(data) -> ArmoredInputStream(ByteArrayInputStream(data))
                else -> ByteArrayInputStream(data)
            }
            val factory = JcaPGPObjectFactory(input)
            val out = ArrayList<String>()
            var obj = factory.nextObject()
            while (obj != null) {
                when (obj) {
                    is PGPSecretKeyRing -> if (fingerprintHex(obj.publicKey) !in rejected) out.add(armorSecretKeyRing(BcPqcCompat.secretRing(obj)))
                    is PGPPublicKeyRing -> if (fingerprintHex(obj.publicKey) !in rejected) out.add(armorPublicKeyRing(BcPqcCompat.publicRing(obj)))
                }
                obj = factory.nextObject()
            }
            out
        } catch (e: Exception) {
            emptyList()
        }
    }

    // ── Encrypt ────────────────────────────────────────────────────────

    /**
     * 4.6.0 (item 14): the container [encrypt] picks for these recipients.
     * True means SEIPDv2 (every recipient is v6, composite, or a v4 algo-35
     * interop key); false means SEIPDv1, because some recipient is v4.
     */
    fun usesSeipdV2(
        recipientPublicKeys: List<PGPPublicKeyRing>,
        recipientSubkeyChoices: Map<String, Long> = emptyMap(),
        v4Algo35Recipients: List<com.pgpony.android.crypto.pqc.V4Algo35Recipient> = emptyList()
    ): Boolean {
        // Capability is keyed off the primary key version (v6 => SEIPDv2-capable).
        // This is deliberately conservative: a v4 key that advertises SEIPDv2
        // support via its Features subpacket still gets SEIPDv1 here, which it
        // can read fine. 4.6.0 (item 17.1): decided by the key that will
        // actually be used, so a composite subkey that fails its binding
        // check cannot force the container choice.
        // 4.8.0 (#108): every key the message goes to counts, ADSKs included.
        val anyCompositeRecipient = recipientPublicKeys.any { r ->
            anyCompositeTarget(r, recipientSubkeyChoices[fingerprintHex(r.publicKey)])
        }
        // item 14 (#56): a v4 algo-35 recipient uses a v6 PKESK, which MUST
        // pair with SEIPDv2 (RFC 9580 5.1), so it forces AEAD as well.
        // Composite (ML-KEM+X25519) recipients mandate v6 framing (SEIPDv2).
        return anyCompositeRecipient || v4Algo35Recipients.isNotEmpty() ||
            (recipientPublicKeys.isNotEmpty() &&
                recipientPublicKeys.all {
                    it.publicKey.version == org.bouncycastle.bcpg.PublicKeyPacket.VERSION_6
                })
    }

    /**
     * 4.6.0 (item 14): true when a composite ML-DSA signature on a message to
     * these recipients would sit inside a SEIPDv1 container (some recipient is
     * v4). PGPony reads that shape, but GnuPG shows the message with an error
     * and RNP (Thunderbird) refuses it, so the Encrypt screen asks first.
     */
    fun compositeSignatureInSeipdV1(
        recipientPublicKeys: List<PGPPublicKeyRing>,
        recipientSubkeyChoices: Map<String, Long> = emptyMap(),
        v4Algo35Recipients: List<com.pgpony.android.crypto.pqc.V4Algo35Recipient> = emptyList()
    ): Boolean = !usesSeipdV2(recipientPublicKeys, recipientSubkeyChoices, v4Algo35Recipients)

    /**
     * Encrypt data to one or more recipients.
     *
     * Bouncy Castle handles RSA, Ed25519+Cv25519 (v4 ECDH), and v6 X25519
     * all through the same API — no routing needed (unlike iOS).
     */
    fun encrypt(
        data: ByteArray,
        recipientPublicKeys: List<PGPPublicKeyRing>,
        signingSecretKey: PGPSecretKeyRing? = null,
        passphrase: String? = null,
        // HW Phase 3 (encrypt-and-sign with a card key). When cardSession is
        // non-null the signature leg is produced on the card instead of from
        // a software secret key: the whole encrypt MUST run inside an active
        // NFC operation (card present) because CardPGPContentSigner taps the
        // card to sign. signingSecretKey/passphrase are ignored in that case.
        cardSession: OpenPgpCardSession? = null,
        cardPin: ByteArray? = null,
        cardSigningPublicKey: PGPPublicKey? = null,
        filename: String? = null,
        armor: Boolean = true,
        // §4.5 (#22): user-chosen signing subkey; null = automatic pick.
        signingKeyId: Long? = null,
        // item 13 (#36): per-recipient chosen encryption subkey, keyed by the
        // recipient's primary fingerprint (hex, uppercase); absent = automatic.
        recipientSubkeyChoices: Map<String, Long> = emptyMap(),
        // item 14 (#56): v4 Ed25519 + algo-35 recipients, carried separately
        // because their algo-35 subkey is not a BouncyCastle public key.
        v4Algo35Recipients: List<com.pgpony.android.crypto.pqc.V4Algo35Recipient> = emptyList(),
        // #30/#31: composite ML-DSA + EdDSA inline signing. When set, the message
        // is signed through the raw-bytes composite path (CompositeDocumentSigner)
        // instead of BouncyCastle, which cannot build an algo-30/31 signature.
        // signingSecretKey is ignored in that case.
        compositeSignSuite: com.pgpony.android.crypto.pqc.CompositeSignSuite? = null,
        compositeSignSecret: ByteArray? = null,
        compositeSignerFingerprint: ByteArray? = null,
        // 4.6.0 (item 14): false leaves a composite signature out when the
        // container is SEIPDv1 (a v4 recipient), the "Send unsigned" answer
        // to the Encrypt screen's prompt. True (the default, and the OpenPGP
        // provider's behavior, since the calling app asked for a signature)
        // keeps it.
        compositeSignInSeipdV1: Boolean = true,
        // 3.0.0 (5d-4): a complete signed message (one-pass signatures, the
        // literal data and the signatures) built by the caller, for signers
        // this function cannot combine itself (several signing keys, a text-
        // mode signature). When set, it is encrypted as it stands: [data] and
        // every signing parameter above are ignored.
        presignedInline: ByteArray? = null
    ): ByteArray {
        // 4.8.0 (item 4j): when the signing key picked from a classical ring is
        // a composite ML-DSA signing subkey, sign through the composite inline
        // path with that subkey, as for a composite primary.
        if (presignedInline == null && compositeSignSuite == null && cardSession == null && signingSecretKey != null) {
            val picked = pickSigningSecretKey(signingSecretKey, signingKeyId)
                ?: throw noSigningKeyError(signingSecretKey)
            com.pgpony.android.crypto.pqc.CompositeSubkeySigning.forPicked(picked, passphrase)?.let { c ->
                return encrypt(
                    data = data,
                    recipientPublicKeys = recipientPublicKeys,
                    signingSecretKey = null,
                    passphrase = passphrase,
                    filename = filename,
                    armor = armor,
                    recipientSubkeyChoices = recipientSubkeyChoices,
                    v4Algo35Recipients = v4Algo35Recipients,
                    compositeSignSuite = c.suite,
                    compositeSignSecret = c.secret,
                    compositeSignerFingerprint = c.fingerprint,
                    compositeSignInSeipdV1 = compositeSignInSeipdV1
                )
            }
        }
        val outputStream = ByteArrayOutputStream()
        val armoredOut = if (armor) ArmoredOutputStream(outputStream).stripVersion() else null
        val targetOut = armoredOut ?: outputStream

        try {
            // Encrypted data generator. V6-4: emit RFC 9580 SEIPDv2 (AEAD / OCB)
            // when EVERY recipient is a v6 key, otherwise SEIPDv1 (AES-256-CFB +
            // MDC). The SEIPD version is a single per-message choice — all
            // recipients share one container — so it is all-or-nothing: the
            // moment any recipient is v4 (the common case for existing keys), the
            // whole message falls back to SEIPDv1 so the v4 recipient can still
            // decrypt. v6 keys always support SEIPDv2, so the all-v6 gate never
            // produces a container a recipient can't read. This mirrors BouncyCastle's
            // own high-level negotiation (setWithAEAD(OCB, AEAD_CHUNK_POW) + setUseV6AEAD()), and
            // v6 PKESKs are emitted automatically for the v6 recipient keys by
            // PGPEncryptedDataGenerator under v6 AEAD.
            //
            // Capability is keyed off the primary key version (v6 => SEIPDv2-capable).
            // This is deliberately conservative: a v4 key that advertises SEIPDv2
            // support via its Features subpacket still gets SEIPDv1 here, which it
            // can read fine. A Features-based predicate is a possible later refinement.
            // 4.6.0 (item 17.1): decided by the key that will actually be used,
            // so a composite subkey that fails its binding check cannot force
            // the container choice.
            val allRecipientsV6 = usesSeipdV2(recipientPublicKeys, recipientSubkeyChoices, v4Algo35Recipients)
            // 4.6.0 (item 14): a composite ML-DSA signature is v6 framed (v6
            // one-pass signature and v6 signature packets). Inside a SEIPDv1
            // container, which only happens when some recipient is v4, PGPony
            // still reads it, but GnuPG prints the text and fails with
            // "unknown version 6", and RNP (Thunderbird) refuses the whole
            // message. The Encrypt screen asks first
            // ([compositeSignatureInSeipdV1]); on "Send unsigned" the caller
            // passes compositeSignInSeipdV1 = false and the signature is left
            // out, the message still encrypted to every recipient.
            val compositeRequested = presignedInline == null && compositeSignSecret != null &&
                compositeSignSuite != null && compositeSignerFingerprint != null
            val signComposite = compositeRequested && (allRecipientsV6 || compositeSignInSeipdV1)
            // 3.0.0 (5d-3): the strongest cipher every recipient lists
            // (RecipientPreferences); AES-256 when none limits it.
            val encBuilder = org.bouncycastle.openpgp.operator.bc.BcPGPDataEncryptorBuilder(
                RecipientPreferences.cipherFor(recipientPublicKeys)
            )
            val encGen = if (allRecipientsV6) {
                encBuilder
                    .setWithAEAD(org.bouncycastle.bcpg.AEADAlgorithmTags.OCB, AEAD_CHUNK_POW)
                    .setUseV6AEAD()
                    .setSecureRandom(SecureRandom())
            } else {
                encBuilder
                    .setWithIntegrityPacket(true)
                    .setSecureRandom(SecureRandom())
            }

            val encryptedGen = PGPEncryptedDataGenerator(encGen)

            // Add each recipient's encryption subkey.
            // 4.8.0 (#108): and every ADSK the recipient's key carries, as GnuPG
            // does, so a holder of only the ADSK can read the message.
            for (ring in recipientPublicKeys) {
                val keys = recipientEncryptionKeys(ring, recipientSubkeyChoices[fingerprintHex(ring.publicKey)])
                    ?: throw noEncryptionKey(ring)
                for (encKey in keys) addRecipientMethod(encryptedGen, encKey)
            }

            // item 14 (#56): add a method generator per v4 algo-35 recipient. The
            // KEM is the version-agnostic composite core; only the PKESK target
            // framing (v6 PKESK, key-version 4, 20-octet fingerprint) is v4.
            for (v4 in v4Algo35Recipients) {
                encryptedGen.addMethod(
                    com.pgpony.android.crypto.pqc.V4Algo35EncryptionMethodGenerator(
                        v4.publicMaterial, v4.subkeyFingerprint
                    )
                )
            }

            val encryptedOut = encryptedGen.open(targetOut, ByteArray(4096))

            // Compressed data generator
            val compGen = PGPCompressedDataGenerator(PGPCompressedData.ZLIB)
            val compOut = compGen.open(encryptedOut)

            // #30/#31: composite ML-DSA + EdDSA cannot be signed by BouncyCastle.
            // When a composite signer is supplied, write the whole inline one-pass
            // signed payload (OPS + Literal + Signature) through the raw-bytes
            // composite path and skip the BC signing block entirely.
            if (presignedInline != null) {
                compOut.write(presignedInline)
            } else if (signComposite) {
                compOut.write(
                    com.pgpony.android.crypto.pqc.CompositeDocumentSigner.signInline(
                        compositeSignSuite!!, compositeSignSecret!!, compositeSignerFingerprint!!,
                        data, fileName = filename ?: ""
                    )
                )
            } else {
            // Optional signature
            var sigGen: PonySigGen? = null
            // Phase A3 fix: the prior guard was `signingSecretKey != null
            // && passphrase != null`, which silently skipped signing whenever
            // the signing key was unprotected (no passphrase). Result: the
            // "Also sign this message" toggle had no effect on Ed25519 keys
            // generated without a passphrase, since this app's generator
            // creates passphrase-less keys by default. Drop the passphrase
            // half of the guard so any non-null signing key gets signed; the
            // null-passphrase case is handled by passing an empty char array
            // to BcPBESecretKeyDecryptorBuilder.build(), which BC accepts
            // for keys whose s2KUsage indicates unencrypted storage.
            //
            // Phase A10b Fix1: extractPrivateKey wrapped in its own
            // try/catch that translates BC's generic PGPException
            // ("checksum mismatch at  in checksum of 20 bytes") into
            // typed SigningError.PassphraseRequired / InvalidPassphrase
            // so the encrypt+sign UI path can prompt for a passphrase
            // the way signOnly already does. Disambiguation rule
            // copies SigningService.buildSignatureGenerator(): if
            // s2KUsage is 0 the secret material is unencrypted so the
            // failure can't be passphrase-related; non-zero means it
            // IS encrypted and passphrase is the likely culprit.
            // The outer `catch (e: SigningError)` clause below the
            // body lets these typed errors bubble past the generic
            // EncryptionFailed wrap.
            if (compositeRequested) {
                // item 14: composite signature left out by request (see
                // above); no other signer stands in for it.
            } else if (cardSession != null && cardSigningPublicKey != null && cardPin != null) {
                // Card-backed signature. The content signer taps the card to
                // sign the SHA-256 digest; BC assembles the one-pass-sig +
                // signature packets around the literal data exactly as for a
                // software key. Mirrors CardSigningService.buildGenerator: a
                // stub PGPPrivateKey carries only the key ID — the card does
                // the actual signing.
                // V6-5: pass the card's signing public key so BC selects the
                // signature version from it (v6 key => v6 signature). For v6 BC
                // generates the salt and writes it into the content signer's
                // output stream first, so CardPGPContentSigner (which hashes
                // everything written) signs the correct salted v6 digest. No-op
                // for v4 card keys.
                sigGen = PonySigGen(
                    CardPGPContentSignerBuilder(cardSession, cardPin, cardSigningPublicKey),
                    cardSigningPublicKey
                )
                sigGen.init(
                    PGPSignature.BINARY_DOCUMENT,
                    PGPPrivateKey(cardSigningPublicKey.keyID, cardSigningPublicKey.publicKeyPacket, null)
                )
                val cardSubpackets = PGPSignatureSubpacketGenerator()
                cardSubpackets.setIssuerFingerprint(false, cardSigningPublicKey)
                sigGen.setHashedSubpackets(cardSubpackets.generate())
                sigGen.generateOnePassVersion(false).encode(compOut)
            } else if (signingSecretKey != null) {
                val signingKey = pickSigningSecretKey(signingSecretKey, signingKeyId)
                    ?: throw noSigningKeyError(signingSecretKey)
                enforceArgon2Policy(signingKey.s2K)
                val privateKey = try {
                    signingKey.extractPrivateKey(
                        SecretKeyUnlock.decryptor((passphrase ?: "").toCharArray())
                    )
                } catch (e: PGPException) {
                    if (signingKey.s2KUsage.toInt() != 0) {
                        if (passphrase.isNullOrEmpty()) throw SigningError.PassphraseRequired()
                        throw SigningError.InvalidPassphrase()
                    }
                    throw SigningError.SigningFailed(e.message ?: "Failed to unlock signing key")
                }

                sigGen = PonySigGen(
                    org.bouncycastle.openpgp.operator.bc.BcPGPContentSignerBuilder(
                        // 3.0.0 (5d-3): the strongest hash every recipient lists.
                        signingKey.publicKey.algorithm,
                        // 4.8.0 (4l, #109): never shorter than an ECDSA signer's curve.
                        EcCurveOid.signatureHash(signingKey.publicKey, RecipientPreferences.hashFor(recipientPublicKeys))
                    ),
                    signingKey.publicKey
                )
                sigGen.init(PGPSignature.BINARY_DOCUMENT, privateKey)

                // Add issuer fingerprint subpacket — matches iOS Ed25519 behavior
                val subpacketGen = PGPSignatureSubpacketGenerator()
                subpacketGen.setIssuerFingerprint(false, signingKey.publicKey)
                sigGen.setHashedSubpackets(subpacketGen.generate())

                sigGen.generateOnePassVersion(false).encode(compOut)
            }

            // Literal data. 4.7.3: a v5 signer hashes these same literal fields.
            val litFormat = if (filename != null) PGPLiteralData.BINARY else PGPLiteralData.UTF8
            val litDate = Date()
            sigGen?.setLiteralData(litFormat, filename ?: "", litDate)
            val litGen = PGPLiteralDataGenerator()
            val litOut = litGen.open(
                compOut,
                litFormat,
                filename ?: "",
                data.size.toLong(),
                litDate
            )

            litOut.write(data)
            litOut.close()
            litGen.close()

            // Finalize signature — update with the data that was signed
            if (sigGen != null) {
                sigGen.update(data)
                sigGen.generate().encode(compOut)
            }
            }

            compOut.close()
            compGen.close()
            encryptedOut.close()
            encryptedGen.close()

            armoredOut?.close()
        } catch (e: PGPCryptoError) {
            throw e
        } catch (e: SigningError) {
            // Phase A10b Fix1: signing-key unlock failure (passphrase
            // needed / wrong passphrase / unprotected-but-corrupt).
            // Re-throw so EncryptDecryptViewModel can route this to a
            // passphrase prompt instead of the generic "Encryption
            // failed: checksum mismatch at  in checksum of 20 bytes"
            // error that BouncyCastle emits and the previous catch
            // wrapped into EncryptionFailed.
            throw e
        } catch (e: Exception) {
            throw PGPCryptoError.EncryptionFailed(e.message ?: "Unknown error")
        }

        return outputStream.toByteArray()
    }

    /**
     * 4.0.0 Phase P2d (additive) — streaming encrypt for the OpenPGP API
     * provider's large-attachment path. Identical packet output shape to
     * [encrypt] (SEIPD v1 / all-v6 SEIPD v2, ZLIB compression, optional
     * inline software signature), but the plaintext flows through in
     * 64 KiB chunks: the literal packet uses partial lengths instead of
     * a declared size, and the signature digest updates per chunk.
     *
     * The signing key is unlocked BEFORE any output byte is written, so
     * SigningError.PassphraseRequired / InvalidPassphrase always fire
     * with a clean (empty) output stream — the provider's passphrase
     * interaction depends on that ordering.
     *
     * Card signing IS supported here (P2c Fix3): pass a non-null
     * [cardSession] + [cardPin] + [cardSigningPublicKey] and the
     * signature leg taps the card at the end, exactly like the buffered
     * [encrypt]. Streaming + [enableCompression]=false is what keeps a
     * large card sign+encrypt fast enough that the NFC tag doesn't go
     * stale ("Tag is out of date") — the card stays connected only for
     * the seconds the AES pass takes, not the minute ZLIB would spend on
     * an incompressible video.
     *
     * The software signing key is unlocked BEFORE any output byte is
     * written, so SigningError.PassphraseRequired / InvalidPassphrase
     * always fire with a clean (empty) output stream — the provider's
     * passphrase interaction depends on that ordering. Does not close
     * [output].
     */
    fun encryptStream(
        input: java.io.InputStream,
        output: java.io.OutputStream,
        recipientPublicKeys: List<PGPPublicKeyRing>,
        signingSecretKey: PGPSecretKeyRing? = null,
        passphrase: String? = null,
        filename: String? = null,
        armor: Boolean = true,
        enableCompression: Boolean = true,
        cardSession: OpenPgpCardSession? = null,
        cardPin: ByteArray? = null,
        cardSigningPublicKey: PGPPublicKey? = null,
        // 4.9.0 (item 9, #132): signs on a card that is asked for only once
        // the whole input has been hashed, instead of [cardSession], which has
        // to stay connected from the first byte. Gets the PSO:CDS input and
        // returns the card's raw signature; may block while the user taps.
        // Needs [cardSigningPublicKey]; [cardPin] is not used.
        cardSignLater: ((ByteArray) -> ByteArray)? = null,
        // ── 4.0.4: optional password (SKESK) recipient ────────────────
        //
        // Set to produce a `gpg -c` style message, alone or alongside
        // public-key recipients. The S2K choice mirrors [encryptSymmetric]
        // exactly so the two produce interoperable output: Argon2id (S2K
        // type 4) by default, iterated-salted SHA-256 (type 3) when
        // [useArgon2] is false for readers older than BC 1.79.
        //
        // This exists so the Encrypt tab's Password mode can stream a
        // large file instead of buffering it (issue #6); encryptSymmetric
        // takes and returns whole ByteArrays and cannot.
        messagePassword: String? = null,
        useArgon2: Boolean = false,
        // §4.5 (#22): user-chosen signing subkey; null = automatic pick.
        signingKeyId: Long? = null,
        // item 13 (#36): per-recipient chosen encryption subkey, keyed by the
        // recipient's primary fingerprint (hex, uppercase); absent = automatic.
        recipientSubkeyChoices: Map<String, Long> = emptyMap(),
        // item 14 (#56): v4 Ed25519 + algo-35 interop recipients. Not BC rings, so
        // they travel their own channel (raw public material + v4 fingerprint) and
        // force SEIPDv2, exactly as in encrypt().
        v4Algo35Recipients: List<com.pgpony.android.crypto.pqc.V4Algo35Recipient> = emptyList(),
        // 4.7.0 (item 23, #73): a composite ML-DSA signer, as in encrypt(). The
        // composite signature hashes the content as it streams, so encrypt and
        // sign no longer reads the whole file into memory. Unlocked by the
        // caller (the secret is raw material); [compositeSignInSeipdV1] = false
        // leaves the signature out when some recipient forces SEIPDv1.
        compositeSignSuite: com.pgpony.android.crypto.pqc.CompositeSignSuite? = null,
        compositeSignSecret: ByteArray? = null,
        compositeSignerFingerprint: ByteArray? = null,
        compositeSignInSeipdV1: Boolean = true
    ) {
        // 4.8.0 (item 4j): a composite ML-DSA signing subkey picked from a
        // classical ring signs through the composite path, as in encrypt().
        val cardSigner = when {
            cardSigningPublicKey == null -> null
            cardSignLater != null -> CardPGPContentSignerBuilder(cardSigningPublicKey, cardSignLater)
            cardSession != null && cardPin != null ->
                CardPGPContentSignerBuilder(cardSession, cardPin, cardSigningPublicKey)
            else -> null
        }
        if (compositeSignSuite == null && cardSession == null && cardSigner == null && signingSecretKey != null) {
            val picked = pickSigningSecretKey(signingSecretKey, signingKeyId)
                ?: throw noSigningKeyError(signingSecretKey)
            com.pgpony.android.crypto.pqc.CompositeSubkeySigning.forPicked(picked, passphrase)?.let { c ->
                return encryptStream(
                    input = input,
                    output = output,
                    recipientPublicKeys = recipientPublicKeys,
                    signingSecretKey = null,
                    passphrase = passphrase,
                    filename = filename,
                    armor = armor,
                    enableCompression = enableCompression,
                    messagePassword = messagePassword,
                    useArgon2 = useArgon2,
                    recipientSubkeyChoices = recipientSubkeyChoices,
                    v4Algo35Recipients = v4Algo35Recipients,
                    compositeSignSuite = c.suite,
                    compositeSignSecret = c.secret,
                    compositeSignerFingerprint = c.fingerprint,
                    compositeSignInSeipdV1 = compositeSignInSeipdV1
                )
            }
        }
        val compositeRequested = compositeSignSuite != null && compositeSignSecret != null &&
            compositeSignerFingerprint != null
        // 1) Build the signer FIRST. Software: unlock up front (clean
        //    output guarantee). Card: the content-signer defers the tap
        //    to getSignature() at the very end.
        var sigGen: PonySigGen? = null
        if (compositeRequested) {
            // Composite signing goes through compositeInline below; no
            // classical signer stands in for it.
        } else if (cardSigner != null && cardSigningPublicKey != null) {
            sigGen = PonySigGen(cardSigner, cardSigningPublicKey)
            sigGen.init(
                PGPSignature.BINARY_DOCUMENT,
                PGPPrivateKey(cardSigningPublicKey.keyID, cardSigningPublicKey.publicKeyPacket, null)
            )
            val cardSubpackets = PGPSignatureSubpacketGenerator()
            cardSubpackets.setIssuerFingerprint(false, cardSigningPublicKey)
            sigGen.setHashedSubpackets(cardSubpackets.generate())
        } else if (signingSecretKey != null) {
            val signingKey = pickSigningSecretKey(signingSecretKey, signingKeyId)
                ?: throw noSigningKeyError(signingSecretKey)
            enforceArgon2Policy(signingKey.s2K)
            val privateKey = try {
                signingKey.extractPrivateKey(
                    SecretKeyUnlock.decryptor((passphrase ?: "").toCharArray())
                )
            } catch (e: PGPException) {
                if (signingKey.s2KUsage.toInt() != 0) {
                    if (passphrase.isNullOrEmpty()) throw SigningError.PassphraseRequired()
                    throw SigningError.InvalidPassphrase()
                }
                throw SigningError.SigningFailed(e.message ?: "Failed to unlock signing key")
            }
            sigGen = PonySigGen(
                org.bouncycastle.openpgp.operator.bc.BcPGPContentSignerBuilder(
                    // 3.0.0 (5d-3): the strongest hash every recipient lists.
                    signingKey.publicKey.algorithm,
                    // 4.8.0 (4l, #109): never shorter than an ECDSA signer's curve.
                    EcCurveOid.signatureHash(signingKey.publicKey, RecipientPreferences.hashFor(recipientPublicKeys))
                ),
                signingKey.publicKey
            )
            sigGen.init(PGPSignature.BINARY_DOCUMENT, privateKey)
            val subpacketGen = PGPSignatureSubpacketGenerator()
            subpacketGen.setIssuerFingerprint(false, signingKey.publicKey)
            sigGen.setHashedSubpackets(subpacketGen.generate())
        }

        val armoredOut = if (armor) ArmoredOutputStream(output).stripVersion() else null
        val targetOut = armoredOut ?: output
        try {
            // Same SEIPD negotiation as encrypt().
            // 4.6.0 (item 17.1): decided by the key that will actually be used,
            // so a composite subkey that fails its binding check cannot force
            // the container choice.
            // 4.8.0 (#108): ADSKs included, as in usesSeipdV2.
            val anyCompositeRecipient = recipientPublicKeys.any { r ->
                anyCompositeTarget(r, recipientSubkeyChoices[fingerprintHex(r.publicKey)])
            }
            // Composite (ML-KEM+X25519) recipients mandate v6 framing (SEIPDv2),
            // so a composite recipient forces AEAD regardless of the version scan.
            // item 14 (#56): a v4 algo-35 recipient uses a v6 PKESK, which MUST
            // pair with SEIPDv2 (RFC 9580 5.1), so it forces AEAD too.
            val hasV4Algo35Recipient = v4Algo35Recipients.isNotEmpty()
            val allRecipientsV6 = anyCompositeRecipient || hasV4Algo35Recipient ||
                (recipientPublicKeys.isNotEmpty() &&
                    recipientPublicKeys.all {
                        it.publicKey.version == org.bouncycastle.bcpg.PublicKeyPacket.VERSION_6
                    })
            val encBuilder = org.bouncycastle.openpgp.operator.bc.BcPGPDataEncryptorBuilder(
                RecipientPreferences.cipherFor(recipientPublicKeys) // 3.0.0 (5d-3)
            )
            val encGen = if (allRecipientsV6) {
                encBuilder
                    .setWithAEAD(org.bouncycastle.bcpg.AEADAlgorithmTags.OCB, AEAD_CHUNK_POW)
                    .setUseV6AEAD()
                    .setSecureRandom(SecureRandom())
            } else {
                encBuilder
                    .setWithIntegrityPacket(true)
                    .setSecureRandom(SecureRandom())
            }
            val encryptedGen = PGPEncryptedDataGenerator(encGen)
            for (ring in recipientPublicKeys) {
                // 4.8.0 (#108): the chosen encryption subkey plus every ADSK.
                val keys = recipientEncryptionKeys(ring, recipientSubkeyChoices[fingerprintHex(ring.publicKey)])
                    ?: throw noEncryptionKey(ring)
                for (encKey in keys) addRecipientMethod(encryptedGen, encKey)
            }

            // item 14 (#56): a method generator per v4 algo-35 recipient (v6 PKESK,
            // key-version 4, 20-octet fingerprint; the KEM core is version-agnostic).
            for (v4 in v4Algo35Recipients) {
                encryptedGen.addMethod(
                    com.pgpony.android.crypto.pqc.V4Algo35EncryptionMethodGenerator(
                        v4.publicMaterial, v4.subkeyFingerprint
                    )
                )
            }

            // 4.0.4 — password (SKESK) recipient, if one was supplied. Added
            // after the public-key methods so a message can carry both.
            if (messagePassword != null) {
                encryptedGen.addMethod(
                    if (useArgon2) {
                        org.bouncycastle.openpgp.operator.bc.BcPBEKeyEncryptionMethodGenerator(
                            messagePassword.toCharArray(),
                            org.bouncycastle.bcpg.S2K.Argon2Params.memoryConstrainedParameters()
                        ).setSecureRandom(SecureRandom())
                    } else {
                        org.bouncycastle.openpgp.operator.bc.BcPBEKeyEncryptionMethodGenerator(
                            messagePassword.toCharArray(),
                            org.bouncycastle.openpgp.operator.bc.BcPGPDigestCalculatorProvider()
                                .get(HashAlgorithmTags.SHA256),
                            0xFF
                        )
                    }
                )
            }

            if (recipientPublicKeys.isEmpty() && v4Algo35Recipients.isEmpty() && messagePassword == null) {
                throw PGPCryptoError.EncryptionFailed("None of the selected recipients has an encryption key, and no password was set")
            }

            val encryptedOut = encryptedGen.open(targetOut, ByteArray(1 shl 16))

            // P2c Fix3: compression is optional. Skipping it keeps the
            // card-held time short (no ZLIB over a big incompressible
            // attachment) and, per the OpenPGP API's
            // EXTRA_ENABLE_COMPRESSION, is the client's call for software
            // sends too. When off, packets go straight into the SEIPD.
            val compGen = if (enableCompression) {
                PGPCompressedDataGenerator(PGPCompressedData.ZLIB)
            } else null
            val signAndLitOut: java.io.OutputStream =
                compGen?.open(encryptedOut) ?: encryptedOut

            sigGen?.generateOnePassVersion(false)?.encode(signAndLitOut)
            // 4.7.0 (item 23): the composite one-pass packet, same placement.
            val compositeInline = if (compositeRequested && (allRecipientsV6 || compositeSignInSeipdV1)) {
                com.pgpony.android.crypto.pqc.CompositeDocumentSigner.InlineStream(
                    compositeSignSuite!!, compositeSignSecret!!, compositeSignerFingerprint!!
                )
            } else null
            compositeInline?.let { signAndLitOut.write(it.onePassPacket()) }

            // Partial-length literal: the buffer overload streams without
            // a declared total size.
            val litFormat = if (filename != null) PGPLiteralData.BINARY else PGPLiteralData.UTF8
            val litDate = Date()
            sigGen?.setLiteralData(litFormat, filename ?: "", litDate) // 4.7.3: v5 signers hash these
            val litGen = PGPLiteralDataGenerator()
            val litOut = litGen.open(
                signAndLitOut,
                litFormat,
                filename ?: "",
                litDate,
                ByteArray(1 shl 16)
            )
            val buf = ByteArray(1 shl 16)
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                litOut.write(buf, 0, n)
                sigGen?.update(buf, 0, n)
                compositeInline?.update(buf, 0, n)
            }
            litOut.close()
            litGen.close()
            compositeInline?.let { signAndLitOut.write(it.signaturePacket()) }

            // The card tap happens HERE (getSignature) — after the fast
            // AES pass, so the card was connected only briefly.
            sigGen?.let { it.generate().encode(signAndLitOut) }

            compGen?.close()
            encryptedOut.close()
            encryptedGen.close()
            armoredOut?.close()
        } catch (e: PGPCryptoError) {
            throw e
        } catch (e: SigningError) {
            throw e
        } catch (e: Exception) {
            throw PGPCryptoError.EncryptionFailed(e.message ?: "Unknown error")
        }
    }

    /**
     * Encrypt a text message and return armored output.
     */
    fun encryptMessage(
        message: String,
        recipientPublicKeys: List<PGPPublicKeyRing>,
        signingSecretKey: PGPSecretKeyRing? = null,
        passphrase: String? = null
    ): String {
        val encrypted = encrypt(
            data = message.toByteArray(Charsets.UTF_8),
            recipientPublicKeys = recipientPublicKeys,
            signingSecretKey = signingSecretKey,
            passphrase = passphrase,
            armor = true
        )
        return String(encrypted, Charsets.UTF_8)
    }

    // ── Symmetric / passphrase-only encryption (Phase A1) ──────────────

    /**
     * Encrypt [data] to a passphrase ONLY — no recipient keypair. This is
     * the Android equivalent of `gpg -c` (OpenPGP password-encrypted
     * message: a Symmetric-Key Encrypted Session Key packet, tag 3,
     * wrapping a SEIPD body). iOS hand-builds the SKESK + SEIPD; on
     * Android BouncyCastle owns the packet bytes via
     * PGPEncryptedDataGenerator.addMethod(BcPBEKeyEncryptionMethodGenerator).
     *
     * Defaults (see PHASE_A1_NOTES.md and the master plan §10.2):
     *
     *   - [useAead] = false  → **SEIPDv1** (AES-256-CFB + MDC). This is the
     *     broadest-interop container for `gpg -c` consumers, including
     *     GnuPG 2.2.x. true → SEIPDv2 (RFC 9580 tag-18 v2, AEAD/OCB),
     *     matching the v6 posture but only readable by GnuPG 2.4+ / Sequoia.
     *
     *   - [useArgon2] = true → **Argon2id S2K** (RFC 9580 type 4), matching
     *     the app's v6 Argon2id posture. CRITICAL: we use BouncyCastle's
     *     `Argon2Params.memoryConstrainedParameters()` (Argon2id, 3 passes,
     *     4 lanes, **64 MiB**). The no-arg `Argon2Params()` default is
     *     2 GiB (memSizeExp=21) and would OOM most phones — never use it
     *     here. Argon2 S2K requires GnuPG 2.4+ on the consuming side; set
     *     [useArgon2] = false for an iterated-salted SHA-256 S2K (type 3)
     *     that GnuPG 2.2.x can also read.
     *
     * [filename], when non-null, marks the literal packet BINARY (file
     * mode) and embeds the name; null produces a UTF-8 text literal —
     * mirroring [encrypt]. The literal/compressed pipeline is identical to
     * the recipient path; only the session-key method differs (password
     * instead of public-key).
     */
    fun encryptSymmetric(
        data: ByteArray,
        passphrase: String,
        filename: String? = null,
        armor: Boolean = true,
        useAead: Boolean = false,
        useArgon2: Boolean = false
    ): ByteArray {
        if (passphrase.isEmpty()) {
            throw PGPCryptoError.EncryptionFailed("Passphrase must not be empty")
        }

        val outputStream = ByteArrayOutputStream()
        val armoredOut = if (armor) ArmoredOutputStream(outputStream).stripVersion() else null
        val targetOut = armoredOut ?: outputStream

        try {
            val encBuilder = org.bouncycastle.openpgp.operator.bc.BcPGPDataEncryptorBuilder(
                SymmetricKeyAlgorithmTags.AES_256
            ).setSecureRandom(SecureRandom())

            if (useAead) {
                // SEIPDv2 (RFC 9580) — AEAD/OCB, v6 framing. Mirrors the
                // recipient path's all-v6 branch.
                encBuilder.setWithAEAD(org.bouncycastle.bcpg.AEADAlgorithmTags.OCB, AEAD_CHUNK_POW)
                    .setUseV6AEAD()
            } else {
                // SEIPDv1 — AES-256-CFB + MDC. Maximal interop for `gpg -c`.
                encBuilder.setWithIntegrityPacket(true)
            }

            val encryptedGen = PGPEncryptedDataGenerator(encBuilder)

            val method = if (useArgon2) {
                // Argon2id S2K (type 4). 64 MiB memory-constrained params —
                // NOT the 2 GiB no-arg default. A fresh 16-byte salt is
                // generated inside Argon2Params from the platform SecureRandom.
                // 3.0.0 (5d-4): the generator needs its own SecureRandom; a v6
                // SKESK (with AEAD) draws its IV from it, and without one the
                // rfc9580 password profile failed with a null random.
                org.bouncycastle.openpgp.operator.bc.BcPBEKeyEncryptionMethodGenerator(
                    passphrase.toCharArray(),
                    org.bouncycastle.bcpg.S2K.Argon2Params.memoryConstrainedParameters()
                ).setSecureRandom(SecureRandom())
            } else {
                // Iterated-salted SHA-256 S2K (type 3) at the max single-byte
                // count (0xFF) for GnuPG 2.2.x-compatible output.
                org.bouncycastle.openpgp.operator.bc.BcPBEKeyEncryptionMethodGenerator(
                    passphrase.toCharArray(),
                    org.bouncycastle.openpgp.operator.bc.BcPGPDigestCalculatorProvider()
                        .get(HashAlgorithmTags.SHA256),
                    0xFF
                )
            }
            encryptedGen.addMethod(method)

            val encryptedOut = encryptedGen.open(targetOut, ByteArray(4096))

            val compGen = PGPCompressedDataGenerator(PGPCompressedData.ZLIB)
            val compOut = compGen.open(encryptedOut)

            val litGen = PGPLiteralDataGenerator()
            val litOut = litGen.open(
                compOut,
                if (filename != null) PGPLiteralData.BINARY else PGPLiteralData.UTF8,
                filename ?: "",
                data.size.toLong(),
                Date()
            )
            litOut.write(data)
            litOut.close()
            litGen.close()

            compOut.close()
            compGen.close()
            encryptedOut.close()
            encryptedGen.close()

            armoredOut?.close()
        } catch (e: PGPCryptoError) {
            throw e
        } catch (e: Exception) {
            throw PGPCryptoError.EncryptionFailed(e.message ?: "Unknown error")
        }

        return outputStream.toByteArray()
    }

    /**
     * Text convenience wrapper around [encryptSymmetric] returning armored
     * output, mirroring [encryptMessage] for the recipient path.
     */
    fun encryptSymmetricMessage(
        message: String,
        passphrase: String,
        useAead: Boolean = false,
        useArgon2: Boolean = false
    ): String {
        val encrypted = encryptSymmetric(
            data = message.toByteArray(Charsets.UTF_8),
            passphrase = passphrase,
            filename = null,
            armor = true,
            useAead = useAead,
            useArgon2 = useArgon2
        )
        return String(encrypted, Charsets.UTF_8)
    }

    // ── Decrypt ────────────────────────────────────────────────────────

    /**
     * Decrypt an encrypted PGP message.
     *
     * On Bouncy Castle 1.84 this path handles, via BC's high-level API:
     *   - SEIPD v1 (AES-256-CFB + MDC, continuous CFB — no §13.9 resync bug)
     *   - SEIPD v2 (RFC 9580 tag-18 version-2 AEAD; OCB is the mandatory
     *     mode). This is the v6 encryption container — distinct from the
     *     deprecated LibrePGP "tag 20" OCB packet, which BC will also read
     *     if a GnuPG 2.4-style message presents one.
     *   - RSA session-key unwrap
     *   - ECDH session-key unwrap: Cv25519 (v4) and native X25519 (v6,
     *     RFC 9580) — EC point byte-ordering handled inside BC
     *   - Zlib/BZip2 decompression
     *   - S2K types 0/1/3 (simple/salted/iterated) + type 4 (Argon2id);
     *     Argon2 requires BC >= 1.79, and we ship 1.84
     *
     * Recipient and signer keys are resolved by BC numeric key ID
     * throughout (findSecretKey / findPublicKey), which derives v6 key IDs
     * from the LEADING fingerprint bytes and searches subkeys — so v6 keys
     * and modern split-subkey layouts resolve here without any v4-specific
     * string handling.
     */
    fun decrypt(
        encryptedData: ByteArray,
        secretKeyRings: List<PGPSecretKeyRing>,
        passphrase: String?,
        verificationKeys: List<PGPPublicKeyRing>? = null,
        // #26 (RC4): raw composite-primary rings tried packet-level for decrypt.
        compositePrimaryRings: List<ByteArray> = emptyList()
    ): DecryptResult {
        // Hoisted above the try so the catch blocks can read it: true once
        // we've committed to the symmetric (SKESK) path, which changes how a
        // failure is interpreted (bad passphrase vs. genuine corruption).
        var usedSymmetric = false
        // 4.1.0 - hoisted for the same reason as usedSymmetric: the throw
        // site below is outside the block where the PKESK list is built, and
        // "no key matched" reads very differently for an addressed message
        // than for a `gpg -R` one.
        var sawWildcardPkesk = false
        // The SEIPD object we actually decrypted, kept so its integrity
        // protection can be verified AFTER the plaintext stream is fully read
        // (BC validates SEIPDv1's MDC only on an explicit verify(); without it,
        // CFB-malleable ciphertext and legacy unprotected packets slip through).
        var integrityObj: org.bouncycastle.openpgp.PGPEncryptedData? = null
        // #46: the id of the secret (sub)key that opened the session key, so
        // the UI can name which of the user's keys actually decrypted.
        var decryptingKeyId: Long? = null
        try {
            // 3.0.0 (5d-2): the message must be well formed (MessageGrammar):
            // ESKs, one encrypted data packet and nothing after it, with ESKs
            // of an unknown version or algorithm, or of the wrong version for
            // the encrypted data, skipped. A message that needed no change is
            // passed on exactly as given.
            val encryptedData = outerChecked(encryptedData)
            // Phase 2b: a composite (ML-KEM+X25519, algo 35) PKESK can't be
            // parsed by BouncyCastle (its PKESK reader throws on the unknown
            // algorithm), so try the hand-rolled composite path first. It
            // returns null when the message carries no composite PKESK, in
            // which case we fall back to BC's normal PKESK/SKESK discovery.
            // Tester report (RC7): catch a composite "no held key" miss instead of
            // failing outright. A miss means a composite recipient slot was
            // present but none of our held keys opened it; the message may
            // still carry a classical PKESK we can open, so we fall through to
            // the stripped-BC path below rather than throwing here.
            var compositeMiss: Exception? = null
            val composite = try {
                com.pgpony.android.crypto.pqc.CompositeDecryptor.tryDecrypt(
                    encryptedData, secretKeyRings, passphrase, compositePrimaryRings
                )
            } catch (e: com.pgpony.android.crypto.pqc.CompositeDecryptor.NoMatchingKey) {
                compositeMiss = e; null
            }
            // LibrePGP composite (algo 8) is a separate framing; try it when
            // the IETF (algo 35) path declined or missed.
            val librePgp = if (composite == null)
                try {
                    com.pgpony.android.crypto.pqc.CompositeLibrePGPDecryptor.tryDecrypt(
                        encryptedData, secretKeyRings, passphrase
                    )
                } catch (e: com.pgpony.android.crypto.pqc.CompositeLibrePGPDecryptor.NoMatchingKey) {
                    if (compositeMiss == null) compositeMiss = e
                    null
                } else null
            var decryptedStream: java.io.InputStream? = composite?.stream ?: librePgp?.stream
            var pbeData: PGPPBEEncryptedData? = null
            if (composite != null) {
                integrityObj = composite.integrity
            } else if (librePgp != null) {
                integrityObj = librePgp.integrity
            } else {
                // Tester report (RC7): a mixed multi-recipient message (composite +
                // classical) that we hold only a classical key for. BC can't
                // parse a message that still has a composite PKESK in it, so
                // when a composite slot missed, strip the composite PKESKs and
                // let BC open the classical slot on the remainder. If nothing
                // classical remains, surface the original composite miss.
                val miss = compositeMiss
                val bcBytes = if (miss != null) {
                    val stripped = com.pgpony.android.crypto.pqc.CompositePkeskStripper.strip(encryptedData)
                    if (stripped != null && stripped.removedComposite && stripped.hasOtherEsk) {
                        stripped.message
                    } else {
                        throw miss
                    }
                } else {
                    encryptedData
                }
                val inputStream = if (isArmored(bcBytes)) {
                    ArmoredInputStream(ByteArrayInputStream(bcBytes))
                } else {
                    ByteArrayInputStream(bcBytes)
                }

                val pgpFactory = JcaPGPObjectFactory(inputStream)
                val encData = findEncryptedData(pgpFactory)
                    ?: return signedOnly(bcBytes, verificationKeys)
                        ?: throw PGPCryptoError.DecryptionFailed("No encrypted data found in message")

                // Find matching secret key and decrypt session key. A message
                // may carry public-key (PKESK) and/or password (SKESK) session
                // keys; iterate once, take the first PKESK we hold a key for,
                // and remember any SKESK as the symmetric fallback.
                // 4.0.5 — collect first, resolve second. The old form
                // matched a single exact key ID inline, which missed
                // `gpg -R` hidden recipients entirely; see [resolvePkesk].
                val pkesks = mutableListOf<PGPPublicKeyEncryptedData>()
                for (obj in encData.encryptedDataObjects) {
                    when (obj) {
                        is PGPPublicKeyEncryptedData -> {
                            pkesks.add(obj)
                            if (obj.keyID == WILDCARD_KEY_ID) sawWildcardPkesk = true
                        }
                        is PGPPBEEncryptedData -> {
                            if (pbeData == null) pbeData = obj
                        }
                    }
                }
                if (decryptedStream == null) {
                    resolvePkesk(pkesks, secretKeyRings, passphrase)?.let { match ->
                        decryptedStream = match.stream
                        integrityObj = match.data
                        decryptingKeyId = match.decryptingKeyID
                    }
                }
            }

            // Phase A1: symmetric / passphrase-only message (`gpg -c`). When
            // no held key matched a PKESK but the message has an SKESK, the
            // same `passphrase` argument is the MESSAGE passphrase (there is
            // no secret key to unlock here). An absent passphrase is the
            // signal for the UI to prompt — surfaced as PassphraseRequired so
            // the Decrypt screen shows the password prompt rather than a
            // generic failure. BC reads the embedded S2K (incl. Argon2 type 4)
            // automatically.
            if (decryptedStream == null && pbeData != null) {
                if (passphrase.isNullOrEmpty()) throw PGPCryptoError.PassphraseRequired()
                // Finding A (11A): bound the Argon2 work factor read from the
                // SKESK before BC's getDataStream runs the KDF opaquely; a
                // crafted memory exponent would otherwise OOM-kill the app
                // pre-authentication.
                enforceSkeskArgon2Policy(encryptedData)
                // Commit to the symmetric path BEFORE the BC call: SEIPDv1's
                // quick-check (and SEIPDv2's AEAD tag) reject a wrong passphrase
                // inside getDataStream itself, so the flag must already be set
                // for the catch blocks to map that to InvalidPassphrase.
                usedSymmetric = true
                decryptedStream = pbeData.getDataStream(
                    GuardedPBEDataDecryptorFactory(
                        passphrase.toCharArray(),
                        org.bouncycastle.openpgp.operator.bc.BcPGPDigestCalculatorProvider()
                    )
                )
                integrityObj = pbeData
            }

            if (decryptedStream == null) {
                throw PGPCryptoError.NoMatchingKey(hiddenRecipient = sawWildcardPkesk)
            }

            // Parse the decrypted content. #30/#31: buffer the SEIPD plaintext
            // first. An inline COMPOSITE (ML-DSA + EdDSA) signed payload carries an
            // algo-30/31 one-pass packet that BouncyCastle throws on, so it must be
            // detected and routed to CompositeDocumentVerifier instead of the BC
            // object factory. The buffer is the (usually ZLIB-compressed) inner
            // packet stream, bounded by the same plaintext size cap.
            fun readDecrypted(): ByteArray {
                val cap = SecurityLimits.MAX_MESSAGE_PLAINTEXT_BYTES
                val bufOut = ByteArrayOutputStream()
                val chunk = ByteArray(8192)
                var total = 0L
                var n = decryptedStream!!.read(chunk)
                while (n >= 0) {
                    total += n
                    if (total > cap)
                        throw PGPCryptoError.ResourceLimitExceeded("decrypted message exceeds size cap")
                    bufOut.write(chunk, 0, n)
                    n = decryptedStream!!.read(chunk)
                }
                return bufOut.toByteArray()
            }
            fun parsePlain(decrypted: ByteArray): DecryptResult {
                // 3.0.0 (5d-2): the decrypted content must be one well-formed
                // message (no second literal, no stray packets after it);
                // signatures of an unknown version or algorithm are dropped.
                val plainBytes = plaintextChecked(decrypted)
                if (com.pgpony.android.crypto.pqc.CompositeDocumentVerifier.isCompositeInline(plainBytes)) {
                    val content = com.pgpony.android.crypto.pqc.CompositeDocumentVerifier.inlineContent(plainBytes)
                        ?: throw PGPCryptoError.DecryptionFailed("No literal data in composite inline message")
                    val claimedFp = com.pgpony.android.crypto.pqc.CompositeDocumentVerifier.claimedSignerOfInline(plainBytes)
                    return DecryptResult(
                        plaintext = try { String(content, Charsets.UTF_8) } catch (_: Exception) { "" },
                        data = content,
                        hasSignature = true,
                        compositeInline = true,
                        compositeInlineBytes = plainBytes,
                        compositeClaimedSignerFp = claimedFp,
                        filename = com.pgpony.android.crypto.pqc.CompositeDocumentVerifier.inlineFilename(plainBytes)
                    )
                }
                return processDecryptedContent(
                    JcaPGPObjectFactory(ByteArrayInputStream(plainBytes)), verificationKeys
                )
            }
            // item 11 (#54 Finding D): a corrupted, integrity-protected SEIPD can
            // fail either during content parsing (garbage packets, an earlier CFB
            // block) OR at the MDC gate below. On the public-key path those must
            // not be a distinguishable pair, so collapse a parse failure into the
            // SAME IntegrityCheckFailed the gate throws. The symmetric path keeps
            // its own wrong-passphrase remapping (usedSymmetric), and the DoS
            // size cap stays a distinct, size-only signal.
            val integrityProtected = integrityObj?.let { it.isIntegrityProtected() || it.isAEAD() } ?: false
            // No integrity protection at all (tag 9): refused before its
            // content is even parsed. There is no setting that allows it.
            if (integrityObj != null && !integrityProtected) {
                throw PGPCryptoError.IntegrityCheckFailed("Message has no integrity protection and was rejected")
            }
            val result = if (integrityProtected && !usedSymmetric) {
                try {
                    parsePlain(readDecrypted())
                } catch (rle: PGPCryptoError.ResourceLimitExceeded) {
                    throw rle
                } catch (any: Exception) {
                    throw PGPCryptoError.IntegrityCheckFailed(
                        "Integrity check failed - the message may have been tampered with"
                    )
                }
            } else {
                parsePlain(readDecrypted())
            }

            // INTEGRITY GATE. processDecryptedContent has now fully consumed the
            // plaintext stream, so the SEIPD integrity protection can be checked:
            //   - isIntegrityProtected() is false for a legacy unprotected SED
            //     packet (tag 9) -> reject; tampering would be undetectable.
            //   - verify() validates SEIPDv1's trailing MDC (and confirms
            //     SEIPDv2's AEAD tag, already enforced during the read). A false
            //     return or PGPException means the ciphertext was altered.
            // Thrown as IntegrityCheckFailed so the symmetric wrong-passphrase
            // remapping below leaves it untouched. The plaintext is never
            // returned when this fails.
            integrityObj?.let { io ->
// 3.1.0 Phase 7 Fix2 (origin: Token2 test, gpg 2.5 message):
                // GnuPG with AEAD-capable keys emits the LibrePGP "tag 20"
                // OCB packet. BC's isIntegrityProtected() is tag-18-only
                // (false for tag 20) and its verify() THROWS for tag 20 —
                // but AEAD authenticates every chunk during the stream
                // read; a tampered message throws before reaching this
                // gate. So: tag 20 counts as protected, and skips the
                // MDC-oriented verify(). SEIPDv2 (isAEAD + tag 18) keeps
                // using verify(), which BC short-circuits to true.
                val aead = io.isAEAD()
                val protected = io.isIntegrityProtected() || aead
                val intact = protected && try {
                    if (aead && !io.isIntegrityProtected()) true else io.verify()
                } catch (ie: PGPException) { false }
                if (!intact) {
                    throw PGPCryptoError.IntegrityCheckFailed(
                        if (!protected) "Message has no integrity protection and was rejected"
                        else "Integrity check failed - the message may have been tampered with"
                    )
                }
            }
            val weakDecryptor = decryptingKeyId?.let { id ->
                secretKeyRings.firstNotNullOfOrNull { r -> r.getPublicKey(id)?.let { KeyPolicy.weakLabel(it, r.publicKey) } }
            }
            return result.copy(decryptingKeyIdRaw = decryptingKeyId, decryptionWeakKey = weakDecryptor)

        } catch (e: com.pgpony.android.crypto.pqc.CompositeSecretKeyMaterial.ProtectedKeyException) {
            // #26 (RC4): a locked composite key surfaces as "passphrase required"
            // so the Decrypt screen prompts, not as a generic failure.
            throw lockedCompositeKey(e, passphrase) ?: PGPCryptoError.PassphraseRequired()
        } catch (e: com.pgpony.android.crypto.pqc.CompositeSecretProtection.ProtectedKeyException) {
            throw lockedCompositeKey(e, passphrase) ?: PGPCryptoError.DecryptionFailed(e.message ?: "Unknown error")
        } catch (e: com.pgpony.android.crypto.pqc.CompositeLibrePGPKeyMaterial.ProtectedKeyException) {
            throw lockedCompositeKey(e, passphrase) ?: PGPCryptoError.DecryptionFailed(e.message ?: "Unknown error")
        } catch (e: com.pgpony.android.crypto.pqc.V4Algo35Protection.ProtectedKeyException) {
            throw lockedCompositeKey(e, passphrase) ?: PGPCryptoError.DecryptionFailed(e.message ?: "Unknown error")
        } catch (e: PGPCryptoError) {
            // A symmetric decrypt with a wrong passphrase produces garbage that
            // typically fails deep in content parsing — e.g. "No literal data
            // found" — which arrives here as a DecryptionFailed thrown by
            // processDecryptedContent. Remap that to InvalidPassphrase. Other
            // typed errors (incl. PassphraseRequired, which is thrown BEFORE
            // usedSymmetric is set) pass through unchanged.
            if (usedSymmetric && e is PGPCryptoError.DecryptionFailed) {
                throw PGPCryptoError.InvalidPassphrase()
            }
            throw e
        } catch (e: PGPException) {
            // For a symmetric (SKESK) message, once we've committed to that
            // path any failure here is overwhelmingly a wrong passphrase: the
            // wrong key yields garbage that fails as an integrity/MDC error, an
            // AEAD tag mismatch, a malformed-packet parse, or a decompression
            // error — the exact wording varies by BC version and container, so
            // we don't gate on the message text. Map it straight to the clean
            // InvalidPassphrase path.
            argon2PolicyCause(e)?.let { throw it } // 4.6.0 (item 17.5)
            if (usedSymmetric) throw PGPCryptoError.InvalidPassphrase()
            // Public-key path: a key-unlock passphrase problem shows up as a
            // checksum/secret-key error.
            val msg = e.message ?: ""
            if (msg.contains("checksum", ignoreCase = true) ||
                msg.contains("passphrase", ignoreCase = true) ||
                msg.contains("secret key", ignoreCase = true)
            ) {
                throw PGPCryptoError.InvalidPassphrase()
            }
            if (looksIncomplete(e)) throw PGPCryptoError.MessageIncomplete()
            throw PGPCryptoError.DecryptionFailed(msg)
        } catch (e: Exception) {
            // A wrong symmetric passphrase can also throw a plain (non-PGP)
            // exception while reading the corrupted stream.
            argon2PolicyCause(e)?.let { throw it } // 4.6.0 (item 17.5)
            if (usedSymmetric) throw PGPCryptoError.InvalidPassphrase()
            if (looksIncomplete(e)) throw PGPCryptoError.MessageIncomplete()
            throw PGPCryptoError.DecryptionFailed(e.message ?: "Unknown error")
        }
    }

    /**
     * 4.0.0 Phase P2d (additive) — streaming decrypt for the OpenPGP API
     * provider's large-attachment path. Mirrors [decrypt] exactly (PKESK
     * matching against the supplied rings, SKESK/symmetric fallback with
     * the same wrong-passphrase remapping, decompress-before-verify
     * signature walk, and the mandatory integrity gate) but the literal
     * data flows to [output] in 64 KiB chunks instead of being buffered.
     * Armor detection is handled by PGPUtil.getDecoderStream, which
     * sniffs the stream head. Does not close [input]/[output].
     *
     * Contract for callers. Unless [releaseOnlyWhenVerified] is set, the
     * plaintext reaches [output] WHILE it is decrypted, before the message's
     * integrity (the SEIPDv1 MDC, checked after the last byte) and its
     * structure (one literal, signatures that close their one-pass packets)
     * have been confirmed. Every failure throws: the call returns normally
     * only when the integrity check passed and the content was well formed,
     * and it never returns a result after a failed MDC or AEAD check. So a
     * caller must write [output] to a private temporary file (or a buffer)
     * and publish it, or show its signature status, only after this call
     * returns; on any exception it must discard what was written. A caller
     * whose [output] is read by something else as it is written (a pipe, a
     * provider client) passes [releaseOnlyWhenVerified] = true instead.
     * A message without integrity protection (tag 9, no MDC) is refused
     * before any plaintext is written.
     */
    fun decryptStream(
        input: java.io.InputStream,
        output: java.io.OutputStream,
        secretKeyRings: List<PGPSecretKeyRing>,
        passphrase: String?,
        verificationKeys: List<PGPPublicKeyRing>? = null,
        // Umotas (RC8): raw composite-PRIMARY rings for the streaming path, so a
        // file encrypted to an imported composite key opens like the in-memory
        // decrypt already does.
        compositePrimaryRings: List<ByteArray> = emptyList(),
        // 4.6.0 (item 17.2): when [output] is read by something outside the
        // app (the OpenPGP API caller's pipe), hold a non-AEAD message's
        // plaintext until the MDC check has passed; see VerifiedReleaseSink.
        // [holdDir] is where a large held plaintext spills (app-private).
        releaseOnlyWhenVerified: Boolean = false,
        holdDir: java.io.File? = null
    ): DecryptStreamResult {
        var usedSymmetric = false
        var integrityObj: org.bouncycastle.openpgp.PGPEncryptedData? = null
        try {
            var decryptedStream: java.io.InputStream? = null
            var pbeData: PGPPBEEncryptedData? = null
            var sawWildcardPkesk = false
            var decryptingKeyId: Long? = null

            // 4.1.2 (issue #33): the composite (PQC) trial was only ever
            // wired into [decrypt], so a file encrypted to an ML-KEM key
            // arrived here, BC's PKESK parser threw on the unknown
            // algorithm, and the user's own file would not open. BC cannot
            // be handed a composite message at all, so the trial has to
            // happen BEFORE the decoder, and a stream cannot be rewound
            // the way [decrypt]'s byte array can. So: sniff the leading
            // ESK packets from a bounded, resettable head. Only when a
            // composite PKESK is actually present is the whole message
            // buffered and run through the same validated decryptors the
            // text path uses; classical messages keep the true streaming
            // path untouched, and a sniff miss falls through to BC, which
            // fails exactly as it did before this block existed.
            //
            // 4.2.0 workstream A: the buffering this comment used to
            // apologize for is gone. On a sniff hit the leading ESK
            // packets (always definite-length) are consumed from the
            // stream, the session key is recovered from the composite
            // PKESK alone via the validated decryptors, and BC gets the
            // body stream untouched, so the ciphertext is never held in
            // memory. A false-positive sniff stitches the consumed ESK
            // bytes back in front of the stream and falls through to BC.
            val sniffLimit = 1 shl 16
            val buffered = java.io.BufferedInputStream(input, sniffLimit)
            buffered.mark(sniffLimit)
            val head = readHead(buffered, sniffLimit)
            buffered.reset()
            // Finding A (11A): bound any SKESK's Argon2 work factor from the
            // bounded message head before the streaming path runs the KDF.
            enforceSkeskArgon2Policy(head)
            var effectiveInput: java.io.InputStream = buffered
            val sniff = compositeSniffBytes(head)
            if (com.pgpony.android.crypto.pqc.CompositeDecryptor.sniffHead(sniff) ||
                com.pgpony.android.crypto.pqc.CompositeLibrePGPDecryptor.sniffHead(sniff)
            ) {
                // Session-key handoff. Armor decodes on the fly; the
                // decoded stream is buffered so the ESK consumer can
                // mark/reset across packet headers.
                val binaryIn: java.io.InputStream =
                    if (head.isNotEmpty() && head[0].toInt() == '-'.code)
                        java.io.BufferedInputStream(
                            ArmoredInputStream(buffered), DECRYPT_STREAM_CHUNK
                        )
                    else buffered
                val eskRegion = readLeadingEskPackets(binaryIn)
                val session =
                    com.pgpony.android.crypto.pqc.CompositeDecryptor
                        .recoverSessionKey(eskRegion, secretKeyRings, compositePrimaryRings, passphrase)
                        ?: com.pgpony.android.crypto.pqc.CompositeLibrePGPDecryptor
                            .recoverSessionKey(eskRegion, secretKeyRings, passphrase)
                if (session != null) {
                    // [binaryIn] now sits at the encrypted body packet,
                    // framing (partial lengths included) intact; BC reads
                    // it natively and streams.
                    val bcpgIn = org.bouncycastle.bcpg.BCPGInputStream(binaryIn)
                    val encList = org.bouncycastle.openpgp.PGPEncryptedDataList(bcpgIn)
                    val sessionEnc = encList.extractSessionKeyEncryptedData()
                    decryptedStream = sessionEnc.getDataStream(
                        org.bouncycastle.openpgp.operator.bc.BcSessionKeyDataDecryptorFactory(session)
                    )
                    integrityObj = sessionEnc
                } else {
                    // Sniff said composite but neither recoverer found a
                    // composite PKESK: false positive. Reassemble the
                    // consumed ESK bytes in front of the remainder and
                    // fall through to BC, which fails or succeeds exactly
                    // as it would have without the sniff.
                    effectiveInput = java.io.SequenceInputStream(
                        java.io.ByteArrayInputStream(eskRegion), binaryIn
                    )
                }
            }

            if (decryptedStream == null) {
                val decoder = org.bouncycastle.openpgp.PGPUtil.getDecoderStream(effectiveInput)
                val pgpFactory = JcaPGPObjectFactory(decoder)
                val encData = findEncryptedData(pgpFactory)
                    ?: throw PGPCryptoError.DecryptionFailed("No encrypted data found in message")

                // 4.0.5 — same two-pass resolution as [decrypt]; this is the
                // path the OpenPGP API provider and large-file decrypt take, so
                // hidden-recipient messages have to work here too. Trial
                // decryption reads only the session-key packets, so the body
                // stream is untouched and needs no rewind.
                val pkesks = mutableListOf<PGPPublicKeyEncryptedData>()
                for (obj in encData.encryptedDataObjects) {
                    when (obj) {
                        is PGPPublicKeyEncryptedData -> {
                            pkesks.add(obj)
                            if (obj.keyID == WILDCARD_KEY_ID) sawWildcardPkesk = true
                        }
                        is PGPPBEEncryptedData -> {
                            if (pbeData == null) pbeData = obj
                        }
                    }
                }
                resolvePkesk(pkesks, secretKeyRings, passphrase)?.let { match ->
                    decryptedStream = match.stream
                    integrityObj = match.data
                    decryptingKeyId = match.decryptingKeyID
                }
                if (decryptedStream == null && pbeData != null) {
                    if (passphrase.isNullOrEmpty()) throw PGPCryptoError.PassphraseRequired()
                    usedSymmetric = true
                    decryptedStream = pbeData.getDataStream(
                        GuardedPBEDataDecryptorFactory(
                            passphrase.toCharArray(),
                            org.bouncycastle.openpgp.operator.bc.BcPGPDigestCalculatorProvider()
                        )
                    )
                    integrityObj = pbeData
                }
            }
            if (decryptedStream == null) {
                throw PGPCryptoError.NoMatchingKey(hiddenRecipient = sawWildcardPkesk)
            }

            // item 11 (#54 Finding D): collapse a parse failure on a corrupted
            // integrity-protected SEIPD into the same IntegrityCheckFailed the
            // gate throws (public-key path only), so it is indistinguishable
            // from an MDC failure.
            val integrityProtected = integrityObj?.let { it.isIntegrityProtected() || it.isAEAD() } ?: false
            // A message with no integrity protection at all is refused before
            // any of its plaintext is written; the gate below would refuse it
            // anyway, but only after the output had been filled.
            if (integrityObj != null && !integrityProtected) {
                throw PGPCryptoError.IntegrityCheckFailed("Message has no integrity protection and was rejected")
            }
            // 4.6.0 (item 17.2): AEAD releases only authenticated chunks, so it
            // streams straight through; everything else is held until the gate.
            val hold = if (releaseOnlyWhenVerified && integrityObj?.isAEAD() != true) {
                VerifiedReleaseSink(holdDir)
            } else null
            val target: java.io.OutputStream = hold ?: output
            try {
            val result = if (integrityProtected && !usedSymmetric) {
                try {
                    streamOrCompositeContent(
                    decryptedStream!!, verificationKeys, target
                )
                } catch (rle: PGPCryptoError.ResourceLimitExceeded) {
                    throw rle
                } catch (any: Exception) {
                    throw PGPCryptoError.IntegrityCheckFailed(
                        "Integrity check failed - the message may have been tampered with"
                    )
                }
            } else {
                streamOrCompositeContent(
                    decryptedStream!!, verificationKeys, target
                )
            }

            // Integrity gate — same rules as decrypt() (tag-20 AEAD note
            // included via isAEAD()).
            integrityObj?.let { io ->
                val aead = io.isAEAD()
                val protected = io.isIntegrityProtected() || aead
                val intact = protected && try {
                    if (aead && !io.isIntegrityProtected()) true else io.verify()
                } catch (ie: PGPException) { false }
                if (!intact) {
                    throw PGPCryptoError.IntegrityCheckFailed(
                        if (!protected) "Message has no integrity protection and was rejected"
                        else "Integrity check failed - the message may have been tampered with"
                    )
                }
            }
            // Only now may held plaintext reach the consumer.
            hold?.releaseTo(output)
            return if (decryptingKeyId != null) result.copy(decryptingKeyIdRaw = decryptingKeyId) else result
            } finally {
                hold?.discard()
            }
        } catch (e: PGPCryptoError) {
            if (usedSymmetric && e is PGPCryptoError.DecryptionFailed) {
                throw PGPCryptoError.InvalidPassphrase()
            }
            throw e
        } catch (e: PGPException) {
            argon2PolicyCause(e)?.let { throw it } // 4.6.0 (item 17.5)
            if (usedSymmetric) throw PGPCryptoError.InvalidPassphrase()
            val msg = e.message ?: ""
            if (msg.contains("checksum", ignoreCase = true) ||
                msg.contains("passphrase", ignoreCase = true) ||
                msg.contains("secret key", ignoreCase = true)
            ) {
                throw PGPCryptoError.InvalidPassphrase()
            }
            if (looksIncomplete(e)) throw PGPCryptoError.MessageIncomplete()
            throw PGPCryptoError.DecryptionFailed(msg)
        } catch (e: Exception) {
            argon2PolicyCause(e)?.let { throw it } // 4.6.0 (item 17.5)
            // 4.8.0 RC5: the OpenPGP provider (Thunderbird, FairEmail) decrypts
            // here. A locked composite key used to end as a plain "Decryption
            // failed: composite secret key is passphrase-protected", so the mail
            // app showed an error instead of PGPony's passphrase prompt.
            lockedCompositeKey(e, passphrase)?.let { throw it }
            if (usedSymmetric) throw PGPCryptoError.InvalidPassphrase()
            if (looksIncomplete(e)) throw PGPCryptoError.MessageIncomplete()
            throw PGPCryptoError.DecryptionFailed(e.message ?: "Unknown error")
        }
    }

    /**
     * 4.8.0 RC5: a composite secret key that could not be opened, in any of
     * the four composite formats, as [PGPCryptoError.PassphraseRequired] when
     * no passphrase was given and [PGPCryptoError.InvalidPassphrase] when one
     * was, so every caller prompts. Null for anything else, including an S2K
     * usage PGPony cannot read (asking again would not help).
     */
    private fun lockedCompositeKey(e: Exception, passphrase: String?): PGPCryptoError? {
        val locked = e is com.pgpony.android.crypto.pqc.CompositeSecretKeyMaterial.ProtectedKeyException ||
            e is com.pgpony.android.crypto.pqc.CompositeSecretProtection.ProtectedKeyException ||
            e is com.pgpony.android.crypto.pqc.CompositeLibrePGPKeyMaterial.ProtectedKeyException ||
            e is com.pgpony.android.crypto.pqc.V4Algo35Protection.ProtectedKeyException
        if (!locked || e.message.orEmpty().contains("unsupported", ignoreCase = true)) return null
        return if (passphrase.isNullOrEmpty()) PGPCryptoError.PassphraseRequired() else PGPCryptoError.InvalidPassphrase()
    }

    /** 4.1.2: fill [limit] bytes (or to EOF) from [s] without reading
     *  past them; the caller holds a mark. A plain InputStream.read may
     *  return short counts, hence the loop. */
    private fun readHead(s: java.io.InputStream, limit: Int): ByteArray {
        val buf = ByteArray(limit)
        var off = 0
        while (off < limit) {
            val n = s.read(buf, off, limit - off)
            if (n < 0) break
            off += n
        }
        return buf.copyOf(off)
    }

    /** 4.2.0 workstream A: consume the leading ESK packets (PKESK tag 1 /
     *  SKESK tag 3) from [s], returning them verbatim (headers included)
     *  and leaving the stream positioned at the first non-ESK packet, the
     *  encrypted body. ESK packets always carry definite lengths (the
     *  4.1.2 finding), so this never has to parse a partial length; any
     *  malformed or indeterminate header stops the consume with the
     *  stream reset to that packet's start. [s] must support mark. */
    private fun readLeadingEskPackets(s: java.io.InputStream): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        val hdr = ByteArray(6)
        while (true) {
            s.mark(8)
            val first = s.read()
            if (first < 0 || first and 0x80 == 0) { s.reset(); break }
            val tag = if (first and 0x40 != 0) first and 0x3F else (first shr 2) and 0x0F
            if (tag != 1 && tag != 3) { s.reset(); break }
            hdr[0] = first.toByte()
            var hlen = 1
            var bodyLen = -1
            if (first and 0x40 != 0) { // new format
                val l0 = s.read()
                if (l0 >= 0) {
                    hdr[hlen++] = l0.toByte()
                    when {
                        l0 < 192 -> bodyLen = l0
                        l0 < 224 -> {
                            val l1 = s.read()
                            if (l1 >= 0) { hdr[hlen++] = l1.toByte(); bodyLen = ((l0 - 192) shl 8) + l1 + 192 }
                        }
                        l0 == 255 -> {
                            var v = 0; var ok = true
                            repeat(4) {
                                val b = s.read()
                                if (b < 0) ok = false else { hdr[hlen++] = b.toByte(); v = (v shl 8) or b }
                            }
                            if (ok) bodyLen = v
                        }
                        // 224..254 would be a partial length: not legal on an ESK.
                    }
                }
            } else { // old format
                val lt = first and 0x03
                var v = 0; var ok = true
                val n = when (lt) { 0 -> 1; 1 -> 2; 2 -> 4; else -> 0 }
                if (n == 0) ok = false // indeterminate: not legal on an ESK
                repeat(n) {
                    val b = s.read()
                    if (b < 0) ok = false else { hdr[hlen++] = b.toByte(); v = (v shl 8) or b }
                }
                if (ok) bodyLen = v
            }
            if (bodyLen < 0) { s.reset(); break }
            out.write(hdr, 0, hlen)
            var remaining = bodyLen
            val buf = ByteArray(minOf(remaining, 8192).coerceAtLeast(1))
            while (remaining > 0) {
                val n = s.read(buf, 0, minOf(remaining, buf.size))
                if (n < 0) throw PGPCryptoError.DecryptionFailed("Truncated ESK packet")
                out.write(buf, 0, n)
                remaining -= n
            }
            if (out.size() > MAX_ESK_REGION) {
                throw PGPCryptoError.DecryptionFailed("ESK region exceeds sane bounds")
            }
        }
        return out.toByteArray()
    }

    /** 4.1.2: decode an armored head to packet bytes for the composite
     *  sniff. The head is usually truncated mid-armor, so decode errors
     *  are expected; whatever decoded before the failure is returned,
     *  which always covers the leading ESK packets the sniff reads. */
    private fun compositeSniffBytes(head: ByteArray): ByteArray {
        if (head.isEmpty() || head[0].toInt() != '-'.code) return head
        return try {
            val out = java.io.ByteArrayOutputStream()
            val armored = ArmoredInputStream(java.io.ByteArrayInputStream(head))
            val buf = ByteArray(4096)
            while (true) {
                val n = try { armored.read(buf) } catch (e: Exception) { -1 }
                if (n < 0) break
                out.write(buf, 0, n)
            }
            out.toByteArray()
        } catch (e: Exception) {
            ByteArray(0)
        }
    }

    /**
     * P2d: the streaming twin of [processDecryptedContent]: the same
     * [ContentWalker] walk, with the literal data written to [output] as it
     * is read instead of being buffered. [consumed] reports the packet bytes
     * read so far, for the expansion bound of [ContentWalker.StreamSink].
     */
    private fun streamDecryptedContent(
        factory: JcaPGPObjectFactory,
        verificationKeys: List<PGPPublicKeyRing>?,
        output: java.io.OutputStream,
        consumed: () -> Long = { Long.MAX_VALUE / SecurityLimits.MAX_STREAM_EXPANSION_RATIO }
    ): DecryptStreamResult {
        val sink = ContentWalker.StreamSink(output, consumed)
        val walked = ContentWalker.walk(factory, verificationKeys, sink)
        return DecryptStreamResult(
            bytesWritten = walked.bytes,
            filename = walked.filename,
            signatureVerified = walked.signerStatus == SignerStatus.VERIFIED,
            signerKeyID = walked.signerKeyID,
            hasSignature = walked.hasSignature,
            signatureKeyIDRaw = walked.signatureKeyIDRaw,
            signerStatus = walked.signerStatus,
            signaturePackets = walked.signaturePackets,
            signerWeakKey = walked.signerWeakKey,
            signingKeyFingerprint = walked.signingKeyFingerprint,
            signerPrimaryFingerprint = walked.signerPrimaryFingerprint,
            literalExtra = walked.literalExtra
        )
    }

    /**
     * Decrypt an armored message.
     */
    /**
     * #30/#31: the streaming counterpart of [decrypt]'s composite handling.
     * The classical streaming parse ([streamDecryptedContent]) hands packets
     * to BouncyCastle, which THROWS on an algo-30/31 one-pass/signature packet,
     * so a composite inline signed message would fail to verify (or fail to
     * open) on the file-decrypt and OpenPGP-API paths even though [decrypt]
     * (text) handles it. This sniffs a bounded head: if the inner content is a
     * composite inline message it is read as it streams (4.7.0 item 23,
     * CompositeInlineStreamReader), the literal written to [output] and the
     * signatures with their digests surfaced for the caller to grade against
     * the stored composite certificates. A classical
     * message keeps the true streaming path untouched: the head is read from a
     * mark/reset buffer and, on a miss, streaming continues from the same bytes
     * with no full-message buffering.
     */
    internal fun streamOrCompositeContent(
        decryptedStream: java.io.InputStream,
        verificationKeys: List<PGPPublicKeyRing>?,
        output: java.io.OutputStream
    ): DecryptStreamResult {
        val V = com.pgpony.android.crypto.pqc.CompositeDocumentVerifier
        val headLimit = 1 shl 16
        // Counts the packet bytes read (before decompression) for the
        // streaming expansion bound.
        val counted = ContentWalker.CountingInput(decryptedStream)
        val bin = java.io.BufferedInputStream(counted, headLimit)
        bin.mark(headLimit)
        val head = readHead(bin, headLimit)
        bin.reset()
        val looksComposite = try {
            head.isNotEmpty() && V.isCompositeSignature(V.decompress(head))
        } catch (_: Exception) {
            false
        }
        if (!looksComposite) {
            return streamDecryptedContent(JcaPGPObjectFactory(bin), verificationKeys, output) { counted.count }
        }
        // 4.7.0 (item 23, #73): read the composite inline message as it
        // streams. The literal content goes to [output] through the same size
        // and expansion bounds as the classical path while each one-pass
        // packet's hash is updated; the signatures are graded by the caller
        // (CompositeSignerGate.verifyStreamed). This used to buffer the whole
        // content under MAX_MESSAGE_PLAINTEXT_BYTES, so a large file signed
        // with an ML-DSA key could not be opened.
        val sink = ContentWalker.StreamSink(output) { counted.count }
        val streamed = try {
            com.pgpony.android.crypto.pqc.CompositeInlineStreamReader.read(bin) { b, off, len -> sink.write(b, off, len) }
        } catch (e: com.pgpony.android.crypto.pqc.CompositeInlineStreamReader.Malformed) {
            throw PGPCryptoError.DecryptionFailed("Malformed signed message")
        } catch (e: java.util.zip.ZipException) {
            throw PGPCryptoError.DecryptionFailed("Malformed signed message")
        } catch (e: java.io.EOFException) {
            throw PGPCryptoError.DecryptionFailed("Malformed signed message")
        }
        return DecryptStreamResult(
            bytesWritten = streamed.bytesWritten,
            filename = streamed.filename,
            signatureVerified = false,
            signerKeyID = null,
            hasSignature = true,
            signatureKeyIDRaw = null,
            signerStatus = SignerStatus.NONE,
            compositeInline = true,
            compositeInlineBytes = null,
            compositeClaimedSignerFp = streamed.claimedSignerFp,
            compositeStreamed = streamed
        )
    }

    fun decryptArmored(
        armoredMessage: String,
        secretKeyRings: List<PGPSecretKeyRing>,
        passphrase: String?,
        verificationKeys: List<PGPPublicKeyRing>? = null,
        // #26 (RC4): raw composite-primary rings whose ML-KEM subkey can decrypt.
        compositePrimaryRings: List<ByteArray> = emptyList()
    ): DecryptResult {
        return decrypt(
            armoredMessage.toByteArray(Charsets.UTF_8),
            secretKeyRings,
            passphrase,
            verificationKeys,
            compositePrimaryRings
        )
    }

    /**
     * Inspect an (armored or binary) encrypted message and return the key
     * IDs of its public-key recipients, WITHOUT decrypting. Used by the
     * Decrypt tab to detect when a message is addressed to a hardware-key
     * (the matching key ID belongs to a card-backed key's encryption
     * subkey) so it can offer the PIN+tap flow instead of a passphrase.
     * Returns an empty list for non-encrypted or unparseable input.
     */
    fun recipientKeyIDs(armoredMessage: String): List<Long> =
        recipientKeyIDs(armoredMessage.toByteArray(Charsets.UTF_8))

    /**
     * ByteArray overload of [recipientKeyIDs] for file-mode decrypt, where
     * the input may be binary (armor=false) rather than ASCII text. isArmored
     * sniffs the format so both encodings work.
     */
    fun recipientKeyIDs(encryptedData: ByteArray): List<Long> {
        return try {
            val input = if (isArmored(encryptedData)) {
                ArmoredInputStream(ByteArrayInputStream(encryptedData))
            } else {
                ByteArrayInputStream(encryptedData)
            }
            // 4.8.6 (item 2): a session key for a composite ML-KEM recipient
            // is passed over and the classical recipients beside it are
            // reported. Up to 4.8.5 one such packet emptied the whole list, so
            // a message to a security key and an ML-KEM key named nobody. A
            // message to composite recipients only still gives an empty list.
            val encData = findEncryptedData(JcaPGPObjectFactory(input), refuseComposite = false)
                ?: return emptyList()
            val ids = mutableListOf<Long>()
            for (obj in BcPqcCompat.classicalSessionKeys(encData)) {
                if (obj is PGPPublicKeyEncryptedData) ids.add(obj.keyID)
            }
            ids
        } catch (e: Exception) {
            emptyList()
        }
    }

    /**
     * 4.1.0 - can any of [secretKeyRings] open [encryptedData]'s public-key
     * session-key packets?
     *
     * Answers the routing question a hidden-recipient (`gpg -R`) message
     * raises: with no recipient key ID to look up, "is this one mine?" can
     * only be settled by trying. [resolvePkesk] already does exactly that and
     * touches only the session-key packets - the message body is never read -
     * so it is cheap enough to ask BEFORE committing to an answer.
     *
     * That ordering is the whole point on the provider path. Once the calling
     * app's output pipe has been handed to [decryptStream] it cannot be
     * reused, so a failure discovered there has nowhere to fall back to.
     * Asking first keeps the card fallback available.
     *
     * A key that is locked with no passphrase to hand counts as a MATCH:
     * "ask the user to unlock this key" is the right next step, not "give up
     * and ask them to tap a card". The caller's own decrypt then raises
     * PassphraseRequired in the ordinary way.
     */
    fun canOpenWithSecretKeys(
        encryptedData: ByteArray,
        secretKeyRings: List<PGPSecretKeyRing>,
        passphrase: String?
    ): Boolean {
        if (secretKeyRings.isEmpty()) return false
        return try {
            val input = if (isArmored(encryptedData)) {
                ArmoredInputStream(ByteArrayInputStream(encryptedData))
            } else {
                ByteArrayInputStream(encryptedData)
            }
            val encData = findEncryptedData(JcaPGPObjectFactory(input)) ?: return false
            val pkesks = encData.encryptedDataObjects
                .asSequence()
                .filterIsInstance<PGPPublicKeyEncryptedData>()
                .toList()
            // The stream this hands back is discarded: the real decrypt re-parses
            // from the same bytes. Only the yes/no is wanted here.
            resolvePkesk(pkesks, secretKeyRings, passphrase) != null
        } catch (e: PGPCryptoError.PassphraseRequired) {
            true
        } catch (e: PGPCryptoError.InvalidPassphrase) {
            true
        } catch (e: Exception) {
            false
        }
    }

    /**
     * Result of [inspectEncryptedMessage]: which session-key methods a
     * message carries, without decrypting. Lets the Decrypt UI pick the
     * right prompt — select a key, tap a card, or (Phase A1) ask for a
     * message passphrase.
     */
    data class MessageEncryptionInfo(
        /** Key IDs of public-key (PKESK) recipients; empty if none. */
        val publicKeyIDs: List<Long>,
        /** True when the message carries a password (SKESK) session key. */
        val isPasswordEncrypted: Boolean
    ) {
        /** No public-key recipients, only a passphrase — a `gpg -c` message. */
        val isSymmetricOnly: Boolean get() = publicKeyIDs.isEmpty() && isPasswordEncrypted

        /**
         * 4.8.6 RC2: ask for the message passphrase and no key: a `gpg -c`
         * message, or one with a passphrase beside its recipients when the
         * user has no key to try ([holdsKey] false).
         */
        fun asksOnlyForPassphrase(holdsKey: Boolean): Boolean =
            isSymmetricOnly || (isPasswordEncrypted && !holdsKey)

        /**
         * 4.1.0 - the message carries at least one wildcard PKESK (`gpg -R`),
         * so at least one recipient is undisclosed. Callers that route by key
         * ID must treat this as "could be anyone I hold", not "not for me":
         * the wildcard is the one recipient ID that is guaranteed to match
         * nothing on the ring.
         */
        val hasHiddenRecipient: Boolean get() = publicKeyIDs.contains(0L)

        /**
         * Recipient key IDs that can actually be matched against a ring -
         * everything except the wildcard.
         */
        val addressedKeyIDs: List<Long> get() = publicKeyIDs.filter { it != 0L }
    }

    /**
     * Inspect an (armored or binary) encrypted message and report whether it
     * is addressed to public keys, to a passphrase (SKESK), or both —
     * WITHOUT decrypting. Phase A1: the Decrypt tab calls this to route a
     * password-encrypted message to the passphrase prompt instead of the
     * key picker. Returns no recipients / not-password for unparseable input.
     */
    fun inspectEncryptedMessage(encryptedData: ByteArray): MessageEncryptionInfo =
        inspectEncryptedMessage(ByteArrayInputStream(encryptedData))

    /**
     * 4.0.4 — streaming counterpart. The session-key packets (PKESK/SKESK)
     * sit at the very front of an OpenPGP message and BC parses them
     * lazily, so this touches only the head of [input] no matter how large
     * the message is; the SEIPD body is never read. That is what lets the
     * Decrypt tab route a picked file (card recipient vs. passphrase vs.
     * software key) without first pulling the whole thing into memory.
     *
     * Armor detection is PGPUtil.getDecoderStream's job here rather than
     * the ByteArray [isArmored] sniff — it reads the stream head itself,
     * and it is the same detection decryptStream already relies on.
     *
     * Does not close [input]; the caller owns it.
     */
    fun inspectEncryptedMessage(input: java.io.InputStream): MessageEncryptionInfo {
        return try {
            val decoder = org.bouncycastle.openpgp.PGPUtil.getDecoderStream(input)
            // 4.8.6 (item 2): as in recipientKeyIDs, the classical recipients
            // of a message that also has a composite ML-KEM one are reported.
            val encData = findEncryptedData(JcaPGPObjectFactory(decoder), refuseComposite = false)
                ?: return MessageEncryptionInfo(emptyList(), false)
            val ids = mutableListOf<Long>()
            var hasPbe = false
            for (obj in BcPqcCompat.classicalSessionKeys(encData)) {
                when (obj) {
                    is PGPPublicKeyEncryptedData -> ids.add(obj.keyID)
                    is PGPPBEEncryptedData -> hasPbe = true
                }
            }
            // Composite recipients and nobody else this can name: the answer
            // 4.8.5 gave, so a password beside them does not turn the Decrypt
            // tab into the password-only form with no key picker.
            if (ids.isEmpty() && BcPqcCompat.hasCompositePkesk(encData)) {
                return MessageEncryptionInfo(emptyList(), false)
            }
            MessageEncryptionInfo(ids, hasPbe)
        } catch (e: Exception) {
            MessageEncryptionInfo(emptyList(), false)
        }
    }

    /**
     * The decrypted (or signed-only) content read by [ContentWalker] into
     * memory: one literal, its signatures checked and graded.
     */
    private fun processDecryptedContent(
        factory: JcaPGPObjectFactory,
        verificationKeys: List<PGPPublicKeyRing>?
    ): DecryptResult {
        val sink = ContentWalker.MemorySink()
        val walked = ContentWalker.walk(factory, verificationKeys, sink)
        val data = sink.bytes()

        val plaintext = try {
            String(data, Charsets.UTF_8)
        } catch (_: Exception) {
            "" // Binary data — caller should use DecryptResult.data
        }

        return DecryptResult(
            plaintext = plaintext,
            data = data,
            signatureVerified = walked.signerStatus == SignerStatus.VERIFIED,
            signerKeyID = walked.signerKeyID,
            filename = walked.filename,
            hasSignature = walked.hasSignature,
            signatureKeyIDRaw = walked.signatureKeyIDRaw,
            signerStatus = walked.signerStatus,
            signaturePackets = walked.signaturePackets,
            signerWeakKey = walked.signerWeakKey,
            signingKeyFingerprint = walked.signingKeyFingerprint,
            signerPrimaryFingerprint = walked.signerPrimaryFingerprint,
            literalExtra = walked.literalExtra
        )
    }

    // ── Sign ───────────────────────────────────────────────────────────

    /**
     * Sign data with a private key.
     * Returns armored signed message (inline signature).
     *
     * For Ed25519: Bouncy Castle includes issuer fingerprint subpacket (type 33)
     * automatically when configured — matching iOS behavior.
     */
    fun sign(
        data: ByteArray,
        secretKeyRing: PGPSecretKeyRing,
        passphrase: String,
        detached: Boolean = false,
        armor: Boolean = true,
        // 4.7.0 (#64, SOP): a canonical text signature (type 0x01) over the data.
        textMode: Boolean = false
    ): ByteArray {
        try {
            val signingKey = pickSigningSecretKey(secretKeyRing)
                ?: throw noSigningKeyError(secretKeyRing)
            // 4.8.0 (item 4j): a composite ML-DSA signing subkey on a classical primary.
            com.pgpony.android.crypto.pqc.CompositeSubkeySigning.forPicked(signingKey, passphrase)?.let { c ->
                return compositeSubkeySign(c, data, detached, armor, textMode)
            }
            enforceArgon2Policy(signingKey.s2K)
            val privateKey = signingKey.extractPrivateKey(
                SecretKeyUnlock.decryptor(passphrase.toCharArray())
            )

            val sigGen = PonySigGen(
                org.bouncycastle.openpgp.operator.bc.BcPGPContentSignerBuilder(
                    // 4.8.0 (4l, #109): an ECDSA key signs with a hash as long as its curve.
                    // 4.8.4 (item 7): the hash chosen in Settings > Signature hash.
                    signingKey.publicKey.algorithm,
                    EcCurveOid.signatureHash(signingKey.publicKey, SignatureHashPref.current())
                ),
                signingKey.publicKey
            )
            sigGen.init(if (textMode) PGPSignature.CANONICAL_TEXT_DOCUMENT else PGPSignature.BINARY_DOCUMENT, privateKey)

            // Add issuer fingerprint subpacket
            val subpacketGen = PGPSignatureSubpacketGenerator()
            subpacketGen.setIssuerFingerprint(false, signingKey.publicKey)
            sigGen.setHashedSubpackets(subpacketGen.generate())

            val outputStream = ByteArrayOutputStream()
            val armoredOut = if (armor) ArmoredOutputStream(outputStream).stripVersion() else null
            val targetOut = armoredOut ?: outputStream

            if (detached) {
                sigGen.update(data)
                sigGen.generate().encode(targetOut)
            } else {
                // Inline signature: OnePassSig + LiteralData + Signature
                val compGen = PGPCompressedDataGenerator(PGPCompressedData.ZLIB)
                val compOut = compGen.open(targetOut)

                sigGen.generateOnePassVersion(false).encode(compOut)

                // 4.8.0 (item 4e): a text signature's literal data is stored in
                // canonical CR LF form. GnuPG hashes it as stored and reported
                // the LF form as a BAD signature.
                val content = if (textMode) TextCanonical.crlf(data) else data
                val litDate = Date()
                sigGen.setLiteralData(PGPLiteralData.UTF8, "", litDate) // 4.7.3: v5 signers hash these
                val litGen = PGPLiteralDataGenerator()
                val litOut = litGen.open(compOut, PGPLiteralData.UTF8, "", content.size.toLong(), litDate)
                litOut.write(content)
                litOut.close()

                sigGen.update(content)
                sigGen.generate().encode(compOut)

                compOut.close()
                compGen.close()
            }

            armoredOut?.close()
            return outputStream.toByteArray()
        } catch (e: Exception) {
            throw PGPCryptoError.SigningFailed(e.message ?: "Unknown error")
        }
    }

    /**
     * 4.8.0 (item 4j): [sign] for a composite signing subkey. Detached is
     * binary or text (type 0x01, over the canonical CR LF form); inline is the
     * composite one-pass message with binary literal data, so an inline text
     * signature is refused.
     */
    private fun compositeSubkeySign(
        c: com.pgpony.android.crypto.pqc.CompositeSubkeySigning.Signer,
        data: ByteArray,
        detached: Boolean,
        armor: Boolean,
        textMode: Boolean
    ): ByteArray {
        val packet = com.pgpony.android.crypto.pqc.CompositeSigPacket
        val packets = if (detached) {
            if (textMode) {
                packet.buildDocumentSignature(
                    c.suite, c.secret, packet.TYPE_TEXT,
                    com.pgpony.android.crypto.pqc.CompositeSubkeySigning.canonicalText(data),
                    c.fingerprint, (System.currentTimeMillis() / 1000L).toInt()
                )
            } else {
                com.pgpony.android.crypto.pqc.CompositeDocumentSigner.signDetached(c.suite, c.secret, c.fingerprint, data)
            }
        } else {
            if (textMode) throw SigningError.SigningFailed("an ML-DSA key makes binary inline signatures only")
            com.pgpony.android.crypto.pqc.CompositeDocumentSigner.signInline(c.suite, c.secret, c.fingerprint, data)
        }
        if (!armor) return packets
        val (head, tail) = if (detached) "-----BEGIN PGP SIGNATURE-----" to "-----END PGP SIGNATURE-----"
            else "-----BEGIN PGP MESSAGE-----" to "-----END PGP MESSAGE-----"
        return packet.armor(head, tail, packets).toByteArray(Charsets.UTF_8)
    }

    // ── Verify ─────────────────────────────────────────────────────────
    //
    // 4.6.0: there is no separate inline-signed verifier here. A signed (not
    // encrypted) PGP MESSAGE goes through decrypt(), which hands it to
    // [signedOnly]: the same content walk every decrypted message takes, with
    // the same decompression depth and size caps, and the signature graded by
    // SignerEvaluator. Clear-signed and detached signatures go through
    // VerifyService.

    /**
     * [message] (armored or binary) read as a signed, unencrypted message, or
     * null when it carries no signature, so plain unsigned literal data is
     * never presented as a decrypted result.
     */
    private fun signedOnly(message: ByteArray, verificationKeys: List<PGPPublicKeyRing>?): DecryptResult? {
        val binary = if (isArmored(message)) {
            ArmoredInputStream(ByteArrayInputStream(message)).use { it.readBytes() }
        } else {
            message
        }
        // The full message grammar runs here whatever the caller checked, then
        // the shared content walk enforces it again on the parsed objects.
        val checked = plaintextChecked(binary)
        val result = processDecryptedContent(JcaPGPObjectFactory(ByteArrayInputStream(checked)), verificationKeys)
        return result.takeIf { it.hasSignature }
    }

    // ── Algorithm Detection ────────────────────────────────────────────

    /**
     * Detect the KeyAlgorithm from a PGP public key.
     * Maps BC algorithm tags to our KeyAlgorithm enum.
     */
    /**
     * 4.0.0 Phase 2b — ring-aware detection: a composite ML-KEM+X25519
     * (algo 35) encryption subkey defines the key's label even though the
     * primary is Ed25519. Otherwise falls back to single-key detection.
     */
    fun detectAlgorithm(masterKey: PGPPublicKey, ring: PGPPublicKeyRing): KeyAlgorithm {
        if (ring.publicKeys.asSequence().any { it.algorithm == 35 }) {
            return KeyAlgorithm.MLKEM768_X25519_V6
        }
        if (ring.publicKeys.asSequence().any { it.algorithm == 36 }) {
            return KeyAlgorithm.MLKEM1024_X448_V6
        }
        ring.publicKeys.asSequence().firstOrNull { it.algorithm == 8 && it.version == 5 }?.let { sub ->
            // algo 8 is a shared code point: the curve OID says which composite.
            // issue #2: suiteOf throws on an unknown/unsupported curve OID, so
            // catch it; a key we cannot model still imports and falls through to
            // primary detection rather than failing the whole import (symptom A).
            val curve = try {
                com.pgpony.android.crypto.pqc.CompositeLibrePGPKeyMaterial.suiteOf(sub.encoded).curve
            } catch (_: Exception) {
                null
            }
            when (curve) {
                com.pgpony.android.crypto.pqc.EccCurve.X448 ->
                    return KeyAlgorithm.MLKEM1024_X448_LIBREPGP
                com.pgpony.android.crypto.pqc.EccCurve.BRAINPOOL_P384R1 ->
                    return KeyAlgorithm.MLKEM1024_BP384_LIBREPGP
                com.pgpony.android.crypto.pqc.EccCurve.BRAINPOOL_P256R1 ->
                    return KeyAlgorithm.MLKEM768_BP256_LIBREPGP
                com.pgpony.android.crypto.pqc.EccCurve.NIST_P521 ->
                    return KeyAlgorithm.MLKEM1024_P521_LIBREPGP
                com.pgpony.android.crypto.pqc.EccCurve.BRAINPOOL_P512R1 ->
                    return KeyAlgorithm.MLKEM1024_BP512_LIBREPGP
                com.pgpony.android.crypto.pqc.EccCurve.X25519 ->
                    return KeyAlgorithm.MLKEM768_X25519_LIBREPGP
                else -> {}
            }
        }
        return detectAlgorithm(masterKey)
    }

    fun detectAlgorithm(publicKey: PGPPublicKey): KeyAlgorithm {
        val algoId = publicKey.algorithm
        val version = publicKey.version

        // 4.4.1 (#36): RSA and LibrePGP v5 composite (algo 8) each share one
        // algorithm number across sizes/levels, so from() cannot tell them
        // apart and defaults (RSA -> 4096, ML-KEM -> 768). Read the actual key
        // material first; only then fall back to the algorithm-id mapping.
        when (algoId) {
            PublicKeyAlgorithmTags.RSA_GENERAL,
            PublicKeyAlgorithmTags.RSA_ENCRYPT,
            PublicKeyAlgorithmTags.RSA_SIGN -> return when {
                publicKey.bitStrength >= 8192 -> KeyAlgorithm.RSA_8192
                publicKey.bitStrength >= 4096 -> KeyAlgorithm.RSA_4096
                publicKey.bitStrength >= 3072 -> KeyAlgorithm.RSA_3072
                else -> KeyAlgorithm.RSA_2048
            }
            // item 17 (Play review): an ECDSA primary (algo 19) carries its curve
            // in the key material; label the real curve rather than a bare "ECDSA".
            19 -> {
                return when (EcCurveOid.label(publicKey)) {
                    "NIST P-256" -> KeyAlgorithm.ECDSA_NIST_P256
                    "NIST P-384" -> KeyAlgorithm.ECDSA_NIST_P384
                    "NIST P-521" -> KeyAlgorithm.ECDSA_NIST_P521
                    "brainpoolP256r1" -> KeyAlgorithm.ECDSA_BRAINPOOL_P256
                    "brainpoolP384r1" -> KeyAlgorithm.ECDSA_BRAINPOOL_P384
                    "brainpoolP512r1" -> KeyAlgorithm.ECDSA_BRAINPOOL_P512
                    "secp256k1" -> KeyAlgorithm.ECDSA_SECP256K1
                    else -> KeyAlgorithm.ECDSA
                }
            }
            // item 17: an ECDH subkey (algo 18) on a non-25519 curve must not be
            // mislabeled Ed25519. When the curve is a known non-25519 one, defer
            // to the from() mapping only for the 25519 family; otherwise Unknown.
            18 -> {
                val label = EcCurveOid.label(publicKey)
                if (label != null && label != "Curve25519" && label != "X25519") {
                    return KeyAlgorithm.UNKNOWN
                }
            }
            8 -> if (version == 5) {
                // LibrePGP composite: 768 vs 1024 is the curve, not the algo id.
                val curve = try {
                    com.pgpony.android.crypto.pqc.CompositeLibrePGPKeyMaterial
                        .suiteOf(publicKey.encoded).curve
                } catch (_: Exception) {
                    null
                }
                when (curve) {
                    com.pgpony.android.crypto.pqc.EccCurve.X448 ->
                        return KeyAlgorithm.MLKEM1024_X448_LIBREPGP
                    com.pgpony.android.crypto.pqc.EccCurve.BRAINPOOL_P384R1 ->
                        return KeyAlgorithm.MLKEM1024_BP384_LIBREPGP
                    com.pgpony.android.crypto.pqc.EccCurve.BRAINPOOL_P256R1 ->
                        return KeyAlgorithm.MLKEM768_BP256_LIBREPGP
                    com.pgpony.android.crypto.pqc.EccCurve.NIST_P521 ->
                        return KeyAlgorithm.MLKEM1024_P521_LIBREPGP
                    com.pgpony.android.crypto.pqc.EccCurve.BRAINPOOL_P512R1 ->
                        return KeyAlgorithm.MLKEM1024_BP512_LIBREPGP
                    com.pgpony.android.crypto.pqc.EccCurve.X25519 ->
                        return KeyAlgorithm.MLKEM768_X25519_LIBREPGP
                    else -> {}
                }
            }
        }

        return KeyAlgorithm.from(algoId, version) ?: KeyAlgorithm.UNKNOWN
    }

    // ── Helper Functions ───────────────────────────────────────────────

    /** Format a public key fingerprint as uppercase hex string. */
    fun fingerprintHex(publicKey: PGPPublicKey): String {
        return publicKey.fingerprint.joinToString("") { String.format("%02X", it) }
    }

    /**
     * item 13 (#36): every encryption-capable key in [ring], in the same
     * preference order [findEncryptionKey] uses, so the first entry is the
     * automatic pick. Composite ML-KEM (IETF algo 35/36) leads, then the
     * LibrePGP composite (algo 8), then classical encryption subkeys, then an
     * encryption-capable primary. Deduped by key id.
     */
    /**
     * item 23 (#55): does this decrypt failure look like a truncated or corrupted
     * message (a partial copy-paste) rather than a genuine crypto error? A cut-off
     * armored block leaves a packet length pointing past the end of the buffer,
     * which surfaces as a range / end-of-stream error deep in the parser.
     */
    internal fun looksIncomplete(e: Throwable): Boolean {
        var cur: Throwable? = e
        while (cur != null) {
            if (cur is IndexOutOfBoundsException || cur is java.io.EOFException) return true
            val m = cur.message?.lowercase() ?: ""
            if (m.contains("greater than size") || m.contains("toindex") ||
                m.contains("premature end") || m.contains("unexpected end") ||
                m.contains("end of stream") || m.contains("out of bounds") ||
                m.contains("truncat")
            ) return true
            cur = cur.cause
        }
        return false
    }

    internal fun encryptionKeys(ring: PGPPublicKeyRing): List<PGPPublicKey> {
        // 4.6.0 (item 17.1): choose only from the certificate's verified view,
        // and only keys that are bound, unrevoked and unexpired.
        val view = CertificateBindings.verified(ring)
        return encryptionKeysUnfiltered(view.ring).filter { SignerEvaluator.isUsableEncryptionKey(view, it) }
    }

    private fun encryptionKeysUnfiltered(ring: PGPPublicKeyRing): List<PGPPublicKey> {
        val out = LinkedHashMap<Long, PGPPublicKey>()
        com.pgpony.android.crypto.pqc.CompositeKeyMaterial.encryptionSubkey(ring)?.let { out[it.keyID] = it }
        // 4.9.0 (item 20, #152): every LibrePGP composite on a curve this app
        // has, the first still first. Only the first was offered, so a choice
        // of another one was ignored.
        ring.publicKeys.asSequence().filter {
            it.algorithm == com.pgpony.android.crypto.pqc.CompositeLibrePGPKeyMaterial.ALGORITHM_ID &&
                runCatching { com.pgpony.android.crypto.pqc.CompositeLibrePGPKeyMaterial.suiteOf(it.encoded) }.isSuccess
        }.forEach { out[it.keyID] = it }
        ring.publicKeys.forEach { key ->
            if (BcPqcCompat.isMasterKey(key) || !BcPqcCompat.isEncryptionKey(key)) return@forEach
            val caps = SubkeyCapability.fromPgpPublicKey(key, detectAlgorithm(key), false)
            if (SubkeyCapability.hasCapability(caps, SubkeyCapability.Encrypt)) out[key.keyID] = key
        }
        ring.publicKeys.forEach { key ->
            if (!BcPqcCompat.isMasterKey(key) || !BcPqcCompat.isEncryptionKey(key)) return@forEach
            val caps = SubkeyCapability.fromPgpPublicKey(key, detectAlgorithm(key), true)
            if (SubkeyCapability.hasCapability(caps, SubkeyCapability.Encrypt)) out[key.keyID] = key
        }
        if (out.isEmpty()) {
            ring.publicKeys.asSequence().firstOrNull { BcPqcCompat.isEncryptionKey(it) }?.let { out[it.keyID] = it }
        }
        return out.values.toList()
    }

    /** item 13 (#36): display-ready encryption-key choices for [ring]; the first
     *  entry is the automatic pick. Size < 2 means one encryption target, where
     *  the UI shows no picker. */
    fun encryptionKeyOptions(ring: PGPPublicKeyRing): List<EncryptionKeyOption> =
        encryptionKeys(ring).map { pub ->
            EncryptionKeyOption(
                keyId = pub.keyID,
                keyIdHex = String.format("%016X", pub.keyID),
                isPrimary = BcPqcCompat.isMasterKey(pub),
                isPostQuantum = com.pgpony.android.crypto.pqc.CompositeSuite.ietfFor(pub.algorithm) != null ||
                    pub.algorithm == com.pgpony.android.crypto.pqc.CompositeKemLibrePGP.ALGORITHM_ID,
                // 4.8.0 (4l, #109): an ECDH subkey on brainpool or secp256k1 names its curve.
                algorithmLabel = EcCurveOid.ecdhLabel(pub) ?: KeyAlgorithmLabel.packet(pub, detectAlgorithm(pub), short = false)
            )
        }

    /**
     * Find the encryption key to address a message to in [ring].
     *
     * BC's PGPPublicKey.isEncryptionKey is ALGORITHM-level: for RSA it is
     * true for any RSA key, including an RSA primary that only carries the
     * [SC] (sign + certify) key flags. Because ring.publicKeys yields the
     * primary first, the old "first isEncryptionKey" rule picked that
     * primary as the recipient for RSA [SC]+[E] keys, so messages were
     * encrypted to the wrong key and the holder (card or gpg) could not
     * decrypt with the [E] subkey. ECC keys were never affected because an
     * Ed25519 primary is not encryption-capable at the algorithm level, so
     * the Cv25519 subkey was the only match. This was the iOS HW-R2.3 bug.
     *
     * Fix (Phase AR-V): among algorithm-encryption-capable keys, honor the
     * Encrypt KEY_FLAG via SubkeyCapability and PREFER a subkey. Fall back
     * to an encryption-capable primary when no subkey qualifies, and finally
     * to the prior algorithm-only match so keys with no usable key-flags do
     * not regress.
     */
    private fun findEncryptionKey(ring: PGPPublicKeyRing, preferredKeyId: Long? = null): PGPPublicKey? {
        // item 13 (#36): honor a user-chosen encryption subkey when it is an
        // encryption-capable key on this ring; otherwise the automatic pick.
        if (preferredKeyId != null) {
            encryptionKeys(ring).firstOrNull { it.keyID == preferredKeyId }?.let { return it }
        }
        // 4.6.0 (item 17.1): every candidate below comes from the verified view
        // and must be bound, unrevoked and unexpired.
        val view = CertificateBindings.verified(ring)
        val vring = view.ring
        fun usable(k: PGPPublicKey) = SignerEvaluator.isUsableEncryptionKey(view, k)
        // Composite ML-KEM+X25519 (algo 35) subkeys are invisible to BC's
        // isEncryptionKey (unknown algorithm), so surface one explicitly.
        vring.publicKeys.asSequence().firstOrNull {
            com.pgpony.android.crypto.pqc.CompositeSuite.ietfFor(it.algorithm) != null && usable(it)
        }?.let { return it }
        // LibrePGP composite (algo 8) subkeys are likewise invisible to BC.
        vring.publicKeys.asSequence().firstOrNull {
            it.algorithm == com.pgpony.android.crypto.pqc.CompositeLibrePGPKeyMaterial.ALGORITHM_ID && usable(it)
        }?.let { return it }
        var primaryCandidate: PGPPublicKey? = null
        var algorithmFallback: PGPPublicKey? = null
        // 4.8.0 (#108): the NEWEST usable encryption subkey, as GnuPG picks it.
        // Taking the first one in the ring sent messages to an older subkey
        // when a key had several, so a card holding the newest could not
        // decrypt them. A tie on creation time keeps the later one in the ring.
        var subkeyCandidate: PGPPublicKey? = null
        vring.publicKeys.forEach { key ->
            if (!BcPqcCompat.isEncryptionKey(key)) return@forEach
            if (!usable(key)) return@forEach
            if (algorithmFallback == null) algorithmFallback = key
            val caps = SubkeyCapability.fromPgpPublicKey(key, detectAlgorithm(key), BcPqcCompat.isMasterKey(key))
            if (SubkeyCapability.hasCapability(caps, SubkeyCapability.Encrypt)) {
                if (!BcPqcCompat.isMasterKey(key)) {
                    val current = subkeyCandidate
                    if (current == null || !key.creationTime.before(current.creationTime)) subkeyCandidate = key
                } else if (primaryCandidate == null) {
                    primaryCandidate = key
                }
            }
        }
        return subkeyCandidate ?: primaryCandidate ?: algorithmFallback
    }

    /**
     * 4.8.0 (#108): the subkeys of [ring] that carry the ADSK key flag
     * (0x0400, "additional decryption subkey", GnuPG 2.4.1 and later) and may
     * receive a message now: bound by a verified binding in force, not
     * revoked, not expired, under a usable primary, of an algorithm that can
     * encrypt and is not weak. Read from the verified view, like
     * [findEncryptionKey]. The flag sits in the second key flags octet, which
     * CertificateBindings reads from the raw subpacket. An ADSK needs no
     * encryption flag of its own (a user's key carries it on authentication
     * subkeys, flags 0x20 0x04), so it is never the automatic pick; it is
     * added next to that pick by [recipientEncryptionKeys].
     */
    internal fun additionalDecryptionKeys(ring: PGPPublicKeyRing): List<PGPPublicKey> {
        val view = CertificateBindings.verified(ring)
        val report = view.report ?: return emptyList()
        if (!report.supported) return emptyList()
        val now = System.currentTimeMillis()
        return view.ring.publicKeys.asSequence().filter { key ->
            !BcPqcCompat.isMasterKey(key) &&
                canEncryptTo(key) &&
                !KeyPolicy.isWeak(key, view.ring.publicKey) &&
                report.isUsableAdsk(fingerprintHex(key), now)
        }.toList()
    }

    /** 4.8.0 (#108): [key]'s algorithm can take a PKESK: anything Bouncy
     *  Castle calls an encryption algorithm, or a composite ML-KEM it cannot see. */
    private fun canEncryptTo(key: PGPPublicKey): Boolean =
        BcPqcCompat.isEncryptionKey(key) ||
            com.pgpony.android.crypto.pqc.CompositeSuite.ietfFor(key.algorithm) != null ||
            key.algorithm == com.pgpony.android.crypto.pqc.CompositeLibrePGPKeyMaterial.ALGORITHM_ID

    /**
     * 4.8.0 (#108): every key of [ring] a message is encrypted to, as GnuPG
     * does it: the encryption key [findEncryptionKey] picks (the automatic
     * pick, or [preferredKeyId] when the user chose a subkey), followed by
     * every usable ADSK ([additionalDecryptionKeys]), each key once. Other
     * ordinary encryption subkeys are not added; GnuPG encrypts to the newest
     * one only. Null when the ring has no encryption key at all, so the
     * caller reports it as before; ADSKs alone do not make a recipient.
     */
    internal fun recipientEncryptionKeys(ring: PGPPublicKeyRing, preferredKeyId: Long? = null): List<PGPPublicKey>? {
        val main = findEncryptionKey(ring, preferredKeyId) ?: return null
        val out = LinkedHashMap<String, PGPPublicKey>()
        out[fingerprintHex(main)] = main
        for (k in additionalDecryptionKeys(ring)) {
            val fp = fingerprintHex(k)
            if (!out.containsKey(fp)) out[fp] = k
        }
        return out.values.toList()
    }

    /** 4.8.0 (#108): does any key [recipientEncryptionKeys] returns for [ring]
     *  use an IETF composite ML-KEM method? Such a key needs a v6 PKESK and so
     *  a SEIPDv2 container, whether it is the chosen key or an ADSK. */
    private fun anyCompositeTarget(ring: PGPPublicKeyRing, preferredKeyId: Long?): Boolean =
        recipientEncryptionKeys(ring, preferredKeyId)?.any {
            com.pgpony.android.crypto.pqc.CompositeSuite.ietfFor(it.algorithm) != null
        } == true

    /**
     * 4.8.0 (#108): add the PKESK method for one recipient key to [gen]. The
     * same three branches encrypt() and the streaming encrypt used inline for
     * the one key per recipient; ADSKs go through here too.
     */
    private fun addRecipientMethod(gen: PGPEncryptedDataGenerator, encKey: PGPPublicKey) {
        if (com.pgpony.android.crypto.pqc.CompositeSuite.ietfFor(encKey.algorithm) != null) {
            gen.addMethod(com.pgpony.android.crypto.pqc.CompositeEncryptionMethodGenerator(encKey))
        } else if (encKey.algorithm == com.pgpony.android.crypto.pqc.CompositeKemLibrePGP.ALGORITHM_ID) {
            gen.addMethod(com.pgpony.android.crypto.pqc.CompositeLibrePGPEncryptionMethodGenerator(encKey))
        } else {
            // 4.7.3: GnuPG's X448 (bare 56-octet value) gets PGPony's own
            // ECDH; Bouncy Castle cannot read that encoding. See GnuPgX448.
            gen.addMethod(GnuPgX448.encryptionMethod(encKey))
        }
    }

    /**
     * item 2 (#36): would this recipient receive a post-quantum-wrapped session
     * key? True when the encryption key PGPony would pick for [ring]
     * ([findEncryptionKey]) is a composite ML-KEM method — IETF algo 35/36 or
     * the LibrePGP composite (algo 8) — matching exactly the branch encrypt()
     * takes per recipient. A classical-only recipient (ECDH/X25519/RSA) is a
     * post-quantum weak link in a multi-recipient message.
     */
    fun isPostQuantumRecipient(ring: PGPPublicKeyRing): Boolean {
        val encKey = findEncryptionKey(ring) ?: return false
        return com.pgpony.android.crypto.pqc.CompositeSuite.ietfFor(encKey.algorithm) != null ||
            encKey.algorithm == com.pgpony.android.crypto.pqc.CompositeKemLibrePGP.ALGORITHM_ID
    }

    /**
     * 4.8.0 (item 4j): true when the key [pickSigningSecretKey] picks from
     * [ring] is a composite ML-DSA signing subkey, so the signature will be a
     * v6 composite one. The Encrypt screen asks before putting such a
     * signature in a SEIPDv1 message, as it does for a composite primary.
     */
    internal fun picksCompositeSubkey(ring: PGPSecretKeyRing?, preferredKeyId: Long? = null): Boolean =
        ring != null &&
            com.pgpony.android.crypto.pqc.CompositeSubkeySigning.suiteOf(pickSigningSecretKey(ring, preferredKeyId)) != null

    /**
     * Pick the secret key in [ring] that should produce a *data* signature.
     * Prefers a signing-capable subkey (the Sign key flag) and only falls back
     * to the primary if the primary itself advertises Sign. Returns null when
     * no key in the ring is signing-capable.
     *
     * V6-5: PGPony's v4 keys (ED25519_CV25519) carry Sign on the *primary*, so
     * the previous "always use the primary" behaviour happened to work. v6 keys
     * follow the sq layout — a cert-only primary plus a dedicated Ed25519 signing
     * subkey — so signing with the primary produced a v6 signature that sq
     * rejects as "key is not signing capable". Selecting by key flags fixes v6
     * and is correct for any key whose signing capability lives on a subkey.
     * BC has no isSigningKey() (unlike isEncryptionKey), so capability comes from
     * SubkeyCapability, which reads each key's KEY_FLAGS self/binding signature.
     *
     * 4.7.0 (item 39, #83): only keys that are valid signers now count, and a
     * newer signing subkey wins over an older one; see [signingSecretKeys].
     */
    internal fun pickSigningSecretKey(ring: PGPSecretKeyRing, preferredKeyId: Long? = null): PGPSecretKey? {
        // §4.5 (#22): honor a user-chosen signing subkey when it is one of the
        // usable signing keys on this ring; otherwise the automatic pick.
        // 4.7.0 (item 39, #83): a chosen subkey that has since expired or been
        // revoked is no longer in that list, so it falls back to the automatic pick.
        val keys = signingSecretKeys(ring)
        if (preferredKeyId != null) keys.firstOrNull { it.keyID == preferredKeyId }?.let { return it }
        return keys.firstOrNull()
    }

    /**
     * §4.5 (#22): every signing-capable secret key in [ring] that may make a
     * new signature, in the order [pickSigningSecretKey] prefers them: signing
     * subkeys newest first, then the primary if it can sign.
     *
     * 4.7.0 (item 39, #83): each key must be a valid signer now by the
     * certificate's own self-signatures (CertificateBindings signerValidityAt):
     * a subkey bound by its newest binding, back-signed, unrevoked and
     * unexpired. Before this the first Sign-capable subkey in ring order was
     * used, so a key whose old signing subkey had expired signed with it. When
     * the whole key has expired (the primary itself), nothing is valid; the
     * "Allow expired keys" gate upstream has already decided that case, so the
     * keys that are only expired are offered, newest first. A primary that is
     * still valid with every signing subkey expired or revoked yields none. A
     * certificate the analyser cannot read keeps the plain capability pick.
     */
    internal fun signingSecretKeys(ring: PGPSecretKeyRing, applyPin: Boolean = true): List<PGPSecretKey> {
        val automatic = automaticSigningSecretKeys(ring)
        if (!applyPin || automatic.size < 2) return automatic
        // 4.7.0 (item 46, #82): a subkey the owner chose on Key Details goes
        // first while it is still in this list (a valid signer).
        val primaryFp = org.bouncycastle.util.encoders.Hex.toHexString(ring.publicKey.fingerprint)
        val pin = runCatching { SigningSubkeyPins.pinnedFor(primaryFp) }.getOrNull()
        return SigningSubkeyPins.applyPin(automatic, pin) {
            org.bouncycastle.util.encoders.Hex.toHexString(it.publicKey.fingerprint)
        }
    }

    /** Item 39's pick order without the owner's pin (item 46). */
    private fun automaticSigningSecretKeys(ring: PGPSecretKeyRing): List<PGPSecretKey> {
        val subs = mutableListOf<PGPSecretKey>()
        var primary: PGPSecretKey? = null
        val it = ring.secretKeys
        while (it.hasNext()) {
            val sk = it.next()
            if (OfflineStub.isStub(sk)) continue // 4.7.0 (item 22): no secret here
            val pub = sk.publicKey
            if (KeyPolicy.isWeak(pub, ring.publicKey)) continue // 3.0.0 (5d-3): weak keys are read-only
            val caps = SubkeyCapability.fromPgpPublicKey(pub, detectAlgorithm(pub), BcPqcCompat.isMasterKey(pub))
            if (SubkeyCapability.hasCapability(caps, SubkeyCapability.Sign)) {
                if (BcPqcCompat.isMasterKey(pub)) primary = sk else subs.add(sk)
            }
        }
        val ordered = subs.sortedByDescending { it.publicKey.creationTime.time } + listOfNotNull(primary)
        val report = signingReport(ring) ?: return ordered
        val now = System.currentTimeMillis()
        fun validity(sk: PGPSecretKey) = report.signerValidityAt(SignerEvaluator.fpHex(sk.publicKey), now)
        val valid = ordered.filter { validity(it) == CertificateBindings.SignerValidity.VALID }
        if (valid.isNotEmpty()) return valid
        val wholeKeyExpired = report.signerValidityAt(SignerEvaluator.fpHex(ring.publicKey), now) ==
            CertificateBindings.SignerValidity.EXPIRED
        return if (wholeKeyExpired) ordered.filter { validity(it) == CertificateBindings.SignerValidity.EXPIRED } else emptyList()
    }

    /** 4.7.0 (item 39): the binding report for [ring]'s public half, or null
     *  when the analyser cannot vouch for it (unsupported primary algorithm). */
    private fun signingReport(ring: PGPSecretKeyRing): CertificateBindings.Report? =
        runCatching { CertificateBindings.analyze(PGPPublicKeyRing(ring.publicKeys.asSequence().toList())) }
            .getOrNull()?.takeIf { it.supported }

    /** 4.7.0 (item 22): the error when [ring] has no usable signing key. A
     *  ring whose only Sign-capable key is a stub (an offline primary) says
     *  so, rather than claiming the key cannot sign at all. 4.7.0 (item 39):
     *  a ring that has signing keys, all of them expired or revoked, says that. */
    internal fun noSigningKeyError(ring: PGPSecretKeyRing): SigningError {
        fun canSign(sk: PGPSecretKey) = SubkeyCapability.hasCapability(
            SubkeyCapability.fromPgpPublicKey(sk.publicKey, detectAlgorithm(sk.publicKey), BcPqcCompat.isMasterKey(sk.publicKey)),
            SubkeyCapability.Sign
        )
        val keys = ring.secretKeys.asSequence().toList()
        val liveSigner = keys.any { !OfflineStub.isStub(it) && !KeyPolicy.isWeak(it.publicKey, ring.publicKey) && canSign(it) }
        if (liveSigner) return SigningError.SigningKeysExpired()
        val stubSigner = keys.any { OfflineStub.isStub(it) && canSign(it) }
        return if (stubSigner) SigningError.OfflinePrimary() else SigningError.NoSigningKey()
    }

    /** §4.5 (#22): display-ready signing-key choices for [ring]; first entry
     *  is the automatic pick. Size < 2 for the common single-signing-key
     *  case, where the UI shows no picker. */
    internal fun signingKeyOptions(ring: PGPSecretKeyRing, applyPin: Boolean = true): List<SigningKeyOption> =
        signingSecretKeys(ring, applyPin).map { sk ->
            val pub = sk.publicKey
            SigningKeyOption(
                keyId = pub.keyID,
                keyIdHex = String.format("%016X", pub.keyID),
                isPrimary = BcPqcCompat.isMasterKey(pub),
                algorithmLabel = KeyAlgorithmLabel.packet(pub, detectAlgorithm(pub), short = false),
                fingerprint = org.bouncycastle.util.encoders.Hex.toHexString(pub.fingerprint).uppercase(),
                createdAt = pub.creationTime.time
            )
        }

    /** Find a secret key by key ID across multiple key rings. */
    /**
     * 4.0.5 — the "hidden recipient" key ID.
     *
     * `gpg -R` (as opposed to `-r`) writes the PKESK with an all-zero key
     * ID so the recipient is not disclosed to anyone who intercepts the
     * message. RFC 9580 §5.1 calls this the wildcard, and says a receiver
     * that sees it should try its own secret keys against the packet.
     */
    private val WILDCARD_KEY_ID = 0L

    /** Buffer size for the armored-decode wrapper on the streaming
     *  composite path (workstream A). */
    private val DECRYPT_STREAM_CHUNK = 1 shl 13

    /** Upper bound on the leading ESK region a message may carry before
     *  the streaming consumer refuses it (a composite PKESK is ~1.7 KB;
     *  this allows hundreds of recipients). */
    private val MAX_ESK_REGION = 1 shl 20

    /** A PKESK we managed to open, with the packet it came from. */
    private class PkeskMatch(
        val stream: java.io.InputStream,
        val data: PGPPublicKeyEncryptedData,
        val decryptingKeyID: Long
    )

    /**
     * 4.0.5 — resolve the message's public-key session-key packets against
     * the keys we hold.
     *
     * Before this, lookup was a single exact match on the packet's key ID.
     * A `gpg -eaR` message carries [WILDCARD_KEY_ID], which matches nothing,
     * so PGPony reported "No matching decryption key found" without having
     * tried anything. The error was literally true and completely unhelpful.
     *
     * Exact matches are tried first, so the common case costs exactly what
     * it did before. Only then are wildcard packets trialled against each
     * key in turn.
     *
     * Trial decryption is cheap and safe here:
     *
     *   - It touches only the session-key packet. `getDataStream` decrypts
     *     the session key and checks its checksum; the message body is not
     *     read, so nothing is consumed and no stream needs rewinding. That
     *     is what lets decryptStream() use this unchanged.
     *   - [secretKeyRings] only ever holds software keys. Card-backed keys
     *     have no local private material — KeyRepository.loadSecretKeyRing
     *     returns null for them — so a wildcard message can never silently
     *     turn into a series of NFC taps.
     *
     * Failure typing is deliberate. A key that cannot be unlocked is a
     * passphrase problem and is reported as one; a key that unlocks but
     * does not open the packet is simply the wrong key, which during a
     * wildcard trial is the expected outcome and must stay silent.
     *
     * Returns null when nothing matched, leaving the caller to fall back to
     * the symmetric path or to report no matching key, which by then is an
     * honest answer.
     */
    private fun resolvePkesk(
        pkesks: List<PGPPublicKeyEncryptedData>,
        secretKeyRings: List<PGPSecretKeyRing>,
        passphrase: String?
    ): PkeskMatch? {
        if (pkesks.isEmpty()) return null

        // A candidate we could not unlock, versus one that unlocked and
        // simply was not the right key. Only the first is worth reporting.
        var sawLockedKey = false
        var sawUnlockFailure = false

        fun attempt(obj: PGPPublicKeyEncryptedData, secretKey: PGPSecretKey): PkeskMatch? {
            // 4.7.0 (item 22): a stub (offline primary, card) has nothing to
            // unlock here, so it is neither a candidate nor a locked key.
            if (OfflineStub.isStub(secretKey)) return null
            // 4.0.4's guard, moved in here and made non-fatal: a locked key
            // must not abort the scan, because a later candidate may open
            // the packet without any passphrase at all. If none does, the
            // flag below still produces PassphraseRequired rather than the
            // InvalidPassphrase that BouncyCastle's checksum error would
            // otherwise be mapped to.
            if (secretKey.s2KUsage.toInt() != 0 && passphrase.isNullOrEmpty()) {
                sawLockedKey = true
                return null
            }
            enforceArgon2Policy(secretKey.s2K)
            val privateKey = try {
                secretKey.extractPrivateKey(
                    SecretKeyUnlock.decryptor(passphrase?.toCharArray() ?: charArrayOf())
                )
            } catch (e: PGPException) {
                // Could not unlock. For a protected key that means the
                // passphrase is wrong, which the caller should surface.
                if (secretKey.s2KUsage.toInt() != 0) sawUnlockFailure = true
                return null
            }
            return try {
                PkeskMatch(
                    obj.getDataStream(
                        // 4.7.3: X448 ECDH in GnuPG's encoding opens here too.
                        GnuPgX448.DecryptorFactory(privateKey)
                    ),
                    obj,
                    secretKey.keyID
                )
            } catch (e: PGPException) {
                // Unlocked fine, wrong key for this packet. Expected during
                // a wildcard trial; silent by design.
                null
            } catch (e: RuntimeException) {
                // 3.0.0 (5d-1): during a wildcard trial the wrong key can fail
                // below PGPException (an RSA key shorter than the packet's
                // value raises DataLengthException). That is the same "not
                // this key" outcome; the next candidate is tried.
                if (obj.keyID == WILDCARD_KEY_ID) null else throw e
            }
        }

        // Pass 1: addressed packets. 3.0.0 (5d-1): every held ring carrying
        // the key ID is considered, and only a key the certificate marks for
        // encryption may open a packet (CertificateBindings.Report.mayDecryptWith).
        for (obj in pkesks) {
            if (obj.keyID == WILDCARD_KEY_ID) continue
            for (ring in secretKeyRings) {
                val secretKey = ring.getSecretKey(obj.keyID) ?: continue
                if (!mayDecryptWith(ring, secretKey)) continue
                attempt(obj, secretKey)?.let { return it }
            }
        }

        // Pass 2 — hidden recipients. Try every encryption-capable key we
        // hold against each wildcard packet.
        for (obj in pkesks) {
            if (obj.keyID != WILDCARD_KEY_ID) continue
            for (ring in secretKeyRings) {
                for (candidate in ring.secretKeys) {
                    if (!BcPqcCompat.isEncryptionKey(candidate.publicKey)) continue
                    if (!mayDecryptWith(ring, candidate)) continue
                    attempt(obj, candidate)?.let { return it }
                }
            }
        }

        if (sawLockedKey) throw PGPCryptoError.PassphraseRequired()
        if (sawUnlockFailure) throw PGPCryptoError.InvalidPassphrase()
        return null
    }

    /**
     * 3.0.0 (5d-1): may [key] from [ring] decrypt? Only a key its certificate
     * marks for encryption (see CertificateBindings.Report.mayDecryptWith);
     * a ring that cannot be analysed keeps the old behaviour.
     */
    /** The error for a recipient without a usable encryption key. 3.0.0
     *  (5d-3): when the only candidate is a weak key, the message says so. */
    private fun noEncryptionKey(ring: PGPPublicKeyRing): PGPCryptoError.EncryptionFailed {
        val fp = fingerprintHex(ring.publicKey)
        val weak = ring.publicKeys.asSequence().filter { BcPqcCompat.isEncryptionKey(it) }
            .firstNotNullOfOrNull { KeyPolicy.weakLabel(it, ring.publicKey) }
        return if (weak != null) {
            PGPCryptoError.EncryptionFailed(
                "$fp only has a weak encryption key ($weak). PGPony no longer encrypts to RSA keys under " +
                    "${KeyPolicy.MIN_RSA_BITS} bits, DSA or ElGamal"
            )
        } else {
            PGPCryptoError.EncryptionFailed("No encryption subkey found for $fp")
        }
    }

    /** 3.0.0 (5d-3): the weak-key label of the signer [keyID] in [rings], or null. */
    private fun weakSignerLabel(keyID: Long, rings: List<PGPPublicKeyRing>?): String? =
        rings?.firstNotNullOfOrNull { r -> r.getPublicKey(keyID)?.let { KeyPolicy.weakLabel(it, r.publicKey) } }

    private fun mayDecryptWith(ring: PGPSecretKeyRing, key: PGPSecretKey): Boolean {
        // 3.0.0 (5d-3): a weak key still decrypts old mail, except for strict callers.
        if (KeyPolicy.strict && KeyPolicy.isWeak(key.publicKey, ring.publicKey)) return false
        // A subkey carrying no signature at all sits on a carrier ring built
        // for decryption (CompositeKeyFacade.classicalDecryptionRing), whose
        // subkeys were already chosen from the real certificate.
        if (!BcPqcCompat.isMasterKey(key) && !key.publicKey.signatures.hasNext()) return true
        val report = runCatching { CertificateBindings.analyze(ring.encoded) }.getOrNull() ?: return true
        return report.mayDecryptWith(fingerprintHex(key.publicKey))
    }

    /**
     * 3.0.0 (5d-2): [input] (armored or binary) checked by
     * MessageGrammar.normalizeOuter. The input itself when it needed no
     * change, otherwise the rewritten binary message.
     */
    private fun outerChecked(input: ByteArray): ByteArray {
        // A cleartext signed message is not a packet sequence and never comes
        // here: callers send it to VerifyService. Say so plainly rather than
        // failing on its text as a broken packet.
        if (isClearSigned(input)) {
            throw PGPCryptoError.DecryptionFailed(
                "This is a clear-signed message, not an encrypted one. Verify it instead."
            )
        }
        val binary = if (isArmored(input)) {
            try {
                ArmoredInputStream(ByteArrayInputStream(input)).use { it.readBytes() }
            } catch (e: Exception) {
                if (looksIncomplete(e)) throw PGPCryptoError.MessageIncomplete()
                throw PGPCryptoError.DecryptionFailed("Malformed message: the armor could not be read")
            }
        } else input
        val checked = try {
            MessageGrammar.normalizeOuter(binary)
        } catch (e: MessageGrammar.Truncated) {
            throw PGPCryptoError.MessageIncomplete()
        } catch (e: MessageGrammar.Malformed) {
            throw PGPCryptoError.DecryptionFailed("Malformed message: ${e.message}")
        }
        return if (checked === binary) input else checked
    }

    /** True when the first non-blank line of [input] is the clear-signed
     *  armor line. Only the start counts: the same text inside an armor
     *  header (a Comment, say) does not make a message clear-signed. */
    private fun isClearSigned(input: ByteArray): Boolean {
        val head = String(input, 0, minOf(input.size, 512), Charsets.ISO_8859_1)
        val first = head.lineSequence().map { it.trim() }.firstOrNull { it.isNotEmpty() } ?: return false
        return first == "-----BEGIN PGP SIGNED MESSAGE-----"
    }

    /** 3.0.0 (5d-2): decrypted content checked by MessageGrammar.normalizePlaintext. */
    private fun plaintextChecked(plain: ByteArray): ByteArray = try {
        MessageGrammar.normalizePlaintext(plain)
    } catch (e: MessageGrammar.Truncated) {
        throw PGPCryptoError.DecryptionFailed("Malformed message: truncated packet")
    } catch (e: MessageGrammar.Malformed) {
        throw PGPCryptoError.DecryptionFailed("Malformed message: ${e.message}")
    }

    /** Find a public key by key ID across multiple key rings. */
    private fun findPublicKey(keyID: Long, rings: List<PGPPublicKeyRing>): PGPPublicKey? {
        for (ring in rings) {
            val key = ring.getPublicKey(keyID)
            if (key != null) return key
        }
        return null
    }

    /**
     * Find encrypted data in a PGP object factory. [refuseComposite] is left
     * on by every decrypt (see BcPqcCompat). 4.8.6 (item 2): the two readers
     * that only report who a message is for turn it off and skip the composite
     * session keys themselves.
     */
    private fun findEncryptedData(
        factory: JcaPGPObjectFactory,
        refuseComposite: Boolean = true
    ): PGPEncryptedDataList? {
        var obj = factory.nextObject()
        while (obj != null) {
            if (obj is PGPEncryptedDataList) {
                return if (refuseComposite) BcPqcCompat.refuseCompositePkesk(obj) else obj
            }
            // 4.6.0: a message that opens with signed or literal content is not
            // encrypted. Stop there: reading past an unconsumed (possibly
            // indefinite-length) compressed packet only yields a parse error.
            if (obj is PGPCompressedData || obj is PGPLiteralData ||
                obj is PGPOnePassSignatureList || obj is PGPSignatureList
            ) return null
            obj = factory.nextObject()
        }
        return null
    }

    /** Check if data starts with ASCII armor header. */
    private fun isArmored(data: ByteArray): Boolean {
        if (data.size < 5) return false
        val header = String(data, 0, minOf(50, data.size), Charsets.US_ASCII)
        return header.contains("-----BEGIN PGP")
    }

    /** Armor a public key ring to ASCII. */
    private fun armorPublicKeyRing(ring: PGPPublicKeyRing): String {
        val out = ByteArrayOutputStream()
        // Exported keys stay comment-free (often pushed to keyservers).
        val armoredOut = ArmoredOutputStream(out).stripVersionClean()
        ring.encode(armoredOut)
        armoredOut.close()
        return out.toString(Charsets.UTF_8.name())
    }

    /** Armor a secret key ring to ASCII. */
    private fun armorSecretKeyRing(ring: PGPSecretKeyRing): String {
        val out = ByteArrayOutputStream()
        // Exported keys stay comment-free.
        val armoredOut = ArmoredOutputStream(out).stripVersionClean()
        ring.encode(armoredOut)
        armoredOut.close()
        return out.toString(Charsets.UTF_8.name())
    }

    /**
     * Armor already-serialized secret-key packet bytes. Used by the export
     * path after [LibrePGPV5Interop.toLibrePGPFormat] has rewritten the raw
     * bytes — we can't go back through PGPSecretKeyRing.encode() because BC
     * would re-insert the framing octets the transform just removed.
     * ArmoredOutputStream derives the "PGP PRIVATE KEY BLOCK" header from the
     * leading packet tag, so writing raw bytes yields the same armor as encode.
     */
    private fun armorSecretKeyBytes(bytes: ByteArray): String {
        val out = ByteArrayOutputStream()
        val armoredOut = ArmoredOutputStream(out).stripVersionClean()
        armoredOut.write(bytes)
        armoredOut.close()
        return out.toString(Charsets.UTF_8.name())
    }

    /** De-armor an ASCII-armored PGP block to its raw binary packet bytes. */
    private fun dearmorToBytes(armoredText: String): ByteArray {
        val armorIn = ArmoredInputStream(ByteArrayInputStream(armoredText.toByteArray()))
        val out = ByteArrayOutputStream()
        armorIn.copyTo(out)
        armorIn.close()
        return out.toByteArray()
    }
}

// ── Finding A (11A): Argon2 work-factor guard ──────────────────────────────
// File-private helpers (internal for unit tests). BC runs an SKESK's Argon2
// KDF opaquely inside getDataStream, so the only place to bound it is BEFORE
// that call. enforceArgon2Policy reads the S2K parameters (BC 1.85 exposes
// getMemorySizeExponent / getPasses / getParallelism) and fails closed with a
// typed error. Ceilings live in SecurityLimits so they can be tuned in one
// place; every legitimate PGPony / GnuPG / Sequoia value sits below them.
internal fun enforceArgon2Policy(s2k: org.bouncycastle.bcpg.S2K?) {
    if (s2k == null) return
    if (s2k.type != org.bouncycastle.bcpg.S2K.ARGON_2) return
    val m = s2k.memorySizeExponent
    val passes = s2k.passes
    val parallelism = s2k.parallelism
    if (m > SecurityLimits.ARGON2_MAX_MEM_EXP)
        throw PGPCryptoError.ResourceLimitExceeded("Argon2 memory 2^$m KiB exceeds policy")
    if (passes > SecurityLimits.ARGON2_MAX_PASSES)
        throw PGPCryptoError.ResourceLimitExceeded("Argon2 passes $passes exceeds policy")
    if (parallelism > SecurityLimits.ARGON2_MAX_PARALLELISM)
        throw PGPCryptoError.ResourceLimitExceeded("Argon2 parallelism $parallelism exceeds policy")
    // Device-relative guard: a value under the hard ceiling can still OOM a
    // small-heap phone. Never reject at or below our own encrypt parameters
    // (ARGON2_SELF_MEM_EXP), so no legitimate message is turned away.
    val requestedKiB = 1L shl m
    val budgetKiB = (Runtime.getRuntime().maxMemory() / 1024.0 * SecurityLimits.kdfHeapFraction).toLong()
    if (m > SecurityLimits.ARGON2_SELF_MEM_EXP && requestedKiB > budgetKiB)
        throw PGPCryptoError.ResourceLimitExceeded("Argon2 memory 2^$m KiB will not fit this device")
}

/**
 * 4.6.0 (item 17.5): the Argon2 guard at the KDF itself. Bouncy Castle calls
 * makeKeyFromPassPhrase with the SKESK's S2K right before it runs the KDF, so
 * enforcing the policy here covers an SKESK wherever it sits in the message,
 * however far behind other ESK packets. The head scans below remain as an
 * early exit; this is the check that cannot be walked around.
 */
internal class GuardedPBEDataDecryptorFactory(
    passphrase: CharArray,
    digestProvider: org.bouncycastle.openpgp.operator.PGPDigestCalculatorProvider
) : org.bouncycastle.openpgp.operator.bc.BcPBEDataDecryptorFactory(passphrase, digestProvider) {
    override fun makeKeyFromPassPhrase(keyAlgorithm: Int, s2k: org.bouncycastle.bcpg.S2K?): ByteArray {
        enforceArgon2Policy(s2k)
        return super.makeKeyFromPassPhrase(keyAlgorithm, s2k)
    }
}

/** The Argon2 policy error behind [e], when Bouncy Castle wrapped it. */
internal fun argon2PolicyCause(e: Throwable): PGPCryptoError.ResourceLimitExceeded? {
    var cur: Throwable? = e
    while (cur != null) {
        if (cur is PGPCryptoError.ResourceLimitExceeded) return cur
        cur = cur.cause
    }
    return null
}

// Scan a message's leading ESK packets for an SKESK and enforce the Argon2
// policy on its S2K before any getDataStream runs the KDF. Parsing a packet
// does not run the KDF; only getSessionKey / getDataStream does. Fails open on
// a parse hiccup (a message BC can actually run, BC parses the same way).
internal fun enforceSkeskArgon2Policy(message: ByteArray) {
    // #66: [message] is a bounded head (the leading sniffLimit bytes of the real
    // ciphertext), so on a message larger than that limit it is truncated. For an
    // armored message that means the de-armor and the packet scan can both hit a
    // truncated tail. That is not a decrypt failure, so ALL of it, the de-armor
    // included, must be best-effort. Before this fix the de-armor sat outside the
    // try, so a >64 KiB armored message (e.g. mail with attachments) threw
    // "unexpected end" here and surfaced as "message incomplete". An SKESK, when
    // present, sits at the very front and is always within the head, so a
    // truncated tail never hides one.
    try {
        val binary = if (message.isNotEmpty() && message[0].toInt() == '-'.code)
            org.bouncycastle.bcpg.ArmoredInputStream(java.io.ByteArrayInputStream(message)).use { it.readBytes() }
        else message
        val bcpgIn = org.bouncycastle.bcpg.BCPGInputStream(java.io.ByteArrayInputStream(binary))
        scan@ while (true) {
            val pkt = bcpgIn.readPacket() ?: break@scan
            when (pkt) {
                is org.bouncycastle.bcpg.SymmetricKeyEncSessionPacket -> enforceArgon2Policy(pkt.s2K)
                is org.bouncycastle.bcpg.InputStreamPacket -> break@scan
                else -> {}
            }
        }
    } catch (e: PGPCryptoError.ResourceLimitExceeded) {
        throw e
    } catch (e: Exception) {
    }
}

// ── Content walker ─────────────────────────────────────────────────────────
//
// The one walk over decrypted (or signed, unencrypted) content that every
// path shares: the in-memory decrypt, the streaming decrypt (files, CLI) and
// the smart-card decrypt. It reads the RFC 9580 message grammar on Bouncy
// Castle's objects as they arrive:
//
//   [compressed data, holding the rest of a message]
//   one-pass signatures and prefixed signatures, in any order
//   exactly ONE literal data packet
//   signatures that close the one-pass signatures, innermost first
//
// Marker, padding and trust packets, and unknown packets of a non-critical
// type (40 and up), are skipped. Everything else is a malformed message: a
// second literal, a one-pass signature or compressed packet after the
// literal, a signature with no one-pass signature left to close, a one-pass
// signature that is never closed, or any other packet. Each rule is checked
// when the object arrives, so a streaming caller never receives a byte of a
// literal packet that breaks it. The signer status comes from the one-pass
// signature that was verified, never from whichever signature list came last,
// so it can only be VERIFIED when that signature covers the one literal.
internal object ContentWalker {

    /** Where the literal data goes. */
    interface Sink {
        /** Called once, before the first byte of the literal data. */
        fun begin(filename: String?) {}
        fun write(buf: ByteArray, off: Int, len: Int)
    }

    /** What the walk found; the literal data itself went to the sink. */
    class Outcome(
        val filename: String?,
        val bytes: Long,
        val signerStatus: SignerStatus,
        /** Key id (hex) of the held signer whose one-pass signature was checked. */
        val signerKeyID: String?,
        /** Key id of the first one-pass signature, held or not. */
        val firstOnePassKeyID: Long?,
        val hasSignature: Boolean,
        val signatureKeyIDRaw: Long?,
        val signaturePackets: List<ByteArray>,
        val signerWeakKey: String?,
        /** Fingerprint of the exact key the graded signature verified under. */
        val signingKeyFingerprint: String? = null,
        /** Primary fingerprint of the certificate validly holding that key. */
        val signerPrimaryFingerprint: String? = null,
        /** 4.8.0: the literal data fields a v5 signature hashes; null before a literal. */
        val literalExtra: ByteArray? = null
    ) {
        val signerKnown: Boolean get() = signerKeyID != null
    }

    /** A sink that keeps the literal data in memory, up to [cap] bytes. */
    class MemorySink(private val cap: Long = SecurityLimits.MAX_MESSAGE_PLAINTEXT_BYTES) : Sink {
        private val out = ByteArrayOutputStream()
        private var total = 0L
        override fun write(buf: ByteArray, off: Int, len: Int) {
            total += len
            if (total > cap) throw PGPCryptoError.ResourceLimitExceeded("decrypted message exceeds size cap")
            out.write(buf, off, len)
        }
        fun bytes(): ByteArray = out.toByteArray()
    }

    /**
     * A sink that passes the literal data on to [output] as it arrives. It
     * stops at [SecurityLimits.MAX_STREAM_PLAINTEXT_BYTES], and, once past
     * [SecurityLimits.STREAM_EXPANSION_FREE_BYTES], when the output grows to
     * more than [SecurityLimits.MAX_STREAM_EXPANSION_RATIO] times [consumed]
     * (the packet bytes read so far, before decompression).
     */
    class StreamSink(
        private val output: java.io.OutputStream,
        private val consumed: () -> Long
    ) : Sink {
        var total = 0L
            private set
        override fun write(buf: ByteArray, off: Int, len: Int) {
            total += len
            if (total > SecurityLimits.MAX_STREAM_PLAINTEXT_BYTES)
                throw PGPCryptoError.ResourceLimitExceeded("decrypted stream exceeds size cap")
            if (total > SecurityLimits.STREAM_EXPANSION_FREE_BYTES &&
                total > SecurityLimits.MAX_STREAM_EXPANSION_RATIO * maxOf(1L, consumed())
            ) {
                throw PGPCryptoError.ResourceLimitExceeded("decompressed data expands too far")
            }
            output.write(buf, off, len)
        }
    }

    /** Counts the bytes read through it (the packet stream before decompression). */
    class CountingInput(input: java.io.InputStream) : java.io.FilterInputStream(input) {
        @Volatile var count = 0L
            private set
        override fun read(): Int {
            val b = super.read()
            if (b >= 0) count++
            return b
        }
        override fun read(b: ByteArray, off: Int, len: Int): Int {
            val n = super.read(b, off, len)
            if (n > 0) count += n
            return n
        }
        override fun skip(n: Long): Long {
            val s = super.skip(n)
            if (s > 0) count += s
            return s
        }
        override fun markSupported(): Boolean = false
    }

    private class State(
        val keys: List<PGPPublicKeyRing>?,
        val sink: Sink,
        val malformed: (String) -> Exception
    ) {
        var literalSeen = false
        var filename: String? = null
        var bytes = 0L
        /** One-pass signatures read and not yet closed, outermost first. */
        val open = ArrayList<PGPOnePassSignature>()
        var verifier: PGPOnePassSignature? = null
        // 4.7.3: a v5 signer's document signature hashes the literal data
        // fields too (LibrePgpV5Sig); this verifier is fed alongside [verifier].
        var v5Verifier: LibrePgpV5Sig.Verifier? = null
        var literalExtra: ByteArray? = null
        var verifierKey: PGPPublicKey? = null
        var verifierStatus: SignerStatus? = null
        var signingKeyFingerprint: String? = null
        var signerPrimaryFingerprint: String? = null
        var signerKeyID: String? = null
        var firstOnePassKeyID: Long? = null
        var hasSignature = false
        var signatureKeyIDRaw: Long? = null
        val signaturePackets = ArrayList<ByteArray>()
        var signerWeakKey: String? = null
    }

    /**
     * Walk the content [factory] reads. [malformed] builds the error for a
     * grammar violation and [noLiteral] the one for content without literal
     * data; both default to [PGPCryptoError.DecryptionFailed].
     */
    fun walk(
        factory: PGPObjectFactory,
        verificationKeys: List<PGPPublicKeyRing>?,
        sink: Sink,
        malformed: (String) -> Exception = { PGPCryptoError.DecryptionFailed("Malformed message: $it") },
        noLiteral: () -> Exception = { PGPCryptoError.DecryptionFailed("No literal data found in decrypted message") }
    ): Outcome {
        val st = State(verificationKeys, sink, malformed)
        walkLevel(factory, st, 0, noLiteral)
        val status = when {
            st.verifier != null -> st.verifierStatus ?: SignerStatus.INVALID
            st.hasSignature -> SignerStatus.UNKNOWN_SIGNER
            else -> SignerStatus.NONE
        }
        return Outcome(
            filename = st.filename,
            bytes = st.bytes,
            signerStatus = status,
            signerKeyID = st.signerKeyID,
            firstOnePassKeyID = st.firstOnePassKeyID,
            hasSignature = st.hasSignature,
            signatureKeyIDRaw = st.signatureKeyIDRaw,
            signaturePackets = st.signaturePackets,
            signerWeakKey = if (status == SignerStatus.VERIFIED) st.signerWeakKey else null,
            signingKeyFingerprint = st.signingKeyFingerprint,
            signerPrimaryFingerprint = st.signerPrimaryFingerprint,
            literalExtra = st.literalExtra
        )
    }

    /** One message level: the top level, or the content of a compressed packet. */
    private fun walkLevel(factory: PGPObjectFactory, st: State, depth: Int, noLiteral: () -> Exception) {
        // One-pass signatures opened outside this level stay open past its end;
        // the ones opened inside must be closed inside.
        val base = st.open.size
        var obj = factory.nextObject()
        while (obj != null) {
            when (obj) {
                is PGPMarker, is PGPPadding, is PGPTrust -> {}
                is PGPCompressedData -> {
                    if (st.literalSeen) throw st.malformed("compressed data after the literal data")
                    if (depth >= SecurityLimits.MAX_DECOMPRESSION_DEPTH)
                        throw PGPCryptoError.ResourceLimitExceeded("compression nesting exceeds depth cap")
                    walkLevel(JcaPGPObjectFactory(obj.dataStream), st, depth + 1, noLiteral)
                }
                is PGPOnePassSignatureList -> {
                    if (st.literalSeen) throw st.malformed("one-pass signature after the literal data")
                    for (i in 0 until obj.size()) onePass(obj[i], st)
                }
                is PGPLiteralData -> {
                    if (st.literalSeen) throw st.malformed("more than one literal data packet")
                    st.literalSeen = true
                    st.filename = LiteralFilename.sanitize(obj.fileName) // 4.6.0 (item 17.3)
                    st.sink.begin(st.filename)
                    st.literalExtra = LibrePgpV5Sig.literalExtra(obj.format, obj.rawFileName, obj.modificationTime)
                    val litStream = obj.inputStream
                    val buf = ByteArray(1 shl 16)
                    while (true) {
                        val len = litStream.read(buf)
                        if (len < 0) break
                        if (len == 0) continue
                        st.sink.write(buf, 0, len)
                        st.verifier?.update(buf, 0, len)
                        st.v5Verifier?.update(buf, 0, len)
                        st.bytes += len
                    }
                }
                is PGPSignatureList -> {
                    for (i in 0 until obj.size()) {
                        val sig = obj[i]
                        st.signaturePackets.add(sig.encoded)
                        st.hasSignature = true
                        if (st.signatureKeyIDRaw == null) st.signatureKeyIDRaw = sig.keyID
                        // Before the literal: a prefixed signature (the older
                        // "Signature, Message" layout). It is counted as a
                        // signature but not verified here.
                        if (!st.literalSeen) continue
                        if (st.open.size <= base) throw st.malformed("signature without a matching one-pass signature")
                        val ops = st.open.removeAt(st.open.size - 1)
                        if (ops === st.verifier) st.verifierStatus = check(ops, sig, st)
                    }
                }
                is org.bouncycastle.bcpg.Packet -> {
                    // Unknown or experimental packet types reach here raw.
                    if (obj.packetTag < 40) throw st.malformed("unknown critical packet type ${obj.packetTag}")
                }
                else -> throw st.malformed("unexpected ${obj.javaClass.simpleName} in the message content")
            }
            obj = factory.nextObject()
        }
        if (!st.literalSeen) throw noLiteral()
        if (st.open.size != base) throw st.malformed("one-pass signature without its signature")
    }

    private fun onePass(ops: PGPOnePassSignature, st: State) {
        st.hasSignature = true
        if (st.firstOnePassKeyID == null) st.firstOnePassKeyID = ops.keyID
        if (st.signatureKeyIDRaw == null) st.signatureKeyIDRaw = ops.keyID
        st.open.add(ops)
        // 3.0.0 (5d-4): with several signers, verify the first one-pass
        // packet whose key is held.
        if (st.verifier == null && st.keys != null) {
            // A v6 one-pass packet names the key by fingerprint: look it up by
            // that, so another key with the same 64-bit ID is never chosen.
            val opsFp = if (ops.version == 6) runCatching { ops.keyIdentifier.fingerprint }.getOrNull() else null
            val signerPubKey = st.keys.firstNotNullOfOrNull { r ->
                if (opsFp != null) r.getPublicKey(opsFp) else r.getPublicKey(ops.keyID)
            } ?: return
            ops.init(org.bouncycastle.openpgp.operator.bc.BcPGPContentVerifierBuilderProvider(), signerPubKey)
            st.verifier = ops
            if (signerPubKey.version == 5) {
                st.v5Verifier = LibrePgpV5Sig.Verifier(
                    signerPubKey, ops.keyAlgorithm, ops.hashAlgorithm,
                    ops.signatureType == PGPSignature.CANONICAL_TEXT_DOCUMENT
                )
            }
            st.verifierKey = signerPubKey
            st.signerKeyID = String.format("%016X", ops.keyID)
        }
    }

    /**
     * The one-pass packet is not signed, so everything it states must match
     * the signature that closes it: the key, the signature type (which picks
     * the text canonicalization), the hash and public-key algorithms, and the
     * version. Item 11 (Finding C): a passing check is then graded against the
     * signer key's revocation, expiry and flags and the signature's own policy.
     */
    private fun check(ops: PGPOnePassSignature, sig: PGPSignature, st: State): SignerStatus {
        val v6 = ops.version == 6
        val bound = sig.keyID == ops.keyID &&
            sig.signatureType == ops.signatureType &&
            sig.hashAlgorithm == ops.hashAlgorithm &&
            sig.keyAlgorithm == ops.keyAlgorithm &&
            v6 == (sig.version == 6) &&
            (!v6 || sig.hasKeyIdentifier(ops.keyIdentifier))
        val v5 = st.v5Verifier
        val valid = bound && try {
            if (v5 != null && LibrePgpV5Sig.isV5Document(sig)) {
                v5.verify(sig, st.literalExtra ?: LibrePgpV5Sig.DETACHED_EXTRA)
            } else {
                ops.verify(sig)
            }
        } catch (e: PGPException) { false }
        if (!valid) return SignerStatus.INVALID
        // Graded and identified by the exact key that verified, by fingerprint.
        val key = st.verifierKey ?: return SignerStatus.INVALID
        val rings = st.keys ?: emptyList()
        val status = SignerEvaluator.evaluate(sig, key, rings)
        // Only a certificate that validly carries the key names the signer.
        val validRing = SignerEvaluator.signerRing(key, rings)
        val ring = validRing ?: rings.firstOrNull { it.getPublicKey(key.fingerprint) != null }
        st.signingKeyFingerprint = org.bouncycastle.util.encoders.Hex.toHexString(key.fingerprint).uppercase()
        st.signerPrimaryFingerprint = validRing?.let {
            org.bouncycastle.util.encoders.Hex.toHexString(it.publicKey.fingerprint).uppercase()
        }
        if (status == SignerStatus.VERIFIED) {
            st.signerWeakKey = KeyPolicy.weakLabel(key, ring?.publicKey)
        }
        return status
    }
}
