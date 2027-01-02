// KeyAlgorithmLabel.kt
// PGPony Android 4.8.0 (#88): an algorithm label read from the public key
// itself, for keys KeyAlgorithm does not model.
//
// The signer and certifier lookup cards showed KeyAlgorithm.displayName, so a
// DSA primary with an ElGamal subkey (common on older gpg keys) read
// "Unknown". The algorithm id and the key size (or curve) are always in the
// packet, so the card now shows those ("DSA 1024 + ElGamal 4096"). Unknown is
// left for a key whose algorithm id this file does not know either.
// KeyAlgorithm.UNKNOWN stays the fallback everywhere else.
//
// RC5 follow-up (#88): RC4 used this on the lookup cards only, so the same
// key read Unknown on the Keyring, in Key Details and in the import preview
// once it was imported, since those show the stored KeyAlgorithm. [badge] and
// [full] label a stored key from its armored public key when KeyAlgorithm is
// UNKNOWN, cached by fingerprint so a list parses each such key once.
//
// 4.8.5 RC2 (item 10): a stored KeyAlgorithm that names an encryption subkey
// (the ML-KEM composites, X25519 v6, X448 v6) left the primary out of the
// Algorithm row and the badge, so an Ed25519 or RSA key with an ML-KEM-768
// subkey read only "ML-KEM-768+X25519 (v4)". [full] and [badge] now put the
// primary first ("Ed25519 + ML-KEM-768 v4"), read from the stored key and
// cached by fingerprint. The ML-DSA labels name the primary and are unchanged.

package com.pgpony.android.crypto

import org.bouncycastle.bcpg.BCPGInputStream
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags
import org.bouncycastle.bcpg.PublicKeyPacket
import org.bouncycastle.bcpg.PublicSubkeyPacket
import org.bouncycastle.bcpg.SecretKeyPacket
import org.bouncycastle.bcpg.SecretSubkeyPacket
import org.bouncycastle.openpgp.PGPPublicKey
import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.PGPSecretKeyRing
import org.bouncycastle.openpgp.PGPUtil
import org.bouncycastle.openpgp.bc.BcPGPObjectFactory
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator
import java.util.concurrent.ConcurrentHashMap

object KeyAlgorithmLabel {

    /**
     * "RSA 3072", "DSA 1024", "ElGamal 4096", "ECDSA NIST P-256", "Ed25519",
     * "X25519" and so on for one key packet, or null when its algorithm id is
     * not one this function knows.
     */
    fun of(key: PGPPublicKey): String? {
        val bits = key.bitStrength.takeIf { it > 0 }
        fun sized(name: String) = if (bits != null) "$name $bits" else name
        val curve = EcCurveOid.label(key)
        return when (key.algorithm) {
            PublicKeyAlgorithmTags.RSA_GENERAL,
            PublicKeyAlgorithmTags.RSA_ENCRYPT,
            PublicKeyAlgorithmTags.RSA_SIGN -> sized("RSA")
            PublicKeyAlgorithmTags.DSA -> sized("DSA")
            PublicKeyAlgorithmTags.ELGAMAL_ENCRYPT,
            PublicKeyAlgorithmTags.ELGAMAL_GENERAL -> sized("ElGamal")
            PublicKeyAlgorithmTags.ECDSA -> if (curve != null) "ECDSA $curve" else "ECDSA"
            // Same wording as the Subkeys list on Key Details.
            PublicKeyAlgorithmTags.ECDH -> when (curve) {
                "Curve25519", "X25519" -> "X25519"
                null -> "ECDH"
                else -> "ECDH $curve"
            }
            PublicKeyAlgorithmTags.EDDSA_LEGACY -> curve ?: "EdDSA"
            PublicKeyAlgorithmTags.Ed25519 -> "Ed25519"
            PublicKeyAlgorithmTags.Ed448 -> "Ed448"
            PublicKeyAlgorithmTags.X25519 -> "X25519"
            PublicKeyAlgorithmTags.X448 -> "X448"
            // Composites and the rest: whatever KeyAlgorithm knows by id.
            else -> KeyAlgorithm.from(key.algorithm, key.version)
                ?.takeIf { it != KeyAlgorithm.UNKNOWN }?.displayName
        }
    }

    /**
     * The line the signer and certifier lookup cards show. A key KeyAlgorithm
     * models keeps its usual name ([algorithm] from the import preview); any
     * other is labelled from [ring]: the primary, then the first usable
     * encryption subkey when it differs ("DSA 1024 + ElGamal 4096"). Unknown
     * only when the primary's algorithm id is unknown too.
     */
    fun lookupCard(algorithm: KeyAlgorithm, ring: PGPPublicKeyRing?): String {
        if (algorithm != KeyAlgorithm.UNKNOWN) return algorithm.displayName
        val primary = ring?.publicKey ?: return KeyAlgorithm.UNKNOWN.displayName
        val primaryLabel = of(primary) ?: return KeyAlgorithm.UNKNOWN.displayName
        val encryption = ring.publicKeys.asSequence()
            .filter { !BcPqcCompat.isMasterKey(it) && BcPqcCompat.isEncryptionKey(it) && !it.hasRevocation() }
            .mapNotNull { of(it) }
            .firstOrNull()
        return if (encryption != null && encryption != primaryLabel) "$primaryLabel + $encryption" else primaryLabel
    }

    /**
     * The short label for a stored key's badge: [algorithm]'s shortName, or
     * the primary's own label ("DSA 1024") when KeyAlgorithm does not model it.
     */
    fun badge(algorithm: KeyAlgorithm, fingerprint: String, armoredPublicKey: String?): String = when {
        readFromKey(algorithm, fingerprint) -> stored(fingerprint, armoredPublicKey)?.first ?: algorithm.shortName
        algorithm in NAMES_ENCRYPTION_SUBKEY ->
            primaryLabels(fingerprint, armoredPublicKey)?.let { "${it.first} + ${algorithm.shortName}" } ?: algorithm.shortName
        else -> algorithm.shortName
    }

    /**
     * 4.8.5 RC2 (item 10): the KeyAlgorithm values whose label names an
     * encryption subkey, not the primary. Every other value names the primary
     * (RSA, Ed25519+Cv25519, the v6 signing primaries, ECDSA, the ML-DSA
     * composites) or is UNKNOWN, which is labelled from the key anyway.
     * KeyAlgorithmLabelTest checks every KeyAlgorithm value is sorted one way
     * or the other, so a new value can't miss this.
     */
    internal val NAMES_ENCRYPTION_SUBKEY: Set<KeyAlgorithm> = setOf(
        KeyAlgorithm.V6_X25519,
        KeyAlgorithm.V6_X448,
        KeyAlgorithm.MLKEM768_X25519_V6,
        KeyAlgorithm.MLKEM768_X25519_V4,
        KeyAlgorithm.MLKEM768_X25519_LIBREPGP,
        KeyAlgorithm.MLKEM1024_X448_V6,
        KeyAlgorithm.MLKEM1024_X448_LIBREPGP,
        KeyAlgorithm.MLKEM1024_BP384_LIBREPGP,
        KeyAlgorithm.MLKEM768_BP256_LIBREPGP,
        KeyAlgorithm.MLKEM1024_P521_LIBREPGP,
        KeyAlgorithm.MLKEM1024_BP512_LIBREPGP,
    )

    /**
     * 4.8.3: KeyAlgorithm maps legacy EdDSA (algorithm 22) to Ed25519+Cv25519
     * whatever the curve, so a LibrePGP v5 key with an Ed448 primary (GnuPG
     * 2.5) read "Ed25519+Cv25519". A v5 fingerprint is 64 hex digits, a v4 one
     * 40, so a stored Ed25519+Cv25519 key with a 64-digit fingerprint is
     * labelled from the key itself, like a key KeyAlgorithm does not model.
     */
    private fun readFromKey(algorithm: KeyAlgorithm, fingerprint: String): Boolean =
        algorithm == KeyAlgorithm.UNKNOWN ||
            (algorithm == KeyAlgorithm.ED25519_CV25519 && fingerprint.count { !it.isWhitespace() } == 64)

    /**
     * The full label for a stored key (Key Details): [algorithm]'s displayName,
     * or "DSA 1024 + ElGamal 4096" when KeyAlgorithm does not model it.
     */
    fun full(algorithm: KeyAlgorithm, fingerprint: String, armoredPublicKey: String?): String = when {
        readFromKey(algorithm, fingerprint) -> stored(fingerprint, armoredPublicKey)?.second ?: algorithm.displayName
        algorithm in NAMES_ENCRYPTION_SUBKEY ->
            primaryLabels(fingerprint, armoredPublicKey)?.let { "${it.second} + ${algorithm.displayName}" } ?: algorithm.displayName
        else -> algorithm.displayName
    }

    /** One subkey or primary packet: KeyAlgorithm's name when it knows the id, else [of]. */
    fun packet(key: PGPPublicKey, algorithm: KeyAlgorithm, short: Boolean): String =
        if (algorithm != KeyAlgorithm.UNKNOWN) (if (short) algorithm.shortName else algorithm.displayName)
        else of(key) ?: (if (short) algorithm.shortName else algorithm.displayName)

    private val storedLabels = ConcurrentHashMap<String, Pair<String, String>>()

    private fun stored(fingerprint: String, armoredPublicKey: String?): Pair<String, String>? {
        val key = fingerprint.lowercase()
        storedLabels[key]?.let { return it }
        val ring = armoredPublicKey?.let { ringOf(it) } ?: return null
        val primary = of(ring.publicKey) ?: return null
        val labels = primary to lookupCard(KeyAlgorithm.UNKNOWN, ring)
        storedLabels[key] = labels
        return labels
    }

    private val primaryLabelCache = ConcurrentHashMap<String, Pair<String, String>>()

    /**
     * 4.8.5 RC2 (item 10): the primary's short and full label ("Ed25519",
     * "RSA 4096"; an ECDSA primary is "brainpoolP384r1" short and "ECDSA
     * brainpoolP384r1" full), cached by fingerprint. Read from the first key
     * packet when the ring does not parse, since a subkey Bouncy Castle can't
     * read must not hide the primary.
     */
    private fun primaryLabels(fingerprint: String, armoredPublicKey: String?): Pair<String, String>? {
        val cacheKey = fingerprint.lowercase()
        primaryLabelCache[cacheKey]?.let { return it }
        val armored = armoredPublicKey ?: return null
        val primary = ringOf(armored)?.publicKey ?: primaryPacketOf(armored) ?: return null
        val full = of(primary) ?: return null
        val labels = full.removePrefix("ECDSA ") to full
        primaryLabelCache[cacheKey] = labels
        return labels
    }

    /** The primary key packet in [armored], public or secret (as its public half), or null. */
    internal fun primaryPacketOf(armored: String): PGPPublicKey? = runCatching {
        val input = BCPGInputStream(PGPUtil.getDecoderStream(armored.byteInputStream()))
        var found: PGPPublicKey? = null
        while (found == null) {
            when (val packet = input.readPacket() ?: break) {
                is PublicSubkeyPacket, is SecretSubkeyPacket -> break
                is PublicKeyPacket -> found = PGPPublicKey(packet, BcKeyFingerprintCalculator())
                is SecretKeyPacket -> found = PGPPublicKey(packet.publicKeyPacket, BcKeyFingerprintCalculator())
                else -> Unit
            }
        }
        found
    }.getOrNull()

    /** The first key ring in [armored], public or secret (as its public half), or null. */
    internal fun ringOf(armored: String): PGPPublicKeyRing? = runCatching {
        val factory = BcPGPObjectFactory(PGPUtil.getDecoderStream(armored.byteInputStream()))
        var found: PGPPublicKeyRing? = null
        while (found == null) {
            when (val obj = factory.nextObject() ?: break) {
                is PGPPublicKeyRing -> found = BcPqcCompat.publicRing(obj)
                is PGPSecretKeyRing -> found = BcPqcCompat.publicRing(PGPPublicKeyRing(obj.publicKeys.asSequence().toList()))
            }
        }
        found
    }.getOrNull()
}
