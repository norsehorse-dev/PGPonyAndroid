// ExistingSubkey.kt
// PGPony Android 4.9.0 (item 8): bind a key you already have as a subkey of
// another primary, as gpg's addkey does with "Existing key".
//
// The borrowed key is a primary or a subkey of one of your key pairs. It keeps
// its key material and creation time, so its fingerprint and key ID stay the
// same and a message or signature made for it before still matches. What is
// new is the binding: a 0x18 by the target's primary, with key flags from the
// use picked, and for a signing subkey a 0x19 back-signature made by the
// borrowed key. The source key is only read.
//
// Rules:
//   * v4 goes into v4 and v6 into v6. A fingerprint covers the key's version,
//     so a v4 key cannot become a v6 subkey without becoming another key.
//   * Both secrets have to be on the phone: the target's primary signs, and a
//     subkey whose secret is only on a card would be a stub here.
//   * The borrowed key is a classical one. An ML-DSA primary takes the same
//     classical subkeys Add subkey offers on it (Ed25519, X25519, RSA), since
//     those are the ones its protection covers (CompositeKeyFacade.reprotect).
//   * Revoked, expired and weak keys are not offered.
//
// The subkey's secret is stored in the target with the target's passphrase.
// v6 protection is bound to the packet type and the public key octets, so the
// secret is always unlocked and protected again, never copied as it is.

package com.pgpony.android.crypto

import com.pgpony.android.crypto.pqc.CompositeKeyFacade
import com.pgpony.android.crypto.pqc.CompositePrimaryKeyGen
import org.bouncycastle.bcpg.AEADAlgorithmTags
import org.bouncycastle.bcpg.HashAlgorithmTags
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags
import org.bouncycastle.bcpg.PublicSubkeyPacket
import org.bouncycastle.bcpg.S2K
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags
import org.bouncycastle.bcpg.sig.KeyFlags
import org.bouncycastle.openpgp.PGPException
import org.bouncycastle.openpgp.PGPPrivateKey
import org.bouncycastle.openpgp.PGPPublicKey
import org.bouncycastle.openpgp.PGPSecretKey
import org.bouncycastle.openpgp.PGPSecretKeyRing
import org.bouncycastle.openpgp.PGPSignature
import org.bouncycastle.openpgp.PGPSignatureSubpacketGenerator
import org.bouncycastle.openpgp.operator.bc.BcAEADSecretKeyEncryptorBuilder
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator
import org.bouncycastle.openpgp.operator.bc.BcPGPContentSignerBuilder
import org.bouncycastle.openpgp.operator.bc.BcPGPDigestCalculatorProvider
import org.bouncycastle.util.encoders.Hex
import java.security.SecureRandom
import java.util.Date

object ExistingSubkey {

    /** The passphrase given for the borrowed key does not open it. */
    const val SOURCE_PASSPHRASE_MESSAGE = "Incorrect passphrase for the key you are adding"
    /** The borrowed key is protected and no passphrase was given for it. */
    const val SOURCE_PASSPHRASE_REQUIRED_MESSAGE = "The key you are adding needs its passphrase"
    /** The target already has this key. */
    const val ALREADY_HERE_MESSAGE = "This key already has that key"
    /** The borrowed key cannot be a subkey of this one. */
    const val NOT_USABLE_MESSAGE = "That key cannot be a subkey of this key"

    /** What a subkey is added to. */
    class Target(
        val version: Int,
        /** The primary is an ML-DSA composite. */
        val composite: Boolean,
        /** Fingerprints (upper-case hex) of every key already on it. */
        val fingerprints: Set<String>
    )

    /** A key that can be borrowed, with the uses it can be bound for. */
    class Candidate(val key: PGPSecretKey, val isPrimary: Boolean, val uses: List<ClassicalSubkeyGen.Capability>) {
        val fingerprintHex: String = hex(key.publicKey.fingerprint)
    }

    private val SIGNERS = setOf(
        PublicKeyAlgorithmTags.ECDSA, PublicKeyAlgorithmTags.EDDSA_LEGACY,
        PublicKeyAlgorithmTags.Ed25519, PublicKeyAlgorithmTags.Ed448
    )
    private val ENCRYPTERS = setOf(
        PublicKeyAlgorithmTags.ECDH, PublicKeyAlgorithmTags.X25519, PublicKeyAlgorithmTags.X448
    )
    private val ON_COMPOSITE = setOf(
        PublicKeyAlgorithmTags.RSA_GENERAL, PublicKeyAlgorithmTags.Ed25519, PublicKeyAlgorithmTags.X25519
    )

    /** The uses a key of [algorithm] can be bound for; empty when it can't be borrowed. */
    fun usesOf(algorithm: Int): List<ClassicalSubkeyGen.Capability> = when (algorithm) {
        PublicKeyAlgorithmTags.RSA_GENERAL -> listOf(
            ClassicalSubkeyGen.Capability.SIGN, ClassicalSubkeyGen.Capability.ENCRYPT, ClassicalSubkeyGen.Capability.AUTHENTICATE
        )
        in SIGNERS -> listOf(ClassicalSubkeyGen.Capability.SIGN, ClassicalSubkeyGen.Capability.AUTHENTICATE)
        in ENCRYPTERS -> listOf(ClassicalSubkeyGen.Capability.ENCRYPT)
        else -> emptyList()
    }

    /** [pub] can be bound under [target], whatever its state in its own key. */
    fun fits(pub: PGPPublicKey, target: Target): Boolean =
        pub.version == target.version && (pub.version == 4 || pub.version == 6) &&
            usesOf(pub.algorithm).isNotEmpty() && !KeyPolicy.isWeak(pub) &&
            (!target.composite || pub.algorithm in ON_COMPOSITE) &&
            hex(pub.fingerprint) !in target.fingerprints

    /**
     * The keys of one of your key pairs that can be borrowed for [target].
     * [secret] is its stored secret octets, [classical] the ring Bouncy Castle
     * reads from them (null for an ML-DSA key pair, whose classical subkeys are
     * read through CompositeKeyFacade), [public] its stored certificate, which
     * says what is bound, revoked or expired.
     */
    fun candidates(
        secret: ByteArray,
        classical: PGPSecretKeyRing?,
        public: ByteArray,
        target: Target,
        nowMs: Long = System.currentTimeMillis()
    ): List<Candidate> {
        val report = CertificateBindings.analyze(public)?.takeIf { it.supported } ?: return emptyList()
        if (!report.isPrimaryUsable(nowMs)) return emptyList()
        return secretKeys(secret, classical).mapNotNull { key ->
            val pub = key.publicKey
            val fp = hex(pub.fingerprint)
            if (OfflineStub.isStub(key) || !fits(pub, target)) return@mapNotNull null
            val primary = report.isPrimary(fp)
            if (!primary) {
                val s = report.subkeyByFingerprint(fp) ?: return@mapNotNull null
                if (!s.bound || s.revoked || (s.expiresAtMs != null && nowMs >= s.expiresAtMs)) return@mapNotNull null
            }
            Candidate(key, primary, usesOf(pub.algorithm))
        }
    }

    /** Every classical secret key of a key pair. The carrier rings of an ML-DSA
     *  key start with a throwaway primary, which is left out. */
    private fun secretKeys(secret: ByteArray, classical: PGPSecretKeyRing?): List<PGPSecretKey> {
        if (classical != null) return classical.secretKeys.asSequence().toList()
        if (!CompositeKeyFacade.isCompositePrimary(secret)) return emptyList()
        return listOfNotNull(CompositeKeyFacade.classicalDecryptionRing(secret), CompositeKeyFacade.classicalAuthRing(secret))
            .flatMap { it.secretKeys.asSequence().drop(1).toList() }
            .distinctBy { hex(it.publicKey.fingerprint) }
    }

    /** The key [fingerprintHex] of a key pair, for [add]. */
    fun find(secret: ByteArray, classical: PGPSecretKeyRing?, fingerprintHex: String): PGPSecretKey? =
        secretKeys(secret, classical).firstOrNull { hex(it.publicKey.fingerprint).equals(fingerprintHex, ignoreCase = true) }

    /**
     * [target] with [source] bound under its primary for [use]. [passphrase]
     * opens the target's primary and protects the new subkey; [sourcePassphrase]
     * opens [source]. [expiresAtEpochSeconds] null means never.
     */
    fun add(
        target: PGPSecretKeyRing,
        source: PGPSecretKey,
        use: ClassicalSubkeyGen.Capability,
        passphrase: String?,
        sourcePassphrase: String?,
        expiresAtEpochSeconds: Long? = null
    ): PGPSecretKeyRing {
        val primarySec = target.secretKey
        OfflineStub.requireSecret(primarySec)
        val primaryPub = primarySec.publicKey
        requireFits(
            source, use,
            Target(primaryPub.version, false, target.publicKeys.asSequence().map { hex(it.fingerprint) }.toSet())
        )
        val primaryPriv = unlock(primarySec, passphrase, PGPCryptoError.PassphraseRequired(), PGPCryptoError.InvalidPassphrase())
        val (subPub, subPriv) = asSubkey(source, sourcePassphrase)

        val hashed = PGPSignatureSubpacketGenerator()
        hashed.setKeyFlags(false, flagsOf(use))
        hashed.setIssuerFingerprint(false, primaryPub)
        lifetime(subPub, expiresAtEpochSeconds)?.let { hashed.setKeyExpirationTime(false, it) }
        if (use == ClassicalSubkeyGen.Capability.SIGN) {
            hashed.setEmbeddedSignature(false, backSignature(primaryPub, subPub, subPriv))
        }
        val binding = PrimarySigner.software(primaryPub, primaryPriv).generator(PGPSignature.SUBKEY_BINDING).run {
            setHashedSubpackets(hashed.generate())
            generateCertification(primaryPub, subPub)
        }
        val bound = PGPPublicKey.addCertification(subPub, binding)
        val ring = PGPSecretKeyRing.insertSecretKey(target, protect(subPriv, bound, passphrase))
        return PGPSecretKeyRing(ring.encoded, BcKeyFingerprintCalculator())
    }

    /**
     * [add] for an ML-DSA [target] (raw secret octets). The new subkey comes
     * back unprotected, as from CompositePrimaryKeyGen.addClassicalSubkey; the
     * caller protects it with CompositeKeyFacade.reprotect.
     */
    fun addToComposite(
        target: ByteArray,
        source: PGPSecretKey,
        use: ClassicalSubkeyGen.Capability,
        passphrase: String?,
        sourcePassphrase: String?,
        expiresAtEpochSeconds: Long? = null
    ): ByteArray {
        if (!CompositeKeyFacade.hasSecretPrimary(target)) throw OfflinePrimaryException()
        val public = BcPqcCompat.certificateRing(CompositeKeyFacade.publicRingOf(target))
            ?: throw ClassicalSubkeyGen.SubkeyAddError(NOT_USABLE_MESSAGE)
        requireFits(
            source, use,
            Target(6, true, public.publicKeys.asSequence().map { hex(it.fingerprint) }.toSet())
        )
        val pass = passphrase?.takeIf { it.isNotEmpty() }?.toCharArray()
        if (pass == null && CompositeKeyFacade.isProtected(target)) throw PGPCryptoError.PassphraseRequired()
        val (subPub, subPriv) = asSubkey(source, sourcePassphrase)
        val back = if (use == ClassicalSubkeyGen.Capability.SIGN) {
            CertificateBindings.packets(backSignature(public.publicKey, subPub, subPriv).encoded).first().body
        } else null
        return try {
            CompositePrimaryKeyGen.addExistingSubkey(
                ring = target,
                pubBody = subPub.publicKeyPacket.encodedContents,
                secret = subPriv.privateKeyDataPacket.encoded,
                keyFlags = flagsOf(use),
                backSignature = back,
                expirationSeconds = lifetime(subPub, expiresAtEpochSeconds),
                passphrase = pass
            )
        } catch (e: PGPCryptoError) {
            throw e
        } catch (e: Exception) {
            // The one step that can fail here is opening the primary.
            throw if (pass != null) PGPCryptoError.InvalidPassphrase() else ClassicalSubkeyGen.SubkeyAddError(NOT_USABLE_MESSAGE, e)
        }
    }

    private fun requireFits(source: PGPSecretKey, use: ClassicalSubkeyGen.Capability, target: Target) {
        val pub = source.publicKey
        if (hex(pub.fingerprint) in target.fingerprints) throw ClassicalSubkeyGen.SubkeyAddError(ALREADY_HERE_MESSAGE)
        if (OfflineStub.isStub(source) || !fits(pub, target) || use !in usesOf(pub.algorithm)) {
            throw ClassicalSubkeyGen.SubkeyAddError(NOT_USABLE_MESSAGE)
        }
    }

    private fun flagsOf(use: ClassicalSubkeyGen.Capability): Int = when (use) {
        ClassicalSubkeyGen.Capability.SIGN -> KeyFlags.SIGN_DATA
        ClassicalSubkeyGen.Capability.ENCRYPT -> KeyFlags.ENCRYPT_COMMS or KeyFlags.ENCRYPT_STORAGE
        ClassicalSubkeyGen.Capability.AUTHENTICATE -> KeyFlags.AUTHENTICATION
    }

    /** Key Expiration Time counts from the key's creation, which for a borrowed key is in the past. */
    private fun lifetime(sub: PGPPublicKey, expiresAtEpochSeconds: Long?): Long? =
        expiresAtEpochSeconds?.let { (it - sub.creationTime.time / 1000L).coerceAtLeast(1L) }

    /** [source] unlocked, as a subkey packet (tag 14) with the same material, so the same fingerprint. */
    private fun asSubkey(source: PGPSecretKey, passphrase: String?): Pair<PGPPublicKey, PGPPrivateKey> {
        val from = source.publicKey
        val priv = unlock(
            source, passphrase,
            ClassicalSubkeyGen.SubkeyAddError(SOURCE_PASSPHRASE_REQUIRED_MESSAGE),
            ClassicalSubkeyGen.SubkeyAddError(SOURCE_PASSPHRASE_MESSAGE)
        )
        val packet = PublicSubkeyPacket(from.version, from.algorithm, from.creationTime, from.publicKeyPacket.key)
        val pub = PGPPublicKey(packet, BcKeyFingerprintCalculator())
        if (!pub.fingerprint.contentEquals(from.fingerprint)) throw ClassicalSubkeyGen.SubkeyAddError(NOT_USABLE_MESSAGE)
        return pub to PGPPrivateKey(pub.keyID, packet, priv.privateKeyDataPacket)
    }

    private fun unlock(key: PGPSecretKey, passphrase: String?, missing: Exception, wrong: Exception): PGPPrivateKey {
        val protected = key.s2KUsage.toInt() != 0
        if (protected && passphrase.isNullOrEmpty()) throw missing
        return try {
            SecretKeyUnlock.extract(key, (passphrase ?: "").toCharArray())
        } catch (e: PGPException) {
            throw if (protected) wrong else ClassicalSubkeyGen.SubkeyAddError(NOT_USABLE_MESSAGE, e)
        } ?: throw ClassicalSubkeyGen.SubkeyAddError(NOT_USABLE_MESSAGE)
    }

    /** The 0x19 the borrowed key makes over the primary and itself (RFC 9580 5.2.1). */
    private fun backSignature(primary: PGPPublicKey, sub: PGPPublicKey, priv: PGPPrivateKey): PGPSignature {
        val gen = PonySigGen(
            BcPGPContentSignerBuilder(sub.algorithm, EcCurveOid.signatureHash(sub, HashAlgorithmTags.SHA256)), sub
        )
        gen.init(PGPSignature.PRIMARYKEY_BINDING, priv)
        val hashed = PGPSignatureSubpacketGenerator()
        hashed.setSignatureCreationTime(false, Date())
        hashed.setIssuerFingerprint(false, sub)
        gen.setHashedSubpackets(hashed.generate())
        return gen.generateCertification(primary, sub)
    }

    /** The subkey protected as the target's other keys are: AES-256 with the
     *  iterated S2K on v4, AEAD with Argon2id on v6, or not at all when the
     *  target has no passphrase. */
    private fun protect(priv: PGPPrivateKey, bound: PGPPublicKey, passphrase: String?): PGPSecretKey {
        val pass = passphrase?.takeIf { it.isNotEmpty() }?.toCharArray()
        val checksum = BcPGPDigestCalculatorProvider().get(HashAlgorithmTags.SHA1)
        if (bound.version == 4) {
            val encryptor = pass?.let { S2kPolicy.v4EncryptorBuilder().setSecureRandom(SecureRandom()).build(it) }
            return PGPSecretKey(priv, bound, checksum, false, encryptor)
        }
        val plain = PGPSecretKey(priv, bound, checksum, false, null)
        if (pass == null) return plain
        val encryptor = BcAEADSecretKeyEncryptorBuilder(
            AEADAlgorithmTags.OCB, SymmetricKeyAlgorithmTags.AES_256, S2K.Argon2Params.memoryConstrainedParameters()
        ).setSecureRandom(SecureRandom()).build(pass, bound.publicKeyPacket)
        return PGPSecretKey.copyWithNewPassword(plain, null, encryptor)
    }

    private fun hex(b: ByteArray): String = Hex.toHexString(b).uppercase()
}
