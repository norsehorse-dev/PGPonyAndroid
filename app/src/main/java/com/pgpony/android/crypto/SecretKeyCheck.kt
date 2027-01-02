// SecretKeyCheck.kt
// PGPony Android: two questions about a secret key that its packets alone do
// not answer.
//
//   * isFullyPassphraseProtected: is EVERY secret key packet that carries
//     real material (the primary and every subkey, composite and algo-35
//     subkeys included) protected by a passphrase? A GNU "no private key" or
//     "divert to card" stub has no material and does not count either way. A
//     key with an offline primary stub and unprotected subkeys is NOT
//     protected, although its primary packet says it is.
//
//   * checkSecretForPublic: does a secret-key block really hold the secret of
//     a certificate already stored? Copying the public key packet into a
//     secret-key packet with junk "encrypted" material is easy, so matching
//     public parts are necessary but prove nothing. The secret has to unlock
//     (unprotected, or with the passphrase given) and then make a signature
//     the stored public key verifies (or, for an encryption-only key, decrypt
//     a message encrypted to it). Only then may the stored contact become a
//     key pair.

package com.pgpony.android.crypto

import com.pgpony.android.crypto.pqc.CompositeKeyFacade
import com.pgpony.android.crypto.pqc.CompositeSigVerifier
import com.pgpony.android.crypto.pqc.CompositeSignSuite
import com.pgpony.android.crypto.pqc.CompositeSigner
import com.pgpony.android.crypto.pqc.LibrePGPV5Interop
import org.bouncycastle.bcpg.ArmoredInputStream
import org.bouncycastle.bcpg.HashAlgorithmTags
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags
import org.bouncycastle.openpgp.PGPEncryptedDataGenerator
import org.bouncycastle.openpgp.PGPEncryptedDataList
import org.bouncycastle.openpgp.PGPException
import org.bouncycastle.openpgp.PGPPrivateKey
import org.bouncycastle.openpgp.PGPPublicKey
import org.bouncycastle.openpgp.PGPPublicKeyEncryptedData
import org.bouncycastle.openpgp.PGPSecretKeyRing
import org.bouncycastle.openpgp.PGPSignature
import org.bouncycastle.openpgp.PGPSignatureGenerator
import org.bouncycastle.openpgp.bc.BcPGPObjectFactory
import org.bouncycastle.openpgp.operator.bc.BcPGPContentSignerBuilder
import org.bouncycastle.openpgp.operator.bc.BcPGPContentVerifierBuilderProvider
import org.bouncycastle.openpgp.operator.bc.BcPGPDataEncryptorBuilder
import org.bouncycastle.openpgp.operator.jcajce.JcaKeyFingerprintCalculator
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import java.security.SecureRandom

object SecretKeyCheck {

    private const val TAG_SECRET_KEY = 5
    private const val TAG_SECRET_SUBKEY = 7
    private const val S2K_GNU = 101

    /** How one secret key packet keeps its material. */
    enum class Protection {
        /** S2K usage 0: the material is in the clear. */
        UNPROTECTED,
        /** Encrypted under a passphrase (S2K usage 1 to 255, not a stub). */
        PROTECTED,
        /** A GNU extension stub: no material here (offline or on a card). */
        STUB
    }

    /** Outcome of [checkSecretForPublic]. Only [OK] proves the secret. */
    enum class SecretMatch {
        /** Every secret with material unlocked and at least one proved it matches. */
        OK,
        /** The secret is protected and no passphrase was given (its structure is fine). */
        NEEDS_PASSPHRASE,
        /** The passphrase given does not unlock the secret. */
        WRONG_PASSPHRASE,
        /** The block's primary is not the stored certificate's primary. */
        PUBLIC_MISMATCH,
        /** The block cannot be read as a secret key. */
        UNREADABLE,
        /** The secret unlocked but does not belong to the public key. */
        MATERIAL_MISMATCH,
        /** Every secret packet is a stub (or there is none): nothing to prove. */
        NO_SECRET,
        /** Nothing in the key could be put to the test with this app. */
        UNPROVEN
    }

    /**
     * The protection of the secret key packet ([tag] 5 or 7, [body] without
     * header), or null when the packet cannot be read (callers treat that as
     * not protected).
     */
    fun protectionOf(tag: Int, body: ByteArray): Protection? = runCatching {
        if (tag != TAG_SECRET_KEY && tag != TAG_SECRET_SUBKEY) return@runCatching null
        val pub = CertificateBindings.publicPart(tag, body) ?: return@runCatching null
        var i = pub.size
        if (i >= body.size) return@runCatching null
        val version = body[0].toInt() and 0xFF
        val usage = body[i++].toInt() and 0xFF
        when (usage) {
            0 -> Protection.UNPROTECTED
            253, 254, 255 -> {
                val s2kType = if (version == 4) {
                    i += 1 // symmetric algorithm
                    if (usage == 253) i += 1 // AEAD algorithm
                    body[i].toInt() and 0xFF
                } else {
                    i += 1 // count of the following fields
                    i += 1 // symmetric algorithm
                    if (usage == 253) i += 1 // AEAD algorithm
                    if (version == 6) i += 1 // S2K specifier length (v6 only)
                    body[i].toInt() and 0xFF
                }
                // 4.8.4: a GNU S2K is a stub only in modes 1001 and 1002. Mode 3
                // (gpg's 1003) holds a composite subkey's secret as gpg-agent's
                // S-expression, so the secret is here, under a passphrase or not.
                when {
                    s2kType != S2K_GNU -> Protection.PROTECTED
                    com.pgpony.android.crypto.pqc.GnuCompositeSecret.isGnuBody(body) ->
                        if (com.pgpony.android.crypto.pqc.GnuCompositeSecret.isProtectedBody(body)) Protection.PROTECTED
                        else Protection.UNPROTECTED
                    // 4.9.0 (item 20): the same for every other kind of key.
                    GnuAgentSecret.isAgentBody(body) ->
                        if (GnuAgentSecret.isProtectedBody(body)) Protection.PROTECTED else Protection.UNPROTECTED
                    else -> Protection.STUB
                }
            }
            else -> Protection.PROTECTED // a legacy cipher id (implicit S2K)
        }
    }.getOrNull()

    /**
     * True when every secret key packet in [raw] (binary or armored) that
     * carries material is protected by a passphrase. Stubs are skipped. A
     * packet that cannot be read counts as unprotected. A block with no
     * secret material at all (public only, or only stubs) is true: it holds
     * nothing to protect.
     */
    fun isFullyPassphraseProtected(raw: ByteArray): Boolean {
        val bytes = binary(raw) ?: return false
        for (p in CertificateBindings.packets(bytes)) {
            if (p.tag != TAG_SECRET_KEY && p.tag != TAG_SECRET_SUBKEY) continue
            when (protectionOf(p.tag, p.body)) {
                Protection.PROTECTED, Protection.STUB -> {}
                Protection.UNPROTECTED, null -> return false
            }
        }
        return true
    }

    /** 4.8.0 (item 3a): what [unlockTarget] checks a passphrase against. */
    private sealed interface UnlockTarget {
        class Composite(val bytes: ByteArray) : UnlockTarget
        class Classical(val key: org.bouncycastle.openpgp.PGPSecretKey) : UnlockTarget
    }

    /**
     * 4.8.0 (item 3a): the secret key a typed passphrase is checked against
     * before a private key export, or null when [raw] holds no passphrase
     * protected secret that can be checked here. A composite primary is
     * checked through CompositeKeyFacade; otherwise the first protected,
     * non-stub key Bouncy Castle can unlock, the primary first. A composite
     * signing subkey (algorithms 30 and 31) is skipped, since its classical
     * primary shares the passphrase, and a v4 ML-KEM subkey is left off the
     * same way.
     */
    private fun unlockTarget(raw: ByteArray): UnlockTarget? {
        val bytes = binary(raw) ?: return null
        val parsed = CertificateBindings.parse(bytes) ?: return null
        if (CompositeSignSuite.forAlgId(parsed.primary.algorithm) != null) {
            return if (CompositeKeyFacade.isProtected(bytes)) UnlockTarget.Composite(bytes) else null
        }
        var base = CertificateBindings.stubStrippedPrimary(bytes)
        if (CompositeKeyFacade.hasV4Algo35Subkey(base)) {
            base = CompositeKeyFacade.v4Algo35BaseBytes(base) ?: return null
        }
        val ring = runCatching {
            BcPqcCompat.secretRing(
                PGPSecretKeyRing(ByteArrayInputStream(LibrePGPV5Interop.toBcFormat(base)), JcaKeyFingerprintCalculator())
            )
        }.getOrNull() ?: return null
        for (key in ring.secretKeys) {
            if (key.isPrivateKeyEmpty) continue
            val s2k = key.s2K
            if (s2k != null && s2k.type == S2K_GNU && !GnuAgentSecret.isAgentKey(key)) continue
            if (key.s2KUsage.toInt() == 0) continue
            if (CompositeSignSuite.forAlgId(key.publicKey.algorithm) != null) continue
            return UnlockTarget.Classical(key)
        }
        return null
    }

    /**
     * 4.8.0 (item 3a): whether exporting [raw] has to ask for its passphrase:
     * it holds a protected secret that [passphraseUnlocks] can check. An
     * unprotected key, or one whose only secrets are stubs, does not.
     */
    fun exportNeedsPassphrase(raw: ByteArray): Boolean = unlockTarget(raw) != null

    /**
     * 4.8.0 (item 3a): does [passphrase] unlock [raw]? The secret is
     * unlocked, not just parsed, so a wrong passphrase is false. Throws
     * PGPCryptoError.ResourceLimitExceeded for an Argon2 S2K outside the
     * policy, which is not a wrong passphrase.
     */
    fun passphraseUnlocks(raw: ByteArray, passphrase: CharArray): Boolean =
        when (val target = unlockTarget(raw)) {
            null -> false
            is UnlockTarget.Composite -> try {
                // 4.8.6 RC2: with the primary offline, the subkey secrets are what opens.
                if (CompositeKeyFacade.hasSecretPrimary(target.bytes)) {
                    CompositeKeyFacade.parse(target.bytes, passphrase).compositeSecret != null
                } else {
                    CompositeKeyFacade.secretSubkeys(target.bytes, passphrase).let { subs ->
                        subs.isNotEmpty() && subs.all { it.secret != null }
                    }
                }
            } catch (e: PGPCryptoError.ResourceLimitExceeded) {
                throw e
            } catch (e: Exception) {
                false
            }
            is UnlockTarget.Classical -> try {
                SecretKeyUnlock.extract(target.key, passphrase) != null
            } catch (e: PGPCryptoError.ResourceLimitExceeded) {
                throw e
            } catch (e: PGPException) {
                false
            }
        }

    /** [isFullyPassphraseProtected] for a Bouncy Castle ring. */
    fun isFullyPassphraseProtected(ring: PGPSecretKeyRing): Boolean = isFullyPassphraseProtected(ring.encoded)

    /**
     * Does the secret-key block [secret] (binary or armored) hold the secret
     * of the certificate [storedPublic] (binary or armored)? See the header.
     * [passphrase] unlocks protected material; without it a protected key
     * yields [SecretMatch.NEEDS_PASSPHRASE] once its structure checks out.
     */
    fun checkSecretForPublic(secret: ByteArray, storedPublic: ByteArray, passphrase: CharArray? = null): SecretMatch {
        val sec = binary(secret) ?: return SecretMatch.UNREADABLE
        val pub = binary(storedPublic) ?: return SecretMatch.UNREADABLE
        val secParsed = CertificateBindings.parse(sec) ?: return SecretMatch.UNREADABLE
        val pubParsed = CertificateBindings.parse(pub) ?: return SecretMatch.UNREADABLE
        if (!secParsed.primary.fingerprint.contentEquals(pubParsed.primary.fingerprint)) return SecretMatch.PUBLIC_MISMATCH

        // Structure: every secret packet readable, and some real material.
        val protections = CertificateBindings.packets(sec)
            .filter { it.tag == TAG_SECRET_KEY || it.tag == TAG_SECRET_SUBKEY }
            .map { protectionOf(it.tag, it.body) ?: return SecretMatch.UNREADABLE }
        if (protections.none { it != Protection.STUB }) return SecretMatch.NO_SECRET
        if (passphrase == null && protections.any { it == Protection.PROTECTED }) return SecretMatch.NEEDS_PASSPHRASE

        return if (CompositeSignSuite.forAlgId(secParsed.primary.algorithm) != null) {
            checkComposite(sec, passphrase, keyFingerprints(pubParsed))
        } else {
            checkClassical(sec, passphrase, keyFingerprints(pubParsed))
        }
    }

    /** Fingerprints (hex uppercase) of the primary and every subkey of [p]. */
    private fun keyFingerprints(p: CertificateBindings.Parsed): Set<String> {
        val out = HashSet<String>()
        out.add(p.primary.fingerprintHex)
        for (c in p.components) {
            if (!CertificateBindings.isSubkeyTag(c.tag)) continue
            val part = CertificateBindings.publicPart(c.tag, c.body) ?: continue
            runCatching { CertificateBindings.KeyBody(part).fingerprintHex }.getOrNull()?.let { out.add(it) }
        }
        return out
    }

    private fun checkComposite(sec: ByteArray, passphrase: CharArray?, storedFps: Set<String>): SecretMatch {
        if (!CompositeKeyFacade.hasSecretPrimary(sec)) return checkCompositeSubkeys(sec, passphrase, storedFps)
        val info = try {
            CompositeKeyFacade.parse(sec, passphrase)
        } catch (e: PGPCryptoError.ResourceLimitExceeded) {
            return SecretMatch.UNREADABLE
        } catch (e: Exception) {
            return if (passphrase != null) SecretMatch.WRONG_PASSPHRASE else SecretMatch.UNREADABLE
        }
        val secretMaterial = info.compositeSecret
            ?: return if (passphrase == null) SecretMatch.NEEDS_PASSPHRASE else SecretMatch.WRONG_PASSPHRASE
        val digest = MessageDigest.getInstance("SHA-256").digest(challenge())
        val ok = runCatching {
            val sig = CompositeSigner.sign(info.suite, secretMaterial, digest)
            CompositeSigVerifier.verify(info.suite, info.compositePublic, sig, digest)
        }.getOrDefault(false)
        return if (ok) SecretMatch.OK else SecretMatch.MATERIAL_MISMATCH
    }

    /**
     * 4.8.6 RC2: a composite key whose primary is offline, so only its
     * subkeys carry secrets (sq's export of chosen subkeys). Each composite
     * ML-DSA signing subkey signs a challenge that its public key verifies,
     * each ML-KEM subkey opens an encapsulation to its own public key. Every
     * one must pass, and at least one must be a key the stored certificate
     * carries, as for a classical key in [checkClassical].
     */
    private fun checkCompositeSubkeys(sec: ByteArray, passphrase: CharArray?, storedFps: Set<String>): SecretMatch {
        val subkeys = try {
            CompositeKeyFacade.secretSubkeys(sec, passphrase)
        } catch (e: PGPCryptoError.ResourceLimitExceeded) {
            return SecretMatch.UNREADABLE
        } catch (e: Exception) {
            return if (passphrase != null) SecretMatch.WRONG_PASSPHRASE else SecretMatch.UNREADABLE
        }
        if (subkeys.isEmpty()) return SecretMatch.UNPROVEN
        if (subkeys.any { it.secret == null }) {
            return if (passphrase == null) SecretMatch.NEEDS_PASSPHRASE else SecretMatch.WRONG_PASSPHRASE
        }
        var proven = 0
        for (sub in subkeys) {
            if (!runCatching { compositeSubkeyHoldsItsSecret(sub) }.getOrDefault(false)) return SecretMatch.MATERIAL_MISMATCH
            if (sub.fingerprintHex.uppercase() in storedFps) proven++
        }
        return if (proven > 0) SecretMatch.OK else SecretMatch.UNPROVEN
    }

    private fun compositeSubkeyHoldsItsSecret(sub: CompositeKeyFacade.SecretSubkey): Boolean {
        val secret = sub.secret ?: return false
        CompositeSignSuite.forAlgId(sub.algId)?.let { suite ->
            val digest = MessageDigest.getInstance("SHA-256").digest(challenge())
            val sig = CompositeSigner.sign(suite, secret, digest)
            return CompositeSigVerifier.verify(suite, sub.publicMaterial, sig, digest)
        }
        val kem = com.pgpony.android.crypto.pqc.CompositeSuite.ietfFor(sub.algId) ?: return false
        val (eccPub, mlkemPub) = com.pgpony.android.crypto.pqc.CompositeKem.splitPublic(sub.publicMaterial, kem)
        val enc = com.pgpony.android.crypto.pqc.CompositeKem.encapsulate(eccPub, mlkemPub, suite = kem)
        val kek = com.pgpony.android.crypto.pqc.CompositeKem.decapsulate(
            ephemeralX25519 = enc.ephemeralX25519,
            mlkemCiphertext = enc.mlkemCiphertext,
            recipientX25519Sec = secret.copyOfRange(0, kem.curve.keyLen),
            recipientMlkemSec = org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters(
                kem.mlkem.params, secret.copyOfRange(kem.curve.keyLen, secret.size)
            ),
            recipientX25519Pub = eccPub,
            suite = kem
        )
        return kek.contentEquals(enc.kek)
    }

    /**
     * Every secret with material must unlock, none may fail its test, and at
     * least one key that the stored certificate itself carries ([storedFps])
     * must pass it. A key the stored certificate does not carry (a subkey
     * added since, or one grafted next to an offline primary stub) proves
     * nothing about the stored contact.
     */
    private fun checkClassical(sec: ByteArray, passphrase: CharArray?, storedFps: Set<String>): SecretMatch {
        var bytes = CertificateBindings.stubStrippedPrimary(sec)
        if (CompositeKeyFacade.hasV4Algo35Subkey(bytes)) {
            bytes = CompositeKeyFacade.v4Algo35BaseBytes(bytes) ?: return SecretMatch.UNREADABLE
        }
        val ring = runCatching {
            BcPqcCompat.secretRing(
                PGPSecretKeyRing(ByteArrayInputStream(LibrePGPV5Interop.toBcFormat(bytes)), JcaKeyFingerprintCalculator())
            )
        }.getOrNull() ?: return SecretMatch.UNREADABLE
        var proven = 0
        for (key in ring.secretKeys) {
            if (key.isPrivateKeyEmpty) continue
            val s2k = key.s2K
            if (s2k != null && s2k.type == S2K_GNU && !GnuAgentSecret.isAgentKey(key)) continue
            val protected = key.s2KUsage.toInt() != 0
            val priv = try {
                SecretKeyUnlock.extract(key, if (protected) passphrase else null)
            } catch (e: PGPCryptoError.ResourceLimitExceeded) {
                return SecretMatch.UNREADABLE
            } catch (e: PGPException) {
                return if (protected) SecretMatch.WRONG_PASSPHRASE else SecretMatch.UNREADABLE
            } catch (e: Exception) {
                return SecretMatch.UNREADABLE
            } ?: return SecretMatch.UNREADABLE
            when (prove(key.publicKey, priv)) {
                true -> if (fpHex(key.publicKey) in storedFps) proven++
                false -> return SecretMatch.MATERIAL_MISMATCH
                null -> {}
            }
        }
        return if (proven > 0) SecretMatch.OK else SecretMatch.UNPROVEN
    }

    private val SIGNING = setOf(
        PublicKeyAlgorithmTags.RSA_GENERAL, PublicKeyAlgorithmTags.RSA_SIGN, PublicKeyAlgorithmTags.DSA,
        PublicKeyAlgorithmTags.ECDSA, PublicKeyAlgorithmTags.EDDSA_LEGACY,
        PublicKeyAlgorithmTags.Ed25519, PublicKeyAlgorithmTags.Ed448
    )
    private val ENCRYPTING = setOf(
        PublicKeyAlgorithmTags.RSA_ENCRYPT, PublicKeyAlgorithmTags.ELGAMAL_ENCRYPT, PublicKeyAlgorithmTags.ECDH,
        PublicKeyAlgorithmTags.X25519, PublicKeyAlgorithmTags.X448
    )

    /**
     * True when [priv] demonstrably belongs to [pub], false when it
     * demonstrably does not, null when this algorithm cannot be put to the
     * test here (or the test could not be set up).
     */
    private fun prove(pub: PGPPublicKey, priv: PGPPrivateKey): Boolean? {
        val data = challenge()
        if (pub.algorithm in SIGNING) {
            if (pub.version == 5) {
                // 4.7.3: Bouncy Castle writes a v5 signature with a 4-octet trailer
                // length but verifies with 8, so it never accepts its own v5
                // signature. For a v5 key, sign and verify the challenge directly.
                return runCatching {
                    val signer = BcPGPContentSignerBuilder(pub.algorithm, HashAlgorithmTags.SHA512)
                        .build(PGPSignature.BINARY_DOCUMENT, priv)
                    signer.outputStream.write(data)
                    val verifier = BcPGPContentVerifierBuilderProvider().get(pub.algorithm, HashAlgorithmTags.SHA512).build(pub)
                    verifier.outputStream.write(data)
                    verifier.verify(signer.signature)
                }.getOrDefault(false)
            }
            val sig = try {
                val gen = PGPSignatureGenerator(BcPGPContentSignerBuilder(pub.algorithm, HashAlgorithmTags.SHA256), pub)
                gen.init(PGPSignature.BINARY_DOCUMENT, priv)
                gen.update(data)
                gen.generate()
            } catch (e: Exception) {
                // A private key that cannot even sign is not this key's secret.
                return false
            }
            return runCatching {
                sig.init(BcPGPContentVerifierBuilderProvider(), pub)
                sig.update(data)
                sig.verify()
            }.getOrDefault(false)
        }
        if (pub.algorithm in ENCRYPTING) {
            val encrypted = try {
                val gen = PGPEncryptedDataGenerator(
                    BcPGPDataEncryptorBuilder(SymmetricKeyAlgorithmTags.AES_256)
                        .setWithIntegrityPacket(true).setSecureRandom(SecureRandom())
                )
                gen.addMethod(GnuPgX448.encryptionMethod(pub))
                val out = ByteArrayOutputStream()
                gen.open(out, data.size.toLong()).use { it.write(data) }
                out.toByteArray()
            } catch (e: Exception) {
                return null
            }
            return runCatching {
                val list = BcPGPObjectFactory(encrypted).nextObject() as PGPEncryptedDataList
                val pked = list[0] as PGPPublicKeyEncryptedData
                val back = pked.getDataStream(GnuPgX448.DecryptorFactory(priv)).use { it.readBytes() }
                back.contentEquals(data) && pked.verify()
            }.getOrDefault(false)
        }
        return null
    }

    private fun fpHex(key: PGPPublicKey): String =
        org.bouncycastle.util.encoders.Hex.toHexString(key.fingerprint).uppercase()

    private fun challenge(): ByteArray = ByteArray(32).also { SecureRandom().nextBytes(it) }

    /** [raw] as binary packets: armored input is de-armored, binary returned as is. */
    private fun binary(raw: ByteArray): ByteArray? {
        val head = String(raw.copyOf(minOf(raw.size, 64)), Charsets.US_ASCII)
        if (!head.trimStart().startsWith("-----BEGIN PGP")) return raw
        return runCatching {
            ArmoredInputStream(ByteArrayInputStream(raw)).use { it.readBytes() }
        }.getOrNull()
    }
}
