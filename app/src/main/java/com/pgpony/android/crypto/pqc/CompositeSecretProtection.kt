// CompositeSecretProtection.kt
// PGPony Android, 4.4.0 RC4 (#26 for composite ML-DSA signing keys)
//
// Passphrase protection for the raw composite ML-DSA + EdDSA secret material of
// a composite PRIMARY key. Those keys are stored as raw OpenPGP octets because
// BouncyCastle rejects their algo-30/31 signatures, so the whole ring cannot be
// re-protected the way a classical or composite-subkey ring is (see
// PGPCryptoService.changePassphrase). This object protects/unlocks just the
// secret region of the composite primary's key packet.
//
// It does NOT hand-roll any cipher. To protect, the composite material is wrapped
// as a v6 SECRET SUBKEY under a throwaway classical v6 primary — a ring BC parses
// fine (the algo-30 key rides in an UnknownBCPGKey, exactly as CompositeSignSubkeyGen
// relies on) — and BC's own AEAD (OCB + Argon2id, RFC 9580 S2K usage 253) protects
// it via PGPSecretKey.copyWithNewPassword. The protected secret region is then
// spliced back into the real primary packet by the caller.
//
// Packet type: RFC 9580 section 5.5.3 puts the packet's own type octet in the
// HKDF info and the AEAD associated data, 0xC5 for a Secret-Key packet (tag 5)
// and 0xC7 for a Secret-Subkey packet (tag 7). The caller names the packet the
// secret goes into, and [protect] hands BC's encryptor a public key packet of
// that kind, whatever the wrapping above. Up to 4.8.6 RC2 a composite primary
// was protected with 0xC7, so no other reader could unlock it; [unlock] still
// opens those keys. The rest of the associated data is the composite key's own
// public body, identical on both sides.

package com.pgpony.android.crypto.pqc

import org.bouncycastle.bcpg.AEADAlgorithmTags
import org.bouncycastle.bcpg.BCPGInputStream
import org.bouncycastle.bcpg.PublicKeyPacket
import org.bouncycastle.bcpg.S2K
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags
import org.bouncycastle.openpgp.PGPSecretKey
import org.bouncycastle.openpgp.PGPSecretKeyRing
import org.bouncycastle.openpgp.operator.bc.BcAEADSecretKeyEncryptorBuilder
import org.bouncycastle.openpgp.operator.bc.BcPBESecretKeyDecryptorBuilder
import org.bouncycastle.openpgp.operator.bc.BcPGPDigestCalculatorProvider
import org.bouncycastle.openpgp.operator.jcajce.JcaKeyFingerprintCalculator
import java.io.ByteArrayInputStream
import java.util.Date
import java.security.SecureRandom

object CompositeSecretProtection {

    /** Secret-Key packet: the composite primary. */
    const val TAG_SECRET_KEY = 5

    /** Secret-Subkey packet. */
    const val TAG_SECRET_SUBKEY = 7

    private const val USAGE_NONE = 0
    private const val USAGE_AEAD = 253
    private const val USAGE_SHA1 = 254
    private const val USAGE_CHECKSUM = 255

    class ProtectedKeyException(message: String) : Exception(message)

    /**
     * True if [secretKeyPacketBody] (a tag-5/6/7/14 key packet BODY, i.e. the
     * bytes after the packet header) carries a passphrase-protected secret,
     * i.e. its s2k-usage octet is non-zero.
     */
    fun isProtected(secretKeyPacketBody: ByteArray): Boolean {
        val usageOffset = publicBodyLen(secretKeyPacketBody)
        if (usageOffset >= secretKeyPacketBody.size) return false
        return (secretKeyPacketBody[usageOffset].toInt() and 0xFF) != USAGE_NONE
    }

    /**
     * Protect [secretMaterial] (the raw composite secret, EdDSA secret || ML-DSA
     * seed) under [passphrase], returning the SECRET REGION to store in place of
     * the "usage 0 || plaintext" tail of the key packet it came from: the
     * s2k-usage octet, the v6 conditional params, and the AEAD ciphertext.
     *
     * [packetTag] is the packet the region goes into, [TAG_SECRET_KEY] for a
     * primary and [TAG_SECRET_SUBKEY] for a subkey. It has no default, since
     * the wrong one makes a key only PGPony can open.
     *
     * [compositePublicBody] is the composite key's public body
     * (version .. public material), used verbatim as the subkey's public part so
     * the AEAD associated data matches on [unlock].
     */
    fun protect(
        packetTag: Int,
        compositePublicBody: ByteArray,
        secretMaterial: ByteArray,
        passphrase: CharArray,
        random: SecureRandom = SecureRandom()
    ): ByteArray {
        require(passphrase.isNotEmpty()) { "protect requires a non-empty passphrase" }
        require(packetTag == TAG_SECRET_KEY || packetTag == TAG_SECRET_SUBKEY) { "not a secret key packet: tag $packetTag" }
        val compositeAlgo = compositePublicBody[1 + 4].toInt() and 0xFF

        // Throwaway v6 Ed25519 primary — only needed so BC will parse a ring that
        // carries the composite key as a subkey. Never stored.
        val impl = org.bouncycastle.openpgp.api.bc.BcOpenPGPImplementation()
        val gen = org.bouncycastle.openpgp.api.OpenPGPKeyGenerator(
            impl, PublicKeyPacket.VERSION_6, false, Date()
        )
        val throwaway = gen
            .withPrimaryKey(
                org.bouncycastle.openpgp.api.KeyPairGeneratorCallback { g -> g.generateEd25519KeyPair() }
            )
            .addUserId("composite-protect-temp")
            .build()
        val throwawayRing = throwaway.getPGPSecretKeyRing()

        // Composite key as an UNPROTECTED v6 secret subkey packet (tag 7):
        //   public body || s2k-usage 0 || secret material.
        val subSecBody = compositePublicBody + byteArrayOf(0) + secretMaterial
        val assembled = throwawayRing.encoded + packet(7, subSecBody)
        val ring = PGPSecretKeyRing(ByteArrayInputStream(assembled), JcaKeyFingerprintCalculator())
        // 4.8.2: the subkey, never the throwaway primary. The primary is
        // Ed25519 (27), so for an Ed25519 subkey a match on the algorithm
        // alone picked the primary and protected its secret in place of the
        // subkey's, losing the subkey's secret.
        val compositeSub = ring.secretKeys.asSequence()
            .firstOrNull { !com.pgpony.android.crypto.BcPqcCompat.isMasterKey(it) && it.publicKey.algorithm == compositeAlgo }
            ?: throw ProtectedKeyException("BouncyCastle did not retain the composite subkey for protection")

        // BC's own AEAD + Argon2id protection (RFC 9580 usage 253), the same path
        // changePassphrase and CompositeKeyGen use for v6 keys. The encryptor takes
        // the packet type from the public key packet it is given: Public-Key (6)
        // binds 0xC5, Public-Subkey (14) binds 0xC7.
        val boundPublicKey = if (packetTag == TAG_SECRET_KEY) {
            BCPGInputStream(ByteArrayInputStream(packet(6, compositePublicBody))).readPacket() as PublicKeyPacket
        } else {
            compositeSub.publicKey.publicKeyPacket
        }
        val encryptor = BcAEADSecretKeyEncryptorBuilder(
            AEADAlgorithmTags.OCB,
            SymmetricKeyAlgorithmTags.AES_256,
            S2K.Argon2Params.memoryConstrainedParameters()
        ).setSecureRandom(random)
            .build(passphrase, boundPublicKey)
        val protectedSub = PGPSecretKey.copyWithNewPassword(compositeSub, null, encryptor)

        // Return everything after the public body: usage octet, params, ciphertext.
        val body = packetBody(protectedSub.encoded)
        return body.copyOfRange(publicBodyLen(body), body.size)
    }

    /**
     * Recover the raw composite secret material ([expectedLen] octets) from a
     * composite primary's key packet BODY, decrypting with [passphrase] when the
     * key is protected. [passphrase] may be null for an unprotected key; a
     * protected key with no passphrase throws [ProtectedKeyException].
     */
    fun unlock(
        secretKeyPacketBody: ByteArray,
        passphrase: CharArray?,
        expectedLen: Int
    ): ByteArray {
        val body = secretKeyPacketBody
        var i = 1 + 4 + 1
        val matLen = readUInt32(body, i); i += 4
        val pubkeyContents = body.copyOfRange(0, i + matLen)
        i += matLen
        val usage = body[i++].toInt() and 0xFF

        return when (usage) {
            USAGE_NONE -> {
                val len = if (expectedLen < 0) mpiRunLength(body, i, -expectedLen) else expectedLen
                require(body.size - i >= len) { "composite secret material truncated" }
                body.copyOfRange(i, i + len)
            }

            USAGE_AEAD, USAGE_SHA1, USAGE_CHECKSUM -> {
                if (passphrase == null) {
                    throw ProtectedKeyException("composite secret key is passphrase-protected")
                }
                decryptProtected(usage, body, i, pubkeyContents, passphrase, expectedLen)
            }

            else -> throw ProtectedKeyException("unsupported S2K usage $usage")
        }
    }

    // -- protected-key decryption (mirrors CompositeSecretKeyMaterial) --

    private fun decryptProtected(
        s2kUsage: Int,
        body: ByteArray,
        offset: Int,
        pubkeyContents: ByteArray,
        passphrase: CharArray,
        expectedLen: Int
    ): ByteArray {
        var i = offset
        val condLen = body[i++].toInt() and 0xFF
        val condStart = i

        val symAlg = body[i++].toInt() and 0xFF
        val aeadAlg = if (s2kUsage == USAGE_AEAD) body[i++].toInt() and 0xFF else 0
        val s2kLen = body[i++].toInt() and 0xFF
        val s2kBytes = body.copyOfRange(i, i + s2kLen); i += s2kLen
        val ivLen = condLen - (i - condStart)
        val iv = body.copyOfRange(i, i + ivLen); i += ivLen
        val encData = body.copyOfRange(i, body.size)

        val decryptor = BcPBESecretKeyDecryptorBuilder(BcPGPDigestCalculatorProvider()).build(passphrase)
        val s2k = buildS2K(s2kBytes)
        // 4.6.0 (item 17.5): bound an Argon2 S2K before running the KDF, as the classical unlock sites do.
        com.pgpony.android.crypto.enforceArgon2Policy(s2k)
        val s2kKey = decryptor.makeKeyFromPassPhrase(symAlg, s2k)

        if (s2kUsage == USAGE_AEAD) {
            // item 12 (#36): BouncyCastle binds the OpenPGP packet tag into the
            // HKDF info and the OCB associated data. Up to 4.8.6 RC2 PGPony
            // protected even the composite PRIMARY as a subkey (tag 7), so keys
            // already on phones need tag 7; a primary protected since then, or
            // by another implementation, has the real tag 5. Try tag 7 first
            // (always correct for a subkey), then tag 5. A wrong tag fails
            // OCB's authenticated tag, never yields wrong plaintext, so the
            // fallback is safe.
            var lastError: Exception? = null
            for (aadTag in intArrayOf(TAG_SECRET_SUBKEY, TAG_SECRET_KEY)) {
                try {
                    return decryptor.recoverKeyData(
                        symAlg, aeadAlg, s2kKey, iv, aadTag, 6, encData, pubkeyContents
                    )
                } catch (e: Exception) {
                    lastError = e
                }
            }
            throw lastError ?: ProtectedKeyException("composite AEAD unlock failed")
        }
        val plain = decryptor.recoverKeyData(symAlg, s2kKey, iv, encData, 0, encData.size)
        val len = if (expectedLen < 0) mpiRunLength(plain, 0, -expectedLen) else expectedLen
        require(plain.size >= len) { "recovered composite secret material too short" }
        return plain.copyOfRange(0, len)
    }

    private fun buildS2K(b: ByteArray): S2K = when (val type = b[0].toInt() and 0xFF) {
        S2K.SIMPLE -> S2K.simpleS2K(b[1].toInt() and 0xFF)
        S2K.SALTED -> S2K.saltedS2K(b[1].toInt() and 0xFF, b.copyOfRange(2, 10))
        S2K.SALTED_AND_ITERATED -> S2K.saltedAndIteratedS2K(
            b[1].toInt() and 0xFF, b.copyOfRange(2, 10), b[10].toInt() and 0xFF
        )
        S2K.ARGON_2 -> S2K.argon2S2K(
            S2K.Argon2Params(
                b.copyOfRange(1, 17),
                b[17].toInt() and 0xFF,
                b[18].toInt() and 0xFF,
                b[19].toInt() and 0xFF
            )
        )
        else -> throw ProtectedKeyException("unsupported S2K type $type")
    }

    // -- packet / int helpers --

    /**
     * 4.6.0 (item 21): [expectedLen] for secret material that is [count]
     * OpenPGP MPIs rather than a fixed size (an RSA subkey's d, p, q, u).
     */
    fun mpis(count: Int): Int = -count

    /** Octets taken by [count] consecutive MPIs starting at [offset]. */
    private fun mpiRunLength(b: ByteArray, offset: Int, count: Int): Int {
        var i = offset
        repeat(count) {
            require(i + 2 <= b.size) { "secret MPI truncated" }
            val bits = ((b[i].toInt() and 0xFF) shl 8) or (b[i + 1].toInt() and 0xFF)
            i += 2 + (bits + 7) / 8
        }
        require(i <= b.size) { "secret MPI truncated" }
        return i - offset
    }

    /** Length of the public-key body prefix (version .. public material). */
    private fun publicBodyLen(keyPacketBody: ByteArray): Int {
        var q = 1 + 4 + 1
        val matLen = readUInt32(keyPacketBody, q); q += 4
        return q + matLen
    }

    private fun readUInt32(b: ByteArray, off: Int): Int =
        ((b[off].toInt() and 0xFF) shl 24) or ((b[off + 1].toInt() and 0xFF) shl 16) or
            ((b[off + 2].toInt() and 0xFF) shl 8) or (b[off + 3].toInt() and 0xFF)

    private fun uint32(v: Int): ByteArray =
        byteArrayOf((v ushr 24).toByte(), (v ushr 16).toByte(), (v ushr 8).toByte(), v.toByte())

    private fun packet(tag: Int, body: ByteArray): ByteArray {
        val hdr = when {
            body.size < 192 -> byteArrayOf((0xC0 or tag).toByte(), body.size.toByte())
            body.size < 8384 -> {
                val l = body.size - 192
                byteArrayOf((0xC0 or tag).toByte(), (0xC0 or (l shr 8)).toByte(), (l and 0xFF).toByte())
            }
            else -> byteArrayOf((0xC0 or tag).toByte(), 0xFF.toByte()) + uint32(body.size)
        }
        return hdr + body
    }

    /** The body of the first packet in [encoded] (new/old format header). */
    private fun packetBody(encoded: ByteArray): ByteArray {
        var i = 1
        val c = encoded[0].toInt() and 0xFF
        val len: Int
        if (c and 0x40 != 0) {
            val l0 = encoded[i++].toInt() and 0xFF
            len = when {
                l0 < 192 -> l0
                l0 < 224 -> ((l0 - 192) shl 8) + (encoded[i++].toInt() and 0xFF) + 192
                l0 == 255 -> readUInt32(encoded, i).also { i += 4 }
                else -> encoded.size - i
            }
        } else {
            len = when (c and 0x03) {
                0 -> encoded[i++].toInt() and 0xFF
                1 -> (((encoded[i].toInt() and 0xFF) shl 8) or (encoded[i + 1].toInt() and 0xFF)).also { i += 2 }
                2 -> readUInt32(encoded, i).also { i += 4 }
                else -> encoded.size - i
            }
        }
        return encoded.copyOfRange(i, i + len)
    }
}
