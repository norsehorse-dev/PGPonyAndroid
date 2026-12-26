// CompositeKeyFacade.kt
// PGPony Android, 4.4.0 RC3 (RFC 9980 composite ML-DSA + EdDSA signatures)
//
// A read model for composite ML-DSA + EdDSA signing keys, which cannot be held
// as a BouncyCastle PGPSecretKeyRing (BC rejects their algo-30/31 signatures).
// The app stores such a key as its raw OpenPGP octets; this facade hand-parses
// those octets into the metadata and key material the rest of the app needs:
//
//   * the primary's v6 fingerprint, algorithm, suite, and composite public /
//     secret material (for verifying and signing),
//   * the User IDs and creation / expiration,
//   * the ML-KEM encryption subkey, if present.
//
// Parsing assumes the unprotected on-disk form PGPony writes (the raw material
// is protected at rest by SecureKeyStore, not by an OpenPGP passphrase).

package com.pgpony.android.crypto.pqc

import java.io.ByteArrayOutputStream
import java.security.MessageDigest

object CompositeKeyFacade {

    data class SubkeyInfo(
        val algId: Int,
        val fingerprint: ByteArray,
        val publicMaterial: ByteArray,
        val secretMaterial: ByteArray?,
        /** item 16 (#54): true if a 0x28 subkey-revocation follows this subkey. */
        val isRevoked: Boolean = false
    )

    /**
     * #55: a display descriptor for EVERY subkey on a composite primary
     * (ML-KEM, composite ML-DSA, or classical), read from its packet and 0x18
     * binding. [keyFlags] is the OpenPGP wire key-flags octet from the binding.
     */
    data class SubkeyDescriptor(
        val fingerprintHex: String,
        val algId: Int,
        val createdAtMillis: Long,
        val keyFlags: Int,
        val expirationSeconds: Long?,
        val isRevoked: Boolean
    )

    /**
     * A composite ML-DSA + EdDSA key component that can make signatures: the
     * primary, or any composite (algo 30/31) subkey. Used to verify a signature
     * against whichever component made it (sequoia signs with a dedicated
     * signing subkey, PGPony's own keys sign with the primary).
     */
    data class CompositeComponent(
        val fingerprintHex: String,
        val algId: Int,
        val suite: CompositeSignSuite,
        val publicMaterial: ByteArray
    )

    data class Info(
        val fingerprint: ByteArray,
        val fingerprintHex: String,
        val primaryAlgId: Int,
        val suite: CompositeSignSuite,
        val userIds: List<String>,
        val creationTimeMillis: Long,
        val expirationSeconds: Long?,
        val compositePublic: ByteArray,
        val compositeSecret: ByteArray?,
        val encryptionSubkey: SubkeyInfo?,
        /** The composite-signing components (the primary, plus composite
         *  subkeys with a verified binding and back-signature that are not
         *  revoked now). A structural list for picking which key to verify
         *  with or sign with: it is NOT a validity filter (the primary is
         *  listed even when revoked, expired or not sign flagged). Grade a
         *  verified signature with CompositeSignerGate. */
        val compositeSigners: List<CompositeComponent>,
        /**
         * 4.7.0 (item 26, #67): the key that makes this certificate's data
         * signatures. The primary when its self-signature allows signing (a
         * PGPony-generated key), otherwise the newest composite subkey that is
         * a valid signer now: bound, back-signed, sign flagged, unexpired and
         * unrevoked (sq makes a certify-only primary with a signing subkey).
         * Signing with the primary of such a key made signatures every
         * verifier, PGPony included, reports as made by a key not allowed to
         * sign. [signingSecret] is null when the key is locked or public only.
         */
        val signingSuite: CompositeSignSuite = suite,
        val signingSecret: ByteArray? = compositeSecret,
        val signingFingerprint: ByteArray = fingerprint
    )

    /**
     * 4.8.6 RC2 (#143): the user IDs of the composite key [ring], in packet
     * order. Empty when it is not a composite key or cannot be read.
     */
    fun userIdsOf(ring: ByteArray): List<String> = runCatching {
        if (!isCompositePrimary(ring)) emptyList()
        else walk(ring).filter { it.tag == 13 }.map { String(it.body, Charsets.UTF_8) }
    }.getOrDefault(emptyList())

    /** True if the first key packet in [ring] is a composite signing key (algo 30/31). */
    fun isCompositePrimary(ring: ByteArray): Boolean {
        val packets = walk(ring)
        val primary = packets.firstOrNull { it.tag == 5 || it.tag == 6 } ?: return false
        val algId = primary.body[1 + 4].toInt() and 0xFF
        return CompositeSignSuite.forAlgId(algId) != null
    }

    /**
     * item 14 (#56): true if [ring] carries a v4 (version-4) ML-KEM-768+X25519
     * (algo 35) encryption subkey. Such a ring has an ordinary BC-parseable
     * Ed25519 primary but an algo-35 subkey BouncyCastle cannot parse (v4 key
     * packets carry no material-length field), so load and export paths detect
     * it here and carry the raw bytes rather than a re-serialized ring that
     * would silently drop the subkey. The algo byte sits at offset 1+4 (after
     * the version byte and 4-octet creation time) in both v4 and v6 framing.
     */
    fun hasV4Algo35Subkey(ring: ByteArray): Boolean =
        walk(ring).any { pkt ->
            (pkt.tag == 7 || pkt.tag == 14) &&
                pkt.body.size > 5 &&
                (pkt.body[0].toInt() and 0xFF) == 4 &&
                (pkt.body[1 + 4].toInt() and 0xFF) == 35
        }

    /** item 14 (#56): the v4 algo-35 subkey packet body from [ring] (the last
     *  such subkey), or null. Public (tag 14) or secret (tag 7). */
    fun v4Algo35SubkeyBody(ring: ByteArray): ByteArray? =
        walk(ring).lastOrNull { pkt ->
            (pkt.tag == 7 || pkt.tag == 14) &&
                pkt.body.size > 5 &&
                (pkt.body[0].toInt() and 0xFF) == 4 &&
                (pkt.body[1 + 4].toInt() and 0xFF) == 35
        }?.body

    /** 4.6.0 (item 17.1): every v4 algo-35 subkey packet body in [ring], in
     *  ring order, so a caller can pick the one the primary actually bound. */
    fun v4Algo35SubkeyBodies(ring: ByteArray): List<ByteArray> =
        walk(ring).filter { pkt ->
            (pkt.tag == 7 || pkt.tag == 14) &&
                pkt.body.size > 5 &&
                (pkt.body[0].toInt() and 0xFF) == 4 &&
                (pkt.body[1 + 4].toInt() and 0xFF) == 35
        }.map { it.body }

    /**
     * item 14 (#56): the 1216-byte public material (X25519 32 || ML-KEM-768
     * 1184) of a v4 algo-35 subkey body. A v4 key packet carries NO 4-octet
     * material-length field, so the material follows version(1)+ctime(4)+algo(1)
     * directly. This is the v4 counterpart of [publicMaterial], which reads the
     * v6 length field. The bytes feed CompositeKem unchanged (the KEM is
     * version-agnostic).
     */
    fun v4Algo35PublicMaterial(subkeyBody: ByteArray): ByteArray {
        require((subkeyBody[0].toInt() and 0xFF) == 4) { "not a v4 key packet" }
        require((subkeyBody[1 + 4].toInt() and 0xFF) == 35) { "not an algo-35 subkey" }
        val start = 1 + 4 + 1
        return subkeyBody.copyOfRange(start, start + 1216)
    }

    /**
     * item 14 (#56): the 96-byte secret material (X25519 secret 32 || ML-KEM
     * seed 64) of a v4 algo-35 secret subkey body, or null when the packet is
     * public-only. An unprotected (s2k-usage 0) body returns its material with
     * the trailing 2-octet checksum dropped; a passphrase-protected body (usage
     * 254 CFB, gpg's v4 form) is decrypted with [passphrase] via
     * [V4Algo35Protection.unlock], which throws when the key is protected and no
     * passphrase is supplied or the integrity check fails.
     */
    fun v4Algo35SecretMaterial(subkeyBody: ByteArray, passphrase: CharArray? = null): ByteArray? =
        V4Algo35Protection.unlock(subkeyBody, passphrase)

    /** item 14 (#56): true if a v4 algo-35 subkey body is passphrase-protected. */
    fun v4Algo35IsProtected(subkeyBody: ByteArray): Boolean =
        V4Algo35Protection.isProtected(subkeyBody)

    /**
     * item 14 (#56): reprotect an UNPROTECTED v4 interop ring under [newPass] for
     * export. The v4 Ed25519 primary and any classical subkey are re-encrypted by
     * BouncyCastle (usage 254, CFB); the algo-35 subkey — which BC cannot parse —
     * by [V4Algo35Protection] (usage 254, CFB, gpg's v4 form). The stored raw
     * octets are armored directly on export (BC would drop the unparseable
     * subkey), so this is the only way to add an export passphrase to a
     * passphrase-less interop key. Assumes the source is unprotected (the caller
     * gates on the subkey's own protection flag); the algo-35 subkey packet and
     * its binding signature keep their positions.
     */
    fun protectV4Algo35ForExport(ring: ByteArray, newPass: CharArray): ByteArray {
        val pkts = walk(ring)
        val subIdx = pkts.indexOfFirst { it.tag == 7 && isV4Algo35SecretBody(it.body) }
        require(subIdx >= 0) { "no v4 algo-35 secret subkey to protect" }

        // Base = every packet before the algo-35 subkey: a BC-parseable v4 ring.
        val baseBytes = ByteArrayOutputStream().apply {
            for (k in 0 until subIdx) write(packet(pkts[k].tag, pkts[k].body))
        }.toByteArray()
        val baseRing = org.bouncycastle.openpgp.PGPSecretKeyRing(
            java.io.ByteArrayInputStream(baseBytes),
            org.bouncycastle.openpgp.operator.jcajce.JcaKeyFingerprintCalculator()
        )
        val sha1 = org.bouncycastle.openpgp.operator.bc.BcPGPDigestCalculatorProvider()
            .get(org.bouncycastle.bcpg.HashAlgorithmTags.SHA1)
        var rebuilt = baseRing
        for (sk in baseRing.secretKeys) {
            // Fresh encryptor per key: distinct salt + IV, never reused.
            val enc = com.pgpony.android.crypto.S2kPolicy.v4EncryptorBuilder().build(newPass) // 4.6.0 (item 17.6)
            val protectedKey = org.bouncycastle.openpgp.PGPSecretKey.copyWithNewPassword(sk, null, enc, sha1)
            rebuilt = org.bouncycastle.openpgp.PGPSecretKeyRing.insertSecretKey(rebuilt, protectedKey)
        }

        val out = ByteArrayOutputStream()
        out.write(rebuilt.encoded)
        val subPkt = pkts[subIdx]
        val pubBody = subPkt.body.copyOfRange(0, 1 + 4 + 1 + 1216)
        val material = V4Algo35Protection.unlock(subPkt.body, null)
            ?: error("v4 algo-35 subkey carries no secret material")
        out.write(packet(7, pubBody + V4Algo35Protection.protect(material, newPass)))
        for (k in subIdx + 1 until pkts.size) {
            val p = pkts[k]
            // 4.6.0 (item 19): a key can hold more than one v4 algo-35 subkey;
            // every one is protected, not only the first.
            if (p.tag == 7 && isV4Algo35SecretBody(p.body) && !V4Algo35Protection.isProtected(p.body)) {
                val more = V4Algo35Protection.unlock(p.body, null)
                if (more != null) {
                    out.write(packet(7, p.body.copyOfRange(0, 1 + 4 + 1 + 1216) +
                        V4Algo35Protection.protect(more, newPass)))
                    continue
                }
            }
            out.write(packet(p.tag, p.body))
        }
        return out.toByteArray()
    }

    private fun isV4Algo35SecretBody(body: ByteArray): Boolean =
        body.size > 5 && (body[0].toInt() and 0xFF) == 4 && (body[1 + 4].toInt() and 0xFF) == 35

    /**
     * item 14 (#56): the BC-parseable base ring bytes of a v4 interop key — every
     * packet before the v4 algo-35 subkey (the Ed25519 primary, its user IDs and
     * self-signatures, and any classical subkey). BouncyCastle can parse this even
     * though it cannot parse the algo-35 subkey that follows, so it is where the
     * key's fingerprint, user IDs, and dates are read on import. Null when the ring
     * carries no v4 algo-35 subkey.
     */
    fun v4Algo35BaseBytes(raw: ByteArray): ByteArray? {
        val pkts = walk(raw)
        val subIdx = pkts.indexOfFirst {
            (it.tag == 7 || it.tag == 14) && isV4Algo35SecretBody(it.body)
        }
        if (subIdx < 0) return null
        return ByteArrayOutputStream().apply {
            for (k in 0 until subIdx) write(packet(pkts[k].tag, pkts[k].body))
        }.toByteArray()
    }

    /**
     * item 14 (#56): the public transferable ring for a v4 interop key. A
     * public-only import is already public and returned unchanged; a secret ring
     * has its BC-parseable base converted to public keys and its algo-35 secret
     * subkey reduced to its public body (tag 14). Mirrors the publicRaw that
     * CompositeKeyGen.addV4Algo35SubkeyRings emits at generation.
     */
    fun v4Algo35PublicRingOf(raw: ByteArray): ByteArray {
        if (!hasSecret(raw)) return raw
        val pkts = walk(raw)
        val subIdx = pkts.indexOfFirst { it.tag == 7 && isV4Algo35SecretBody(it.body) }
        require(subIdx >= 0) { "no v4 algo-35 secret subkey to publish" }
        val baseBytes = ByteArrayOutputStream().apply {
            for (k in 0 until subIdx) write(packet(pkts[k].tag, pkts[k].body))
        }.toByteArray()
        val baseRing = org.bouncycastle.openpgp.PGPSecretKeyRing(
            java.io.ByteArrayInputStream(baseBytes),
            org.bouncycastle.openpgp.operator.jcajce.JcaKeyFingerprintCalculator()
        )
        val basePub = org.bouncycastle.openpgp.PGPPublicKeyRing(baseRing.publicKeys.asSequence().toList())
        val out = ByteArrayOutputStream()
        out.write(basePub.encoded)
        out.write(packet(14, pkts[subIdx].body.copyOfRange(0, 1 + 4 + 1 + 1216)))
        for (k in subIdx + 1 until pkts.size) out.write(packet(pkts[k].tag, pkts[k].body))
        return out.toByteArray()
    }

    /**
     * item 14 (#56): the v4 (SHA-1, 20-octet) fingerprint of a v4 algo-35 subkey
     * from its packet body. A v4 fingerprint is SHA-1 over 0x99 || 2-octet
     * length || public-key body, where the public body is version(1) + ctime(4)
     * + algo(1) + material(1216) = 1222 octets. This is the fingerprint a v6
     * PKESK carries (key-version octet 4, 20-octet fingerprint) to address the
     * subkey, per RFC 9580 5.1 / RFC 9980.
     */
    fun v4Algo35SubkeyFingerprint(subkeyBody: ByteArray): ByteArray {
        val pubBody = subkeyBody.copyOfRange(0, 1 + 4 + 1 + 1216)
        val framed = ByteArray(3 + pubBody.size)
        framed[0] = 0x99.toByte()
        framed[1] = ((pubBody.size ushr 8) and 0xFF).toByte()
        framed[2] = (pubBody.size and 0xFF).toByte()
        System.arraycopy(pubBody, 0, framed, 3, pubBody.size)
        return MessageDigest.getInstance("SHA-1").digest(framed)
    }

    /** #26 (RC4): unlock a secret region with [oldPassphrase] and re-emit it
     *  under [newPassphrase] (null/empty = unprotected). [packetTag] is the
     *  packet it sits in, 5 or 7, which the protection is bound to. */
    private fun reprotectRegion(
        packetTag: Int,
        keyPacketBody: ByteArray,
        pubBody: ByteArray,
        secretLen: Int,
        oldPassphrase: CharArray?,
        newPassphrase: CharArray?
    ): ByteArray {
        val material = CompositeSecretProtection.unlock(keyPacketBody, oldPassphrase, secretLen)
        return if (newPassphrase == null || newPassphrase.isEmpty()) {
            byteArrayOf(0) + material
        } else {
            CompositeSecretProtection.protect(packetTag, pubBody, material, newPassphrase)
        }
    }

    /**
     * 4.6.0 (item 21): the classical encryption subkeys (RSA, X25519, X448,
     * ECDH) of a composite ML-DSA key as a Bouncy Castle secret ring, so a
     * message a classical client (Thunderbird) encrypted to one of them can be
     * decrypted. Bouncy Castle cannot load the composite primary, so the
     * subkeys ride on a throwaway v6 Ed25519 primary that is never stored and
     * never used; they keep their own protection (the user's passphrase).
     * Null when the key has no such subkey.
     */
    fun classicalDecryptionRing(ring: ByteArray): org.bouncycastle.openpgp.PGPSecretKeyRing? =
        classicalSubkeyRing(ring, CLASSICAL_ENCRYPTION_ALGS)

    /**
     * 4.6.0 (item 16): the same carrier ring for a composite key's classical
     * SSH-capable subkeys (RSA, ECDSA, Ed25519), so the SSH authentication
     * service can sign with an authentication subkey added to the key. Which
     * subkey carries the Authenticate flag is decided from the certificate
     * (CertificateBindings), not from this ring, which has no bindings.
     */
    fun classicalAuthRing(ring: ByteArray): org.bouncycastle.openpgp.PGPSecretKeyRing? =
        classicalSubkeyRing(ring, CLASSICAL_AUTH_ALGS)

    private fun classicalSubkeyRing(ring: ByteArray, algs: Set<Int>): org.bouncycastle.openpgp.PGPSecretKeyRing? {
        val classical = walk(ring).filter { pkt ->
            pkt.tag == 7 && (publicKeyBody(pkt.body)[1 + 4].toInt() and 0xFF) in algs
        }
        if (classical.isEmpty()) return null
        return runCatching {
            val impl = org.bouncycastle.openpgp.api.bc.BcOpenPGPImplementation()
            val throwaway = org.bouncycastle.openpgp.api.OpenPGPKeyGenerator(
                impl, org.bouncycastle.bcpg.PublicKeyPacket.VERSION_6, false, java.util.Date()
            ).withPrimaryKey(
                org.bouncycastle.openpgp.api.KeyPairGeneratorCallback { g -> g.generateEd25519KeyPair() }
            ).addUserId("classical-subkey-carrier").build().getPGPSecretKeyRing()
            val assembled = ByteArrayOutputStream().apply {
                write(throwaway.encoded)
                classical.forEach { write(packet(7, it.body)) }
            }.toByteArray()
            org.bouncycastle.openpgp.PGPSecretKeyRing(
                java.io.ByteArrayInputStream(assembled),
                org.bouncycastle.openpgp.operator.jcajce.JcaKeyFingerprintCalculator()
            ).takeIf { r -> r.secretKeys.asSequence().count() > 1 }
        }.getOrNull()
    }

    private val CLASSICAL_ENCRYPTION_ALGS = setOf(1, 2, 16, 18, 25, 26)
    private val CLASSICAL_AUTH_ALGS = setOf(1, 3, 19, 22, 27)

    /**
     * True if [ring] carries secret material: the composite primary's, or a
     * subkey's. 4.8.6 RC2: a key whose primary is kept offline (sq exports the
     * certificate with a public primary and secret subkeys) used to count as
     * public only, because only a secret primary was looked for. A GNU stub
     * carries no secret and does not count.
     */
    fun hasSecret(ring: ByteArray): Boolean =
        walk(ring).any { (it.tag == 5 || it.tag == 7) && !isStubBody(it.tag, it.body) }

    /** 4.8.6 RC2: true if the primary's own secret is in [ring] (not a public
     *  packet, not a stub). False for an offline primary. */
    fun hasSecretPrimary(ring: ByteArray): Boolean {
        val primary = walk(ring).firstOrNull { it.tag == 5 || it.tag == 6 } ?: return false
        return primary.tag == 5 && !isStubBody(5, primary.body)
    }

    /**
     * 4.8.6 RC2: the test [hasSecret] made before RC2, a tag-5 packet anywhere.
     * Kept for the v4 interop key paths, which parse the base ring with Bouncy
     * Castle as a secret ring only when its primary is a secret packet.
     */
    fun hasSecretPrimaryPacket(ring: ByteArray): Boolean =
        walk(ring).any { it.tag == 5 }

    /**
     * #26 (RC4): true if the composite primary's secret is passphrase-protected.
     * 4.8.6 RC2: with the primary offline, true if a secret subkey is protected,
     * so unlocking asks for the passphrase the subkeys were exported with.
     */
    fun isProtected(ring: ByteArray): Boolean {
        val pkts = walk(ring)
        val primary = pkts.firstOrNull { it.tag == 5 || it.tag == 6 } ?: return false
        if (primary.tag == 5 && !isStubBody(5, primary.body)) return CompositeSecretProtection.isProtected(primary.body)
        return pkts.any { it.tag == 7 && !isStubBody(7, it.body) && CompositeSecretProtection.isProtected(it.body) }
    }

    /** 4.8.6 RC2: a secret key packet that holds no secret (GNU S2K modes 1 and 2). */
    private fun isStubBody(tag: Int, body: ByteArray): Boolean =
        com.pgpony.android.crypto.SecretKeyCheck.protectionOf(tag, body) ==
            com.pgpony.android.crypto.SecretKeyCheck.Protection.STUB

    /**
     * 4.8.6 RC2: [ring] with a composite primary that is a GNU stub (no secret
     * here) written as the public key packet it stands for. sq writes an
     * offline primary as a public packet; Sequoia and GnuPG can also write it
     * as a stub. Every composite path reads a tag-5 primary as one whose secret
     * is here (asking for a passphrase that could never open a stub), so one
     * stored form is kept: the public packet. Anything else returns [ring].
     */
    fun offlinePrimaryAsPublic(ring: ByteArray): ByteArray {
        val pkts = walk(ring)
        val idx = pkts.indexOfFirst { it.tag == 5 || it.tag == 6 }
        if (idx < 0 || pkts[idx].tag != 5 || !isStubBody(5, pkts[idx].body)) return ring
        val out = ByteArrayOutputStream()
        for ((k, pkt) in pkts.withIndex()) {
            if (k == idx) out.write(packet(6, publicKeyBody(pkt.body))) else out.write(packet(pkt.tag, pkt.body))
        }
        return out.toByteArray()
    }

    /**
     * 4.8.6 RC2: [stored] (a secret ring) with every key packet that has no
     * secret there replaced by the secret packet for the same key from
     * [incoming]. sq exports one subkey's secret at a time (`sq key subkey
     * export --key`), each file carrying the whole certificate, so importing a
     * second such file adds its subkey's secret to the key pair. Keys only
     * [incoming] holds are left out: the public merge adds them to the
     * certificate. Returns [stored] unchanged when nothing is added.
     */
    fun mergeSecrets(stored: ByteArray, incoming: ByteArray): ByteArray {
        val secretsIn = HashMap<String, Pkt>()
        for (pkt in walk(incoming)) {
            if ((pkt.tag == 5 || pkt.tag == 7) && !isStubBody(pkt.tag, pkt.body)) {
                secretsIn[fingerprintHexOf(pkt.body)] = pkt
            }
        }
        if (secretsIn.isEmpty()) return stored
        var changed = false
        val out = ByteArrayOutputStream()
        for (pkt in walk(stored)) {
            val noSecretHere = pkt.tag == 6 || pkt.tag == 14 ||
                ((pkt.tag == 5 || pkt.tag == 7) && isStubBody(pkt.tag, pkt.body))
            val replacement = if (noSecretHere) secretsIn[fingerprintHexOf(pkt.body)] else null
            if (replacement != null) {
                val tag = if (pkt.tag == 5 || pkt.tag == 6) 5 else 7
                out.write(packet(tag, replacement.body))
                changed = true
            } else {
                out.write(packet(pkt.tag, pkt.body))
            }
        }
        return if (changed) out.toByteArray() else stored
    }

    private fun fingerprintHexOf(keyPacketBody: ByteArray): String =
        v6Fingerprint(publicKeyBody(keyPacketBody)).joinToString("") { "%02x".format(it) }

    /**
     * 4.8.6 RC2: a secret subkey that can be put to the test: a composite
     * ML-DSA signing subkey (algorithms 30, 31) or an ML-KEM encryption subkey
     * (35, 36). [secret] is null when the subkey is protected and no passphrase
     * was given.
     */
    class SecretSubkey(
        val algId: Int,
        val fingerprintHex: String,
        val publicMaterial: ByteArray,
        val secret: ByteArray?
    )

    /**
     * 4.8.6 RC2: the testable secret subkeys of [ring], unlocked with
     * [passphrase]. A wrong passphrase throws, as [parse] does. Used to prove
     * that a key whose primary is offline belongs to a held certificate.
     */
    fun secretSubkeys(ring: ByteArray, passphrase: CharArray?): List<SecretSubkey> =
        walk(ring).filter { it.tag == 7 && !isStubBody(7, it.body) }.mapNotNull { pkt ->
            val pb = publicKeyBody(pkt.body)
            val algId = pb[1 + 4].toInt() and 0xFF
            val len = CompositeSignSuite.forAlgId(algId)?.compositeSecretLen
                ?: CompositeSuite.ietfFor(algId)?.let { it.curve.keyLen + it.mlkem.seedLen }
                ?: return@mapNotNull null
            SecretSubkey(algId, fingerprintHexOf(pkt.body), publicMaterial(pb), secretMaterial(pkt.body, len, passphrase))
        }

    /**
     * #26 (RC4): return [ring] with the composite primary's secret re-protected
     * under [newPassphrase] (null/empty strips protection). [oldPassphrase]
     * unlocks the current material first (null/empty when unprotected). Only the
     * composite primary (tag 5) is touched; the ML-KEM subkey, which the app
     * never loads for these keys, is passed through unchanged. A wrong
     * [oldPassphrase] throws (BC AEAD tag mismatch).
     */
    fun reprotect(ring: ByteArray, oldPassphrase: CharArray?, newPassphrase: CharArray?): ByteArray {
        val out = ByteArrayOutputStream()
        // 4.8.2 (item 2): set once the composite primary has opened with
        // [oldPassphrase], which proves the passphrase right.
        var primaryOpened = false
        for (pkt in walk(ring)) {
            if (pkt.tag == 5) {
                val pubBody = publicKeyBody(pkt.body)
                val algId = pubBody[1 + 4].toInt() and 0xFF
                val suite = CompositeSignSuite.forAlgId(algId)
                if (suite != null) {
                    out.write(packet(5, pubBody + reprotectRegion(
                        pkt.tag, pkt.body, pubBody, suite.compositeSecretLen, oldPassphrase, newPassphrase
                    )))
                    primaryOpened = CompositeSecretProtection.isProtected(pkt.body)
                    continue
                }
            }
            if (pkt.tag == 7) {
                val pubBody = publicKeyBody(pkt.body)
                val algId = pubBody[1 + 4].toInt() and 0xFF
                // #26 (RC4) + #55: protect every subkey the passphrase should gate:
                // the ML-KEM encryption subkey (35/36), an added composite ML-DSA
                // signing subkey (30/31), and an added classical v6 subkey (25/27).
                val kem = com.pgpony.android.crypto.pqc.CompositeSuite.ietfFor(algId)
                val signSub = CompositeSignSuite.forAlgId(algId)
                val len: Int? = when {
                    kem != null -> kem.curve.keyLen + kem.mlkem.seedLen
                    signSub != null -> signSub.compositeSecretLen
                    algId == 25 || algId == 27 -> 32 // X25519 / Ed25519 native secret
                    // 4.6.0 (item 21): an RSA subkey's secret is four MPIs (d, p, q, u).
                    algId == 1 || algId == 2 || algId == 3 -> CompositeSecretProtection.mpis(4)
                    else -> null
                }
                if (len != null) {
                    // 4.8.2 (item 2): before the fix in CompositeSecretProtection.protect,
                    // an Ed25519 subkey was stored with the throwaway primary's
                    // secret in place of its own, so it never opens again. Once the
                    // passphrase has opened the primary, such a subkey is kept as it
                    // is, so the key can still be edited and the broken subkey
                    // removed. A wrong passphrase still fails on the primary first.
                    val region = try {
                        reprotectRegion(pkt.tag, pkt.body, pubBody, len, oldPassphrase, newPassphrase)
                    } catch (e: Exception) {
                        if (!primaryOpened || !CompositeSecretProtection.isProtected(pkt.body)) throw e
                        null
                    }
                    out.write(packet(7, if (region != null) pubBody + region else pkt.body))
                    continue
                }
            }
            out.write(packet(pkt.tag, pkt.body))
        }
        return out.toByteArray()
    }

    fun parse(ring: ByteArray, passphrase: CharArray? = null, unlockSigner: Boolean = false): Info {
        val packets = walk(ring)
        val primary = packets.first { it.tag == 5 || it.tag == 6 }
        val primaryPublicBody = publicKeyBody(primary.body)
        val primaryAlgId = primaryPublicBody[1 + 4].toInt() and 0xFF
        val suite = requireNotNull(CompositeSignSuite.forAlgId(primaryAlgId)) {
            "not a composite signing key: algorithm $primaryAlgId"
        }
        val compositePublic = publicMaterial(primaryPublicBody)
        val ctimeSeconds = beInt(primaryPublicBody, 1).toLong() and 0xFFFFFFFFL
        val fingerprint = v6Fingerprint(primaryPublicBody)

        // 4.8.6 RC2: a stub primary holds no secret (offlinePrimaryAsPublic
        // rewrites one at import; this keeps an older stored copy readable).
        val primaryHeld = primary.tag == 5 && !isStubBody(5, primary.body)
        val compositeSecret = if (primaryHeld) {
            secretMaterial(primary.body, suite.compositeSecretLen, passphrase)
        } else null
        // 4.8.6 RC2: the primary is offline and subkey secrets are here, so a
        // subkey has to sign even when the primary's self-signature allows it.
        val offlinePrimary = !primaryHeld && packets.any { it.tag == 7 && !isStubBody(7, it.body) }

        val userIds = packets.filter { it.tag == 13 }.map { String(it.body, Charsets.UTF_8) }
        val expirationSeconds = directKeyExpiration(packets)

        // 4.6.0 (item 17.1): which subkeys the primary actually bound. A
        // subkey counts as a signer only with a verified 0x18 binding and a
        // verified 0x19 back-signature, and as an encryption target only with a
        // verified, unrevoked binding. Everything else in the packet stream is
        // ignored, whatever its tag and algorithm say.
        val bindings = runCatching { com.pgpony.android.crypto.CertificateBindings.analyze(ring) }.getOrNull()
        fun subState(fpHex: String) = bindings?.subkeys?.firstOrNull { it.fingerprintHex.equals(fpHex, ignoreCase = true) }
        fun checked() = bindings != null && bindings.supported
        val primaryFpHex = fingerprint.joinToString("") { "%02x".format(it) }

        // Every key packet (primary + subkeys), classified by algorithm.
        val keyPackets = packets.filter { it.tag == 5 || it.tag == 6 || it.tag == 7 || it.tag == 14 }
        val compositeSigners = keyPackets.mapNotNull { pkt ->
            val pb = publicKeyBody(pkt.body)
            val algId = pb[1 + 4].toInt() and 0xFF
            val compSuite = CompositeSignSuite.forAlgId(algId) ?: return@mapNotNull null
            val fpHex = v6Fingerprint(pb).joinToString("") { "%02x".format(it) }
            if (!fpHex.equals(primaryFpHex, ignoreCase = true)) {
                // A subkey speaks for the primary only with checked bindings;
                // a certificate that cannot be analysed offers its primary only.
                if (!checked()) return@mapNotNull null
                val st = subState(fpHex) ?: return@mapNotNull null
                if (!st.bound || !st.backSigned || st.revoked) return@mapNotNull null
            }
            CompositeComponent(
                fingerprintHex = v6Fingerprint(pb).joinToString("") { "%02x".format(it) },
                algId = algId,
                suite = compSuite,
                publicMaterial = publicMaterial(pb)
            )
        }

        // 4.7.0 (item 26): the signing key (see Info.signingSecret).
        val nowMs = System.currentTimeMillis()
        val primarySigns = !checked() || (!offlinePrimary &&
            bindings!!.signerValidityAt(primaryFpHex, nowMs) == com.pgpony.android.crypto.CertificateBindings.SignerValidity.VALID)
        val signingSub = if (primarySigns) null else keyPackets
            .filter { it.tag == 7 || it.tag == 14 }
            .mapNotNull { pkt ->
                val pb = publicKeyBody(pkt.body)
                val algId = pb[1 + 4].toInt() and 0xFF
                val compSuite = CompositeSignSuite.forAlgId(algId) ?: return@mapNotNull null
                val fp = v6Fingerprint(pb)
                val fpHex = fp.joinToString("") { "%02x".format(it) }
                if (bindings!!.signerValidityAt(fpHex, nowMs) != com.pgpony.android.crypto.CertificateBindings.SignerValidity.VALID) return@mapNotNull null
                val created = beInt(pb, 1).toLong() and 0xFFFFFFFFL
                Triple(pkt, compSuite, fp) to created
            }
            .maxByOrNull { it.second }?.first
        val signingSecret: ByteArray?
        val signingSuite: CompositeSignSuite
        val signingFingerprint: ByteArray
        if (signingSub != null) {
            val (pkt, compSuite, fp) = signingSub
            signingSuite = compSuite
            signingFingerprint = fp
            // Unlocked only for a caller that is about to sign ([unlockSigner]),
            // so a decrypt does not pay a second Argon2 run.
            signingSecret = if (pkt.tag == 7 && unlockSigner) secretMaterial(pkt.body, compSuite.compositeSecretLen, passphrase) else null
        } else {
            signingSuite = suite
            signingFingerprint = fingerprint
            signingSecret = compositeSecret
        }

        // The ML-KEM encryption subkey (algo 35/36), if any: the first one the
        // primary bound with a verified 0x18 (4.6.0 item 17.1).
        val subIdx = packets.indexOfFirst { pkt ->
            if (pkt.tag != 7 && pkt.tag != 14) return@indexOfFirst false
            val pb = publicKeyBody(pkt.body)
            val a = pb[1 + 4].toInt() and 0xFF
            if (a != 35 && a != 36) return@indexOfFirst false
            if (!checked()) return@indexOfFirst true
            val st = subState(v6Fingerprint(pb).joinToString("") { "%02x".format(it) })
            st != null && st.bound
        }
        val subkey = if (subIdx < 0) null else {
            val pkt = packets[subIdx]
            val subPublicBody = publicKeyBody(pkt.body)
            val subAlgId = subPublicBody[1 + 4].toInt() and 0xFF
            val subSecret = if (pkt.tag == 7) subkeySecret(pkt.body, subAlgId, passphrase) else null
            // A 0x28 revocation sits among the signatures immediately after the
            // subkey; 4.6.0 (item 17.1) counts it only when it verifies.
            val revoked = if (checked()) {
                subState(v6Fingerprint(subPublicBody).joinToString("") { "%02x".format(it) })?.revoked == true
            } else {
                (subIdx + 1 until packets.size).asSequence()
                    .takeWhile { packets[it].tag == 2 }
                    .any { (packets[it].body[1].toInt() and 0xFF) == 0x28 }
            }
            SubkeyInfo(subAlgId, v6Fingerprint(subPublicBody), publicMaterial(subPublicBody), subSecret, revoked)
        }

        return Info(
            fingerprint = fingerprint,
            fingerprintHex = fingerprint.joinToString("") { "%02x".format(it) },
            primaryAlgId = primaryAlgId,
            suite = suite,
            userIds = userIds,
            creationTimeMillis = ctimeSeconds * 1000L,
            expirationSeconds = expirationSeconds,
            compositePublic = compositePublic,
            compositeSecret = compositeSecret,
            encryptionSubkey = subkey,
            compositeSigners = compositeSigners,
            signingSuite = signingSuite,
            signingSecret = signingSecret,
            signingFingerprint = signingFingerprint
        )
    }

    /**
     * 4.4.1 (#36, Umotas): build a BouncyCastle public key ring for THIS
     * composite key's ML-KEM encryption subkey, so it can be used as an
     * encryption recipient. BC rejects the algo-30/31 composite primary, so
     * the whole key fails to load through the normal import path; here we lift
     * just the algo-35/36 encryption subkey out of the raw public ring and
     * re-frame it as a bare primary public-key packet, which BC parses into an
     * UnknownBCPGKey exactly as it does a standalone ML-KEM key (same material,
     * same v6 fingerprint). Returns null if there is no composite encryption
     * subkey to receive a message.
     */
    fun encryptionSubkeyRing(publicRing: ByteArray): org.bouncycastle.openpgp.PGPPublicKeyRing? {
        // 4.6.0 (item 17.1): only a subkey the primary bound with a verified,
        // unrevoked 0x18 may receive a message. (A bare ML-KEM primary, which
        // has no binding to check, is its own key.)
        val bindings = runCatching { com.pgpony.android.crypto.CertificateBindings.analyze(publicRing) }.getOrNull()
        val sub = walk(publicRing).firstOrNull { pkt ->
            if (pkt.tag != 6 && pkt.tag != 14 && pkt.tag != 5 && pkt.tag != 7) return@firstOrNull false
            val pb = publicKeyBody(pkt.body)
            val alg = pb[1 + 4].toInt() and 0xFF
            if (alg != 35 && alg != 36) return@firstOrNull false
            if (pkt.tag == 6 || pkt.tag == 5) return@firstOrNull true
            if (bindings == null) return@firstOrNull false
            if (!bindings.supported) return@firstOrNull true
            // Bound, unrevoked, unexpired, under a usable primary.
            val fpHex = v6Fingerprint(pb).joinToString("") { "%02x".format(it) }
            bindings.isUsableEncryptionKey(fpHex, System.currentTimeMillis())
        } ?: return null
        val bare = packet(6, publicKeyBody(sub.body))
        return try {
            org.bouncycastle.openpgp.PGPPublicKeyRing(
                bare,
                org.bouncycastle.openpgp.operator.jcajce.JcaKeyFingerprintCalculator()
            )
        } catch (_: Exception) {
            null
        }
    }

    /**
     * Derive the public transferable key from a composite SECRET ring: convert
     * the secret key packet (tag 5) and secret subkey packets (tag 7) to their
     * public forms (tags 6 and 14) by keeping only the public key body, and pass
     * User ID and signature packets through unchanged. Used for storePublicKey /
     * export, since BouncyCastle cannot produce it.
     */
    fun publicRingOf(secretRing: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        for (pkt in walk(secretRing)) {
            when (pkt.tag) {
                5 -> out.write(packet(6, publicKeyBody(pkt.body)))
                7 -> out.write(packet(14, publicKeyBody(pkt.body)))
                else -> out.write(packet(pkt.tag, pkt.body))
            }
        }
        return out.toByteArray()
    }

    /**
     * #55: enumerate every subkey on a composite primary, in ring order, with
     * the capability flags, creation time, expiry and revocation state read
     * from each subkey's 0x18 binding signature. Works on a public or secret
     * ring. Composite keys are v6-only, so only v6 signatures are parsed.
     */
    fun listSubkeys(ring: ByteArray): List<SubkeyDescriptor> {
        val pkts = walk(ring)
        val out = ArrayList<SubkeyDescriptor>()
        for ((idx, pkt) in pkts.withIndex()) {
            if (pkt.tag != 7 && pkt.tag != 14) continue
            val pub = publicKeyBody(pkt.body)
            val algId = pub[1 + 4].toInt() and 0xFF
            val ctime = beInt(pub, 1).toLong() and 0xFFFFFFFFL
            var keyFlags = 0
            var expiry: Long? = null
            var revoked = false
            // 4.8.1: flags and expiry from the newest binding, so an edit that
            // removes the expiry (a binding without one) reads as never.
            var newestBindingTime = -1L
            var j = idx + 1
            while (j < pkts.size && pkts[j].tag == 2) {
                val body = pkts[j].body
                if (body.size > 8 && body[0].toInt() == 6) {
                    when (body[1].toInt() and 0xFF) {
                        0x18 -> {
                            val area = v6HashedArea(body)
                            val created = findSubpacket(area, 2)?.takeIf { it.size >= 4 }
                                ?.let { beInt(it, 0).toLong() and 0xFFFFFFFFL } ?: 0L
                            if (created >= newestBindingTime) {
                                newestBindingTime = created
                                keyFlags = findSubpacket(area, 27)?.takeIf { it.isNotEmpty() }?.let { it[0].toInt() and 0xFF } ?: 0
                                expiry = findSubpacket(area, 9)?.takeIf { it.size >= 4 }
                                    ?.let { beInt(it, 0).toLong() and 0xFFFFFFFFL }?.takeIf { it > 0 }
                            }
                        }
                        0x28 -> revoked = true
                    }
                }
                j++
            }
            out.add(
                SubkeyDescriptor(
                    v6Fingerprint(pub).joinToString("") { "%02x".format(it) },
                    algId, ctime * 1000L, keyFlags, expiry, revoked
                )
            )
        }
        return out
    }

    /**
     * 4.8.0: the key flags on a composite primary's newest self-signature (its
     * direct-key signature or a User ID certification it made), as the wire
     * key-flags octet, or null when no self-signature carries any. Key Details
     * shows these as the primary's Usage; Bouncy Castle cannot load an
     * algo-30/31 primary, so the BC reader it uses for other keys came back
     * empty and the row was missing on ML-DSA keys. Only signatures before the
     * first subkey whose issuer fingerprint is the primary's own are read;
     * a third party's certification of a User ID is skipped.
     */
    fun primaryKeyFlags(ring: ByteArray): Int? {
        val pkts = walk(ring)
        val primaryIdx = pkts.indexOfFirst { it.tag == 5 || it.tag == 6 }
        if (primaryIdx < 0 || pkts[primaryIdx].body.firstOrNull()?.toInt() != 6) return null
        val primaryFp = v6Fingerprint(publicKeyBody(pkts[primaryIdx].body))
        var newestTime = -1L
        var flags: Int? = null
        for (j in primaryIdx + 1 until pkts.size) {
            val pkt = pkts[j]
            if (pkt.tag == 7 || pkt.tag == 14) break
            if (pkt.tag != 2) continue
            val body = pkt.body
            if (body.size < 8 || body[0].toInt() != 6) continue
            val type = body[1].toInt() and 0xFF
            if (type != 0x1F && type !in 0x10..0x13) continue
            val area = v6HashedArea(body)
            val issuer = findSubpacket(area, 33) ?: continue
            if (issuer.size != 33 || !issuer.copyOfRange(1, 33).contentEquals(primaryFp)) continue
            val kf = findSubpacket(area, 27)?.takeIf { it.isNotEmpty() } ?: continue
            val created = findSubpacket(area, 2)?.takeIf { it.size >= 4 }
                ?.let { beInt(it, 0).toLong() and 0xFFFFFFFFL } ?: 0L
            if (created > newestTime) {
                newestTime = created
                flags = kf[0].toInt() and 0xFF
            }
        }
        return flags
    }

    /** The hashed subpacket area of a v6 signature packet body. */
    private fun v6HashedArea(sigBody: ByteArray): ByteArray {
        val hlen = beInt(sigBody, 4)
        return sigBody.copyOfRange(8, 8 + hlen)
    }

    /** The body of the first subpacket of [wantType] in a subpacket [area], if present. */
    private fun findSubpacket(area: ByteArray, wantType: Int): ByteArray? {
        var i = 0
        while (i < area.size) {
            val l0 = area[i++].toInt() and 0xFF
            val len = when {
                l0 < 192 -> l0
                l0 < 255 -> ((l0 - 192) shl 8) + (area[i++].toInt() and 0xFF) + 192
                else -> beInt(area, i).also { i += 4 }
            }
            if (i >= area.size || i + len > area.size) break
            val type = area[i].toInt() and 0x7F
            if (type == wantType) return area.copyOfRange(i + 1, i + len)
            i += len
        }
        return null
    }

    // -- parsing helpers ---------------------------------------------

    private fun publicKeyBody(keyPacketBody: ByteArray): ByteArray {
        var q = 1 + 4 + 1
        val matLen = beInt(keyPacketBody, q); q += 4
        return keyPacketBody.copyOfRange(0, q + matLen)
    }

    private fun publicMaterial(publicBody: ByteArray): ByteArray {
        var q = 1 + 4 + 1
        val matLen = beInt(publicBody, q); q += 4
        return publicBody.copyOfRange(q, q + matLen)
    }

    /** Fixed-length composite secret material after the s2k-usage octet (unprotected). */
    /**
     * #26 (RC4): the ML-KEM subkey secret, unlocked with [passphrase] when the
     * subkey is protected. Returns null for a locked subkey with no passphrase.
     */
    private fun subkeySecret(keyPacketBody: ByteArray, subAlgId: Int, passphrase: CharArray?): ByteArray? {
        val kem = com.pgpony.android.crypto.pqc.CompositeSuite.ietfFor(subAlgId) ?: return null
        val len = kem.curve.keyLen + kem.mlkem.seedLen
        return try {
            CompositeSecretProtection.unlock(keyPacketBody, passphrase, len)
        } catch (e: CompositeSecretProtection.ProtectedKeyException) {
            null
        }
    }

    private fun secretMaterial(
        keyPacketBody: ByteArray,
        secretLen: Int,
        passphrase: CharArray?
    ): ByteArray? =
        // #26 (RC4): unlock a passphrase-protected composite primary via
        // CompositeSecretProtection; a locked key with no passphrase surfaces
        // as null (the caller prompts), while a wrong passphrase throws.
        try {
            CompositeSecretProtection.unlock(keyPacketBody, passphrase, secretLen)
        } catch (e: CompositeSecretProtection.ProtectedKeyException) {
            null
        }

    /** The remaining secret octets after the usage octet (for the ML-KEM subkey). */
    private fun trailingSecret(keyPacketBody: ByteArray): ByteArray? {
        var q = 1 + 4 + 1
        val matLen = beInt(keyPacketBody, q); q += 4
        q += matLen
        val usage = keyPacketBody[q++].toInt() and 0xFF
        if (usage != 0) return null
        return keyPacketBody.copyOfRange(q, keyPacketBody.size)
    }

    private fun directKeyExpiration(packets: List<Pkt>): Long? {
        // 4.8.1: the newest direct-key signature, now that a key edit can add one.
        val direct = packets.filter { it.tag == 2 && it.body.size > 8 && (it.body[1].toInt() and 0xFF) == 0x1F }
            .maxByOrNull { sig ->
                findSubpacket(v6HashedArea(sig.body), 2)?.takeIf { it.size >= 4 }
                    ?.let { beInt(it, 0).toLong() and 0xFFFFFFFFL } ?: 0L
            } ?: return null
        // v6 sig body: ver,type,pubalgo,hash, 4-octet hashed len, hashed subpackets...
        val hLen = beInt(direct.body, 4)
        val hashed = direct.body.copyOfRange(8, 8 + hLen)
        var i = 0
        while (i < hashed.size) {
            val l0 = hashed[i++].toInt() and 0xFF
            val len = when {
                l0 < 192 -> l0
                l0 < 255 -> ((l0 - 192) shl 8) + (hashed[i++].toInt() and 0xFF) + 192
                else -> beInt(hashed, i).also { i += 4 }
            }
            val type = hashed[i].toInt() and 0x7F
            if (type == 9) { // Key Expiration Time
                return beInt(hashed, i + 1).toLong() and 0xFFFFFFFFL
            }
            i += len
        }
        return null
    }

    private fun v6Fingerprint(publicBody: ByteArray): ByteArray {
        val pre = byteArrayOf(0x9B.toByte()) +
            byteArrayOf(
                (publicBody.size ushr 24).toByte(), (publicBody.size ushr 16).toByte(),
                (publicBody.size ushr 8).toByte(), publicBody.size.toByte()
            ) + publicBody
        return MessageDigest.getInstance("SHA-256").digest(pre)
    }

    private fun beInt(b: ByteArray, o: Int): Int =
        ((b[o].toInt() and 0xFF) shl 24) or ((b[o + 1].toInt() and 0xFF) shl 16) or
            ((b[o + 2].toInt() and 0xFF) shl 8) or (b[o + 3].toInt() and 0xFF)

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

    private data class Pkt(val tag: Int, val body: ByteArray)

    private fun walk(raw: ByteArray): List<Pkt> {
        val out = ArrayList<Pkt>()
        var i = 0
        while (i < raw.size) {
            val c = raw[i++].toInt() and 0xFF
            if (c and 0x80 == 0) break
            val tag: Int
            val len: Int
            if (c and 0x40 != 0) {
                tag = c and 0x3F
                val l0 = raw[i++].toInt() and 0xFF
                len = when {
                    l0 < 192 -> l0
                    l0 < 224 -> ((l0 - 192) shl 8) + (raw[i++].toInt() and 0xFF) + 192
                    l0 == 255 -> beInt(raw, i).also { i += 4 }
                    else -> break
                }
            } else {
                tag = (c shr 2) and 0x0F
                len = when (c and 0x03) {
                    0 -> raw[i++].toInt() and 0xFF
                    1 -> (((raw[i].toInt() and 0xFF) shl 8) or (raw[i + 1].toInt() and 0xFF)).also { i += 2 }
                    2 -> beInt(raw, i).also { i += 4 }
                    else -> break
                }
            }
            if (i + len > raw.size) break
            out.add(Pkt(tag, raw.copyOfRange(i, i + len)))
            i += len
        }
        return out
    }
}
