// KeyAlgorithmLabelTest.kt
// PGPony Android 4.8.0 (#88): the algorithm line on the signer and certifier
// lookup cards is read from the key, so a DSA + ElGamal key no longer reads
// Unknown, and a key KeyAlgorithm models keeps its usual name.

package com.pgpony.android.crypto

import org.bouncycastle.bcpg.HashAlgorithmTags
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags
import org.bouncycastle.bcpg.sig.KeyFlags
import org.bouncycastle.crypto.generators.DSAKeyPairGenerator
import org.bouncycastle.crypto.generators.DSAParametersGenerator
import org.bouncycastle.crypto.generators.ElGamalKeyPairGenerator
import org.bouncycastle.crypto.params.DSAKeyGenerationParameters
import org.bouncycastle.crypto.params.ElGamalKeyGenerationParameters
import org.bouncycastle.crypto.params.ElGamalParameters
import org.bouncycastle.openpgp.PGPKeyRingGenerator
import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.PGPSignature
import org.bouncycastle.openpgp.PGPSignatureSubpacketGenerator
import org.bouncycastle.openpgp.operator.bc.BcPGPContentSignerBuilder
import org.bouncycastle.openpgp.operator.bc.BcPGPDigestCalculatorProvider
import org.bouncycastle.openpgp.operator.bc.BcPGPKeyPair
import org.bouncycastle.bcpg.ArmoredOutputStream
import java.io.ByteArrayOutputStream
import org.junit.Assert.assertEquals
import org.junit.Test
import java.security.SecureRandom
import java.util.Date

class KeyAlgorithmLabelTest {

    private val svc = PGPCryptoService.shared

    /** A DSA 1024 primary with an ElGamal encryption subkey, the shape of an old gpg default key.
     *  The ElGamal key uses the DSA group, which keeps the test fast (no safe-prime search). */
    private fun dsaElGamalRing(): PGPPublicKeyRing {
        val rnd = SecureRandom()
        val now = Date()
        val paramsGen = DSAParametersGenerator().apply { init(1024, 80, rnd) }
        val params = paramsGen.generateParameters()
        val dsaGen = DSAKeyPairGenerator().apply { init(DSAKeyGenerationParameters(rnd, params)) }
        val dsa = BcPGPKeyPair(PublicKeyAlgorithmTags.DSA, dsaGen.generateKeyPair(), now)
        val elgGen = ElGamalKeyPairGenerator().apply {
            init(ElGamalKeyGenerationParameters(rnd, ElGamalParameters(params.p, params.g)))
        }
        val elg = BcPGPKeyPair(PublicKeyAlgorithmTags.ELGAMAL_ENCRYPT, elgGen.generateKeyPair(), now)

        val primaryFlags = PGPSignatureSubpacketGenerator().apply {
            setKeyFlags(false, KeyFlags.CERTIFY_OTHER or KeyFlags.SIGN_DATA)
        }.generate()
        val subFlags = PGPSignatureSubpacketGenerator().apply {
            setKeyFlags(false, KeyFlags.ENCRYPT_COMMS or KeyFlags.ENCRYPT_STORAGE)
        }.generate()
        val gen = PGPKeyRingGenerator(
            PGPSignature.POSITIVE_CERTIFICATION,
            dsa,
            "Old Key <old@example.test>",
            BcPGPDigestCalculatorProvider().get(HashAlgorithmTags.SHA1),
            primaryFlags,
            null,
            BcPGPContentSignerBuilder(PublicKeyAlgorithmTags.DSA, HashAlgorithmTags.SHA256),
            null
        )
        gen.addSubKey(elg, subFlags, null)
        return gen.generatePublicKeyRing()
    }

    @Test
    fun `a DSA and ElGamal key reads its algorithms and sizes, not Unknown (#88)`() {
        val ring = dsaElGamalRing()
        val primary = ring.publicKey
        val sub = ring.publicKeys.asSequence().first { !it.isMasterKey }
        assertEquals("precondition: KeyAlgorithm does not model DSA", KeyAlgorithm.UNKNOWN, svc.detectAlgorithm(primary, ring))

        assertEquals("DSA 1024", KeyAlgorithmLabel.of(primary))
        assertEquals("ElGamal 1024", KeyAlgorithmLabel.of(sub))
        assertEquals(
            "DSA 1024 + ElGamal 1024",
            KeyAlgorithmLabel.lookupCard(svc.detectAlgorithm(primary, ring), ring)
        )
    }

    @Test
    fun `an Ed25519 key keeps its usual name and labels each packet (#88)`() {
        val k = svc.generateKeyPair("Ed", "ed@example.test", KeyAlgorithm.ED25519_CV25519, null, null)
        val preview = svc.importKeyData(k.publicKeyData)
        val ring = preview.publicKeyRing!!
        val sub = ring.publicKeys.asSequence().first { !it.isMasterKey }

        assertEquals("Ed25519", KeyAlgorithmLabel.of(ring.publicKey))
        assertEquals("X25519", KeyAlgorithmLabel.of(sub))
        // A modeled key: the card line is what it was before.
        assertEquals(KeyAlgorithm.ED25519_CV25519.displayName, KeyAlgorithmLabel.lookupCard(preview.algorithm, ring))
        // The fallback path reads the same key from its packets.
        assertEquals("Ed25519 + X25519", KeyAlgorithmLabel.lookupCard(KeyAlgorithm.UNKNOWN, ring))
    }

    private fun armor(ring: PGPPublicKeyRing): String {
        val out = ByteArrayOutputStream()
        ArmoredOutputStream(out).use { ring.encode(it) }
        return out.toString(Charsets.US_ASCII.name())
    }

    @Test
    fun `a stored DSA and ElGamal key is labelled from its armor on the Keyring and in Key Details (#88)`() {
        val ring = dsaElGamalRing()
        val fp = org.bouncycastle.util.encoders.Hex.toHexString(ring.publicKey.fingerprint)
        val armored = armor(ring)
        assertEquals("DSA 1024", KeyAlgorithmLabel.badge(KeyAlgorithm.UNKNOWN, fp, armored))
        assertEquals("DSA 1024 + ElGamal 1024", KeyAlgorithmLabel.full(KeyAlgorithm.UNKNOWN, fp, armored))
        val sub = ring.publicKeys.asSequence().first { !it.isMasterKey }
        assertEquals("ElGamal 1024", KeyAlgorithmLabel.packet(sub, KeyAlgorithm.UNKNOWN, short = true))
    }

    @Test
    fun `a modeled or unreadable stored key keeps KeyAlgorithm's names`() {
        assertEquals(KeyAlgorithm.RSA_4096.shortName, KeyAlgorithmLabel.badge(KeyAlgorithm.RSA_4096, "00", null))
        assertEquals(KeyAlgorithm.RSA_4096.displayName, KeyAlgorithmLabel.full(KeyAlgorithm.RSA_4096, "00", null))
        assertEquals("Unknown", KeyAlgorithmLabel.badge(KeyAlgorithm.UNKNOWN, "11", null))
        assertEquals("Unknown", KeyAlgorithmLabel.full(KeyAlgorithm.UNKNOWN, "22", "not a key"))
    }

    @Test
    fun `no key at all is Unknown`() {
        assertEquals("Unknown", KeyAlgorithmLabel.lookupCard(KeyAlgorithm.UNKNOWN, null))
    }

    // 4.8.5 RC2 (item 10): a label that names an encryption subkey gets the
    // primary in front of it on the Algorithm row and the badge.

    private fun pqc(name: String): String =
        javaClass.getResourceAsStream("/pqc/$name")!!.use { String(it.readBytes(), Charsets.UTF_8) }

    @Test
    fun `an Ed25519 key with a v4 ML-KEM-768 subkey names its primary`() {
        val asc = pqc("rfc9980-a2-v4-ed25519-mlkem768-pub.asc")
        assertEquals(
            "Ed25519 + ML-KEM-768+X25519 (v4)",
            KeyAlgorithmLabel.full(KeyAlgorithm.MLKEM768_X25519_V4, "item10-a2", asc)
        )
        assertEquals(
            "Ed25519 + ML-KEM-768 v4",
            KeyAlgorithmLabel.badge(KeyAlgorithm.MLKEM768_X25519_V4, "item10-a2", asc)
        )
    }

    @Test
    fun `an RSA primary is named in front of the ML-KEM label`() {
        val asc = svc.generateKeyPair("Rsa", "rsa@example.test", KeyAlgorithm.RSA_2048, null).armoredPublicKey
        assertEquals(
            "RSA 2048 + ML-KEM-768+X25519 (v4)",
            KeyAlgorithmLabel.full(KeyAlgorithm.MLKEM768_X25519_V4, "item10-rsa", asc)
        )
        assertEquals(
            "RSA 2048 + ML-KEM-768 v4",
            KeyAlgorithmLabel.badge(KeyAlgorithm.MLKEM768_X25519_V4, "item10-rsa", asc)
        )
    }

    @Test
    fun `a v6 Ed25519 key with an ML-KEM-768 subkey names its primary`() {
        val asc = pqc("rfc9580-pqc-sample-key.asc")
        assertEquals(
            "Ed25519 + ML-KEM-768+X25519 (v6)",
            KeyAlgorithmLabel.full(KeyAlgorithm.MLKEM768_X25519_V6, "item10-v6", asc)
        )
        assertEquals(
            "Ed25519 + ML-KEM-768 v6",
            KeyAlgorithmLabel.badge(KeyAlgorithm.MLKEM768_X25519_V6, "item10-v6", asc)
        )
    }

    @Test
    fun `an ML-DSA key already names its primary and is unchanged`() {
        val asc = pqc("rfc9980-a3-mldsa65-ed25519-cert.asc")
        assertEquals(
            KeyAlgorithm.MLDSA65_ED25519_V6.displayName,
            KeyAlgorithmLabel.full(KeyAlgorithm.MLDSA65_ED25519_V6, "item10-mldsa", asc)
        )
        assertEquals(
            KeyAlgorithm.MLDSA65_ED25519_V6.shortName,
            KeyAlgorithmLabel.badge(KeyAlgorithm.MLDSA65_ED25519_V6, "item10-mldsa", asc)
        )
    }

    @Test
    fun `the primary is read from its own packet when the ring does not parse`() {
        val primary = KeyAlgorithmLabel.primaryPacketOf(pqc("rfc9980-a2-v4-ed25519-mlkem768-pub.asc"))
        assertEquals("Ed25519", primary?.let { KeyAlgorithmLabel.of(it) })
        assertEquals(null, KeyAlgorithmLabel.primaryPacketOf("not a key"))
    }

    @Test
    fun `every KeyAlgorithm value is sorted as naming the primary or an encryption subkey`() {
        val namesPrimary = setOf(
            KeyAlgorithm.RSA_2048, KeyAlgorithm.RSA_3072, KeyAlgorithm.RSA_4096, KeyAlgorithm.RSA_8192,
            KeyAlgorithm.ED25519_CV25519, KeyAlgorithm.V6_ED25519, KeyAlgorithm.V6_ED448,
            KeyAlgorithm.ECDSA, KeyAlgorithm.ECDSA_NIST_P256, KeyAlgorithm.ECDSA_NIST_P384,
            KeyAlgorithm.ECDSA_NIST_P521, KeyAlgorithm.ECDSA_BRAINPOOL_P256, KeyAlgorithm.ECDSA_BRAINPOOL_P384,
            KeyAlgorithm.ECDSA_BRAINPOOL_P512, KeyAlgorithm.ECDSA_SECP256K1,
            KeyAlgorithm.MLDSA65_ED25519_V6, KeyAlgorithm.MLDSA87_ED448_V6,
            KeyAlgorithm.UNKNOWN,
        )
        val subkey = KeyAlgorithmLabel.NAMES_ENCRYPTION_SUBKEY
        assertEquals("sorted both ways", emptySet<KeyAlgorithm>(), namesPrimary intersect subkey)
        assertEquals("not sorted yet", emptySet<KeyAlgorithm>(), KeyAlgorithm.values().toSet() - namesPrimary - subkey)
    }
}
