// SignatureHashPrefTest.kt
// PGPony Android 4.8.4 (item 7): Settings > Signature hash. With SHA-512
// chosen, clear-signed and detached signatures by a key on the phone use
// SHA-512 and the Hash: header says so; with the default they use SHA-256 as
// before; an ECDSA P-384 key still signs with SHA-384 when SHA-256 is chosen.

package com.pgpony.android.crypto

import org.bouncycastle.bcpg.ArmoredInputStream
import org.bouncycastle.bcpg.HashAlgorithmTags
import org.bouncycastle.openpgp.PGPSecretKeyRing
import org.bouncycastle.openpgp.PGPSignatureList
import org.bouncycastle.openpgp.bc.BcPGPObjectFactory
import org.bouncycastle.openpgp.operator.jcajce.JcaKeyFingerprintCalculator
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.File
import java.nio.file.Files

class SignatureHashPrefTest {

    private val svc = PGPCryptoService.shared
    private lateinit var dir: File

    @Before
    fun setUp() {
        dir = Files.createTempDirectory("sighash").toFile()
        SignatureHashPref.dirOverride = dir
    }

    @After
    fun tearDown() {
        SignatureHashPref.dirOverride = null
        dir.deleteRecursively()
    }

    private fun ring(alg: KeyAlgorithm): PGPSecretKeyRing {
        val g = svc.generateKeyPair("Hash", "hash@example.test", alg, "p")
        return PGPSecretKeyRing(ByteArrayInputStream(g.privateKeyData), JcaKeyFingerprintCalculator())
    }

    private fun detachedHash(armored: ByteArray): Int {
        val bin = ArmoredInputStream(ByteArrayInputStream(armored)).use { it.readBytes() }
        return (BcPGPObjectFactory(bin).nextObject() as PGPSignatureList)[0].hashAlgorithm
    }

    @Test
    fun `the setting is stored and read back`() {
        assertEquals(HashAlgorithmTags.SHA256, SignatureHashPref.current())
        SignatureHashPref.set(HashAlgorithmTags.SHA512)
        assertEquals(HashAlgorithmTags.SHA512, SignatureHashPref.current())
        SignatureHashPref.set(HashAlgorithmTags.SHA1)
        assertEquals(HashAlgorithmTags.SHA512, SignatureHashPref.current())
        SignatureHashPref.set(HashAlgorithmTags.SHA256)
        assertEquals(HashAlgorithmTags.SHA256, SignatureHashPref.current())
        SignatureHashPref.set(HashAlgorithmTags.SHA512)
        SignatureHashPref.clearAll()
        assertEquals(HashAlgorithmTags.SHA256, SignatureHashPref.current())
    }

    @Test
    fun `Ed25519 signs with the chosen hash`() {
        val r = ring(KeyAlgorithm.ED25519_CV25519)
        val data = "hash me".toByteArray()
        assertEquals(HashAlgorithmTags.SHA256, detachedHash(SigningService.shared.signDetached(data, r, "p")))
        assertTrue(SigningService.shared.signClear("hash me", r, "p").contains("Hash: SHA256"))
        SignatureHashPref.set(HashAlgorithmTags.SHA512)
        assertEquals(HashAlgorithmTags.SHA512, detachedHash(SigningService.shared.signDetached(data, r, "p")))
        assertTrue(SigningService.shared.signClear("hash me", r, "p").contains("Hash: SHA512"))
    }

    @Test
    fun `ECDSA P-384 keeps SHA-384 when SHA-256 is chosen`() {
        val r = ring(KeyAlgorithm.ECDSA_NIST_P384)
        assertEquals(HashAlgorithmTags.SHA384, detachedHash(SigningService.shared.signDetached("x".toByteArray(), r, "p")))
        SignatureHashPref.set(HashAlgorithmTags.SHA512)
        assertEquals(HashAlgorithmTags.SHA512, detachedHash(SigningService.shared.signDetached("x".toByteArray(), r, "p")))
    }

    // 4.9.0 (item 5): SHA-384 and SHA-3 for every classical key type.

    @Test
    fun `every choice is stored, read back and signs on each key type`() {
        val names = mapOf(
            HashAlgorithmTags.SHA256 to "SHA256", HashAlgorithmTags.SHA384 to "SHA384", HashAlgorithmTags.SHA512 to "SHA512",
            HashAlgorithmTags.SHA3_256 to "SHA3-256", HashAlgorithmTags.SHA3_512 to "SHA3-512"
        )
        assertEquals(names.keys.toList(), SignatureHashPref.CHOICES)
        val keys = listOf(
            KeyAlgorithm.ED25519_CV25519, KeyAlgorithm.V6_ED25519, KeyAlgorithm.RSA_2048, KeyAlgorithm.ECDSA_NIST_P256
        ).associateWith { ring(it) }
        for ((hash, name) in names) {
            SignatureHashPref.set(hash)
            assertEquals(hash, SignatureHashPref.current())
            for ((alg, r) in keys) {
                val pub = org.bouncycastle.openpgp.PGPPublicKeyRing(r.publicKeys.asSequence().toList())
                val sig = SigningService.shared.signDetached("hash me".toByteArray(), r, "p")
                assertEquals("$alg $name", hash, detachedHash(sig))
                assertTrue("$alg $name", VerifyService.shared.verifyDetached(sig, "hash me".toByteArray(), listOf(pub)) is VerificationResult.Verified)
                val clear = SigningService.shared.signClear("hash me", r, "p")
                assertTrue("$alg $name", clear.contains("Hash: $name"))
                assertTrue("$alg $name", VerifyService.shared.verifyClearSigned(clear, listOf(pub)) is VerificationResult.Verified)
            }
        }
    }

    @Test
    fun `a SHA-3 hash too short for the curve becomes SHA3-512`() {
        val p384 = ring(KeyAlgorithm.ECDSA_NIST_P384).publicKey
        val p521 = ring(KeyAlgorithm.ECDSA_NIST_P521).publicKey
        val p256 = ring(KeyAlgorithm.ECDSA_NIST_P256).publicKey
        assertEquals(HashAlgorithmTags.SHA3_256, EcCurveOid.signatureHash(p256, HashAlgorithmTags.SHA3_256))
        assertEquals(HashAlgorithmTags.SHA3_512, EcCurveOid.signatureHash(p384, HashAlgorithmTags.SHA3_256))
        assertEquals(HashAlgorithmTags.SHA3_512, EcCurveOid.signatureHash(p521, HashAlgorithmTags.SHA3_512))
        assertEquals(HashAlgorithmTags.SHA512, EcCurveOid.signatureHash(p521, HashAlgorithmTags.SHA384))
        assertEquals(HashAlgorithmTags.SHA384, EcCurveOid.signatureHash(p384, HashAlgorithmTags.SHA384))
    }

    @Test
    fun `the ML-DSA choice is kept apart and cleared with the other`() {
        assertEquals(null, SignatureHashPref.postQuantum())
        SignatureHashPref.setPostQuantum(HashAlgorithmTags.SHA3_512)
        assertEquals(HashAlgorithmTags.SHA3_512, SignatureHashPref.postQuantum())
        assertEquals(HashAlgorithmTags.SHA256, SignatureHashPref.current())
        SignatureHashPref.setPostQuantum(HashAlgorithmTags.SHA384)
        assertEquals("only the choices offered", HashAlgorithmTags.SHA3_512, SignatureHashPref.postQuantum())
        SignatureHashPref.setPostQuantum(null)
        assertEquals(null, SignatureHashPref.postQuantum())
        SignatureHashPref.setPostQuantum(HashAlgorithmTags.SHA3_256)
        SignatureHashPref.clearAll()
        assertEquals(null, SignatureHashPref.postQuantum())
    }
}
