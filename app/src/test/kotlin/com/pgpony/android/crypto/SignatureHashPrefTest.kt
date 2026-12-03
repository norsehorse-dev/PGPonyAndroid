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
}
