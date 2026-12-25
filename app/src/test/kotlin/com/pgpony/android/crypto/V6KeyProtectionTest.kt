// V6KeyProtectionTest.kt
// PGPony Android, 4.8.6 RC2 (#149): a new v6 key with a passphrase is protected
// with AEAD (OCB, AES-256) and Argon2id, as a passphrase change protects one.
// It was CFB with an iterated and salted S2K.

package com.pgpony.android.crypto

import org.bouncycastle.bcpg.AEADAlgorithmTags
import org.bouncycastle.bcpg.S2K
import org.bouncycastle.bcpg.SecretKeyPacket
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags
import org.bouncycastle.openpgp.PGPSecretKeyRing
import org.bouncycastle.openpgp.operator.jcajce.JcaKeyFingerprintCalculator
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayInputStream

class V6KeyProtectionTest {

    private val svc = PGPCryptoService.shared
    private val pass = "correct horse battery staple"

    private fun secret(alg: KeyAlgorithm, passphrase: String?): PGPSecretKeyRing {
        val g = svc.generateKeyPair("V6", "v6@pgpony.app", alg, passphrase, null)
        return PGPSecretKeyRing(ByteArrayInputStream(g.privateKeyData), JcaKeyFingerprintCalculator())
    }

    private fun assertAead(ring: PGPSecretKeyRing, what: String) {
        for (k in ring.secretKeys) {
            val id = "$what, algorithm ${k.publicKey.algorithm}"
            assertEquals("$id: S2K usage", SecretKeyPacket.USAGE_AEAD, k.s2KUsage)
            assertEquals("$id: S2K type", S2K.ARGON_2, k.s2K.type)
            assertEquals("$id: cipher", SymmetricKeyAlgorithmTags.AES_256, k.keyEncryptionAlgorithm)
            assertEquals("$id: AEAD", AEADAlgorithmTags.OCB, k.aeadKeyEncryptionAlgorithm)
            assertEquals("$id: memory", S2K.Argon2Params.memoryConstrainedParameters().memSizeExp, k.s2K.memorySizeExponent)
        }
    }

    @Test
    fun `a new v6 key has every secret under OCB and Argon2id, and unlocks`() {
        val ring = secret(KeyAlgorithm.V6_ED25519, pass)
        assertEquals(3, ring.secretKeys.asSequence().count())
        assertAead(ring, "v6 Ed25519")
        KeyPolicy.requireAcceptableProtection(ring)
        for (k in ring.secretKeys) {
            assertNotNull(SecretKeyUnlock.extract(k, pass.toCharArray()))
            try {
                SecretKeyUnlock.extract(k, "wrong".toCharArray())
                fail("a wrong passphrase must not unlock")
            } catch (e: Exception) {
            }
        }
    }

    @Test
    fun `it signs and decrypts with its passphrase`() {
        val g = svc.generateKeyPair("V6", "v6@pgpony.app", KeyAlgorithm.V6_ED25519, pass, null)
        val sec = svc.importKeyData(g.privateKeyData).secretKeyRing!!
        val pub = svc.importKeyData(g.publicKeyData).publicKeyRing!!
        val text = "new protection".toByteArray()
        val sig = String(SigningService.shared.signDetached(text, sec, pass))
        assertTrue(VerifyService.shared.verifyDetached(sig, text, listOf(pub)) is VerificationResult.Verified)
        val ct = svc.encrypt(data = text, recipientPublicKeys = listOf(pub), armor = true)
        assertTrue(svc.decrypt(ct, listOf(sec), pass).data.contentEquals(text))
    }

    @Test
    fun `the ML-KEM v6 keys are protected throughout`() {
        assertAead(secret(KeyAlgorithm.MLKEM768_X25519_V6, pass), "ML-KEM-768")
        assertAead(secret(KeyAlgorithm.MLKEM1024_X448_V6, pass), "ML-KEM-1024")
    }

    @Test
    fun `without a passphrase nothing is protected, and v4 keys keep CFB`() {
        assertTrue(secret(KeyAlgorithm.V6_ED25519, null).secretKeys.asSequence().all { it.s2KUsage == 0 })
        assertTrue(
            secret(KeyAlgorithm.ED25519_CV25519, pass).secretKeys.asSequence()
                .none { it.s2KUsage == 0 || it.s2KUsage == SecretKeyPacket.USAGE_AEAD }
        )
    }
}
