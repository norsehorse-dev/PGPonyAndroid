// Rsa3072KeygenTest.kt
// PGPony Android 4.9.0 (item 15): RSA 3072 in Generate Key Pair, the composer
// and Add subkey.

package com.pgpony.android.crypto

import com.pgpony.android.crypto.ClassicalSubkeyGen.Capability
import com.pgpony.android.crypto.ClassicalSubkeyGen.ClassicalSubkeyType
import com.pgpony.android.crypto.card.CardAlgorithmAttributes
import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.PGPSecretKeyRing
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class Rsa3072KeygenTest {

    private val svc = PGPCryptoService.shared

    @Test
    fun `a generated key is 3072 bits throughout, encrypts and signs`() {
        val g = svc.generateKeyPair("Rsa", "rsa@example.test", KeyAlgorithm.RSA_3072, "p")
        val sec = PGPSecretKeyRing(g.privateKeyData, BcKeyFingerprintCalculator())
        val pub = PGPPublicKeyRing(g.publicKeyData, BcKeyFingerprintCalculator())
        assertEquals(listOf(3072, 3072), pub.publicKeys.asSequence().map { it.bitStrength }.toList())
        assertEquals(KeyAlgorithm.RSA_3072, svc.detectAlgorithm(pub.publicKey))
        val msg = svc.encrypt("three".toByteArray(), listOf(pub))
        assertArrayEquals("three".toByteArray(), svc.decrypt(msg, listOf(sec), "p").data)
        val signed = SigningService.shared.signClear("three", sec, "p")
        assertTrue(VerifyService.shared.verifyClearSigned(signed, listOf(pub)) is VerificationResult.Verified)
    }

    @Test
    fun `subkeys match the primary's size`() {
        assertEquals(ClassicalSubkeyType.RSA_3072_AUTH, ClassicalSubkeyGen.authTypeFor(KeyAlgorithm.RSA_3072))
        assertEquals(AddSubkeyChoice.Classical(ClassicalSubkeyType.RSA_3072_SIGN), AddSubkeyChoice.signingFor(KeyAlgorithm.RSA_3072))
        assertEquals(AddSubkeyChoice.Classical(ClassicalSubkeyType.RSA_3072_ENCRYPT), AddSubkeyChoice.defaultEncryptionFor(KeyAlgorithm.RSA_3072))
        assertEquals(AddSubkeyChoice.Base.V4_OTHER, AddSubkeyChoice.composerBaseFor(KeyAlgorithm.RSA_3072))
        for (bits in listOf(2048, 3072, 4096)) for (c in Capability.entries) {
            assertEquals(bits, ClassicalSubkeyType.rsa(bits, c)!!.rsaBits)
        }
        val key = PGPSecretKeyRing(
            svc.generateKeyPair("Ed", "ed@example.test", KeyAlgorithm.ED25519_CV25519, null).privateKeyData, BcKeyFingerprintCalculator()
        )
        val added = ClassicalSubkeyGen.addSubkey(key, ClassicalSubkeyType.RSA_3072_ENCRYPT, null)
        assertEquals(3072, added.publicKeys.asSequence().last().bitStrength)
    }

    @Test
    fun `a card's 3072-bit slot is labelled RSA 3072`() {
        fun of(bits: Int) = CardAlgorithmAttributes.parse(
            byteArrayOf(1, (bits shr 8).toByte(), bits.toByte(), 0, 32, 0)
        )!!.mappedAlgorithm
        assertEquals(KeyAlgorithm.RSA_2048, of(2048))
        assertEquals(KeyAlgorithm.RSA_3072, of(3072))
        assertEquals(KeyAlgorithm.RSA_4096, of(4096))
    }
}
