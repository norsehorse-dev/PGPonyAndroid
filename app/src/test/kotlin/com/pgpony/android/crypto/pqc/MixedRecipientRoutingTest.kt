// MixedRecipientRoutingTest.kt
// PGPony Android 4.8.6 (item 2): a message to a classical key and to an ML-KEM
// key. Up to 4.8.5 the one composite session-key packet made the readers that
// report who a message is for return nobody, so a security key among the
// recipients was never offered, and the card's own decrypt stopped on it.

package com.pgpony.android.crypto.pqc

import com.pgpony.android.crypto.KeyAlgorithm
import com.pgpony.android.crypto.PGPCryptoService
import com.pgpony.android.crypto.card.CardDecryptService
import com.pgpony.android.crypto.pass.PassDecryptCoordinator
import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.operator.jcajce.JcaKeyFingerprintCalculator
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream

class MixedRecipientRoutingTest {

    private val svc = PGPCryptoService.shared

    private fun classical(): PGPPublicKeyRing = PGPPublicKeyRing(
        ByteArrayInputStream(
            svc.generateKeyPair("Card", "card@example.test", KeyAlgorithm.ED25519_CV25519, null).publicKeyData
        ),
        JcaKeyFingerprintCalculator()
    )

    private fun encryptionId(ring: PGPPublicKeyRing): Long =
        ring.publicKeys.asSequence().first { !it.isMasterKey }.keyID

    private fun mldsa(suite: CompositeSignSuite): ByteArray =
        CompositePrimaryKeyGen.assemble("PQ <pq@example.test>", suite)

    private fun mlkemRecipient(raw: ByteArray): PGPPublicKeyRing =
        CompositeKeyFacade.encryptionSubkeyRing(CompositeKeyFacade.publicRingOf(raw))!!

    private fun check(message: ByteArray, classicalId: Long, raw: ByteArray) {
        assertEquals(listOf(classicalId), svc.recipientKeyIDs(message))
        val info = svc.inspectEncryptedMessage(message)
        assertEquals(listOf(classicalId), info.addressedKeyIDs)
        assertFalse(info.isSymmetricOnly)
        assertFalse(info.hasHiddenRecipient)
        assertEquals(listOf(classicalId), PassDecryptCoordinator.messageRecipientKeyIds(message))
        assertEquals(listOf(classicalId), CardDecryptService.shared.cardRecipientKeyIds(message))
        // The ML-KEM recipient is still found from its own packet.
        assertEquals(listOf(0), CompositeDecryptor.addressedRawRings(message, listOf(raw)))
    }

    @Test
    fun `a classical recipient beside an ML-KEM-768 one is still named`() {
        val card = classical()
        val raw = mldsa(CompositeSignSuite.MLDSA65_ED25519)
        val pt = "to a card and a post-quantum key".toByteArray()
        check(svc.encrypt(pt, listOf(card, mlkemRecipient(raw))), encryptionId(card), raw)
        check(svc.encrypt(pt, listOf(mlkemRecipient(raw), card), armor = false), encryptionId(card), raw)
    }

    @Test
    fun `a classical recipient beside an ML-KEM-1024 one is still named`() {
        val card = classical()
        val raw = mldsa(CompositeSignSuite.MLDSA87_ED448)
        val pt = "to a card and a post-quantum key".toByteArray()
        check(svc.encrypt(pt, listOf(card, mlkemRecipient(raw))), encryptionId(card), raw)
    }

    @Test
    fun `a message to ML-KEM recipients only names nobody, as before`() {
        val raw = mldsa(CompositeSignSuite.MLDSA65_ED25519)
        val message = svc.encrypt("post-quantum only".toByteArray(), listOf(mlkemRecipient(raw)))
        assertTrue(svc.recipientKeyIDs(message).isEmpty())
        val info = svc.inspectEncryptedMessage(message)
        assertTrue(info.publicKeyIDs.isEmpty())
        assertFalse(info.isSymmetricOnly)
        assertTrue(PassDecryptCoordinator.messageRecipientKeyIds(message).isEmpty())
        assertEquals(emptyList<Long>(), CardDecryptService.shared.cardRecipientKeyIds(message))
    }

    @Test
    fun `a classical message reads as it did`() {
        val card = classical()
        val message = svc.encrypt("classical".toByteArray(), listOf(card))
        assertEquals(listOf(encryptionId(card)), svc.recipientKeyIDs(message))
        assertEquals(listOf(encryptionId(card)), CardDecryptService.shared.cardRecipientKeyIds(message))
    }
}
