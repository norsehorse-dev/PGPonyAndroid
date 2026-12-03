// ApiCompositeDecryptTest.kt
// PGPony Android 4.8.3 (#116): a message to an ML-DSA key's ML-KEM subkey, or
// to a v4 key's ML-KEM-768 subkey, decrypted in PGPony but not through the
// OpenPGP API (FairEmail, K-9, Thunderbird). Neither key is a Bouncy Castle
// ring, and the API's decrypt offered only rings. It now picks the raw key the
// message names (CompositeDecryptor.addressedRawRings), asks for that key's
// passphrase, and hands the raw key to decryptStream as the in-app decrypt
// does. These run those steps.
//
// 4.8.4: 4.8.3 still failed on a phone with any other key pair. Bouncy Castle
// reads no recipient key ID from these session-key packets, and with none the
// API counted every ring as addressed, so it never got to the raw key. The
// raw key the message names is now found first; the key-ID check below pins
// why it has to be.

package com.pgpony.android.crypto.pqc

import com.pgpony.android.crypto.KeyAlgorithm
import com.pgpony.android.crypto.PGPCryptoService
import com.pgpony.android.crypto.SecretKeyCheck
import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.operator.jcajce.JcaKeyFingerprintCalculator
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream

class ApiCompositeDecryptTest {

    private val svc = PGPCryptoService.shared
    private val pass = "api pass"

    private fun mldsa(name: String): ByteArray =
        CompositeKeyFacade.reprotect(
            CompositePrimaryKeyGen.assemble("$name <${name.lowercase()}@pgpony.app>", CompositeSignSuite.MLDSA65_ED25519),
            null, pass.toCharArray()
        )

    private fun decryptLikeTheApi(message: ByteArray, raw: ByteArray, passphrase: String): ByteArray {
        val out = ByteArrayOutputStream()
        svc.decryptStream(
            input = ByteArrayInputStream(message),
            output = out,
            secretKeyRings = emptyList(),
            passphrase = passphrase,
            compositePrimaryRings = listOf(raw)
        )
        return out.toByteArray()
    }

    @Test
    fun `a message to an ML-DSA key's ML-KEM subkey finds that key and opens`() {
        val other = mldsa("Other")
        val mine = mldsa("Mine")
        val recipient = CompositeKeyFacade.encryptionSubkeyRing(CompositeKeyFacade.publicRingOf(mine))!!
        val pt = "from a mail app".toByteArray()
        val message = svc.encrypt(pt, listOf(recipient))

        assertEquals(listOf(1), CompositeDecryptor.addressedRawRings(message, listOf(other, mine)))
        assertTrue("no recipient key IDs from Bouncy Castle", svc.recipientKeyIDs(message).isEmpty())
        assertTrue(SecretKeyCheck.exportNeedsPassphrase(mine))
        assertTrue(SecretKeyCheck.passphraseUnlocks(mine, pass.toCharArray()))
        assertFalse(SecretKeyCheck.passphraseUnlocks(mine, "wrong".toCharArray()))
        assertArrayEquals(pt, decryptLikeTheApi(message, mine, pass))
    }

    @Test
    fun `a message to a v4 key's ML-KEM-768 subkey finds that key and opens`() {
        val base = svc.importKeyData(
            svc.generateKeyPair("V4", "v4@example.test", KeyAlgorithm.ED25519_CV25519, null).privateKeyData
        ).secretKeyRing!!
        val rings = CompositeKeyGen.addV4Algo35SubkeyRings(base)
        val subBody = CompositeKeyFacade.v4Algo35SubkeyBody(rings.publicRaw)!!
        val recipient = V4Algo35Recipient(
            CompositeKeyFacade.v4Algo35PublicMaterial(subBody),
            CompositeKeyFacade.v4Algo35SubkeyFingerprint(subBody)
        )
        val pt = "v4 interop through the API".toByteArray()
        val message = svc.encrypt(data = pt, recipientPublicKeys = emptyList(), armor = true, v4Algo35Recipients = listOf(recipient))

        assertTrue(svc.recipientKeyIDs(message).isEmpty())
        assertEquals(listOf(1), CompositeDecryptor.addressedRawRings(message, listOf(mldsa("Other"), rings.secretRaw)))
        assertArrayEquals(pt, decryptLikeTheApi(message, rings.secretRaw, ""))
    }

    @Test
    fun `a message to an ML-DSA-87 key's ML-KEM-1024 subkey finds that key and opens`() {
        val mine = CompositeKeyFacade.reprotect(
            CompositePrimaryKeyGen.assemble("Big <big@pgpony.app>", CompositeSignSuite.MLDSA87_ED448),
            null, pass.toCharArray()
        )
        val recipient = CompositeKeyFacade.encryptionSubkeyRing(CompositeKeyFacade.publicRingOf(mine))!!
        val pt = "ML-KEM-1024 from a mail app".toByteArray()
        val message = svc.encrypt(pt, listOf(recipient))
        assertTrue(svc.recipientKeyIDs(message).isEmpty())
        assertEquals(listOf(1), CompositeDecryptor.addressedRawRings(message, listOf(mldsa("Other"), mine)))
        assertArrayEquals(pt, decryptLikeTheApi(message, mine, pass))
    }

    @Test
    fun `a classical message names no raw key`() {
        val g = svc.generateKeyPair("Plain", "plain@example.test", KeyAlgorithm.ED25519_CV25519, null)
        val pub = PGPPublicKeyRing(ByteArrayInputStream(g.publicKeyData), JcaKeyFingerprintCalculator())
        val message = svc.encrypt("classical".toByteArray(), listOf(pub))
        assertTrue(CompositeDecryptor.addressedRawRings(message, listOf(mldsa("Other"))).isEmpty())
        assertTrue(CompositeDecryptor.addressedRawRings(message, emptyList()).isEmpty())
    }
}
