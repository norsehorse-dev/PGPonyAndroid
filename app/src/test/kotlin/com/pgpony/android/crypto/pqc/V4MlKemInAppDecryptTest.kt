// V4MlKemInAppDecryptTest.kt
// PGPony Android 4.8.5 (#134): a message encrypted only to a v4 key's
// ML-KEM-768+X25519 subkey failed in the Decrypt tab with "no held composite
// secret key". Bouncy Castle loads such a key without that subkey, so the
// subkey opens only from the raw key, and the in-app decrypts handed raw keys
// over for the ML-DSA keys only (KeyAlgorithm.isCompositeSign). They now use
// KeyAlgorithm.decryptsWithRawKey, which takes the v4 key too.

package com.pgpony.android.crypto.pqc

import com.pgpony.android.crypto.KeyAlgorithm
import com.pgpony.android.crypto.PGPCryptoService
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class V4MlKemInAppDecryptTest {

    private val svc = PGPCryptoService.shared

    @Test
    fun `the v4 ML-KEM key decrypts with its raw key, as the Decrypt tab passes it now`() {
        val base = svc.importKeyData(
            svc.generateKeyPair("V4", "v4@example.test", KeyAlgorithm.ED25519_CV25519, null).privateKeyData
        ).secretKeyRing!!
        val rings = CompositeKeyGen.addV4Algo35SubkeyRings(base)
        val subBody = CompositeKeyFacade.v4Algo35SubkeyBody(rings.publicRaw)!!
        val recipient = V4Algo35Recipient(
            CompositeKeyFacade.v4Algo35PublicMaterial(subBody),
            CompositeKeyFacade.v4Algo35SubkeyFingerprint(subBody)
        )
        val pt = "to the ML-KEM-768 subkey only".toByteArray()
        val armored = String(
            svc.encrypt(data = pt, recipientPublicKeys = emptyList(), armor = true, v4Algo35Recipients = listOf(recipient)),
            Charsets.UTF_8
        )

        // 4.8.4 and earlier: the Bouncy Castle ring alone, no raw key.
        try {
            svc.decryptArmored(armored, listOf(base), null)
            fail("decrypted without the raw key")
        } catch (e: Exception) {
            assertTrue(e.message.orEmpty(), e.message.orEmpty().contains("no held composite secret key"))
        }

        // 4.8.5: the raw key rides along.
        val result = svc.decryptArmored(armored, listOf(base), null, compositePrimaryRings = listOf(rings.secretRaw))
        assertArrayEquals(pt, result.data)
    }

    @Test
    fun `the keys that decrypt with their raw key`() {
        assertTrue(KeyAlgorithm.MLKEM768_X25519_V4.decryptsWithRawKey)
        assertTrue(KeyAlgorithm.MLDSA65_ED25519_V6.decryptsWithRawKey)
        assertTrue(KeyAlgorithm.MLDSA87_ED448_V6.decryptsWithRawKey)
        assertFalse(KeyAlgorithm.ED25519_CV25519.decryptsWithRawKey)
        assertFalse(KeyAlgorithm.MLKEM768_X25519_V6.decryptsWithRawKey)
    }
}
