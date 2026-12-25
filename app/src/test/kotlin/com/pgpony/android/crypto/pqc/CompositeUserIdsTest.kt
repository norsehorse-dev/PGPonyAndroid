// CompositeUserIdsTest.kt
// PGPony Android, 4.8.6 RC2 (#143): every user ID of a key with an ML-DSA
// primary is read, not only the first. Mail apps are answered with the one
// that matches the account, and Bouncy Castle cannot read such a key.

package com.pgpony.android.crypto.pqc

import com.pgpony.android.crypto.KeyAlgorithm
import com.pgpony.android.crypto.PGPCryptoService
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class CompositeUserIdsTest {

    private val first = "First <first@example.test>"
    private val second = "Zweite Identit\u00e4t <second@example.test>"

    @Test
    fun `both user IDs of an ML-DSA key are read, from the pair and its certificate`() {
        for (suite in listOf(CompositeSignSuite.MLDSA65_ED25519, CompositeSignSuite.MLDSA87_ED448)) {
            val two = CompositePrimaryKeyGen.addUserId(CompositePrimaryKeyGen.assemble(first, suite), second)
            assertEquals(listOf(first, second), CompositeKeyFacade.userIdsOf(two))
            assertEquals(listOf(first, second), CompositeKeyFacade.userIdsOf(CompositeKeyFacade.publicRingOf(two)))
        }
    }

    @Test
    fun `a key that is not ML-DSA, or not a key, gives none`() {
        val k = PGPCryptoService.shared.generateKeyPair("A", "a@example.test", KeyAlgorithm.ED25519_CV25519, null)
        assertTrue(CompositeKeyFacade.userIdsOf(k.publicKeyData).isEmpty())
        assertTrue(CompositeKeyFacade.userIdsOf(byteArrayOf(1, 2, 3)).isEmpty())
        assertTrue(CompositeKeyFacade.userIdsOf(ByteArray(0)).isEmpty())
    }
}
