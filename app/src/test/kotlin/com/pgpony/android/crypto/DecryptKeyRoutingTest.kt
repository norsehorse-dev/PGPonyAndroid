// DecryptKeyRoutingTest.kt
// PGPony Android 4.8.6 (item 1): a message to a security key and to a key on
// the phone opens with the key on the phone.

package com.pgpony.android.crypto

import com.pgpony.android.crypto.card.KeyToCard
import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.PGPSecretKeyRing
import org.bouncycastle.openpgp.operator.jcajce.JcaKeyFingerprintCalculator
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream

class DecryptKeyRoutingTest {

    private val aid = KeyToCard.hexToBytes("D2760001240103040006123456780000")

    private class Keys(val public: PGPPublicKeyRing, val secret: PGPSecretKeyRing)

    private fun keyPair(name: String): Keys {
        val gen = PGPCryptoService.shared.generateKeyPair(
            name, "$name@pgpony.app", KeyAlgorithm.ED25519_CV25519, passphrase = null
        )
        return Keys(
            PGPPublicKeyRing(ByteArrayInputStream(gen.publicKeyData), JcaKeyFingerprintCalculator()),
            PGPSecretKeyRing(ByteArrayInputStream(gen.privateKeyData), JcaKeyFingerprintCalculator())
        )
    }

    /** The key ID a message to [ring] names: its encryption subkey. */
    private fun recipientId(ring: PGPPublicKeyRing): Long =
        ring.publicKeys.asSequence().first { !it.isMasterKey }.keyID

    private fun allOnCard(secret: PGPSecretKeyRing): PGPSecretKeyRing {
        var stubs = secret
        for (sk in secret.secretKeys.asSequence().toList()) {
            stubs = PGPSecretKeyRing.insertSecretKey(stubs, KeyToCard.divertToCardStub(sk, aid))
        }
        return stubs
    }

    @Test
    fun aKeyOnThePhoneThatTheMessageNamesIsHeld() {
        val mine = keyPair("phone")
        val ids = listOf(recipientId(mine.public))
        assertTrue(DecryptKeyRouting.names(mine.public, ids))
        assertTrue(DecryptKeyRouting.phoneHolds(mine.public, mine.secret, ids))
    }

    @Test
    fun aKeyTheMessageDoesNotNameIsNotARecipient() {
        val mine = keyPair("phone")
        val other = keyPair("other")
        val ids = listOf(recipientId(other.public))
        assertFalse(DecryptKeyRouting.names(mine.public, ids))
        assertFalse(DecryptKeyRouting.phoneHolds(mine.public, mine.secret, ids))
        assertFalse(DecryptKeyRouting.phoneHolds(mine.public, mine.secret, emptyList()))
    }

    @Test
    fun aKeyPairWhoseSecretsAreOnACardIsNotHeld() {
        val mine = keyPair("stubs")
        val ids = listOf(recipientId(mine.public))
        assertTrue(DecryptKeyRouting.names(mine.public, ids))
        assertFalse(DecryptKeyRouting.phoneHolds(mine.public, allOnCard(mine.secret), ids))
    }

    @Test
    fun aSecretRingWithoutTheNamedSubkeyIsNotHeld() {
        val mine = keyPair("partial")
        val id = recipientId(mine.public)
        val without = PGPSecretKeyRing.removeSecretKey(mine.secret, mine.secret.getSecretKey(id))
        assertFalse(DecryptKeyRouting.phoneHolds(mine.public, without, listOf(id)))
    }

    @Test
    fun aKeyWithNoLoadableSecretRingCountsAsBefore() {
        val mine = keyPair("raw")
        assertTrue(DecryptKeyRouting.phoneHolds(mine.public, null, listOf(recipientId(mine.public))))
    }

    @Test
    fun thePhoneKeyWinsAndTheCardIsTheDefaultOnlyWhenAlone() {
        val both = DecryptKeyRouting.route(phoneFingerprint = "PHONE", cardFingerprint = "CARD")
        assertEquals("PHONE", both.selectFingerprint)
        assertFalse(both.useCard)

        val cardOnly = DecryptKeyRouting.route(phoneFingerprint = null, cardFingerprint = "CARD")
        assertEquals("CARD", cardOnly.selectFingerprint)
        assertTrue(cardOnly.useCard)

        val phoneOnly = DecryptKeyRouting.route(phoneFingerprint = "PHONE", cardFingerprint = null)
        assertEquals("PHONE", phoneOnly.selectFingerprint)
        assertFalse(phoneOnly.useCard)

        val neither = DecryptKeyRouting.route(null, null)
        assertNull(neither.selectFingerprint)
        assertFalse(neither.useCard)
    }
}
