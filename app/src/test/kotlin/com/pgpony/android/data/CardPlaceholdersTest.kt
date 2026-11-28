// CardPlaceholdersTest.kt
// PGPony Android: a card that holds only the subkeys of an offline
// Certify-only primary pairs onto the key's one row. Fixture
// /cardlink/offline-primary-pub.asc was made with GnuPG 2.4 (Nov 2026): an
// Ed25519 certify-only primary with Cv25519 [E], Ed25519 [A] and Ed25519 [S]
// subkeys, the layout of a YubiKey after keytocard of all three subkeys.

package com.pgpony.android.data

import com.pgpony.android.crypto.KeyAlgorithm
import com.pgpony.android.crypto.PGPCryptoService
import org.bouncycastle.util.encoders.Hex
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class CardPlaceholdersTest {

    private val primary = "3969420A415429D53C06141404AC49F596265203"
    private val enc = "9DFFD873D85ED5848948C87894B1951C28C67688"
    private val auth = "B6E89D688BB5649E44264B3A81F9B7B1394DA8A5"
    private val sign = "BEDADAF21CED7A48F02E0E359EEE3AD89A1F0946"

    private fun row(id: String, fp: String, vararg edits: (PGPKeyEntity) -> PGPKeyEntity): PGPKeyEntity =
        edits.fold(
            PGPKeyEntity(
                id = id, fingerprint = fp, userID = id, userName = id, userEmail = "",
                algorithm = KeyAlgorithm.ED25519_CV25519, isKeyPair = false, createdAt = 1_000L
            )
        ) { e, f -> f(e) }

    /** What a scan of the card stores before its key is in the keyring. */
    private fun placeholder(id: String = "card") = row(id, sign.lowercase(), {
        it.copy(
            isCardBacked = true, cardSerial = "00FB0A5E", cardAid = "D2760001240103040006", cardManufacturer = "Yubico",
            cardSigFingerprint = sign.lowercase(), cardDecFingerprint = enc.lowercase(), cardAuthFingerprint = auth.lowercase()
        )
    })

    private fun ringFingerprints(): Set<String> {
        val text = javaClass.getResourceAsStream("/cardlink/offline-primary-pub.asc")!!.use { it.readBytes() }
            .toString(Charsets.US_ASCII)
        val ring = PGPCryptoService.shared.importArmoredKey(text).publicKeyRing!!
        return ring.publicKeys.asSequence().map { Hex.toHexString(it.fingerprint).uppercase() }.toSet()
    }

    @Test
    fun `the imported certificate holds every key on the card, under the primary`() {
        val fps = ringFingerprints()
        assertEquals(setOf(primary, enc, auth, sign), fps)
        assertTrue("the Signature slot holds a subkey, not the primary", sign != primary)
    }

    @Test
    fun `the card's placeholder is found by any slot, whatever the case`() {
        val card = placeholder()
        val key = row("key", primary, { it.copy(armoredPublicKey = "armor") })
        assertEquals("card", CardPlaceholders.placeholderFor(listOf(key, card), ringFingerprints())?.id)
        assertEquals("card", CardPlaceholders.placeholderFor(listOf(card), setOf(auth))?.id)
    }

    @Test
    fun `a card row that has a certificate, or another card's placeholder, is not the placeholder`() {
        val linked = placeholder().copy(armoredPublicKey = "armor")
        assertFalse(CardPlaceholders.isPlaceholder(linked))
        assertNull(CardPlaceholders.placeholderFor(listOf(linked), ringFingerprints()))
        val other = placeholder("other").copy(
            cardSigFingerprint = "AA".repeat(20), cardDecFingerprint = null, cardAuthFingerprint = null
        )
        assertNull(CardPlaceholders.placeholderFor(listOf(other), ringFingerprints()))
    }

    @Test
    fun `the key's row takes the card link and keeps its own identity`() {
        val key = row("key", primary, { it.copy(armoredPublicKey = "armor", notes = "mine", trustLevel = TrustLevel.ULTIMATE) })
        val linked = CardPlaceholders.carryCard(key, placeholder())
        assertEquals("key", linked.id)
        assertEquals(primary, linked.fingerprint)
        assertEquals("armor", linked.armoredPublicKey)
        assertEquals("mine", linked.notes)
        assertEquals(TrustLevel.ULTIMATE, linked.trustLevel)
        assertTrue(linked.isCardBacked)
        assertEquals("00FB0A5E", linked.cardSerial)
        assertEquals(setOf(sign, enc, auth), CardPlaceholders.slotFingerprints(linked))
    }
}
