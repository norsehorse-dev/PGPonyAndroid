// CardPlaceholders.kt
// PGPony Android: which keyring row a scanned OpenPGP card belongs to.
//
// With an offline Certify-only primary, the card holds subkeys only, so the
// Signature slot's fingerprint is a subkey's. A scan before the key is in the
// keyring stores a placeholder keyed by that fingerprint (card-backed, no
// certificate). Once the certificate that binds those subkeys is in the
// keyring, the card belongs to that row, under its primary fingerprint, and
// the placeholder is a duplicate. Pure, so the choice is tested on the JVM.

package com.pgpony.android.data

object CardPlaceholders {

    /** A scanned card's row that has no certificate yet. */
    fun isPlaceholder(e: PGPKeyEntity): Boolean = e.isCardBacked && e.armoredPublicKey == null

    /** The slot fingerprints [e] records for its card, upper case. */
    fun slotFingerprints(e: PGPKeyEntity): Set<String> =
        listOfNotNull(e.cardSigFingerprint, e.cardDecFingerprint, e.cardAuthFingerprint)
            .mapTo(HashSet()) { it.uppercase() }

    /** The placeholder in [rows] with a slot whose key is one of [ringFingerprints]. */
    fun placeholderFor(rows: List<PGPKeyEntity>, ringFingerprints: Set<String>): PGPKeyEntity? {
        val wanted = ringFingerprints.mapTo(HashSet()) { it.uppercase() }
        return rows.firstOrNull { isPlaceholder(it) && slotFingerprints(it).any { fp -> fp in wanted } }
    }

    /** [target] linked to the card that [from] is linked to. */
    fun carryCard(target: PGPKeyEntity, from: PGPKeyEntity): PGPKeyEntity = target.copy(
        isCardBacked = true,
        cardSerial = from.cardSerial,
        cardAid = from.cardAid,
        cardManufacturer = from.cardManufacturer,
        cardSigFingerprint = from.cardSigFingerprint,
        cardDecFingerprint = from.cardDecFingerprint,
        cardAuthFingerprint = from.cardAuthFingerprint
    )
}
