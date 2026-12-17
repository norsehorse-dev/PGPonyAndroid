// DecryptKeyRouting.kt
// PGPony Android 4.8.6 (item 1): which of the user's keys a message is opened
// with when more than one of them is a recipient.
//
// Up to 4.8.5 the Decrypt tab and the share sheet looked for a paired security
// key among the recipients first and only looked at the keys on the phone when
// there was none. A message to a security key and to a key pair on the phone
// therefore always asked for the card, with no way to pick the other key. The
// order is now the other way round: a key whose secret is on the phone opens
// the message with no tap, and the card is the default only when no such key
// is a recipient. The card stays selectable in the picker.

package com.pgpony.android.crypto

import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.PGPSecretKeyRing

object DecryptKeyRouting {

    /** True when [ring] carries a key with one of [recipientIds]. */
    fun names(ring: PGPPublicKeyRing, recipientIds: List<Long>): Boolean {
        val keys = ring.publicKeys
        while (keys.hasNext()) {
            if (recipientIds.contains(keys.next().keyID)) return true
        }
        return false
    }

    /**
     * True when the message names a key of [publicRing] whose secret is on the
     * phone. A stub does not count (GnuPG's offline and divert-to-card forms,
     * see [OfflineStub]): a key pair imported with its subkeys on a card names
     * the recipient but cannot open the message here. Nor does a subkey the
     * secret ring leaves out.
     *
     * [secretRing] is null when the stored secret is not a Bouncy Castle ring
     * the caller could load. That key is then taken to be held, as it was
     * before this check existed.
     */
    fun phoneHolds(
        publicRing: PGPPublicKeyRing,
        secretRing: PGPSecretKeyRing?,
        recipientIds: List<Long>
    ): Boolean {
        val named = publicRing.publicKeys.asSequence()
            .map { it.keyID }
            .filter { recipientIds.contains(it) }
            .toList()
        if (named.isEmpty()) return false
        if (secretRing == null) return true
        return named.any { id ->
            val secret = secretRing.getSecretKey(id)
            secret != null && !OfflineStub.isStub(secret)
        }
    }

    /** How the Decrypt screen starts out for a message. */
    data class Route(
        /** The key to select, or null to leave the selection as it is. */
        val selectFingerprint: String?,
        /** True when the screen starts on the PIN and tap flow. */
        val useCard: Boolean
    )

    /**
     * The phone-held recipient wins. The card is the default only when it is
     * the one recipient the user has.
     */
    fun route(phoneFingerprint: String?, cardFingerprint: String?): Route = when {
        phoneFingerprint != null -> Route(phoneFingerprint, useCard = false)
        cardFingerprint != null -> Route(cardFingerprint, useCard = true)
        else -> Route(null, useCard = false)
    }
}
