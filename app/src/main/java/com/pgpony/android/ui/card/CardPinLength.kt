// CardPinLength.kt
// PGPony Android 4.8.4 (item 4): an OpenPGP card PIN is any bytes, and PGPony
// sends it as UTF-8 (as GnuPG does). The card's minimum and maximum count
// those bytes, so PGPony's PIN fields count them too, and take any character.

package com.pgpony.android.ui.card

/** The length of [pin] as the card counts it: its UTF-8 bytes. */
internal fun cardPinLength(pin: String): Int = pin.toByteArray(Charsets.UTF_8).size
