// CardPinLengthTest.kt
// PGPony Android 4.8.4 (item 4): security key PIN fields take any characters
// and count the UTF-8 bytes the card counts.

package com.pgpony.android.ui.card

import org.junit.Assert.assertEquals
import org.junit.Test

class CardPinLengthTest {

    @Test
    fun `a PIN is as long as its UTF-8 bytes`() {
        assertEquals(6, cardPinLength("123456"))
        assertEquals(8, cardPinLength("Abc123xy"))
        assertEquals(7, cardPinLength("abc12é"))
        assertEquals(0, cardPinLength(""))
    }
}
