// ScreenshotBlockTest.kt
// PGPony Android 4.8.5 RC2 (item 11): leaving a secure screen clears
// FLAG_SECURE only when Block screenshots is off, so closing the recovery
// code or a pass entry never lifts the app-wide block.

package com.pgpony.android.ui.components

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ScreenshotBlockTest {

    @Test
    fun `with Block screenshots on, leaving a secure screen keeps the flag`() {
        assertFalse(ScreenshotBlock.clearsOnLeave(appWideBlock = true))
    }

    @Test
    fun `with Block screenshots off, leaving a secure screen clears the flag`() {
        assertTrue(ScreenshotBlock.clearsOnLeave(appWideBlock = false))
    }
}
