// PerSendSignChoiceTest.kt
// PGPony Android 4.8.5 (#133): a per-send pick is taken once, by the same app
// and action, within the time it waits.

package com.pgpony.android.provider

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class PerSendSignChoiceTest {

    private var clock = 1_000_000L

    init {
        PerSendSignChoice.now = { clock }
    }

    @After
    fun reset() {
        PerSendSignChoice.clear("app.mail", "sign_and_encrypt")
        PerSendSignChoice.now = { System.currentTimeMillis() }
    }

    @Test
    fun `the next request from the same app and action takes the pick once`() {
        PerSendSignChoice.record("app.mail", "sign_and_encrypt", 42L)
        assertNull(PerSendSignChoice.take("other.app", "sign_and_encrypt"))
        assertNull(PerSendSignChoice.take("app.mail", "cleartext_sign"))
        assertEquals(42L, PerSendSignChoice.take("app.mail", "sign_and_encrypt"))
        assertNull(PerSendSignChoice.take("app.mail", "sign_and_encrypt"))
    }

    @Test
    fun `a pick older than the wait is not used`() {
        PerSendSignChoice.record("app.mail", "sign_and_encrypt", 42L)
        clock += PerSendSignChoice.TTL_MS + 1
        assertNull(PerSendSignChoice.take("app.mail", "sign_and_encrypt"))
    }

    @Test
    fun `clear drops a kept pick`() {
        PerSendSignChoice.record("app.mail", "sign_and_encrypt", 42L)
        PerSendSignChoice.clear("app.mail", "sign_and_encrypt")
        assertNull(PerSendSignChoice.take("app.mail", "sign_and_encrypt"))
    }
}
