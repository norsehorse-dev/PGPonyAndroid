// ProviderBiometricGrantTest.kt
// PGPony Android 4.8.6 RC2: the grant a linked app gets from the fingerprint
// prompt covers that app and that operation for ProviderBiometricGrant.GRANT_MS,
// and nothing else.

package com.pgpony.android.provider

import org.junit.After
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

class ProviderBiometricGrantTest {

    private var clock = 1_000_000L

    @Before
    fun setUp() {
        ProviderBiometricGrant.clear()
        ProviderBiometricGrant.now = { clock }
    }

    @After
    fun tearDown() {
        ProviderBiometricGrant.clear()
        ProviderBiometricGrant.now = { System.currentTimeMillis() }
    }

    @Test
    fun `no prompt, no grant`() {
        assertFalse(ProviderBiometricGrant.isGranted("eu.faircode.email", ProviderBiometricGrant.Purpose.SIGN))
    }

    @Test
    fun `a prompt covers the retry and expires`() {
        ProviderBiometricGrant.grant("eu.faircode.email", ProviderBiometricGrant.Purpose.SIGN)
        assertTrue(ProviderBiometricGrant.isGranted("eu.faircode.email", ProviderBiometricGrant.Purpose.SIGN))
        clock += ProviderBiometricGrant.GRANT_MS
        assertTrue(ProviderBiometricGrant.isGranted("eu.faircode.email", ProviderBiometricGrant.Purpose.SIGN))
        clock += 1
        assertFalse(ProviderBiometricGrant.isGranted("eu.faircode.email", ProviderBiometricGrant.Purpose.SIGN))
    }

    @Test
    fun `a grant is for one app and one operation`() {
        ProviderBiometricGrant.grant("eu.faircode.email", ProviderBiometricGrant.Purpose.SIGN)
        assertFalse(ProviderBiometricGrant.isGranted("eu.faircode.email", ProviderBiometricGrant.Purpose.DECRYPT))
        assertFalse(ProviderBiometricGrant.isGranted("com.fsck.k9", ProviderBiometricGrant.Purpose.SIGN))
    }

    @Test
    fun `a clock that went backwards does not grant`() {
        ProviderBiometricGrant.grant("eu.faircode.email", ProviderBiometricGrant.Purpose.DECRYPT)
        clock -= 5_000
        assertFalse(ProviderBiometricGrant.isGranted("eu.faircode.email", ProviderBiometricGrant.Purpose.DECRYPT))
    }
}
