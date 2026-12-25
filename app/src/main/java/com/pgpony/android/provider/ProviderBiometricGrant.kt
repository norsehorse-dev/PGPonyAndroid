// ProviderBiometricGrant.kt
// PGPony Android 4.8.6 RC2: "Require fingerprint to sign" and "Require for
// Decryption" for apps linked over the OpenPGP API.
//
// Both settings were only checked on PGPony's own screens, so a mail app
// linked to PGPony (FairEmail, K-9) signed and decrypted without one. The
// service now answers a sign or decrypt request that will use a key on the
// phone with USER_INTERACTION_REQUIRED and a PendingIntent to
// ProviderBiometricActivity, the same way it asks for a passphrase. A
// successful prompt grants that app that operation for [GRANT_MS], which
// covers the client's retry and the passphrase or key picker round trip that
// can follow it, and a mail app that opens one message with a metadata call
// and a decrypt call. After that the next request asks again.
//
// Kept in the :remote_api process, memory only, like ProviderPassphraseCache:
// process death clears every grant.

package com.pgpony.android.provider

object ProviderBiometricGrant {

    /** How long a successful prompt covers the app's requests. */
    const val GRANT_MS = 30 * 1000L

    enum class Purpose { SIGN, DECRYPT }

    private val grants = HashMap<String, Long>()

    /** The clock, replaceable in tests. */
    internal var now: () -> Long = { System.currentTimeMillis() }

    private fun key(callingPackage: String, purpose: Purpose) = "$callingPackage|${purpose.name}"

    /** Record a successful prompt for [callingPackage] and [purpose]. */
    @Synchronized
    fun grant(callingPackage: String, purpose: Purpose) {
        grants[key(callingPackage, purpose)] = now()
    }

    /** True while a prompt for [callingPackage] and [purpose] is within [GRANT_MS]. */
    @Synchronized
    fun isGranted(callingPackage: String, purpose: Purpose): Boolean {
        val at = grants[key(callingPackage, purpose)] ?: return false
        val age = now() - at
        if (age in 0..GRANT_MS) return true
        grants.remove(key(callingPackage, purpose))
        return false
    }

    /** Drop every grant (tests, and a cache clear). */
    @Synchronized
    fun clear() = grants.clear()
}
