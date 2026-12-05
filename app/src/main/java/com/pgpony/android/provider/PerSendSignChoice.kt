// PerSendSignChoice.kt
// PGPony Android 4.8.5 (#133): the signing key picked in the per-send picker,
// held for the calling app's next sign request.
//
// With "Ask which key to sign with" on, a sign request opens the key picker,
// and the pick reaches the service when the mail app sends its request again.
// The picker adds the chosen key and a "choice made" marker to the request it
// hands back, but a mail app that builds a fresh request instead of re-sending
// that one drops the marker, so PGPony asked again, and again: the picker kept
// coming back. The pick is now also kept here, in the :remote_api process the
// picker and the service share, for that app and action. The next request
// from the app takes it once, within [TTL_MS]; after that the next send asks
// as before.

package com.pgpony.android.provider

object PerSendSignChoice {

    /** How long a pick waits for the app's next request. */
    const val TTL_MS = 2 * 60 * 1000L

    private class Pick(val keyId: Long, val atMs: Long)

    private val picks = HashMap<String, Pick>()

    /** The clock, replaceable in tests. */
    internal var now: () -> Long = { System.currentTimeMillis() }

    private fun key(callingPackage: String, action: String?) = "$callingPackage|${action.orEmpty()}"

    /** Keep [keyId] for [callingPackage]'s next [action] request. */
    @Synchronized
    fun record(callingPackage: String, action: String?, keyId: Long) {
        picks[key(callingPackage, action)] = Pick(keyId, now())
    }

    /** The kept pick for this app and action, once, or null when there is none or it is older than [TTL_MS]. */
    @Synchronized
    fun take(callingPackage: String, action: String?): Long? {
        val pick = picks.remove(key(callingPackage, action)) ?: return null
        return pick.keyId.takeIf { now() - pick.atMs <= TTL_MS }
    }

    /** Forget the kept pick for this app and action (the request carried the marker itself). */
    @Synchronized
    fun clear(callingPackage: String, action: String?) {
        picks.remove(key(callingPackage, action))
    }
}
