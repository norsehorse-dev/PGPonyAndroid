// AuthSubkeyPins.kt
// PGPony Android 4.8.4 (item 5, #124)
//
// Which authentication subkey SSH uses for a key pair when its owner has chosen
// one on Key Details (Use for SSH). SshAuth.authSubkey takes the newest
// dedicated authentication subkey; a pinned one goes first instead while it is
// still usable, and once it expires, is revoked or removed, the automatic pick
// takes over again on its own.
//
// The same file format and reasoning as SigningSubkeyPins: files/ssh_auth_pins,
// one "PRIMARY SUBKEY" fingerprint pair per line, written atomically and read
// on every pick, so the main process and :remote_api never hold a stale copy.
// Removed with the key when it is purged, and by Clear All Data.

package com.pgpony.android.crypto.ssh

import com.pgpony.android.crypto.SigningSubkeyPins
import java.io.File

object AuthSubkeyPins {

    const val FILE = "ssh_auth_pins"

    /** Test hook: the directory the file lives in. Null means the app's filesDir. */
    @Volatile
    internal var dirOverride: File? = null

    private fun dir(): File? = dirOverride
        ?: runCatching { com.pgpony.android.PGPonyApp.instance.filesDir }.getOrNull()

    private fun norm(fp: String) = fp.filterNot { it.isWhitespace() }.uppercase()

    private fun isFingerprint(fp: String) =
        (fp.length == 40 || fp.length == 64) && fp.all { it in '0'..'9' || it in 'A'..'F' }

    private fun read(): Map<String, String> {
        val d = dir() ?: return emptyMap()
        return runCatching { File(d, FILE).takeIf { it.isFile }?.readText() }.getOrNull()
            .let { SigningSubkeyPins.parse(it) }
    }

    private fun write(pins: Map<String, String>) {
        val d = dir() ?: return
        val target = File(d, FILE)
        if (pins.isEmpty()) {
            target.delete()
            return
        }
        val text = SigningSubkeyPins.format(pins)
        val tmp = File(d, "$FILE.tmp")
        tmp.writeText(text)
        if (!tmp.renameTo(target)) {
            target.writeText(text)
            tmp.delete()
        }
    }

    /** The authentication subkey fingerprint pinned for [primaryFingerprint], if any. */
    fun pinnedFor(primaryFingerprint: String): String? = read()[norm(primaryFingerprint)]

    /** Pin [subkeyFingerprint] for [primaryFingerprint], or go back to automatic with null. */
    @Synchronized
    fun set(primaryFingerprint: String, subkeyFingerprint: String?) {
        val pins = read().toMutableMap()
        val primary = norm(primaryFingerprint)
        if (subkeyFingerprint == null) pins.remove(primary) else {
            val subkey = norm(subkeyFingerprint)
            if (!isFingerprint(primary) || !isFingerprint(subkey)) return
            pins[primary] = subkey
        }
        write(pins)
    }

    /** Forget the pin of a key that is being purged. */
    fun clear(primaryFingerprint: String) = set(primaryFingerprint, null)

    /** Clear All Data. */
    fun clearAll() {
        val d = dir() ?: return
        File(d, FILE).delete()
        File(d, "$FILE.tmp").delete()
    }
}
