// SignatureHashPref.kt
// PGPony Android 4.8.4 (item 7): Settings > PGP output > Signature hash.
//
// The hash PGPony asks for when a key on the phone makes a clear-signed,
// detached or inline signature: SHA-256 (the default, as before) or SHA-512.
// EcCurveOid.signatureHash still raises it where a key needs more (ECDSA on
// the longer curves, Ed448), so SHA-256 here never weakens those. Signatures
// inside an encrypted message keep RecipientPreferences.hashFor, which already
// picks SHA-512 when every recipient lists it. Keys on a security key keep
// SHA-256 (CardPGPContentSigner) until SHA-512 is checked on each card type.
// ML-DSA signatures use their own fixed hash.
//
// Stored as files/signature_hash ("SHA512", or no file for SHA-256) and read
// on every signature, so the main process and :remote_api (mail apps) agree
// without a per-process copy going stale, as SigningSubkeyPins does. Clear
// All Data removes it.

package com.pgpony.android.crypto

import org.bouncycastle.bcpg.HashAlgorithmTags
import java.io.File

object SignatureHashPref {

    const val FILE = "signature_hash"

    /** The two choices Settings offers. */
    val CHOICES = listOf(HashAlgorithmTags.SHA256, HashAlgorithmTags.SHA512)

    /** Test hook: the directory the file lives in. Null means the app's filesDir. */
    @Volatile
    internal var dirOverride: File? = null

    private fun dir(): File? = dirOverride
        ?: runCatching { com.pgpony.android.PGPonyApp.instance.filesDir }.getOrNull()

    /** The hash a new document signature asks for. SHA-256 unless SHA-512 is chosen. */
    fun current(): Int {
        val d = dir() ?: return HashAlgorithmTags.SHA256
        val text = runCatching { File(d, FILE).takeIf { it.isFile }?.readText()?.trim() }.getOrNull()
        return if (text == "SHA512") HashAlgorithmTags.SHA512 else HashAlgorithmTags.SHA256
    }

    /** Choose [hash] (SHA-256 or SHA-512); anything else is ignored. */
    @Synchronized
    fun set(hash: Int) {
        val d = dir() ?: return
        val target = File(d, FILE)
        when (hash) {
            HashAlgorithmTags.SHA256 -> target.delete()
            HashAlgorithmTags.SHA512 -> {
                val tmp = File(d, "$FILE.tmp")
                tmp.writeText("SHA512\n")
                if (!tmp.renameTo(target)) {
                    target.writeText("SHA512\n")
                    tmp.delete()
                }
            }
        }
    }

    /** Clear All Data. */
    fun clearAll() {
        val d = dir() ?: return
        File(d, FILE).delete()
        File(d, "$FILE.tmp").delete()
    }
}
