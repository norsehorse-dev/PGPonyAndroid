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
//
// 4.9.0 (item 5): SHA-384, SHA3-256 and SHA3-512 as well. GnuPG has no SHA-3
// for OpenPGP signatures, so the setting says which apps can check one.
//
// 4.9.0 (item 5, #145): ML-DSA keys have a choice of their own
// ([postQuantum]). Its default is the hash CompositeSigPacket.documentHash
// picks for the key; SHA3-256 and SHA3-512 replace that one.
//
// Stored as files/signature_hash ("SHA512", or no file for SHA-256), and
// files/signature_hash_pq ("SHA3-512", or no file for the default), and read
// on every signature, so the main process and :remote_api (mail apps) agree
// without a per-process copy going stale, as SigningSubkeyPins does. Clear
// All Data removes it.

package com.pgpony.android.crypto

import org.bouncycastle.bcpg.HashAlgorithmTags
import java.io.File

object SignatureHashPref {

    const val FILE = "signature_hash"

    const val FILE_PQ = "signature_hash_pq"

    /** The choices Settings offers, with the name each is stored under. */
    private val NAMES = linkedMapOf(
        HashAlgorithmTags.SHA256 to "SHA256",
        HashAlgorithmTags.SHA384 to "SHA384",
        HashAlgorithmTags.SHA512 to "SHA512",
        HashAlgorithmTags.SHA3_256 to "SHA3-256",
        HashAlgorithmTags.SHA3_512 to "SHA3-512"
    )
    val CHOICES: List<Int> = NAMES.keys.toList()

    /** The choices for ML-DSA keys; null is the default for the key. */
    val CHOICES_PQ: List<Int?> = listOf(null, HashAlgorithmTags.SHA3_256, HashAlgorithmTags.SHA3_512)

    /** How a choice reads in Settings; the same in every language. */
    fun displayName(hash: Int): String = when (hash) {
        HashAlgorithmTags.SHA384 -> "SHA-384"
        HashAlgorithmTags.SHA512 -> "SHA-512"
        HashAlgorithmTags.SHA3_256 -> "SHA3-256"
        HashAlgorithmTags.SHA3_512 -> "SHA3-512"
        else -> "SHA-256"
    }

    /** Test hook: the directory the file lives in. Null means the app's filesDir. */
    @Volatile
    internal var dirOverride: File? = null

    private fun dir(): File? = dirOverride
        ?: runCatching { com.pgpony.android.PGPonyApp.instance.filesDir }.getOrNull()

    private fun read(name: String): Int? {
        val d = dir() ?: return null
        val text = runCatching { File(d, name).takeIf { it.isFile }?.readText()?.trim() }.getOrNull() ?: return null
        return NAMES.entries.firstOrNull { it.value == text }?.key
    }

    /** Store [value] under [name], or remove the file for null (the default). */
    private fun write(name: String, value: String?) {
        val d = dir() ?: return
        val target = File(d, name)
        if (value == null) {
            target.delete()
            return
        }
        val tmp = File(d, "$name.tmp")
        tmp.writeText("$value\n")
        if (!tmp.renameTo(target)) {
            target.writeText("$value\n")
            tmp.delete()
        }
    }

    /** The hash a new document signature asks for. SHA-256 unless another is chosen. */
    fun current(): Int = read(FILE) ?: HashAlgorithmTags.SHA256

    /** Choose [hash], one of [CHOICES]; anything else is ignored. */
    @Synchronized
    fun set(hash: Int) {
        val name = NAMES[hash] ?: return
        write(FILE, name.takeIf { hash != HashAlgorithmTags.SHA256 })
    }

    /** 4.9.0 (item 5, #145): the SHA-3 hash chosen for ML-DSA signatures, or null for the default. */
    fun postQuantum(): Int? = read(FILE_PQ)?.takeIf { it in CHOICES_PQ }

    /** Choose the hash for ML-DSA signatures, one of [CHOICES_PQ]; anything else is ignored. */
    @Synchronized
    fun setPostQuantum(hash: Int?) {
        if (hash !in CHOICES_PQ) return
        write(FILE_PQ, hash?.let { NAMES[it] })
    }

    /** Clear All Data. */
    fun clearAll() {
        val d = dir() ?: return
        for (name in listOf(FILE, FILE_PQ)) {
            File(d, name).delete()
            File(d, "$name.tmp").delete()
        }
    }
}
