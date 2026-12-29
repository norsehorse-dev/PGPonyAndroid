// UnsupportedKeyType.kt
// PGPony Android, 4.8.6 RC4 (#142)
//
// When an import preview fails, the import screen said "Couldn't parse key" for every reason. For a key type PGPony
// knows and can't read yet, it now says so. This reads only the algorithm octet of each primary key packet; it does
// not decide whether the rest of the key is well formed. SLH-DSA itself comes in 4.9.0 (item 14).

package com.pgpony.android.crypto

import com.pgpony.android.crypto.pqc.CompositeSigPacket

object UnsupportedKeyType {

    private const val TAG_SECRET_KEY = 5
    private const val TAG_PUBLIC_KEY = 6
    private val SLH_DSA = 32..34

    /** True when a primary key packet in [armoredText] is SLH-DSA (RFC 9980 algorithms 32 to 34). */
    fun isSlhDsa(armoredText: String): Boolean = runCatching {
        CertificateBindings.packets(CompositeSigPacket.dearmor(armoredText)).any { packet ->
            (packet.tag == TAG_PUBLIC_KEY || packet.tag == TAG_SECRET_KEY) && primaryAlgorithm(packet.body) in SLH_DSA
        }
    }.getOrDefault(false)

    /** Version (1), creation time (4), algorithm (1): the algorithm is the sixth octet in v4, v5 and v6 key packets. */
    internal fun primaryAlgorithm(body: ByteArray): Int? =
        if (body.size >= 6 && (body[0].toInt() and 0xFF) in 4..6) body[5].toInt() and 0xFF else null
}
