// SubkeysOnlyExport.kt
// PGPony Android 4.8.5 (item 3): export a key pair with only its subkeys'
// secrets, as `gpg --export-secret-subkeys` does.
//
// The primary key's secret packet keeps its public part and carries a GNU
// dummy S2K (mode 1001, no secret) where the secret was. Every other packet
// passes through as it is, so each subkey secret keeps the protection it has
// (its own passphrase, or the export passphrase applied before this runs).
//
//   v4: S2K usage 255, cipher 0, S2K type 101, hash 0, "GNU", mode 1. This is
//       octet for octet what gpg 2.4 writes (test fixture ed-c-stub.pgp).
//   v6: RFC 9580 forbids usage 255 on v6 keys, so usage 254 with the v6
//       parameter count and S2K length octets: FE 08 00 06 65 00 "GNU" 01.
//       Bouncy Castle writes the same octets and reads them back as a GNU
//       dummy.
//
// Either way the result imports here as an offline primary
// (OfflineStub.primaryKind == OFFLINE) and the primary shows as `sec#` in gpg.
//
// The edit is made on packets, so it covers a v4 key with an algo-35 ML-KEM
// subkey, which Bouncy Castle cannot load as a whole. A composite ML-DSA
// primary is not offered: PGPony cannot yet use one whose secret is missing,
// and gpg does not read ML-DSA keys. v5 (LibrePGP) primaries are not offered
// either.

package com.pgpony.android.crypto

import com.pgpony.android.crypto.pqc.CompositeSignSuite
import java.io.ByteArrayOutputStream

object SubkeysOnlyExport {

    private const val TAG_SECRET_KEY = 5
    private const val TAG_SECRET_SUBKEY = 7

    private const val S2K_GNU = 101
    private const val GNU_MODE_NO_SECRET = 1
    private const val GNU_MODE_CARD = 2

    private val GNU = byteArrayOf(0x47, 0x4E, 0x55)

    private val V4_STUB = byteArrayOf(0xFF.toByte(), 0x00, S2K_GNU.toByte(), 0x00) + GNU + byteArrayOf(GNU_MODE_NO_SECRET.toByte())
    private val V6_STUB = byteArrayOf(0xFE.toByte(), 0x08, 0x00, 0x06, S2K_GNU.toByte(), 0x00) + GNU + byteArrayOf(GNU_MODE_NO_SECRET.toByte())

    /**
     * True when [transferable] (a binary transferable secret key) can be
     * exported with its primary's secret left out: a v4 or v6 primary that
     * is not composite, holds its secret here, and at least one subkey that
     * holds its secret here too.
     */
    fun canExport(transferable: ByteArray): Boolean {
        val packets = split(transferable) ?: return false
        val primary = packets.firstOrNull() ?: return false
        if (primary.first != TAG_SECRET_KEY || !primaryEligible(primary.second)) return false
        if (holdsSecret(primary.second) != true) return false
        return packets.drop(1).any { it.first == TAG_SECRET_SUBKEY && holdsSecret(it.second) == true }
    }

    /**
     * [transferable] with the primary's secret replaced by the GNU 1001 stub,
     * or null when [canExport] is false for it.
     */
    fun stubPrimary(transferable: ByteArray): ByteArray? {
        if (!canExport(transferable)) return null
        val packets = split(transferable) ?: return null
        val primaryBody = packets[0].second
        val publicBody = CertificateBindings.publicPart(TAG_SECRET_KEY, primaryBody) ?: return null
        val stub = when (primaryBody[0].toInt() and 0xFF) {
            4 -> V4_STUB
            6 -> V6_STUB
            else -> return null
        }
        val out = ByteArrayOutputStream(transferable.size)
        out.write(CertificateBindings.frame(TAG_SECRET_KEY, publicBody + stub))
        for ((tag, body) in packets.drop(1)) out.write(CertificateBindings.frame(tag, body))
        return out.toByteArray()
    }

    private fun primaryEligible(body: ByteArray): Boolean {
        if (body.size < 6) return false
        val version = body[0].toInt() and 0xFF
        if (version != 4 && version != 6) return false
        return CompositeSignSuite.forAlgId(body[5].toInt() and 0xFF) == null
    }

    /**
     * Whether a secret key packet body carries its secret here: false for a
     * GNU dummy in mode 1001 (offline) or 1002 (card), true otherwise, null
     * when the body cannot be read.
     */
    internal fun holdsSecret(body: ByteArray): Boolean? {
        val publicBody = CertificateBindings.publicPart(TAG_SECRET_KEY, body) ?: return null
        var p = publicBody.size
        if (p >= body.size) return null
        val version = body[0].toInt() and 0xFF
        val usage = body[p++].toInt() and 0xFF
        if (usage == 0) return true
        if (version == 5 || version == 6) p++ // parameter count
        if (usage != 253 && usage != 254 && usage != 255) return true // legacy cipher octet, real material
        p++ // symmetric algorithm
        if (usage == 253) p++ // AEAD algorithm
        if (version == 6 && (usage == 253 || usage == 254)) p++ // S2K length
        if (p + 6 > body.size) return true
        if ((body[p].toInt() and 0xFF) != S2K_GNU) return true
        if (body[p + 2] != GNU[0] || body[p + 3] != GNU[1] || body[p + 4] != GNU[2]) return true
        val mode = body[p + 5].toInt() and 0xFF
        return mode != GNU_MODE_NO_SECRET && mode != GNU_MODE_CARD
    }

    /** Packets of [raw] as (tag, body), or null when anything in it is malformed. */
    private fun split(raw: ByteArray): List<Pair<Int, ByteArray>>? {
        val out = ArrayList<Pair<Int, ByteArray>>()
        var i = 0
        while (i < raw.size) {
            val c = raw[i++].toInt() and 0xFF
            if (c and 0x80 == 0) return null
            val tag: Int
            val len: Int
            if (c and 0x40 != 0) {
                tag = c and 0x3F
                if (i >= raw.size) return null
                val l0 = raw[i++].toInt() and 0xFF
                len = when {
                    l0 < 192 -> l0
                    l0 < 224 -> {
                        if (i >= raw.size) return null
                        ((l0 - 192) shl 8) + (raw[i++].toInt() and 0xFF) + 192
                    }
                    l0 == 255 -> {
                        if (i + 4 > raw.size) return null
                        be32(raw, i).also { i += 4 }
                    }
                    else -> return null
                }
            } else {
                tag = (c shr 2) and 0x0F
                len = when (c and 0x03) {
                    0 -> { if (i >= raw.size) return null; raw[i++].toInt() and 0xFF }
                    1 -> {
                        if (i + 2 > raw.size) return null
                        (((raw[i].toInt() and 0xFF) shl 8) or (raw[i + 1].toInt() and 0xFF)).also { i += 2 }
                    }
                    2 -> { if (i + 4 > raw.size) return null; be32(raw, i).also { i += 4 } }
                    else -> return null
                }
            }
            if (len < 0 || i + len > raw.size) return null
            out.add(tag to raw.copyOfRange(i, i + len))
            i += len
        }
        return out
    }

    private fun be32(b: ByteArray, off: Int): Int =
        ((b[off].toInt() and 0xFF) shl 24) or ((b[off + 1].toInt() and 0xFF) shl 16) or
            ((b[off + 2].toInt() and 0xFF) shl 8) or (b[off + 3].toInt() and 0xFF)
}
