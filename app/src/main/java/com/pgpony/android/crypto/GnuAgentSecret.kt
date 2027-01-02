// GnuAgentSecret.kt
// PGPony Android 4.9.0 (item 20, #152): secret key packets as GnuPG writes them
// outside the OpenPGP format, for every key but the Kyber ones
// (pqc/GnuCompositeSecret reads those).
//
// Two forms. Both use a GNU S2K (type 101, "GNU", mode).
//
// 1. Mode 3, `gpg --export-options mode1003`: the secret as gpg-agent keeps it,
//    a canonical S-expression (GnuSexp).
//
//      gpg (v4):   FF    00 65 00 'GNU' 03 |          S-expression
//      gpg (v5):   FF 07 00 65 00 'GNU' 03 | len(4) | S-expression
//
//    An unprotected one is rewritten on import as the ordinary OpenPGP packet,
//    which needs no passphrase. A protected one can't be: OpenPGP's own
//    protection would have to be made with the passphrase. It is stored as gpg
//    wrote it, in a layout Bouncy Castle parses:
//
//      stored (v4): FF    09 65 00 'GNU' 03 | 00 x 16 |          S-expression | 00 00
//      stored (v5): FF 07 09 65 00 'GNU' 03 | 00 x 16 | len(4) | S-expression | 00 00
//
//    With a cipher named (9, AES-256; gpg writes 0) Bouncy Castle asks the
//    decryptor for the secret, and SecretKeyUnlock's decryptor knows this S2K
//    and gives it back as ordinary OpenPGP material ([recover]). So every place
//    that unlocks a key opens these too. A passphrase change or removal makes
//    an ordinary packet of it; an export before that returns gpg's.
//
// 2. Modes 1 and 2 on a v5 key: a stub for a primary that is offline or on a
//    card. After the S2K gpg writes a 4-octet count (0, or the serial number's
//    size). Bouncy Castle 1.87 adds two to that count for S2K usage 255 and
//    reads past the end of the packet, so the import failed. Stored with two
//    zero octets more, and for mode 2 with the eight octets Bouncy Castle takes
//    for an IV. A mode 1 stub without the count is taken too.

package com.pgpony.android.crypto

import org.bouncycastle.bcpg.PublicKeyAlgorithmTags
import org.bouncycastle.bcpg.S2K
import org.bouncycastle.openpgp.PGPException
import org.bouncycastle.openpgp.PGPSecretKey
import java.io.ByteArrayOutputStream

object GnuAgentSecret {

    private const val MODE_OFFLINE = 1
    private const val MODE_CARD = 2
    private const val MODE_AGENT = 3
    private const val ALGO_KYBER = 8
    private const val CIPHER = 9
    private const val IV_LEN = 16
    private const val STUB_PAD = 8
    private const val TAIL = 2
    private const val V5_FIELDS: Byte = 7

    private enum class Layout { WIRE, STORED }

    /** [start] is the S2K usage octet, [params] the octet after the GNU mode. */
    private class Gnu(val version: Int, val start: Int, val params: Int, val usage: Int, val cipher: Int, val mode: Int)

    private class Agent(val gnu: Gnu, val layout: Layout, val sexp: GnuSexp.Node)

    private fun gnu(body: ByteArray): Gnu? {
        if (body.size < 8) return null
        val version = body[0].toInt() and 0xFF
        if (version != 4 && version != 5) return null
        if (version == 5 && (body[5].toInt() and 0xFF) == ALGO_KYBER) return null
        val start = publicLength(body, version) ?: return null
        val cipherAt = if (version == 5) start + 2 else start + 1
        if (cipherAt + 7 > body.size) return null
        val usage = body[start].toInt() and 0xFF
        if (usage != 254 && usage != 255) return null
        if ((body[cipherAt + 1].toInt() and 0xFF) != S2K.GNU_DUMMY_S2K) return null
        if (body[cipherAt + 3].toInt() != 'G'.code || body[cipherAt + 4].toInt() != 'N'.code ||
            body[cipherAt + 5].toInt() != 'U'.code
        ) return null
        return Gnu(version, start, cipherAt + 7, usage, body[cipherAt].toInt() and 0xFF, body[cipherAt + 6].toInt() and 0xFF)
    }

    /** The length of the public part of a v4 or v5 key packet [body], or null. */
    private fun publicLength(body: ByteArray, version: Int): Int? {
        if (version == 5) {
            if (body.size < 10) return null
            val n = u32(body, 6)
            return if (n < 0 || n > body.size - 10) null else 10 + n
        }
        var i = 6
        fun mpis(count: Int): Boolean {
            repeat(count) {
                if (i + 2 > body.size) return false
                i += 2 + ((((body[i].toInt() and 0xFF) shl 8) or (body[i + 1].toInt() and 0xFF)) + 7) / 8
            }
            return i <= body.size
        }
        fun octets(): Boolean {
            if (i >= body.size) return false
            i += 1 + (body[i].toInt() and 0xFF)
            return i <= body.size
        }
        val ok = when (body[5].toInt() and 0xFF) {
            PublicKeyAlgorithmTags.RSA_GENERAL, PublicKeyAlgorithmTags.RSA_ENCRYPT, PublicKeyAlgorithmTags.RSA_SIGN -> mpis(2)
            PublicKeyAlgorithmTags.ELGAMAL_ENCRYPT -> mpis(3)
            PublicKeyAlgorithmTags.DSA -> mpis(4)
            PublicKeyAlgorithmTags.ECDSA, PublicKeyAlgorithmTags.EDDSA_LEGACY -> octets() && mpis(1)
            PublicKeyAlgorithmTags.ECDH -> octets() && mpis(1) && octets()
            else -> false
        }
        return if (ok) i else null
    }

    private fun agent(body: ByteArray): Agent? {
        val g = gnu(body)?.takeIf { it.mode == MODE_AGENT } ?: return null
        var i = g.params
        val stored = g.cipher == CIPHER && i + IV_LEN <= body.size && (i until i + IV_LEN).all { body[it].toInt() == 0 }
        if (stored) i += IV_LEN
        if (g.version == 5) i += 4
        val sexp = runCatching { GnuSexp.parsePrefix(body, i, body.size) }.getOrNull() ?: return null
        if (sexp.end != if (stored) body.size - TAIL else body.size) return null
        if (sexp.head() != "private-key" && sexp.head() != "protected-private-key") return null
        if (sexp.children.getOrNull(1)?.atom != false) return null
        return Agent(g, if (stored) Layout.STORED else Layout.WIRE, sexp)
    }

    /** True when the secret key packet [body] (no header) holds gpg-agent's form of a key other than Kyber. */
    fun isAgentBody(body: ByteArray): Boolean = agent(body) != null

    /** True when [body] is such a packet and its secret is under a passphrase. */
    fun isProtectedBody(body: ByteArray): Boolean = agent(body)?.sexp?.head() == "protected-private-key"

    /** True for a stored key whose secret is gpg-agent's S-expression. */
    fun isAgentKey(key: PGPSecretKey): Boolean {
        val s2k = key.s2K ?: return false
        return s2k.type == S2K.GNU_DUMMY_S2K && s2k.protectionMode == MODE_AGENT &&
            !(key.publicKey.version == 5 && key.publicKey.algorithm == ALGO_KYBER)
    }

    /** Why this app can't open the agent key [body] whatever the passphrase, or null. */
    fun unsupportedReason(body: ByteArray): String? {
        val a = agent(body)?.takeIf { it.sexp.head() == "protected-private-key" } ?: return null
        return try {
            GnuSexp.requireSupported(a.sexp.children[1])
            null
        } catch (e: Exception) {
            e.message
        }
    }

    // ── the two layouts ───────────────────────────────────────────────

    /** [body] in the layout Bouncy Castle parses, or null when it needs no change. */
    fun toStored(body: ByteArray): ByteArray? {
        val g = gnu(body) ?: return null
        if (g.mode == MODE_AGENT) {
            val a = agent(body)?.takeIf { it.layout == Layout.WIRE } ?: return null
            if (!belongs(body, g, a.sexp.children[1])) return null
            if (a.sexp.head() == "private-key") return ordinary(body, a)
            return ByteArrayOutputStream().apply {
                write(body, 0, g.params)
                write(ByteArray(IV_LEN))
                if (g.version == 5) write(u32be(a.sexp.end - a.sexp.start))
                write(a.sexp.bytes())
                write(ByteArray(TAIL))
            }.toByteArray().also { it[cipherAt(g)] = CIPHER.toByte() }
        }
        if (g.version != 5) return null
        val rest = body.size - g.params
        return when {
            // Always as usage 255: of a stub with 254 Bouncy Castle would
            // write no count back, and then not read its own packet.
            g.mode == MODE_OFFLINE && (rest == 0 || rest == 4) ->
                body.copyOf(g.params + 4 + TAIL).also { it[g.start] = 255.toByte() }
            g.mode == MODE_CARD && rest >= 5 && u32(body, g.params) == rest - 4 ->
                body.copyOf(g.params) + ByteArray(STUB_PAD) + body.copyOfRange(g.params, body.size) + ByteArray(tail(g))
            else -> null
        }
    }

    /** [body] as gpg writes it, or null when it needs no change. */
    fun toWire(body: ByteArray): ByteArray? {
        val g = gnu(body) ?: return null
        if (g.mode == MODE_AGENT) {
            val a = agent(body)?.takeIf { it.layout == Layout.STORED } ?: return null
            return ByteArrayOutputStream().apply {
                write(body, 0, g.params)
                if (g.version == 5) write(u32be(a.sexp.end - a.sexp.start))
                write(a.sexp.bytes())
            }.toByteArray().also { it[cipherAt(g)] = 0; restoreCount(it, g) }
        }
        if (g.version != 5) return null
        val rest = body.size - g.params
        return when {
            g.mode == MODE_OFFLINE && rest == 4 + TAIL -> body.copyOf(g.params + 4).also { restoreCount(it, g) }
            g.mode == MODE_CARD && rest >= STUB_PAD + 5 + tail(g) &&
                (g.params until g.params + STUB_PAD).all { body[it].toInt() == 0 } &&
                // Bouncy Castle writes the count back with or without the tail.
                u32(body, g.params + STUB_PAD) in (rest - STUB_PAD - 4 - tail(g))..(rest - STUB_PAD - 4) -> {
                val serial = body.copyOfRange(g.params + STUB_PAD + 4, body.size - tail(g))
                body.copyOf(g.params).also { restoreCount(it, g) } + u32be(serial.size) + serial
            }
            else -> null
        }
    }

    /** The count of a v5 key's protection fields: gpg's seven, without the IV Bouncy Castle adds. */
    private fun restoreCount(body: ByteArray, g: Gnu) {
        if (g.version == 5) body[g.start + 1] = V5_FIELDS
    }

    private fun cipherAt(g: Gnu): Int = g.params - 7
    private fun tail(g: Gnu): Int = if (g.usage == 255) TAIL else 0

    /** The public value in gpg's list is the packet's own. */
    private fun belongs(body: ByteArray, g: Gnu, list: GnuSexp.Node): Boolean {
        val name = when (list.head()) { "rsa" -> "n"; "dsa", "elg" -> "y"; else -> "q" }
        val value = list.child(name)?.valueAt(1)?.let { stripZeros(it) } ?: return false
        if (value.size < 16) return false
        return (6..g.start - value.size).any { at -> value.indices.all { body[at + it] == value[it] } }
    }

    /** An unprotected agent key as the OpenPGP packet, in Bouncy Castle's layout. */
    private fun ordinary(body: ByteArray, a: Agent): ByteArray? {
        val list = a.sexp.children[1]
        val material = runCatching { material(list.head(), list) }.getOrNull() ?: return null
        return ByteArrayOutputStream().apply {
            write(body, 0, a.gnu.start)
            write(0)
            if (a.gnu.version == 5) { write(0); write(u32be(material.size)) }
            write(material)
            write(checksum(material))
        }.toByteArray()
    }

    // ── unlocking ─────────────────────────────────────────────────────

    /**
     * The OpenPGP secret key material, with its two-octet checksum, of the
     * protected agent key in [data] (the stored S-expression, which may be
     * followed by padding). For SecretKeyUnlock's decryptor.
     */
    internal fun recover(data: ByteArray, passphrase: CharArray?): ByteArray {
        try {
            val list = GnuSexp.parsePrefix(data, 0, data.size).children[1]
            if (passphrase == null || passphrase.isEmpty()) throw PGPException("the gpg secret key is under a passphrase")
            val material = material(list.head(), GnuSexp.open(list, passphrase))
            return material + checksum(material)
        } catch (e: PGPException) {
            throw e
        } catch (e: Exception) {
            throw PGPException(e.message ?: "the gpg secret key can't be read", e)
        }
    }

    /** The secret MPIs, in OpenPGP's order, of a key of libgcrypt's [algo] found in [secrets]. */
    private fun material(algo: String?, secrets: GnuSexp.Node): ByteArray {
        val names = when (algo) {
            "rsa" -> listOf("d", "p", "q", "u")
            "dsa", "elg" -> listOf("x")
            "ecc", "ecdsa" -> listOf("d")
            else -> throw IllegalArgumentException("unsupported gpg key type ${algo ?: "?"}")
        }
        return ByteArrayOutputStream().apply {
            for (n in names) {
                write(mpi(GnuSexp.findList(secrets, n)?.valueAt(1) ?: throw IllegalArgumentException("incomplete gpg secret key")))
            }
        }.toByteArray()
    }

    private fun mpi(value: ByteArray): ByteArray {
        val v = stripZeros(value)
        require(v.isNotEmpty()) { "incomplete gpg secret key" }
        val bits = (v.size - 1) * 8 + 32 - Integer.numberOfLeadingZeros(v[0].toInt() and 0xFF)
        require(bits <= 0xFFFF) { "malformed gpg secret key" }
        return byteArrayOf((bits ushr 8).toByte(), bits.toByte()) + v
    }

    private fun stripZeros(b: ByteArray): ByteArray {
        val from = b.indexOfFirst { it.toInt() != 0 }
        return if (from < 0) ByteArray(0) else b.copyOfRange(from, b.size)
    }

    private fun checksum(b: ByteArray): ByteArray {
        var sum = 0
        for (x in b) sum = (sum + (x.toInt() and 0xFF)) and 0xFFFF
        return byteArrayOf((sum ushr 8).toByte(), sum.toByte())
    }

    private fun u32(b: ByteArray, o: Int): Int =
        ((b[o].toInt() and 0xFF) shl 24) or ((b[o + 1].toInt() and 0xFF) shl 16) or
            ((b[o + 2].toInt() and 0xFF) shl 8) or (b[o + 3].toInt() and 0xFF)

    private fun u32be(v: Int): ByteArray =
        byteArrayOf((v ushr 24).toByte(), (v ushr 16).toByte(), (v ushr 8).toByte(), v.toByte())
}
