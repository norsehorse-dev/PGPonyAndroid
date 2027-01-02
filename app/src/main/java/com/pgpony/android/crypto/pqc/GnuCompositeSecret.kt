// GnuCompositeSecret.kt
// PGPony Android, 4.8.3: read a LibrePGP composite (algorithm 8) secret subkey
// the way GnuPG 2.5 exports it.
//
// gpg does not write a composite secret as OpenPGP secret key material. It
// writes a GNU-extension S2K (type 101, "GNU", mode 3, which gpg calls mode
// 1003) followed by a 4-octet length and the key as gpg-agent keeps it, a
// libgcrypt canonical S-expression:
//
//   (composite-key
//     (protected-private-key (ecc (curve <c>)(q <q>)
//        (protected openpgp-s2k3-ocb-aes ((sha1 <salt8> <count>) <nonce12>) <ct>)
//        (protected-at <ts>)))
//     (private-key (<kyber> (p <p>)(s <s>)[(seed <seed64>)])))
//
// Up to GnuPG 2.5.24 only the ECC half is encrypted and the ML-KEM half is in
// the clear, as above. Since 2.5.25 (4.9.0, item 20, #152) the ML-KEM half is
// protected the same way, as its own (protected-private-key (<kyber> (p <p>)
// (protected ...)(protected-at <ts>))) with a salt and nonce of its own. An
// unprotected key has (private-key (ecc ... (d <d>))) instead.
// gpg 2.5.24 with libgcrypt 1.12 adds the 64-octet seed; older ones give the
// expanded key only. LibrePGPGnuSecretExport writes this form; this file reads
// it and changes its passphrase.
//
// Bouncy Castle cannot take the packet as gpg wrote it. After a GNU S2K it
// still reads eight octets as an IV, then on a v5 key four more as the octet
// count, then that many octets and a two-octet checksum. On gpg's packet it
// reads the count out of the middle of the S-expression, throws, and
// PGPSecretKeyRing drops that subkey and every packet after it without an
// error. Eight zero octets between the S2K and the length, and two after the
// S-expression, give Bouncy Castle the layout it expects:
//
//   gpg (wire):   FF 07 00 65 00 'GNU' 03 |          len(4) | S-expression
//   BC (stored):  FF 07 00 65 00 'GNU' 03 | 00 x 8 | len(4) | S-expression | 00 00
//
// [toBcFormat] and [toWireFormat] move between the two at the import and
// export boundary, as LibrePGPV5Interop does for an unprotected composite. The
// stored subkey is the S-expression gpg wrote, so it goes back to gpg octet for
// octet, and it is unlocked when a message is decrypted, never at import.
//
// 4.9.0 (item 20): the S-expressions are read by GnuSexp. The two functions
// also move the packets of GnuAgentSecret (every other kind of key in gpg's own
// form, and a v5 stub), so each place that calls them takes those too.

package com.pgpony.android.crypto.pqc

import com.pgpony.android.crypto.GnuAgentSecret
import com.pgpony.android.crypto.GnuSexp
import com.pgpony.android.crypto.GnuSexp.Node
import org.bouncycastle.bcpg.S2K
import org.bouncycastle.openpgp.PGPSecretKey
import java.io.ByteArrayOutputStream
import java.security.SecureRandom

object GnuCompositeSecret {

    private const val ALGO_KYBER = 8
    private const val TAG_SECRET_KEY = 5
    private const val TAG_SECRET_SUBKEY = 7
    private const val GNU_MODE_INTERNAL = 3
    private const val PREFIX_LEN = 9
    private const val BC_PAD = 8
    private const val BC_TAIL = 2
    private val ECC_SECRET = setOf("d")
    private val KYBER_SECRET = setOf("s", "seed")

    private val GNU_HEADER = byteArrayOf(
        0xFF.toByte(), 0x07, 0x00, 0x65, 0x00, 0x47, 0x4E, 0x55, 0x03
    )

    private enum class Framing { WIRE, BC }

    private class Region(val framing: Framing, val secretStart: Int, val sexpStart: Int, val sexpLen: Int)

    // ── recognising the packet ────────────────────────────────────────

    /** Where the S-expression sits in a v5 algorithm-8 secret key [body], or null for any other packet. */
    private fun region(body: ByteArray): Region? {
        if (body.size <= 10 || (body[0].toInt() and 0xFF) != 5 || (body[5].toInt() and 0xFF) != ALGO_KYBER) return null
        val pkm = u32(body, 6)
        if (pkm < 0 || pkm > body.size - 10) return null
        val s = 10 + pkm
        val n = body.size - s
        if (n < PREFIX_LEN + 4) return null
        if ((body[s].toInt() and 0xFF) != 0xFF) return null
        if (body[s + 2].toInt() != 0 || (body[s + 3].toInt() and 0xFF) != S2K.GNU_DUMMY_S2K) return null
        if (body[s + 5].toInt() != 'G'.code || body[s + 6].toInt() != 'N'.code || body[s + 7].toInt() != 'U'.code) return null
        if (body[s + 8].toInt() != GNU_MODE_INTERNAL) return null
        if (u32(body, s + PREFIX_LEN) == n - PREFIX_LEN - 4) {
            return Region(Framing.WIRE, s, s + PREFIX_LEN + 4, n - PREFIX_LEN - 4)
        }
        val padded = PREFIX_LEN + BC_PAD + 4
        // The count is the S-expression's length; one that also counts the two
        // trailing octets is taken as well, in case Bouncy Castle writes it so.
        val count = if (n >= padded + BC_TAIL) u32(body, s + PREFIX_LEN + BC_PAD) else -1
        if ((count == n - padded - BC_TAIL || count == n - padded) && count >= 0 &&
            (PREFIX_LEN until PREFIX_LEN + BC_PAD).all { body[s + it].toInt() == 0 } &&
            body[body.size - 1].toInt() == 0 && body[body.size - 2].toInt() == 0
        ) {
            return Region(Framing.BC, s, s + padded, n - padded - BC_TAIL)
        }
        return null
    }

    /** True when the secret key packet [body] (no header) holds gpg's S-expression, in either layout. */
    fun isGnuBody(body: ByteArray): Boolean = region(body) != null

    /** True for a v5 algorithm-8 secret key whose secret is gpg's S-expression. */
    fun isGnuKey(key: PGPSecretKey): Boolean {
        val pub = key.publicKey
        if (pub.version != 5 || pub.algorithm != ALGO_KYBER) return false
        val s2k = key.s2K ?: return false
        return s2k.type == S2K.GNU_DUMMY_S2K && s2k.protectionMode == GNU_MODE_INTERNAL
    }

    /** True when [ringBytes] holds at least one such subkey. */
    fun hasGnuComposite(ringBytes: ByteArray): Boolean {
        var found = false
        walk(ringBytes) { tag, body ->
            if ((tag == TAG_SECRET_KEY || tag == TAG_SECRET_SUBKEY) && isGnuBody(body)) found = true
            null
        }
        return found
    }

    // ── the two layouts ───────────────────────────────────────────────

    /** gpg's layout to the one Bouncy Castle parses. The same array when nothing changes. */
    fun toBcFormat(data: ByteArray): ByteArray = reframe(data, Framing.BC)

    /** Bouncy Castle's layout back to gpg's. The same array when nothing changes. */
    fun toWireFormat(data: ByteArray): ByteArray = reframe(data, Framing.WIRE)

    private fun reframe(data: ByteArray, target: Framing): ByteArray =
        walk(data) { tag, body ->
            if (tag == TAG_SECRET_KEY || tag == TAG_SECRET_SUBKEY) {
                rebody(body, target)
                    ?: if (target == Framing.BC) GnuAgentSecret.toStored(body) else GnuAgentSecret.toWire(body)
            } else null
        }

    private fun rebody(body: ByteArray, target: Framing): ByteArray? {
        val r = region(body) ?: return null
        if (r.framing == target) return null
        return build(body.copyOfRange(0, r.secretStart), body.copyOfRange(r.sexpStart, r.sexpStart + r.sexpLen), target)
    }

    private fun build(publicPart: ByteArray, sexp: ByteArray, framing: Framing): ByteArray =
        ByteArrayOutputStream().apply {
            write(publicPart)
            write(GNU_HEADER)
            if (framing == Framing.BC) write(ByteArray(BC_PAD))
            write(u32be(sexp.size))
            write(sexp)
            if (framing == Framing.BC) write(ByteArray(BC_TAIL))
        }.toByteArray()

    // ── unlocking ─────────────────────────────────────────────────────

    /**
     * The ECC secret and the ML-KEM secret of the gpg composite subkey [body]
     * (packet body, no header). The ML-KEM secret is the 64-octet seed when
     * gpg gave one and the expanded key otherwise; Bouncy Castle's ML-KEM
     * private key takes either. [passphrase] opens the protected halves.
     * Throws [CompositeLibrePGPKeyMaterial.ProtectedKeyException] when the key
     * is locked and no passphrase was given, or the passphrase is wrong.
     */
    fun unlock(
        body: ByteArray,
        passphrase: CharArray?,
        suite: CompositeSuite,
        kyberPublic: ByteArray
    ): CompositeLibrePGPKeyMaterial.Material {
        val r = region(body) ?: throw IllegalArgumentException("not a gpg composite secret")
        val root = GnuSexp.parse(body, r.sexpStart, r.sexpStart + r.sexpLen)
        val parts = Parts.of(root)
        // 4.8.5 RC3 (#140): libgcrypt keeps a Curve25519 secret flagged
        // djb-tweak big-endian, as the OpenPGP MPI has it; X25519 wants the
        // native little-endian scalar. gpg's ky768_cv25519 subkeys carry the
        // flag. Without it (exports from PGPony before RC3) the scalar is
        // already native.
        val stored = normalizeScalar(eccScalar(parts, passphrase), suite.curve)
        val d = if (parts.isDjbTweak) stored.reversedArray() else stored

        val p = parts.kyber.child("p")?.valueAt(1)
        require(p == null || p.contentEquals(kyberPublic)) { "the gpg secret does not belong to this subkey" }
        // 4.9.0 (item 20, #152): GnuPG 2.5.25 protects this half as well.
        val kyber = secretOf(parts.kyberPart, parts.kyber, passphrase)
        val seed = GnuSexp.findList(kyber, "seed")?.valueAt(1)
        val expanded = GnuSexp.findList(kyber, "s")?.valueAt(1)
        val expandedLen = if (suite.mlkem == MlkemLevel.MLKEM1024) 3168 else 2400
        val kyberSecret = when {
            seed != null && seed.size == suite.mlkem.seedLen -> seed
            expanded != null && expanded.size == expandedLen -> expanded
            else -> throw IllegalArgumentException("the gpg secret has no usable ML-KEM key")
        }
        return CompositeLibrePGPKeyMaterial.Material(d, kyberSecret)
    }

    /** True when the gpg composite subkey [body] is under a passphrase, either half of it. */
    fun isProtectedBody(body: ByteArray): Boolean {
        val r = region(body) ?: return false
        return runCatching {
            Parts.of(GnuSexp.parse(body, r.sexpStart, r.sexpStart + r.sexpLen)).isProtected
        }.getOrDefault(false)
    }

    private class Parts(val root: Node, val eccPart: Node, val ecc: Node, val kyberPart: Node, val kyber: Node) {
        val isProtected: Boolean get() = isProtected(eccPart) || isProtected(kyberPart)
        /** 4.8.5 RC3 (#140): the ecc list says (flags djb-tweak). */
        val isDjbTweak: Boolean
            get() = ecc.child("flags")?.children?.drop(1)?.any { it.atom && it.text() == "djb-tweak" } == true

        companion object {
            fun isProtected(part: Node): Boolean = part.head() == "protected-private-key"

            fun of(root: Node): Parts {
                require(root.head() == "composite-key") { "not a composite-key S-expression" }
                var eccPart: Node? = null
                var kyberPart: Node? = null
                for (part in root.children.drop(1)) {
                    if (part.atom) continue
                    val kind = part.head()
                    if (kind != "private-key" && kind != "protected-private-key") continue
                    val inner = part.children.getOrNull(1)?.takeIf { !it.atom } ?: continue
                    val alg = inner.head() ?: continue
                    if (alg == "ecc") eccPart = part else if (alg.startsWith("kyber")) kyberPart = part
                }
                val e = eccPart ?: throw IllegalArgumentException("no ECC part in the gpg secret")
                val k = kyberPart ?: throw IllegalArgumentException("no ML-KEM part in the gpg secret")
                return Parts(root, e, e.children[1], k, k.children[1])
            }
        }
    }

    /** The ECC scalar as the S-expression holds it, decrypted when it is protected. */
    private fun eccScalar(parts: Parts, passphrase: CharArray?): ByteArray =
        GnuSexp.findList(secretOf(parts.eccPart, parts.ecc, passphrase), "d")?.valueAt(1)
            ?: throw IllegalArgumentException("no ECC secret in the gpg key")

    /** Where the secret parameters of one half are: its key [list], opened with [passphrase] when [part] is protected. */
    private fun secretOf(part: Node, list: Node, passphrase: CharArray?): Node {
        if (!Parts.isProtected(part)) return list
        if (passphrase == null) {
            throw CompositeLibrePGPKeyMaterial.ProtectedKeyException("LibrePGP composite secret key is passphrase-protected")
        }
        return try {
            GnuSexp.open(list, passphrase)
        } catch (e: GnuSexp.WrongPassphrase) {
            throw CompositeLibrePGPKeyMaterial.ProtectedKeyException("wrong passphrase for the LibrePGP composite secret key")
        } catch (e: GnuSexp.Unsupported) {
            throw CompositeLibrePGPKeyMaterial.ProtectedKeyException(e.message ?: "unsupported gpg-agent protection")
        }
    }

    /** A Weierstrass scalar is an MPI (leading zeros come and go); a Montgomery one is a fixed-length string. */
    private fun normalizeScalar(d: ByteArray, curve: EccCurve): ByteArray {
        if (d.size == curve.keyLen) return d
        require(curve.weierstrass) { "unexpected ECC secret length ${d.size}" }
        if (d.size > curve.keyLen) {
            val extra = d.size - curve.keyLen
            require((0 until extra).all { d[it].toInt() == 0 }) { "ECC secret too long" }
            return d.copyOfRange(extra, d.size)
        }
        return ByteArray(curve.keyLen - d.size) + d
    }

    // ── changing the passphrase ───────────────────────────────────────

    /**
     * Put every gpg composite subkey in [ringBytes] under [newPassphrase] (null
     * for no passphrase), opening it with [oldPassphrase] first when it is
     * protected. The ECC half always moves. The ML-KEM half moves when it was
     * protected itself (GnuPG 2.5.25 and later); one that gpg left in the clear
     * stays so, since GnuPG before 2.5.25 can't read a protected one. Everything
     * else in the S-expression is kept octet for octet, and each packet keeps the layout
     * it came in. A protected subkey is left as it is when [oldPassphrase] is
     * null, as there is nothing to open it with. The same array when nothing
     * changes.
     */
    fun reprotect(
        ringBytes: ByteArray,
        oldPassphrase: CharArray?,
        newPassphrase: CharArray?,
        random: SecureRandom = SecureRandom()
    ): ByteArray = walk(ringBytes) { tag, body ->
        if (tag == TAG_SECRET_KEY || tag == TAG_SECRET_SUBKEY) reprotectBody(body, oldPassphrase, newPassphrase, random) else null
    }

    private fun reprotectBody(
        body: ByteArray, oldPassphrase: CharArray?, newPassphrase: CharArray?, random: SecureRandom
    ): ByteArray? {
        val r = region(body) ?: return null
        val parts = Parts.of(GnuSexp.parse(body, r.sexpStart, r.sexpStart + r.sexpLen))
        if (parts.isProtected && oldPassphrase == null) return null
        if (!parts.isProtected && newPassphrase == null) return null
        val newEccPart = moved(parts.eccPart, parts.ecc, ECC_SECRET, oldPassphrase, newPassphrase, random)
        val newKyberPart =
            if (Parts.isProtected(parts.kyberPart)) {
                moved(parts.kyberPart, parts.kyber, KYBER_SECRET, oldPassphrase, newPassphrase, random)
            } else parts.kyberPart.bytes()

        val sexp = ByteArrayOutputStream().apply {
            write('('.code)
            for (c in parts.root.children) {
                write(
                    when {
                        c === parts.eccPart -> newEccPart
                        c === parts.kyberPart -> newKyberPart
                        else -> c.bytes()
                    }
                )
            }
            write(')'.code)
        }.toByteArray()
        return build(body.copyOfRange(0, r.secretStart), sexp, r.framing)
    }

    /** One half with its [secretNames] under [new] (null for the clear); its public parameters stay as they are. */
    private fun moved(
        part: Node, list: Node, secretNames: Set<String>, old: CharArray?, new: CharArray?, random: SecureRandom
    ): ByteArray {
        val from = secretOf(part, list, old)
        val secrets = ByteArrayOutputStream().apply {
            for (n in secretNames) GnuSexp.findList(from, n)?.let { write(it.bytes()) }
        }.toByteArray()
        require(secrets.isNotEmpty()) { "no secret in the gpg key" }
        val kept = GnuSexp.publicChildren(list, secretNames)
        return if (new == null) GnuSexp.plainPart(kept, secrets) else GnuSexp.protectedPart(kept, secrets, new, random)
    }

    /**
     * The gpg composite subkey [body] for an export to gpg: gpg's layout,
     * under [protect] (null for none). [source] opens it when its passphrase
     * has to change. Null for any other packet.
     */
    fun exportBody(
        body: ByteArray, source: CharArray?, protect: CharArray?, random: SecureRandom = SecureRandom()
    ): ByteArray? {
        region(body) ?: return null
        val same = (source == null && protect == null) ||
            (source != null && protect != null && source.contentEquals(protect))
        val b = if (same) body else (reprotectBody(body, source, protect, random) ?: body)
        return rebody(b, Framing.WIRE) ?: b
    }

    // ── helpers ───────────────────────────────────────────────────────

    /**
     * Rebuild [data] packet by packet. [rewrite] returns a new body for a
     * packet or null to keep it as it is. The same array when no packet
     * changed; whatever follows a header that does not parse is kept as is.
     */
    private fun walk(data: ByteArray, rewrite: (tag: Int, body: ByteArray) -> ByteArray?): ByteArray {
        val out = ByteArrayOutputStream()
        var changed = false
        var i = 0
        while (i < data.size) {
            val h = header(data, i) ?: run {
                out.write(data, i, data.size - i)
                return if (changed) out.toByteArray() else data
            }
            val isKey = h.tag == TAG_SECRET_KEY || h.tag == TAG_SECRET_SUBKEY
            val rebuilt = if (isKey) rewrite(h.tag, data.copyOfRange(h.bodyStart, h.bodyStart + h.bodyLen)) else null
            if (rebuilt != null) {
                changed = true
                out.write(newFormatHeader(h.tag, rebuilt.size))
                out.write(rebuilt)
            } else {
                out.write(data, i, (h.bodyStart - i) + h.bodyLen)
            }
            i = h.bodyStart + h.bodyLen
        }
        return if (changed) out.toByteArray() else data
    }

    private class Header(val tag: Int, val bodyStart: Int, val bodyLen: Int)

    private fun header(data: ByteArray, start: Int): Header? {
        if (start >= data.size) return null
        var i = start
        val c = data[i++].toInt() and 0xFF
        if (c and 0x80 == 0) return null
        val tag: Int
        val length: Int
        if (c and 0x40 != 0) {
            tag = c and 0x3F
            if (i >= data.size) return null
            val l0 = data[i++].toInt() and 0xFF
            length = when {
                l0 < 192 -> l0
                l0 < 224 -> {
                    if (i >= data.size) return null
                    ((l0 - 192) shl 8) + (data[i++].toInt() and 0xFF) + 192
                }
                l0 == 255 -> {
                    if (i + 4 > data.size) return null
                    u32(data, i).also { i += 4 }
                }
                else -> return null
            }
        } else {
            tag = (c shr 2) and 0x0F
            length = when (c and 0x03) {
                0 -> {
                    if (i >= data.size) return null
                    data[i++].toInt() and 0xFF
                }
                1 -> {
                    if (i + 2 > data.size) return null
                    (((data[i].toInt() and 0xFF) shl 8) or (data[i + 1].toInt() and 0xFF)).also { i += 2 }
                }
                2 -> {
                    if (i + 4 > data.size) return null
                    u32(data, i).also { i += 4 }
                }
                else -> data.size - i
            }
        }
        if (length < 0 || i + length > data.size) return null
        return Header(tag, i, length)
    }

    private fun newFormatHeader(tag: Int, bodyLen: Int): ByteArray = when {
        bodyLen < 192 -> byteArrayOf((0xC0 or tag).toByte(), bodyLen.toByte())
        bodyLen < 8384 -> {
            val l = bodyLen - 192
            byteArrayOf((0xC0 or tag).toByte(), (0xC0 or (l shr 8)).toByte(), (l and 0xFF).toByte())
        }
        else -> byteArrayOf((0xC0 or tag).toByte(), 0xFF.toByte()) + u32be(bodyLen)
    }

    private fun u32(b: ByteArray, o: Int): Int =
        ((b[o].toInt() and 0xFF) shl 24) or ((b[o + 1].toInt() and 0xFF) shl 16) or
            ((b[o + 2].toInt() and 0xFF) shl 8) or (b[o + 3].toInt() and 0xFF)

    private fun u32be(v: Int): ByteArray =
        byteArrayOf((v ushr 24).toByte(), (v ushr 16).toByte(), (v ushr 8).toByte(), v.toByte())
}
