// GnuSexp.kt
// PGPony Android 4.9.0 (item 20, #152): the canonical S-expressions gpg-agent
// keeps secret keys in, and the passphrase protection inside them.
//
// Moved out of GnuCompositeSecret, which needed it for the ECC half of a
// LibrePGP Kyber subkey. Since GnuPG 2.5.25 the Kyber half is protected the
// same way, and `gpg --export-options mode1003` writes every other kind of key
// in this form too (GnuAgentSecret).
//
// A protected key list:
//
//   (<algo> <public parameters>
//      (protected openpgp-s2k3-ocb-aes ((sha1 <salt8> <count>) <nonce12>) <ct>)
//      (protected-at <ts>))
//
// The key is the salted and iterated SHA-1 S2K of the passphrase, 16 octets.
// The cipher is AES-128-OCB with a 16-octet tag, and the associated data is the
// list without its protected element. The plaintext is "((" the secret
// parameters "))".

package com.pgpony.android.crypto

import com.pgpony.android.crypto.pqc.LibrePGPGnuSecretExport
import org.bouncycastle.crypto.InvalidCipherTextException
import org.bouncycastle.crypto.engines.AESEngine
import org.bouncycastle.crypto.modes.OCBBlockCipher
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.KeyParameter
import java.io.ByteArrayOutputStream
import java.security.SecureRandom
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

internal object GnuSexp {

    private const val MAX_DEPTH = 12
    private const val PROTECTION = "openpgp-s2k3-ocb-aes"
    /** The count this app writes when it protects a key (as LibrePGPGnuSecretExport). */
    private const val S2K_COUNT = 106521600
    /** The most SHA-1 input a key file may ask for before its passphrase is tried. */
    private const val MAX_S2K_COUNT = 1_000_000_000L

    /** The passphrase does not open the key. */
    class WrongPassphrase : Exception("wrong passphrase for the gpg secret key")
    /** The key is protected in a way this app does not read. */
    class Unsupported(message: String) : Exception(message)

    class Node(
        val src: ByteArray,
        val start: Int,
        val end: Int,
        val atom: Boolean,
        val valueStart: Int,
        val children: List<Node>
    ) {
        /** The element as it stands in the source, length prefix or parentheses included. */
        fun bytes(): ByteArray = src.copyOfRange(start, end)
        fun value(): ByteArray = src.copyOfRange(valueStart, end)
        fun text(): String? = if (atom && end - valueStart <= 64) String(src, valueStart, end - valueStart, Charsets.US_ASCII) else null
        /** The first atom of a list, as text. */
        fun head(): String? = if (atom) null else children.firstOrNull()?.text()
        fun child(name: String): Node? = children.firstOrNull { !it.atom && it.head() == name }
        /** The value of the atom at [i] in a list, or null. */
        fun valueAt(i: Int): ByteArray? = if (atom) null else children.getOrNull(i)?.takeIf { it.atom }?.value()
    }

    /** Parse the one list that fills [src] from [from] to [to]. */
    fun parse(src: ByteArray, from: Int = 0, to: Int = src.size): Node {
        val node = parsePrefix(src, from, to)
        require(node.end == to) { "malformed S-expression" }
        return node
    }

    /** Parse the one list that starts at [from]; what follows it is not read. */
    fun parsePrefix(src: ByteArray, from: Int, to: Int): Node {
        require(from < to && src[from].toInt() == '('.code) { "malformed S-expression" }
        return parseList(src, from, to, 0)
    }

    private fun parseList(src: ByteArray, from: Int, to: Int, depth: Int): Node {
        require(depth <= MAX_DEPTH) { "S-expression nested too deep" }
        var i = from + 1
        val children = ArrayList<Node>()
        while (true) {
            require(i < to) { "malformed S-expression" }
            val c = src[i].toInt()
            if (c == ')'.code) return Node(src, from, i + 1, false, from, children)
            if (c == '('.code) {
                val child = parseList(src, i, to, depth + 1)
                children.add(child)
                i = child.end
                continue
            }
            var n = 0
            var digits = 0
            while (i < to && src[i].toInt() in '0'.code..'9'.code) {
                n = n * 10 + (src[i].toInt() - '0'.code)
                digits++
                i++
                require(digits <= 7) { "malformed S-expression" }
            }
            require(digits > 0 && i < to && src[i].toInt() == ':'.code) { "malformed S-expression" }
            val valueStart = i + 1
            require(n <= to - valueStart) { "malformed S-expression" }
            children.add(Node(src, valueStart - digits - 1, valueStart + n, true, valueStart, emptyList()))
            i = valueStart + n
        }
    }

    fun atom(o: ByteArrayOutputStream, b: ByteArray) {
        o.write(b.size.toString().toByteArray(Charsets.US_ASCII)); o.write(':'.code); o.write(b)
    }

    fun atom(o: ByteArrayOutputStream, t: String) = atom(o, t.toByteArray(Charsets.US_ASCII))

    /** The first list named [name] in [n], however deep. */
    fun findList(n: Node, name: String, depth: Int = 0): Node? {
        if (n.atom || depth > MAX_DEPTH) return null
        if (n.head() == name) return n
        for (c in n.children) findList(c, name, depth + 1)?.let { return it }
        return null
    }

    // ── protection ────────────────────────────────────────────────────

    private class Params(val prot: Node, val salt: ByteArray, val count: Int, val nonce: ByteArray, val ct: ByteArray)

    private fun malformed(): Nothing = throw IllegalArgumentException("malformed gpg-agent protection")

    private fun params(list: Node): Params {
        val prot = list.child("protected") ?: throw IllegalArgumentException("the protected gpg key has no protected element")
        val mode = prot.children.getOrNull(1)?.takeIf { it.atom }?.text()
        if (mode != PROTECTION) throw Unsupported("unsupported gpg-agent protection ${mode ?: "?"}")
        val p = prot.children.getOrNull(2)?.takeIf { !it.atom } ?: malformed()
        val s2k = p.children.getOrNull(0)?.takeIf { !it.atom } ?: malformed()
        if (s2k.head() != "sha1") throw Unsupported("unsupported gpg-agent S2K hash ${s2k.head() ?: "?"}")
        val salt = s2k.valueAt(1) ?: malformed()
        val count = s2k.children.getOrNull(2)?.takeIf { it.atom }?.text()?.toLongOrNull() ?: malformed()
        if (count < 0 || count > MAX_S2K_COUNT) throw Unsupported("unsupported gpg-agent S2K count $count")
        return Params(prot, salt, count.toInt(), p.valueAt(1) ?: malformed(), prot.valueAt(3) ?: malformed())
    }

    /** Throws [Unsupported] when the protected key list [list] is one [open] cannot read. */
    fun requireSupported(list: Node) { params(list) }

    /** The secret parameters of the protected key list [list], as the list that was encrypted. */
    fun open(list: Node, passphrase: CharArray): Node {
        val p = params(list)
        val aad = ByteArrayOutputStream().apply {
            write('('.code)
            for (c in list.children) if (c !== p.prot) write(c.bytes())
            write(')'.code)
        }.toByteArray()
        val key = LibrePGPGnuSecretExport.s2kSha1(charsToBytes(passphrase), p.salt, p.count, 16)
        val plain = try {
            ocb(false, key, p.nonce, aad, p.ct)
        } catch (e: InvalidCipherTextException) {
            throw WrongPassphrase()
        }
        return parse(plain)
    }

    /** The children of [list] that are public: everything but [secretNames] and the protection. */
    fun publicChildren(list: Node, secretNames: Set<String>): List<Node> = list.children.filter { c ->
        c.atom || c.head().let { it !in secretNames && it != "protected" && it != "protected-at" }
    }

    /** A (protected-private-key (...)) of [kept] with [secrets], written out lists, under [passphrase]. */
    fun protectedPart(kept: List<Node>, secrets: ByteArray, passphrase: CharArray, random: SecureRandom): ByteArray {
        val salt = ByteArray(8).also { random.nextBytes(it) }
        val nonce = ByteArray(12).also { random.nextBytes(it) }
        val protectedAt = ByteArrayOutputStream().apply {
            write('('.code); atom(this, "protected-at"); atom(this, timestamp()); write(')'.code)
        }.toByteArray()
        val aad = ByteArrayOutputStream().apply {
            write('('.code)
            kept.forEach { write(it.bytes()) }
            write(protectedAt)
            write(')'.code)
        }.toByteArray()
        val plain = ByteArrayOutputStream().apply {
            write('('.code); write('('.code); write(secrets); write(')'.code); write(')'.code)
        }.toByteArray()
        val key = LibrePGPGnuSecretExport.s2kSha1(charsToBytes(passphrase), salt, S2K_COUNT, 16)
        val ct = ocb(true, key, nonce, aad, plain)
        return ByteArrayOutputStream().apply {
            write('('.code); atom(this, "protected-private-key")
            write('('.code)
            kept.forEach { write(it.bytes()) }
            write('('.code); atom(this, "protected"); atom(this, PROTECTION)
            write('('.code)
            write('('.code); atom(this, "sha1"); atom(this, salt); atom(this, S2K_COUNT.toString()); write(')'.code)
            atom(this, nonce)
            write(')'.code)
            atom(this, ct)
            write(')'.code)
            write(protectedAt)
            write(')'.code)
            write(')'.code)
        }.toByteArray()
    }

    /** A (private-key (...)) of [kept] with [secrets] in the clear. */
    fun plainPart(kept: List<Node>, secrets: ByteArray): ByteArray = ByteArrayOutputStream().apply {
        write('('.code); atom(this, "private-key")
        write('('.code)
        kept.forEach { write(it.bytes()) }
        write(secrets)
        write(')'.code); write(')'.code)
    }.toByteArray()

    /** AES-128-OCB with a 16-octet tag, as gpg-agent's openpgp-s2k3-ocb-aes. */
    private fun ocb(encrypt: Boolean, key: ByteArray, nonce: ByteArray, aad: ByteArray, input: ByteArray): ByteArray {
        val cipher = OCBBlockCipher(AESEngine.newInstance(), AESEngine.newInstance())
        cipher.init(encrypt, AEADParameters(KeyParameter(key), 128, nonce, aad))
        val out = ByteArray(cipher.getOutputSize(input.size))
        var n = cipher.processBytes(input, 0, input.size, out, 0)
        n += cipher.doFinal(out, n)
        return out.copyOf(n)
    }

    private fun timestamp(): ByteArray {
        val fmt = SimpleDateFormat("yyyyMMdd'T'HHmmss", Locale.US)
        fmt.timeZone = TimeZone.getTimeZone("UTC")
        return fmt.format(Date()).toByteArray(Charsets.US_ASCII)
    }

    private fun charsToBytes(c: CharArray): ByteArray = String(c).toByteArray(Charsets.UTF_8)
}
