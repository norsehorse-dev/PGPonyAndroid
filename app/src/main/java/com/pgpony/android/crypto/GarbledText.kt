// GarbledText.kt
// PGPony Android, 4.8.6 RC4 (#148)
//
// A page served as UTF-8 but read by the browser in another encoding shows its non-ASCII characters garbled, and a
// copy from it carries the garbled text: "Duterte's" with a curly apostrophe comes out as "Duterte窶冱" when the bytes
// are read as Shift_JIS. The text is then not what was signed, and the signature fails. Chrome picks Shift_JIS for a
// plain text file with no charset on a .jp site, which is where VeraCrypt's canary is.
//
// This undoes that: the text is turned back into bytes the way the browser read them, and those bytes are read as
// strict UTF-8. It only offers candidates; the caller still has to verify a signature over one, so a wrong guess
// can't pass a check.
//
// Two browser behaviours need care:
// - windows-1252 as browsers read it (the WHATWG Encoding Standard) turns the five bytes windows-1252 leaves undefined
//   (0x81, 0x8D, 0x8F, 0x90, 0x9D) into the control characters with the same number. Java's windows-1252 has no
//   mapping for those, so this file maps them back itself. Without it, one curly closing quote (E2 80 9D) or a "č"
//   (C4 8D) makes the whole form unusable.
// - Shift_JIS drops a byte for good where a lead byte is followed by a byte that can't follow it: it shows U+FFFD and
//   reads the next byte on its own. "ć" (C4 87) before a space comes out as "ﾄ" and U+FFFD, and the 0x87 is gone. For
//   up to [MAX_LOST] such marks, each byte the decoder could have dropped there is tried, and only a result that is
//   valid UTF-8 is offered. The signature check decides which, if any, is right.

package com.pgpony.android.crypto

import java.nio.ByteBuffer
import java.nio.CharBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.Charset
import java.nio.charset.CodingErrorAction

object GarbledText {

    private const val REPLACEMENT = '\uFFFD'

    /** At most this many U+FFFD marks are filled in; 32 choices each, so at most about a thousand candidates. */
    internal const val MAX_LOST = 2

    /** Bytes a Shift_JIS decoder may have dropped at a U+FFFD: every lead byte, and the bytes that never decode. */
    private val lostByteCandidates: List<Byte> =
        ((0x81..0x9F) + (0xE0..0xFC) + listOf(0xA0, 0xFD, 0xFE, 0xFF)).map { it.toByte() }

    /**
     * Repaired forms of [text], likeliest first: windows-1252, then Shift_JIS with nothing lost, then Shift_JIS with
     * the lost bytes filled in. Lazy, so a caller that stops at the first form whose signature checks out does no
     * more work. Empty when [text] is all ASCII, since then nothing was garbled.
     */
    fun repairs(text: String): Sequence<String> {
        if (text.all { it.code < 0x80 }) return emptySequence()
        return sequence {
            val seen = HashSet<String>()
            val forms = sequenceOf(windows1252(text), shiftJis(text)).filterNotNull() + shiftJisWithLostBytes(text)
            for (form in forms) if (form != text && seen.add(form)) yield(form)
        }
    }

    /** [text] as browsers' windows-1252 would have shown it, turned back into bytes and read as UTF-8. */
    internal fun windows1252(text: String): String? {
        val cp1252 = runCatching { Charset.forName("windows-1252") }.getOrNull() ?: return null
        val out = ByteArray(text.length)
        for ((i, c) in text.withIndex()) {
            val code = c.code
            out[i] = when {
                code < 0x80 -> code.toByte()
                code <= 0xFF -> code.toByte() // Latin-1 range, and the five control characters browsers produce
                else -> strictEncode(cp1252, c.toString())?.singleOrNull() ?: return null
            }
        }
        return strictUtf8(out)
    }

    /** [text] read back from Shift_JIS, when it has no U+FFFD. */
    internal fun shiftJis(text: String): String? {
        if (text.contains(REPLACEMENT)) return null
        val charset = shiftJisCharset() ?: return null
        return strictEncode(charset, text)?.let { strictUtf8(it) }
    }

    /** [text] read back from Shift_JIS with each U+FFFD (at most [MAX_LOST]) filled with a byte it may have lost. */
    internal fun shiftJisWithLostBytes(text: String): Sequence<String> {
        val marks = text.count { it == REPLACEMENT }
        if (marks == 0 || marks > MAX_LOST) return emptySequence()
        val charset = shiftJisCharset() ?: return emptySequence()
        val parts = text.split(REPLACEMENT).map { strictEncode(charset, it) ?: return emptySequence() }
        return sequence {
            val choice = IntArray(marks)
            while (true) {
                val buf = java.io.ByteArrayOutputStream()
                for ((i, part) in parts.withIndex()) {
                    buf.write(part)
                    if (i < marks) buf.write(lostByteCandidates[choice[i]].toInt())
                }
                strictUtf8(buf.toByteArray())?.let { yield(it) }
                var k = marks - 1
                while (k >= 0 && ++choice[k] == lostByteCandidates.size) { choice[k] = 0; k-- }
                if (k < 0) break
            }
        }
    }

    private fun shiftJisCharset(): Charset? =
        runCatching { Charset.forName("windows-31j") }.getOrNull()
            ?: runCatching { Charset.forName("Shift_JIS") }.getOrNull()

    private fun strictEncode(charset: Charset, text: String): ByteArray? = try {
        val bb = charset.newEncoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
            .encode(CharBuffer.wrap(text))
        ByteArray(bb.remaining()).also { bb.get(it) }
    } catch (_: CharacterCodingException) {
        null
    }

    private fun strictUtf8(bytes: ByteArray): String? = try {
        Charsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
            .decode(ByteBuffer.wrap(bytes))
            .toString()
    } catch (_: CharacterCodingException) {
        null
    }

    /** The signature itself failed (not a signer that didn't pass, an unknown signer, or a verified one). */
    fun signatureFailed(result: VerificationResult): Boolean =
        result is VerificationResult.Invalid && result.signerStatus == null

    /** A form worth showing instead of the original: the signature checked out over it. */
    fun signatureChecked(result: VerificationResult): Boolean =
        result is VerificationResult.Verified || (result is VerificationResult.Invalid && result.signerStatus != null)
}
