// PastedSignature.kt
// PGPony Android, 4.8.6 RC2 (#148): text with a detached signature block under
// it, pasted as one piece. Sites publish signed statements this way: the text
// file, then the .asc made over it.
//
// A detached signature is over the exact octets of the file, and a paste loses
// two things about them: whether lines ended in LF or CRLF, and how many line
// endings came before the signature block (the file's own last one, plus
// whatever the page put between). So the text is checked in each of those few
// forms. Nothing else is varied: a changed, added or missing character fails.

package com.pgpony.android.crypto

class PastedSignature private constructor(
    /** The signed text, without the line endings between it and the block. */
    val text: String,
    /** The armored signature block. */
    val signature: String,
    /** How many line endings stood between the text and the block. */
    private val gap: Int
) {

    /** 4.8.6 RC4 (#148): the same signature over other text (the pasted text with garbled characters repaired). */
    fun withText(other: String): PastedSignature = PastedSignature(other, signature, gap)

    /** The octets the signature may have been made over, likeliest first. */
    internal fun candidates(): List<ByteArray> {
        val endings = listOf(1, 0, gap, gap - 1, 2).filter { it >= 0 }.distinct()
        val lf = endings.map { text + "\n".repeat(it) }
        return (lf + lf.map { it.replace("\n", "\r\n") }).distinct().map { it.toByteArray(Charsets.UTF_8) }
    }

    /**
     * [check] run over each candidate until one settles it: the signature
     * verifies, or it does but its signer does not pass (revoked, expired ...),
     * or the signer is unknown, which no other form would change. Otherwise the
     * first failure. The result carries [text] as its signed content.
     */
    fun verify(check: (ByteArray) -> VerificationResult): VerificationResult {
        var failed: VerificationResult? = null
        for (data in candidates()) {
            when (val r = check(data)) {
                is VerificationResult.Verified -> return r.copy(signedContent = text)
                is VerificationResult.UnknownSigner -> return r.copy(signedContent = text)
                is VerificationResult.Invalid -> {
                    val shown = r.copy(signedContent = text)
                    if (r.signerStatus != null) return shown
                    if (failed == null) failed = shown
                }
                is VerificationResult.Unsigned -> return r
            }
        }
        return failed ?: VerificationResult.Invalid("No signed text", null, text)
    }

    companion object {
        private val BEGIN = Regex("(?m)^[ \\t]*-----BEGIN PGP SIGNATURE-----[ \\t]*$")
        private const val END = "-----END PGP SIGNATURE-----"

        /**
         * [input] split at its first signature block, or null when it has no
         * complete block or nothing but blank space above it.
         */
        fun split(input: String): PastedSignature? {
            val t = input.replace("\r\n", "\n").replace('\r', '\n')
            val begin = BEGIN.find(t) ?: return null
            val end = t.indexOf(END, begin.range.last)
            if (end < 0) return null
            val above = t.substring(0, begin.range.first)
            if (above.isBlank()) return null
            val text = above.trimEnd('\n')
            // Armor indented by the page it was copied from still has to parse.
            val block = t.substring(begin.range.first, end + END.length).lines().joinToString("\n") { it.trim() }
            return PastedSignature(text, block + "\n", above.length - text.length)
        }
    }
}
