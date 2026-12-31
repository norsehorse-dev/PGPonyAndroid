// CardOpenedFile.kt
// PGPony Android, 4.9.0 (item 9, #132)
//
// A picked or shared file whose session key a security key has recovered,
// between the card operation and the rest of the decrypt. The card is needed
// only for the first of the two, so a file of any size opens with one tap and
// is then decrypted from its URI in chunks, like a file for a key on the phone.

package com.pgpony.android.ui.util

import com.pgpony.android.PGPonyApp
import com.pgpony.android.R
import com.pgpony.android.crypto.DecryptStreamResult
import com.pgpony.android.crypto.card.CardDecryptService
import com.pgpony.android.crypto.card.OpenPgpCardSession
import com.pgpony.android.crypto.mime.MimeEnvelope
import kotlinx.coroutines.Job
import org.bouncycastle.openpgp.PGPPublicKeyRing
import java.io.File
import java.io.IOException
import java.io.InputStream

class CardOpenedFile private constructor(
    private val input: InputStream,
    private val message: CardDecryptService.OpenedMessage,
    private val reader: Reader
) {
    /** The job reading the body, once there is one; its cancellation stops the read. */
    private class Reader {
        @Volatile var job: Job? = null
    }

    /**
     * Decrypt the body into [out], a private file the caller deletes when this
     * throws. Blocking, and stops when [job] is cancelled. Closes the input.
     */
    fun finish(out: File, verificationKeys: List<PGPPublicKeyRing>?, job: Job?): DecryptStreamResult {
        reader.job = job
        return input.use {
            out.outputStream().buffered().use { sink ->
                CardDecryptService.shared.finish(message, sink, verificationKeys)
            }
        }
    }

    /** Give the file back without decrypting it. */
    fun close() {
        runCatching { input.close() }
    }

    companion object {
        /**
         * Runs inside a card operation, with the applet selected. [onProgress]
         * gets the ciphertext octets read so far, here and in [finish].
         */
        fun open(
            uri: android.net.Uri,
            session: OpenPgpCardSession,
            pubRing: PGPPublicKeyRing,
            pin: ByteArray,
            onProgress: (Long) -> Unit
        ): CardOpenedFile {
            val reader = Reader()
            val input = ProgressInputStream(
                delegate = openAtMessage(uri),
                isCancelled = { reader.job?.isActive == false },
                onProgress = onProgress
            )
            return try {
                CardOpenedFile(input, CardDecryptService.shared.openOnCard(session, pubRing, pin, input), reader)
            } catch (e: Throwable) {
                runCatching { input.close() }
                throw e
            }
        }

        /**
         * [uri] opened at its OpenPGP message: past the mail headers of a saved
         * PGP/MIME mail (MimeEnvelope), at the start for anything else.
         */
        fun openAtMessage(uri: android.net.Uri): InputStream {
            val resolver = PGPonyApp.instance.contentResolver
            val offset = resolver.openInputStream(uri)?.use { MimeEnvelope.armoredPayloadOffset(it) } ?: -1L
            val raw = resolver.openInputStream(uri)
                ?: throw IOException(PGPonyApp.instance.getString(R.string.encdec_error_cannot_open_selected_file))
            var remaining = offset
            while (remaining > 0) {
                val skipped = raw.skip(remaining)
                if (skipped <= 0) {
                    if (raw.read() < 0) break
                    remaining--
                } else {
                    remaining -= skipped
                }
            }
            return raw
        }
    }
}
