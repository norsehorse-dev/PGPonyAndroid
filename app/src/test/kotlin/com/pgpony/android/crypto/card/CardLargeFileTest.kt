// CardLargeFileTest.kt
// PGPony Android, 4.9.0 (item 9, #132)
//
// Files of any size with a security key. Decrypting asks the card for the
// session key and reads the body afterwards, with the card gone. Encrypting
// and signing hashes and encrypts the whole file first and asks the card for
// the signature at the end.

package com.pgpony.android.crypto.card

import com.pgpony.android.crypto.PGPCryptoService
import com.pgpony.android.crypto.SignerStatus
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.security.MessageDigest

class CardLargeFileTest {

    private val pin = FakeCard.PIN.toByteArray()
    private val crypto = PGPCryptoService.shared
    private val service = CardDecryptService.shared

    /** [size] octets that don't compress, without holding them. */
    private class Generated(private val size: Long) : InputStream() {
        private var at = 0L
        private var x = 0x2545F491
        val finished get() = at >= size
        override fun read(): Int {
            if (at >= size) return -1
            at++
            x = x xor (x shl 13); x = x xor (x ushr 17); x = x xor (x shl 5)
            return x and 0xFF
        }
        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (at >= size) return -1
            var n = 0
            while (n < len) { val v = read(); if (v < 0) break; b[off + n++] = v.toByte() }
            return n
        }
    }

    private class Hashing : OutputStream() {
        val digest: MessageDigest = MessageDigest.getInstance("SHA-256")
        var count = 0L
        override fun write(b: Int) { digest.update(b.toByte()); count++ }
        override fun write(b: ByteArray, off: Int, len: Int) { digest.update(b, off, len); count += len }
    }

    private class Counting(input: InputStream) : java.io.FilterInputStream(input) {
        var count = 0L
        override fun read(): Int = super.read().also { if (it >= 0) count++ }
        override fun read(b: ByteArray, off: Int, len: Int): Int = super.read(b, off, len).also { if (it > 0) count += it }
        override fun markSupported() = false
    }

    private fun hashOf(size: Long) = Hashing().also { Generated(size).copyTo(it, 1 shl 16) }.digest.digest()

    private fun signedMessage(card: FakeCard, body: ByteArray): ByteArray = ByteArrayOutputStream().also { out ->
        crypto.encryptStream(
            input = ByteArrayInputStream(body), output = out, recipientPublicKeys = listOf(card.publicRing),
            signingSecretKey = card.secretRing, filename = "notes.bin", armor = false, enableCompression = false
        )
    }.toByteArray()

    @Test
    fun `a file past the old limit opens, and the card is only needed for its session key`() {
        val card = FakeCard()
        val size = 40L * 1024 * 1024
        val file = File.createTempFile("cardlarge", ".gpg")
        try {
            file.outputStream().buffered().use { out ->
                crypto.encryptStream(
                    input = Generated(size), output = out, recipientPublicKeys = listOf(card.publicRing),
                    signingSecretKey = card.secretRing, filename = "video.mp4", armor = false, enableCompression = false
                )
            }
            Counting(file.inputStream()).use { input ->
                val opened = service.openOnCard(OpenPgpCardSession(card), card.publicRing, pin, input)
                assertTrue("only the head is read with the card (${input.count})", input.count < 256 * 1024)
                card.present = false
                val out = Hashing()
                val result = service.finish(opened, out, listOf(card.publicRing))
                assertEquals(size, out.count)
                assertArrayEquals(hashOf(size), out.digest.digest())
                assertEquals("video.mp4", result.filename)
                assertEquals(SignerStatus.VERIFIED, result.signerStatus)
            }
        } finally {
            file.delete()
        }
    }

    @Test
    fun `an armored message opens the same way`() {
        val card = FakeCard()
        val body = ByteArray(300_000) { (it * 31).toByte() }
        val message = crypto.encrypt(body, listOf(card.publicRing), armor = true)
        val out = ByteArrayOutputStream()
        service.finish(
            service.openOnCard(OpenPgpCardSession(card), card.publicRing, pin, ByteArrayInputStream(message)), out
        )
        assertArrayEquals(body, out.toByteArray())
    }

    @Test
    fun `the first 64 KiB of a large message name its recipient`() {
        // How the share sheet tells that a large file is for a security key.
        val card = FakeCard()
        for (armor in listOf(false, true)) {
            val message = crypto.encrypt(ByteArray(300_000) { (it * 31).toByte() }, listOf(card.publicRing), armor = armor)
            assertEquals(listOf(card.encryptionKey.keyID), crypto.recipientKeyIDs(message.copyOf(1 shl 16)))
        }
    }

    @Test
    fun `the streamed and the in-memory decrypt agree`() {
        val card = FakeCard()
        val body = ByteArray(100_000) { (it * 7).toByte() }
        val message = signedMessage(card, body)
        val whole = service.decryptBytes(OpenPgpCardSession(card), card.publicRing, pin, message, listOf(card.publicRing))
        val out = ByteArrayOutputStream()
        val streamed = service.finish(
            service.openOnCard(OpenPgpCardSession(card), card.publicRing, pin, ByteArrayInputStream(message)),
            out, listOf(card.publicRing)
        )
        assertArrayEquals(whole.data, out.toByteArray())
        assertEquals(whole.filename, streamed.filename)
        assertEquals(whole.signerStatus, streamed.signerStatus)
        assertEquals(whole.signingKeyFingerprint, streamed.signingKeyFingerprint)
        assertEquals(whole.signerPrimaryFingerprint, streamed.signerPrimaryFingerprint)
    }

    @Test
    fun `a changed byte anywhere in the body fails`() {
        val card = FakeCard()
        val message = signedMessage(card, ByteArray(200_000) { it.toByte() })
        for (at in listOf(message.size / 3, message.size / 2, message.size - 2)) {
            val changed = message.copyOf().also { it[at] = (it[at].toInt() xor 1).toByte() }
            try {
                service.finish(
                    service.openOnCard(OpenPgpCardSession(card), card.publicRing, pin, ByteArrayInputStream(changed)),
                    ByteArrayOutputStream()
                )
                fail("byte $at was changed and the message opened")
            } catch (e: OpenPgpCardException.Malformed) {
                assertTrue(e.message!!.startsWith("Integrity check failed"))
            }
        }
    }

    @Test
    fun `a message cut short fails`() {
        val card = FakeCard()
        val message = signedMessage(card, ByteArray(200_000) { it.toByte() })
        val result = runCatching {
            service.finish(
                service.openOnCard(
                    OpenPgpCardSession(card), card.publicRing, pin,
                    ByteArrayInputStream(message.copyOf(message.size - 5000))
                ),
                ByteArrayOutputStream()
            )
        }
        assertTrue("${result.exceptionOrNull()}", result.exceptionOrNull() is OpenPgpCardException.Malformed)
    }

    @Test
    fun `a full disk is not reported as tampering`() {
        val card = FakeCard()
        val message = signedMessage(card, ByteArray(200_000) { it.toByte() })
        val full = object : OutputStream() {
            override fun write(b: Int) = throw java.io.IOException("No space left on device")
        }
        val e = runCatching {
            service.finish(
                service.openOnCard(OpenPgpCardSession(card), card.publicRing, pin, ByteArrayInputStream(message)), full
            )
        }.exceptionOrNull()
        assertEquals("No space left on device", e?.message)
    }

    @Test
    fun `a wrong PIN stops before the message is read`() {
        val card = FakeCard()
        val message = signedMessage(card, ByteArray(100_000))
        val input = Counting(ByteArrayInputStream(message))
        val e = runCatching {
            service.openOnCard(OpenPgpCardSession(card), card.publicRing, "000000".toByteArray(), input)
        }.exceptionOrNull()
        assertTrue("$e", e is OpenPgpCardException.WrongPin)
        assertEquals(0L, input.count)
    }

    @Test
    fun `the signature is asked for once, after the whole file has been read`() {
        val card = FakeCard()
        val size = 12L * 1024 * 1024
        val source = Generated(size)
        var asked = 0
        val file = File.createTempFile("cardsign", ".gpg")
        try {
            file.outputStream().buffered().use { out ->
                crypto.encryptStream(
                    input = source, output = out, recipientPublicKeys = listOf(card.publicRing),
                    filename = "video.mp4", armor = false, enableCompression = false,
                    cardSigningPublicKey = card.publicRing.publicKey,
                    cardSignLater = { input ->
                        asked++
                        assertTrue("the file is read before the card is needed", source.finished)
                        assertEquals("no card command before this", 0, card.commands.size)
                        CardPGPContentSignerBuilder.signWithSession(OpenPgpCardSession(card), pin, input)
                    }
                )
            }
            assertEquals(1, asked)
            val out = Hashing()
            val result = file.inputStream().use { input ->
                crypto.decryptStream(input, out, listOf(card.secretRing), null, listOf(card.publicRing))
            }
            assertArrayEquals(hashOf(size), out.digest.digest())
            assertEquals(SignerStatus.VERIFIED, result.signerStatus)
        } finally {
            file.delete()
        }
    }

    @Test
    fun `giving up on the tap ends the encrypt with an error`() {
        val card = FakeCard()
        val result = runCatching {
            crypto.encryptStream(
                input = Generated(100_000), output = ByteArrayOutputStream(),
                recipientPublicKeys = listOf(card.publicRing), armor = false,
                cardSigningPublicKey = card.publicRing.publicKey,
                cardSignLater = { throw java.io.InterruptedIOException("Operation cancelled") }
            )
        }
        assertTrue(result.isFailure)
    }
}
