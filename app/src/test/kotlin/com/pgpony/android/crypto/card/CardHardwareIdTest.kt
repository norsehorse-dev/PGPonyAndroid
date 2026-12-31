// CardHardwareIdTest.kt
// PGPony Android, 4.9.0 (item 17)
//
// Nothing that identifies the security key itself may reach what PGPony makes
// with it. A card gives its application ID (manufacturer and serial number)
// with every scan; these tests sign, encrypt and decrypt on a fake card with a
// known serial and look for it in everything that comes out.
//
// The OpenPGP key's own fingerprint is a different thing: the card stores a
// copy, and every signature names it in its Issuer Fingerprint subpacket, as
// one made on the phone does. It identifies the key, not the device.
//
// One place carries the serial on purpose: the divert-to-card stub a private
// key export holds after Move to Security Key. gpg's format puts the card's
// application ID there so gpg knows which card has the key. The last test pins
// that, so it stays the only one.

package com.pgpony.android.crypto.card

import com.pgpony.android.crypto.PGPCryptoService
import org.bouncycastle.openpgp.PGPUtil
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File

class CardHardwareIdTest {

    private val pin = FakeCard.PIN.toByteArray()
    private val text = "Signed on a security key.\nSecond line.\n"

    private fun ByteArray.holds(part: ByteArray): Boolean =
        (0..size - part.size).any { i -> part.indices.all { this[i + it] == part[it] } }

    private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it.toInt() and 0xFF) }

    /** Fails when [out] holds the serial or the application ID, raw or as text, armored or not. */
    private fun assertNoHardwareId(what: String, out: ByteArray) {
        val forms = mutableListOf(out)
        runCatching { PGPUtil.getDecoderStream(ByteArrayInputStream(out)).readBytes() }.getOrNull()?.let { forms += it }
        val serial = hex(FakeCard.SERIAL)
        for (form in forms) {
            assertFalse("$what holds the card's serial", form.holds(FakeCard.SERIAL))
            assertFalse("$what holds the card's application ID", form.holds(FakeCard.AID.copyOf(6)))
            assertFalse("$what names the card's serial", String(form, Charsets.ISO_8859_1).contains(serial, ignoreCase = true))
        }
    }

    private fun decryptOnPhone(card: FakeCard, message: ByteArray): ByteArray {
        // The packets inside the encryption, before they are parsed.
        val factory = org.bouncycastle.openpgp.jcajce.JcaPGPObjectFactory(
            PGPUtil.getDecoderStream(ByteArrayInputStream(message))
        )
        val list = factory.nextObject() as org.bouncycastle.openpgp.PGPEncryptedDataList
        val data = list[0] as org.bouncycastle.openpgp.PGPPublicKeyEncryptedData
        val key = card.secretRing.getSecretKey(data.keyID).extractPrivateKey(null)
        return data.getDataStream(org.bouncycastle.openpgp.operator.bc.BcPublicKeyDataDecryptorFactory(key)).readBytes()
    }

    @Test
    fun `the card does report its serial, so the checks below look for something real`() {
        val info = OpenPgpCardSession(FakeCard()).readCardInfo()
        assertEquals(hex(FakeCard.SERIAL).uppercase(), info.serialHex.uppercase())
    }

    @Test
    fun `clear-signed text and a detached signature carry no hardware ID`() {
        val card = FakeCard()
        val session = OpenPgpCardSession(card)
        session.readCardInfo()
        val signing = CardSigningService.shared
        val key = card.publicRing.publicKey
        assertNoHardwareId("clear-signed text", signing.signClear(session, key, pin, text).toByteArray())
        assertNoHardwareId("armored signature", signing.signDetached(session, key, pin, text.toByteArray()))
        assertNoHardwareId("binary signature", signing.signDetached(session, key, pin, text.toByteArray(), armor = false))
    }

    @Test
    fun `an encrypted and signed message carries no hardware ID, outside or inside`() {
        val card = FakeCard()
        val session = OpenPgpCardSession(card)
        session.readCardInfo()
        val buffered = PGPCryptoService.shared.encrypt(
            data = text.toByteArray(), recipientPublicKeys = listOf(card.publicRing),
            cardSession = session, cardPin = pin, cardSigningPublicKey = card.publicRing.publicKey, armor = false
        )
        val streamed = ByteArrayOutputStream()
        PGPCryptoService.shared.encryptStream(
            input = ByteArrayInputStream(text.toByteArray()), output = streamed,
            recipientPublicKeys = listOf(card.publicRing), armor = false, enableCompression = false,
            cardSigningPublicKey = card.publicRing.publicKey,
            cardSignLater = { CardPGPContentSignerBuilder.signWithSession(session, pin, it) }
        )
        for (message in listOf(buffered, streamed.toByteArray())) {
            assertNoHardwareId("encrypted message", message)
        }
        // Without compression, the signature packet inside is readable as it is.
        assertNoHardwareId("signed content", decryptOnPhone(card, streamed.toByteArray()))
    }

    @Test
    fun `a decrypt result carries no hardware ID`() {
        val card = FakeCard()
        val message = PGPCryptoService.shared.encrypt(
            data = text.toByteArray(), recipientPublicKeys = listOf(card.publicRing),
            signingSecretKey = card.secretRing, armor = true
        )
        val r = CardDecryptService.shared.decryptBytes(
            OpenPgpCardSession(card), card.publicRing, pin, message, listOf(card.publicRing)
        )
        assertEquals(text, String(r.data))
        assertNoHardwareId("decrypted text", r.data)
        assertNoHardwareId("decrypt result", r.copy(data = ByteArray(0)).toString().toByteArray())
        r.signaturePackets.forEach { assertNoHardwareId("signature packet", it) }
    }

    @Test
    fun `errors from the card don't name it`() {
        val card = FakeCard()
        val session = OpenPgpCardSession(card)
        session.readCardInfo()
        val other = FakeCard()
        val message = PGPCryptoService.shared.encrypt("x".toByteArray(), listOf(other.publicRing), armor = false)
        val errors = listOf(
            runCatching { session.verify(OpenPgpCard.PW1_SIGN, "000000".toByteArray()) },
            runCatching { CardDecryptService.shared.decryptBytes(session, card.publicRing, pin, message) },
            runCatching { session.internalAuthenticate(ByteArray(32)) }
        ).map { it.exceptionOrNull() }
        for (e in errors) {
            assertTrue("each of these fails", e != null)
            assertNoHardwareId("error", e.toString().toByteArray())
        }
    }

    @Test
    fun `the security key code writes no log`() {
        val root = sequenceOf(File("src/main/java/com/pgpony/android"), File("app/src/main/java/com/pgpony/android"))
            .first { it.isDirectory }
        val files = listOf("crypto/card", "nfc", "usb").flatMap { d -> File(root, d).listFiles().orEmpty().toList() } +
            File(root, "provider").listFiles().orEmpty().filter { it.name.startsWith("ProviderCard") }
        assertTrue(files.size > 30)
        val logging = Regex("""\bLog\.[a-z]+\(|\bprintln\(|printStackTrace""")
        for (f in files) assertFalse("${f.name} writes a log", logging.containsMatchIn(f.readText()))
    }

    @Test
    fun `gpg's card stub in a private key export is the one place with the serial`() {
        val card = FakeCard()
        val stub = KeyToCard.divertToCardStub(card.secretRing.secretKey, FakeCard.AID)
        assertTrue(stub.encoded.holds(FakeCard.AID))
        assertNoHardwareId("public key", stub.publicKey.encoded)
    }
}
