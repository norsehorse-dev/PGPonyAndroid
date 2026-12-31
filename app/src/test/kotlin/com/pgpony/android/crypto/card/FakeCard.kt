// FakeCard.kt
// PGPony Android, 4.9.0
//
// An OpenPGP card in software for tests: an Ed25519 key in the signature slot,
// an X25519 key in the decryption slot, and an application ID with a chosen
// serial number. It answers SELECT, GET DATA (Application Related Data),
// VERIFY and PSO, and refuses everything else, the KDF read included.

package com.pgpony.android.crypto.card

import org.bouncycastle.bcpg.HashAlgorithmTags
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags
import org.bouncycastle.bcpg.sig.KeyFlags
import org.bouncycastle.crypto.AsymmetricCipherKeyPair
import org.bouncycastle.crypto.agreement.X25519Agreement
import org.bouncycastle.crypto.generators.Ed25519KeyPairGenerator
import org.bouncycastle.crypto.generators.X25519KeyPairGenerator
import org.bouncycastle.crypto.params.Ed25519KeyGenerationParameters
import org.bouncycastle.crypto.params.X25519KeyGenerationParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.bouncycastle.openpgp.PGPKeyRingGenerator
import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.PGPSecretKeyRing
import org.bouncycastle.openpgp.PGPSignature
import org.bouncycastle.openpgp.PGPSignatureSubpacketGenerator
import org.bouncycastle.openpgp.operator.bc.BcPGPContentSignerBuilder
import org.bouncycastle.openpgp.operator.bc.BcPGPDigestCalculatorProvider
import org.bouncycastle.openpgp.operator.bc.BcPGPKeyPair
import java.security.SecureRandom
import java.util.Date

internal class FakeCard(private val pin: String = PIN) : CardTransport {

    private val signKey: AsymmetricCipherKeyPair = Ed25519KeyPairGenerator().apply {
        init(Ed25519KeyGenerationParameters(SecureRandom()))
    }.generateKeyPair()

    private val decKey: AsymmetricCipherKeyPair = X25519KeyPairGenerator().apply {
        init(X25519KeyGenerationParameters(SecureRandom()))
    }.generateKeyPair()

    val secretRing: PGPSecretKeyRing
    val publicRing: PGPPublicKeyRing

    init {
        val created = Date(System.currentTimeMillis() - 24 * 3600 * 1000L)
        val master = BcPGPKeyPair(PublicKeyAlgorithmTags.EDDSA_LEGACY, signKey, created)
        val enc = BcPGPKeyPair(PublicKeyAlgorithmTags.ECDH, decKey, created)
        val gen = PGPKeyRingGenerator(
            PGPSignature.POSITIVE_CERTIFICATION, master, "Card <card@example.test>",
            BcPGPDigestCalculatorProvider().get(HashAlgorithmTags.SHA1),
            PGPSignatureSubpacketGenerator().apply {
                setKeyFlags(false, KeyFlags.CERTIFY_OTHER or KeyFlags.SIGN_DATA)
            }.generate(),
            null, BcPGPContentSignerBuilder(master.publicKey.algorithm, HashAlgorithmTags.SHA256), null
        )
        gen.addSubKey(
            enc,
            PGPSignatureSubpacketGenerator().apply {
                setKeyFlags(false, KeyFlags.ENCRYPT_COMMS or KeyFlags.ENCRYPT_STORAGE)
            }.generate(),
            null
        )
        secretRing = gen.generateSecretKeyRing()
        publicRing = gen.generatePublicKeyRing()
    }

    val encryptionKey get() = publicRing.publicKeys.asSequence().first { !it.isMasterKey }

    /** INS of every command received, in order. */
    val commands = mutableListOf<Int>()

    /** False: the card has left. Any command then fails the test. */
    var present = true

    override fun transceive(commandApdu: ByteArray): ByteArray {
        check(present) { "the card was used after it left" }
        val c = commandApdu.copyOf()
        val ins = c[1].toInt() and 0xFF
        commands += ins
        val p1p2 = ((c[2].toInt() and 0xFF) shl 8) or (c[3].toInt() and 0xFF)
        return when {
            ins == OpenPgpCard.INS_SELECT -> OK
            ins == OpenPgpCard.INS_GET_DATA && p1p2 == 0x006E -> applicationRelatedData() + OK
            ins == OpenPgpCard.INS_VERIFY ->
                if (String(body(c), Charsets.UTF_8) == pin) OK else byteArrayOf(0x63, 0xC2.toByte())
            ins == OpenPgpCard.INS_PERFORM_SECURITY_OPERATION && p1p2 == 0x9E9A -> {
                val digest = body(c)
                val signer = Ed25519Signer().apply { init(true, signKey.private); update(digest, 0, digest.size) }
                signer.generateSignature() + OK
            }
            ins == OpenPgpCard.INS_PERFORM_SECURITY_OPERATION && p1p2 == 0x8086 -> {
                val data = body(c)
                val agreement = X25519Agreement().apply { init(decKey.private) }
                val shared = ByteArray(agreement.agreementSize)
                agreement.calculateAgreement(X25519PublicKeyParameters(data, data.size - 32), shared, 0)
                shared + OK
            }
            else -> byteArrayOf(0x6D, 0x00)
        }
    }

    private fun body(c: ByteArray): ByteArray = c.copyOfRange(5, 5 + (c[4].toInt() and 0xFF))

    private fun applicationRelatedData(): ByteArray {
        val slots = publicRing.publicKey.fingerprint + encryptionKey.fingerprint + ByteArray(20)
        return tlv(OpenPgpCard.DO_AID, AID) + tlv(OpenPgpCard.DO_DISCRETIONARY, tlv(0xC5, slots))
    }

    private fun tlv(tag: Int, value: ByteArray): ByteArray {
        val length = if (value.size < 0x80) byteArrayOf(value.size.toByte())
        else byteArrayOf(0x81.toByte(), value.size.toByte())
        return byteArrayOf(tag.toByte()) + length + value
    }

    companion object {
        const val PIN = "123456"
        private val OK = byteArrayOf(0x90.toByte(), 0x00)

        /** Manufacturer 0006 (Yubico) and serial 5EA1C0DE. */
        val SERIAL = byteArrayOf(0x5E, 0xA1.toByte(), 0xC0.toByte(), 0xDE.toByte())
        val AID = byteArrayOf(
            0xD2.toByte(), 0x76, 0x00, 0x01, 0x24, 0x01, 0x03, 0x04, 0x00, 0x06
        ) + SERIAL + byteArrayOf(0x00, 0x00)
    }
}
