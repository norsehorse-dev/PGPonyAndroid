// CardDecryptService.kt
// PGPony Android — HW Phase 3b
//
// Decrypt a PGP message addressed to the card's encryption (cv25519) key.
// Mirrors PGPCryptoService.decrypt's parsing (JcaPGPObjectFactory →
// PGPEncryptedDataList → matching PKESK → getDataStream → literal data) and
// only swaps the decryptor factory for the card-backed one.
//
// Runs inside an NFC operation (binder thread, card present): VERIFY PW1
// (0x82 / "other", which authorizes PSO:DECIPHER and — unlike the signature
// PIN — is NOT consumed per-op), then BC decrypts, calling into the card
// for the ECDH step. The card's public key ring must be PAIRED so we can
// match the PKESK key ID and read the ECDH KDF parameters.

package com.pgpony.android.crypto.card

import org.bouncycastle.openpgp.PGPEncryptedDataList
import org.bouncycastle.openpgp.PGPException
import com.pgpony.android.crypto.ContentWalker
import com.pgpony.android.crypto.DecryptStreamResult
import com.pgpony.android.crypto.MessageGrammar
import com.pgpony.android.crypto.PGPCryptoError
import com.pgpony.android.crypto.PGPCryptoService
import com.pgpony.android.crypto.SecurityLimits
import com.pgpony.android.crypto.SignerStatus
import org.bouncycastle.openpgp.PGPPublicKey
import org.bouncycastle.openpgp.PGPPublicKeyEncryptedData
import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.PGPUtil
import org.bouncycastle.openpgp.jcajce.JcaPGPObjectFactory
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream

class CardDecryptService private constructor() {

    companion object {
        val shared = CardDecryptService()

        /** Matched by ErrorTextRules. */
        private const val INTEGRITY_FAILED =
            "Integrity check failed - the message may have been tampered with."
    }

    /**
     * Decrypt [armored] (an ASCII-armored or binary PGP message) using the
     * card's encryption key. Returns the recovered plaintext as UTF-8.
     * See [decryptBytes] for the binary file-mode variant.
     */
    fun decrypt(
        session: OpenPgpCardSession,
        pubRing: PGPPublicKeyRing,
        pin: ByteArray,
        armored: String,
        verificationKeys: List<PGPPublicKeyRing>? = null
    ): CardDecryptResult = decryptBytes(
        session, pubRing, pin, armored.toByteArray(Charsets.UTF_8), verificationKeys
    )

    /**
     * Byte-oriented decrypt for file mode: [encrypted] may be binary
     * (armor=false). Returns the recovered bytes plus the literal-data
     * filename embedded at encrypt time (used to suggest an output name).
     *
     * If [verificationKeys] is supplied and the message carries an embedded
     * one-pass signature, the signature is verified against the matching
     * signer key (mirrors the software decrypt path) and the result is
     * reported in the returned [CardDecryptResult].
     */
    fun decryptBytes(
        session: OpenPgpCardSession,
        pubRing: PGPPublicKeyRing,
        pin: ByteArray,
        encrypted: ByteArray,
        verificationKeys: List<PGPPublicKeyRing>? = null
    ): CardDecryptResult {
        val opened = openOnCard(session, pubRing, pin, ByteArrayInputStream(encrypted))
        return withCardErrors {
            // The whole decrypted packet stream is read first (bounded), so the
            // integrity check below runs before any of the content is parsed.
            val plain = readCapped(opened.clear)
            requireIntact(opened)
            readContent(plain, verificationKeys)
        }
    }

    /**
     * A message whose session key the card has recovered. Everything after this
     * is done on the phone, so the card can leave. [finish] or [decryptBytes]
     * reads the body, once.
     */
    class OpenedMessage internal constructor(
        internal val chosen: PGPPublicKeyEncryptedData,
        internal val clear: java.io.InputStream
    )

    /**
     * 4.9.0 (item 9, #132): the card half of a decrypt. Reads [input] up to the
     * start of the encrypted body, has the card recover the session key, and
     * returns the message opened. The body has not been read, so the card
     * operation takes the same time for any size. The caller keeps [input] open
     * until [finish] returns, and closes it.
     */
    fun openOnCard(
        session: OpenPgpCardSession,
        pubRing: PGPPublicKeyRing,
        pin: ByteArray,
        input: java.io.InputStream
    ): OpenedMessage {
        // PW1 in "other" mode authorizes PSO:DECIPHER. Verify once up front.
        session.verify(OpenPgpCard.PW1_OTHER, pin)

        val decoder = PGPUtil.getDecoderStream(input)
        val encList = findEncryptedData(JcaPGPObjectFactory(decoder))
            ?: throw OpenPgpCardException.Malformed("No encrypted data found in the message.")

        // 4.1.0 - PKESK selection now covers hidden recipients.
        //
        // `gpg -R` writes the PKESK with an all-zero key ID (RFC 9580 5.1's
        // wildcard) so an interceptor learns nothing about who the message is
        // for. Selection here was a single exact match on obj.keyID, so a
        // wildcard packet matched nothing and the user was told the message
        // "isn't encrypted to this card's key" - which, for a card that could
        // in fact open it, was simply false. The software path grew this fix
        // in 4.0.5 (PGPCryptoService.resolvePkesk); this is its card twin.
        // 4.8.6 (item 2): a session key for a composite ML-KEM recipient is
        // not one a card can open, so it is left out. Up to 4.8.5 its presence
        // stopped the whole decrypt, and a message to a card key and an ML-KEM
        // key never reached the card.
        val pkesks = sessionKeysForCard(encList)

        var pked: PGPPublicKeyEncryptedData? = null
        var encKey: PGPPublicKey? = null
        var clearStream: java.io.InputStream? = null
        var sawWildcard = false

        // Pass 1 - addressed packets. No PSO:DECIPHER happens until a packet
        // has been chosen.
        //
        // 4.7.2 RC6 (#108): when more than one addressed packet names a key
        // in the ring, the one addressed to the key in the card's decryption
        // slot is opened. Before this the first match won, and a message
        // encrypted to an authentication subkey, an ADSK or an older
        // encryption subkey ahead of the card's own key failed with "encrypted
        // to a different key" although the card could open it. The slot is
        // read from Application Related Data (GET DATA, no PIN) and only when
        // there is a choice to make, so the common one-recipient case costs
        // nothing extra. See CardPkeskSelection.
        //
        // 4.8.0 (#108): the authentication slot counts too. GnuPG 2.4.1 and
        // later also encrypts to the recipient's ADSKs, and a user keeps one
        // in a card's authentication slot; a card whose decryption key got no
        // packet can still open the message there, through MSE (see
        // CardPkeskSelection.pickForCard). So the slots are read whenever any
        // addressed packet names a key in the ring, not only when there are
        // several: a message to the ADSK alone has one match, and it is not
        // the decryption key. One GET DATA, no PIN.
        sawWildcard = pkesks.any { it.keyID == WILDCARD_KEY_ID }
        val addressedIds = pkesks.map { it.keyID }
        val inRing: (Long) -> Boolean = { pubRing.getPublicKey(it) != null }
        val ringMatches = addressedIds.count { it != WILDCARD_KEY_ID && inRing(it) }
        val slots = if (ringMatches > 0) slotData(session) else null
        val slotKeyId = slots?.let { CardPkeskSelection.v4KeyId(it.decFingerprint) }
        val authSlotKeyId = slots?.let { CardPkeskSelection.v4KeyId(it.authFingerprint) }
        var pickedSlot = CardSlot.DECRYPTION
        var authSlotWithoutMse = false
        when (val pick = CardPkeskSelection.pickForCard(
            addressedIds, slotKeyId, authSlotKeyId, slots?.mseSupported == true, inRing
        )) {
            is CardPkeskSelection.CardPick.Open -> {
                pked = pkesks[pick.index]
                encKey = pubRing.getPublicKey(pkesks[pick.index].keyID)
                pickedSlot = pick.slot
            }
            is CardPkeskSelection.CardPick.AuthSlotWithoutMse -> authSlotWithoutMse = true
            CardPkeskSelection.CardPick.None -> {}
        }

        // Pass 2 - hidden recipients. Trial each wildcard packet against the
        // card ring's encryption-capable public keys.
        //
        // Why a trial is sound on a card: RFC 6637 binds the recipient's
        // fingerprint and algorithm attributes into the KDF, so the CANDIDATE
        // public key decides the KEK even though the shared secret always
        // comes from the one private key the card holds. A wrong candidate
        // therefore derives a wrong KEK and BouncyCastle rejects the unwrapped
        // session key on its checksum - it cannot yield plaintext.
        //
        // Cost is one PSO:DECIPHER per trial. PW1 in "other" mode is NOT
        // consumed per operation, so the VERIFY above covers every attempt and
        // no retry counter is touched. Rings normally carry exactly one
        // encryption key, so the "trial" is usually a single attempt.
        //
        // Caveat, for the day a ring has two: the v3 PKESK checksum is what
        // makes a wrong candidate fail HERE. A v6 PKESK carries no checksum -
        // SEIPDv2's AEAD tag is what authenticates it - so a wrong candidate
        // on a v6 message opens a stream that fails during the read instead,
        // surfacing as a decryption error rather than a skipped candidate.
        // Correctness is unaffected either way: no wrong key yields plaintext.
        //
        // 4.7.2 RC6: the candidate whose key ID matches the card's decryption
        // slot goes first. Only that key can open a packet on this card, so on
        // a ring with several encryption subkeys this is normally the one
        // attempt. A wrong ECDH candidate now fails cleanly in
        // CardPublicKeyDataDecryptorFactory and the trial moves on; before,
        // its unwrap error ended the trial (#108 follow-up, found on device).
        if (pked == null && sawWildcard) {
            val hiddenSlotKeyId = slotKeyId ?: decryptionSlotKeyId(session)
            val candidates = encryptionCandidates(pubRing)
                .sortedByDescending { hiddenSlotKeyId != null && it.keyID == hiddenSlotKeyId }
            outer@ for (obj in pkesks) {
                if (obj.keyID != WILDCARD_KEY_ID) continue
                for (candidate in candidates) {
                    val stream = try {
                        obj.getDataStream(CardPublicKeyDataDecryptorFactory(session, candidate))
                    } catch (e: PGPException) {
                        // Wrong key for this packet: the expected outcome of a
                        // trial, and silent by design. A card that left the
                        // field is NOT that, and must not be retried against
                        // the next candidate.
                        val cause = e.cause
                        if (cause is OpenPgpCardException.TagLost) throw cause
                        null
                    } catch (e: OpenPgpCardException.TagLost) {
                        throw e
                    } catch (e: OpenPgpCardException) {
                        // The card refused this particular unwrap (bad SW).
                        // Same meaning as above: try the next candidate.
                        null
                    }
                    if (stream != null) {
                        pked = obj
                        encKey = candidate
                        clearStream = stream
                        break@outer
                    }
                }
            }
        }

        val chosen = pked
        val chosenKey = encKey
        if (chosen == null || chosenKey == null) {
            // 4.8.0 (#108): the packet for this card names the key in its
            // authentication slot, and the card has no MSE (OpenPGP card 3.3
            // and later) to decipher with it. Same message the card's own
            // refusal produced before 4.8.0, given without spending a
            // PSO:DECIPHER on a packet that cannot open.
            if (authSlotWithoutMse) {
                throw OpenPgpCardException.Malformed(
                    "This message was encrypted to a different key than the one in this card's decryption slot."
                )
            }
            throw OpenPgpCardException.Malformed(
                if (sawWildcard)
                    "This message hides its recipient, and this card's key did not open it."
                else
                    "This message isn't encrypted to this card's key."
            )
        }

        return withCardErrors {
            // Pass 2 already holds an open stream; pass 1 opens one here, which
            // is where the card operation happens for an addressed message.
            val clear = clearStream
                ?: chosen.getDataStream(CardPublicKeyDataDecryptorFactory(session, chosenKey, pickedSlot))

            // A legacy packet without integrity protection is refused before
            // its content is read.
            if (!chosen.isIntegrityProtected() && !chosen.isAEAD()) {
                throw OpenPgpCardException.Malformed("Message has no integrity protection and was rejected.")
            }
            OpenedMessage(chosen, clear)
        }
    }

    /**
     * 4.9.0 (item 9, #132): the phone half of a decrypt. Streams the content of
     * [opened] to [output] in chunks and checks the message's integrity after
     * the last byte. No card is involved.
     *
     * The same contract as PGPCryptoService.decryptStream: [output] receives
     * plaintext before the integrity check has passed, so it has to be a private
     * file, and the caller uses it only when this returns. Every failure throws,
     * and what was written then has to be deleted.
     */
    fun finish(
        opened: OpenedMessage,
        output: java.io.OutputStream,
        verificationKeys: List<PGPPublicKeyRing>? = null
    ): DecryptStreamResult = withCardErrors {
        // A write that fails (storage full) is not a sign of tampering.
        var writeError: java.io.IOException? = null
        val target = object : java.io.OutputStream() {
            override fun write(b: Int) = write(byteArrayOf(b.toByte()), 0, 1)
            override fun write(b: ByteArray, off: Int, len: Int) = try {
                output.write(b, off, len)
            } catch (e: java.io.IOException) {
                writeError = e
                throw e
            }
        }
        val result = try {
            PGPCryptoService.shared.streamOrCompositeContent(opened.clear, verificationKeys, target)
        } catch (e: PGPCryptoError.ResourceLimitExceeded) {
            throw e
        } catch (e: java.io.InterruptedIOException) {
            throw e // the user cancelled
        } catch (e: Exception) {
            writeError?.let { throw it }
            // The body is integrity protected, so a parse failure is reported
            // as the failed check it is, as decryptStream does.
            throw OpenPgpCardException.Malformed(INTEGRITY_FAILED)
        }
        requireIntact(opened)
        result
    }

    /** Bouncy Castle wraps an exception thrown on the card side in a PGPException. */
    private inline fun <T> withCardErrors(block: () -> T): T = try {
        block()
    } catch (e: PGPException) {
        val cause = e.cause
        if (cause is OpenPgpCardException) throw cause
        throw OpenPgpCardException.Communication(e.message ?: "Decryption failed", e)
    }

    /**
     * INTEGRITY GATE. The plaintext has been fully read, so the SEIPD
     * protection can now be checked: validate SEIPDv1's MDC / confirm
     * SEIPDv2's AEAD tag via verify(). Without this a tampered message
     * would pass as a clean card decrypt.
     *
     * 3.1.0 Phase 7 Fix2 (origin: Token2 test, gpg 2.5 message):
     * GnuPG with AEAD-capable keys emits the LibrePGP "tag 20" OCB packet.
     * BC's isIntegrityProtected() is tag-18-only (false for tag 20) and its
     * verify() THROWS for tag 20, but AEAD authenticates every chunk during
     * the stream read; a tampered message throws before reaching this gate.
     * So: tag 20 counts as protected, and skips the MDC-oriented verify().
     * SEIPDv2 (isAEAD + tag 18) keeps using verify(), which BC short-circuits
     * to true.
     */
    private fun requireIntact(opened: OpenedMessage) {
        val chosen = opened.chosen
        val intact = try {
            if (chosen.isAEAD() && !chosen.isIntegrityProtected()) true else chosen.verify()
        } catch (ie: PGPException) { false }
        if (!intact) throw OpenPgpCardException.Malformed(INTEGRITY_FAILED)
    }

    /** The decrypted packet stream [clear], read whole up to the in-memory cap. */
    private fun readCapped(clear: java.io.InputStream): ByteArray {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(1 shl 16)
        var total = 0L
        while (true) {
            val n = clear.read(buf)
            if (n < 0) break
            total += n
            if (total > SecurityLimits.MAX_MESSAGE_PLAINTEXT_BYTES)
                throw PGPCryptoError.ResourceLimitExceeded("decrypted message exceeds size cap")
            out.write(buf, 0, n)
        }
        return out.toByteArray()
    }

    /**
     * Key ID of the key in the card's decryption slot, or null when the
     * slot is empty, holds a non-v4 fingerprint, or the card's data could
     * not be read. Null only means "no preference", so pass 1 falls back to
     * the first match. A card that left the field is still reported.
     */
    private fun decryptionSlotKeyId(session: OpenPgpCardSession): Long? = try {
        CardPkeskSelection.v4KeyId(session.getApplicationRelatedData().decFingerprint)
    } catch (e: OpenPgpCardException.TagLost) {
        throw e
    } catch (e: OpenPgpCardException) {
        null
    }

    /**
     * 4.8.0 (#108): the card's Application Related Data (slot fingerprints,
     * MSE support), or null when it could not be read. Null only means "no
     * preference", so pass 1 falls back to the first match. A card that left
     * the field is still reported.
     */
    private fun slotData(session: OpenPgpCardSession): ApplicationRelatedData? = try {
        session.getApplicationRelatedData()
    } catch (e: OpenPgpCardException.TagLost) {
        throw e
    } catch (e: OpenPgpCardException) {
        null
    }

    /**
     * RFC 9580 5.1's wildcard key ID. `gpg -R` writes it in place of the
     * recipient's key ID so the message does not disclose who it is for;
     * a receiver that sees it is expected to try its own keys against the
     * packet. Mirrors PGPCryptoService's constant of the same name.
     */
    private val WILDCARD_KEY_ID = 0L

    /**
     * The card ring's encryption-capable public keys, subkeys first.
     *
     * Order affects cost, not correctness: on the offline-primary layouts
     * PGPony pairs, the decryption key is always a subkey, so trying subkeys
     * first means the ordinary case succeeds on the first attempt.
     */
    private fun encryptionCandidates(ring: PGPPublicKeyRing): List<PGPPublicKey> {
        val subkeys = mutableListOf<PGPPublicKey>()
        val primaries = mutableListOf<PGPPublicKey>()
        val keys = ring.publicKeys
        while (keys.hasNext()) {
            val k = keys.next()
            if (!com.pgpony.android.crypto.BcPqcCompat.isEncryptionKey(k)) continue
            if (com.pgpony.android.crypto.BcPqcCompat.isMasterKey(k)) primaries.add(k) else subkeys.add(k)
        }
        return subkeys + primaries
    }

    private fun findEncryptedData(factory: JcaPGPObjectFactory): PGPEncryptedDataList? {
        var obj = factory.nextObject()
        while (obj != null) {
            if (obj is PGPEncryptedDataList) return obj
            obj = factory.nextObject()
        }
        return null
    }

    /** The public-key session keys of [encList] a card can be asked about. */
    private fun sessionKeysForCard(encList: PGPEncryptedDataList): List<PGPPublicKeyEncryptedData> =
        com.pgpony.android.crypto.BcPqcCompat.classicalSessionKeys(encList)
            .filterIsInstance<PGPPublicKeyEncryptedData>()

    /**
     * 4.8.6 (item 2): the key IDs [encrypted] gives the card to choose from,
     * read the way [decryptBytes] reads them. Null when there is no encrypted
     * data. For tests: the choice itself needs a card.
     */
    internal fun cardRecipientKeyIds(encrypted: ByteArray): List<Long>? {
        val decoder = PGPUtil.getDecoderStream(ByteArrayInputStream(encrypted))
        val encList = findEncryptedData(JcaPGPObjectFactory(decoder)) ?: return null
        return sessionKeysForCard(encList).map { it.keyID }
    }

    /**
     * The decrypted packet bytes [plain] read into a result: checked against
     * the message grammar (MessageGrammar, the same check the software path
     * runs), then walked by the shared [ContentWalker], so the card path
     * returns the one literal and the same graded signer status as a software
     * decrypt. Any structural problem is [OpenPgpCardException.Malformed].
     */
    internal fun readContent(
        plain: ByteArray,
        verificationKeys: List<PGPPublicKeyRing>?
    ): CardDecryptResult {
        val checked = try {
            MessageGrammar.normalizePlaintext(plain)
        } catch (e: MessageGrammar.Truncated) {
            throw OpenPgpCardException.Malformed("The decrypted message is malformed (truncated packet).")
        } catch (e: MessageGrammar.Malformed) {
            throw OpenPgpCardException.Malformed("The decrypted message is malformed (${e.message}).")
        }
        val sink = ContentWalker.MemorySink()
        val walked = ContentWalker.walk(
            JcaPGPObjectFactory(ByteArrayInputStream(checked)),
            verificationKeys,
            sink,
            malformed = { OpenPgpCardException.Malformed("The decrypted message is malformed ($it).") },
            noLiteral = { OpenPgpCardException.Malformed("No readable content after decryption.") }
        )
        return CardDecryptResult(
            data = sink.bytes(),
            filename = walked.filename,
            hadSignature = walked.hasSignature,
            signerKnown = walked.signerKnown,
            signatureVerified = walked.signerStatus == SignerStatus.VERIFIED,
            signerKeyID = walked.signerKeyID
                ?: walked.firstOnePassKeyID?.let { String.format("%016X", it) },
            signerStatus = walked.signerStatus,
            signerWeakKey = walked.signerWeakKey,
            signatureKeyIDRaw = walked.signatureKeyIDRaw,
            signaturePackets = walked.signaturePackets,
            signingKeyFingerprint = walked.signingKeyFingerprint,
            signerPrimaryFingerprint = walked.signerPrimaryFingerprint,
            literalExtra = walked.literalExtra
        )
    }
}

/** Plaintext bytes recovered from a card-decrypted message, plus the
 *  original filename embedded in the literal-data packet (null if none),
 *  and one-pass signature verification info (when verification keys were
 *  supplied to the decrypt call). */
data class CardDecryptResult(
    val data: ByteArray,
    val filename: String?,
    val hadSignature: Boolean = false,
    val signerKnown: Boolean = false,
    /** True only when [signerStatus] is VERIFIED. */
    val signatureVerified: Boolean = false,
    val signerKeyID: String? = null,
    /** The signer grade, exactly as the software path reports it
     *  (DecryptResult.signerStatus): verified, unknown signer, invalid,
     *  revoked, expired, and so on. Callers show this, not a bare boolean. */
    val signerStatus: SignerStatus = SignerStatus.NONE,
    /** Label of the signer key when it verified but is weak ("RSA 1024"). */
    val signerWeakKey: String? = null,
    /** Raw key id from the signature packets, held or not. */
    val signatureKeyIDRaw: Long? = null,
    /** Every signature packet in the message, encoded, in order. */
    val signaturePackets: List<ByteArray> = emptyList(),
    /** Fingerprint (hex uppercase) of the exact key the graded signature
     *  verified under; null when no held key's signature verified. */
    val signingKeyFingerprint: String? = null,
    /** Primary fingerprint (hex uppercase) of the certificate that validly
     *  holds that key; null when unknown. */
    val signerPrimaryFingerprint: String? = null,
    /** 4.8.0: see DecryptResult.literalExtra. */
    val literalExtra: ByteArray? = null
)
