// CardPGPContentSigner.kt
// PGPony Android — HW Phase 2b
//
// The bridge that lets BouncyCastle build a standard OpenPGP signature
// packet whose actual signing step happens on the smartcard.
//
// BC's PGPSignatureGenerator drives a PGPContentSigner: it writes the
// message + the signature trailer to getOutputStream() (which we hash with
// a local SHA-256 MessageDigest), then calls getSignature() once to obtain
// the signature value. We intercept that final step: VERIFY PW1 then
// PSO:CDS on the card over the formatted digest, and hand BC back the raw
// card output. BC then encodes it into MPIs by key algorithm:
//   • EdDSA-legacy (22): BC splits the card's 64-byte R‖S into two MPIs.
//   • RSA (1/2/3): BC wraps the card's raw signature as a single MPI.
//   • ECDSA (19), from 4.7.1 (#102): the card returns r and s back to back,
//     BC reads DER, so CardSigningFormat.rawEcdsaToDer converts it. The hash
//     follows the curve (CardSigningFormat.ecdsaHashFor).
//
// RSA and EdDSA keep SHA-256, to match CardSigningFormat's DigestInfo prefix
// and PGPony's default signing hash.

package com.pgpony.android.crypto.card

import com.pgpony.android.crypto.EcCurveOid
import org.bouncycastle.bcpg.HashAlgorithmTags
import org.bouncycastle.openpgp.PGPPrivateKey
import org.bouncycastle.openpgp.PGPPublicKey
import org.bouncycastle.openpgp.operator.PGPContentSigner
import org.bouncycastle.openpgp.operator.PGPContentSignerBuilder
import java.io.OutputStream
import java.security.MessageDigest

/**
 * Drop-in replacement for BcPGPContentSignerBuilder that signs on the card.
 * The [privateKey] passed to [build] (BC hands us the stub we init the
 * generator with) is ignored — all key context comes from [publicKey].
 *
 * 4.9.0 (item 9, #132): [signOnCard] takes the prepared PSO:CDS input (see
 * CardSigningFormat.prepareInput) and returns the card's raw answer. It is
 * called once, after everything has been hashed, so a caller that signs a
 * large file can ask for the card only then. The constructor with a session
 * signs on a card that is already connected, as before.
 */
class CardPGPContentSignerBuilder(
    private val publicKey: PGPPublicKey,
    private val signOnCard: (ByteArray) -> ByteArray
) : PGPContentSignerBuilder {

    constructor(session: OpenPgpCardSession, pin: ByteArray, publicKey: PGPPublicKey) :
        this(publicKey, { input -> signWithSession(session, pin, input) })

    override fun build(signatureType: Int, privateKey: PGPPrivateKey?): PGPContentSigner =
        CardPGPContentSigner(signatureType, publicKey, signOnCard)

    companion object {
        /**
         * VERIFY immediately precedes PSO:CDS with nothing in between, which
         * satisfies the card's "signature PIN forced" mode (PW1/0x81 access is
         * consumed by the one PSO:CDS).
         */
        fun signWithSession(session: OpenPgpCardSession, pin: ByteArray, input: ByteArray): ByteArray {
            session.verify(OpenPgpCard.PW1_SIGN, pin)
            return session.signDigest(input)
        }
    }
}

class CardPGPContentSigner(
    private val signatureType: Int,
    private val publicKey: PGPPublicKey,
    private val signOnCard: (ByteArray) -> ByteArray
) : PGPContentSigner {

    private val isEcdsa = publicKey.algorithm == CardSigningFormat.ECDSA

    private val hashAlgorithm: Int =
        if (isEcdsa) CardSigningFormat.ecdsaHashFor(EcCurveOid.oidOf(publicKey))
        else HashAlgorithmTags.SHA256

    private val digest = MessageDigest.getInstance(CardSigningFormat.digestName(hashAlgorithm))

    private val sink = object : OutputStream() {
        override fun write(b: Int) {
            digest.update(b.toByte())
        }
        override fun write(b: ByteArray, off: Int, len: Int) {
            digest.update(b, off, len)
        }
    }

    override fun getOutputStream(): OutputStream = sink

    // BC calls getDigest() and getSignature() once each (after all data is
    // written). MessageDigest.digest() resets the instance, so finalize
    // exactly once and cache it — both methods read the same bytes.
    private var finalized: ByteArray? = null

    private fun finalizedDigest(): ByteArray {
        var d = finalized
        if (d == null) {
            d = digest.digest()
            finalized = d
        }
        return d
    }

    /**
     * The message digest BC embeds for the 2-octet quick-check field. Must
     * be the SAME hash bytes we sign on the card.
     */
    override fun getDigest(): ByteArray = finalizedDigest()

    /**
     * Finalize the hash and have the card sign it. May throw
     * OpenPgpCardException (e.g. WrongPin), which propagates out through BC
     * to the caller's try/catch.
     */
    override fun getSignature(): ByteArray {
        val d = finalizedDigest()
        val raw = signOnCard(CardSigningFormat.prepareInput(publicKey.algorithm, d))
        return if (isEcdsa) CardSigningFormat.rawEcdsaToDer(raw) else raw
    }

    override fun getType(): Int = signatureType
    override fun getHashAlgorithm(): Int = hashAlgorithm
    override fun getKeyAlgorithm(): Int = publicKey.algorithm
    override fun getKeyID(): Long = publicKey.keyID
}
