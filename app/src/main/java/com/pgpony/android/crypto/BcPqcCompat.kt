// BcPqcCompat.kt
// PGPony Android, 4.8.5 RC4: Bouncy Castle 1.87 reads post-quantum key packets
// that 1.85 could not, and PGPony's own post-quantum layer was built on 1.85
// not reading them.
//
// Two things changed underneath the engine:
//
//   * A certificate with a composite ML-DSA primary (algorithm 30 or 31). On
//     1.85 building a Bouncy Castle ring from one threw, because the
//     self-signatures use an algorithm it did not know. Every caller treats
//     that failure as "not a Bouncy Castle ring" and goes to the raw path
//     (CompositeKeyFacade and the Composite* classes), which holds the key's
//     real behaviour. On 1.87 the ring builds, the caller stays on the
//     classical path, and that path has no encryption subkey to offer and no
//     signer it can use.
//   * A v4 ML-KEM-768 + X25519 subkey (algorithm 35 in a v4 packet). On 1.85
//     the ring loaded without it, and the engine carries those subkeys itself
//     (V4Algo35Carry, the v4Algo35 recipient and decrypt paths). On 1.87 the
//     subkey is in the ring, so it is counted twice, reordered by an edit, and
//     a message to it is sent to the v6 composite decryptor.
//
// [publicRing] and [secretRing] give the engine the view it was written for:
// a ring whose primary is composite is refused with the IOException 1.85 gave,
// and a v4 algorithm 35 subkey is left out of the ring. Nothing is lost by
// that: the stored octets are untouched and the raw paths read them.
//
// A v6 ML-KEM subkey (35 or 36) and a composite signing SUBKEY under a classical
// primary stay in the ring, as they did on 1.85, where they rode as unknown
// keys with their material intact.
//
// Messages changed the same way. On 1.85 the session-key reader threw on a
// PKESK for algorithm 35 or 36, so a message with one never came back from
// Bouncy Castle as a list of recipients: the composite decryptors read it
// first, and CompositePkeskStripper removes those packets before Bouncy Castle
// is given the classical ones. On 1.87 the list comes back with the composite
// PKESK in it. [refuseCompositePkesk] gives the old answer.
//
// 4.8.6 (item 2): the old answer is right for a decrypt, which has the
// composite decryptors and the stripper around it. It is wrong for the paths
// that only ask who a message is for, or that open it with a security key: for
// those it turned a message to a card key and an ML-KEM key into "no
// recipients", so the card was never offered and its own decrypt stopped with
// the IOException. Those paths read the list as 1.87 gives it and leave the
// composite PKESK out with [classicalSessionKeys].
//
// Two answers about a single key changed as well. 1.87 calls an ML-KEM key
// (35 or 36) an encryption key; 1.85 did not know the algorithm and said no,
// and the engine lists those keys itself beside the ones Bouncy Castle
// offers. And Bouncy Castle never calls an encryption-only key a master key,
// so the bare ML-KEM ring CompositeKeyFacade.encryptionSubkeyRing builds for
// a recipient stopped being its own primary: encrypting to an ML-DSA key's
// ML-KEM subkey then found no usable key. [isEncryptionKey] and [isMasterKey]
// answer as 1.85 did, and the engine asks them in place of the key itself.

package com.pgpony.android.crypto

import org.bouncycastle.bcpg.PublicSubkeyPacket
import org.bouncycastle.openpgp.PGPEncryptedData
import org.bouncycastle.openpgp.PGPEncryptedDataList
import org.bouncycastle.openpgp.PGPPublicKeyEncryptedData
import org.bouncycastle.openpgp.PGPPublicKey
import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.PGPSecretKey
import org.bouncycastle.openpgp.PGPSecretKeyRing
import java.io.IOException

object BcPqcCompat {

    private const val ALGO_MLDSA65_ED25519 = 30
    private const val ALGO_MLDSA87_ED448 = 31
    private const val ALGO_SLHDSA_FIRST = 32
    private const val ALGO_SLHDSA_LAST = 34
    private const val ALGO_MLKEM768_X25519 = 35
    private const val ALGO_MLKEM1024_X448 = 36

    private fun isCompositePrimary(algorithm: Int): Boolean =
        algorithm == ALGO_MLDSA65_ED25519 || algorithm == ALGO_MLDSA87_ED448

    private fun isCompositeKem(algorithm: Int): Boolean =
        algorithm == ALGO_MLKEM768_X25519 || algorithm == ALGO_MLKEM1024_X448

    /** Bouncy Castle's own answer, except that an ML-KEM key (35 or 36) is not one of its encryption keys. */
    fun isEncryptionKey(key: PGPPublicKey): Boolean =
        key.isEncryptionKey && !isCompositeKem(key.algorithm)

    /**
     * Bouncy Castle's own answer, except for an ML-KEM key: there it is whether
     * the key sits in a primary key packet, which is what 1.85 answered while
     * it did not count the algorithm as an encryption one.
     */
    fun isMasterKey(key: PGPPublicKey): Boolean =
        if (isCompositeKem(key.algorithm)) key.publicKeyPacket !is PublicSubkeyPacket else key.isMasterKey

    fun isMasterKey(key: PGPSecretKey): Boolean = isMasterKey(key.publicKey)

    private fun refuseCompositePrimary(algorithm: Int) {
        if (isCompositePrimary(algorithm)) {
            throw IOException("composite primary key (algorithm $algorithm) is not read as a Bouncy Castle ring")
        }
        // An SLH-DSA primary (32 to 34) also builds as a ring on 1.87. PGPony
        // has no SLH-DSA code yet (4.9.0, #142), and nothing here can check
        // such a key's self-signatures, so it is refused as it was unreadable
        // before. Not tested against a real SLH-DSA key.
        if (algorithm in ALGO_SLHDSA_FIRST..ALGO_SLHDSA_LAST) {
            throw IOException("SLH-DSA keys (algorithm $algorithm) are not supported yet")
        }
    }

    /**
     * 4.9.0 (item 6): the certificate in [raw] (public octets) as a Bouncy
     * Castle ring with nothing left out, an ML-DSA primary included, or null
     * when it cannot be read. For reading User IDs and certifications only:
     * every other caller wants the 1.85 view [publicRing] gives, and must not
     * take a composite key for a classical one. Self-signatures that do not
     * verify are dropped first, as they are for a stored certificate.
     */
    fun certificateRing(raw: ByteArray): PGPPublicKeyRing? = runCatching {
        val ring = PGPPublicKeyRing(
            CertificateBindings.sanitized(raw), org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator()
        )
        ring.takeIf { it.publicKey.algorithm !in ALGO_SLHDSA_FIRST..ALGO_SLHDSA_LAST }
    }.getOrNull()

    /** [ring] as Bouncy Castle 1.85 would have given it. Throws [IOException] for a composite primary. */
    fun publicRing(ring: PGPPublicKeyRing): PGPPublicKeyRing {
        refuseCompositePrimary(ring.publicKey.algorithm)
        var out = ring
        for (key in ring.publicKeys.asSequence().toList()) {
            if (!key.isMasterKey && key.version == 4 && key.algorithm == ALGO_MLKEM768_X25519) {
                out = PGPPublicKeyRing.removePublicKey(out, key)
            }
        }
        return out
    }

    /** [ring] as Bouncy Castle 1.85 would have given it. Throws [IOException] for a composite primary. */
    fun secretRing(ring: PGPSecretKeyRing): PGPSecretKeyRing {
        refuseCompositePrimary(ring.publicKey.algorithm)
        var out = ring
        for (key in ring.secretKeys.asSequence().toList()) {
            val pub = key.publicKey
            if (!key.isMasterKey && pub.version == 4 && pub.algorithm == ALGO_MLKEM768_X25519) {
                out = PGPSecretKeyRing.removeSecretKey(out, key)
            }
        }
        return out
    }

    /**
     * [list] unchanged, unless it holds a session key for a composite ML-KEM
     * recipient (algorithm 35 or 36): then the [IOException] Bouncy Castle 1.85
     * threw while reading that packet.
     */
    /** True for a session key for a composite ML-KEM recipient (algorithm 35 or 36). */
    fun isCompositePkesk(obj: Any?): Boolean =
        obj is PGPPublicKeyEncryptedData &&
            (obj.algorithm == ALGO_MLKEM768_X25519 || obj.algorithm == ALGO_MLKEM1024_X448)

    /** True when [list] holds a session key for a composite ML-KEM recipient. */
    fun hasCompositePkesk(list: PGPEncryptedDataList): Boolean =
        list.encryptedDataObjects.asSequence().any { isCompositePkesk(it) }

    /**
     * 4.8.6 (item 2): the session keys of [list] that a classical key, a
     * security key or a password can open, in message order: everything but
     * the composite ML-KEM ones. For the callers that read who a message is
     * for, and for the card decrypt. A decrypt on the phone keeps
     * [refuseCompositePkesk].
     */
    fun classicalSessionKeys(list: PGPEncryptedDataList): List<PGPEncryptedData> =
        list.encryptedDataObjects.asSequence().filter { !isCompositePkesk(it) }.toList()

    fun refuseCompositePkesk(list: PGPEncryptedDataList): PGPEncryptedDataList {
        for (obj in list.encryptedDataObjects) {
            if (obj is PGPPublicKeyEncryptedData &&
                (obj.algorithm == ALGO_MLKEM768_X25519 || obj.algorithm == ALGO_MLKEM1024_X448)
            ) {
                throw IOException("unknown PGP public key algorithm encountered: ${obj.algorithm}")
            }
        }
        return list
    }
}
