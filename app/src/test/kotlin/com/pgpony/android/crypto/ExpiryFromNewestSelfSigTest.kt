// ExpiryFromNewestSelfSigTest.kt
// PGPony Android 4.8.5 (item 5): a key's expiry follows the newest valid
// self-signature of the certificate as merged. An expiry removed elsewhere
// (sq key expire --expiration never) and imported again kept showing the old
// date: ML-DSA keys never read the expiry again after the first import, and
// the item 24 guard turned away any copy without an expiry.

package com.pgpony.android.crypto

import com.pgpony.android.crypto.pqc.CompositeKeyFacade
import com.pgpony.android.crypto.pqc.CompositePrimaryKeyGen
import com.pgpony.android.crypto.pqc.CompositeSignSuite
import org.bouncycastle.bcpg.HashAlgorithmTags
import org.bouncycastle.bcpg.sig.KeyFlags
import org.bouncycastle.openpgp.PGPPublicKey
import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.PGPSecretKeyRing
import org.bouncycastle.openpgp.PGPSignature
import org.bouncycastle.openpgp.PGPSignatureGenerator
import org.bouncycastle.openpgp.PGPSignatureSubpacketGenerator
import org.bouncycastle.openpgp.operator.bc.BcPGPContentSignerBuilder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test
import java.util.Date

class ExpiryFromNewestSelfSigTest {

    private val svc = PGPCryptoService.shared
    private val threeYears = 3L * 365 * 86400

    private fun generated(algorithm: KeyAlgorithm, expirationSeconds: Long?): PGPSecretKeyRing =
        svc.importKeyData(
            svc.generateKeyPair("E", "e@example.test", algorithm, null, expirationSeconds = expirationSeconds).privateKeyData
        ).secretKeyRing!!

    private fun publicOf(ring: PGPSecretKeyRing) = PGPPublicKeyRing(ring.publicKeys.asSequence().toList())

    /** [ring]'s certificate with a newer direct-key signature and User ID
     *  certification, as sq key expire writes them, with [expirySeconds]
     *  (relative to the key's creation) or none. */
    private fun reSigned(ring: PGPSecretKeyRing, expirySeconds: Long?): PGPPublicKeyRing {
        val sk = ring.secretKey
        val priv = sk.extractPrivateKey(null)
        var pub = sk.publicKey
        val uid = pub.userIDs.next()
        val at = Date(System.currentTimeMillis() + 10_000)
        fun sign(type: Int, forUid: Boolean): PGPSignature {
            val gen = PGPSignatureGenerator(BcPGPContentSignerBuilder(pub.algorithm, HashAlgorithmTags.SHA512), pub)
            gen.init(type, priv)
            val h = PGPSignatureSubpacketGenerator()
            h.setSignatureCreationTime(true, at)
            h.setIssuerFingerprint(false, pub)
            h.setKeyFlags(true, KeyFlags.CERTIFY_OTHER or KeyFlags.SIGN_DATA)
            if (expirySeconds != null) h.setKeyExpirationTime(true, expirySeconds)
            gen.setHashedSubpackets(h.generate())
            return if (forUid) gen.generateCertification(uid, pub) else gen.generateCertification(pub)
        }
        pub = PGPPublicKey.addCertification(pub, sign(PGPSignature.DIRECT_KEY, forUid = false))
        pub = PGPPublicKey.addCertification(pub, uid, sign(PGPSignature.POSITIVE_CERTIFICATION, forUid = true))
        return PGPPublicKeyRing.insertPublicKey(publicOf(ring), pub)
    }

    private fun mergedExpiry(stored: ByteArray, fetched: ByteArray): Long? =
        CertificateBindings.analyze(CertificateMerge.merge(stored = stored, fetched = fetched, isKeyPair = false))!!
            .primaryExpiresAtMs

    @Test
    fun `an expiry removed with a newer self-signature comes through, v4 and v6`() {
        for (alg in listOf(KeyAlgorithm.ED25519_CV25519, KeyAlgorithm.V6_ED25519)) {
            val ring = generated(alg, threeYears)
            val stored = publicOf(ring).encoded
            assertNotNull(alg.name, CertificateBindings.analyze(stored)!!.primaryExpiresAtMs)
            assertNull(alg.name, mergedExpiry(stored, reSigned(ring, null).encoded))
        }
    }

    @Test
    fun `a stale copy without the expiry does not remove a newer one (item 24)`() {
        val ring = generated(KeyAlgorithm.ED25519_CV25519, null)
        val stale = publicOf(ring).encoded
        val extended = reSigned(ring, threeYears).encoded
        val created = ring.publicKey.creationTime.time
        assertEquals(created + threeYears * 1000, mergedExpiry(extended, stale))
    }

    @Test
    fun `an ML-DSA key's expiry follows the merged certificate`() {
        val now = System.currentTimeMillis()
        val raw = CompositePrimaryKeyGen.assemble("C <c@example.test>", CompositeSignSuite.MLDSA65_ED25519)
        val threeY = CompositePrimaryKeyGen.setExpiry(
            raw, CompositePrimaryKeyGen.ExpiryTarget.Primary(), now / 1000 + threeYears, null, now = Date(now)
        )
        val never = CompositePrimaryKeyGen.setExpiry(
            threeY, CompositePrimaryKeyGen.ExpiryTarget.Primary(), null, null, now = Date(now + 10_000)
        )
        val stored = CompositeKeyFacade.publicRingOf(threeY)
        val fetched = CompositeKeyFacade.publicRingOf(never)
        assertNotNull(CertificateBindings.analyze(stored)!!.primaryExpiresAtMs)
        assertNull(mergedExpiry(stored, fetched))
        // The other way round, the 3-year copy is the older one and changes nothing.
        assertNull(mergedExpiry(fetched, stored))
    }
}
