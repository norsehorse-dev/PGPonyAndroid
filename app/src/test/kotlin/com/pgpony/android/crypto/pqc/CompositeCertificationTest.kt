// CompositeCertificationTest.kt
// PGPony Android 4.9.0 (item 6): certifying with an ML-DSA key and certifying
// one, between v4, v6 and ML-DSA keys. Every certification is made, added to
// the certificate, read back from its octets and checked under its issuer; a
// changed User ID or another key does not verify. Trust: an ML-DSA root raises
// a key, and an ML-DSA key can be the introducer in between.

package com.pgpony.android.crypto.pqc

import com.pgpony.android.crypto.BcPqcCompat
import com.pgpony.android.crypto.CertificateBindings
import com.pgpony.android.crypto.CertificationService
import com.pgpony.android.crypto.KeyAlgorithm
import com.pgpony.android.crypto.PGPCryptoError
import com.pgpony.android.crypto.PGPCryptoService
import com.pgpony.android.crypto.TrustFromCertification
import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.PGPSecretKeyRing
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator
import org.bouncycastle.util.encoders.Hex
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class CompositeCertificationTest {

    private val svc = PGPCryptoService.shared
    private val pass = "cert pass"

    /** A key pair: raw secret and public octets, and the classical ring when it is one. */
    private class Pair(val secret: ByteArray, val public: ByteArray, val ring: PGPSecretKeyRing?) {
        val certificate: PGPPublicKeyRing get() = BcPqcCompat.certificateRing(public)!!
        val uid: String get() = certificate.publicKey.userIDs.next()
        val fp: String get() = Hex.toHexString(certificate.publicKey.fingerprint).uppercase()
    }

    private fun classical(name: String, alg: KeyAlgorithm): Pair {
        val g = svc.generateKeyPair(name, "${name.lowercase()}@example.test", alg, pass)
        return Pair(g.privateKeyData, g.publicKeyData, PGPSecretKeyRing(g.privateKeyData, BcKeyFingerprintCalculator()))
    }

    private fun composite(name: String, suite: CompositeSignSuite): Pair {
        val raw = CompositeKeyFacade.reprotect(
            CompositePrimaryKeyGen.assemble("$name <${name.lowercase()}@example.test>", suite), null, pass.toCharArray()
        )
        return Pair(raw, CompositeKeyFacade.publicRingOf(raw), null)
    }

    private fun certify(by: Pair, target: Pair, exportable: Boolean = true, expiry: Long? = null) =
        if (by.ring != null) CertificationService.certify(
            by.ring, pass, target.certificate, listOf(target.uid), CertificationService.Level.POSITIVE, expiry, exportable
        ) else CertificationService.certifyComposite(
            by.secret, pass, target.certificate, listOf(target.uid), CertificationService.Level.POSITIVE, expiry, exportable
        )

    private fun certified(target: Pair, made: List<CertificationService.Made>): ByteArray =
        if (target.ring != null) CertificationService.withSignatures(target.certificate, made).encoded
        else CertificationService.withSignaturesRaw(target.public, made)

    private fun rows(public: ByteArray, issuer: Pair) =
        CertificationService.certifications(BcPqcCompat.certificateRing(public)!!, emptyList()) { _, _ -> issuer.certificate.publicKey }

    private val v4 = classical("Four", KeyAlgorithm.ED25519_CV25519)
    private val v6 = classical("Six", KeyAlgorithm.V6_ED25519)
    private val pq65 = composite("Sixtyfive", CompositeSignSuite.MLDSA65_ED25519)
    private val pq87 = composite("Eightyseven", CompositeSignSuite.MLDSA87_ED448)

    @Test
    fun `every pair of key kinds certifies and verifies from the stored octets`() {
        val all = listOf("v4" to v4, "v6" to v6, "ML-DSA-65" to pq65, "ML-DSA-87" to pq87)
        for ((an, a) in all) for ((bn, b) in all) {
            if (a === b) continue
            val label = "$an certifies $bn"
            val stored = CertificateBindings.sanitized(certified(b, certify(a, b)))
            val row = rows(stored, a).single()
            assertEquals(label, CertificationService.Status.VERIFIED, row.status)
            assertEquals(label, a.fp, row.issuerFingerprint)
            assertEquals(label, CertificationService.Level.POSITIVE, row.level)
            // The certificate is otherwise what it was.
            val report = CertificateBindings.analyze(stored)!!
            assertEquals(label, setOf(b.uid), report.certifiedUserIds)
            assertEquals(label, CertificateBindings.analyze(b.public)!!.subkeys.size, report.subkeys.size)
        }
    }

    @Test
    fun `a classical certificate with an ML-DSA certification still loads for use`() {
        for (target in listOf(v4, v6)) {
            val stored = CertificateBindings.sanitized(certified(target, certify(pq65, target)))
            assertNotNull(svc.importKeyData(stored).publicKeyRing)
            val secret = CertificationService.withSignaturesRaw(target.secret, certify(pq65, target))
            assertNotNull(svc.importKeyData(secret).secretKeyRing)
        }
    }

    @Test
    fun `a wrong User ID, another key or another signer does not verify`() {
        val made = certify(pq65, v4).single()
        fun ok(uid: String, target: Pair, signer: Pair) = CertificationService.verifyCertification(
            made.signature, uid, target.certificate.publicKey, signer.certificate.publicKey
        )
        assertTrue(ok(v4.uid, v4, pq65))
        assertFalse(ok("Mallory <m@example.test>", v4, pq65))
        assertFalse(ok(v4.uid, v6, pq65))
        assertFalse(ok(v4.uid, v4, pq87))
        assertFalse(ok(v4.uid, v4, v6))
    }

    @Test
    fun `Bouncy Castle's own ML-DSA verifier accepts what PGPony signs`() {
        // A second implementation of the v6 framing and of both component signatures.
        for (signer in listOf(pq65, pq87)) for (target in listOf(v4, v6, if (signer === pq65) pq87 else pq65)) {
            val sig = certify(signer, target).single().signature
            sig.init(org.bouncycastle.openpgp.operator.bc.BcPGPContentVerifierBuilderProvider(), signer.certificate.publicKey)
            assertTrue(sig.verifyCertification(target.uid, target.certificate.publicKey))
        }
    }

    @Test
    fun `a withdrawn certification reads as revoked`() {
        for (target in listOf(v4, pq87)) {
            val once = certified(target, certify(pq65, target))
            val revocation = CertificationService.revokeComposite(pq65.secret, pass, BcPqcCompat.certificateRing(once)!!, target.uid)
            val twice = CertificationService.withSignaturesRaw(once, listOf(revocation))
            assertTrue(rows(twice, pq65).single().revoked)
        }
    }

    @Test
    fun `expiry, local only and the local store`() {
        val made = certify(pq65, v6, exportable = false, expiry = 3600)
        val back = CertificationService.decodeLocal(CertificationService.encodeLocal(made))
        val row = CertificationService.certifications(v6.certificate, back) { _, _ -> pq65.certificate.publicKey }.single()
        assertEquals(CertificationService.Status.VERIFIED, row.status)
        assertFalse(row.exportable)
        assertEquals(3_600_000L, row.expiresMs!! - row.createdMs)
    }

    @Test
    fun `a certification on an ML-DSA key survives an edit of that key`() {
        val made = certify(v4, pq65)
        val secret = CertificationService.withSignaturesRaw(pq65.secret, made)
        val edited = CompositePrimaryKeyGen.refreshSelfSignatures(secret, pass.toCharArray())
        assertEquals(CertificationService.Status.VERIFIED, rows(CompositeKeyFacade.publicRingOf(edited), v4).single().status)
        assertNotNull(CompositeKeyFacade.parse(edited, pass.toCharArray()).compositeSecret)
    }

    @Test
    fun `passphrase, offline primary and self certification`() {
        fun attempt(secret: ByteArray, p: String?, target: Pair) = CertificationService.certifyComposite(
            secret, p, target.certificate, listOf(target.uid), CertificationService.Level.NO_CLAIM, null, true
        )
        assertThrowsType<PGPCryptoError.PassphraseRequired> { attempt(pq65.secret, null, v4) }
        assertThrowsType<PGPCryptoError.InvalidPassphrase> { attempt(pq65.secret, "nope", v4) }
        assertThrowsType<CertificationService.CertifyError> { attempt(pq65.secret, pass, pq65) }
        assertTrue(CertificationService.canCertifyComposite(pq65.secret))
        assertFalse("a public copy cannot", CertificationService.canCertifyComposite(pq65.public))
        assertNull(BcPqcCompat.certificateRing(ByteArray(3)))
    }

    private inline fun <reified T : Throwable> assertThrowsType(block: () -> Unit) {
        try {
            block()
        } catch (e: Throwable) {
            assertTrue("got $e", e is T)
            return
        }
        fail("nothing thrown")
    }

    private fun input(p: Pair, public: ByteArray, root: Boolean) = TrustFromCertification.KeyInput(
        p.fp, BcPqcCompat.certificateRing(public), emptyList(), isRoot = root, mayIntroduce = true
    )

    @Test
    fun `an ML-DSA root raises a key and an ML-DSA key is raised`() {
        val now = System.currentTimeMillis() + 1000
        val graph = TrustFromCertification.graph(
            listOf(input(pq65, pq65.public, true), input(v4, certified(v4, certify(pq65, v4)), false),
                input(pq87, certified(pq87, certify(pq65, pq87)), false), input(v6, v6.public, false)), now
        )
        assertEquals(setOf(v4.fp, pq87.fp), graph.valid.keys)
        assertEquals(pq65.fp, graph.valid.getValue(pq87.fp).getValue(pq87.uid).certifierFingerprint)
        val classicalRoot = TrustFromCertification.graph(
            listOf(input(v4, v4.public, true), input(pq87, certified(pq87, certify(v4, pq87)), false)), now
        )
        assertEquals(setOf(pq87.fp), classicalRoot.valid.keys)
    }
}
