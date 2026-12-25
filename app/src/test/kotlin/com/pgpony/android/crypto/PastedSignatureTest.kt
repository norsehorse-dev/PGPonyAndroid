// PastedSignatureTest.kt
// PGPony Android, 4.8.6 RC2 (#148): text pasted with its detached signature
// block under it verifies whatever the paste did to its line endings, and
// fails when a character of it changed.

package com.pgpony.android.crypto

import com.pgpony.android.crypto.pqc.CompositeDocumentSigner
import com.pgpony.android.crypto.pqc.CompositeKeyFacade
import com.pgpony.android.crypto.pqc.CompositePrimaryKeyGen
import com.pgpony.android.crypto.pqc.CompositeSignSuite
import com.pgpony.android.crypto.pqc.CompositeSignerGate
import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.PGPSecretKeyRing
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PastedSignatureTest {

    private val canary = "Warrant canary\n\nNo warrants as of 23 December 2026.\nN\u00e4chstes Update: Januar."

    private companion object {
        val key: Pair<PGPSecretKeyRing, PGPPublicKeyRing> by lazy { generate("Canary") }
        val other: Pair<PGPSecretKeyRing, PGPPublicKeyRing> by lazy { generate("Other") }

        fun generate(name: String): Pair<PGPSecretKeyRing, PGPPublicKeyRing> {
            val c = PGPCryptoService.shared
            val g = c.generateKeyPair(name, "$name@example.test", KeyAlgorithm.ED25519_CV25519, null)
            return c.importKeyData(g.privateKeyData).secretKeyRing!! to c.importKeyData(g.publicKeyData).publicKeyRing!!
        }
    }

    private fun sign(file: String, textMode: Boolean = false): String =
        String(SigningService.shared.signDetached(file.toByteArray(), key.first, textMode = textMode))

    private fun verify(paste: String, rings: List<PGPPublicKeyRing> = listOf(key.second)): VerificationResult {
        assertEquals(SignedInputType.DETACHED_SIGNATURE, VerifyService.shared.detectInputType(paste))
        val p = PastedSignature.split(paste)
        assertNotNull(p)
        return p!!.verify { VerifyService.shared.verifyDetached(p.signature, it, rings) }
    }

    private fun assertVerified(paste: String) {
        val r = verify(paste)
        assertTrue("$r", r is VerificationResult.Verified)
        assertEquals(canary, (r as VerificationResult.Verified).signedContent)
    }

    @Test
    fun `a file ending in one newline, with the block right under it or after a gap`() {
        val sig = sign(canary + "\n")
        for (gap in 1..4) assertVerified(canary + "\n".repeat(gap) + sig)
    }

    @Test
    fun `a file with no final newline, or with several`() {
        assertVerified(canary + "\n" + sign(canary))
        assertVerified(canary + "\n\n" + sign(canary + "\n\n"))
        assertVerified(canary + "\n\n\n\n" + sign(canary + "\n\n\n"))
    }

    @Test
    fun `a CRLF file pasted with LF, and an LF file pasted with CRLF`() {
        val crlf = (canary + "\n").replace("\n", "\r\n")
        assertVerified(canary + "\n" + sign(crlf))
        assertVerified((canary + "\n" + sign(canary + "\n")).replace("\n", "\r\n"))
    }

    @Test
    fun `a text signature, and a block the page indented`() {
        assertVerified(canary + "\n\n" + sign(canary + "\n", textMode = true))
        val indented = sign(canary + "\n").lines().joinToString("\n") { if (it.isEmpty()) it else "    $it" }
        assertVerified(canary + "\n" + indented)
    }

    @Test
    fun `changed text fails and still shows the text`() {
        val changed = canary.replace("No warrants", "No warrant")
        val r = verify(changed + "\n" + sign(canary + "\n"))
        assertTrue("$r", r is VerificationResult.Invalid)
        assertEquals(changed, (r as VerificationResult.Invalid).signedContent)
        // Only line endings are varied: a space at the end of a line counts.
        assertTrue(verify(canary.replace("2026.", "2026. ") + "\n" + sign(canary + "\n")) is VerificationResult.Invalid)
    }

    @Test
    fun `an unknown signer is reported with the text`() {
        val r = verify(canary + "\n" + sign(canary + "\n"), listOf(other.second))
        assertTrue("$r", r is VerificationResult.UnknownSigner)
        assertEquals(canary, (r as VerificationResult.UnknownSigner).signedContent)
        assertNotNull(r.claimedFingerprint)
    }

    @Test
    fun `a signature block alone, or cut short, is not split`() {
        val sig = sign(canary)
        assertNull(PastedSignature.split(sig))
        assertNull(PastedSignature.split("\n  \n$sig"))
        assertNull(PastedSignature.split(canary + "\n" + sig.substringBefore("-----END")))
        assertNull(PastedSignature.split(canary))
        assertNull(PastedSignature.split("see -----BEGIN PGP SIGNATURE----- in the docs"))
    }

    @Test
    fun `an ML-DSA signature verifies the same way`() {
        val raw = CompositePrimaryKeyGen.assemble("PQ <pq@example.test>", CompositeSignSuite.MLDSA65_ED25519)
        val info = CompositeKeyFacade.parse(raw)
        val cert = CompositeKeyFacade.publicRingOf(raw)
        val sig = CompositeDocumentSigner.signDetachedArmored(
            info.signingSuite, info.signingSecret!!, info.signingFingerprint, (canary + "\n").toByteArray()
        )
        val p = PastedSignature.split(canary + "\n\n\n" + sig)!!
        fun check(paste: PastedSignature) = paste.verify {
            CompositeSignerGate.toVerificationResult(
                CompositeSignerGate.verifyDetached(listOf(cert), paste.signature.toByteArray(), it),
                signerName = null, signerEmail = null, signerTrust = null, signedContent = null
            )
        }
        assertTrue(check(p) is VerificationResult.Verified)
        assertTrue(check(PastedSignature.split("$canary!\n$sig")!!) is VerificationResult.Invalid)
    }
}
