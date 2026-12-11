// CompositeSignatureHashTest.kt
// PGPony Android 4.8.5 RC3 (#141): an ML-DSA-87 + Ed448 key signs documents
// with SHA-512 (32-octet v6 salt), ML-DSA-65 + Ed25519 with SHA-256 (16), in
// every form, and each verifies.

package com.pgpony.android.crypto.pqc

import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed448PrivateKeyParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPrivateKeyParameters
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.security.SecureRandom

class CompositeSignatureHashTest {

    private val rnd = SecureRandom()
    private val fingerprint = ByteArray(32) { it.toByte() }

    private fun keypair(suite: CompositeSignSuite): Pair<ByteArray, ByteArray> {
        val edSecret = ByteArray(suite.eddsa.secretLen).also { rnd.nextBytes(it) }
        val mldsaSeed = ByteArray(suite.mldsa.seedLen).also { rnd.nextBytes(it) }
        val edPublic = if (suite == CompositeSignSuite.MLDSA87_ED448)
            Ed448PrivateKeyParameters(edSecret, 0).generatePublicKey().encoded
        else Ed25519PrivateKeyParameters(edSecret, 0).generatePublicKey().encoded
        val mldsaPublic = MLDSAPrivateKeyParameters(suite.mldsa.params, mldsaSeed).publicKeyParameters.encoded
        return suite.join(edSecret, mldsaSeed) to suite.join(edPublic, mldsaPublic)
    }

    /** The body of the first packet in [raw] (new-format header). */
    private fun firstBody(raw: ByteArray): ByteArray {
        var i = 1
        val l0 = raw[i++].toInt() and 0xFF
        val len = when {
            l0 < 192 -> l0
            l0 < 224 -> ((l0 - 192) shl 8) + (raw[i++].toInt() and 0xFF) + 192
            else -> ((raw[i].toInt() and 0xFF) shl 24 or ((raw[i + 1].toInt() and 0xFF) shl 16) or
                ((raw[i + 2].toInt() and 0xFF) shl 8) or (raw[i + 3].toInt() and 0xFF)).also { i += 4 }
        }
        return raw.copyOfRange(i, i + len)
    }

    private val cases = listOf(
        CompositeSignSuite.MLDSA65_ED25519 to (CompositeSigPacket.HASH_SHA256 to 16),
        CompositeSignSuite.MLDSA87_ED448 to (CompositeSigPacket.HASH_SHA512 to 32)
    )

    @Test
    fun `detached signatures use the suite's hash and verify`() {
        for ((suite, expected) in cases) {
            val (sec, pub) = keypair(suite)
            val data = "a message".toByteArray()
            val sig = CompositeDocumentSigner.signDetached(suite, sec, fingerprint, data, random = rnd)
            val parsed = CompositeSigPacket.parse(firstBody(sig))
            assertEquals(expected.first, parsed.hashAlgo)
            assertEquals(expected.second, parsed.salt.size)
            assertTrue("$suite verifies", CompositeDocumentVerifier.verifyDetached(pub, sig, data).valid)
        }
    }

    @Test
    fun `cleartext names the hash in its header and verifies`() {
        for ((suite, expected) in cases) {
            val (sec, pub) = keypair(suite)
            val message = CompositeDocumentSigner.signCleartext(suite, sec, fingerprint, "hello\nthere", random = rnd)
            val name = if (expected.first == CompositeSigPacket.HASH_SHA512) "SHA512" else "SHA256"
            assertTrue(message.contains("\nHash: $name\n"))
            assertTrue("$suite verifies", CompositeDocumentVerifier.verifyCleartext(pub, message).valid)
        }
    }

    @Test
    fun `streamed detached and inline signatures use the suite's hash`() {
        for ((suite, expected) in cases) {
            val (sec, pub) = keypair(suite)
            val data = ByteArray(200_000).also { rnd.nextBytes(it) }
            val streamed = CompositeDocumentSigner.signDetachedStream(
                suite, sec, fingerprint, data.inputStream(), armor = false, random = rnd)
            assertEquals(expected.first, CompositeSigPacket.parse(firstBody(streamed)).hashAlgo)
            assertTrue(CompositeDocumentVerifier.verifyDetached(pub, streamed, data).valid)

            val inline = CompositeDocumentSigner.signInline(suite, sec, fingerprint, data, random = rnd)
            // One-pass packet: version, type, hash, algorithm, salt length, salt.
            val ops = firstBody(inline)
            assertEquals(expected.first, ops[2].toInt() and 0xFF)
            assertEquals(expected.second, ops[4].toInt() and 0xFF)
        }
    }
}
