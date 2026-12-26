// CompositePrimaryPacketTypeTest.kt
// PGPony Android, 4.8.6 RC3: the secret of an ML-DSA primary is bound to its
// own packet type. RFC 9580 section 5.5.3 puts 0xC5 (Secret-Key) or 0xC7
// (Secret-Subkey) in the HKDF info and in the AEAD associated data. Up to RC2
// a composite primary was protected with 0xC7, so no other reader could open
// an exported key. The check here derives the key and opens the ciphertext by
// itself, so it does not share the fallback in CompositeSecretProtection.unlock.

package com.pgpony.android.crypto.pqc

import com.pgpony.android.crypto.CertificateBindings
import org.bouncycastle.bcpg.ArmoredInputStream
import org.bouncycastle.bcpg.S2K
import org.bouncycastle.crypto.InvalidCipherTextException
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.engines.AESEngine
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.modes.OCBBlockCipher
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.HKDFParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.openpgp.operator.bc.BcPBESecretKeyDecryptorBuilder
import org.bouncycastle.openpgp.operator.bc.BcPGPDigestCalculatorProvider
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class CompositePrimaryPacketTypeTest {

    private val suites = listOf(CompositeSignSuite.MLDSA65_ED25519, CompositeSignSuite.MLDSA87_ED448)
    private val pass = "first passphrase"

    private fun res(name: String): ByteArray = javaClass.getResourceAsStream("/pqc/$name")!!.use { it.readBytes() }

    /** A key 4.8.6 RC2 protected, its primary bound to 0xC7. Throwaway, passphrase below. */
    private fun rc2Key(suite: CompositeSignSuite): ByteArray {
        val n = if (suite == CompositeSignSuite.MLDSA87_ED448) "87" else "65"
        return ArmoredInputStream(res("pgpony-486rc2-mldsa$n-sec-tag7.asc").inputStream()).use { it.readBytes() }
    }
    private val rc2Pass = "rc2 fixture"

    private fun primary(ring: ByteArray): ByteArray = CertificateBindings.packets(ring).single { it.tag == 5 }.body
    private fun subkeys(ring: ByteArray): List<ByteArray> = CertificateBindings.packets(ring).filter { it.tag == 7 }.map { it.body }

    /**
     * Opens the protected secret in a v6 secret key packet [body] with
     * [infoType] as the packet type in the HKDF info and [aadType] in the
     * associated data. Null when the tag does not verify.
     */
    private fun open(body: ByteArray, passphrase: String, infoType: Int, aadType: Int): ByteArray? {
        fun u8(i: Int) = body[i].toInt() and 0xFF
        val pubLen = 10 + ((u8(6) shl 24) or (u8(7) shl 16) or (u8(8) shl 8) or u8(9))
        var i = pubLen
        assertEquals("S2K usage", 253, u8(i++))
        i++ // length of the parameters
        val cipher = u8(i++)
        val aead = u8(i++)
        val keyLen = mapOf(7 to 16, 8 to 24, 9 to 32).getValue(cipher) // AES-128, 192, 256
        assertEquals("OCB", 2, aead)
        val s2kLen = u8(i++)
        val s2k = body.copyOfRange(i, i + s2kLen); i += s2kLen
        val nonce = body.copyOfRange(i, i + 15); i += 15
        val sealed = body.copyOfRange(i, body.size)

        // The S2K does not involve the packet type, so Bouncy Castle does it.
        val spec = when (s2k[0].toInt()) {
            S2K.ARGON_2 -> S2K.argon2S2K(
                S2K.Argon2Params(s2k.copyOfRange(1, 17), s2k[17].toInt(), s2k[18].toInt(), s2k[19].toInt())
            )
            S2K.SALTED_AND_ITERATED -> S2K.saltedAndIteratedS2K(s2k[1].toInt(), s2k.copyOfRange(2, 10), s2k[10].toInt() and 0xFF)
            else -> error("S2K type ${s2k[0]}")
        }
        val stretched = BcPBESecretKeyDecryptorBuilder(BcPGPDigestCalculatorProvider()).build(passphrase.toCharArray())
            .makeKeyFromPassPhrase(cipher, spec)
        val key = ByteArray(keyLen)
        HKDFBytesGenerator(SHA256Digest()).apply {
            init(HKDFParameters(stretched, null, byteArrayOf(infoType.toByte(), 6, cipher.toByte(), aead.toByte())))
        }.generateBytes(key, 0, key.size)

        val ocb = OCBBlockCipher(AESEngine.newInstance(), AESEngine.newInstance())
        ocb.init(false, AEADParameters(KeyParameter(key), 128, nonce, byteArrayOf(aadType.toByte()) + body.copyOfRange(0, pubLen)))
        val out = ByteArray(ocb.getOutputSize(sealed.size))
        val n = ocb.processBytes(sealed, 0, sealed.size, out, 0)
        return try {
            ocb.doFinal(out, n)
            out
        } catch (e: InvalidCipherTextException) {
            null
        }
    }

    private fun assertBoundToSecretKey(label: String, ring: ByteArray, passphrase: String) {
        val body = primary(ring)
        assertNotNull("$label: opens with 0xC5", open(body, passphrase, 0xC5, 0xC5))
        assertNull("$label: 0xC7 in the info", open(body, passphrase, 0xC7, 0xC5))
        assertNull("$label: 0xC7 in the associated data", open(body, passphrase, 0xC5, 0xC7))
        assertNull("$label: 0xC7 in both", open(body, passphrase, 0xC7, 0xC7))
        val subs = subkeys(ring)
        assertTrue("$label: has a subkey", subs.isNotEmpty())
        for (s in subs) {
            assertNotNull("$label: a subkey opens with 0xC7", open(s, passphrase, 0xC7, 0xC7))
            assertNull("$label: a subkey does not open with 0xC5", open(s, passphrase, 0xC5, 0xC5))
        }
    }

    @Test
    fun `the check opens a key Sequoia protected`() {
        assertBoundToSecretKey("sq", res("sq15-sec-protected.pgp"), "pgpony-test")
    }

    @Test
    fun `a new ML-DSA key is protected with the primary's own packet type`() {
        for (suite in suites) {
            val raw = CompositePrimaryKeyGen.assemble("New <new@example.test>", suite)
            val ring = CompositeKeyFacade.reprotect(raw, null, pass.toCharArray())
            assertBoundToSecretKey("$suite", ring, pass)
            assertArrayEquals(
                "$suite: the secret is the generated one",
                CompositeKeyFacade.parse(raw).compositeSecret,
                open(primary(ring), pass, 0xC5, 0xC5)
            )
            assertNotNull(CompositeKeyFacade.parse(ring, pass.toCharArray()).compositeSecret)
        }
    }

    @Test
    fun `a key protected before RC3 still opens`() {
        for (suite in suites) {
            val ring = rc2Key(suite)
            assertNull("$suite: the fixture is not bound to 0xC5", open(primary(ring), rc2Pass, 0xC5, 0xC5))
            val secret = open(primary(ring), rc2Pass, 0xC7, 0xC7)
            assertNotNull("$suite: the fixture is bound to 0xC7", secret)
            assertArrayEquals("$suite", secret, CompositeKeyFacade.parse(ring, rc2Pass.toCharArray()).compositeSecret)
        }
    }

    @Test
    fun `changing the passphrase repairs a key protected before RC3`() {
        for (suite in suites) {
            val old = rc2Key(suite)
            val changed = CompositeKeyFacade.reprotect(old, rc2Pass.toCharArray(), pass.toCharArray())
            assertBoundToSecretKey("$suite, changed", changed, pass)
            assertArrayEquals(
                "$suite: same secret",
                open(primary(old), rc2Pass, 0xC7, 0xC7), open(primary(changed), pass, 0xC5, 0xC5)
            )
            // The same passphrase again, as an edit does and a user may.
            assertBoundToSecretKey("$suite, same passphrase", CompositeKeyFacade.reprotect(old, rc2Pass.toCharArray(), rc2Pass.toCharArray()), rc2Pass)
        }
    }
}
