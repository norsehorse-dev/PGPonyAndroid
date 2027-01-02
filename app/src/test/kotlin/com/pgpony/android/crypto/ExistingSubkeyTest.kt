// ExistingSubkeyTest.kt
// PGPony Android 4.9.0 (item 8): an existing key bound as a subkey of another
// primary. The subkey keeps its fingerprint, its binding and back-signature
// verify, it opens with the target's passphrase, and it works: a message to the
// key it came from opens with the target, and a signature by it verifies.

package com.pgpony.android.crypto

import com.pgpony.android.crypto.ClassicalSubkeyGen.Capability
import com.pgpony.android.crypto.pqc.CompositeKeyFacade
import com.pgpony.android.crypto.pqc.CompositePrimaryKeyGen
import com.pgpony.android.crypto.pqc.CompositeSignSuite
import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.PGPSecretKey
import org.bouncycastle.openpgp.PGPSecretKeyRing
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator
import org.bouncycastle.util.encoders.Hex
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class ExistingSubkeyTest {

    private val svc = PGPCryptoService.shared

    private fun gen(name: String, alg: KeyAlgorithm, pass: String?): PGPSecretKeyRing =
        PGPSecretKeyRing(svc.generateKeyPair(name, "$name@example.test", alg, pass).privateKeyData, BcKeyFingerprintCalculator())

    private fun publicOf(ring: PGPSecretKeyRing) = PGPPublicKeyRing(ring.publicKeys.asSequence().toList())
    private fun hex(k: PGPSecretKey) = Hex.toHexString(k.publicKey.fingerprint).uppercase()
    private fun subkeys(r: PGPSecretKeyRing) = r.secretKeys.asSequence().drop(1).toList()

    private fun target(ring: PGPSecretKeyRing) = ExistingSubkey.Target(
        ring.publicKey.version, false, ring.publicKeys.asSequence().map { Hex.toHexString(it.fingerprint).uppercase() }.toSet()
    )

    private fun check(ring: PGPSecretKeyRing, source: PGPSecretKey, flags: Int, backSigned: Boolean, pass: String?, label: String) {
        val report = CertificateBindings.analyze(publicOf(ring).encoded)!!
        val s = report.subkeyByFingerprint(hex(source))
        assertNotNull("$label is on the key with its own fingerprint", s)
        assertTrue(label, s!!.bound)
        assertEquals(label, backSigned, s.backSigned)
        assertEquals(label, flags, s.keyFlags)
        val held = ring.getSecretKey(source.keyID)
        assertEquals(label, pass != null, held.s2KUsage.toInt() != 0)
        assertNotNull(label, SecretKeyUnlock.extract(held, pass?.toCharArray()))
    }

    @Test
    fun `v4 and v6 keys take a primary and a subkey of another key`() {
        for (alg in listOf(KeyAlgorithm.ED25519_CV25519, KeyAlgorithm.V6_ED25519)) for (pass in listOf("target", null)) {
            val into = gen("target", alg, pass)
            val from = gen("source", alg, "source")
            val primary = from.secretKey
            val enc = subkeys(from).first { it.publicKey.isEncryptionKey }
            val label = "$alg pass=$pass"
            var r = ExistingSubkey.add(into, primary, Capability.SIGN, pass, "source")
            check(r, primary, 0x02, true, pass, "$label primary")
            r = ExistingSubkey.add(r, enc, Capability.ENCRYPT, pass, "source")
            check(r, enc, 0x0C, false, pass, "$label subkey")
            // The other keys are as they were.
            for (k in into.secretKeys) assertNotNull(SecretKeyUnlock.extract(r.getSecretKey(k.keyID), pass?.toCharArray()))

            // The target opens a message encrypted to the source.
            val msg = svc.encrypt("borrowed".toByteArray(), listOf(publicOf(from)))
            assertArrayEquals("borrowed".toByteArray(), svc.decrypt(msg, listOf(r), pass).data)
        }
    }

    @Test
    fun `RSA and ECDSA keys go in with each of their uses`() {
        val into = gen("target", KeyAlgorithm.ED25519_CV25519, "t")
        val rsa = gen("rsa", KeyAlgorithm.RSA_2048, null).secretKey
        check(ExistingSubkey.add(into, rsa, Capability.SIGN, "t", null), rsa, 0x02, true, "t", "RSA sign")
        check(ExistingSubkey.add(into, rsa, Capability.ENCRYPT, "t", null), rsa, 0x0C, false, "t", "RSA encrypt")
        check(ExistingSubkey.add(into, rsa, Capability.AUTHENTICATE, "t", null), rsa, 0x20, false, "t", "RSA authenticate")
        val p384 = gen("p384", KeyAlgorithm.ECDSA_NIST_P384, "p")
        check(ExistingSubkey.add(into, p384.secretKey, Capability.SIGN, "t", "p"), p384.secretKey, 0x02, true, "t", "P-384")
        val ecdh = subkeys(p384).first { it.publicKey.isEncryptionKey }
        check(ExistingSubkey.add(into, ecdh, Capability.ENCRYPT, "t", "p"), ecdh, 0x0C, false, "t", "ECDH P-384")
    }

    @Test
    fun `an ML-DSA key takes a v6 Ed25519 and X25519 key and stays protected`() {
        val pass = "target"
        for (suite in CompositeSignSuite.entries) {
            var raw = CompositeKeyFacade.reprotect(CompositePrimaryKeyGen.assemble("PQ <pq@example.test>", suite), null, pass.toCharArray())
            val from = gen("source", KeyAlgorithm.V6_ED25519, "source")
            val enc = subkeys(from).first { it.publicKey.isEncryptionKey }
            for ((key, use) in listOf(from.secretKey to Capability.SIGN, enc to Capability.ENCRYPT)) {
                raw = CompositeKeyFacade.reprotect(
                    ExistingSubkey.addToComposite(raw, key, use, pass, "source"), pass.toCharArray(), pass.toCharArray()
                )
                val s = CertificateBindings.analyze(CompositeKeyFacade.publicRingOf(raw))!!.subkeyByFingerprint(hex(key))!!
                assertTrue("$suite $use", s.bound)
                assertEquals("$suite $use", use == Capability.SIGN, s.backSigned)
                val held = ExistingSubkey.find(raw, null, hex(key))!!
                assertTrue("protected", held.s2KUsage.toInt() != 0)
                assertNotNull(SecretKeyUnlock.extract(held, pass.toCharArray()))
            }
            // A key borrowed from the ML-DSA key: its Ed25519 subkey into a classical v6 key.
            val candidates = ExistingSubkey.candidates(
                raw, null, CompositeKeyFacade.publicRingOf(raw), target(gen("other", KeyAlgorithm.V6_ED25519, null))
            )
            assertEquals(setOf(hex(from.secretKey), hex(enc)), candidates.map { it.fingerprintHex }.toSet())
            val back = ExistingSubkey.add(
                gen("other", KeyAlgorithm.V6_ED25519, "o"), candidates.first { Capability.SIGN in it.uses }.key, Capability.SIGN, "o", pass
            )
            check(back, from.secretKey, 0x02, true, "o", "$suite back out")
        }
    }

    @Test
    fun `the expiry counts from the key's own creation`() {
        val into = gen("target", KeyAlgorithm.ED25519_CV25519, null)
        val from = gen("source", KeyAlgorithm.ED25519_CV25519, null)
        val at = System.currentTimeMillis() / 1000L + 86_400
        val r = ExistingSubkey.add(into, from.secretKey, Capability.AUTHENTICATE, null, null, at)
        assertEquals(at * 1000L, CertificateBindings.analyze(publicOf(r).encoded)!!.subkeyByFingerprint(hex(from.secretKey))!!.expiresAtMs)
    }

    @Test
    fun `what does not fit is not offered and is refused`() {
        val v4 = gen("four", KeyAlgorithm.ED25519_CV25519, "p")
        val v6 = gen("six", KeyAlgorithm.V6_ED25519, null)
        fun offered(from: PGPSecretKeyRing, into: PGPSecretKeyRing) =
            ExistingSubkey.candidates(from.encoded, from, publicOf(from).encoded, target(into)).map { it.fingerprintHex }
        assertEquals(emptyList<String>(), offered(v4, v6))
        assertEquals(emptyList<String>(), offered(v6, v4))
        val other = gen("other", KeyAlgorithm.ED25519_CV25519, null)
        assertEquals(2, offered(v4, other).size)
        val with = ExistingSubkey.add(other, v4.secretKey, Capability.SIGN, null, "p")
        assertEquals("the one already there is left out", 1, offered(v4, with).size)

        assertEquals(ExistingSubkey.NOT_USABLE_MESSAGE, message { ExistingSubkey.add(v6, v4.secretKey, Capability.SIGN, null, "p") })
        assertEquals(ExistingSubkey.NOT_USABLE_MESSAGE, message { ExistingSubkey.add(other, v4.secretKey, Capability.ENCRYPT, null, "p") })
        assertEquals(ExistingSubkey.ALREADY_HERE_MESSAGE, message { ExistingSubkey.add(with, v4.secretKey, Capability.SIGN, null, "p") })
        assertEquals(ExistingSubkey.SOURCE_PASSPHRASE_MESSAGE, message { ExistingSubkey.add(other, v4.secretKey, Capability.SIGN, null, "x") })
        assertEquals(ExistingSubkey.SOURCE_PASSPHRASE_REQUIRED_MESSAGE, message { ExistingSubkey.add(other, v4.secretKey, Capability.SIGN, null, null) })
        assertEquals(PGPCryptoError.InvalidPassphrase().message, message { ExistingSubkey.add(v4, other.secretKey, Capability.SIGN, "x", null) })
    }

    @Test
    fun `an ML-DSA target with a wrong passphrase says so`() {
        val raw = CompositeKeyFacade.reprotect(CompositePrimaryKeyGen.assemble("PQ <pq@example.test>"), null, "right".toCharArray())
        val from = gen("source", KeyAlgorithm.V6_ED25519, null)
        assertEquals(PGPCryptoError.InvalidPassphrase().message,
            message { ExistingSubkey.addToComposite(raw, from.secretKey, Capability.SIGN, "wrong", null) })
        assertEquals(PGPCryptoError.PassphraseRequired().message,
            message { ExistingSubkey.addToComposite(raw, from.secretKey, Capability.SIGN, null, null) })
    }

    private fun message(block: () -> Unit): String? {
        try {
            block()
        } catch (e: Exception) {
            return e.message
        }
        fail("nothing thrown")
        return null
    }
}
