// SshSubkeyChoiceTest.kt
// PGPony Android 4.8.4 (item 5, #124): Use for SSH. A key pair with two
// authentication subkeys lists both, newest first; SSH takes the newest unless
// one is pinned; a pin to a subkey that is not usable falls back to the
// newest; and the pin file stores, replaces and clears pins per key.

package com.pgpony.android.crypto.ssh

import com.pgpony.android.crypto.ClassicalSubkeyGen
import com.pgpony.android.crypto.KeyAlgorithm
import com.pgpony.android.crypto.PGPCryptoService
import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.PGPSecretKeyRing
import org.bouncycastle.openpgp.operator.jcajce.JcaKeyFingerprintCalculator
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.File
import java.nio.file.Files

class SshSubkeyChoiceTest {

    private val svc = PGPCryptoService.shared
    private lateinit var dir: File

    @Before
    fun setUp() {
        dir = Files.createTempDirectory("sshpins").toFile()
        AuthSubkeyPins.dirOverride = dir
    }

    @After
    fun tearDown() {
        AuthSubkeyPins.dirOverride = null
        dir.deleteRecursively()
    }

    private fun twoAuthSubkeys(): ByteArray {
        val g = svc.generateKeyPair("Ssh", "ssh@example.test", KeyAlgorithm.ED25519_CV25519, "p")
        var sec = PGPSecretKeyRing(ByteArrayInputStream(g.privateKeyData), JcaKeyFingerprintCalculator())
        sec = ClassicalSubkeyGen.addSubkey(sec, ClassicalSubkeyGen.ClassicalSubkeyType.ED25519_AUTH, "p")
        Thread.sleep(1100)
        sec = ClassicalSubkeyGen.addSubkey(sec, ClassicalSubkeyGen.ClassicalSubkeyType.ED25519_AUTH, "p")
        return PGPPublicKeyRing(sec.publicKeys.asSequence().toList()).encoded
    }

    @Test
    fun `the newest is automatic and a pin picks the other`() {
        val cert = twoAuthSubkeys()
        val choices = SshAuth.authSubkeyChoices(cert)
        assertEquals(2, choices.size)
        assertEquals(true, choices[0].createdAtMs > choices[1].createdAtMs)
        assertEquals(choices[0].fingerprintHex, SshAuth.authSubkey(cert)!!.fingerprintHex)
        assertEquals(choices[1].fingerprintHex, SshAuth.authSubkey(cert, pinnedFingerprint = choices[1].fingerprintHex.lowercase())!!.fingerprintHex)
        assertEquals(choices[0].fingerprintHex, SshAuth.authSubkey(cert, pinnedFingerprint = "AB".repeat(20))!!.fingerprintHex)
        assertEquals("Ed25519", SshAuth.algorithmLabel(SshAuth.material(choices[0].publicBody)!!))
    }

    @Test
    fun `the pin file keeps one pin per key`() {
        val a = "A1".repeat(20)
        val b = "B2".repeat(32)
        assertNull(AuthSubkeyPins.pinnedFor(a))
        AuthSubkeyPins.set(a, "c3".repeat(20))
        AuthSubkeyPins.set(b, "D4".repeat(32))
        assertEquals("C3".repeat(20), AuthSubkeyPins.pinnedFor(a.lowercase()))
        AuthSubkeyPins.set(a, "E5".repeat(20))
        assertEquals("E5".repeat(20), AuthSubkeyPins.pinnedFor(a))
        AuthSubkeyPins.clear(a)
        assertNull(AuthSubkeyPins.pinnedFor(a))
        assertEquals("D4".repeat(32), AuthSubkeyPins.pinnedFor(b))
        AuthSubkeyPins.set(b, "not a fingerprint")
        assertEquals("D4".repeat(32), AuthSubkeyPins.pinnedFor(b))
        AuthSubkeyPins.clearAll()
        assertNull(AuthSubkeyPins.pinnedFor(b))
    }
}
