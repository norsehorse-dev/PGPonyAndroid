// CompositeOfflinePrimaryTest.kt
// PGPony Android 4.8.6 RC2: an ML-DSA key whose primary is kept offline.
//
// A field report: an sq 1.5.1 key (ML-DSA-87+Ed448 primary, an ML-DSA-87+Ed448
// signing subkey, an ML-KEM-1024+X448 encryption subkey) with its primary held
// offline. `sq key subkey export --key` writes the whole certificate with a
// public primary and only the chosen subkey's secret, and PGPony imported
// either file as a public key: the composite path counted a key as holding
// secrets only when its primary was a secret packet.
//
// The sq fixtures are rewritten into those exports here (primary public,
// chosen subkeys secret, the rest public), and into the stub form Sequoia and
// GnuPG can also write. Each must read as a key pair with an offline primary,
// sign with its signing subkey, decrypt with its ML-KEM subkey, and prove it
// belongs to the held certificate.

package com.pgpony.android.crypto.pqc

import com.pgpony.android.crypto.CertificateBindings
import com.pgpony.android.crypto.OfflinePrimaryException
import com.pgpony.android.crypto.PGPCryptoService
import com.pgpony.android.crypto.SecretKeyCheck
import org.bouncycastle.bcpg.ArmoredInputStream
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream

class CompositeOfflinePrimaryTest {

    private val svc = PGPCryptoService.shared

    private class Fixture(val name: String, val passphrase: String?)

    private val fixtures = listOf(
        Fixture("sq-1024-sec.asc", "SEZAM"),
        Fixture("sq15-sec.pgp", null),
        Fixture("sq15-sec-protected.pgp", "pgpony-test")
    )

    private fun res(name: String): ByteArray? =
        javaClass.getResourceAsStream("/pqc/$name")?.use { it.readBytes() }

    private fun deArmor(b: ByteArray): ByteArray =
        if (b.isNotEmpty() && b[0].toInt() == '-'.code)
            ArmoredInputStream(ByteArrayInputStream(b)).use { it.readBytes() } else b

    private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }

    private class Pkt(val tag: Int, val body: ByteArray)

    private fun walk(raw: ByteArray): List<Pkt> {
        val out = ArrayList<Pkt>()
        var i = 0
        while (i < raw.size) {
            val c = raw[i++].toInt() and 0xFF
            require(c and 0x40 != 0) { "new-format packets only" }
            val tag = c and 0x3F
            val l0 = raw[i++].toInt() and 0xFF
            val len = when {
                l0 < 192 -> l0
                l0 < 224 -> ((l0 - 192) shl 8) + (raw[i++].toInt() and 0xFF) + 192
                else -> ((raw[i].toInt() and 0xFF) shl 24 or ((raw[i + 1].toInt() and 0xFF) shl 16) or
                    ((raw[i + 2].toInt() and 0xFF) shl 8) or (raw[i + 3].toInt() and 0xFF)).also { i += 4 }
            }
            out.add(Pkt(tag, raw.copyOfRange(i, i + len)))
            i += len
        }
        return out
    }

    private fun frame(tag: Int, body: ByteArray): ByteArray {
        val n = body.size
        val hdr = byteArrayOf((0xC0 or tag).toByte(), 0xFF.toByte(), (n ushr 24).toByte(), (n ushr 16).toByte(), (n ushr 8).toByte(), n.toByte())
        return hdr + body
    }

    /** The public part of a v6 key packet body. */
    private fun publicBody(body: ByteArray): ByteArray {
        val matLen = ((body[6].toInt() and 0xFF) shl 24) or ((body[7].toInt() and 0xFF) shl 16) or
            ((body[8].toInt() and 0xFF) shl 8) or (body[9].toInt() and 0xFF)
        return body.copyOfRange(0, 10 + matLen)
    }

    /**
     * What `sq key subkey export --key` writes: the primary as a public
     * packet, the subkeys in [keep] (lowercase fingerprints) as secret
     * packets, every other subkey public.
     */
    private fun sqSubkeyExport(fullSecret: ByteArray, keep: Set<String>): ByteArray {
        val out = ByteArrayOutputStream()
        for (p in walk(fullSecret)) {
            when (p.tag) {
                5 -> out.write(frame(6, publicBody(p.body)))
                7 -> {
                    val fp = hex(java.security.MessageDigest.getInstance("SHA-256").digest(
                        byteArrayOf(0x9B.toByte()) + publicBody(p.body).size.let {
                            byteArrayOf((it ushr 24).toByte(), (it ushr 16).toByte(), (it ushr 8).toByte(), it.toByte())
                        } + publicBody(p.body)
                    ))
                    if (fp in keep) out.write(frame(7, p.body)) else out.write(frame(14, publicBody(p.body)))
                }
                else -> out.write(frame(p.tag, p.body))
            }
        }
        return out.toByteArray()
    }

    /** The import path's normalising of an import's bytes (KeyRepository.compositeFromArmored). */
    private fun asImported(bytes: ByteArray): ByteArray =
        CompositeKeyFacade.offlinePrimaryAsPublic(CertificateBindings.sanitized(bytes))

    private class Keys(val full: ByteArray, val signFp: String, val encFp: String, val pass: CharArray?)

    private fun keys(fx: Fixture): Keys? {
        val full = res(fx.name)?.let { deArmor(it) } ?: return null
        val pass = fx.passphrase?.toCharArray()
        val info = CompositeKeyFacade.parse(full, pass, unlockSigner = true)
        return Keys(full, hex(info.signingFingerprint), hex(info.encryptionSubkey!!.fingerprint), pass)
    }

    @Test
    fun `a subkeys only export reads as a key pair with an offline primary`() {
        var ran = 0
        for (fx in fixtures) {
            val k = keys(fx) ?: continue
            ran++
            for (keep in listOf(setOf(k.signFp), setOf(k.encFp), setOf(k.signFp, k.encFp))) {
                val ring = asImported(sqSubkeyExport(k.full, keep))
                val label = "${fx.name} keeping $keep"
                assertTrue("$label: composite", CompositeKeyFacade.isCompositePrimary(ring))
                assertTrue("$label: holds secrets", CompositeKeyFacade.hasSecret(ring))
                assertFalse("$label: primary is offline", CompositeKeyFacade.hasSecretPrimary(ring))
                assertEquals("$label: protection follows the subkeys", fx.passphrase != null, CompositeKeyFacade.isProtected(ring))
                val info = CompositeKeyFacade.parse(ring, k.pass, unlockSigner = true)
                assertNull("$label: no primary secret", info.compositeSecret)
                assertEquals("$label: signs with the signing subkey", k.signFp, hex(info.signingFingerprint))
                assertEquals("$label: signing secret here", k.signFp in keep, info.signingSecret != null)
                assertEquals("$label: ML-KEM secret here", k.encFp in keep, info.encryptionSubkey?.secretMaterial != null)
            }
        }
        assumeTrue("no sq fixtures present", ran > 0)
    }

    @Test
    fun `the stub form is stored as the public primary form`() {
        for (fx in fixtures) {
            val k = keys(fx) ?: continue
            val sqForm = CertificateBindings.sanitized(sqSubkeyExport(k.full, setOf(k.signFp, k.encFp)))
            val stubbed = CertificateBindings.stubStrippedPrimary(sqForm)
            assertEquals("${fx.name}: the stub is a tag-5 packet", 5, walk(stubbed).first().tag)
            assertTrue("${fx.name}: the stub holds secrets", CompositeKeyFacade.hasSecret(stubbed))
            assertFalse("${fx.name}: a stub is not the primary's secret", CompositeKeyFacade.hasSecretPrimary(stubbed))
            val back = walk(CompositeKeyFacade.offlinePrimaryAsPublic(stubbed))
            val expected = walk(sqForm)
            assertEquals("${fx.name}: packet count", expected.size, back.size)
            for ((a, b) in expected.zip(back)) {
                assertEquals("${fx.name}: tag", a.tag, b.tag)
                assertArrayEquals("${fx.name}: body", a.body, b.body)
            }
            assertNull(CompositeKeyFacade.parse(stubbed, k.pass).compositeSecret)
        }
    }

    @Test
    fun `the ML-KEM subkey alone decrypts sq's message`() {
        val k = keys(fixtures[0]) ?: return assumeTrue("sq-1024 fixture absent", false)
        val msg = res("sq-1024-msg.gpg")
        assumeTrue("sq-1024 message absent", msg != null)
        val ring = asImported(sqSubkeyExport(k.full, setOf(k.encFp)))
        val result = svc.decrypt(msg!!, secretKeyRings = emptyList(), passphrase = fixtures[0].passphrase,
            compositePrimaryRings = listOf(ring))
        assertEquals("hello pgpony 1024 test", String(result.data).trim())
    }

    @Test
    fun `signing and encrypting work with both subkeys and an offline primary`() {
        for (fx in fixtures) {
            val k = keys(fx) ?: continue
            val ring = asImported(sqSubkeyExport(k.full, setOf(k.signFp, k.encFp)))
            val pub = CompositeKeyFacade.publicRingOf(ring)
            val recipient = CompositeKeyFacade.encryptionSubkeyRing(pub)
            assertNotNull("${fx.name}: recipient", recipient)
            val info = CompositeKeyFacade.parse(ring, k.pass, unlockSigner = true)
            val plaintext = "offline primary ${fx.name}".toByteArray()
            val message = svc.encrypt(
                plaintext, listOf(recipient!!),
                compositeSignSuite = info.signingSuite,
                compositeSignSecret = info.signingSecret,
                compositeSignerFingerprint = info.signingFingerprint
            )
            val result = svc.decrypt(message, secretKeyRings = emptyList(), passphrase = fx.passphrase,
                compositePrimaryRings = listOf(ring))
            assertArrayEquals("${fx.name}: plaintext", plaintext, result.data)
            val graded = CompositeSignerGate.verifyInline(listOf(pub), result.compositeInlineBytes!!)
            assertTrue("${fx.name}: signature graded ${graded.status}", graded.verified)
        }
    }

    @Test
    fun `a second subkey export adds its secret to the key pair`() {
        for (fx in fixtures) {
            val k = keys(fx) ?: continue
            val signOnly = asImported(sqSubkeyExport(k.full, setOf(k.signFp)))
            val encOnly = asImported(sqSubkeyExport(k.full, setOf(k.encFp)))
            val merged = CompositeKeyFacade.mergeSecrets(signOnly, encOnly)
            val info = CompositeKeyFacade.parse(merged, k.pass, unlockSigner = true)
            assertNotNull("${fx.name}: signing secret kept", info.signingSecret)
            assertNotNull("${fx.name}: ML-KEM secret added", info.encryptionSubkey?.secretMaterial)
            assertFalse("${fx.name}: primary still offline", CompositeKeyFacade.hasSecretPrimary(merged))
            assertArrayEquals("${fx.name}: nothing new, nothing changes", merged, CompositeKeyFacade.mergeSecrets(merged, encOnly))
            val withPrimary = CompositeKeyFacade.mergeSecrets(merged, k.full)
            assertTrue("${fx.name}: the full key brings the primary back", CompositeKeyFacade.hasSecretPrimary(withPrimary))
        }
    }

    @Test
    fun `the export proves it holds the held certificate's secrets`() {
        for (fx in fixtures) {
            val k = keys(fx) ?: continue
            val storedPublic = CompositeKeyFacade.publicRingOf(CertificateBindings.sanitized(k.full))
            for (keep in listOf(setOf(k.signFp), setOf(k.encFp))) {
                val ring = asImported(sqSubkeyExport(k.full, keep))
                assertEquals("${fx.name} $keep", SecretKeyCheck.SecretMatch.OK,
                    SecretKeyCheck.checkSecretForPublic(ring, storedPublic, k.pass))
                if (fx.passphrase != null) {
                    assertEquals(SecretKeyCheck.SecretMatch.NEEDS_PASSPHRASE,
                        SecretKeyCheck.checkSecretForPublic(ring, storedPublic, null))
                    assertEquals(SecretKeyCheck.SecretMatch.WRONG_PASSPHRASE,
                        SecretKeyCheck.checkSecretForPublic(ring, storedPublic, "wrong".toCharArray()))
                    assertTrue(SecretKeyCheck.exportNeedsPassphrase(ring))
                    assertTrue(SecretKeyCheck.passphraseUnlocks(ring, k.pass!!))
                    assertFalse(SecretKeyCheck.passphraseUnlocks(ring, "wrong".toCharArray()))
                }
            }
        }
    }

    @Test
    fun `edits that need the primary refuse as an offline primary`() {
        for (fx in fixtures) {
            val k = keys(fx) ?: continue
            val ring = asImported(sqSubkeyExport(k.full, setOf(k.signFp, k.encFp)))
            try {
                CompositePrimaryKeyGen.addUserId(ring, "Second <second@pgpony.app>", k.pass)
                fail("${fx.name}: adding a User ID needs the primary")
            } catch (e: OfflinePrimaryException) {
            }
        }
    }

    @Test
    fun `a new passphrase protects the subkeys and leaves the primary public`() {
        for (fx in fixtures) {
            val k = keys(fx) ?: continue
            val ring = asImported(sqSubkeyExport(k.full, setOf(k.signFp, k.encFp)))
            val newPass = "new-pass".toCharArray()
            val re = CompositeKeyFacade.reprotect(ring, k.pass, newPass)
            assertTrue(CompositeKeyFacade.isProtected(re))
            assertFalse(CompositeKeyFacade.hasSecretPrimary(re))
            val info = CompositeKeyFacade.parse(re, newPass, unlockSigner = true)
            assertNotNull("${fx.name}: signing secret", info.signingSecret)
            assertNotNull("${fx.name}: ML-KEM secret", info.encryptionSubkey?.secretMaterial)
        }
    }
}
