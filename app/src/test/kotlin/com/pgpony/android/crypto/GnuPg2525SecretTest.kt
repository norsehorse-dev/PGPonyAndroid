// GnuPg2525SecretTest.kt
// PGPony Android 4.9.0 (item 20, #152): secret keys as GnuPG 2.5.25 exports
// them. The keys, messages and signatures in gnupg2525/ were made by gpg 2.5.25
// (libgcrypt 1.12.5) for this test; the passphrase is "test pass", and the key
// "plain" has none.
//
//   *.sec   --export-secret-keys
//   *.ssb   --export-secret-subkeys
//   *.m3    --export-options mode1003,backup --export-secret-keys
//   *.join  the primary and then each subkey exported alone with mode1003, one
//           after the other, as the export in #152 was made
//
// "layout" has the shape of the key in #152: a v5 Ed448 primary, v5 Ed448, v4
// NIST P-521 and v4 brainpoolP512r1 subkeys, and ML-KEM-1024 with X448, P-521
// and brainpoolP512r1.

package com.pgpony.android.crypto

import com.pgpony.android.crypto.pqc.CompositeLibrePGPKeyMaterial
import com.pgpony.android.crypto.pqc.CompositeSuite
import com.pgpony.android.crypto.pqc.GnuCompositeSecret
import com.pgpony.android.crypto.pqc.LibrePGPV5Interop
import org.bouncycastle.bcpg.ArmoredInputStream
import org.bouncycastle.bcpg.ArmoredOutputStream
import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.PGPSecretKey
import org.bouncycastle.openpgp.PGPSecretKeyRing
import org.bouncycastle.openpgp.operator.jcajce.JcaKeyFingerprintCalculator
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream

class GnuPg2525SecretTest {

    private val svc = PGPCryptoService.shared
    private val pass = "test pass"

    private fun file(name: String): ByteArray =
        javaClass.getResourceAsStream("/gnupg2525/$name")!!.use { it.readBytes() }

    private fun armor(bytes: ByteArray): String {
        val out = ByteArrayOutputStream()
        ArmoredOutputStream(out).use { it.write(bytes) }
        return out.toString(Charsets.UTF_8.name())
    }

    private fun dearmor(s: String): ByteArray = ArmoredInputStream(ByteArrayInputStream(s.toByteArray())).use { it.readBytes() }

    private fun imported(name: String): PGPSecretKeyRing = imported(file(name))

    private fun imported(bytes: ByteArray): PGPSecretKeyRing {
        val r = svc.importArmoredKey(armor(bytes))
        assertTrue("imports as a key pair", r.hasPrivateKey)
        // A stored key is read back from Bouncy Castle's encoding.
        val again = PGPSecretKeyRing(r.secretKeyRing!!.encoded, JcaKeyFingerprintCalculator())
        assertArrayEquals(r.secretKeyRing!!.encoded, again.encoded)
        return again
    }

    private fun keys(r: PGPSecretKeyRing): List<PGPSecretKey> = r.secretKeys.asSequence().toList()

    private fun opens(message: String, ring: PGPSecretKeyRing, passphrase: String?): String =
        String(svc.decrypt(file(message), listOf(ring), passphrase).data).trim()

    /** The joined file as KeyRepository imports it: the first piece is stored, the others merge into it. */
    private fun joined(): PGPSecretKeyRing {
        val calc = JcaKeyFingerprintCalculator()
        val pieces = svc.explodeToArmoredKeys(file("layout.join.gpg")).map { svc.importArmoredKey(it) }
        assertEquals(7, pieces.size)
        assertEquals("every piece is the same key", 1, pieces.map { it.fingerprint }.toSet().size)
        var secret = pieces[0].secretKeyRing!!
        var public = pieces[0].publicKeyRing!!.encoded
        for (r in pieces.drop(1)) {
            assertEquals("a piece's primary is offline", OfflineStub.Kind.OFFLINE, r.primaryStub)
            val incoming = r.publicKeyRing!!.encoded
            val new = SubkeyAdmission.newBoundSubkeys(public, incoming, ownImport = true)
            assertEquals(1, new.size)
            public = SubkeyAdmission.withSubkeys(public, incoming, new.map { it.fingerprintHex.uppercase() }.toSet())
            val (grafted, n) = SubkeyAdmission.graftSecrets(secret, r.secretKeyRing!!, PGPPublicKeyRing(public, calc))
            assertEquals(1, n)
            secret = PGPSecretKeyRing(grafted.encoded, calc)
        }
        assertFalse(OfflineStub.isStub(secret.secretKey))
        assertTrue(SubkeyAdmission.secretLocations(secret.encoded).values.all { it == SubkeyAdmission.SecretLocation.ON_DEVICE })
        return secret
    }

    private fun verifies(sig: ByteArray, data: ByteArray, rings: List<PGPPublicKeyRing>): Boolean =
        VerifyService.shared.verifyDetached(sig, data, rings) is VerificationResult.Verified

    private val kems = listOf("enc5.asc" to "hello 5", "enc6.asc" to "hello 6", "enc7.asc" to "hello 7")

    // ── the ML-KEM half under the passphrase ──────────────────────────

    @Test fun `an ordinary export with a protected ML-KEM half decrypts`() {
        val ring = imported("ed.sec.gpg")
        assertEquals(3, keys(ring).size)
        assertEquals("hi ed", opens("ed.asc", ring, pass))
        assertEquals("hello 5", opens("enc5.asc", imported("layout.sec.gpg"), pass))
    }

    @Test fun `a wrong passphrase and none are told apart`() {
        val ring = imported("layout.sec.gpg")
        for ((p, want) in listOf("wrong" to PGPCryptoError.InvalidPassphrase::class, null to PGPCryptoError.PassphraseRequired::class)) {
            try {
                opens("enc5.asc", ring, p)
                fail("opened with $p")
            } catch (e: Exception) {
                assertEquals(want, e::class)
            }
        }
    }

    private fun gnuHalves(ring: PGPSecretKeyRing): List<String> {
        val body = CertificateBindings.packets(LibrePGPV5Interop.toLibrePGPFormat(ring.encoded))
            .first { it.tag == 7 && GnuCompositeSecret.isGnuBody(it.body) }.body
        val text = String(body, Charsets.ISO_8859_1)
        return Regex("(21:protected-private-key|11:private-key)").findAll(text).map { it.value.substringAfter(':') }.toList()
    }

    @Test fun `a passphrase change and removal take the ML-KEM half along`() {
        val ring = imported("layout.sec.gpg")
        assertEquals(listOf("protected-private-key", "protected-private-key"), gnuHalves(ring))
        val changed = svc.changePassphrase(ring, pass, "new pass")
        assertEquals(listOf("protected-private-key", "protected-private-key"), gnuHalves(changed))
        assertEquals("hello 5", opens("enc5.asc", changed, "new pass"))
        try {
            opens("enc5.asc", changed, pass)
            fail("the old passphrase still opens it")
        } catch (_: PGPCryptoError.InvalidPassphrase) {}
        val bare = svc.changePassphrase(changed, "new pass", "")
        assertEquals(listOf("private-key", "private-key"), gnuHalves(bare))
        assertEquals("hello 5", opens("enc5.asc", bare, null))
    }

    @Test fun `an export goes back as gpg wrote it`() {
        for (f in listOf("layout.sec.gpg", "ed.sec.gpg", "layout.ssb.gpg", "ed.m3.gpg", "rsa.m3.gpg", "ecc.m3.gpg")) {
            val out = dearmor(svc.exportArmoredPrivateKey(imported(f)))
            val a = CertificateBindings.packets(file(f)).filter { it.tag == 5 || it.tag == 7 }
            val b = CertificateBindings.packets(out).filter { it.tag == 5 || it.tag == 7 }
            assertEquals(f, a.size, b.size)
            for (i in a.indices) assertArrayEquals("$f packet $i", a[i].body, b[i].body)
        }
    }

    // ── a v5 primary that is offline or on a card ─────────────────────

    @Test fun `a v5 key with its primary offline imports and decrypts`() {
        val r = svc.importArmoredKey(armor(file("layout.ssb.gpg")))
        assertEquals(OfflineStub.Kind.OFFLINE, r.primaryStub)
        assertEquals("hello 5", opens("enc5.asc", r.secretKeyRing!!, pass))
        assertTrue(svc.isPassphraseProtected(r.secretKeyRing!!))
        try {
            OfflineStub.requireSecret(r.secretKeyRing!!.secretKey)
            fail("the primary's secret is not here")
        } catch (_: OfflinePrimaryException) {}
    }

    /** The primary's packet of layout.ssb with [secret] in place of its stub. */
    private fun withPrimarySecret(secret: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        CertificateBindings.packets(file("layout.ssb.gpg")).forEachIndexed { i, p ->
            val body = if (i == 0) CertificateBindings.publicPart(p.tag, p.body)!! + secret else p.body
            out.write(CertificateBindings.frame(p.tag, body))
        }
        return out.toByteArray()
    }

    private fun hex(s: String) = org.bouncycastle.util.encoders.Hex.decode(s)

    @Test fun `a v5 stub without the count, with S2K usage 254, and for a card are read`() {
        val serial = "d2760001240103040006123456780000"
        for ((secret, kind) in listOf(
            hex("ff07006500474e5501") to OfflineStub.Kind.OFFLINE,
            hex("fe07006500474e550100000000") to OfflineStub.Kind.OFFLINE,
            hex("ff07006500474e55020000001110$serial") to OfflineStub.Kind.CARD,
            hex("fe07006500474e55020000001110$serial") to OfflineStub.Kind.CARD
        )) {
            val r = svc.importArmoredKey(armor(withPrimarySecret(secret)))
            assertEquals(kind, r.primaryStub)
            val stored = PGPSecretKeyRing(r.secretKeyRing!!.encoded, JcaKeyFingerprintCalculator())
            assertEquals("hello 5", opens("enc5.asc", stored, pass))
            val back = CertificateBindings.packets(dearmor(svc.exportArmoredPrivateKey(stored))).first().body
            val written = back.copyOfRange(CertificateBindings.publicPart(5, back)!!.size, back.size)
            // gpg's own layout, the count included; an offline stub with usage 254 comes back with 255.
            assertArrayEquals(
                if (kind == OfflineStub.Kind.OFFLINE) hex("ff07006500474e550100000000") else secret, written
            )
        }
    }

    // ── mode1003 ──────────────────────────────────────────────────────

    @Test fun `every kind of key in gpg's own form unlocks with its passphrase and no other`() {
        for (f in listOf("layout.m3.gpg", "ed.m3.gpg", "rsa.m3.gpg", "ecc.m3.gpg")) {
            val ring = imported(f)
            val agent = keys(ring).filter { GnuAgentSecret.isAgentKey(it) }
            assertTrue(f, agent.isNotEmpty())
            for (k in agent) {
                assertNotNull("$f ${k.publicKey.algorithm}", SecretKeyUnlock.extract(k, pass.toCharArray()))
                for (bad in listOf("wrong", "")) {
                    try {
                        SecretKeyUnlock.extract(k, bad.toCharArray())
                        fail("$f opened with \"$bad\"")
                    } catch (_: org.bouncycastle.openpgp.PGPException) {}
                }
            }
            assertTrue("$f is protected", SecretKeyCheck.isFullyPassphraseProtected(ring))
            assertTrue(SecretKeyCheck.exportNeedsPassphrase(ring.encoded))
            assertTrue(SecretKeyCheck.passphraseUnlocks(ring.encoded, pass.toCharArray()))
            assertFalse(SecretKeyCheck.passphraseUnlocks(ring.encoded, "wrong".toCharArray()))
        }
    }

    @Test fun `a key in gpg's own form proves it belongs to the stored certificate`() {
        for (f in listOf("layout.m3.gpg", "ed.m3.gpg", "rsa.m3.gpg", "ecc.m3.gpg")) {
            val ring = imported(f)
            val public = PGPPublicKeyRing(ring.publicKeys.asSequence().toList()).encoded
            assertEquals(f, SecretKeyCheck.SecretMatch.OK, SecretKeyCheck.checkSecretForPublic(ring.encoded, public, pass.toCharArray()))
            assertEquals(f, SecretKeyCheck.SecretMatch.WRONG_PASSPHRASE, SecretKeyCheck.checkSecretForPublic(ring.encoded, public, "no".toCharArray()))
        }
    }

    @Test fun `a key in gpg's own form decrypts and signs`() {
        assertEquals("hi rsa", opens("rsa.asc", imported("rsa.m3.gpg"), pass))
        assertEquals("ecdh p521", opens("ecc521.asc", imported("ecc.m3.gpg"), pass))
        assertEquals("hi ed", opens("ed.asc", imported("ed.m3.gpg"), pass))
        for (f in listOf("layout.m3.gpg", "ed.m3.gpg", "rsa.m3.gpg", "ecc.m3.gpg")) {
            val ring = imported(f)
            val data = "signed by $f".toByteArray()
            val sig = svc.sign(data, ring, pass, detached = true)
            val public = PGPPublicKeyRing(ring.publicKeys.asSequence().toList())
            assertTrue(f, verifies(sig, data, listOf(public)))
        }
    }

    @Test fun `an unprotected one becomes an ordinary key at import`() {
        val ring = imported("plain.m3.gpg")
        assertTrue(keys(ring).none { GnuAgentSecret.isAgentKey(it) })
        assertEquals(0, ring.secretKey.s2KUsage.toInt())
        assertFalse(svc.isPassphraseProtected(ring))
        assertEquals("hi plain", opens("plain.asc", ring, null))
        val data = "x".toByteArray()
        val public = PGPPublicKeyRing(ring.publicKeys.asSequence().toList())
        assertTrue(verifies(svc.sign(data, ring, "", detached = true), data, listOf(public)))
        // And it can be given a passphrase like any other.
        val locked = svc.changePassphrase(ring, "", "set")
        assertEquals("hi plain", opens("plain.asc", locked, "set"))
    }

    @Test fun `a passphrase change makes ordinary OpenPGP keys of them`() {
        for ((f, m, want) in listOf(
            Triple("rsa.m3.gpg", "rsa.asc", "hi rsa"), Triple("ecc.m3.gpg", "ecc521.asc", "ecdh p521"),
            Triple("ed.m3.gpg", "ed.asc", "hi ed"), Triple("layout.m3.gpg", "enc5.asc", "hello 5")
        )) {
            val changed = svc.changePassphrase(imported(f), pass, "new pass")
            assertTrue(f, keys(changed).none { GnuAgentSecret.isAgentKey(it) })
            assertEquals(want, opens(m, changed, "new pass"))
            for (k in keys(changed).filter { !GnuCompositeSecret.isGnuKey(it) }) {
                assertEquals(254, k.s2KUsage.toInt() and 0xFF)
                assertNotNull(SecretKeyUnlock.extract(k, "new pass".toCharArray()))
            }
            val bare = svc.changePassphrase(imported(f), pass, "")
            assertEquals(want, opens(m, bare, null))
        }
    }

    @Test fun `edits that need the primary take a key in gpg's own form`() {
        val ring = imported("rsa.m3.gpg")
        val added = ClassicalSubkeyGen.addSubkey(ring, ClassicalSubkeyGen.ClassicalSubkeyType.ED25519_SIGN, pass)
        assertEquals(3, keys(added).size)
        for (k in keys(added)) assertNotNull(SecretKeyUnlock.extract(k, pass.toCharArray()))
    }

    @Test fun `a secret that is not the packet's is not taken`() {
        val packets = CertificateBindings.packets(file("plain.m3.gpg"))
        val body = packets.first().body.clone()
        body[20] = (body[20].toInt() xor 1).toByte() // the public point, not the copy in the S-expression
        assertNull(GnuAgentSecret.toStored(body))
    }

    @Test fun `a protection this app does not read is refused at import`() {
        val raw = file("rsa.m3.gpg")
        val from = "openpgp-s2k3-ocb-aes".toByteArray()
        val at = (0..raw.size - from.size).first { i -> from.indices.all { raw[i + it] == from[it] } }
        "openpgp-s2k3-xyz-aes".toByteArray().copyInto(raw, at)
        try {
            svc.importArmoredKey(armor(raw))
            fail("imported")
        } catch (e: PGPCryptoError.ImportFailed) {
            assertTrue(e.message, e.message!!.contains("unsupported gpg-agent protection"))
        }
    }

    // ── the export in #152, and ML-KEM-1024 with P-521 and brainpoolP512r1 ──

    @Test fun `primary and subkeys exported one by one and joined make the whole key`() {
        val ring = joined()
        assertEquals(7, keys(ring).size)
        for ((m, want) in kems) assertEquals(want, opens(m, ring, pass))
        for (k in keys(ring).filter { GnuAgentSecret.isAgentKey(it) }) {
            assertNotNull(SecretKeyUnlock.extract(k, pass.toCharArray()))
        }
        for ((m, want) in kems) assertEquals(want, opens(m, svc.changePassphrase(ring, pass, "new pass"), "new pass"))
    }

    @Test fun `the new curves are named, and encrypting to them opens again`() {
        val public = PGPPublicKeyRing(
            CertificateBindings.sanitized(file("layout.pub.gpg")), JcaKeyFingerprintCalculator()
        )
        val kem = public.publicKeys.asSequence().filter { it.algorithm == 8 }.toList()
        assertEquals(
            listOf(CompositeSuite.LIBREPGP_1024, CompositeSuite.LIBREPGP_1024_P521, CompositeSuite.LIBREPGP_1024_BP512),
            kem.map { CompositeLibrePGPKeyMaterial.suiteOf(it.encoded) }
        )
        assertEquals(
            listOf(KeyAlgorithm.MLKEM1024_X448_LIBREPGP, KeyAlgorithm.MLKEM1024_P521_LIBREPGP, KeyAlgorithm.MLKEM1024_BP512_LIBREPGP),
            kem.map { svc.detectAlgorithm(it) }
        )
        assertEquals(kem.map { it.keyID }, svc.encryptionKeyOptions(public).map { it.keyId })
        val fp = svc.fingerprintHex(public.publicKey)
        val ring = joined()
        val data = "to each of them".toByteArray()
        for (k in kem) {
            val enc = svc.encrypt(data, listOf(public), recipientSubkeyChoices = mapOf(fp to k.keyID))
            assertArrayEquals(data, svc.decrypt(enc, listOf(ring), pass).data)
            val session = CertificateBindings.packets(dearmor(String(enc))).first { it.tag == 1 }.body
            assertEquals(
                "the message went to the subkey picked",
                String.format("%016X", k.keyID), org.bouncycastle.util.encoders.Hex.toHexString(session, 1, 8).uppercase()
            )
        }
    }

    @Test fun `gpg's signatures by the v5 and v4 keys verify`() {
        val public = PGPPublicKeyRing(
            CertificateBindings.sanitized(file("layout.pub.gpg")), JcaKeyFingerprintCalculator()
        )
        for (i in 1..3) assertTrue("$i", verifies(file("sig$i.asc"), file("signed$i.txt"), listOf(public)))
    }
}
