// GnuCompositeSecretTest.kt
// PGPony Android, 4.8.3: a LibrePGP composite secret subkey as GnuPG 2.5
// exports it (GNU S2K mode 1003, gpg-agent's S-expression) imports with every
// subkey, decrypts, changes its passphrase, and goes back out as gpg wrote it.
//
// Before 4.8.3 Bouncy Castle dropped that subkey and every packet after it
// without an error, so a secret key exported from gpg imported as its primary
// alone. The keys here are generated in the test and written in gpg's layout
// by LibrePGPGnuSecretExport, whose output gpg 2.5.21 imports; the seed test
// adds the (seed ...) element gpg 2.5.24 writes.

package com.pgpony.android.crypto.pqc

import com.pgpony.android.crypto.KeyAlgorithm
import com.pgpony.android.crypto.PGPCryptoError
import com.pgpony.android.crypto.PGPCryptoService
import org.bouncycastle.bcpg.ArmoredInputStream
import org.bouncycastle.bcpg.ArmoredOutputStream
import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.PGPSecretKeyRing
import org.bouncycastle.openpgp.PGPUtil
import org.bouncycastle.openpgp.operator.jcajce.JcaKeyFingerprintCalculator
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream

class GnuCompositeSecretTest {

    private val svc = PGPCryptoService.shared
    private val plain = "a message for a key that came from gpg".toByteArray()

    private fun secRing(bytes: ByteArray) = PGPSecretKeyRing(
        PGPUtil.getDecoderStream(ByteArrayInputStream(bytes)), JcaKeyFingerprintCalculator()
    )

    private fun pubRing(bytes: ByteArray) = PGPPublicKeyRing(
        PGPUtil.getDecoderStream(ByteArrayInputStream(bytes)), JcaKeyFingerprintCalculator()
    )

    private fun dearmor(s: String): ByteArray =
        ArmoredInputStream(ByteArrayInputStream(s.toByteArray())).use { it.readBytes() }

    private fun armor(bytes: ByteArray): String {
        val out = ByteArrayOutputStream()
        ArmoredOutputStream(out).use { it.write(bytes) }
        return out.toString(Charsets.UTF_8.name())
    }

    private class GpgKey(val armored: String, val pub: PGPPublicKeyRing, val native: PGPSecretKeyRing)

    /** A key generated here and written the way gpg exports a composite secret. */
    private fun gpgExport(algo: KeyAlgorithm, passphrase: String?): GpgKey {
        val gen = svc.generateKeyPair("Gnu Secret", "gnu@test.local", algo, passphrase)
        val native = secRing(gen.privateKeyData)
        return GpgKey(svc.exportArmoredPrivateKeyGpgCompat(native, passphrase, passphrase), pubRing(gen.publicKeyData), native)
    }

    private fun imported(armored: String): PGPSecretKeyRing {
        val r = svc.importArmoredKey(armored)
        assertTrue("imports as a key pair", r.hasPrivateKey)
        return r.secretKeyRing!!
    }

    private fun count(ring: PGPSecretKeyRing) = ring.secretKeys.asSequence().count()

    private fun decrypts(key: GpgKey, ring: PGPSecretKeyRing, passphrase: String?) {
        val enc = svc.encrypt(plain, listOf(key.pub))
        assertArrayEquals(plain, svc.decrypt(enc, listOf(ring), passphrase).data)
    }

    // ── packets, for comparing two encodings body by body ─────────────

    private class Pkt(val tag: Int, val body: ByteArray)

    private fun packets(raw: ByteArray): List<Pkt> {
        val res = ArrayList<Pkt>()
        var i = 0
        while (i < raw.size) {
            val c = raw[i++].toInt() and 0xFF
            val tag: Int
            val len: Int
            if (c and 0x40 != 0) {
                tag = c and 0x3F
                val l0 = raw[i++].toInt() and 0xFF
                len = when {
                    l0 < 192 -> l0
                    l0 < 224 -> ((l0 - 192) shl 8) + (raw[i++].toInt() and 0xFF) + 192
                    else -> u32(raw, i).also { i += 4 }
                }
            } else {
                tag = (c shr 2) and 0x0F
                len = when (c and 3) {
                    0 -> raw[i++].toInt() and 0xFF
                    1 -> (((raw[i].toInt() and 0xFF) shl 8) or (raw[i + 1].toInt() and 0xFF)).also { i += 2 }
                    else -> u32(raw, i).also { i += 4 }
                }
            }
            res.add(Pkt(tag, raw.copyOfRange(i, i + len)))
            i += len
        }
        return res
    }

    private fun join(pkts: List<Pkt>): ByteArray {
        val o = ByteArrayOutputStream()
        for (p in pkts) {
            o.write(0xC0 or p.tag)
            o.write(0xFF)
            o.write(byteArrayOf((p.body.size ushr 24).toByte(), (p.body.size ushr 16).toByte(), (p.body.size ushr 8).toByte(), p.body.size.toByte()))
            o.write(p.body)
        }
        return o.toByteArray()
    }

    private fun u32(b: ByteArray, o: Int): Int =
        ((b[o].toInt() and 0xFF) shl 24) or ((b[o + 1].toInt() and 0xFF) shl 16) or
            ((b[o + 2].toInt() and 0xFF) shl 8) or (b[o + 3].toInt() and 0xFF)

    private fun shape(raw: ByteArray): List<String> =
        packets(raw).map { p -> "${p.tag}:" + p.body.joinToString("") { "%02x".format(it) } }

    // ── import and decrypt ────────────────────────────────────────────

    @Test
    fun `a protected gpg export imports with its composite subkey and decrypts`() {
        val key = gpgExport(KeyAlgorithm.MLKEM1024_X448_LIBREPGP, "pw")
        val ring = imported(key.armored)
        assertEquals("every secret key is kept", count(key.native), count(ring))
        assertTrue("the composite subkey holds gpg's S-expression",
            ring.secretKeys.asSequence().any { GnuCompositeSecret.isGnuKey(it) })
        decrypts(key, ring, "pw")
    }

    @Test
    fun `a wrong passphrase and a missing one both ask again`() {
        val key = gpgExport(KeyAlgorithm.MLKEM1024_X448_LIBREPGP, "pw")
        val ring = imported(key.armored)
        val enc = svc.encrypt(plain, listOf(key.pub))
        try {
            svc.decrypt(enc, listOf(ring), "not-it")
            fail("a wrong passphrase decrypted")
        } catch (e: PGPCryptoError.InvalidPassphrase) {
        }
        try {
            svc.decrypt(enc, listOf(ring), null)
            fail("a locked key decrypted without a passphrase")
        } catch (e: PGPCryptoError.PassphraseRequired) {
        }
    }

    @Test
    fun `an unprotected gpg export imports and decrypts`() {
        val key = gpgExport(KeyAlgorithm.MLKEM1024_X448_LIBREPGP, null)
        val ring = imported(key.armored)
        assertEquals(count(key.native), count(ring))
        decrypts(key, ring, null)
    }

    @Test
    fun `ML-KEM-768 with X25519 imports and decrypts`() {
        val key = gpgExport(KeyAlgorithm.MLKEM768_X25519_LIBREPGP, "pw")
        val ring = imported(key.armored)
        assertEquals(count(key.native), count(ring))
        decrypts(key, ring, "pw")
    }

    @Test
    fun `the seed gpg 2_5_24 writes is used when it is there`() {
        val key = gpgExport(KeyAlgorithm.MLKEM1024_X448_LIBREPGP, null)
        val nativeComposite = key.native.secretKeys.asSequence().first { it.publicKey.algorithm == 8 }
        val seed = CompositeLibrePGPKeyMaterial.extractFromPacket(nativeComposite.encoded, null).kyberSeed
        assertEquals(64, seed.size)

        // Add (seed <64>) to the kyber list and spoil the expanded key, so only the seed can decrypt.
        val pkts = packets(dearmor(key.armored)).map { p ->
            if (p.tag != 7 || (p.body[5].toInt() and 0xFF) != 8) return@map p
            val secStart = 10 + u32(p.body, 6)
            val sexp = p.body.copyOfRange(secStart + 13, p.body.size)
            val marker = "(1:s3168:".toByteArray()
            val at = (0..sexp.size - marker.size).first { i -> marker.indices.all { sexp[i + it] == marker[it] } }
            for (k in 0 until 64) sexp[at + marker.size + k] = (sexp[at + marker.size + k].toInt() xor 0x5A).toByte()
            val withSeed = ByteArrayOutputStream().apply {
                write(sexp, 0, sexp.size - 3)
                write("(4:seed64:".toByteArray()); write(seed); write(')'.code)
                write(")))".toByteArray())
            }.toByteArray()
            val body = ByteArrayOutputStream().apply {
                write(p.body, 0, secStart + 9)
                write(byteArrayOf((withSeed.size ushr 24).toByte(), (withSeed.size ushr 16).toByte(), (withSeed.size ushr 8).toByte(), withSeed.size.toByte()))
                write(withSeed)
            }.toByteArray()
            Pkt(p.tag, body)
        }
        val ring = imported(armor(join(pkts)))
        assertEquals(count(key.native), count(ring))
        decrypts(key, ring, null)
    }

    // ── what is stored, and what goes back out ────────────────────────

    @Test
    fun `the stored key loads again and goes back to gpg as it came`() {
        val key = gpgExport(KeyAlgorithm.MLKEM1024_X448_LIBREPGP, "pw")
        val wire = dearmor(key.armored)
        val ring = imported(key.armored)

        val stored = ring.encoded
        assertFalse("stored in the layout Bouncy Castle parses", shape(stored) == shape(wire))
        val reloaded = svc.importKeyData(stored).secretKeyRing!!
        assertEquals(count(ring), count(reloaded))
        decrypts(key, reloaded, "pw")

        assertEquals("plain export", shape(wire), shape(dearmor(svc.exportArmoredPrivateKey(ring))))
        assertEquals("export for gpg", shape(wire), shape(dearmor(svc.exportArmoredPrivateKeyGpgCompat(ring, "pw", "pw"))))
    }

    @Test
    fun `a file split into its keys keeps the composite subkey`() {
        val key = gpgExport(KeyAlgorithm.MLKEM1024_X448_LIBREPGP, "pw")
        val rings = svc.explodeToArmoredKeys(key.armored.toByteArray())
        assertEquals(1, rings.size)
        val ring = imported(rings[0])
        assertEquals(count(key.native), count(ring))
        decrypts(key, ring, "pw")
    }

    // ── passphrases ───────────────────────────────────────────────────

    @Test
    fun `changing the passphrase moves the gpg subkey too`() {
        val key = gpgExport(KeyAlgorithm.MLKEM1024_X448_LIBREPGP, "pw")
        val changed = svc.changePassphrase(imported(key.armored), "pw", "new-pw")
        assertEquals(count(key.native), count(changed))
        decrypts(key, changed, "new-pw")
        val enc = svc.encrypt(plain, listOf(key.pub))
        try {
            svc.decrypt(enc, listOf(changed), "pw")
            fail("the old passphrase still decrypts")
        } catch (e: Exception) {
        }
    }

    @Test
    fun `removing and adding a passphrase`() {
        val key = gpgExport(KeyAlgorithm.MLKEM1024_X448_LIBREPGP, "pw")
        val stripped = svc.changePassphrase(imported(key.armored), "pw", "")
        decrypts(key, stripped, null)
        assertFalse(String(stripped.encoded, Charsets.ISO_8859_1).contains("protected-private-key"))

        val added = svc.changePassphrase(stripped, "", "again")
        decrypts(key, added, "again")
        assertTrue(String(added.encoded, Charsets.ISO_8859_1).contains("protected-private-key"))
    }

    @Test
    fun `exporting an unprotected key under a passphrase protects the gpg subkey`() {
        val key = gpgExport(KeyAlgorithm.MLKEM1024_X448_LIBREPGP, null)
        val out = svc.exportArmoredPrivateKeyWithPassphrase(imported(key.armored), "export-pw")
        val text = String(dearmor(out), Charsets.ISO_8859_1)
        assertTrue(text.contains("protected-private-key"))
        assertFalse("no ECC secret in the clear", text.contains("(1:d56:"))
        decrypts(key, imported(out), "export-pw")
    }

    // 4.8.4: Key Details showed the imported subkey as "Secret offline (gpg
    // stub)", because every GNU S2K was read as a stub. Its secret is here.
    @Test
    fun `the gpg subkey reads as a secret on the device, not as an offline stub`() {
        for (pass in listOf("pw", null)) {
            val ring = imported(gpgExport(KeyAlgorithm.MLKEM1024_X448_LIBREPGP, pass).armored)
            val sub = packets(ring.encoded).first { it.tag == 7 && (it.body[5].toInt() and 0xFF) == 8 }
            assertEquals(
                com.pgpony.android.crypto.SubkeyAdmission.SecretLocation.ON_DEVICE,
                com.pgpony.android.crypto.SubkeyAdmission.packetLocation(sub.tag, sub.body)
            )
            assertEquals(
                if (pass != null) com.pgpony.android.crypto.SecretKeyCheck.Protection.PROTECTED
                else com.pgpony.android.crypto.SecretKeyCheck.Protection.UNPROTECTED,
                com.pgpony.android.crypto.SecretKeyCheck.protectionOf(sub.tag, sub.body)
            )
        }
    }

    // ── 4.8.5 RC3 (#140): the Curve25519 secret of ky768_cv25519 ──────

    /** The gpg S-expression of every algo 8 secret subkey in [raw], rewritten by [transform]. */
    private fun rewriteSexp(raw: ByteArray, transform: (ByteArray) -> ByteArray): ByteArray =
        join(packets(raw).map { p ->
            if (p.tag != 7 || (p.body[5].toInt() and 0xFF) != 8) return@map p
            val secStart = 10 + u32(p.body, 6)
            val sexp = transform(p.body.copyOfRange(secStart + 13, p.body.size))
            val body = ByteArrayOutputStream().apply {
                write(p.body, 0, secStart + 9)
                write(byteArrayOf((sexp.size ushr 24).toByte(), (sexp.size ushr 16).toByte(), (sexp.size ushr 8).toByte(), sexp.size.toByte()))
                write(sexp)
            }.toByteArray()
            Pkt(p.tag, body)
        })

    private fun indexOf(hay: ByteArray, needle: ByteArray): Int =
        (0..hay.size - needle.size).firstOrNull { i -> needle.indices.all { hay[i + it] == needle[it] } } ?: -1

    private val flagsAtom = "(5:flags9:djb-tweak)".toByteArray()
    private val dMarker = "(1:d32:".toByteArray()

    @Test
    fun `a ky768 export writes the X25519 secret as gpg does, flagged and big-endian`() {
        val key = gpgExport(KeyAlgorithm.MLKEM768_X25519_LIBREPGP, null)
        val nativeComposite = key.native.secretKeys.asSequence().first { it.publicKey.algorithm == 8 }
        val native = CompositeLibrePGPKeyMaterial.extractFromPacket(nativeComposite.encoded, null).x25519Secret
        val sub = packets(dearmor(key.armored)).first { it.tag == 7 && (it.body[5].toInt() and 0xFF) == 8 }
        val sexp = sub.body.copyOfRange(10 + u32(sub.body, 6) + 13, sub.body.size)
        assertTrue("flags djb-tweak", indexOf(sexp, flagsAtom) >= 0)
        val at = indexOf(sexp, dMarker)
        assertTrue("an unprotected d", at >= 0)
        assertArrayEquals(native.reversedArray(), sexp.copyOfRange(at + dMarker.size, at + dMarker.size + 32))

        // And it comes back in, and decrypts.
        val ring = imported(key.armored)
        decrypts(key, ring, null)
    }

    @Test
    fun `a ky768 secret as gpg exports it decrypts`() {
        // The protected form: the flag is part of the OCB associated data.
        val key = gpgExport(KeyAlgorithm.MLKEM768_X25519_LIBREPGP, "pw")
        assertTrue(dearmor(key.armored).let { indexOf(it, flagsAtom) >= 0 })
        decrypts(key, imported(key.armored), "pw")
    }

    @Test
    fun `a ky768 export from before RC3 still imports and decrypts`() {
        // No flag and the native scalar, as LibrePGPGnuSecretExport wrote it
        // until 4.8.5 RC3.
        val key = gpgExport(KeyAlgorithm.MLKEM768_X25519_LIBREPGP, null)
        val old = rewriteSexp(dearmor(key.armored)) { sexp ->
            val f = indexOf(sexp, flagsAtom)
            val without = sexp.copyOfRange(0, f) + sexp.copyOfRange(f + flagsAtom.size, sexp.size)
            val at = indexOf(without, dMarker) + dMarker.size
            without.copyOfRange(0, at) + without.copyOfRange(at, at + 32).reversedArray() +
                without.copyOfRange(at + 32, without.size)
        }
        decrypts(key, imported(armor(old)), null)
    }

    @Test
    fun `an X448 export carries no djb-tweak flag`() {
        val key = gpgExport(KeyAlgorithm.MLKEM1024_X448_LIBREPGP, null)
        assertTrue(indexOf(dearmor(key.armored), flagsAtom) < 0)
    }
}
