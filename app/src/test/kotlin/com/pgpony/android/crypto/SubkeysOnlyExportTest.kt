// SubkeysOnlyExportTest.kt
// PGPony Android 4.8.5 (item 3): Export with only the subkeys' secrets.

package com.pgpony.android.crypto

import com.pgpony.android.crypto.pqc.CompositeKeyFacade
import com.pgpony.android.crypto.pqc.CompositeKeyGen
import com.pgpony.android.crypto.pqc.V4Algo35Recipient
import org.bouncycastle.bcpg.S2K
import org.bouncycastle.bcpg.SecretKeyPacket
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags
import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.PGPSecretKeyRing
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SubkeysOnlyExportTest {

    private val svc = PGPCryptoService.shared

    private fun resource(name: String): ByteArray =
        requireNotNull(javaClass.classLoader!!.getResourceAsStream("stub/$name")) { name }.readBytes()

    private fun binary(data: ByteArray): ByteArray =
        if (data.isNotEmpty() && data[0] == '-'.code.toByte()) {
            org.bouncycastle.bcpg.ArmoredInputStream(data.inputStream()).readBytes()
        } else data

    private fun generated(algorithm: KeyAlgorithm, passphrase: String? = null): PGPSecretKeyRing =
        svc.importKeyData(svc.generateKeyPair("Sub", "sub@example.test", algorithm, passphrase).privateKeyData).secretKeyRing!!

    private fun parse(bytes: ByteArray) = PGPSecretKeyRing(bytes, BcKeyFingerprintCalculator())

    private fun publicRing(ring: PGPSecretKeyRing) = PGPPublicKeyRing(ring.publicKeys.asSequence().toList())

    /** The octets after the public part of the first key packet in [raw]. */
    private fun primarySecretTail(raw: ByteArray): ByteArray {
        val body = CertificateBindings.packets(raw).first().body
        val pub = CertificateBindings.publicPart(5, body)!!
        return body.copyOfRange(pub.size, body.size)
    }

    private fun assertOnlyPrimaryChanged(before: ByteArray, after: ByteArray) {
        val a = CertificateBindings.packets(before)
        val b = CertificateBindings.packets(after)
        assertEquals(a.size, b.size)
        assertEquals(5, b[0].tag)
        assertArrayEquals(CertificateBindings.publicPart(5, a[0].body), CertificateBindings.publicPart(5, b[0].body))
        for (i in 1 until a.size) {
            assertEquals(a[i].tag, b[i].tag)
            assertArrayEquals("packet $i", a[i].body, b[i].body)
        }
    }

    private fun roundTrip(ring: PGPSecretKeyRing, passphrase: String?) {
        val stubbed = parse(SubkeysOnlyExport.stubPrimary(ring.encoded)!!)
        val pt = "to the subkey".toByteArray()
        val armored = String(svc.encrypt(data = pt, recipientPublicKeys = listOf(publicRing(stubbed)), armor = true), Charsets.UTF_8)
        assertArrayEquals(pt, svc.decryptArmored(armored, listOf(stubbed), passphrase).data)
    }

    @Test
    fun `a v4 primary gets the stub gpg writes`() {
        val ring = generated(KeyAlgorithm.ED25519_CV25519)
        val out = SubkeysOnlyExport.stubPrimary(ring.encoded)!!
        assertOnlyPrimaryChanged(ring.encoded, out)
        val tail = primarySecretTail(out)
        assertArrayEquals(primarySecretTail(binary(resource("ed-c-stub.pgp"))), tail)
        assertArrayEquals(primarySecretTail(binary(resource("rsa-c-stub.pgp"))), tail)

        val back = parse(out)
        assertEquals(OfflineStub.Kind.OFFLINE, OfflineStub.primaryKind(back))
        assertTrue(back.secretKeys.asSequence().drop(1).none { OfflineStub.isStub(it) })
        roundTrip(ring, null)
    }

    @Test
    fun `a v6 primary gets usage 254 and reads back as an offline primary`() {
        val ring = generated(KeyAlgorithm.V6_ED25519)
        val out = SubkeysOnlyExport.stubPrimary(ring.encoded)!!
        assertOnlyPrimaryChanged(ring.encoded, out)

        val pub = ring.secretKey.publicKey
        val bcStub = SecretKeyPacket(
            pub.publicKeyPacket, SymmetricKeyAlgorithmTags.NULL, SecretKeyPacket.USAGE_SHA1,
            S2K.gnuDummyS2K(S2K.GNUDummyParams.noPrivateKey()), null, ByteArray(0)
        ).encodedContents
        assertArrayEquals(bcStub, CertificateBindings.packets(out).first().body)

        val back = parse(out)
        assertEquals(OfflineStub.Kind.OFFLINE, OfflineStub.primaryKind(back))
        assertTrue(back.secretKeys.asSequence().drop(1).none { OfflineStub.isStub(it) })
        roundTrip(ring, null)
    }

    @Test
    fun `RSA keys work too`() {
        val ring = generated(KeyAlgorithm.RSA_2048)
        assertEquals(OfflineStub.Kind.OFFLINE, OfflineStub.primaryKind(parse(SubkeysOnlyExport.stubPrimary(ring.encoded)!!)))
        roundTrip(ring, null)
    }

    @Test
    fun `protected subkeys keep their passphrase`() {
        val ring = generated(KeyAlgorithm.ED25519_CV25519, "correct horse")
        val back = parse(SubkeysOnlyExport.stubPrimary(ring.encoded)!!)
        assertEquals(OfflineStub.Kind.OFFLINE, OfflineStub.primaryKind(back))
        back.secretKeys.asSequence().drop(1).forEach { assertNotEquals(0, it.s2KUsage) }
        roundTrip(ring, "correct horse")
    }

    @Test
    fun `a v4 key with an ML-KEM-768 subkey keeps that subkey's secret`() {
        val base = generated(KeyAlgorithm.ED25519_CV25519)
        val rings = CompositeKeyGen.addV4Algo35SubkeyRings(base)
        val out = SubkeysOnlyExport.stubPrimary(rings.secretRaw)!!
        assertOnlyPrimaryChanged(rings.secretRaw, out)
        assertEquals(false, SubkeysOnlyExport.holdsSecret(CertificateBindings.packets(out).first().body))

        val subBody = CompositeKeyFacade.v4Algo35SubkeyBody(rings.publicRaw)!!
        val recipient = V4Algo35Recipient(
            CompositeKeyFacade.v4Algo35PublicMaterial(subBody),
            CompositeKeyFacade.v4Algo35SubkeyFingerprint(subBody)
        )
        val pt = "to the ML-KEM-768 subkey".toByteArray()
        val armored = String(
            svc.encrypt(data = pt, recipientPublicKeys = emptyList(), armor = true, v4Algo35Recipients = listOf(recipient)),
            Charsets.UTF_8
        )
        val stubbedBase = parse(CompositeKeyFacade.v4Algo35BaseBytes(out)!!)
        assertEquals(OfflineStub.Kind.OFFLINE, OfflineStub.primaryKind(stubbedBase))
        assertArrayEquals(pt, svc.decryptArmored(armored, listOf(stubbedBase), null, compositePrimaryRings = listOf(out)).data)
    }

    @Test
    fun `what is not offered`() {
        // Already without its primary secret (gpg's own export) or on a card.
        assertFalse(SubkeysOnlyExport.canExport(binary(resource("ed-c-stub.pgp"))))
        assertFalse(SubkeysOnlyExport.canExport(binary(resource("ed-c-cardstub.pgp"))))
        // A certificate, and a key pair with no subkey.
        val ring = generated(KeyAlgorithm.ED25519_CV25519)
        assertFalse(SubkeysOnlyExport.canExport(publicRing(ring).encoded))
        val primaryOnly = ring.secretKeys.asSequence().drop(1).fold(ring) { r, k -> PGPSecretKeyRing.removeSecretKey(r, k) }
        assertEquals(1, primaryOnly.secretKeys.asSequence().count())
        assertFalse(SubkeysOnlyExport.canExport(primaryOnly.encoded))
        assertNull(SubkeysOnlyExport.stubPrimary(primaryOnly.encoded))
        // A composite ML-DSA primary.
        val mldsa = com.pgpony.android.crypto.pqc.CompositePrimaryKeyGen.assemble(
            "M <m@example.test>", com.pgpony.android.crypto.pqc.CompositeSignSuite.MLDSA65_ED25519
        )
        assertTrue(CertificateBindings.packets(mldsa).any { it.tag == 7 })
        assertFalse(SubkeysOnlyExport.canExport(mldsa))
        // Malformed input.
        assertFalse(SubkeysOnlyExport.canExport(ring.encoded.copyOf(ring.encoded.size - 3)))
    }
}
