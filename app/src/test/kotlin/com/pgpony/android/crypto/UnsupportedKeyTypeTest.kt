// UnsupportedKeyTypeTest.kt
// PGPony Android, 4.8.6 RC4 (#142)
//
// The import screen names an SLH-DSA key instead of "Couldn't parse key". No real SLH-DSA key is on hand, so the
// SLH-DSA cases are hand-built primary key packets with the right header and placeholder key material.

package com.pgpony.android.crypto

import java.util.Base64
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class UnsupportedKeyTypeTest {

    private fun armored(tag: Int, version: Int, algorithm: Int): String {
        val material = ByteArray(32)
        val body = byteArrayOf(version.toByte(), 0x67, 0x00, 0x00, 0x00, algorithm.toByte()) +
            (if (version == 6) byteArrayOf(0, 0, 0, material.size.toByte()) else ByteArray(0)) + material
        val packet = byteArrayOf((0xC0 or tag).toByte(), body.size.toByte()) + body
        return "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n" +
            Base64.getEncoder().encodeToString(packet) + "\n-----END PGP PUBLIC KEY BLOCK-----\n"
    }

    private fun pqc(name: String) = String(javaClass.getResourceAsStream("/pqc/$name")!!.readBytes())

    @Test
    fun slhDsaPublicPrimaryIsNamed() {
        (32..34).forEach { assertTrue("algorithm $it", UnsupportedKeyType.isSlhDsa(armored(6, 6, it))) }
    }

    @Test
    fun slhDsaSecretPrimaryIsNamed() {
        assertTrue(UnsupportedKeyType.isSlhDsa(armored(5, 6, 34)))
    }

    @Test
    fun otherAlgorithmsAreNot() {
        assertFalse(UnsupportedKeyType.isSlhDsa(armored(6, 6, 27)))
        assertFalse(UnsupportedKeyType.isSlhDsa(armored(6, 4, 22)))
        assertFalse(UnsupportedKeyType.isSlhDsa(armored(6, 6, 30)))
        assertFalse(UnsupportedKeyType.isSlhDsa(pqc("rfc9980-a3-mldsa65-ed25519-cert.asc")))
    }

    @Test
    fun brokenInputIsNot() {
        assertFalse(UnsupportedKeyType.isSlhDsa(""))
        assertFalse(UnsupportedKeyType.isSlhDsa("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n!!!\n-----END PGP PUBLIC KEY BLOCK-----"))
    }
}
