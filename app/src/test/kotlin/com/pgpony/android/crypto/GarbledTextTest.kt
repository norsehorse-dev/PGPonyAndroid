// GarbledTextTest.kt
// PGPony Android, 4.8.6 RC4 (#148)
//
// A clear-signed message or a pasted detached signature, copied from a page the browser read as Shift_JIS or
// windows-1252, verifies once the garbled characters are repaired. That includes Shift_JIS dropping a byte for good
// ("ć" before a space) and windows-1252 producing control characters ("č", a closing curly quote). The same text with
// a letter changed still fails, so a repair can never make a wrong text pass.

package com.pgpony.android.crypto

import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.PGPSecretKeyRing
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class GarbledTextTest {

    private val text = "Warrant canary\n\nDuterte\u2019s statement stands. \u201CNo warrants\u201D received.\n" +
        "Radomir Sai\u010Di\u0107 secured 83.7% of the vote.\nEl Ni\u00F1o-linked heatwave."

    private companion object {
        val key: Pair<PGPSecretKeyRing, PGPPublicKeyRing> by lazy {
            val c = PGPCryptoService.shared
            val g = c.generateKeyPair("Canary", "canary@example.test", KeyAlgorithm.ED25519_CV25519, null)
            c.importKeyData(g.privateKeyData).secretKeyRing!! to c.importKeyData(g.publicKeyData).publicKeyRing!!
        }

        /** What a browser shows for UTF-8 bytes it reads as Shift_JIS: a lost byte comes out as U+FFFD. */
        fun asShiftJis(s: String) = String(s.toByteArray(Charsets.UTF_8), charset("windows-31j"))

        /** What a browser shows for UTF-8 bytes it reads as windows-1252: undefined bytes become control characters. */
        fun asWindows1252(s: String): String {
            val cp1252 = charset("windows-1252")
            return s.toByteArray(Charsets.UTF_8).joinToString("") { b ->
                val d = String(byteArrayOf(b), cp1252)
                if (d == "\uFFFD") (b.toInt() and 0xFF).toChar().toString() else d
            }
        }

        val garblers: Map<String, (String) -> String> = mapOf("Shift_JIS" to ::asShiftJis, "windows-1252" to ::asWindows1252)
    }

    @Test
    fun theReportedGarblingIsUndone() {
        val garbled = asShiftJis("Duterte\u2019s")
        assertEquals("Duterte\u7AB6\u51B1", garbled)
        assertEquals("Duterte\u2019s", GarbledText.repairs(garbled).first())
    }

    @Test
    fun shiftJisLosesTheByteOfAnAcuteCBeforeASpace() {
        val garbled = asShiftJis("Sai\u0107 secured")
        assertTrue(garbled, garbled.contains('\uFFFD'))
        assertTrue(GarbledText.repairs(garbled).contains("Sai\u0107 secured"))
    }

    @Test
    fun windows1252ControlCharactersMapBack() {
        val garbled = asWindows1252("Sai\u010Di\u0107 \u201Cquoted\u201D")
        assertTrue(garbled.any { it.code in 0x80..0x9F })
        assertEquals("Sai\u010Di\u0107 \u201Cquoted\u201D", GarbledText.windows1252(garbled))
    }

    @Test
    fun asciiAndCorrectTextGiveNothingToTry() {
        assertTrue(GarbledText.repairs("plain ASCII").none())
        assertFalse(GarbledText.repairs(text).contains(text))
    }

    @Test
    fun tooManyLostBytesAreNotSearched() {
        val marks = "a\uFFFD b\uFFFD c\uFFFD d"
        assertTrue(GarbledText.shiftJisWithLostBytes(marks).none())
    }

    @Test
    fun clearSignedMessageVerifiesAfterRepairBothWays() {
        val signed = SigningService.shared.signClear(text, key.first)
        val rings = listOf(key.second)
        assertTrue(VerifyService.shared.verifyClearSigned(signed, rings) is VerificationResult.Verified)
        for ((name, garble) in garblers) {
            val garbled = garble(signed)
            val first = VerifyService.shared.verifyClearSigned(garbled, rings)
            assertTrue("$name: $first", GarbledText.signatureFailed(first))
            val verified = GarbledText.repairs(garbled)
                .map { VerifyService.shared.verifyClearSigned(it, rings) }
                .firstOrNull { GarbledText.signatureChecked(it) }
            assertTrue("$name: $verified", verified is VerificationResult.Verified)
            assertTrue((verified as VerificationResult.Verified).signedContent!!.contains("Sai\u010Di\u0107"))
        }
    }

    @Test
    fun aChangedLetterStillFailsAfterRepair() {
        val signed = SigningService.shared.signClear(text, key.first)
        for ((name, garble) in garblers) {
            val tampered = garble(signed.replace("heatwave", "heatwavz"))
            val anyPassed = GarbledText.repairs(tampered)
                .map { VerifyService.shared.verifyClearSigned(it, listOf(key.second)) }
                .any { GarbledText.signatureChecked(it) }
            assertFalse(name, anyPassed)
        }
    }

    @Test
    fun pastedDetachedSignatureVerifiesAfterRepair() {
        val sig = String(SigningService.shared.signDetached((text + "\n").toByteArray(), key.first, textMode = false))
        val rings = listOf(key.second)
        for ((name, garble) in garblers) {
            val pasted = PastedSignature.split(garble(text) + "\n" + sig)!!
            val first = pasted.verify { VerifyService.shared.verifyDetached(pasted.signature, it, rings) }
            assertTrue("$name: $first", GarbledText.signatureFailed(first))
            val verified = GarbledText.repairs(pasted.text)
                .map { pasted.withText(it) }
                .map { p -> p.verify { VerifyService.shared.verifyDetached(p.signature, it, rings) } }
                .firstOrNull { GarbledText.signatureChecked(it) }
            assertTrue("$name: $verified", verified is VerificationResult.Verified)
            assertEquals(text, (verified as VerificationResult.Verified).signedContent)
        }
    }

    @Test
    fun anUnknownSignerIsNotRetried() {
        val signed = SigningService.shared.signClear(text, key.first)
        val r = VerifyService.shared.verifyClearSigned(asShiftJis(signed), emptyList())
        assertFalse(GarbledText.signatureFailed(r))
    }
}
