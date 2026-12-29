// EnumConverterFallbackTest.kt
// PGPony Android, 4.8.6 RC4 (#150, #151)
//
// A trust level or algorithm name this build doesn't know reads as UNKNOWN instead of throwing from valueOf,
// which stopped the app at start when the keyring database held such a row.

package com.pgpony.android.data

import com.pgpony.android.crypto.KeyAlgorithm
import org.junit.Assert.assertEquals
import org.junit.Test

class EnumConverterFallbackTest {

    @Test
    fun knownNamesRoundTrip() {
        val trust = TrustLevelConverter()
        TrustLevel.entries.forEach { assertEquals(it, trust.toTrustLevel(trust.fromTrustLevel(it))) }
        val algo = KeyAlgorithmConverter()
        KeyAlgorithm.entries.forEach { assertEquals(it, algo.toAlgorithm(algo.fromAlgorithm(it))) }
    }

    @Test
    fun trustLevelInAnotherCaseIsMatched() {
        assertEquals(TrustLevel.ULTIMATE, TrustLevelConverter().toTrustLevel("ultimate"))
    }

    @Test
    fun unknownTrustLevelReadsAsUnknown() {
        assertEquals(TrustLevel.UNKNOWN, TrustLevelConverter().toTrustLevel("SOMETHING_NEWER"))
        assertEquals(TrustLevel.UNKNOWN, TrustLevelConverter().toTrustLevel(""))
    }

    @Test
    fun unknownAlgorithmReadsAsUnknown() {
        assertEquals(KeyAlgorithm.UNKNOWN, KeyAlgorithmConverter().toAlgorithm("1"))
        assertEquals(KeyAlgorithm.UNKNOWN, KeyAlgorithmConverter().toAlgorithm("EDDSA_CV25519"))
    }
}
