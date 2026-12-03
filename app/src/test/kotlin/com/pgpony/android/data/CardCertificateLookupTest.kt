// CardCertificateLookupTest.kt
// PGPony Android: the card scan's certificate lookup, with the network calls
// mocked. The card holds the [S], [E] and [A] subkeys of the offline-primary
// fixture in /cardlink (see CardPlaceholdersTest); other-pub.asc is an
// unrelated key that must never be linked to it.

package com.pgpony.android.data

import com.pgpony.android.crypto.card.CardTransport
import com.pgpony.android.crypto.card.OpenPgpCard
import com.pgpony.android.crypto.card.OpenPgpCardSession
import com.pgpony.android.data.CardCertificateLookup.Outcome
import com.pgpony.android.data.CardCertificateLookup.Source
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException

class CardCertificateLookupTest {

    private val primary = "3969420A415429D53C06141404AC49F596265203"
    private val enc = "9DFFD873D85ED5848948C87894B1951C28C67688"
    private val auth = "B6E89D688BB5649E44264B3A81F9B7B1394DA8A5"
    private val sign = "BEDADAF21CED7A48F02E0E359EEE3AD89A1F0946"
    private val slots = listOf(sign, enc, auth)
    private val cardUrl = "https://keys.openpgp.org/vks/v1/by-fingerprint/$primary"

    private fun res(name: String) =
        javaClass.getResourceAsStream("/cardlink/$name")!!.use { it.readBytes() }.toString(Charsets.US_ASCII)

    private val cert = res("offline-primary-pub.asc")
    private val other = res("other-pub.asc")

    /** Records which source was asked, and what for. */
    private class Calls {
        val urls = ArrayList<String>()
        val fingerprints = ArrayList<String>()
    }

    private fun lookup(
        calls: Calls,
        offline: Boolean = false,
        url: (String) -> String? = { error("the card URL must not be fetched") },
        servers: (String) -> String? = { error("the key servers must not be asked") }
    ) = CardCertificateLookup(
        offline = { offline },
        fetchUrl = { calls.urls.add(it); url(it) },
        fetchFromKeyServers = { calls.fingerprints.add(it); servers(it) }
    )

    // ── The card's URL, chosen ───────────────────────────────────────────

    @Test
    fun `use this URL fetches the card's URL only and finds the key by its primary`() = runTest {
        val calls = Calls()
        val out = lookup(calls, url = { cert }).lookup(Source.CARD_URL, cardUrl, slots)
        assertTrue("got $out", out is Outcome.Found)
        out as Outcome.Found
        assertEquals(primary, out.primaryFingerprint)
        assertEquals(Source.CARD_URL, out.source)
        assertEquals(listOf(cardUrl), calls.urls)
        assertTrue(calls.fingerprints.isEmpty())
    }

    @Test
    fun `a key at the card's URL that does not hold the card's keys is a mismatch`() = runTest {
        val out = lookup(Calls(), url = { other }).lookup(Source.CARD_URL, cardUrl, slots)
        assertEquals(Outcome.Mismatch, out)
    }

    @Test
    fun `the card's URL unreachable is a failure, not a key`() = runTest {
        val out = lookup(Calls(), url = { throw IOException("Unable to resolve host") }).lookup(Source.CARD_URL, cardUrl, slots)
        assertTrue("got $out", out is Outcome.Failed)
    }

    @Test
    fun `a card URL that is not https is never fetched`() = runTest {
        val calls = Calls()
        for (u in listOf("http://example.org/key.asc", "ftp://example.org/k", "not a url", "", null)) {
            assertEquals(Outcome.NoUsableUrl, lookup(calls).lookup(Source.CARD_URL, u, slots))
        }
        assertTrue(calls.urls.isEmpty())
        assertNull(CardCertificateLookup.usableUrl("http://keys.openpgp.org/x"))
        assertEquals(cardUrl, CardCertificateLookup.usableUrl(" $cardUrl "))
    }

    // ── The key servers in Settings, chosen ──────────────────────────────

    @Test
    fun `use key servers asks by the Signature slot's subkey and never fetches the card's URL`() = runTest {
        val calls = Calls()
        val out = lookup(calls, servers = { fp -> if (fp == sign) cert else null })
            .lookup(Source.KEY_SERVERS, cardUrl, slots)
        assertTrue("got $out", out is Outcome.Found)
        out as Outcome.Found
        assertEquals(primary, out.primaryFingerprint)
        assertEquals(Source.KEY_SERVERS, out.source)
        assertEquals(listOf(sign), calls.fingerprints)
        assertTrue(calls.urls.isEmpty())
    }

    @Test
    fun `the key servers move on to the next slot when one has nothing`() = runTest {
        val calls = Calls()
        val out = lookup(calls, servers = { fp -> if (fp == enc) cert else null }).lookup(Source.KEY_SERVERS, null, slots)
        assertTrue("got $out", out is Outcome.Found)
        assertEquals(listOf(sign, enc), calls.fingerprints)
    }

    @Test
    fun `a key server answer without the card's keys is a mismatch`() = runTest {
        val out = lookup(Calls(), servers = { other }).lookup(Source.KEY_SERVERS, null, slots)
        assertEquals(Outcome.Mismatch, out)
    }

    @Test
    fun `a certificate holding only some of the card's keys is a mismatch`() = runTest {
        val foreign = "AB".repeat(20)
        val out = lookup(Calls(), servers = { cert }).lookup(Source.KEY_SERVERS, null, listOf(sign, enc, foreign))
        assertEquals(Outcome.Mismatch, out)
    }

    @Test
    fun `key servers all unreachable is a failure`() = runTest {
        val calls = Calls()
        val out = lookup(calls, servers = { throw IOException("timeout") }).lookup(Source.KEY_SERVERS, null, slots)
        assertTrue("got $out", out is Outcome.Failed)
        assertEquals(slots, calls.fingerprints)
    }

    @Test
    fun `nothing on the key servers is not found`() = runTest {
        assertEquals(Outcome.NotFound, lookup(Calls(), servers = { null }).lookup(Source.KEY_SERVERS, null, slots))
    }

    @Test
    fun `no key server with Lookup on asks nothing more`() = runTest {
        val calls = Calls()
        val out = lookup(calls, servers = { throw CardCertificateLookup.NoServersException() })
            .lookup(Source.KEY_SERVERS, null, slots)
        assertEquals(Outcome.NoServers, out)
        assertEquals(1, calls.fingerprints.size)
    }

    @Test
    fun `offline mode fetches nothing from either source`() = runTest {
        val calls = Calls()
        assertEquals(Outcome.Offline, lookup(calls, offline = true).lookup(Source.CARD_URL, cardUrl, slots))
        assertEquals(Outcome.Offline, lookup(calls, offline = true).lookup(Source.KEY_SERVERS, cardUrl, slots))
        assertTrue(calls.urls.isEmpty() && calls.fingerprints.isEmpty())
    }

    // ── The scan's import, in order ──────────────────────────────────────

    /** A keyring of one key's rows, by fingerprint, to watch the merge. */
    private class Ring {
        val rows = LinkedHashMap<String, String>() // fingerprint -> what
        val steps = ArrayList<String>()
    }

    private suspend fun scan(ring: Ring, source: Source?, l: CardCertificateLookup, hasOwner: Boolean = false) =
        l.importScanned(
            source = source, cardUrl = cardUrl, slotFingerprints = slots,
            hasOwner = { hasOwner },
            importCertificate = { armored ->
                ring.steps.add("import")
                assertTrue(armored.contains("BEGIN PGP PUBLIC KEY BLOCK"))
                ring.rows.remove(sign) // the placeholder pairs onto the key
                ring.rows[primary] = "key"
            },
            link = {
                ring.steps.add("link")
                if (primary in ring.rows) ring.rows[primary] = "key+card" else ring.rows[sign] = "placeholder"
            }
        )

    @Test
    fun `either choice ends in one row under the primary, linked to the card`() = runTest {
        for (source in Source.values()) {
            val ring = Ring().apply { rows[sign] = "placeholder" }
            val (_, outcome) = scan(ring, source, lookup(Calls(), url = { cert }, servers = { cert }))
            assertTrue("$source: got $outcome", outcome is Outcome.Found)
            assertEquals(source.name, mapOf(primary to "key+card"), ring.rows)
            assertEquals(listOf("import", "link"), ring.steps)
        }
    }

    @Test
    fun `a failed or mismatched lookup keeps today's placeholder and imports nothing`() = runTest {
        val failing = lookup(Calls(), url = { throw IOException("offline") }, servers = { other })
        for (source in Source.values()) {
            val ring = Ring()
            scan(ring, source, failing)
            assertEquals(mapOf(sign to "placeholder"), ring.rows)
            assertEquals(listOf("link"), ring.steps)
        }
    }

    @Test
    fun `not now, or a key already in the keyring, looks nothing up`() = runTest {
        val calls = Calls()
        val l = lookup(calls)
        assertNull(scan(Ring(), null, l).second)
        assertNull(scan(Ring().apply { rows[primary] = "key" }, Source.KEY_SERVERS, l, hasOwner = true).second)
        assertTrue(calls.urls.isEmpty() && calls.fingerprints.isEmpty())
    }

    // ── The card's URL of public key DO ──────────────────────────────────

    private fun session(url: ByteArray?, sw: Int = 0x9000) = OpenPgpCardSession(object : CardTransport {
        override fun transceive(commandApdu: ByteArray): ByteArray {
            val p1p2 = ((commandApdu[2].toInt() and 0xFF) shl 8) or (commandApdu[3].toInt() and 0xFF)
            return if (p1p2 == OpenPgpCard.DO_URL && url != null) url + byteArrayOf((sw shr 8).toByte(), sw.toByte())
            else byteArrayOf(0x6A.toByte(), 0x88.toByte())
        }
    })

    @Test
    fun `the URL DO reads as the URL, and as unset when empty, rejected or not a URL`() {
        assertEquals(cardUrl, session(cardUrl.toByteArray()).readPublicKeyUrl())
        assertNull(session(ByteArray(0)).readPublicKeyUrl())
        assertNull(session(null).readPublicKeyUrl())
        assertNull(session(byteArrayOf(0x4F, 0x10, 0x01)).readPublicKeyUrl())
        assertNull(session("keys.example.org".toByteArray()).readPublicKeyUrl())
    }
}
