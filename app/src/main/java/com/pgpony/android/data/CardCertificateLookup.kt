// CardCertificateLookup.kt
// PGPony Android: find the certificate of a scanned card that no key in the
// keyring matches, from the source the user picked when asked.
//
// A card holds keys, not the certificate, and with an offline Certify-only
// primary its slots hold subkeys only. Two sources can name the certificate:
//   CARD_URL    the card's URL of public key DO (5F50), https only, fetched
//               with UrlKeyFetcher (Offline mode, proxy, redirects to https
//               only, size cap, public key material only);
//   KEY_SERVERS the key servers with Lookup on in Settings, asked by each
//               slot's fingerprint (Hagrid resolves subkey fingerprints).
// Nothing is fetched unless the user chose a source, and a certificate is
// accepted only when its verified keys include every key on the card. The
// network calls are passed in, so the choice is tested on the JVM.

package com.pgpony.android.data

import com.pgpony.android.crypto.PGPCryptoService
import com.pgpony.android.network.KeyServerRepository
import com.pgpony.android.network.OfflineMode
import com.pgpony.android.network.UrlKeyFetcher
import org.bouncycastle.util.encoders.Hex

class CardCertificateLookup(
    private val offline: () -> Boolean = { OfflineMode.isEnabled() },
    /** Validated public key armor at an https URL; null when there is none; throws when unreachable. */
    private val fetchUrl: suspend (String) -> String? = { url ->
        when (val r = UrlKeyFetcher.fetch(url)) {
            is UrlKeyFetcher.Result.Keys -> r.armored
            UrlKeyFetcher.Result.NoKey, is UrlKeyFetcher.Result.HttpError -> null
            UrlKeyFetcher.Result.Offline -> throw OfflineException()
            else -> throw java.io.IOException(r.toString())
        }
    },
    /** Armor for [fingerprint] from the Lookup servers; null when none has it; throws when unreachable. */
    private val fetchFromKeyServers: suspend (String) -> String? = { fp ->
        try {
            KeyServerRepository.shared.findByFingerprintOnLookupServers(fp)?.armoredKey
        } catch (e: KeyServerRepository.NoLookupServers) {
            throw NoServersException()
        }
    }
) {

    enum class Source { CARD_URL, KEY_SERVERS }

    sealed class Outcome {
        /** [armored] is the one certificate that holds every key on the card. */
        data class Found(val armored: String, val primaryFingerprint: String, val source: Source) : Outcome()
        object NotFound : Outcome()
        /** A certificate came back, but not the one whose keys are on the card. */
        object Mismatch : Outcome()
        object Offline : Outcome()
        object NoServers : Outcome()
        object NoUsableUrl : Outcome()
        data class Failed(val message: String) : Outcome()
    }

    class OfflineException : java.io.IOException("Offline mode is on")
    class NoServersException : Exception("No key server has Lookup turned on")

    /**
     * Look [slotFingerprints] (the card's populated slots) up from [source];
     * [cardUrl] is the card's 5F50 DO, used only for [Source.CARD_URL].
     */
    suspend fun lookup(source: Source, cardUrl: String?, slotFingerprints: List<String>): Outcome {
        val wanted = slotFingerprints.map { it.uppercase() }.distinct()
        if (wanted.isEmpty()) return Outcome.NotFound
        if (offline()) return Outcome.Offline
        return try {
            when (source) {
                Source.CARD_URL -> {
                    val url = usableUrl(cardUrl) ?: return Outcome.NoUsableUrl
                    val armored = fetchUrl(url) ?: return Outcome.NotFound
                    accept(armored, wanted, source) ?: Outcome.Mismatch
                }
                Source.KEY_SERVERS -> {
                    var sawKey = false
                    var failure: Exception? = null
                    var answered = false
                    for (fp in wanted) {
                        val armored = try {
                            fetchFromKeyServers(fp).also { answered = true }
                        } catch (e: OfflineException) {
                            throw e
                        } catch (e: NoServersException) {
                            throw e
                        } catch (e: Exception) {
                            failure = e
                            null
                        } ?: continue
                        sawKey = true
                        accept(armored, wanted, source)?.let { return it }
                    }
                    when {
                        sawKey -> Outcome.Mismatch
                        !answered && failure != null -> Outcome.Failed(failure.message ?: failure.javaClass.simpleName)
                        else -> Outcome.NotFound
                    }
                }
            }
        } catch (e: OfflineException) {
            Outcome.Offline
        } catch (e: NoServersException) {
            Outcome.NoServers
        } catch (e: Exception) {
            Outcome.Failed(e.message ?: e.javaClass.simpleName)
        }
    }

    /** The certificate in [armored] whose verified keys include all of [wanted], as armor. */
    private fun accept(armored: String, wanted: List<String>, source: Source): Outcome.Found? {
        val crypto = PGPCryptoService.shared
        val rings = crypto.explodeToArmoredKeys(armored.toByteArray(Charsets.UTF_8)).ifEmpty { listOf(armored) }
        for (one in rings) {
            val result = runCatching { crypto.importArmoredKey(one) }.getOrNull() ?: continue
            if (result.hasPrivateKey) continue
            val ring = result.publicKeyRing ?: continue
            val fps = ring.publicKeys.asSequence().map { Hex.toHexString(it.fingerprint).uppercase() }.toSet()
            if (wanted.all { it in fps }) {
                return Outcome.Found(crypto.exportArmoredPublicKey(ring), result.fingerprint.uppercase(), source)
            }
        }
        return null
    }

    /**
     * The card-scan import, in order: a key already in the keyring that holds
     * the card's keys takes the card ([link]) with no lookup; otherwise, when
     * the user chose a [source], the certificate is looked up and, if found,
     * imported ([importCertificate], which merges into a public-only row of
     * the key or the card's placeholder) before [link] pairs the card onto it.
     * With no source, or no certificate, [link] keeps today's placeholder.
     */
    suspend fun <T> importScanned(
        source: Source?,
        cardUrl: String?,
        slotFingerprints: List<String>,
        hasOwner: suspend () -> Boolean,
        importCertificate: suspend (String) -> Unit,
        link: suspend () -> T
    ): Pair<T, Outcome?> {
        if (source == null || hasOwner()) return Pair(link(), null)
        val outcome = lookup(source, cardUrl, slotFingerprints)
        if (outcome is Outcome.Found) importCertificate(outcome.armored)
        return Pair(link(), outcome)
    }

    companion object {
        /** [url] when it is an https URL with a host, else null. */
        fun usableUrl(url: String?): String? {
            val u = url?.trim()?.takeIf { it.isNotEmpty() } ?: return null
            val uri = runCatching { java.net.URI(u) }.getOrNull() ?: return null
            return u.takeIf { uri.scheme.equals("https", ignoreCase = true) && !uri.host.isNullOrEmpty() }
        }
    }
}
