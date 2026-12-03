// ProviderRecipients.kt
// PGPony Android 4.8.4 (#116): the OpenPGP API's recipients, split the way
// the Encrypt tab splits them.
//
// A v4 key whose encryption subkey is ML-KEM-768+X25519 (algorithm 35) is not
// a Bouncy Castle ring: Bouncy Castle loads it without that subkey. The
// Encrypt tab sends such a key on the v4 channel (KeyRepository
// .loadV4Algo35Recipient, ShareRecipients); the API put every recipient in
// the ring list, so it encrypted to the key's classical subkey only, or failed
// when the key had none. Keys made with the v4 ML-KEM-768 option
// (KeyAlgorithm.MLKEM768_X25519_V4) go on the v4 channel when they have a
// usable ML-KEM-768 subkey, as in the Encrypt tab; everything else keeps its
// ring.

package com.pgpony.android.provider

import com.pgpony.android.crypto.KeyAlgorithm
import com.pgpony.android.crypto.pqc.V4Algo35Recipient
import com.pgpony.android.data.repository.KeyRepository
import com.pgpony.android.ui.share.ShareRecipients
import kotlinx.coroutines.runBlocking
import org.bouncycastle.openpgp.PGPPublicKeyRing

internal object ProviderRecipients {

    class Channels(val rings: List<PGPPublicKeyRing>, val v4Algo35: List<V4Algo35Recipient>)

    /** [rings] (fingerprint to the ring the API loaded) split into the two channels. */
    fun channels(repo: KeyRepository, rings: Map<String, PGPPublicKeyRing>): Channels {
        val v4Keys = runBlocking {
            rings.keys.filter { fp -> repo.getByFingerprint(fp)?.algorithm == KeyAlgorithm.MLKEM768_X25519_V4 }.toSet()
        }
        val loaded = ShareRecipients.load(
            fingerprints = rings.keys,
            isV4Algo35 = { it in v4Keys },
            ring = { rings[it] },
            v4Algo35 = { repo.loadV4Algo35Recipient(it) }
        )
        return Channels(loaded.rings, loaded.v4Algo35)
    }
}
