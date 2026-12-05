// ProviderSignerLookupActivity.kt
// PGPony Android 4.8.5 (item 4): look up, for a mail app, the key of a signer
// PGPony doesn't hold.
//
// OpenKeychain puts a PendingIntent in a decrypt or verify result whose
// signer key is missing (OpenPgpApi.RESULT_INTENT next to a KEY_MISSING
// signature result), and K-9 and Thunderbird start it when the sender is
// tapped. PGPony answered KEY_MISSING with no intent, so the tap did nothing.
// The service now attaches this activity (PGPonyOpenPgpService.withSignerLookup).
//
// It searches the way the Decrypt tab's signer lookup does: the key ID on the
// keyserver directory, then keys.openpgp.org; when that misses and the client
// sent the sender's address, that address too (WKD first when it is on), with
// only a certificate holding the key ID kept. Offline mode and the proxy apply
// as for every lookup (HttpClientFactory). Nothing reaches the keyring until
// the user taps Import. After an import the activity returns RESULT_OK, so the
// client checks the message again; closed without one, RESULT_CANCELED.
// Launched only through the service's PendingIntent (not exported); runs in
// the provider's :remote_api process.

package com.pgpony.android.provider

import android.app.Activity
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.lifecycle.lifecycleScope
import com.pgpony.android.PGPonyApp
import com.pgpony.android.PGPonyTheme
import com.pgpony.android.R
import com.pgpony.android.crypto.KeyAlgorithmLabel
import com.pgpony.android.crypto.PGPCryptoService
import com.pgpony.android.i18n.ErrorText
import com.pgpony.android.network.KeyResponse
import com.pgpony.android.network.KeyServerRepository
import com.pgpony.android.ui.decrypt.SignerLookupSheet
import com.pgpony.android.ui.decrypt.SignerLookupState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class ProviderSignerLookupActivity : ComponentActivity() {

    companion object {
        /** The signer's 64-bit key ID (OpenPgpSignatureResult.keyId). */
        const val EXTRA_KEY_ID = "com.pgpony.android.provider.LOOKUP_KEY_ID"

        /** The client's EXTRA_SENDER_ADDRESS, when it sent one. */
        const val EXTRA_SENDER = "com.pgpony.android.provider.LOOKUP_SENDER"

        /** [keyId] as the 16 hex digits a keyserver takes. */
        internal fun keyIdHex(keyId: Long): String = "%016X".format(keyId)

        /** The certificates in [armored] that hold [keyIdHex], armored, or null. */
        internal fun holding(armored: String, keyIdHex: String): String? =
            runCatching { KeyResponse.validate(armored, query = KeyResponse.Query.KeyId(keyIdHex)) }.getOrNull()
    }

    private val lookup = mutableStateOf<SignerLookupState>(SignerLookupState.Searching)
    private var imported = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        ProviderWindowGuard.harden(this)

        val keyId = intent.getLongExtra(EXTRA_KEY_ID, 0L)
        if (keyId == 0L) {
            setResult(Activity.RESULT_CANCELED)
            finish()
            return
        }
        val hex = keyIdHex(keyId)
        val sender = intent.getStringExtra(EXTRA_SENDER)?.trim()?.takeIf { it.contains('@') }

        setContent {
            PGPonyTheme {
                val state by lookup
                SignerLookupSheet(
                    state = state,
                    claimedFingerprint = hex,
                    onImport = { importKey(it) },
                    onDismiss = { close() }
                )
            }
        }
        lifecycleScope.launch { lookup.value = search(hex, sender) }
    }

    private suspend fun search(hex: String, sender: String?): SignerLookupState = withContext(Dispatchers.IO) {
        val keyServer = KeyServerRepository()
        var failure: Exception? = null
        val byKeyId = try {
            keyServer.findByKeyId(hex)?.armoredKey?.let { holding(it, hex) }
        } catch (e: Exception) {
            failure = e
            null
        }
        val armored = byKeyId ?: sender?.let { address ->
            try {
                keyServer.findByEmail(address)?.armoredKey?.let { holding(it, hex) }
            } catch (e: Exception) {
                if (failure == null) failure = e
                null
            }
        }
        if (armored == null) {
            val e = failure
            return@withContext if (e != null) {
                SignerLookupState.Failed(ErrorText.localize(e.message) ?: getString(R.string.encdec_error_keyserver_network))
            } else {
                SignerLookupState.NotFound(hex)
            }
        }
        try {
            val preview = PGPCryptoService.shared.importKeyData(armored.toByteArray(Charsets.UTF_8))
            SignerLookupState.Found(
                armoredKey = armored,
                previewUserId = preview.userID,
                previewFingerprint = preview.fingerprint,
                previewAlgorithm = KeyAlgorithmLabel.lookupCard(preview.algorithm, preview.publicKeyRing)
            )
        } catch (e: Exception) {
            SignerLookupState.Failed(getString(R.string.encdec_error_keyserver_parse_format, ErrorText.detail(e.message) ?: ""))
        }
    }

    private fun importKey(armored: String) {
        lifecycleScope.launch {
            lookup.value = try {
                val entity = withContext(Dispatchers.IO) {
                    (application as PGPonyApp).keyRepository.importArmoredKey(armored)
                }
                imported = true
                SignerLookupState.ImportSuccess(entity.userID)
            } catch (e: Exception) {
                SignerLookupState.Failed(
                    getString(R.string.encdec_error_signer_import_failed_format, ErrorText.detail(e.message) ?: "")
                )
            }
        }
    }

    private fun close() {
        setResult(if (imported) Activity.RESULT_OK else Activity.RESULT_CANCELED)
        finish()
    }

    @Deprecated("Deprecated in Java")
    override fun onBackPressed() {
        close()
    }
}
