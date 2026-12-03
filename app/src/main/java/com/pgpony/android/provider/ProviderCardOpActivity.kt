// ProviderCardOpActivity.kt
// PGPony Android — 4.0.0 Succession Phase P2c (provider card flow)
//
// The NFC interaction surface for provider operations on card-backed
// keys: "hold your security key" + PIN, then the WHOLE crypto
// operation (sign / sign+encrypt / decrypt) runs during the tap via
// the same card stack the in-app screens use (OpenPgpCardReader in
// reader mode; the operation executes on the NFC binder thread with
// the card present). The result lands in ProviderCardOpStore; the
// client app retries its identical call and the service serves it.
//
// 4.7.0 (item 28, #36, #43): a key plugged in over USB works here too. The
// dialog watches for a wired OpenPGP reader (UsbCardConnectionManager, the
// main app's USB path), asks for USB permission from this activity, and offers
// Use USB key once the PIN is in; whichever of the tap and the button comes
// first runs the operation, and only one runs at a time. Before this only NFC
// reader mode was enabled, so a key that works over USB inside PGPony was
// never seen when a mail app asked for a card decrypt or sign.
//
// Launched only via the service's PendingIntent (NOT exported). PIN
// behavior mirrors the in-app card screens: pre-filled from
// CardPinCache when a cached PIN is held, remembered after a
// successful op when the cache is enabled, cleared on WrongPin.

package com.pgpony.android.provider

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import com.pgpony.android.PGPonyApp
import com.pgpony.android.PGPonyTheme
import com.pgpony.android.R
import com.pgpony.android.crypto.PGPCryptoService
import com.pgpony.android.crypto.X25519Agreement
import com.pgpony.android.crypto.card.CardDecryptService
import com.pgpony.android.crypto.card.CardPinCache
import com.pgpony.android.crypto.card.CardSigningService
import com.pgpony.android.crypto.card.OpenPgpCardException
import com.pgpony.android.crypto.card.OpenPgpCardSession
import com.pgpony.android.i18n.ErrorText
import com.pgpony.android.nfc.OpenPgpCardReader
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import org.openintents.openpgp.util.OpenPgpApi

class ProviderCardOpActivity : ComponentActivity() {

    companion object {
        const val EXTRA_OP_KEY = "com.pgpony.android.provider.CARD_OP_KEY"

        /**
         * #61 (DorianRudolph): the client's original OpenPGP API request Intent,
         * echoed back on RESULT_OK so the client re-calls the service to collect
         * the completed card op. Mirrors ProviderPassphraseActivity.EXTRA_API_DATA.
         */
        const val EXTRA_API_DATA = "com.pgpony.android.provider.CARD_OP_API_DATA"

        /**
         * 4.1.0 - the cap on holding NFC reader mode after a successful card
         * operation while waiting for the user to lift the card.
         *
         * The wait itself ends as soon as the card is actually gone, so this
         * is a ceiling for the case where the key is left resting on the
         * phone, not a delay every operation pays. Past the cap the activity
         * closes anyway - the calling app is owed its result more than the
         * platform dispatcher is owed a miss - and Yubico Authenticator may
         * still surface. That is the residual, and it now takes deliberately
         * leaving the key in place for eight seconds.
         *
         * Lives in THIS companion rather than a second private one: Kotlin
         * allows exactly one companion object per class, and 4.0.5 added a
         * `private companion object` here alongside the existing one, which
         * never compiled.
         */
        private const val CARD_RELEASE_MAX_WAIT_MS = 8_000L

        /**
         * Settle time between the reader reporting the card gone and
         * finish() dropping reader mode. Covers the gap between the last
         * presence probe and the tag being genuinely out of range.
         */
        private const val CARD_RELEASE_SETTLE_MS = 250L
    }

    private var reader: OpenPgpCardReader? = null
    private var opKey: String = ""

    // 4.7.0 (item 28): wired readers, and one operation at a time across NFC and USB.
    private val usbTick = mutableStateOf(0)
    private var usbCards: com.pgpony.android.usb.UsbCardConnectionManager? = null
    private val inFlight = java.util.concurrent.atomic.AtomicBoolean(false)
    @Volatile private var lastOpOverUsb = false
    /** The refusal a second, overlapping operation gets; ignored by [onCardResult]. */
    private val busyRefusal = OpenPgpCardException.Communication("A card operation is already running")
    private var apiData: Intent? = null

    // Mirrors of Compose state readable from the NFC binder thread.
    @Volatile private var currentPin: String = ""

    // UI state (Compose observes these).
    private val statusText = mutableStateOf<String?>(null)
    private val errorText = mutableStateOf<String?>(null)
    private val working = mutableStateOf(false)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        ProviderWindowGuard.harden(this) // 4.6.0 (item 17.7)

        opKey = intent.getStringExtra(EXTRA_OP_KEY) ?: ""
        @Suppress("DEPRECATION")
        apiData = if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.TIRAMISU) {
            intent.getParcelableExtra(EXTRA_API_DATA, Intent::class.java)
        } else {
            intent.getParcelableExtra(EXTRA_API_DATA)
        }
        val op = ProviderCardOpStore.getPending(opKey)
        if (op == null) {
            // Expired or already handled — the client will simply get a
            // fresh interaction on its next call.
            setResult(Activity.RESULT_CANCELED)
            finish()
            return
        }

        // Set before onStart starts the reader, so a card already on the phone
        // finds the cached PIN.
        currentPin = CardPinCache.retrieve() ?: ""

        // 4.6.3 (4.7.0 item 19, Play ANR candidate): the Room read runs on
        // Dispatchers.IO; it was a runBlocking on the main thread in the
        // :remote_api process.
        lifecycleScope.launch {
            val entity = withContext(Dispatchers.IO) {
                (application as PGPonyApp).keyRepository.getByFingerprint(op.cardEntityFingerprint)
            }
            if (entity == null) {
                ProviderCardOpStore.abandon(opKey)
                setResult(Activity.RESULT_CANCELED)
                finish()
                return@launch
            }
            showCardDialog(op, entity)
        }
    }

    private fun showCardDialog(op: ProviderCardOpStore.PendingOp, entity: com.pgpony.android.data.PGPKeyEntity) {
        val cardLabel = entity.cardManufacturer
            ?: getString(R.string.provider_cardop_generic_card)

        val cachedPin = currentPin

        setContent {
            PGPonyTheme {
                val pinState = androidx.compose.runtime.remember {
                    mutableStateOf(cachedPin)
                }
                // 4.7.0 (item 50, #59): the PIN field takes focus and the keyboard opens.
                val pinFocus = rememberProviderAutoFocus()
                val status by statusText
                val error by errorText
                val busy by working
                // 4.7.0 (item 28): recomputed whenever a reader is plugged in,
                // removed, or its permission answer arrives.
                val tick by usbTick
                val usbDevice = androidx.compose.runtime.remember(tick) { usbCards?.firstReader() }
                val usbReady = usbDevice != null && usbCards?.hasPermission(usbDevice) == true
                androidx.compose.runtime.LaunchedEffect(usbDevice) {
                    val d = usbDevice
                    if (d != null && usbCards?.hasPermission(d) == false) {
                        usbCards?.requestPermission(d) { usbTick.value++ }
                    }
                }

                AlertDialog(
                    onDismissRequest = { cancel() },
                    title = {
                        Text(stringResource(R.string.provider_cardop_title, cardLabel))
                    },
                    text = {
                        Column {
                            if (op.action == PGPonyActions.ACTION_X25519_AGREE) {
                                // 4.8.2 (item 1): name the app, the key and the count, as
                                // ProviderX25519Activity does for a key on the phone.
                                Text(
                                    stringResource(R.string.provider_x25519_card_body, x25519ClientLabel(op.clientPackage)),
                                    style = MaterialTheme.typography.bodyMedium,
                                    modifier = Modifier.padding(bottom = 8.dp)
                                )
                                Text(
                                    stringResource(
                                        R.string.provider_x25519_key,
                                        entity.userID,
                                        ProviderX25519Activity.groupedFingerprint(op.x25519SubkeyFingerprint ?: "")
                                    ),
                                    style = MaterialTheme.typography.bodySmall,
                                    modifier = Modifier.padding(bottom = 4.dp)
                                )
                                Text(
                                    stringResource(R.string.provider_x25519_count, op.input.size / X25519Agreement.POINT_LEN),
                                    style = MaterialTheme.typography.bodySmall,
                                    modifier = Modifier.padding(bottom = 12.dp)
                                )
                            } else Text(
                                stringResource(
                                    when (op.action) {
                                        OpenPgpApi.ACTION_DECRYPT_VERIFY,
                                        OpenPgpApi.ACTION_DECRYPT_METADATA ->
                                            R.string.provider_cardop_body_decrypt
                                        SshAuthenticationService.ACTION_SIGN ->
                                            R.string.ssh_cardop_body
                                        else -> R.string.provider_cardop_body_sign
                                    }
                                ),
                                style = MaterialTheme.typography.bodyMedium,
                                modifier = Modifier.padding(bottom = 12.dp)
                            )
                            OutlinedTextField(
                                value = pinState.value,
                                onValueChange = {
                                    pinState.value = it
                                    currentPin = it
                                    errorText.value = null
                                },
                                enabled = !busy,
                                singleLine = true,
                                visualTransformation = PasswordVisualTransformation(),
                                keyboardOptions = KeyboardOptions(
                                    keyboardType = KeyboardType.Password
                                ),
                                label = { Text(stringResource(R.string.provider_cardop_pin_hint)) },
                                modifier = Modifier.fillMaxWidth().focusRequester(pinFocus)
                            )
                            if (usbCards?.usbHostSupported == true) {
                                Text(
                                    stringResource(
                                        if (usbDevice != null && !usbReady) R.string.card_scan_usb_permission
                                        else R.string.provider_cardop_usb_hint
                                    ),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    modifier = Modifier.padding(top = 8.dp)
                                )
                            }
                            if (busy) {
                                CircularProgressIndicator(
                                    modifier = Modifier.padding(top = 12.dp)
                                )
                            }
                            status?.let {
                                Text(
                                    it,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    modifier = Modifier.padding(top = 12.dp)
                                )
                            }
                            error?.let {
                                Text(
                                    it,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.error,
                                    modifier = Modifier.padding(top = 8.dp)
                                )
                            }
                        }
                    },
                    confirmButton = {
                        // 4.7.0 (item 28): only when a wired key is there and usable.
                        if (usbReady) {
                            TextButton(
                                enabled = !busy && pinState.value.isNotEmpty(),
                                onClick = { runOverUsb() }
                            ) {
                                Text(stringResource(R.string.provider_cardop_use_usb))
                            }
                        }
                    },
                    dismissButton = {
                        TextButton(enabled = !busy, onClick = { cancel() }) {
                            Text(stringResource(R.string.common_button_cancel))
                        }
                    }
                )
            }
        }
    }

    override fun onStart() {
        super.onStart()
        if (opKey.isEmpty()) return
        val r = OpenPgpCardReader(this)
        reader = r
        val started = r.startOperation(
            operation = { session -> performOperation(session) },
            onResult = { result -> onCardResult(result) },
            // 4.1.0 - see CARD_RELEASE_MAX_WAIT_MS.
            holdUntilRemovedMs = CARD_RELEASE_MAX_WAIT_MS,
            onAwaitingRemoval = {
                // Stays "busy": the dialog is still owed the user's lift, and
                // re-enabling the PIN field mid-wait would invite an edit that
                // could not matter.
                statusText.value = getString(R.string.provider_cardop_done_remove_card)
            }
        )
        val usb = com.pgpony.android.usb.UsbCardConnectionManager(this) { usbTick.value++ }
        usbCards = usb
        usb.register()
        usbTick.value++
        if (!started) {
            // 4.7.0 (item 28): without NFC a USB key is still a way in.
            if (usb.usbHostSupported) {
                statusText.value = getString(R.string.provider_cardop_waiting)
            } else {
                errorText.value = getString(R.string.provider_cardop_nfc_unavailable)
            }
        } else {
            statusText.value = getString(R.string.provider_cardop_waiting)
        }
    }

    override fun onStop() {
        reader?.stop()
        reader = null
        usbCards?.unregister()
        usbCards = null
        super.onStop()
    }

    /**
     * 4.7.0 (item 28): run the pending operation on the plugged-in key, the
     * same [performOperation] a tap runs, on the USB runner's worker thread.
     */
    private fun runOverUsb() {
        val usb = usbCards ?: return
        val device = usb.firstReader()
        val manager = getSystemService(android.content.Context.USB_SERVICE) as? android.hardware.usb.UsbManager
        if (device == null || manager == null) {
            errorText.value = getString(R.string.card_usb_no_reader)
            return
        }
        if (!usb.hasPermission(device)) {
            usb.requestPermission(device) { usbTick.value++ }
            return
        }
        // Claimed here, on the main thread, so a second tap on the button (or
        // a card tap) cannot queue another operation behind this one.
        if (!inFlight.compareAndSet(false, true)) return
        working.value = true
        lastOpOverUsb = true
        errorText.value = null
        statusText.value = getString(R.string.card_usb_working)
        com.pgpony.android.usb.UsbCardOperations.run(manager, device, { session -> performOperation(session, claimed = true) }) { result ->
            onCardResult(result)
        }
    }

    /**
     * Runs on the NFC binder thread with the card present. P2c Fix1:
     * mirrors the in-app card flows exactly — SELECT the OpenPGP applet
     * first (a fresh session is unselected; skipping this made the card
     * answer 0x6A80), read the Application Related Data to learn the
     * tapped card's slot fingerprints, resolve the ring via the
     * tolerant offline-primary loader, and guard against the WRONG
     * card being tapped before any PIN is spent.
     */
    private fun performOperation(session: OpenPgpCardSession, claimed: Boolean = false): ProviderCardOpStore.CompletedOp {
        // P2c Fix3: an OutOfMemoryError (or any Throwable) from a huge
        // attachment must surface as a card error, not escape the
        // reader's Exception-only catch and leave the dialog stuck on
        // "Waiting for the card…".
        // 4.7.0 (item 28): a tap while a USB operation runs (or the reverse)
        // does not start a second one.
        if (!claimed && !inFlight.compareAndSet(false, true)) throw busyRefusal
        return try {
            performOperationInner(session)
        } catch (e: OpenPgpCardException) {
            throw e
        } catch (t: Throwable) {
            throw OpenPgpCardException.Communication(
                t.message ?: getString(R.string.provider_cardop_generic_error),
                t as? Exception
            )
        }
    }

    private fun performOperationInner(session: OpenPgpCardSession): ProviderCardOpStore.CompletedOp {
        working.value = true
        val op = ProviderCardOpStore.getPending(opKey)
            ?: throw OpenPgpCardException.Malformed(getString(R.string.err_operation_expired_try_again_from_mail))
        val app = application as PGPonyApp
        val repo = app.keyRepository
        val pinBytes = currentPin.toByteArray(Charsets.UTF_8)
        if (pinBytes.isEmpty()) {
            throw OpenPgpCardException.Malformed(getString(R.string.provider_cardop_pin_needed))
        }

        // P2c Fix1 — the missing SELECT, same as Screens.kt's card ops.
        session.select()
        val ard = session.getApplicationRelatedData()

        fun ringForSlot(slotFingerprint: String?): org.bouncycastle.openpgp.PGPPublicKeyRing {
            val fp = slotFingerprint
                ?: throw OpenPgpCardException.Malformed(
                    getString(R.string.provider_cardop_no_slot_key)
                )
            // 3.1.0 Phase 7 Fix1 loader: slot fps are SUBKEYS on
            // offline-primary layouts.
            val ring = repo.loadPublicKeyRingByCardFingerprint(fp)
                ?: throw OpenPgpCardException.Malformed(
                    getString(R.string.provider_cardop_pair_first)
                )
            // Wrong-card guard: the tapped card's ring must be the key
            // the mail app selected — checked BEFORE any PIN is spent.
            val ringFp = org.bouncycastle.util.encoders.Hex
                .toHexString(ring.publicKey.fingerprint)
            if (!ringFp.equals(op.cardEntityFingerprint, ignoreCase = true)) {
                throw OpenPgpCardException.Malformed(
                    getString(R.string.provider_cardop_wrong_card)
                )
            }
            return ring
        }

        return when (op.action) {
            OpenPgpApi.ACTION_SIGN_AND_ENCRYPT -> {
                val pubRing = ringForSlot(ard.sigFingerprint)
                // 4.6.3 (4.7.0 item 5): the provider's own recipient loader, so a
                // composite ML-DSA recipient is reached through its ML-KEM
                // subkey, and a recipient that gives no key stops the send
                // instead of being left out (the service already resolved
                // every fingerprint here with the same loader).
                // 4.8.4 (#116): v4 ML-KEM-768 recipients on their own channel.
                val channels = ProviderRecipients.channels(
                    repo,
                    op.recipientFingerprints.associateWith { fp ->
                        repo.loadEncryptionRecipientRing(fp)
                            ?: throw OpenPgpCardException.Malformed(
                                getString(R.string.share_target_encrypt_recipient_unusable_format, fp)
                            )
                    }
                )
                // P2c Fix3: stream through a temp file with compression
                // OFF. Streaming avoids buffering a 45 MB attachment's
                // ciphertext in memory; skipping ZLIB keeps the card
                // connected only for the brief AES pass (compressing an
                // incompressible video kept the tag alive long enough to
                // go "out of date").
                val outFile = java.io.File.createTempFile("pgpony_cardenc_", ".tmp", cacheDir)
                java.io.ByteArrayInputStream(op.input).use { ins ->
                    java.io.FileOutputStream(outFile).use { outs ->
                        PGPCryptoService.shared.encryptStream(
                            input = ins,
                            output = outs,
                            recipientPublicKeys = channels.rings,
                            v4Algo35Recipients = channels.v4Algo35,
                            filename = op.filename,
                            armor = op.armor,
                            enableCompression = op.enableCompression,
                            cardSession = session,
                            cardPin = pinBytes,
                            // The [S]-slot key — a SUBKEY on offline-primary
                            // layouts (3.1.0 Phase 7 A3).
                            cardSigningPublicKey =
                                CardSigningService.shared.signingPublicKey(pubRing, ard.sigFingerprint)
                        )
                    }
                }
                ProviderCardOpStore.CompletedOp.StreamFile(outFile)
            }

            OpenPgpApi.ACTION_CLEARTEXT_SIGN, OpenPgpApi.ACTION_SIGN -> {
                val pubRing = ringForSlot(ard.sigFingerprint)
                val signed = CardSigningService.shared.signClear(
                    session,
                    CardSigningService.shared.signingPublicKey(pubRing, ard.sigFingerprint),
                    pinBytes,
                    op.input.toString(Charsets.UTF_8)
                )
                ProviderCardOpStore.CompletedOp.Stream(signed.toByteArray(Charsets.UTF_8))
            }

            OpenPgpApi.ACTION_DETACHED_SIGN -> {
                val pubRing = ringForSlot(ard.sigFingerprint)
                val signature = CardSigningService.shared.signDetached(
                    session,
                    CardSigningService.shared.signingPublicKey(pubRing, ard.sigFingerprint),
                    pinBytes,
                    op.input,
                    armor = op.armor
                )
                ProviderCardOpStore.CompletedOp.Detached(signature, Micalg.of(signature))
            }

            OpenPgpApi.ACTION_DECRYPT_VERIFY, OpenPgpApi.ACTION_DECRYPT_METADATA -> {
                val pubRing = ringForSlot(ard.decFingerprint)
                val verificationKeys = runBlocking {
                    // 4.8.0 RC8 (#115): the plain read, no trust refresh while the card is on the phone.
                    repo.getAllKeysPlain().mapNotNull { repo.loadPublicKeyRing(it.fingerprint) }
                }
                val result = CardDecryptService.shared.decryptBytes(
                    session = session,
                    pubRing = pubRing,
                    pin = pinBytes,
                    encrypted = op.input,
                    verificationKeys = verificationKeys
                )
                ProviderCardOpStore.CompletedOp.Decrypted(
                    data = result.data,
                    filename = result.filename,
                    hadSignature = result.hadSignature,
                    signerKnown = result.signerKnown,
                    signatureVerified = result.signatureVerified,
                    signerKeyIdRaw = result.signerKeyID?.let {
                        runCatching { java.lang.Long.parseUnsignedLong(it, 16) }.getOrNull()
                    },
                    signerStatus = result.signerStatus,
                    signatureKeyIDRaw = result.signatureKeyIDRaw,
                    signingKeyFingerprint = result.signingKeyFingerprint,
                    signerPrimaryFingerprint = result.signerPrimaryFingerprint
                )
            }

            SshAuthenticationService.ACTION_SIGN -> {
                // 4.6.0 (item 16): SSH with the authentication slot. The
                // tapped card's auth slot must hold the key the SSH client
                // chose, and the certificate must still bind it for auth.
                val pubRing = ringForSlot(ard.authFingerprint)
                val authFp = ard.authFingerprint
                    ?: throw OpenPgpCardException.Malformed(getString(R.string.provider_cardop_no_slot_key))
                val cert = repo.sshAuthCertificate(op.cardEntityFingerprint) ?: pubRing.encoded
                val sub = com.pgpony.android.crypto.ssh.SshAuth.authSubkey(cert)
                if (sub == null || !sub.fingerprintHex.equals(authFp, ignoreCase = true)) {
                    throw OpenPgpCardException.Malformed(getString(R.string.ssh_cardop_slot_mismatch))
                }
                val material = com.pgpony.android.crypto.ssh.SshAuth.material(sub.publicBody)
                    ?: throw OpenPgpCardException.Malformed(getString(R.string.ssh_error_unsupported_algorithm))
                session.verify(com.pgpony.android.crypto.card.OpenPgpCard.PW1_OTHER, pinBytes)
                val raw = session.internalAuthenticate(
                    com.pgpony.android.crypto.ssh.SshAuth.cardInput(material, op.input, op.sshHash)
                )
                ProviderCardOpStore.CompletedOp.SshSignature(
                    com.pgpony.android.crypto.ssh.SshAuth.blobFromCard(material, raw, op.sshHash)
                )
            }

            PGPonyActions.ACTION_X25519_AGREE -> x25519OnCard(session, op, ard, pinBytes, ::ringForSlot)

            else -> throw OpenPgpCardException.Malformed(getString(R.string.err_unsupported_card_operation, op.action))
        }
    }

    /**
     * 4.8.2 (item 1): X25519_AGREE on the card. The subkey must sit in the
     * tapped card's decryption slot, or its authentication slot on a card
     * that can point PSO:DECIPHER there (#108); the wrong-card guard runs
     * before the PIN. Then PW1 (0x82) and one PSO:DECIPHER per point, the
     * raw 32-byte point in the Cipher DO. An answer that isn't a 32-byte
     * secret, or an all-zero secret, fails the whole call, and the client's
     * re-call gets that error. Every secret is wiped on the way out of a
     * failure; the stored result is wiped when collected or swept.
     */
    private fun x25519OnCard(
        session: OpenPgpCardSession,
        op: ProviderCardOpStore.PendingOp,
        ard: com.pgpony.android.crypto.card.ApplicationRelatedData,
        pinBytes: ByteArray,
        ringForSlot: (String?) -> org.bouncycastle.openpgp.PGPPublicKeyRing
    ): ProviderCardOpStore.CompletedOp {
        val sub = op.x25519SubkeyFingerprint
            ?: throw OpenPgpCardException.Malformed(getString(R.string.provider_cardop_no_slot_key))
        val slot = when {
            ard.decFingerprint.equals(sub, ignoreCase = true) -> com.pgpony.android.crypto.card.CardSlot.DECRYPTION
            ard.authFingerprint.equals(sub, ignoreCase = true) && ard.mseSupported -> com.pgpony.android.crypto.card.CardSlot.AUTHENTICATION
            ard.authFingerprint.equals(sub, ignoreCase = true) ->
                return ProviderCardOpStore.CompletedOp.AgreeFailed(
                    X25519Agreement.Refusal.KEY_UNAVAILABLE.code,
                    "This key sits in the card's authentication slot, and this card can't decrypt with that slot."
                )
            else -> throw OpenPgpCardException.Malformed(getString(R.string.provider_cardop_wrong_card))
        }
        ringForSlot(sub)
        val points = try {
            X25519Agreement.splitPoints(op.input)
        } catch (e: X25519Agreement.RefusedException) {
            return ProviderCardOpStore.CompletedOp.AgreeFailed(e.refusal.code, e.message ?: e.refusal.code)
        }
        session.verify(com.pgpony.android.crypto.card.OpenPgpCard.PW1_OTHER, pinBytes)
        val out = ByteArray(points.size * X25519Agreement.POINT_LEN)
        for ((n, point) in points.withIndex()) {
            val answer = session.decipher(com.pgpony.android.crypto.card.EcdhCipherData.cipherDoForPoint(point), slot)
            val secret = X25519Agreement.cardSecret(answer)
            answer.fill(0)
            if (secret == null || X25519Agreement.isAllZero(secret)) {
                secret?.fill(0)
                out.fill(0)
                return ProviderCardOpStore.CompletedOp.AgreeFailed(
                    X25519Agreement.Refusal.AGREEMENT_FAILED.code,
                    if (secret == null) "The card's answer was not an X25519 shared secret." else "The shared secret was all zero"
                )
            }
            System.arraycopy(secret, 0, out, n * X25519Agreement.POINT_LEN, X25519Agreement.POINT_LEN)
            secret.fill(0)
        }
        return ProviderCardOpStore.CompletedOp.Agreed(out)
    }

    private fun x25519ClientLabel(pkg: String?): String {
        if (pkg.isNullOrEmpty()) return ""
        return try {
            packageManager.getApplicationLabel(packageManager.getApplicationInfo(pkg, 0)).toString()
        } catch (_: android.content.pm.PackageManager.NameNotFoundException) {
            pkg
        }
    }

    /** Back on the main thread with the operation's outcome. */
    private fun onCardResult(result: Result<ProviderCardOpStore.CompletedOp>) {
        // 4.7.0 (item 28): the refused overlap; the operation already running reports itself.
        if (result.exceptionOrNull() === busyRefusal) {
            if (!lastOpOverUsb) reader?.rearm()
            return
        }
        working.value = false
        inFlight.set(false)
        val overUsb = lastOpOverUsb
        lastOpOverUsb = false
        result.fold(
            onSuccess = { completedOp ->
                if (CardPinCache.isEnabled() && currentPin.isNotEmpty()) {
                    CardPinCache.remember(currentPin)
                }
                ProviderCardOpStore.complete(opKey, completedOp)
                // #61: return the client's original request so it re-calls the
                // service (which then returns the completed op), not a bare OK.
                setResult(Activity.RESULT_OK, Intent(apiData ?: Intent()))
                // 4.1.0 - by the time this runs the reader has already waited
                // for the card to leave the field (see CARD_RELEASE_MAX_WAIT_MS
                // and the 4.0.5 note below). Only a short settle remains, to
                // cover the gap between the last presence probe and the tag
                // actually being out of range.
                //
                // 4.0.5, kept for the record: finish() runs onStop, which
                // disables reader mode. A tag in the field with no reader
                // attached goes straight to the platform tag dispatcher,
                // which reads its NDEF record and launches whichever app
                // claims it - on a YubiKey, Yubico Authenticator, appearing
                // right after a decrypt the user asked their mail app for
                // (issue #7). 4.0.5 covered that with a fixed 1.2 s delay,
                // which a key left resting on the phone simply outlives; the
                // reporter still saw Authenticator open on the Thunderbird
                // path. Waiting on the card itself is the actual fix.
                statusText.value = getString(R.string.provider_cardop_done_remove_card)
                window.decorView.postDelayed({ finish() }, CARD_RELEASE_SETTLE_MS)
            },
            onFailure = { e ->
                when (e) {
                    is OpenPgpCardException.WrongPin -> {
                        CardPinCache.clear()
                        errorText.value = getString(
                            if (overUsb) R.string.provider_cardop_wrong_pin_usb else R.string.provider_cardop_wrong_pin,
                            e.triesRemaining
                        )
                    }
                    is OpenPgpCardException.TagLost ->
                        errorText.value = getString(
                            if (overUsb) R.string.provider_cardop_usb_lost else R.string.provider_cardop_tag_lost
                        )
                    else ->
                        errorText.value = ErrorText.localize(this, e.message)
                            ?: getString(R.string.provider_cardop_generic_error)
                }
                statusText.value = getString(R.string.provider_cardop_waiting)
                // Reader mode stays engaged; arm for the next tap.
                reader?.rearm()
            }
        )
    }

    private fun cancel() {
        ProviderCardOpStore.abandon(opKey)
        setResult(Activity.RESULT_CANCELED)
        finish()
    }


    /** 4.6.0 (item 17.7): ignore touches delivered through an obscuring overlay. */
    override fun dispatchTouchEvent(ev: android.view.MotionEvent): Boolean {
        if (ProviderWindowGuard.isObscured(ev)) return false
        return super.dispatchTouchEvent(ev)
    }
}
