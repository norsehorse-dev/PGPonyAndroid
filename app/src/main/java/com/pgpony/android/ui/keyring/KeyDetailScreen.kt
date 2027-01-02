// KeyDetailScreen.kt
// PGPony Android — Phase A4a + A4b + A6 + A7 + A7 Fix4
//
// Key-detail surface with full action wiring. Phase A4a built the
// read-only layout and stubbed all actions through a "Coming in next
// update" snackbar; Phase A4b replaced those stubs with real handlers
// (Trust, Contacts, Notes, Share, Default, Upload, Delete); Phase A6
// added the revocation flow; Phase A7 closed out the Export Private
// Key stub with an AlertDialog + biometric gate; Phase A7 Fix4 adds
// the post-biometric result sheet:
//
//   • Export Private Key → AlertDialog warns user about the
//     sensitivity → BiometricGate.authenticate (if available, with
//     PIN/credential fallback on API 30+) → ExportPrivateKeyResultSheet
//     opens with Copy + Save-as-file + Done. Sheet stays open across
//     Copy so users can also Save (or vice versa); Done clears the
//     cached armored bytes from VM state.
//
// MainActivity bumped from ComponentActivity to FragmentActivity in
// A7 to support BiometricPrompt; non-biometric flows are unaffected
// (FragmentActivity extends ComponentActivity).
//
// No stubs remain in KeyDetailScreen after A7.
//
// Navigation:
//   • Entered via route "keyring/{fingerprint}" from MainActivity.
//   • Back arrow dismisses to the Keyring tab.
//   • Delete confirmation → KeyDetailEvent.KeyDeleted → onBack().

package com.pgpony.android.ui.keyring

import android.Manifest
import android.content.pm.PackageManager
// ── A15 preflight fix ──────────────────────────────────────────────
//
// KeyDetailScreen has ~30 R.string.* call sites added during A13
// extraction, but the file's import block was never updated to bring
// `com.pgpony.android.R` into scope, so every R reference came up
// unresolved at compile time. Adding the import here is purely
// additive and gives all existing call sites a working symbol.
import com.pgpony.android.R
import com.pgpony.android.PGPonyApp
import com.pgpony.android.crypto.KeyExpirationService
import com.pgpony.android.crypto.card.OpenPgpCardException
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.size
import androidx.compose.material3.Surface
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.CloudDownload
import androidx.compose.material.icons.filled.CloudUpload
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Usb
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.IosShare
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material.icons.filled.Password
import androidx.compose.material.icons.filled.QrCode2
import androidx.compose.material.icons.filled.Report
import androidx.compose.material.icons.filled.Star
import androidx.compose.material.icons.filled.Sync
import androidx.compose.material.icons.filled.Terminal
import androidx.compose.material.icons.filled.Verified
import androidx.compose.material.icons.filled.VpnKey
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material.icons.filled.Block
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import com.pgpony.android.saf.findDocumentCreatorHost
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.SnackbarDuration
import androidx.compose.material3.SnackbarResult
import androidx.compose.material3.Text
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import com.pgpony.android.ui.components.PassphraseVisibilityToggle
import com.pgpony.android.ui.util.keepsKeyboard
import com.pgpony.android.provider.rememberProviderAutoFocus
import androidx.compose.ui.focus.focusRequester
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun KeyDetailScreen(
    fingerprint: String,
    viewModel: KeyDetailViewModel,
    onBack: () -> Unit,
    onChangeCardPin: () -> Unit = {},
    onEncryptToKey: (String) -> Unit = {},
    onDecryptWithKey: (String) -> Unit = {}
) {
    val state by viewModel.state.collectAsState()
    val clipboard = LocalClipboardManager.current
    val context = LocalContext.current
    val snackbarHostState = remember { SnackbarHostState() }
    // Phase A4b — scope for one-off snackbar emissions from non-suspend
    // Composable callbacks (e.g. the QR copy button: we want feedback
    // immediately after writing to the clipboard without round-tripping
    // through the VM's state machine).
    val scope = rememberCoroutineScope()
    // 4.6.0 (item 16): the "SSH from Termux" setup sheet.
    var showSshTermux by remember { mutableStateOf(false) }
    // #63 (CertainBot): one-time hint that the header avatar is a shortcut.
    // 4.6.0: one hint per kind (a key pair's avatar decrypts, a public key's
    // encrypts), kept as TooltipState flags so Settings > Reset tips shows
    // them again. The old single flag hid the key-pair hint once the
    // public-key one had shown, and Reset tips did not clear it.
    LaunchedEffect(state.key?.fingerprint) {
        val k = state.key ?: return@LaunchedEffect
        val prefs = context.getSharedPreferences("pgpony_prefs", android.content.Context.MODE_PRIVATE)
        val tips = com.pgpony.android.ui.components.TooltipState(prefs)
        val tipKey = if (k.isOwnKey) "kd_avatar_keypair" else "kd_avatar_public"
        if (tips.shouldShow(tipKey)) {
            tips.markShown(tipKey)
            snackbarHostState.showSnackbar(
                context.getString(
                    if (k.isOwnKey) R.string.kd_avatar_hint_decrypt else R.string.kd_avatar_hint_encrypt
                )
            )
        }
    }
    // 4.0.0 Phase 5a — multi-server publish sheet overlay flag.
    var showPublish by androidx.compose.runtime.remember { androidx.compose.runtime.mutableStateOf(false) }

    // Phase A9 Fix1 — pendingContactAction + contactPermissionLauncher
    // removed. The Compose launcher crashed on FragmentActivity-hosted
    // activities due to the 16-bit request code limit. Each call site
    // now passes its own follow-up action as a closure to
    // MainActivity.requestRuntimePermission, so the
    // shared-launcher-with-state-flag pattern isn't needed.
    val activity = context as? com.pgpony.android.MainActivity

    // 4.8.0 (#71): one edit the primary signs on the security key, over NFC or
    // USB. During the tap the key's rings are loaded, a CardPrimarySigner is
    // opened (it checks that the card's Signature slot holds the primary) and
    // [edit] runs with it; every signature verifies the PIN again right before
    // it, as card data signing does. The PIN bytes are wiped afterwards.
    val cardEditPairFirst = stringResource(R.string.card_sign_pair_first)
    val cardEditNoLink = stringResource(R.string.card_scan_nfc_unavailable)
    fun <T> runCardPrimaryEdit(
        pin: String,
        onStarted: () -> Unit,
        onFailure: (Throwable) -> Unit,
        onDone: (T) -> Unit,
        edit: (
            com.pgpony.android.crypto.PrimarySigner,
            org.bouncycastle.openpgp.PGPPublicKeyRing,
            org.bouncycastle.openpgp.PGPSecretKeyRing?
        ) -> T
    ) {
        val fp = state.key?.fingerprint ?: run {
            onFailure(IllegalStateException(cardEditPairFirst))
            return
        }
        val pinBytes = pin.toByteArray(Charsets.UTF_8)
        onStarted()
        val started = activity?.startCardOperation({ session ->
            session.select()
            val repo = PGPonyApp.instance.keyRepository
            val pub = repo.loadPublicKeyRing(fp) ?: throw OpenPgpCardException.Malformed(cardEditPairFirst)
            val sec = repo.loadSecretKeyRing(fp)
            val signer = com.pgpony.android.crypto.card.CardPrimarySigner.open(session, pinBytes, pub.publicKey)
            com.pgpony.android.crypto.card.CardPrimarySigner.unwrapping { edit(signer, pub, sec) }
        }) { result ->
            activity.stopCardScan()
            java.util.Arrays.fill(pinBytes, 0)
            result.onSuccess(onDone).onFailure(onFailure)
        }
        if (started != true) {
            java.util.Arrays.fill(pinBytes, 0)
            onFailure(IllegalStateException(cardEditNoLink))
        }
    }

    // Fire the initial load whenever the fingerprint arg changes.
    LaunchedEffect(fingerprint) {
        viewModel.load(fingerprint)
    }

    // Phase A4b — pop the back stack after delete confirmation succeeds.
    LaunchedEffect(viewModel) {
        viewModel.events.collect { event ->
            when (event) {
                KeyDetailEvent.KeyDeleted -> onBack()
            }
        }
    }

    // Surface coming-soon stubs (Export Private Key + Revoke Key in A4b)
    // as transient snackbars.
    LaunchedEffect(state.comingSoonLabel) {
        val label = state.comingSoonLabel ?: return@LaunchedEffect
        snackbarHostState.showSnackbar("$label — coming in a later update")
        viewModel.dismissComingSoon()
    }

    // Phase A4b — success snackbar surface for write actions.
    LaunchedEffect(state.successMessage) {
        val msg = state.successMessage ?: return@LaunchedEffect
        snackbarHostState.showSnackbar(msg)
        viewModel.clearSuccess()
    }

    // Surface any error from key-load / QR-encode / write actions.
    LaunchedEffect(state.errorMessage) {
        val msg = state.errorMessage ?: return@LaunchedEffect
        snackbarHostState.showSnackbar(msg)
        viewModel.clearError()
    }

    // 4.5.3 (#57): offer to restore a key whose secure storage the OS wiped.
    // Re-offered each time the screen is opened while the key still needs it.
    LaunchedEffect(state.needsRecovery, state.showRecoveryDialog) {
        if (state.needsRecovery && !state.showRecoveryDialog) {
            val res = snackbarHostState.showSnackbar(
                message = context.getString(R.string.key_detail_recovery_snackbar),
                actionLabel = context.getString(R.string.key_detail_recovery_restore),
                duration = SnackbarDuration.Long
            )
            if (res == SnackbarResult.ActionPerformed) viewModel.showRecoveryDialog()
        }
    }

    // Phase A4b — central action dispatcher. The section composables
    // unchanged from A4a still emit string labels via their
    // onComingSoon callbacks; this dispatcher maps those labels to
    // the appropriate real handler. Remaining stubs (Export, Revoke)
    // route back to viewModel.showComingSoon for the snackbar.
    val dispatchAction: (String) -> Unit = { actionId ->
        // Phase A13: action IDs are now stable English routing keys
        // (KeyDetailActionIds.*) rather than user-facing labels. The
        // displayed labels come from stringResource() in the action-row
        // call sites; the routing key passed here is decoupled from
        // the display label so localization doesn't break dispatch.
        when (actionId) {
            KeyDetailActionIds.CHANGE_TRUST -> viewModel.showTrustSheet()
            KeyDetailActionIds.ADD_NOTES, KeyDetailActionIds.EDIT_NOTES -> viewModel.showNotesSheet()
            KeyDetailActionIds.LINK_CONTACT -> ensureContactsPermission(
                context,
                onAlreadyGranted = { viewModel.showContactPicker() },
                onNeedRequest = {
                    // A9 Fix1 — use MainActivity helper with the Link
                    // follow-up captured as a closure. Replaces the
                    // broken Compose-launcher + pendingContactAction
                    // dispatch pattern.
                    activity?.requestRuntimePermission(
                        Manifest.permission.READ_CONTACTS
                    ) { granted ->
                        if (granted) {
                            viewModel.showContactPicker()
                        } else {
                            viewModel.reportContactsPermissionDenied()
                        }
                    }
                }
            )
            KeyDetailActionIds.AUTO_MATCH_EMAIL -> ensureContactsPermission(
                context,
                onAlreadyGranted = { viewModel.autoMatchByEmail() },
                onNeedRequest = {
                    // A9 Fix1 — same pattern as Link to Contact above.
                    activity?.requestRuntimePermission(
                        Manifest.permission.READ_CONTACTS
                    ) { granted ->
                        if (granted) {
                            viewModel.autoMatchByEmail()
                        } else {
                            viewModel.reportContactsPermissionDenied()
                        }
                    }
                }
            )
            KeyDetailActionIds.UNLINK_CONTACT      -> viewModel.showUnlinkConfirm()
            // Phase A8.6 — Share Public Key now opens a result sheet
            // with Copy + Save-as-file options (matching the private
            // key flow's UX shape minus the warning + biometric gate).
            KeyDetailActionIds.SHARE_PUBLIC_KEY    -> {
                val armored = viewModel.armoredPublicKeyForShare()
                if (armored != null) {
                    viewModel.showExportPublicResult(armored)
                } else {
                    scope.launch {
                        snackbarHostState.showSnackbar(
                            context.getString(R.string.key_detail_status_pub_export_failed)
                        )
                    }
                }
            }
            KeyDetailActionIds.SET_AS_DEFAULT  -> viewModel.setAsDefault()
            KeyDetailActionIds.CHANGE_CARD_PIN -> onChangeCardPin()
            // 4.0.0 Phase 5a — the old single-server upload is replaced
            // by the multi-server PublishSheet (per-server checkboxes,
            // verification status, key-type compat warnings).
            KeyDetailActionIds.UPLOAD_TO_KEY_SERVER -> showPublish = true
            KeyDetailActionIds.CHECK_KEY_SERVER -> viewModel.checkKeyServer()
            // 4.0.0 Phase 2 (iOS v7.1.1 F5) — keyserver refresh-and-merge.
            KeyDetailActionIds.REFRESH_KEY_SERVER -> viewModel.refreshFromKeyServer()
            KeyDetailActionIds.DELETE_KEY          -> viewModel.showDeleteConfirm()
            // Phase A6 — Revoke Key now wires to the real flow. Pre-A6
            // this was a stub routing to viewModel.showComingSoon.
            KeyDetailActionIds.REVOKE_KEY          -> viewModel.showRevokeSheet()
            // Phase A8.6 — Export Revocation Certificate now goes
            // through the same RevocationResultSheet as the
            // post-revoke flow, so both entry points produce the same
            // Copy + Save-As-File UX. The VM helper fetches the
            // stored cert and toggles the sheet state in one call.
            KeyDetailActionIds.EXPORT_REVOCATION_CERT -> {
                scope.launch {
                    val opened = viewModel.showRevocationCertResult()
                    if (!opened) {
                        snackbarHostState.showSnackbar(
                            context.getString(R.string.key_detail_status_no_revocation_cert)
                        )
                    }
                }
            }
            // Phase A7 — Export Private Key now wires to the real flow.
            // showExportPrivateConfirm flips the state flag; the actual
            // AlertDialog is rendered below alongside the other dialogs,
            // and confirms route through BiometricGate before the Intent.
            KeyDetailActionIds.EXPORT_PRIVATE_KEY -> viewModel.showExportPrivateConfirm()
            KeyDetailActionIds.CHANGE_PASSPHRASE -> viewModel.showChangePassphraseSheet()
            KeyDetailActionIds.MOVE_TO_CARD -> viewModel.openMoveToCardSheet()
            // Fallback — non-routing IDs (shouldn't happen since the
            // action menu only emits known IDs, but kept for safety).
            // showComingSoon receives the raw ID rather than a localized
            // label because routing IDs are intentionally English.
            else -> viewModel.showComingSoon(actionId)
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(stringResource(R.string.key_detail_title)) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(
                            imageVector = Icons.AutoMirrored.Filled.ArrowBack,
                            contentDescription = stringResource(R.string.key_detail_back_cd)
                        )
                    }
                },
                // §5.6.2 (#36): QR + overflow menu replace the QR/Actions/Danger
                // scroll sections. Menu items reuse the same dispatchAction ids.
                actions = {
                    val menuKey = state.key
                    var menuOpen by remember { mutableStateOf(false) }
                    IconButton(onClick = { viewModel.showQR() }) {
                        Icon(Icons.Filled.QrCode2, contentDescription = stringResource(R.string.key_detail_show_qr_cd))
                    }
                    if (menuKey != null) {
                        IconButton(onClick = { menuOpen = true }) {
                            Icon(Icons.Filled.MoreVert, contentDescription = stringResource(R.string.key_detail_actions_menu_cd))
                        }
                        DropdownMenu(expanded = menuOpen, onDismissRequest = { menuOpen = false }) {
                            if (menuKey.isCardBacked) {
                                DropdownMenuItem(
                                    text = { Text(stringResource(R.string.key_detail_action_change_card_pin)) },
                                    leadingIcon = { Icon(Icons.Filled.Password, null) },
                                    onClick = { menuOpen = false; dispatchAction(KeyDetailActionIds.CHANGE_CARD_PIN) }
                                )
                            }
                            if (menuKey.isKeyPair) {
                                // #45: yellow warning signal on the sensitive export.
                                DropdownMenuItem(
                                    text = {
                                        Text(
                                            stringResource(R.string.key_detail_action_export_private_key),
                                            color = androidx.compose.ui.graphics.Color(0xFFF59E0B)
                                        )
                                    },
                                    leadingIcon = {
                                        Icon(
                                            Icons.Filled.VpnKey,
                                            null,
                                            tint = androidx.compose.ui.graphics.Color(0xFFF59E0B)
                                        )
                                    },
                                    onClick = { menuOpen = false; dispatchAction(KeyDetailActionIds.EXPORT_PRIVATE_KEY) }
                                )
                            }
                            // 4.7.0 RC4 (item 13, #71): gpg's keytocard.
                            if (menuKey.isKeyPair && !menuKey.isV6Key && !menuKey.algorithm.isCompositeSign) {
                                DropdownMenuItem(
                                    text = { Text(stringResource(R.string.move_to_card_menu)) },
                                    leadingIcon = { Icon(Icons.Filled.Usb, null) },
                                    onClick = { menuOpen = false; dispatchAction(KeyDetailActionIds.MOVE_TO_CARD) }
                                )
                            }
                            // 4.7.0 (item 51, #86): re-sign with a current hash.
                            // 4.8.0 (#71): also with the primary on the security key.
                            // 4.8.1: and on ML-DSA keys.
                            if ((menuKey.isKeyPair && state.primaryStub == null) ||
                                state.cardPrimaryEdits
                            ) {
                                DropdownMenuItem(
                                    text = { Text(stringResource(R.string.key_detail_refresh_sigs_menu)) },
                                    leadingIcon = { Icon(Icons.Filled.Refresh, null) },
                                    onClick = { menuOpen = false; viewModel.openRefreshSigs() }
                                )
                            }
                            // 4.7.0 (item 31, #79): certify someone else's key.
                            // 4.8.2 (item 5, #126): or another key of your own.
                            if (state.canCertify) {
                                DropdownMenuItem(
                                    text = { Text(stringResource(R.string.key_detail_action_certify)) },
                                    leadingIcon = { Icon(Icons.Filled.Verified, null) },
                                    onClick = { menuOpen = false; viewModel.openCertifySheet() }
                                )
                            }
                            if (menuKey.isKeyPair && !menuKey.isCardBacked) {
                                DropdownMenuItem(
                                    text = { Text(stringResource(R.string.key_detail_action_change_passphrase)) },
                                    leadingIcon = { Icon(Icons.Filled.Password, null) },
                                    onClick = { menuOpen = false; dispatchAction(KeyDetailActionIds.CHANGE_PASSPHRASE) }
                                )
                            }
                            // 4.6.0 (item 16): the authorized_keys line for the
                            // key's SSH authentication subkey.
                            state.sshPublicKey?.let { line ->
                                DropdownMenuItem(
                                    text = { Text(stringResource(R.string.key_detail_action_copy_ssh_key)) },
                                    leadingIcon = { Icon(Icons.Filled.Terminal, null) },
                                    onClick = {
                                        menuOpen = false
                                        clipboard.setText(AnnotatedString(line))
                                        scope.launch {
                                            snackbarHostState.showSnackbar(context.getString(R.string.key_detail_ssh_key_copied))
                                        }
                                    }
                                )
                                DropdownMenuItem(
                                    text = { Text(stringResource(R.string.key_detail_action_ssh_setup)) },
                                    leadingIcon = { Icon(Icons.Filled.Terminal, null) },
                                    onClick = { menuOpen = false; showSshTermux = true }
                                )
                            }
                            if (menuKey.isKeyPair && !menuKey.isDefault) {
                                DropdownMenuItem(
                                    text = { Text(stringResource(R.string.key_detail_action_set_as_default)) },
                                    leadingIcon = { Icon(Icons.Filled.Star, null) },
                                    onClick = { menuOpen = false; dispatchAction(KeyDetailActionIds.SET_AS_DEFAULT) }
                                )
                            }
                            // 4.6.0 (item 10): every key-server item is hidden
                            // while offline, like the ActionRows it replaced.
                            val online = !com.pgpony.android.network.OfflineMode.enabled
                            // 4.6.0 (item 9): stays after the first upload, as
                            // "Update on Key Servers", so later edits can be published.
                            if (menuKey.isKeyPair && online) {
                                DropdownMenuItem(
                                    text = {
                                        Text(stringResource(
                                            if (menuKey.keyServerUploaded) R.string.key_detail_action_update_key_servers
                                            else R.string.key_detail_action_upload_to_key_server
                                        ))
                                    },
                                    leadingIcon = { Icon(Icons.Filled.CloudUpload, null) },
                                    onClick = { menuOpen = false; dispatchAction(KeyDetailActionIds.UPLOAD_TO_KEY_SERVER) }
                                )
                            }
                            if (online) {
                                DropdownMenuItem(
                                    text = { Text(stringResource(R.string.key_detail_action_check_key_server)) },
                                    leadingIcon = { Icon(Icons.Filled.CloudDownload, null) },
                                    onClick = { menuOpen = false; dispatchAction(KeyDetailActionIds.CHECK_KEY_SERVER) }
                                )
                                DropdownMenuItem(
                                    text = { Text(stringResource(R.string.key_detail_action_refresh_key_server)) },
                                    leadingIcon = { Icon(Icons.Filled.Sync, null) },
                                    onClick = { menuOpen = false; dispatchAction(KeyDetailActionIds.REFRESH_KEY_SERVER) }
                                )
                            }
                            HorizontalDivider()
                            if (menuKey.isKeyPair && menuKey.isRevoked) {
                                DropdownMenuItem(
                                    text = { Text(stringResource(R.string.key_detail_action_export_revocation_cert)) },
                                    leadingIcon = { Icon(Icons.Filled.IosShare, null) },
                                    onClick = { menuOpen = false; dispatchAction(KeyDetailActionIds.EXPORT_REVOCATION_CERT) }
                                )
                            } else if (menuKey.isKeyPair && state.primaryStub == null) {
                                // 4.7.0 (item 22): revoking needs the primary's secret.
                                DropdownMenuItem(
                                    text = { Text(stringResource(R.string.key_detail_action_revoke_key), color = MaterialTheme.colorScheme.error) },
                                    leadingIcon = { Icon(Icons.Filled.Report, null, tint = MaterialTheme.colorScheme.error) },
                                    onClick = { menuOpen = false; dispatchAction(KeyDetailActionIds.REVOKE_KEY) }
                                )
                            }
                            if (!DestructiveActionsDisabled.isEnabled(context)) {
                                DropdownMenuItem(
                                    text = { Text(stringResource(R.string.key_detail_action_delete_key), color = MaterialTheme.colorScheme.error) },
                                    leadingIcon = { Icon(Icons.Filled.Delete, null, tint = MaterialTheme.colorScheme.error) },
                                    onClick = { menuOpen = false; dispatchAction(KeyDetailActionIds.DELETE_KEY) }
                                )
                            }
                        }
                    }
                }
            )
        },
        snackbarHost = { SnackbarHost(snackbarHostState) }
    ) { padding ->
        when {
            state.isLoading -> LoadingBody(padding = padding)
            state.notFound  -> NotFoundBody(padding = padding)
            state.key != null -> LoadedBody(
                padding = padding,
                state = state,
                onCopyFingerprint = {
                    clipboard.setText(AnnotatedString(state.key!!.fingerprint))
                    viewModel.copyFingerprintFeedback()
                },
                onCopyEmail = { email ->
                    clipboard.setText(AnnotatedString(email))
                    scope.launch { snackbarHostState.showSnackbar(context.getString(R.string.key_detail_email_copied)) }
                },
                onShowQR = { viewModel.showQR() },
                // Phase A4b — dispatcher replaces the bare onComingSoon
                onComingSoon = dispatchAction,
                onEditExpiry = { viewModel.showExpirySheet() },
                onAddSubkey = { viewModel.showAddSubkeySheet() },
                onRevokeSubkey = { viewModel.showSubkeyRevokeSheet(it) },
                onRemoveSubkey = { viewModel.requestSubkeyRemove(it) },
                onChangeSubkeyExpiry = { viewModel.showSubkeyExpirySheet(it) },
                onCopyKeyId = { id ->
                    clipboard.setText(AnnotatedString(id))
                    scope.launch { snackbarHostState.showSnackbar(context.getString(R.string.key_detail_key_id_copied)) }
                },
                onAddUserId = { viewModel.showAddUserIdSheet() },
                onMakePrimaryUserId = { uid -> viewModel.requestUserIdAction(uid, UserIdActionRequest.Kind.MAKE_PRIMARY) },
                onRevokeUserId = { uid -> viewModel.requestUserIdAction(uid, UserIdActionRequest.Kind.REVOKE) },
                onRemoveUserId = { uid -> viewModel.requestUserIdAction(uid, UserIdActionRequest.Kind.REMOVE) },
                onEncryptToKey = onEncryptToKey,
                onDecryptWithKey = onDecryptWithKey,
                onEditNotations = { viewModel.showNotationsSheet() },
                // RC3 §N (#34)
                onToggleFallback = { fp -> viewModel.toggleFallback(fp) },
                onMoveFallback = { fp, delta -> viewModel.moveFallback(fp, delta) },
                onPickSigningDefault = { slot, fp -> viewModel.setSigningDefault(slot, fp) },
                onStrictFallbacksChange = { enabled -> viewModel.setStrictFallbacks(enabled) },
                onPickSigningSubkey = { fp -> viewModel.setSigningSubkey(fp) },
                onPickSshSubkey = { fp -> viewModel.setSshSubkey(fp) },
                onRevokeCertification = { row -> viewModel.requestRevokeCertification(row) },
                onLookUpCertifier = { row -> viewModel.lookUpCertifier(row) }
            )
        }
    }

    // 4.0.0 Phase 5a — multi-server publish sheet. Top-level sibling of
    // the other sheet overlays (was mistakenly nested inside the QR
    // sheet's conditional, so it only rendered while the QR sheet showed
    // — the "upload does nothing" bug).
    if (showPublish) {
        com.pgpony.android.ui.keydetail.PublishSheet(
            fingerprint = fingerprint,
            onDismiss = { showPublish = false }
        )
    }

    // 4.6.0 (item 16): SSH from Termux setup.
    if (showSshTermux) {
        com.pgpony.android.ui.settings.SshTermuxSheet(onDismiss = { showSshTermux = false })
    }

    // QR sheet — overlaid on top of the screen content.
    val keyForSheet = state.key
    if (state.showQRSheet && keyForSheet != null) {
        KeyDetailQRSheet(
            key = keyForSheet,
            qrStore = state.qrStore,
            policy = state.qrPolicy,
            onPolicyChange = viewModel::setQrPolicy,
            // Phase A4b — wire real copy: armored public key to clipboard.
            onCopyArmored = {
                val armored = viewModel.armoredPublicKeyForShare()
                if (armored != null) {
                    clipboard.setText(AnnotatedString(armored))
                    scope.launch {
                        snackbarHostState.showSnackbar(context.getString(R.string.key_detail_status_pub_copied))
                    }
                }
                viewModel.hideQR()
            },
            // Phase A8.6 — QR sheet's Share button now routes through
            // the result sheet so the user gets Copy + Save-as-file
            // options instead of going straight to a text share. The
            // QR sheet itself dismisses; the result sheet takes over.
            onShare = {
                val armored = viewModel.armoredPublicKeyForShare()
                if (armored != null) {
                    viewModel.showExportPublicResult(armored)
                }
                viewModel.hideQR()
            },
            onDismiss = { viewModel.hideQR() }
        )
    }

    // ── Phase A4b: Trust Level sheet ──────────────────────────────────
    val keyForTrust = state.key
    if (state.showTrustSheet && keyForTrust != null) {
        TrustLevelSheet(
            currentTrust = keyForTrust.trustLevel,
            onSelect = { level -> viewModel.setTrustLevel(level) },
            onDismiss = { viewModel.dismissTrustSheet() }
        )
    }

    // ── Phase A4b: Notes editor sheet ─────────────────────────────────
    val keyForNotes = state.key
    if (state.showNotesSheet && keyForNotes != null) {
        NotesEditorSheet(
            initialNotes = keyForNotes.notes,
            onSave = { notes -> viewModel.saveNotes(notes) },
            onDismiss = { viewModel.dismissNotesSheet() }
        )
    }

    // ── Phase A4b: Contact link sheet ─────────────────────────────────
    if (state.showContactSheet) {
        ContactLinkSheet(
            contacts = state.deviceContacts,
            filterEmail = state.contactFilterEmail,
            onSelect = { contact -> viewModel.selectContact(contact) },
            onDismiss = { viewModel.dismissContactSheet() }
        )
    }

    // ── Phase A4b: Unlink contact confirmation ────────────────────────
    if (state.showUnlinkConfirm) {
        val contactName = state.key?.contactName.orEmpty()
        AlertDialog(
            onDismissRequest = { viewModel.dismissUnlinkConfirm() },
            title = { Text(stringResource(R.string.key_detail_unlink_dialog_title)) },
            text = {
                Text(
                    stringResource(
                        R.string.key_detail_unlink_dialog_body_format,
                        contactName.ifBlank { stringResource(R.string.key_detail_unlink_dialog_this_contact_fallback) }
                    )
                )
            },
            confirmButton = {
                TextButton(onClick = { viewModel.unlinkContact() }) {
                    Text(stringResource(R.string.key_detail_unlink_dialog_confirm))
                }
            },
            dismissButton = {
                TextButton(onClick = { viewModel.dismissUnlinkConfirm() }) {
                    Text(stringResource(R.string.common_button_cancel))
                }
            }
        )
    }

    // ── Phase A4b: Delete confirmation ────────────────────────────────
    //
    // RC3 §L (#21): a KEY PAIR now gets DeleteKeySheet — backup offer,
    // required acknowledgement, and (only when the app's biometric lock
    // is on) a biometric gate on the final Delete. Public-only keys are
    // re-importable and keep the lightweight dialog.
    if (state.showDeleteConfirm) {
        val key = state.key
        if (key?.isKeyPair == true) {
            val deleteOwnerLabel = key.userName.ifBlank {
                key.userEmail.ifBlank { key.shortFingerprint }
            }
            DeleteKeySheet(
                keyOwnerLabel = deleteOwnerLabel,
                shortFingerprint = key.shortFingerprint,
                lastBackedUpAt = key.lastBackedUpAt,
                onSaveBackup = { backupPass ->
                    val armored = viewModel.armoredPrivateKeyForShare(backupPass)
                    if (armored == null) {
                        scope.launch {
                            snackbarHostState.showSnackbar(
                                context.getString(R.string.key_detail_status_priv_file_failed)
                            )
                        }
                    } else {
                        saveArmoredToFile(
                            context = context,
                            scope = scope,
                            snackbarHostState = snackbarHostState,
                            armored = armored,
                            suggestedName = KeyShareIntents.buildExportFilename(
                                ownerLabel = deleteOwnerLabel,
                                shortFingerprint = key.shortFingerprint,
                                suffix = "_private",
                                email = key.userEmail
                            )
                        )
                    }
                },
                onDelete = {
                    deleteWithOptionalBiometricGate(context) { viewModel.deleteKey() }
                },
                // #36 (CertainBot): revoke instead of a bare delete. Closes
                // the delete sheet and opens the existing revoke flow. Hidden
                // for an already-revoked key, where there is nothing to retire.
                onRevokeInstead = if (!key.isRevoked) {
                    {
                        viewModel.dismissDeleteConfirm()
                        viewModel.showRevokeSheet()
                    }
                } else null,
                onDismiss = { viewModel.dismissDeleteConfirm() }
            )
        } else {
            AlertDialog(
                onDismissRequest = { viewModel.dismissDeleteConfirm() },
                title = { Text(stringResource(R.string.key_detail_delete_dialog_title)) },
                text = {
                    // #58: a public key goes to Recently Deleted like a key
                    // pair does, so the dialog says so instead of "cannot be
                    // undone".
                    Text(
                        stringResource(
                            R.string.key_detail_delete_dialog_body_public_only,
                            com.pgpony.android.data.repository.KeyRepository.RECYCLE_BIN_RETENTION_DAYS
                        )
                    )
                },
                confirmButton = {
                    TextButton(
                        onClick = { viewModel.deleteKey() },
                        colors = ButtonDefaults.textButtonColors(
                            contentColor = MaterialTheme.colorScheme.error
                        )
                    ) {
                        Text(stringResource(R.string.key_detail_delete_dialog_confirm))
                    }
                },
                dismissButton = {
                    TextButton(onClick = { viewModel.dismissDeleteConfirm() }) {
                        Text(stringResource(R.string.common_button_cancel))
                    }
                }
            )
        }
    }

    // ── Phase A6: Revoke Key sheet ────────────────────────────────────
    //
    // Driven entirely by VM state. The sheet is "smart" in that its
    // Revoke button calls back here, but it doesn't do any DB or crypto
    // work itself — applyRevocation() on the VM is the single chokepoint.
    val keyForRevoke = state.key
    if (state.showRevokeSheet && keyForRevoke != null) {
        val ownerLabel = keyForRevoke.userName.ifBlank {
            keyForRevoke.userEmail.ifBlank { keyForRevoke.shortFingerprint }
        }
        RevokeKeySheet(
            keyOwnerLabel = ownerLabel,
            isProcessing = state.isRevoking,
            errorMessage = state.revokeError,
            onRevoke = { reason, comment, passphrase ->
                viewModel.applyRevocation(reason, comment, passphrase)
            },
            onDismiss = { viewModel.dismissRevokeSheet() }
        )
    }

    // ── item 16 (#54): subkey revoke sheet (reuses RevokeKeySheet) ─────
    val subkeyRevokeTarget = state.subkeyRevokeTarget
    if (state.showSubkeyRevokeSheet && subkeyRevokeTarget != null) {
        // 4.8.0 (#71): with the primary on the security key, the 0x28 is signed
        // there. The last encryption subkey is confirmed before the tap.
        var pendingCardSubkeyRevoke by remember(subkeyRevokeTarget) { mutableStateOf<(() -> Unit)?>(null) }
        RevokeKeySheet(
            keyOwnerLabel = subkeyRevokeTarget.algorithmLabel + " · " + subkeyRevokeTarget.keyId,
            isProcessing = state.subkeyRevokeInFlight,
            errorMessage = state.subkeyRevokeError,
            onRevoke = { reason, comment, passphrase ->
                if (state.cardPrimaryEdits) {
                    val subFp = subkeyRevokeTarget.fingerprint
                    val doRevoke = {
                        runCardPrimaryEdit<com.pgpony.android.crypto.SignedEdit>(
                            pin = passphrase.orEmpty(),
                            onStarted = { viewModel.onCardSubkeyRevokeStarted() },
                            onFailure = { viewModel.onCardSubkeyRevokeFailure(it) },
                            onDone = { viewModel.onCardSubkeyRevoked(it) }
                        ) { signer, pub, sec ->
                            val target = pub.publicKeys.asSequence().firstOrNull {
                                !com.pgpony.android.crypto.BcPqcCompat.isMasterKey(it) && org.bouncycastle.util.encoders.Hex.toHexString(it.fingerprint)
                                    .equals(subFp, ignoreCase = true)
                            } ?: throw com.pgpony.android.crypto.RevocationError.UnsupportedKey("Subkey not found in supplied ring")
                            com.pgpony.android.crypto.RevocationService.shared.revokeSubkeyWith(
                                signer, pub, sec, target.keyID, reason, comment
                            )
                        }
                    }
                    if (state.subkeyRevokeLastEncryption) {
                        pendingCardSubkeyRevoke = doRevoke
                    } else {
                        doRevoke()
                    }
                } else {
                    viewModel.revokeSubkey(reason, comment, passphrase)
                }
            },
            onDismiss = { viewModel.dismissSubkeyRevokeSheet() },
            cardPin = state.cardPrimaryEdits
        )
        pendingCardSubkeyRevoke?.let { confirmed ->
            AlertDialog(
                onDismissRequest = { pendingCardSubkeyRevoke = null },
                title = { Text(stringResource(R.string.key_detail_subkey_last_enc_title)) },
                text = { Text(stringResource(R.string.key_detail_subkey_last_enc_body)) },
                confirmButton = {
                    TextButton(onClick = { pendingCardSubkeyRevoke = null; confirmed() }) {
                        Text(stringResource(R.string.key_detail_subkey_last_enc_action))
                    }
                },
                dismissButton = {
                    TextButton(onClick = { pendingCardSubkeyRevoke = null }) {
                        Text(stringResource(R.string.common_button_cancel))
                    }
                }
            )
        }
    }

    // ── item 16 (#54): local remove confirmation ──────────────────────
    val subkeyRemoveTarget = state.subkeyRemoveTarget
    if (subkeyRemoveTarget != null) {
        AlertDialog(
            onDismissRequest = { viewModel.dismissSubkeyRemove() },
            title = { Text(stringResource(R.string.key_detail_subkey_remove_confirm_title)) },
            text = {
                Column {
                    Text(stringResource(R.string.key_detail_subkey_remove_confirm_body))
                    if (!subkeyRemoveTarget.isRevoked) {
                        // #36: same shape as the key delete sheet's revoke-instead button,
                        // full width with the Block icon, so the two read alike.
                        Spacer(Modifier.height(12.dp))
                        OutlinedButton(
                            onClick = { viewModel.revokeSubkeyInstead() },
                            enabled = !state.subkeyRemoveInFlight,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Icon(
                                imageVector = Icons.Filled.Block,
                                contentDescription = null,
                                modifier = Modifier.size(18.dp)
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(stringResource(R.string.key_detail_subkey_revoke_instead_button))
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        deleteWithOptionalBiometricGate(
                            context,
                            title = context.getString(R.string.key_detail_subkey_remove_biometric_title),
                            subtitle = context.getString(R.string.key_detail_subkey_remove_biometric_subtitle)
                        ) { viewModel.confirmSubkeyRemove() }
                    },
                    enabled = !state.subkeyRemoveInFlight
                ) {
                    Text(stringResource(R.string.key_detail_subkey_remove_confirm_action))
                }
            },
            dismissButton = {
                TextButton(
                    onClick = { viewModel.dismissSubkeyRemove() },
                    enabled = !state.subkeyRemoveInFlight
                ) {
                    Text(stringResource(R.string.common_button_cancel))
                }
            }
        )
    }

    // ── item 16 (#54): last-encryption-subkey warning ─────────────────
    if (state.lastEncryptionWarning != null) {
        AlertDialog(
            onDismissRequest = { viewModel.dismissLastEncryptionSubkey() },
            title = { Text(stringResource(R.string.key_detail_subkey_last_enc_title)) },
            text = { Text(stringResource(R.string.key_detail_subkey_last_enc_body)) },
            confirmButton = {
                TextButton(onClick = { viewModel.confirmLastEncryptionSubkey() }) {
                    Text(stringResource(R.string.key_detail_subkey_last_enc_action))
                }
            },
            dismissButton = {
                TextButton(onClick = { viewModel.dismissLastEncryptionSubkey() }) {
                    Text(stringResource(R.string.common_button_cancel))
                }
            }
        )
    }

    // ── 4.7.0 (item 51, #86): refresh self-signatures ──────────────────
    if (state.showRefreshSigs) {
        var refreshPass by remember { mutableStateOf("") }
        var refreshPassShown by remember { mutableStateOf(false) }
        // 4.8.0 RC8 (#86): Refresh, shared by its button and the keyboard's
        // Done key, so the passphrase can be typed and sent without a tap.
        val submitRefresh: () -> Unit = {
            val pass = refreshPass.ifBlank { null }
            // 4.8.0 (item 4d): the passphrase is used once; a retry starts empty.
            refreshPass = ""
            val onCard = state.cardPrimaryEdits
            deleteWithOptionalBiometricGate(
                context = context,
                title = context.getString(R.string.key_detail_resign_biometric_title),
                subtitle = context.getString(R.string.key_detail_resign_biometric_subtitle)
            ) {
                if (onCard) {
                    // 4.8.0 (#71): the same rebuild as the card expiry change, keeping
                    // every expiry; a signing subkey's binding is passed over.
                    runCardPrimaryEdit<org.bouncycastle.openpgp.PGPPublicKeyRing>(
                        pin = pass.orEmpty(),
                        onStarted = { viewModel.onCardRefreshStarted() },
                        onFailure = { viewModel.onCardRefreshFailure(it) },
                        onDone = { viewModel.onCardRefreshed(it) }
                    ) { signer, pub, _ ->
                        KeyExpirationService.shared.setExpirationWith(
                            signer, pub, null, null, KeyExpirationService.Target.Refresh
                        ).publicRing
                    }
                } else {
                    viewModel.applyRefreshSigs(pass)
                }
            }
        }
        // 4.8.0 RC8 (#86): Done runs Refresh only when something was typed,
        // so an empty field never starts a re-sign from the keyboard.
        val refreshImeDone = androidx.compose.foundation.text.KeyboardActions(onDone = {
            if (!state.refreshSigsInFlight && refreshPass.isNotEmpty()) submitRefresh()
        })
        val refreshImeOptions = androidx.compose.foundation.text.KeyboardOptions(
            keyboardType = androidx.compose.ui.text.input.KeyboardType.Password,
            imeAction = androidx.compose.ui.text.input.ImeAction.Done
        )
        AlertDialog(
            onDismissRequest = { viewModel.dismissRefreshSigs() },
            title = { Text(stringResource(R.string.key_detail_refresh_sigs_title)) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    // 4.8.0 (#86): the hash is a choice now, so the body no longer names SHA-256.
                    Text(stringResource(R.string.key_detail_refresh_sigs_body_hash_choice))
                    // 4.8.0 (#71): a card signs with its own hash, so it gets no choice.
                    if (!state.selfSigHashFixed && !state.cardPrimaryEdits) {
                        SelfSigHashChoice(
                            selected = state.selfSigHash,
                            enabled = !state.refreshSigsInFlight,
                            onSelect = { viewModel.setSelfSigHash(it) }
                        )
                    }
                    // 4.8.0 (#71): the primary signs on the security key; the field takes its PIN.
                    if (state.cardPrimaryEdits) {
                        // 4.8.0 RC8 (#86): the field takes focus and the keyboard
                        // opens when the dialog appears (the #59 helper).
                        val refreshFocus = rememberProviderAutoFocus()
                        OutlinedTextField(
                            value = refreshPass,
                            onValueChange = { refreshPass = it },
                            label = { Text(stringResource(R.string.card_decrypt_pin_label)) },
                            visualTransformation = PasswordVisualTransformation(),
                            keyboardOptions = refreshImeOptions,
                            keyboardActions = refreshImeDone,
                            singleLine = true,
                            enabled = !state.refreshSigsInFlight,
                            modifier = Modifier.keepsKeyboard().fillMaxWidth().focusRequester(refreshFocus)
                        )
                        Text(
                            stringResource(
                                if (state.refreshSigsInFlight) R.string.card_decrypt_hold_card else R.string.key_detail_expiry_card_hint
                            ),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    } else if (state.privateKeyIsProtected) {
                        // 4.8.0 RC8 (#86): as for the PIN above.
                        val refreshFocus = rememberProviderAutoFocus()
                        OutlinedTextField(
                            value = refreshPass,
                            onValueChange = { refreshPass = it },
                            label = { Text(stringResource(R.string.key_detail_expiry_passphrase_label)) },
                            visualTransformation = if (refreshPassShown) VisualTransformation.None else PasswordVisualTransformation(),
                            trailingIcon = { PassphraseVisibilityToggle(refreshPassShown) { refreshPassShown = !refreshPassShown } },
                            keyboardOptions = refreshImeOptions,
                            keyboardActions = refreshImeDone,
                            singleLine = true,
                            enabled = !state.refreshSigsInFlight,
                            modifier = Modifier.keepsKeyboard().fillMaxWidth().focusRequester(refreshFocus)
                        )
                    }
                    state.refreshSigsError?.let {
                        Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                    }
                }
            },
            confirmButton = {
                TextButton(
                    // 4.7.0 RC6 (item 66, #86): the dialog is the confirmation;
                    // the device-auth gate comes before the re-signing.
                    onClick = submitRefresh,
                    enabled = !state.refreshSigsInFlight && (!state.cardPrimaryEdits || refreshPass.isNotEmpty())
                ) { Text(stringResource(R.string.key_detail_refresh_sigs_action)) }
            },
            dismissButton = {
                TextButton(onClick = { viewModel.dismissRefreshSigs() }, enabled = !state.refreshSigsInFlight) {
                    Text(stringResource(R.string.common_button_cancel))
                }
            }
        )
    }

    // ── 4.7.0 (item 61, #88): certifier lookup ──────────────────────────
    state.certifierLookup?.let { lookup ->
        com.pgpony.android.ui.decrypt.SignerLookupSheet(
            state = lookup,
            claimedFingerprint = state.certifierLookupQuery,
            onImport = { viewModel.importCertifier(it) },
            onDismiss = { viewModel.dismissCertifierLookup() },
            forCertifier = true
        )
    }

    // ── Expiration editor sheet ───────────────────────────────────────
    val keyForExpiry = state.key
    if (state.showExpirySheet && keyForExpiry != null) {
        val ownerLabel = keyForExpiry.userName.ifBlank {
            keyForExpiry.userEmail.ifBlank { keyForExpiry.shortFingerprint }
        }
        val cardNfcUnavail = stringResource(R.string.card_scan_nfc_unavailable)
        val cardPairFirst = stringResource(R.string.card_sign_pair_first)
        val cardExpiryFailed = stringResource(R.string.key_detail_expiry_failed)
        val expirySubkey = state.expirySubkey
        val nowMs = System.currentTimeMillis()
        // 4.7.0 RC6 (item 66, #86): Save opens a confirmation first; the
        // change itself runs only after it and the device-auth gate.
        var pendingExpiry by remember { mutableStateOf<PendingExpiryChange?>(null) }
        EditExpirationSheet(
            keyOwnerLabel = ownerLabel,
            // 4.7.0 (item 55): a key pair whose subkeys are on a card signs with
            // the primary here, so it takes the software path.
            isCardBacked = keyForExpiry.isCardBacked && !(keyForExpiry.isKeyPair && state.primaryStub == null),
            isProcessing = state.expiryInFlight,
            errorMessage = state.expiryError,
            subkeyLabel = expirySubkey?.keyId,
            offerCurrentSubkeys = state.subkeys.any { !it.isRevoked && (it.expiresAt == null || it.expiresAt > nowMs) },
            // 4.8.0 RC8 (#86): focus the passphrase field only when there is a passphrase.
            passphraseProtected = state.privateKeyIsProtected,
            onApplySoftware = { expiresAt, passphrase, alsoSubkeys ->
                pendingExpiry = PendingExpiryChange(expiresAt, alsoSubkeys) {
                    viewModel.applyExpirationSoftware(expiresAt, passphrase, alsoSubkeys)
                }
            },
            onApplyCard = { expiresAt, pin, alsoSubkeys ->
                pendingExpiry = PendingExpiryChange(expiresAt, alsoSubkeys, card = true) {
                    val fp = keyForExpiry.fingerprint
                    val target = viewModel.expiryTarget(alsoSubkeys)
                    viewModel.onCardExpiryStarted()
                    val started = activity?.startCardOperation({ session ->
                        session.select()
                        val ring = PGPonyApp.instance.keyRepository.loadPublicKeyRing(fp)
                            ?: throw OpenPgpCardException.Malformed(cardPairFirst)
                        KeyExpirationService.shared.setExpirationCard(
                            session, ring, expiresAt, pin.toByteArray(Charsets.UTF_8), target
                        )
                    }) { result ->
                        activity.stopCardScan()
                        result
                            .onSuccess { viewModel.persistCardExpiry(it.publicRing, expiresAt, target) }
                            .onFailure { e -> viewModel.onCardExpiryFailure(e.message ?: cardExpiryFailed) }
                    }
                    if (started != true) viewModel.onCardExpiryFailure(cardNfcUnavail)
                }
            },
            onDismiss = { viewModel.dismissExpirySheet() }
        )
        pendingExpiry?.let { pending ->
            val resignTitle = stringResource(R.string.key_detail_resign_biometric_title)
            val resignSubtitle = stringResource(R.string.key_detail_resign_biometric_subtitle)
            ConfirmExpiryChangeDialog(
                currentExpiresAtMs = if (expirySubkey != null) expirySubkey.expiresAt else keyForExpiry.expiresAt,
                newExpiresAtEpochSeconds = pending.expiresAtEpochSeconds,
                subkeyLabel = expirySubkey?.keyId,
                userIdCount = state.userIds.count { !it.isRevoked },
                currentSubkeyCount = if (pending.alsoCurrentSubkeys) {
                    state.subkeys.count { !it.isRevoked && (it.expiresAt == null || it.expiresAt > nowMs) }
                } else 0,
                onConfirm = {
                    pendingExpiry = null
                    deleteWithOptionalBiometricGate(
                        context = context,
                        title = resignTitle,
                        subtitle = resignSubtitle,
                        onConfirmed = pending.run
                    )
                },
                onDismiss = { pendingExpiry = null },
                // 4.8.0 (#86): the software path takes the hash picked here; the
                // card's signer fixes its own, so the card path shows no choice.
                hashChoice = if (pending.card || keyForExpiry.algorithm.isCompositeSign || state.selfSigHashFixed) null else state.selfSigHash,
                onHashChoice = { viewModel.setSelfSigHash(it) }
            )
        }
    }

    // ── RC3 §17.2 H: Add Subkey sheet ──────────────────────────────────
    val keyForAddSubkey = state.key
    if (state.showAddSubkeySheet && keyForAddSubkey != null) {
        val addSubkeyOwnerLabel = keyForAddSubkey.userName.ifBlank {
            keyForAddSubkey.userEmail.ifBlank { keyForAddSubkey.shortFingerprint }
        }
        AddSubkeySheet(
            keyOwnerLabel = addSubkeyOwnerLabel,
            isProcessing = state.addSubkeyInFlight,
            errorMessage = state.addSubkeyError,
            isV6 = keyForAddSubkey.isV6Key,
            isCompositeSign = keyForAddSubkey.algorithm.isCompositeSign,
            // 4.8.0 RC10 (#109): an ECDSA key's subkey list starts on its own curve.
            keyAlgorithm = keyForAddSubkey.algorithm,
            // 4.8.0 RC11 (#109): the picker starts on a use the key does not have yet.
            usableSubkeyFlags = state.subkeys.filter { !it.isRevoked && it.issue == null }.map { it.capabilities },
            onApply = { choice, expiresAt, passphrase ->
                viewModel.addSubkey(choice, expiresAt, passphrase)
            },
            // 4.9.0 (item 8)
            existingChoices = state.existingSubkeyChoices,
            onApplyExisting = { pick, expiresAt, passphrase, sourcePassphrase ->
                viewModel.addExistingSubkey(pick, expiresAt, passphrase, sourcePassphrase)
            },
            onDismiss = { viewModel.dismissAddSubkeySheet() },
            // 4.8.0 (#71): a key linked to a security key signs and decrypts there.
            cardLinked = keyForAddSubkey.isCardBacked,
            askPassphrase = state.privateKeyIsProtected,
            onApplyCard = if (!state.cardPrimaryCanAddSubkey) null else ({ choice, expiresAt, pin, passphrase ->
                val type = (choice as? com.pgpony.android.crypto.AddSubkeyChoice.Classical)?.type
                if (type != null) {
                    val lifetime = addSubkeyLifetimeSeconds(expiresAt, System.currentTimeMillis())
                    viewModel.onCardAddSubkeyStarted()
                    // The key pair is made before the tap: RSA 4096 can take longer
                    // than a card should be held to the phone.
                    scope.launch {
                        val pair = try {
                            kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Default) {
                                com.pgpony.android.crypto.ClassicalSubkeyGen.newSubkeyPair(type)
                            }
                        } catch (e: Exception) {
                            viewModel.onCardAddSubkeyFailure(e)
                            return@launch
                        }
                        runCardPrimaryEdit<com.pgpony.android.crypto.SignedEdit>(
                            pin = pin,
                            onStarted = {},
                            onFailure = { viewModel.onCardAddSubkeyFailure(it) },
                            onDone = { viewModel.onCardSubkeyAdded(it) }
                        ) { signer, pub, sec ->
                            // 4.8.6: a key generated on the card (or linked from
                            // a scan) has no secret ring on the phone. Build the
                            // all-stub ring from its public ring so the new
                            // subkey's secret has a ring to go into.
                            val secretRing = sec
                                ?: com.pgpony.android.PGPonyApp.instance.keyRepository
                                    .cardSubkeyAddRing(keyForAddSubkey)
                                ?: throw com.pgpony.android.crypto.ClassicalSubkeyGen.SubkeyAddError(
                                    "No security key is linked to this key"
                                )
                            com.pgpony.android.crypto.ClassicalSubkeyGen.addSubkeyWith(
                                signer = signer,
                                secretRing = secretRing,
                                publicRing = pub,
                                type = type,
                                passphrase = passphrase,
                                expirationSeconds = lifetime,
                                pair = pair
                            )
                        }
                    }
                }
            })
        )
    }

    // ── 4.7.0 RC4 (item 13, #71): Move to Security Key ──────────────────
    val keyForMove = state.key
    if (state.showMoveToCardSheet && keyForMove != null) {
        MoveToCardSheet(
            candidates = state.moveToCardCandidates,
            secretCount = state.moveToCardSecretCount,
            passphraseProtected = state.privateKeyIsProtected,
            isProcessing = state.moveToCardInFlight,
            errorMessage = state.moveToCardError,
            // 4.8.0: the backup comes back to this sheet when the export ends.
            onBackup = { viewModel.backupFromMoveToCard() },
            onMove = { choices, passphrase, adminPin, userPin, removeFromPhone, replace ->
                viewModel.prepareMoveToCard(choices, passphrase) { moves, certificate ->
                    val admin = adminPin.toByteArray(Charsets.UTF_8)
                    val user = userPin.toByteArray(Charsets.UTF_8)
                    val started = activity?.startCardOperation({ session ->
                        com.pgpony.android.crypto.card.KeyToCardService.transfer(session, admin, user, certificate, moves, replace)
                    }) { result ->
                        activity.stopCardScan()
                        java.util.Arrays.fill(admin, 0)
                        java.util.Arrays.fill(user, 0)
                        viewModel.onMoveToCardResult(result, removeFromPhone)
                    }
                    if (started != true) {
                        java.util.Arrays.fill(admin, 0)
                        java.util.Arrays.fill(user, 0)
                        viewModel.onMoveToCardNoLink()
                    }
                }
            },
            onDismiss = { viewModel.dismissMoveToCardSheet() }
        )
    }
    state.moveToCardDone?.let { done ->
        AlertDialog(
            onDismissRequest = { viewModel.dismissMoveToCardDone() },
            title = { Text(stringResource(R.string.move_to_card_done_title)) },
            text = {
                Text(
                    androidx.compose.ui.res.pluralStringResource(
                        if (done.removedFromPhone) R.plurals.move_to_card_done_removed else R.plurals.move_to_card_done_kept,
                        done.moved, done.moved
                    )
                )
            },
            confirmButton = {
                TextButton(onClick = { viewModel.dismissMoveToCardDone() }) { Text(stringResource(R.string.common_button_ok)) }
            }
        )
    }

    // ── 4.7.0 (item 31, #79): certify, done, and withdraw ───────────────
    val keyForCertify = state.key
    if (state.showCertifySheet && keyForCertify != null) {
        val certifyPairFirst = stringResource(R.string.card_sign_pair_first)
        val certifyNoLink = stringResource(R.string.card_scan_nfc_unavailable)
        CertifySheet(
            formattedFingerprint = keyForCertify.formattedFingerprint,
            userIds = state.userIds,
            certifiers = state.certifierChoices,
            isProcessing = state.certifyInFlight,
            errorMessage = state.certifyError,
            onApply = { certifierFp, passphrase, uids, level, expirySeconds, exportable ->
                val certifierEntity = state.certifierChoices.firstOrNull { it.fingerprint == certifierFp }
                // 4.7.0 (item 55): only a key whose primary is on the card signs there.
                if (certifierEntity != null && certifierEntity.isCardBacked && !certifierEntity.isKeyPair) {
                    // 4.7.0 RC4 (item 31): sign on the card, NFC or USB; [passphrase] is the card PIN.
                    val targetFp = keyForCertify.fingerprint
                    val pin = (passphrase ?: "").toByteArray(Charsets.UTF_8)
                    viewModel.onCardCertifyStarted()
                    val started = activity?.startCardOperation({ session ->
                        session.select()
                        val ard = session.getApplicationRelatedData()
                        val repo = PGPonyApp.instance.keyRepository
                        val certifierRing = repo.loadPublicKeyRing(certifierFp)
                            ?: throw OpenPgpCardException.Malformed(certifyPairFirst)
                        val targetRing = repo.loadCertificateRing(targetFp) // 4.9.0 (item 6): ML-DSA too
                            ?: throw OpenPgpCardException.Malformed(certifyPairFirst)
                        com.pgpony.android.crypto.CertificationService.certifyOnCard(
                            session, ard.sigFingerprint, pin, certifierRing, targetRing,
                            uids, level, expirySeconds, exportable
                        )
                    }) { result ->
                        activity.stopCardScan()
                        java.util.Arrays.fill(pin, 0)
                        result
                            .onSuccess { made -> viewModel.onCardCertified(certifierFp, made, uids, exportable) }
                            .onFailure { e -> viewModel.onCardCertifyFailure(e) }
                    }
                    if (started != true) {
                        java.util.Arrays.fill(pin, 0)
                        viewModel.onCardCertifyFailure(IllegalStateException(certifyNoLink))
                    }
                } else {
                    viewModel.certify(certifierFp, passphrase, uids, level, expirySeconds, exportable)
                }
            },
            onDismiss = { viewModel.dismissCertifySheet() }
        )
    }
    state.certifyDoneExportable?.let { exportable ->
        AlertDialog(
            onDismissRequest = { viewModel.dismissCertifyDone() },
            title = { Text(stringResource(R.string.certify_done_title)) },
            text = {
                Text(
                    stringResource(
                        if (exportable) R.string.certify_done_body else R.string.certify_done_body_local
                    )
                )
            },
            confirmButton = {
                Row {
                    // 4.8.0 RC8 (#115): no button when the certification just made
                    // already shows the key as Verified; tapping it would lock in a
                    // manual level that outlives withdrawing the certification.
                    val certifiedNow = state.key?.let { com.pgpony.android.data.CertifiedTrust.verificationFor(it) } != null
                    // 4.8.2 (item 5, #126): never for your own key, which is already Ultimate.
                    if (state.key?.isOwnKey != true &&
                        state.key?.trustLevel != com.pgpony.android.data.TrustLevel.VERIFIED && !certifiedNow
                    ) {
                        TextButton(onClick = { viewModel.markVerifiedAfterCertify() }) {
                            Text(stringResource(R.string.certify_done_mark_verified))
                        }
                    }
                    if (exportable) {
                        TextButton(onClick = {
                            viewModel.dismissCertifyDone()
                            dispatchAction(KeyDetailActionIds.SHARE_PUBLIC_KEY)
                        }) { Text(stringResource(R.string.common_button_share)) }
                    }
                }
            },
            dismissButton = {
                TextButton(onClick = { viewModel.dismissCertifyDone() }) {
                    Text(stringResource(R.string.common_button_close))
                }
            }
        )
    }
    state.certRevokeRequest?.let { row ->
        var certRevokePass by remember(row) { mutableStateOf("") }
        var certRevokeShown by remember(row) { mutableStateOf(false) }
        val local = !row.certification.exportable
        // 4.7.0 RC4 (item 31): a certification made on a card is withdrawn on it.
        val onCard = !local && row.issuer?.let { it.isCardBacked && !it.isKeyPair } == true
        val revokePairFirst = stringResource(R.string.card_sign_pair_first)
        val revokeNoLink = stringResource(R.string.card_scan_nfc_unavailable)
        // 4.8.0 RC8 (#86): Withdraw, shared by its button and the keyboard's Done key.
        val submitCertRevoke: () -> Unit = {
            val issuer = row.issuer
            val target = state.key
            if (onCard && issuer != null && target != null) {
                val pin = certRevokePass.toByteArray(Charsets.UTF_8)
                viewModel.onCardRevokeStarted()
                val started = activity?.startCardOperation({ session ->
                    session.select()
                    val ard = session.getApplicationRelatedData()
                    val repo = PGPonyApp.instance.keyRepository
                    val certifierRing = repo.loadPublicKeyRing(issuer.fingerprint)
                        ?: throw OpenPgpCardException.Malformed(revokePairFirst)
                    val targetRing = repo.loadCertificateRing(target.fingerprint)
                        ?: throw OpenPgpCardException.Malformed(revokePairFirst)
                    com.pgpony.android.crypto.CertificationService.revokeOnCard(
                        session, ard.sigFingerprint, pin, certifierRing, targetRing, row.certification.userId
                    )
                }) { result ->
                    activity.stopCardScan()
                    java.util.Arrays.fill(pin, 0)
                    result
                        .onSuccess { made -> viewModel.onCardRevoked(issuer.fingerprint, made) }
                        .onFailure { e -> viewModel.onCardRevokeFailure(e) }
                }
                if (started != true) {
                    java.util.Arrays.fill(pin, 0)
                    viewModel.onCardRevokeFailure(IllegalStateException(revokeNoLink))
                }
            } else {
                // 4.8.0 (item 4d): the passphrase is used once; a retry starts empty.
                val entered = certRevokePass
                certRevokePass = ""
                viewModel.confirmRevokeCertification(entered.ifBlank { null })
            }
        }
        AlertDialog(
            onDismissRequest = { if (!state.certRevokeInFlight) viewModel.dismissRevokeCertification() },
            title = { Text(stringResource(R.string.key_detail_cert_revoke_title)) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        stringResource(
                            if (local) R.string.key_detail_cert_revoke_body_local else R.string.key_detail_cert_revoke_body,
                            row.certification.userId
                        )
                    )
                    if (!local) {
                        // 4.8.0 RC8 (#86): focus and keyboard when the dialog appears.
                        val certRevokeFocus = rememberProviderAutoFocus()
                        OutlinedTextField(
                            value = certRevokePass,
                            onValueChange = { certRevokePass = it },
                            label = {
                                Text(
                                    stringResource(
                                        if (onCard) R.string.provider_cardop_pin_hint
                                        else R.string.key_detail_userid_action_passphrase_label
                                    )
                                )
                            },
                            // 4.8.0 (item 4d): show or hide for a passphrase only, never a card PIN.
                            visualTransformation = if (certRevokeShown && !onCard) VisualTransformation.None else androidx.compose.ui.text.input.PasswordVisualTransformation(),
                            trailingIcon = if (onCard) null else ({ PassphraseVisibilityToggle(certRevokeShown) { certRevokeShown = !certRevokeShown } }),
                            // 4.8.0 RC8 (#86): Done withdraws once something is typed.
                            keyboardOptions = androidx.compose.foundation.text.KeyboardOptions(
                                keyboardType = androidx.compose.ui.text.input.KeyboardType.Password,
                                imeAction = androidx.compose.ui.text.input.ImeAction.Done
                            ),
                            keyboardActions = androidx.compose.foundation.text.KeyboardActions(onDone = {
                                if (!state.certRevokeInFlight && certRevokePass.isNotEmpty()) submitCertRevoke()
                            }),
                            singleLine = true,
                            enabled = !state.certRevokeInFlight,
                            modifier = Modifier.keepsKeyboard().focusRequester(certRevokeFocus)
                        )
                        if (onCard) {
                            Text(
                                stringResource(R.string.certify_card_hint),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                    state.certRevokeError?.let {
                        Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                    }
                }
            },
            confirmButton = {
                TextButton(
                    onClick = submitCertRevoke,
                    enabled = !state.certRevokeInFlight && (!onCard || certRevokePass.isNotEmpty())
                ) {
                    Text(stringResource(R.string.key_detail_userids_revoke), color = MaterialTheme.colorScheme.error)
                }
            },
            dismissButton = {
                TextButton(onClick = { viewModel.dismissRevokeCertification() }, enabled = !state.certRevokeInFlight) {
                    Text(stringResource(R.string.common_button_cancel))
                }
            }
        )
    }

    // ── RC3 §17.2 I (#29): Add User ID sheet ────────────────────────────
    val keyForAddUserId = state.key
    if (state.showAddUserIdSheet && keyForAddUserId != null) {
        val addUserIdOwnerLabel = keyForAddUserId.userName.ifBlank {
            keyForAddUserId.userEmail.ifBlank { keyForAddUserId.shortFingerprint }
        }
        AddUserIdSheet(
            keyOwnerLabel = addUserIdOwnerLabel,
            isProcessing = state.addUserIdInFlight,
            errorMessage = state.addUserIdError,
            onApply = { userId, makePrimary, passphrase ->
                if (state.cardPrimaryEdits) {
                    // 4.8.0 (#71): the self-certification (0x13) is signed on the card;
                    // [passphrase] is the card PIN.
                    runCardPrimaryEdit<com.pgpony.android.crypto.SignedEdit>(
                        pin = passphrase.orEmpty(),
                        onStarted = { viewModel.onCardAddUserIdStarted() },
                        onFailure = { viewModel.onCardAddUserIdFailure(it) },
                        onDone = { viewModel.onCardUserIdAdded(it, userId, makePrimary) }
                    ) { signer, pub, sec ->
                        com.pgpony.android.crypto.UserIdService.shared.addUserIdWith(signer, sec, pub, userId, makePrimary)
                    }
                } else {
                    viewModel.addUserId(userId, makePrimary, passphrase)
                }
            },
            onDismiss = { viewModel.dismissAddUserIdSheet() },
            cardPin = state.cardPrimaryEdits
        )
    }

    if (state.showChangePassphraseSheet && state.key != null) {
        ChangePassphraseSheet(
            isProtected = state.privateKeyIsProtected,
            isProcessing = state.changePassphraseInFlight,
            errorMessage = state.changePassphraseError,
            onApply = { oldPass, newPass ->
                viewModel.changePassphrase(oldPass, newPass)
            },
            onDismiss = { viewModel.dismissChangePassphraseSheet() }
        )
    }

    // ── §5.6.7 (Play review): edit key notations sheet ──────────────────
    val keyForNotations = state.key
    if (state.showNotationsSheet && keyForNotations != null) {
        val notationsOwnerLabel = keyForNotations.userName.ifBlank {
            keyForNotations.userEmail.ifBlank { keyForNotations.shortFingerprint }
        }
        EditNotationsSheet(
            keyOwnerLabel = notationsOwnerLabel,
            initialNotations = state.notations,
            showPassphraseField = state.privateKeyIsProtected,
            isProcessing = state.notationsInFlight,
            errorMessage = state.notationsError,
            onApply = { notations, passphrase ->
                viewModel.saveNotations(notations, passphrase)
            },
            onDismiss = { viewModel.dismissNotationsSheet() }
        )
    }

    // ── RC3 §17.2 I (#29): revoke / make-primary User ID sheet ──────────
    val pendingUserIdAction = state.userIdAction
    if (pendingUserIdAction != null) {
        val parsedUserId = com.pgpony.android.data.PGPKeyEntity.parseUserID(pendingUserIdAction.userId)
        val userIdDisplayName = parsedUserId.first.ifBlank { parsedUserId.second.ifBlank { pendingUserIdAction.userId } }
        UserIdActionSheet(
            request = pendingUserIdAction,
            displayName = userIdDisplayName,
            isProcessing = state.userIdActionInFlight,
            errorMessage = state.userIdActionError,
            onApply = { passphrase ->
                val request = pendingUserIdAction
                if (state.cardPrimaryEdits && request.kind != UserIdActionRequest.Kind.REMOVE) {
                    // 4.8.0 (#71): the revocation (0x30) or the re-issued
                    // self-certifications are signed on the card; [passphrase] is the PIN.
                    runCardPrimaryEdit<com.pgpony.android.crypto.SignedEdit>(
                        pin = passphrase.orEmpty(),
                        onStarted = { viewModel.onCardUserIdActionStarted() },
                        onFailure = { viewModel.onCardUserIdActionFailure(it) },
                        onDone = { viewModel.onCardUserIdActionDone(it, request) }
                    ) { signer, pub, sec ->
                        if (request.kind == UserIdActionRequest.Kind.MAKE_PRIMARY) {
                            com.pgpony.android.crypto.UserIdService.shared.setPrimaryUserIdWith(signer, sec, pub, request.userId)
                        } else {
                            com.pgpony.android.crypto.UserIdService.shared.revokeUserIdWith(
                                signer, sec, pub, request.userId,
                                com.pgpony.android.data.RevocationReason.USER_ID_INVALID, null
                            )
                        }
                    }
                } else {
                    viewModel.confirmUserIdAction(passphrase)
                }
            },
            onDismiss = { viewModel.dismissUserIdAction() },
            cardPin = state.cardPrimaryEdits
        )
    }

    // ── Phase A6 + A8.6: Revocation result sheet ──────────────────────
    //
    // Renders after applyRevocation succeeds AND when the user
    // taps "Export Revocation Certificate" in Danger Zone for an
    // already-revoked key (Phase A8.6 unification — both flows now
    // produce the same Copy + Save-As-File UX).
    //
    // The cert is stored on PGPKeyEntity.revocationCertificate by
    // applyRevocation; the re-export entry point via
    // viewModel.showRevocationCertResult() pulls it back into state
    // and toggles the sheet.
    val pendingCert = state.pendingRevocationCert
    if (state.showRevocationResultSheet && pendingCert != null && keyForRevoke != null) {
        val ownerLabel = keyForRevoke.userName.ifBlank {
            keyForRevoke.userEmail.ifBlank { keyForRevoke.shortFingerprint }
        }
        RevocationResultSheet(
            keyOwnerLabel = ownerLabel,
            keyEmail = keyForRevoke.userEmail,
            shortFingerprint = keyForRevoke.shortFingerprint,
            armoredLength = pendingCert.length,
            onCopy = {
                val ok = KeyShareIntents.copyRevocationCertToClipboard(
                    context = context,
                    armoredCert = pendingCert
                )
                scope.launch {
                    snackbarHostState.showSnackbar(
                        if (ok) context.getString(R.string.key_detail_status_rev_copied)
                        else context.getString(R.string.key_detail_status_clip_unavailable)
                    )
                }
                // Sheet stays open so user can also Save if they want.
            },
            // RC3 §J (NorseHorse device testing): onSaveFile is a real
            // ACTION_CREATE_DOCUMENT save now; the share chooser it used
            // to open lives on onShare. Same split on all three export
            // sheets below.
            onSaveFile = {
                saveArmoredToFile(
                    context = context,
                    scope = scope,
                    snackbarHostState = snackbarHostState,
                    armored = pendingCert,
                    suggestedName = KeyShareIntents.buildExportFilename(
                        ownerLabel = ownerLabel,
                        shortFingerprint = keyForRevoke.shortFingerprint,
                        suffix = "_revocation",
                        email = keyForRevoke.userEmail
                    )
                )
            },
            onShare = {
                val launched = KeyShareIntents.shareRevocationCertificate(
                    context = context,
                    armoredCert = pendingCert,
                    keyOwnerLabel = ownerLabel,
                    shortFingerprint = keyForRevoke.shortFingerprint,
                    keyEmail = keyForRevoke.userEmail
                )
                if (!launched) {
                    scope.launch {
                        snackbarHostState.showSnackbar(
                            context.getString(R.string.key_detail_status_rev_file_failed)
                        )
                    }
                }
            },
            onDismiss = { viewModel.dismissRevocationResultSheet() },
            onPublish = if (com.pgpony.android.network.OfflineMode.enabled) null else ({
                viewModel.dismissRevocationResultSheet()
                showPublish = true
            })
        )
    }

    // ── Phase A7: Export Private Key confirmation ─────────────────────
    //
    // Two-step gate: AlertDialog warns about sensitivity, then on
    // confirm we invoke BiometricGate (if the device can authenticate)
    // and only on biometric success surface the share Intent.
    //
    // For devices with no biometric / no screen lock, the dialog itself
    // is the gate — proceeding straight to the Intent after Continue.
    // This matches typical Android export-sensitive-data UX and avoids
    // forcing the user to set up biometric in Android Settings just to
    // export a key they already own.
    val keyForExport = state.key
    if (state.showRecoveryDialog) {
        val recoveryPass = remember { mutableStateOf("") }
        var recoveryShown by remember { mutableStateOf(false) }
        // 4.8.0 RC8 (#86): Restore, shared by its button and the keyboard's Done key.
        val submitRecovery: () -> Unit = {
            // 4.8.0 (item 4d): the passphrase is used once; a retry starts empty.
            val entered = recoveryPass.value
            recoveryPass.value = ""
            viewModel.submitRecovery(entered)
        }
        AlertDialog(
            onDismissRequest = { if (!state.isRecovering) viewModel.dismissRecoveryDialog() },
            title = { Text(stringResource(R.string.key_detail_recovery_title)) },
            text = {
                Column {
                    Text(stringResource(R.string.key_detail_recovery_body))
                    Spacer(Modifier.height(12.dp))
                    // 4.8.0 RC8 (#86): focus and keyboard when the dialog appears,
                    // and Done restores once something is typed.
                    val recoveryFocus = rememberProviderAutoFocus()
                    OutlinedTextField(
                        value = recoveryPass.value,
                        onValueChange = { recoveryPass.value = it },
                        singleLine = true,
                        visualTransformation = if (recoveryShown) VisualTransformation.None else PasswordVisualTransformation(),
                        trailingIcon = { PassphraseVisibilityToggle(recoveryShown) { recoveryShown = !recoveryShown } },
                        label = { Text(stringResource(R.string.encrypt_passphrase_label)) },
                        keyboardOptions = androidx.compose.foundation.text.KeyboardOptions(
                            keyboardType = androidx.compose.ui.text.input.KeyboardType.Password,
                            imeAction = androidx.compose.ui.text.input.ImeAction.Done
                        ),
                        keyboardActions = androidx.compose.foundation.text.KeyboardActions(onDone = {
                            if (recoveryPass.value.isNotEmpty() && !state.isRecovering) submitRecovery()
                        }),
                        modifier = Modifier.keepsKeyboard().focusRequester(recoveryFocus)
                    )
                    state.recoveryError?.let {
                        Spacer(Modifier.height(8.dp))
                        Text(it, color = MaterialTheme.colorScheme.error)
                    }
                }
            },
            confirmButton = {
                TextButton(
                    enabled = recoveryPass.value.isNotEmpty() && !state.isRecovering,
                    onClick = submitRecovery
                ) {
                    Text(
                        if (state.isRecovering) stringResource(R.string.key_detail_recovery_restoring)
                        else stringResource(R.string.key_detail_recovery_restore)
                    )
                }
            },
            dismissButton = {
                TextButton(
                    onClick = { viewModel.dismissRecoveryDialog() },
                    enabled = !state.isRecovering
                ) { Text(stringResource(R.string.common_button_cancel)) }
            }
        )
    }

    if (state.showExportPrivateConfirm && keyForExport != null) {
        // Compute the owner label outside the callbacks so both the
        // dialog body and the share Intent use the same string.
        val ownerLabel = keyForExport.userName.ifBlank {
            keyForExport.userEmail.ifBlank { keyForExport.shortFingerprint }
        }
        AlertDialog(
            onDismissRequest = { viewModel.dismissExportPrivateConfirm(); viewModel.exportFlowEnded() },
            title = { Text(stringResource(R.string.key_detail_export_private_dialog_title)) },
            text = {
                Text(
                    stringResource(R.string.key_detail_export_private_dialog_body_format, ownerLabel)
                )
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        viewModel.dismissExportPrivateConfirm()
                        // Dispatch the share, gated by biometric if
                        // available. On success the helper opens the
                        // ExportPrivateKeyResultSheet via the VM; the
                        // sheet itself owns the Copy / Save-file
                        // actions. See Fix4 notes.
                        doExportPrivateWithBiometric(
                            context = context,
                            viewModel = viewModel,
                            onError = { msg ->
                                viewModel.exportFlowEnded()
                                scope.launch { snackbarHostState.showSnackbar(msg) }
                            }
                        )
                    },
                    colors = ButtonDefaults.textButtonColors(
                        contentColor = MaterialTheme.colorScheme.error
                    )
                ) {
                    Text(stringResource(R.string.common_button_continue))
                }
            },
            dismissButton = {
                TextButton(onClick = { viewModel.dismissExportPrivateConfirm(); viewModel.exportFlowEnded() }) {
                    Text(stringResource(R.string.common_button_cancel))
                }
            }
        )
    }

    // 4.8.0 (item 3a): a protected key's passphrase before its export. Typed
    // every time (the passphrase cache does not count), checked by unlocking
    // the key, and cleared from the field after each attempt.
    if (state.showExportPassphraseDialog && keyForExport != null) {
        val exportPass = remember { mutableStateOf("") }
        var exportPassShown by remember { mutableStateOf(false) }
        val submitExportPass: () -> Unit = {
            val entered = exportPass.value
            exportPass.value = ""
            viewModel.submitExportPassphrase(entered) {
                viewModel.exportFlowEnded()
                scope.launch { snackbarHostState.showSnackbar(context.getString(R.string.key_detail_status_priv_missing)) }
            }
        }
        AlertDialog(
            onDismissRequest = {
                if (!state.exportPassphraseChecking) {
                    viewModel.dismissExportPassphraseDialog()
                    viewModel.exportFlowEnded()
                }
            },
            title = { Text(stringResource(R.string.encrypt_passphrase_dialog_title)) },
            text = {
                Column {
                    Text(stringResource(R.string.key_detail_export_private_passphrase_body))
                    Spacer(Modifier.height(12.dp))
                    // 4.8.0 RC8 (#86): the field takes focus and the keyboard opens
                    // when the dialog appears; Done already continued.
                    val exportFocus = rememberProviderAutoFocus()
                    OutlinedTextField(
                        value = exportPass.value,
                        onValueChange = { exportPass.value = it },
                        singleLine = true,
                        enabled = !state.exportPassphraseChecking,
                        visualTransformation = if (exportPassShown) VisualTransformation.None else PasswordVisualTransformation(),
                        trailingIcon = { PassphraseVisibilityToggle(exportPassShown) { exportPassShown = !exportPassShown } },
                        label = { Text(stringResource(R.string.encrypt_passphrase_label)) },
                        keyboardOptions = androidx.compose.foundation.text.KeyboardOptions(
                            keyboardType = androidx.compose.ui.text.input.KeyboardType.Password,
                            imeAction = androidx.compose.ui.text.input.ImeAction.Done
                        ),
                        keyboardActions = androidx.compose.foundation.text.KeyboardActions(
                            onDone = { if (exportPass.value.isNotEmpty() && !state.exportPassphraseChecking) submitExportPass() }
                        ),
                        isError = state.exportPassphraseWrong,
                        modifier = Modifier.keepsKeyboard().focusRequester(exportFocus)
                    )
                    if (state.exportPassphraseWrong) {
                        Spacer(Modifier.height(8.dp))
                        Text(
                            stringResource(R.string.encdec_error_incorrect_passphrase_retry),
                            color = MaterialTheme.colorScheme.error
                        )
                    }
                }
            },
            confirmButton = {
                TextButton(
                    enabled = exportPass.value.isNotEmpty() && !state.exportPassphraseChecking,
                    onClick = submitExportPass
                ) { Text(stringResource(R.string.common_button_continue)) }
            },
            dismissButton = {
                TextButton(
                    enabled = !state.exportPassphraseChecking,
                    onClick = { viewModel.dismissExportPassphraseDialog(); viewModel.exportFlowEnded() }
                ) { Text(stringResource(R.string.common_button_cancel)) }
            }
        )
    }

    // ── Phase A7 Fix4: Export Private Key result sheet ────────────────
    //
    // Renders after biometric success. Hosts two delivery options
    // (Copy to clipboard, Save as .asc file) plus Done. Sheet stays
    // open after Copy so the user can also Save (or vice versa);
    // Done — or tap-outside — dismisses and clears the cached armored
    // material from VM state.
    //
    // The armored text itself is held in state.pendingExportedPrivate;
    // we read state.key for the metadata card so the sheet shows owner
    // / email / fingerprint / length without needing the secret bytes
    // on screen.
    val pendingPrivate = state.pendingExportedPrivate
    val keyForResultSheet = state.key
    if (state.showExportPrivateResultSheet && pendingPrivate != null && keyForResultSheet != null) {
        val ownerLabel = keyForResultSheet.userName.ifBlank {
            keyForResultSheet.userEmail.ifBlank { keyForResultSheet.shortFingerprint }
        }
        ExportPrivateKeyResultSheet(
            keyOwnerLabel = ownerLabel,
            keyEmail = keyForResultSheet.userEmail,
            shortFingerprint = keyForResultSheet.shortFingerprint,
            armoredLength = pendingPrivate.length,
            alreadyProtected = state.privateKeyIsProtected,
            subkeysOnlyAvailable = state.subkeysOnlyExport,
            onCopy = { exportPass, gpgCompat, subkeysOnly ->
                // RC4 O5: re-export per action so the chosen passphrase
                // lands on the delivered copy. Falls back to the cached
                // plain armored on export failure (never silently drops
                // the action). 4.8.5 (item 3): never for a subkeys-only
                // export, since the cached copy holds the primary's secret.
                val armoredForCopy = viewModel.armoredPrivateKeyForSheet(exportPass, gpgCompat, subkeysOnly)
                    ?: pendingPrivate.takeUnless { subkeysOnly }
                if (armoredForCopy == null) {
                    scope.launch { snackbarHostState.showSnackbar(context.getString(R.string.key_detail_status_priv_missing)) }
                    return@ExportPrivateKeyResultSheet
                }
                val ok = KeyShareIntents.copyPrivateKeyToClipboard(
                    context = context,
                    armoredPrivate = armoredForCopy
                )
                scope.launch {
                    snackbarHostState.showSnackbar(
                        if (ok) context.getString(R.string.key_detail_status_priv_copied)
                        else context.getString(R.string.key_detail_status_clip_unavailable)
                    )
                }
                // Deliberately NOT dismissing the sheet — user may
                // also want to save the file.
            },
            onSaveFile = { exportPass, gpgCompat, subkeysOnly ->
                val armoredForFile = viewModel.armoredPrivateKeyForSheet(exportPass, gpgCompat, subkeysOnly)
                    ?: pendingPrivate.takeUnless { subkeysOnly }
                if (armoredForFile == null) {
                    scope.launch { snackbarHostState.showSnackbar(context.getString(R.string.key_detail_status_priv_missing)) }
                    return@ExportPrivateKeyResultSheet
                }
                saveArmoredToFile(
                    context = context,
                    scope = scope,
                    snackbarHostState = snackbarHostState,
                    armored = armoredForFile,
                    suggestedName = KeyShareIntents.buildExportFilename(
                        ownerLabel = ownerLabel,
                        shortFingerprint = keyForResultSheet.shortFingerprint,
                        suffix = if (subkeysOnly) "_private_subkeys" else "_private",
                        email = keyForResultSheet.userEmail
                    )
                )
            },
            onShare = { exportPass, gpgCompat, subkeysOnly ->
                val armoredForShare = viewModel.armoredPrivateKeyForSheet(exportPass, gpgCompat, subkeysOnly)
                    ?: pendingPrivate.takeUnless { subkeysOnly }
                if (armoredForShare == null) {
                    scope.launch { snackbarHostState.showSnackbar(context.getString(R.string.key_detail_status_priv_missing)) }
                    return@ExportPrivateKeyResultSheet
                }
                val launched = KeyShareIntents.shareArmoredPrivateKey(
                    context = context,
                    armoredPrivate = armoredForShare,
                    keyOwnerLabel = ownerLabel,
                    shortFingerprint = keyForResultSheet.shortFingerprint,
                    keyEmail = keyForResultSheet.userEmail
                )
                if (!launched) {
                    scope.launch {
                        snackbarHostState.showSnackbar(
                            context.getString(R.string.key_detail_status_priv_file_failed)
                        )
                    }
                }
                // Sheet stays open behind the share chooser; if the
                // user cancels the chooser they're back to the sheet
                // and can pick Copy or Done.
            },
            onDismiss = { viewModel.dismissExportPrivateResult() }
        )
    }

    // ── Phase A8.6: Export Public Key result sheet ────────────────────
    //
    // Renders when the user taps "Share Public Key" (or hits Share
    // from the QR sheet). Hosts Copy + Save-As-File + Done. No
    // biometric / warning gate — public keys are meant to be
    // distributed. Sheet stays open after Copy so the user can also
    // Save (or vice versa); Done dismisses and clears the cached
    // armored bytes.
    val pendingPublic = state.pendingExportedPublic
    val keyForPublicSheet = state.key
    if (state.showExportPublicResultSheet && pendingPublic != null && keyForPublicSheet != null) {
        val ownerLabel = keyForPublicSheet.userName.ifBlank {
            keyForPublicSheet.userEmail.ifBlank { keyForPublicSheet.shortFingerprint }
        }
        ExportPublicKeyResultSheet(
            keyOwnerLabel = ownerLabel,
            keyEmail = keyForPublicSheet.userEmail,
            shortFingerprint = keyForPublicSheet.shortFingerprint,
            armoredLength = pendingPublic.length,
            onCopy = {
                val ok = KeyShareIntents.copyPublicKeyToClipboard(
                    context = context,
                    armoredPublic = pendingPublic
                )
                scope.launch {
                    snackbarHostState.showSnackbar(
                        if (ok) context.getString(R.string.key_detail_status_pub_copied)
                        else context.getString(R.string.key_detail_status_clip_unavailable)
                    )
                }
            },
            onSaveFile = {
                saveArmoredToFile(
                    context = context,
                    scope = scope,
                    snackbarHostState = snackbarHostState,
                    armored = pendingPublic,
                    suggestedName = KeyShareIntents.buildExportFilename(
                        ownerLabel = ownerLabel,
                        shortFingerprint = keyForPublicSheet.shortFingerprint,
                        suffix = "_public",
                        email = keyForPublicSheet.userEmail
                    )
                )
            },
            onShare = {
                val launched = KeyShareIntents.sharePublicKey(
                    context = context,
                    armored = pendingPublic,
                    keyOwnerLabel = ownerLabel,
                    shortFingerprint = keyForPublicSheet.shortFingerprint,
                    keyEmail = keyForPublicSheet.userEmail
                )
                if (!launched) {
                    scope.launch {
                        snackbarHostState.showSnackbar(
                            context.getString(R.string.key_detail_status_pub_file_failed)
                        )
                    }
                }
            },
            onDismiss = { viewModel.dismissExportPublicResult() }
        )
    }
}

// ── Phase A4b helpers ──────────────────────────────────────────────────

/**
 * Two contact-related actions share the same READ_CONTACTS gate. The
 * enum lets the permission launcher's callback resume the right one.
 */
/**
 * Two contact-related actions share the same READ_CONTACTS gate. The
 * enum was used by the pre-A9-Fix1 pending-action pattern to dispatch
 * the right follow-up after a permission grant. The Fix1 closure-based
 * dispatch made the enum unused, but it's kept as a private definition
 * for any future shared-launcher reintroduction.
 */
@Suppress("unused")
private enum class ContactAction { Link, AutoMatch }

/**
 * Check the current READ_CONTACTS state and either fire the
 * "already granted" path immediately, or fire the "need to ask"
 * path which arms the launcher. Caller is responsible for remembering
 * which action (Link vs AutoMatch) initiated the request so the
 * launcher's grant callback can resume the right one.
 */
private fun ensureContactsPermission(
    context: android.content.Context,
    onAlreadyGranted: () -> Unit,
    onNeedRequest: () -> Unit
) {
    val granted = ContextCompat.checkSelfPermission(
        context, Manifest.permission.READ_CONTACTS
    ) == PackageManager.PERMISSION_GRANTED
    if (granted) onAlreadyGranted() else onNeedRequest()
}

/**
 * Build and launch the share-public-key intent directly (file-based
 * via FileProvider as of A8.6). Reads the armored key + fingerprint
 * out of the VM and hands them to KeyShareIntents.
 *
 * Currently unused — the "Share Public Key" dispatcher routes
 * through ExportPublicKeyResultSheet instead — but kept as a
 * convenience for any future direct-share entry point that wants to
 * bypass the result sheet.
 */
/**
 * RC3 §J (NorseHorse device testing) — write armored key material to a
 * destination the user picks via ACTION_CREATE_DOCUMENT. The export
 * sheets' "Save as .asc file" buttons used to open the system-share
 * chooser, which on many devices has no local save-to-Files target at
 * all — a save button that couldn't save. Same SAF idiom as
 * ShareTargetScreen.saveResult / FileEncryptionResultScreen.
 *
 * MIME is application/octet-stream, not application/pgp-keys: SAF
 * appends the MIME's canonical extension to any suggested name that
 * lacks it, which would mangle the "_public.asc" convention gpg users
 * expect (same reasoning as FileEncryptionResultScreen 3.1.0 Ph2 Fix1).
 * A cancelled picker is silent — the user chose that.
 */
/**
 * RC3 §L (#21): run [onConfirmed] behind the biometric prompt ONLY when
 * the app's biometric lock is enabled (the L plan's rule — deletion gets
 * no extra gate for users who never asked for biometrics). Falls through
 * to [onConfirmed] when the lock is off, biometrics are unavailable, or
 * the activity cast fails — the acknowledgement checkbox is the primary
 * safeguard; this is a second factor for users who opted into one.
 */
internal fun deleteWithOptionalBiometricGate(
    context: android.content.Context,
    title: String = context.getString(R.string.key_delete_biometric_title),
    subtitle: String = context.getString(R.string.key_delete_biometric_subtitle),
    onConfirmed: () -> Unit
) {
    val activity = context as? androidx.fragment.app.FragmentActivity
    // RC5 follow-up (#36, Araaf): the gate used to apply only when the
    // app's Biometric Lock setting was on (the original L design), so a
    // user running with the lock off deleted key pairs with no device
    // auth at all. The P2 clear-all gauntlet already reversed that
    // reasoning — destroying private key material justifies the prompt
    // regardless of the lock setting — and single-key deletion is the
    // same stakes at smaller scope. Now gated purely on device
    // capability, same rule as the gauntlet.
    if (activity != null &&
        DestructiveActionLock.isEnabled(context) &&
        BiometricGate.canAuthenticate(context) == BiometricAvailability.Available
    ) {
        BiometricGate.authenticate(
            activity = activity,
            title = title,
            subtitle = subtitle,
            onSuccess = onConfirmed,
            onError = { _, _ -> /* cancelled — the sheet stays open */ }
        )
    } else {
        onConfirmed()
    }
}

internal fun saveArmoredToFile(
    context: android.content.Context,
    scope: kotlinx.coroutines.CoroutineScope,
    snackbarHostState: SnackbarHostState,
    armored: String,
    suggestedName: String,
) {
    val host = context.findDocumentCreatorHost()
    if (host == null) {
        scope.launch {
            snackbarHostState.showSnackbar(context.getString(R.string.result_save_failed_note))
        }
        return
    }
    host.startDocumentCreator("application/octet-stream", suggestedName) { uri ->
        if (uri == null) return@startDocumentCreator
        scope.launch {
            val ok = withContext(Dispatchers.IO) {
                try {
                    context.contentResolver.openOutputStream(uri)?.use { out ->
                        out.write(armored.toByteArray(Charsets.UTF_8))
                        out.flush()
                    } != null
                } catch (e: Exception) {
                    false
                }
            }
            snackbarHostState.showSnackbar(
                context.getString(
                    if (ok) R.string.result_save_saved_note
                    else R.string.result_save_failed_note
                )
            )
        }
    }
}

@Suppress("unused")
private fun doSharePublicKey(viewModel: KeyDetailViewModel, context: android.content.Context) {
    val armored = viewModel.armoredPublicKeyForShare() ?: return
    val key = viewModel.state.value.key ?: return
    val label = key.userName.ifBlank { key.userEmail.ifBlank { "Key" } }
    KeyShareIntents.sharePublicKey(context, armored, label, key.shortFingerprint, key.userEmail)
}

/**
 * Phase A7 — gate the private-key share Intent behind device
 * authentication when possible. Three branches:
 *
 *   • BiometricAvailability.Available: show the BiometricPrompt with
 *     PIN/credential fallback on API 30+, biometric-only on 28-29,
 *     weak-biometric on 26-27 (see BiometricGate file header).
 *   • BiometricAvailability.NoneEnrolled / Unavailable: skip the
 *     biometric prompt and proceed straight to the result sheet. The
 *     AlertDialog confirm that brought us here is the only gate.
 *     Forcing the user to set up biometric in Android Settings just to
 *     export their own key would be hostile UX for a feature they
 *     already confirmed they want.
 *
 * Fix4: on biometric success, opens the ExportPrivateKeyResultSheet
 * via viewModel.showExportPrivateResult(armored) instead of firing
 * the share Intent directly. The sheet hosts Copy + Save-as-file
 * actions so the user can pick the destination (or do both).
 *
 * The activity-cast is defensive — PGPony's only Activity is
 * MainActivity, which extends FragmentActivity from A7 forward. If the
 * cast somehow fails we proceed without the biometric gate (the
 * AlertDialog confirm still happened).
 */
private fun doExportPrivateWithBiometric(
    context: android.content.Context,
    viewModel: KeyDetailViewModel,
    onError: (String) -> Unit
) {
    // Helper that opens the result sheet. Invoked either directly
    // (no biometric available) or from the BiometricGate onSuccess
    // callback.
    val openResultSheet: () -> Unit = open@{
        // 4.8.0 (item 3a): a protected key asks for its passphrase first. The
        // dialog checks it by unlocking the key and only then opens the sheet.
        if (viewModel.state.value.exportNeedsPassphrase) {
            viewModel.showExportPassphraseDialog()
            return@open
        }
        val armored = viewModel.armoredPrivateKeyForShare()
        if (armored == null) {
            onError(context.getString(R.string.key_detail_status_priv_missing))
            return@open
        }
        viewModel.showExportPrivateResult(armored)
    }

    when (BiometricGate.canAuthenticate(context)) {
        BiometricAvailability.Available -> {
            val activity = context as? androidx.fragment.app.FragmentActivity
            if (activity == null) {
                // Should never happen — MainActivity IS a FragmentActivity
                // post-A7 — but if the cast fails we still honor the
                // user's intent rather than dead-end.
                openResultSheet()
                return
            }
            BiometricGate.authenticate(
                activity = activity,
                title = context.getString(R.string.key_detail_export_biometric_title),
                subtitle = context.getString(R.string.key_detail_export_biometric_subtitle),
                onSuccess = openResultSheet,
                onError = { _, message ->
                    // BiometricPrompt's localized "Authentication
                    // cancelled" / "Too many attempts" / etc. — pass
                    // straight through so the user sees the same
                    // language Android already used in the prompt.
                    onError(message)
                }
            )
        }
        // No biometric / no screen lock — the AlertDialog confirm was
        // the gate. Proceed to result sheet.
        BiometricAvailability.NoneEnrolled,
        BiometricAvailability.Unavailable -> {
            openResultSheet()
        }
    }
}

// ── State-specific bodies ──────────────────────────────────────────────

@Composable
private fun LoadingBody(padding: PaddingValues) {
    Box(
        modifier = Modifier
            .fillMaxSize()
            .padding(padding),
        contentAlignment = Alignment.Center
    ) {
        CircularProgressIndicator()
    }
}

@Composable
private fun NotFoundBody(padding: PaddingValues) {
    Box(
        modifier = Modifier
            .fillMaxSize()
            .padding(padding),
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = stringResource(R.string.key_detail_error_key_not_found),
            style = MaterialTheme.typography.bodyLarge,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}

@Composable
private fun LoadedBody(
    padding: PaddingValues,
    state: KeyDetailUiState,
    onCopyFingerprint: () -> Unit,
    onCopyEmail: (String) -> Unit,
    onShowQR: () -> Unit,
    onComingSoon: (String) -> Unit,
    onEditExpiry: () -> Unit,
    onAddSubkey: () -> Unit,
    onRevokeSubkey: (SubkeyDisplayInfo) -> Unit,
    onRemoveSubkey: (SubkeyDisplayInfo) -> Unit,
    onChangeSubkeyExpiry: (SubkeyDisplayInfo) -> Unit,
    onCopyKeyId: (String) -> Unit,
    onAddUserId: () -> Unit,
    onMakePrimaryUserId: (String) -> Unit,
    onRevokeUserId: (String) -> Unit,
    onRemoveUserId: (String) -> Unit,
    onEncryptToKey: (String) -> Unit,
    onDecryptWithKey: (String) -> Unit,
    onEditNotations: () -> Unit,
    // RC3 §N (#34)
    onToggleFallback: (String) -> Unit,
    onMoveFallback: (String, Int) -> Unit,
    onPickSigningDefault: (Int, String?) -> Unit,
    onStrictFallbacksChange: (Boolean) -> Unit,
    onPickSigningSubkey: (String?) -> Unit,
    onPickSshSubkey: (String?) -> Unit = {},
    // 4.7.0 (item 31)
    onRevokeCertification: (com.pgpony.android.data.repository.KeyRepository.CertificationRow) -> Unit,
    onLookUpCertifier: (com.pgpony.android.data.repository.KeyRepository.CertificationRow) -> Unit
) {
    val key = state.key ?: return  // Defensive — caller already filtered
    val hideDestructiveActions = DestructiveActionsDisabled.isEnabled(androidx.compose.ui.platform.LocalContext.current)
    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(padding),
        contentPadding = PaddingValues(bottom = 24.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        item {
            KeyHeaderSection(
                key = key,
                onCopyEmail = onCopyEmail,
                // 4.7.0 (item 34, #43): a key on a card decrypts too.
                onAvatarClick = { if (key.isOwnKey) onDecryptWithKey(key.fingerprint) else onEncryptToKey(key.fingerprint) },
                onEditLabel = {
                    onComingSoon(if (key.notes.isNullOrBlank()) KeyDetailActionIds.ADD_NOTES else KeyDetailActionIds.EDIT_NOTES)
                }
            )
        }
        // Phase A6 — Revoked banner directly under the header so it's
        // the first thing the user sees on a revoked key without having
        // to scroll to Danger Zone. RevokedBanner internally no-ops when
        // !key.isRevoked, so unconditional inclusion is safe.
        item { RevokedBanner(key = key) }
        // 4.7.0 (item 54, #71): a scanned security key with no certificate yet.
        if (key.isCardBacked && key.armoredPublicKey == null) {
            item { CardNeedsPublicKeyBanner() }
        }
        // 4.7.0 (item 22): the primary's secret is not on this device, so the
        // edits that need it are hidden below; this says why.
        // 4.8.0 (#71): not when the primary signs on the linked security key, since
        // those edits are offered and ask for the card.
        state.primaryStub?.takeIf { !state.cardPrimaryEdits }?.let { kind ->
            item { OfflinePrimaryBanner(onCard = kind == com.pgpony.android.crypto.OfflineStub.Kind.CARD) }
        }
        // 4.6.0 (item 11): a published key edited since its last upload.
        if (key.isKeyPair && key.hasUnpublishedChanges && !com.pgpony.android.network.OfflineMode.enabled) {
            item {
                UnpublishedChangesRow(onUpdate = { onComingSoon(KeyDetailActionIds.UPLOAD_TO_KEY_SERVER) })
            }
        }
        item {
            FingerprintSection(
                key = key,
                copiedRecently = state.copiedFingerprint,
                onCopy = onCopyFingerprint,
                onShare = { onComingSoon(KeyDetailActionIds.SHARE_PUBLIC_KEY) }
            )
        }
        // 4.0.0 Phase 2 (iOS v7.1.1 F4) — every User ID on the key.
        // Rendered when there's more than one, or when the key can add
        // one (RC3 §17.2 I / #29) — software key pairs only, same
        // gating as the Subkeys section's Add button.
        // 4.7.0 (item 55): also a key pair whose subkeys are on a card.
        // 4.8.0 (#71): and a key whose primary is on the security key, which signs there.
        val canEditUserIds = (key.isKeyPair && state.primaryStub == null) || state.cardPrimaryEdits
        // Notations stay with the passphrase path.
        val canEditNotations = key.isKeyPair && state.primaryStub == null
        // 4.7.0 (item 27): also shown for a single User ID carrying the
        // weak-hash mark, so the mark is never hidden.
        // 4.7.0 (item 31): and whenever someone has certified one of them.
        if (state.userIds.size > 1 || canEditUserIds || state.userIds.any { it.weakHash } ||
            state.certifications.isNotEmpty()
        ) {
            item {
                UserIdsSection(
                    userIds = state.userIds,
                    canEdit = canEditUserIds,
                    onMakePrimary = onMakePrimaryUserId,
                    onRevoke = onRevokeUserId,
                    // 4.8.0 (#71): Remove signs nothing, but it edits the stored
                    // secret ring, which a key with every secret on the card lacks.
                    onRemove = if (hideDestructiveActions || !key.isKeyPair) null else onRemoveUserId,
                    onAddUserId = onAddUserId,
                    onCopyEmail = onCopyEmail,
                    certifications = state.certifications,
                    onRevokeCertification = onRevokeCertification,
                    onLookUpCertifier = if (com.pgpony.android.network.OfflineMode.enabled) null else onLookUpCertifier
                )
            }
        }
        // §5.6.7 (Play review) — editable primary-UID notations.
        // Same software-key-pair gating as the UID and subkey edit
        // surfaces; the section self-hides when empty and read-only.
        if (state.notations.isNotEmpty() || canEditNotations) {
            item {
                NotationsSection(
                    notations = state.notations,
                    canEdit = canEditNotations,
                    onEdit = onEditNotations
                )
            }
        }
        item {
            DetailsSection(
                key = key,
                onTrustTap = { onComingSoon(KeyDetailActionIds.CHANGE_TRUST) },
                onEditExpiry = if ((key.isKeyPair && state.primaryStub == null) || key.isCardBacked) onEditExpiry else null,
                primaryUsage = state.primaryUsage,
                keyServerCheck = state.keyServerCheck
            )
        }
        // 4.2.0 RC3 workstream G (§11.2) — read-only subkey list.
        // Rendered when the ring has subkeys, or when the key can add
        // one (RC3 §17.2 H) — software key pairs only, matching the
        // Edit Expiry row's own gating (card-backed keys use the NFC
        // flow, public-only keys have no private material to sign
        // the binding with).
        // 4.8.0 (#71): the 4.7.0 block on a key linked to a security key (item 55)
        // is lifted. Such a key signs and decrypts on the card, so the sheet says
        // the new subkey stays on this phone until it is moved there (Move to
        // security key is offered for it). With the primary on the card, the new
        // subkey's binding is signed on the card.
        val canAddSubkey = (key.isKeyPair && state.primaryStub == null) || state.cardPrimaryCanAddSubkey
        // Per-subkey menus as before (a key pair with its primary here and not
        // linked to a card), or with the primary on the card (revoke, expiry).
        val softwareSubkeyEdits = key.isKeyPair && !key.isCardBacked && state.primaryStub == null
        if (state.subkeys.isNotEmpty() || canAddSubkey || key.primaryOnCard) {
            item {
                SubkeysSection(
                    subkeys = state.subkeys,
                    canAddSubkey = canAddSubkey,
                    onAddSubkey = onAddSubkey,
                    canManageSubkeys = softwareSubkeyEdits || state.cardPrimaryEdits,
                    onRevokeSubkey = onRevokeSubkey,
                    // 4.8.6: Remove is offered per subkey (SubkeysSection) when
                    // its secret is not on a card; a card-primary key can have
                    // phone-made subkeys now, though the primary is on the card.
                    onRemoveSubkey = if (hideDestructiveActions || !key.isKeyPair) null else onRemoveSubkey,
                    onChangeSubkeyExpiry = onChangeSubkeyExpiry,
                    onCopyKeyId = onCopyKeyId,
                    primaryOnCard = key.primaryOnCard,
                    cardPrimary = state.cardPrimaryEdits
                )
            }
        }
        // 4.7.0 (item 46, #82): Use for signing, when there is a choice to make
        // (two or more valid signing keys) or a pin that no longer applies.
        if (key.isKeyPair && !key.isCardBacked &&
            (state.signingSubkeyChoices.size >= 2 || state.signingSubkeyPin != null)
        ) {
            item {
                SigningSubkeySection(
                    choices = state.signingSubkeyChoices,
                    pinnedFingerprint = state.signingSubkeyPin,
                    onPick = onPickSigningSubkey
                )
            }
        }
        // 4.8.4 (item 5, #124): Use for SSH, when there are two or more usable
        // authentication subkeys, or a pin that no longer applies.
        if (key.isKeyPair && !key.isCardBacked &&
            (state.sshSubkeyChoices.size >= 2 || state.sshSubkeyPin != null)
        ) {
            item {
                SshSubkeySection(
                    choices = state.sshSubkeyChoices,
                    pinnedFingerprint = state.sshSubkeyPin,
                    onPick = onPickSshSubkey
                )
            }
        }
        // ── RC3 §N (#34): fallbacks + signing defaults ─────────────
        // Software key pairs only — same gating rationale as Add Subkey
        // (card-backed keys can't trial-decrypt in software; public-only
        // keys decrypt nothing).
        if (key.isKeyPair && !key.isCardBacked) {
            item {
                FallbackKeysSection(
                    rows = state.fallbackKeys,
                    strictMode = state.strictFallbacks,
                    onToggle = onToggleFallback,
                    onMove = onMoveFallback,
                    onStrictModeChange = onStrictFallbacksChange
                )
            }
            item {
                SigningDefaultsSection(
                    openKey = key,
                    defaults = state.signingDefaults,
                    choices = state.signerChoices,
                    onPick = onPickSigningDefault
                )
            }
        }
        item {
            ContactSection(
                key = key,
                onComingSoon = onComingSoon
            )
        }
        item {
            NotesSection(
                key = key,
                onComingSoon = onComingSoon
            )
        }
        // 4.8.0 RC8 (item 4n): the recipient groups this key is in, with add
        // and remove. Self-contained (its own view model), for any key.
        item(key = "groups") {
            com.pgpony.android.ui.groups.KeyGroupsItem(fingerprint = key.fingerprint)
        }
        // §5.6.2 (#36): QR, Actions, and Danger Zone moved to the top-bar
        // overflow menu; Share Public Key moved into the fingerprint card.
    }
}

/** 4.6.0 (item 11): one-tap update for a published key whose server copy is behind. */
@Composable
private fun UnpublishedChangesRow(onUpdate: () -> Unit) {
    Surface(
        modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp),
        color = MaterialTheme.colorScheme.secondaryContainer,
        shape = androidx.compose.foundation.shape.RoundedCornerShape(12.dp)
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Icon(
                Icons.Filled.CloudUpload, null,
                tint = MaterialTheme.colorScheme.onSecondaryContainer,
                modifier = Modifier.size(20.dp)
            )
            Spacer(Modifier.width(8.dp))
            Text(
                stringResource(R.string.key_detail_unpublished_changes_body),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSecondaryContainer,
                modifier = Modifier.weight(1f)
            )
            TextButton(onClick = onUpdate) {
                Text(stringResource(R.string.key_detail_unpublished_changes_action))
            }
        }
    }
}

/** 4.7.0 RC6 (item 66): an expiry change waiting for its confirmation. */
private class PendingExpiryChange(
    val expiresAtEpochSeconds: Long?,
    val alsoCurrentSubkeys: Boolean,
    /** 4.8.0 (#86): signed on a security key, which fixes the hash. */
    val card: Boolean = false,
    val run: () -> Unit
)
