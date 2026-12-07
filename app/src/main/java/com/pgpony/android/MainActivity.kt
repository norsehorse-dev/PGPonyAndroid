// MainActivity.kt
// PGPony Android
//
// Phase 3 (v1.3.0): Added first-run onboarding gate. Before the main
// bottom-nav scaffold renders, check the SharedPreferences flag
// `onboarding_completed`. If false, show OnboardingScreen full-screen
// until the user completes or skips it.
//
// Phase 3.1: Pass keyringVm into OnboardingScreen so slide 2 can offer
// inline key generation. The onComplete callback is now a simple unit
// callback — the "Generate Now" branch is handled inside onboarding.
//
// Phase A7: Bumped from androidx.activity.ComponentActivity to
// androidx.fragment.app.FragmentActivity. Required by
// androidx.biometric.BiometricPrompt, which internally shows itself
// as a DialogFragment and so needs FragmentActivity (or Fragment) as
// host. No behavioral change for non-biometric flows — FragmentActivity
// extends ComponentActivity, so setContent, enableEdgeToEdge, intent
// handling, and onCreate semantics are all inherited intact.
//
// Phase A9 Fix1 — runtime permission helper added to work around an
// incompatibility between FragmentActivity and Compose's
// ActivityResultRegistry. FragmentActivity overrides
// validateRequestPermissionsRequestCode() (final method, no super
// route) and enforces (requestCode & 0xFFFF0000) == 0, while
// ActivityResultRegistry generates 32-bit random request codes well
// above the 65536 ceiling. Result: tapping a Compose-launched
// permission request crashes with
// `IllegalArgumentException: Can only use lower 16 bits for requestCode`.
//
// Fix: requestRuntimePermission(permission, callback) launches the
// system permission UI via ActivityCompat.requestPermissions with a
// known small request code (REQ_RUNTIME_PERMISSION = 1001),
// bypassing the Compose launcher's random code generation. The
// result is dispatched through onRequestPermissionsResult to the
// stored callback. Non-permission Activity-result launches (camera,
// file picker, biometric) still use the Compose path since they
// don't hit validateRequestPermissionsRequestCode at all.
//
// Phase A10a Fix1 — second instance of the FragmentActivity 16-bit
// crash, this time from ACTION_OPEN_DOCUMENT via the file-import
// path. The earlier A9 Fix1 comment turned out to be wrong: it isn't
// only requestPermissions that gets the 16-bit check. FragmentActivity
// also overrides startActivityForResult and runs the same
// checkForValidRequestCode() against any code Compose passes in
// (Compose still uses 32-bit random codes there). So any Compose
// rememberLauncherForActivityResult contract that ends up calling
// startActivityForResult — OpenDocument, CreateDocument, GetContent,
// CaptureVideo, StartActivityForResult — will crash with the same
// "Can only use lower 16 bits for requestCode" exception on first tap.
//
// Fix: startDocumentPicker(mimeTypes, callback) launches the system
// file picker via ActivityCompat.startActivityForResult with a known
// small request code (REQ_DOCUMENT_PICKER = 1002), then dispatches
// the chosen URI back through onActivityResult. Mirrors the
// requestRuntimePermission pattern exactly. The biometric prompt is
// unaffected because BiometricPrompt doesn't go through
// startActivityForResult — it shows itself as a DialogFragment.
//
// Phase A10b — added startDocumentCreator(mimeType, suggestedName,
// callback) sibling helper for ACTION_CREATE_DOCUMENT (file-mode
// encrypt's Save flow needs to write out a .pgp file picked by the
// user). Same workaround, REQ_DOCUMENT_CREATOR = 1003. The two
// helpers share onActivityResult since each owns a distinct request
// code; the dispatched callback's type changes (Uri? in both cases)
// but is stored in separate state slots.

package com.pgpony.android

import kotlinx.coroutines.flow.first
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material.icons.outlined.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.foundation.background
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.navigation.NavDestination.Companion.hierarchy
import androidx.navigation.NavType
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import androidx.navigation.navArgument
import com.pgpony.android.crypto.card.CardInfo
import com.pgpony.android.intent.IntentAction
import com.pgpony.android.intent.IntentHandler
import android.hardware.usb.UsbManager
import com.pgpony.android.crypto.card.CardLinkAvailability
import com.pgpony.android.crypto.card.CardLinkKind
import com.pgpony.android.nfc.OpenPgpCardReader
import com.pgpony.android.usb.UsbCardConnectionManager
import com.pgpony.android.usb.UsbCardOperations
import com.pgpony.android.ui.PGPonyViewModelFactory
import com.pgpony.android.ui.card.CardScanScreen
import com.pgpony.android.ui.card.CardPinChangeScreen
import com.pgpony.android.ui.card.CardSignScreen
import com.pgpony.android.ui.card.CardManagementScreen
import com.pgpony.android.ui.card.CardKeygenScreen
import com.pgpony.android.ui.pass.PassStoreListScreen
import com.pgpony.android.ui.pass.PassBrowserScreen
import com.pgpony.android.ui.pass.PassEntryScreen
import com.pgpony.android.ui.card.CardDecryptScreen
import com.pgpony.android.ui.components.LockScreen
import com.pgpony.android.ui.keyring.KeyDetailScreen
import com.pgpony.android.ui.keyring.KeyDetailViewModel
import com.pgpony.android.ui.DecryptLockOpen
import com.pgpony.android.ui.keyring.KeyringScreen
import com.pgpony.android.ui.keyring.RecentlyDeletedScreen
import com.pgpony.android.ui.keyring.KeyringViewModel
import com.pgpony.android.ui.encrypt.EncryptScreen
import com.pgpony.android.ui.encrypt.DecryptScreen
import com.pgpony.android.ui.encrypt.EncryptDecryptViewModel
// 3.1.0 Phase 1 (C1/C3) — mode enums for routing opened/shared files
// straight into file-mode Encrypt / Decrypt.
import com.pgpony.android.ui.encrypt.EncryptMode
import com.pgpony.android.ui.encrypt.DecryptMode
import com.pgpony.android.ui.exchange.ExchangeScreen
import com.pgpony.android.ui.exchange.ExchangeViewModel
import com.pgpony.android.ui.contacts.ContactsScreen
import com.pgpony.android.ui.contacts.ContactsViewModel
import com.pgpony.android.ui.onboarding.OnboardingScreen
import com.pgpony.android.ui.settings.SettingsScreen
import com.pgpony.android.ui.settings.SettingsViewModel
import androidx.compose.ui.draw.drawWithContent
import com.pgpony.android.ui.theme.AppTheme
import com.pgpony.android.ui.theme.ThemeState
import com.pgpony.android.ui.theme.resolveColorScheme


// ── Navigation ─────────────────────────────────────────────────────────

/**
 * Phase A13 — Screen titles now carry [titleResId] (a @StringRes Int)
 * instead of a hardcoded English String. The bottom-nav consumer
 * resolves each title via stringResource(screen.titleResId) at render
 * time, so navigation labels localize cleanly. The route string stays
 * English — it's a stable internal navigation key, not user-facing.
 */
sealed class Screen(
    val route: String,
    @androidx.annotation.StringRes val titleResId: Int,
    val selectedIcon: ImageVector,
    val unselectedIcon: ImageVector
) {
    data object Keyring : Screen(NavRoutes.KEYRING, R.string.main_tab_keyring, Icons.Filled.VpnKey, Icons.Outlined.VpnKey)
    data object Encrypt : Screen(NavRoutes.ENCRYPT, R.string.main_tab_encrypt, Icons.Filled.Lock, Icons.Outlined.Lock)
    data object Decrypt : Screen(NavRoutes.DECRYPT, R.string.main_tab_decrypt, DecryptLockOpen, Icons.Outlined.LockOpen)
    data object Exchange : Screen(NavRoutes.EXCHANGE, R.string.main_tab_exchange, Icons.Filled.Share, Icons.Outlined.Share)
    // 4.8.0 RC6 (tabs): Contacts is no longer a tab. It opens from the Keyring's
    // top bar as a pushed page (NavRoutes.CONTACTS, see NavTabs.kt).
    data object Settings : Screen(NavRoutes.SETTINGS, R.string.main_tab_settings, Icons.Filled.Settings, Icons.Outlined.Settings)
}

// 4.8.0 RC6 (tabs): five tabs, in the order of bottomNavRoutes (NavTabs.kt).
// keyringOwnedRoutes moved to NavTabs.kt as well, now with Contacts in it.
val bottomNavScreens = listOf(
    Screen.Keyring, Screen.Encrypt, Screen.Decrypt, Screen.Exchange, Screen.Settings
)

// ── Activity ───────────────────────────────────────────────────────────

class MainActivity :
    androidx.appcompat.app.AppCompatActivity(),
    com.pgpony.android.saf.DocumentCreatorHost {

    private var pendingAction = mutableStateOf<IntentAction>(IntentAction.None)
    // 4.0.0 Phase 3 — bytes of a .pgpony backup opened via VIEW intent,
    // consumed by the "backup" restore route.
    private var pendingRestoreBytes = mutableStateOf<ByteArray?>(null)

    // ── Phase A9 Fix1: Runtime permission helper ──────────────────────
    //
    // Stores the callback for the in-flight permission request so
    // onRequestPermissionsResult can dispatch the grant decision back
    // to the call site. Only one runtime permission can be in flight
    // at a time — Android queues parallel requests anyway, so a single
    // slot suffices.
    //
    // If the activity is destroyed and recreated while the system
    // permission dialog is showing (e.g. config change during dialog),
    // the callback is lost. The user can re-tap the trigger button to
    // re-issue the request — Android's "Allow" dialog is not
    // re-shown for already-granted permissions, so this degrades
    // gracefully.
    private var pendingPermissionCallback: ((Boolean) -> Unit)? = null

    // ── Phase A10a Fix1: Document picker helper ───────────────────────
    //
    // Same shape as pendingPermissionCallback: one slot for the
    // in-flight file picker, dispatched through onActivityResult. If
    // a config change tears down the activity while the picker is
    // showing the callback is lost — the user just re-taps Browse to
    // re-issue the request. Acceptable for a one-shot file-pick flow.
    private var pendingDocumentPickerCallback: ((android.net.Uri?) -> Unit)? = null

    // 3.1.0 Phase 5 (J3) — multi-file picker callback for Bundle
    // attachment picking. Same A10a Fix1 pattern as the single picker.
    private var pendingMultiDocumentPickerCallback: ((List<android.net.Uri>) -> Unit)? = null

    // 3.1.0 Phase 5 Fix2 — photo-picker callback (Bundle "Add photos").
    private var pendingPhotoPickerCallback: ((List<android.net.Uri>) -> Unit)? = null

    // 4.7.0 (items 15 and 38, #72): folder picker for saving a multi-file
    // result. Same one-slot pattern as the pickers above.
    private var pendingDocumentTreeCallback: ((android.net.Uri?) -> Unit)? = null

    // ── Phase A10b: Document creator helper ───────────────────────────
    //
    // Sibling slot for ACTION_CREATE_DOCUMENT — the Save flow in
    // file-mode encrypt and (eventually) file-mode decrypt asks the
    // user to pick a destination URI for the output. Separate from
    // pendingDocumentPickerCallback so a save-after-open chain can
    // queue both without clobbering each other (rare but possible if
    // a result sheet were ever to show both buttons enabled).
    // 4.1.0 Phase 7b — the callback slot, the intent building and the
    // result branch all moved to SafDocumentCreator so ShareTargetActivity
    // could have the same capability instead of a copy of it (issue #13).
    // suppressAutoLock is the only part that was ever MainActivity-specific,
    // and it is now the parameter rather than the reason the whole thing
    // lived here.
    private val documentCreator = com.pgpony.android.saf.SafDocumentCreator(
        REQ_DOCUMENT_CREATOR
    ) { busy -> suppressAutoLock = busy }

    // ── HW Phase 1: NFC OpenPGP-card reader ───────────────────────────
    //
    // Holds the reader-mode controller while a CardScanScreen is on
    // screen. enableReaderMode / disableReaderMode are Activity-scoped
    // (the NFC dispatch is bound to the foreground Activity), so the
    // controller lives here and the Compose screen drives it through
    // startCardScan / stopCardScan in a DisposableEffect. Only one scan
    // can be active at a time — a single slot suffices.
    private var cardReader: OpenPgpCardReader? = null

    // 4.1.0 USB Phase 2 — wired readers. Owned by the Activity because the
    // permission grant and the attach/detach broadcasts are Activity-scoped,
    // and because startCardOperation below is the one place every card
    // operation in the app funnels through.
    val usbCards: UsbCardConnectionManager by lazy {
        UsbCardConnectionManager(this) { onUsbLinkChanged() }
    }

    /**
     * A reader was attached, detached, or its permission changed.
     *
     * Asks for access as soon as a reader appears. USB permission is granted
     * PER ATTACHMENT, so a key unplugged and replugged needs asking again;
     * doing it here means the dialog arrives when the user plugs in rather
     * than mid-operation, and every card screen finds the link already usable.
     */
    private fun onUsbLinkChanged() {
        val device = usbCards.firstReader() ?: return
        if (!usbCards.hasPermission(device)) {
            usbCards.requestPermission(device) { /* state re-reads on change */ }
        }
    }

    /** What card connectivity looks like right now. Recompute, do not cache. */
    fun cardLink(): CardLinkAvailability =
        usbCards.availability(isNfcAvailable(), isNfcEnabled())

    // HW Phase 3 — when true, the biometric auto-lock observer does NOT
    // re-lock on ON_STOP. Set around in-app excursions that legitimately
    // background the activity but shouldn't trigger a re-lock: NFC card
    // operations, the system document picker, and the document creator.
    // Without this, a file card flow (pick → tap → save) would re-lock
    // several times and each unlock would reset navigation to the start
    // tab. Always cleared when the excursion returns.
    var suppressAutoLock: Boolean = false

    /** True if the device has NFC hardware at all. */
    fun isNfcAvailable(): Boolean = OpenPgpCardReader.isNfcAvailable(this)

    /** True if NFC hardware is present AND currently switched on. */
    fun isNfcEnabled(): Boolean = OpenPgpCardReader.isNfcEnabled(this)

    /**
     * Begin NFC reader-mode polling for an OpenPGP card. [onResult] is
     * invoked on the main thread once per tap with either the parsed
     * card info or a failure. Polling continues (so the user can retry
     * a fumbled tap) until [stopCardScan] is called. Returns false if
     * NFC is unavailable/disabled, in which case [onResult] never fires.
     */
    // 4.7.0 RC7 (item 68, #79): who started the current reader. A card
    // screen passes an owner and stops with it on dispose, so a screen that
    // closes after the next one has armed the reader (its exit transition ends
    // later) does not turn off the reader the next screen just started.
    private var cardReaderOwner: Any? = null

    fun startCardScan(owner: Any? = null, onResult: (Result<CardInfo>) -> Unit): Boolean {
        val reader = OpenPgpCardReader(this)
        cardReader = reader
        cardReaderOwner = owner
        val started = reader.start(onResult)
        if (!started) { cardReader = null; cardReaderOwner = null }
        if (started) suppressAutoLock = true
        return started
    }

    /**
     * 4.0.5 — an operation finished, but the card is probably still on the
     * phone.
     *
     * Reader mode must NOT be dropped here. disableReaderMode with a tag
     * still in the field hands it straight to the platform's tag
     * dispatcher, which reads the NDEF record and launches whatever app
     * claims it — on a YubiKey, Yubico Authenticator. Two users reported
     * exactly that: a successful encrypt or decrypt, then Authenticator
     * opening by itself (issue #7). The dedicated card screens never had
     * the problem because they stop on dispose; the inline operations on
     * the Encrypt and Decrypt tabs stopped in the result callback.
     *
     * So this releases only the auto-lock suppression, which genuinely
     * should end with the operation. Reader mode stays engaged until the
     * screen goes away, where [stopCardScan] runs from a DisposableEffect.
     * The reader's one-shot guard means the still-present card cannot
     * re-trigger anything in the meantime.
     */
    fun endCardOperation() {
        suppressAutoLock = false
    }

    /** Stop NFC reader-mode polling and release the reader. */
    /**
     * Stop the reader. With [owner], only when that owner started the current
     * reader (4.7.0 RC7, item 68); without one, whatever is running.
     */
    fun stopCardScan(owner: Any? = null) {
        if (owner != null && owner !== cardReaderOwner) return
        cardReader?.stop()
        cardReader = null
        cardReaderOwner = null
        suppressAutoLock = false
    }

    /**
     * Re-arm the active reader for one more tap (reader mode stays on).
     * Lets a screen read again in place without re-entering.
     */
    fun rearmCardScan() {
        cardReader?.rearm()
    }

    /**
     * HW Phase 2 — run an arbitrary card [operation] on the next tap and
     * deliver its result on the main thread. The operation runs on the
     * NFC binder thread with a fresh session (it SELECTs as needed).
     * Used by the Change-User-PIN flow now and signing later. Returns
     * false if NFC is unavailable/disabled.
     */
    fun <T> startCardOperation(
        operation: (com.pgpony.android.crypto.card.OpenPgpCardSession) -> T,
        owner: Any? = null,
        onResult: (Result<T>) -> Unit
    ): Boolean {
        // 4.1.0 USB Phase 2 — the chokepoint. Every card operation in the app
        // reaches the hardware through here, so preferring a wired reader in
        // this one method is what gives the Decrypt tab, the Sign tab, key
        // detail, Password Store, keygen and card management USB support
        // without touching any of them.
        //
        // The operation itself is unchanged: OpenPgpCardSession depends only
        // on the CardTransport interface, so the same lambda runs over either
        // link.
        if (cardLink().preferred == CardLinkKind.USB) {
            val manager = getSystemService(UsbManager::class.java)
            val device = usbCards.firstReader()
            if (manager != null && device != null) {
                // No reader-mode teardown to schedule and no auto-lock
                // suppression needed: a wired operation never backgrounds the
                // activity, which is the only reason suppressAutoLock exists.
                UsbCardOperations.run(manager, device, operation, onResult = onResult)
                return true
            }
            // Fell through: the reader vanished between the check and here.
            // Carry on to NFC rather than failing, since NFC may well work.
        }

        val reader = OpenPgpCardReader(this)
        cardReader = reader
        cardReaderOwner = owner
        val started = reader.startOperation(operation, onResult)
        if (!started) { cardReader = null; cardReaderOwner = null }
        if (started) suppressAutoLock = true
        return started
    }

    companion object {
        /**
         * Small request code so FragmentActivity's
         * validateRequestPermissionsRequestCode (which masks against
         * 0xFFFF0000) accepts it. Any value in [1, 65535] works.
         */
        private const val REQ_RUNTIME_PERMISSION = 1001

        /** A10a Fix1: small request code for ACTION_OPEN_DOCUMENT. */
        private const val REQ_DOCUMENT_PICKER = 1002

        /** A10b: small request code for ACTION_CREATE_DOCUMENT. */
        private const val REQ_DOCUMENT_CREATOR = 1003

        // 3.1.0 Phase 5 (J3) — Bundle multi-attachment picking.
        private const val REQ_MULTI_DOCUMENT_PICKER = 1004

        // 3.1.0 Phase 5 Fix2 — system photo picker for Bundle photos.
        private const val REQ_PHOTO_PICKER = 1005

        // 4.7.0 (items 15 and 38): folder picker for multi-file results.
        private const val REQ_DOCUMENT_TREE_PICKER = 1006
    }

    /**
     * Request a single runtime permission and call back with the
     * grant decision. Public entry point for any Composable that
     * needs to ask for a permission. Replaces direct use of
     * `rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission())`
     * which crashes because Compose's ActivityResultRegistry generates
     * request codes above the 16-bit limit FragmentActivity enforces.
     *
     * Fast path: if the permission is already granted,
     * [callback] fires synchronously with `true` and no system UI is
     * shown.
     *
     * Slow path: ActivityCompat.requestPermissions is called with
     * [REQ_RUNTIME_PERMISSION]; the system shows the standard
     * "Allow/Don't allow" dialog; onRequestPermissionsResult routes
     * the result back to [callback].
     */
    fun requestRuntimePermission(permission: String, callback: (Boolean) -> Unit) {
        if (ContextCompat.checkSelfPermission(this, permission)
            == PackageManager.PERMISSION_GRANTED) {
            callback(true)
            return
        }
        pendingPermissionCallback = callback
        ActivityCompat.requestPermissions(
            this,
            arrayOf(permission),
            REQ_RUNTIME_PERMISSION
        )
    }

    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray
    ) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == REQ_RUNTIME_PERMISSION) {
            // Empty grantResults can happen if the user dismissed the
            // dialog without choosing (back gesture / volume key on
            // some devices). Treat as denial.
            val granted = grantResults.isNotEmpty()
                    && grantResults[0] == PackageManager.PERMISSION_GRANTED
            val cb = pendingPermissionCallback
            pendingPermissionCallback = null
            cb?.invoke(granted)
        }
    }

    /**
     * Phase A10a Fix1: open the system file picker
     * (ACTION_OPEN_DOCUMENT) restricted to the given MIME types and
     * call back with the chosen content:// URI, or null if the user
     * cancelled.
     *
     * Replaces direct use of
     * `rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument())`,
     * which crashes on FragmentActivity hosts because Compose's
     * ActivityResultRegistry generates 32-bit random request codes
     * that fail FragmentActivity.checkForValidRequestCode's 16-bit
     * mask.
     *
     * The Intent is built the same way OpenDocument's contract
     * builds it: CATEGORY_OPENABLE, the supplied MIME types under
     * EXTRA_MIME_TYPES, and a top-level type of `* / *` when more
     * than one is specified. FLAG_GRANT_READ_URI_PERMISSION is
     * implicit — the system file picker grants it automatically on
     * the URI it returns.
     */
    fun startDocumentPicker(mimeTypes: Array<String>, callback: (android.net.Uri?) -> Unit) {
        pendingDocumentPickerCallback = callback
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = if (mimeTypes.size == 1) mimeTypes[0] else "*/*"
            if (mimeTypes.size > 1) {
                putExtra(Intent.EXTRA_MIME_TYPES, mimeTypes)
            }
        }
        try {
            suppressAutoLock = true
            ActivityCompat.startActivityForResult(
                this,
                intent,
                REQ_DOCUMENT_PICKER,
                null
            )
        } catch (e: android.content.ActivityNotFoundException) {
            // No documents UI available — extremely rare on real
            // devices (every shipping Android has DocumentsUI) but
            // possible on cut-down emulators or kiosk builds. Clear
            // the pending callback and surface null so the caller can
            // show its own error.
            suppressAutoLock = false
            pendingDocumentPickerCallback = null
            callback(null)
        }
    }

    @Deprecated("Required for A10a Fix1 file picker; use startDocumentPicker callback for results.")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        when (requestCode) {
            REQ_DOCUMENT_PICKER -> {
                suppressAutoLock = false
                val uri = if (resultCode == RESULT_OK) data?.data else null
                val cb = pendingDocumentPickerCallback
                pendingDocumentPickerCallback = null
                cb?.invoke(uri)
            }
            // 4.1.0 Phase 7b — including the suppressAutoLock release, via
            // the onBusy parameter the creator was constructed with.
            REQ_DOCUMENT_CREATOR -> documentCreator.onActivityResult(
                requestCode, resultCode, data
            )
            // 3.1.0 Phase 5 (J3): multi-pick returns either clipData (2+
            // selections) or data (a single selection despite
            // ALLOW_MULTIPLE — the DocumentsUI contract).
            REQ_MULTI_DOCUMENT_PICKER -> {
                suppressAutoLock = false
                val uris = mutableListOf<android.net.Uri>()
                if (resultCode == RESULT_OK) {
                    val clip = data?.clipData
                    if (clip != null) {
                        for (i in 0 until clip.itemCount) {
                            clip.getItemAt(i)?.uri?.let { uris.add(it) }
                        }
                    } else {
                        data?.data?.let { uris.add(it) }
                    }
                }
                val cb = pendingMultiDocumentPickerCallback
                pendingMultiDocumentPickerCallback = null
                cb?.invoke(uris)
            }
            // 3.1.0 Phase 5 Fix2 — same clipData/single-data shape as the
            // document multi-pick.
            REQ_PHOTO_PICKER -> {
                suppressAutoLock = false
                val uris = mutableListOf<android.net.Uri>()
                if (resultCode == RESULT_OK) {
                    val clip = data?.clipData
                    if (clip != null) {
                        for (i in 0 until clip.itemCount) {
                            clip.getItemAt(i)?.uri?.let { uris.add(it) }
                        }
                    } else {
                        data?.data?.let { uris.add(it) }
                    }
                }
                val cb = pendingPhotoPickerCallback
                pendingPhotoPickerCallback = null
                cb?.invoke(uris)
            }
            // 4.7.0 (items 15 and 38): the folder the user picked, or null.
            REQ_DOCUMENT_TREE_PICKER -> {
                suppressAutoLock = false
                val uri = if (resultCode == RESULT_OK) data?.data else null
                val cb = pendingDocumentTreeCallback
                pendingDocumentTreeCallback = null
                cb?.invoke(uri)
            }
        }
    }

    /**
     * 4.7.0 (items 15 and 38, #72): ACTION_OPEN_DOCUMENT_TREE, so a
     * multi-file result can be written into one folder. Same
     * FragmentActivity request-code workaround as startDocumentPicker; the
     * result grants read and write on the tree for this session, which is
     * all the save needs, so no persistable grant is taken.
     */
    fun startDocumentTreePicker(callback: (android.net.Uri?) -> Unit) {
        pendingDocumentTreeCallback = callback
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT_TREE).apply {
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION)
        }
        try {
            suppressAutoLock = true
            ActivityCompat.startActivityForResult(this, intent, REQ_DOCUMENT_TREE_PICKER, null)
        } catch (e: android.content.ActivityNotFoundException) {
            suppressAutoLock = false
            pendingDocumentTreeCallback = null
            callback(null)
        }
    }

    /**
     * 3.1.0 Phase 5 Fix2: open the SYSTEM PHOTO PICKER
     * (MediaStore.ACTION_PICK_IMAGES — the real photo-library grid, with
     * a proper dismiss, native on 13+ and backported to 11/12 via Play
     * services) for Bundle "Add photos". Falls back to the documents
     * picker filtered to media types when the photo picker is
     * unavailable (very old devices, some forks). Same pending-callback
     * pattern as every other picker here; an empty list means cancelled.
     */
    fun startPhotoPicker(callback: (List<android.net.Uri>) -> Unit) {
        val maxItems = if (android.os.Build.VERSION.SDK_INT >= 33) {
            minOf(20, android.provider.MediaStore.getPickImagesMaxLimit())
        } else {
            20
        }
        val intent = Intent(android.provider.MediaStore.ACTION_PICK_IMAGES).apply {
            putExtra(android.provider.MediaStore.EXTRA_PICK_IMAGES_MAX, maxItems)
        }
        try {
            pendingPhotoPickerCallback = callback
            suppressAutoLock = true
            ActivityCompat.startActivityForResult(
                this,
                intent,
                REQ_PHOTO_PICKER,
                null
            )
        } catch (e: android.content.ActivityNotFoundException) {
            suppressAutoLock = false
            pendingPhotoPickerCallback = null
            // Fallback: documents UI filtered to media — the pre-Fix2
            // behavior, still functional everywhere.
            startMultiDocumentPicker(arrayOf("image/*", "video/*"), callback)
        }
    }

    /**
     * 3.1.0 Phase 5 (J3): open the system document picker allowing
     * MULTIPLE selections, for Bundle attachments. Same
     * FragmentActivity workaround as startDocumentPicker; results
     * dispatch through REQ_MULTI_DOCUMENT_PICKER above. An empty list
     * means cancelled or nothing chosen.
     */
    fun startMultiDocumentPicker(
        mimeTypes: Array<String>,
        callback: (List<android.net.Uri>) -> Unit
    ) {
        pendingMultiDocumentPickerCallback = callback
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = if (mimeTypes.size == 1) mimeTypes[0] else "*/*"
            if (mimeTypes.size > 1) {
                putExtra(Intent.EXTRA_MIME_TYPES, mimeTypes)
            }
            putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true)
        }
        try {
            suppressAutoLock = true
            ActivityCompat.startActivityForResult(
                this,
                intent,
                REQ_MULTI_DOCUMENT_PICKER,
                null
            )
        } catch (e: android.content.ActivityNotFoundException) {
            suppressAutoLock = false
            pendingMultiDocumentPickerCallback = null
            callback(emptyList())
        }
    }

    /**
     * Phase A10b: open the system file creator
     * (ACTION_CREATE_DOCUMENT) to let the user choose a destination
     * for a write — the file-mode encrypt Save flow needs this so it
     * can persist the encrypted .pgp output anywhere the user picks
     * (Downloads, a cloud drive folder, an attached USB device,
     * etc.).
     *
     * Same FragmentActivity workaround as startDocumentPicker. The
     * Intent is built the way CreateDocument's contract builds it:
     * CATEGORY_OPENABLE, the supplied MIME type as type, and the
     * suggested filename pre-populated via EXTRA_TITLE. Returns the
     * content:// URI the system handed us — writes via
     * contentResolver.openOutputStream(uri) happen at the call site.
     */
    override fun startDocumentCreator(
        mimeType: String,
        suggestedName: String,
        callback: (android.net.Uri?) -> Unit
    ) {
        // 4.1.0 Phase 7b — signature unchanged on purpose: all six existing
        // call sites, and the find*MainActivity() walks that reach them,
        // carry on exactly as before.
        documentCreator.launch(this, mimeType, suggestedName, callback)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()

        // 4.1.0 USB Phase 2 — listen for readers for the life of the Activity.
        // Registered here rather than in onStart so a key plugged in while the
        // app is backgrounded is already known when it comes forward.
        usbCards.register()
        onUsbLinkChanged()

        // ── 4.0.0 Phase 9 (G8): blank the Recents snapshot on API 33+ ──
        //
        // setRecentsScreenshotEnabled(false) makes the app switcher show
        // the launcher-theme splash for this task instead of a live
        // screenshot, WITHOUT FLAG_SECURE — so in-app screenshots (QR
        // key sharing) keep working. Pre-33 devices rely on the ON_PAUSE
        // privacy cover mounted below, which is also what their snapshot
        // captures. FLAG_SECURE itself stays scoped to the secure screens
        // (ui/components/SecureWindow.kt) unless the user turns on Block
        // screenshots (4.8.5 RC2, item 11), applied here and on each change.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            setRecentsScreenshotEnabled(false)
        }
        com.pgpony.android.ui.components.ScreenshotBlock.apply(this)

        pendingAction.value = IntentHandler.process(intent, contentResolver)

        setContent {
            PGPonyTheme {
                // 4.0.0 Phase 9 (G8) — the privacy cover draws OVER
                // everything (tabs, sheets, even the lock screen), so
                // it sits last in a Box at the content root.
                Box {
                    PGPonyMainScreen(
                        pendingAction,
                        pendingRestoreBytes,
                        isAutoLockSuppressed = { suppressAutoLock }
                    )
                    PrivacyCover(isSuppressed = { suppressAutoLock })
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        pendingAction.value = IntentHandler.process(intent, contentResolver)
    }

    override fun onDestroy() {
        usbCards.unregister()
        super.onDestroy()
    }
}

// ── Theme ──────────────────────────────────────────────────────────────
//
// Phase A12 — theme picker support. Reads the persisted "selected_theme"
// SharedPreferences entry on each composition and resolves to either the
// light or dark color scheme defined in ui/theme/AppTheme.kt. The legacy
// hardcoded darkColorScheme stays here as PGPonyLegacyDarkTheme
// (@Suppress unused) per the additive-edit rule, in case we ever need
// to compare against the pre-A12 baseline.
//
// Phase A12 Fix1 — reactive theme switching. The original A12
// implementation read SharedPreferences directly inside the @Composable
// body, which doesn't establish a Compose snapshot subscription, so the
// picker only took effect on next activity launch. The new path reads
// from ThemeState.current (an observable MutableState<AppTheme>),
// seeded once from prefs in PGPonyApp.onCreate and updated by
// SettingsViewModel.setTheme. That gives Compose the signal it needs
// to recompose PGPonyTheme — and therefore the entire UI — instantly
// when the user picks a new theme. The A12 prefs-reading body stays
// here as PGPonyThemeA12 (@Suppress unused) for reference.

@Composable
fun PGPonyTheme(content: @Composable () -> Unit) {
    val theme by ThemeState.current
    val colorScheme = resolveColorScheme(theme)
    MaterialTheme(
        colorScheme = colorScheme,
        // 4.8.0 RC10 (#86): every activity's root is this theme, so every text
        // field asks the keyboard for its private mode (see PrivateKeyboard).
        content = { com.pgpony.android.ui.components.PrivateKeyboard(content) }
    )
}

@Suppress("unused")
@Composable
fun PGPonyThemeA12(content: @Composable () -> Unit) {
    // Original A12 implementation — read prefs directly. Kept for
    // reference but unused; PGPonyTheme above is the live entry
    // point. The bug here is that the SharedPreferences read isn't
    // an observable source in the Compose snapshot model, so a
    // pref change after first composition doesn't trigger
    // recomposition.
    val context = androidx.compose.ui.platform.LocalContext.current
    val themeKey = context.getSharedPreferences(
        "pgpony_prefs",
        android.content.Context.MODE_PRIVATE
    ).getString("selected_theme", AppTheme.System.storageKey)
    val theme = AppTheme.fromStorage(themeKey)
    val colorScheme = resolveColorScheme(theme)

    MaterialTheme(
        colorScheme = colorScheme,
        content = content
    )
}

@Suppress("unused")
@Composable
fun PGPonyLegacyDarkTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = darkColorScheme(
            primary = Color(0xFF8B5CF6),
            secondary = Color(0xFF6366F1),
            tertiary = Color(0xFFA78BFA),
            background = Color(0xFF0F0F0F),
            surface = Color(0xFF1A1A1A),
            surfaceVariant = Color(0xFF252525),
            onPrimary = Color.White,
            onSecondary = Color.White,
            onBackground = Color.White,
            onSurface = Color.White,
            onSurfaceVariant = Color(0xFFB0B0B0),
            error = Color(0xFFEF4444)
        ),
        content = content
    )
}

// ── Main Screen ────────────────────────────────────────────────────────

@Composable
fun PGPonyMainScreen(
    pendingAction: MutableState<IntentAction>,
    pendingRestoreBytes: MutableState<ByteArray?>,
    isAutoLockSuppressed: () -> Boolean = { false }
) {
    val app = PGPonyApp.instance
    val prefs = remember { app.getSharedPreferences("pgpony_prefs", android.content.Context.MODE_PRIVATE) }
    val factory = remember { PGPonyViewModelFactory(app.keyRepository, prefs, app.contactsService) }

    val keyringVm: KeyringViewModel = viewModel(factory = factory)
    val encDecVm: EncryptDecryptViewModel = viewModel(factory = factory)
    val exchangeVm: ExchangeViewModel = viewModel(factory = factory)
    val contactsVm: ContactsViewModel = viewModel(factory = factory)
    val settingsVm: SettingsViewModel = viewModel(factory = factory)

    // ── First-run onboarding gate (Phase 3, inline-gen in Phase 3.1) ────
    //
    // A14 Picker fix — rememberSaveable instead of remember so this
    // state survives Activity recreation. As of RC4 MainActivity declares
    // configChanges="locale|layoutDirection", so on API 33+ a language
    // switch lands as an in-place onConfigurationChanged (no recreate, no
    // flash, and the current route is preserved). 4.8.0 adds screenLayout:
    // the first switch away from the system language after a cold start
    // also reports a screenLayout change (diff 0x2104), and without it that
    // one switch recreated with a black flash. API 26-32 still gets a
    // real recreate via AppCompat's compat shim, and any config change
    // (rotation, dark mode) recreates on every API level — so this
    // saveable is still required. With plain `remember`, the recreated
    // Composable would re-read
    // `prefs.getBoolean("onboarding_completed", false)` — which returns
    // `true` for anyone who completed onboarding before tapping "Replay
    // first-run intro" (replay only mutates the in-memory flag, not the
    // persisted one). The recreate would then drop them straight into
    // the main app instead of back into the replayed onboarding.
    // rememberSaveable persists through onSaveInstanceState so the
    // in-memory value survives the recreate.
    var onboardingDone by rememberSaveable {
        mutableStateOf(prefs.getBoolean("onboarding_completed", false))
    }

    // 4.0.0 Phase 3 — onboarding "Restore from a backup" defers its
    // navigation: the NavHost isn't composed during onboarding (early
    // return below), so we flag it and navigate once the main graph exists.
    var pendingOpenBackup by rememberSaveable { mutableStateOf(false) }

    if (!onboardingDone) {
        val finishOnboarding = {
            prefs.edit().putBoolean("onboarding_completed", true).apply()
            onboardingDone = true
        }
        OnboardingScreen(
            prefs = prefs,
            keyringVm = keyringVm,
            onComplete = finishOnboarding,
            onImportExisting = {
                // Land in the keyring with the import sheet open.
                keyringVm.showImport()
                finishOnboarding()
            },
            onRestoreBackup = {
                pendingOpenBackup = true
                finishOnboarding()
            }
        )
        return
    }

    // ── Phase A11: Biometric lock gate ───────────────────────────────────
    //
    // When the user has enabled "Biometric Lock" in Settings the
    // SharedPreferences key `biometric_lock` is true. On a fresh
    // launch we start locked; LockScreen handles the auth prompt and
    // calls `onUnlock` on success. The DisposableEffect below
    // re-engages the lock whenever the activity goes ON_STOP (user
    // backgrounds the app, switches to another app, or any other
    // activity comes in front).
    //
    // Slight iOS divergence: this fires ON_STOP on the activity,
    // which also triggers for the system file picker and CREATE_DOCUMENT
    // flows. That means picking a file to encrypt or saving a
    // decrypted file will re-lock when control returns to MainActivity.
    // Deliberate trade-off in favor of security and against pulling in
    // `androidx.lifecycle:lifecycle-process` for ProcessLifecycleOwner;
    // can revisit if the file-picker re-prompt becomes annoying in
    // practice. iOS doesn't see this because UIDocumentPicker on iOS
    // is a sheet within the same app context — no willResignActive
    // firing.
    //
    // The toggle's enabledness in Settings is gated on
    // BiometricGate.canAuthenticate (A11 SettingsViewModel change),
    // so when the flag is true we can trust biometric is available
    // at launch. If the user later disables biometric in System
    // Settings without untoggling here, the LockScreen surfaces a
    // clear error message and keeps the unlock button available
    // for a retry — they can re-enroll and unlock without uninstall.
    // 4.7.0 (item 32): the lock is on for a PGPony PIN as well as for device
    // unlock (AppLock.isEnabled); LockScreen picks the PIN screen when a PIN is set.
    val biometricLockEnabled = remember {
        com.pgpony.android.lock.AppLock.isEnabled(app)
    }
    var isLocked by remember { mutableStateOf(biometricLockEnabled) }

    val lifecycleOwner = LocalLifecycleOwner.current
    DisposableEffect(lifecycleOwner) {
        // 4.7.0 (item 32): attached whatever the lock was at launch, so a PIN
        // (or device unlock) turned on in Settings re-locks on the next ON_STOP
        // instead of the next launch. The check at event time is a file stat
        // and a prefs read.
        val observer = LifecycleEventObserver { _, event ->
            // RC5 (Kevin): re-check the pref at event time instead of
            // trusting the composition-time snapshot. A clear-all
            // (reinstall semantics) wipes `biometric_lock` mid-session;
            // without the live read the stale snapshot would re-lock a
            // factory-fresh app on the next ON_STOP.
            if (event == Lifecycle.Event.ON_STOP && !isAutoLockSuppressed() &&
                com.pgpony.android.lock.AppLock.isEnabled(app)
            ) {
                isLocked = true
                // 4.7.0 (item 32): Settings' PIN check does not outlive a lock.
                com.pgpony.android.lock.AppLock.noteLocked()
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    // 4.2.0 RC2 (D#19): navController used to be created AFTER this gate,
    // so the whole NavHost (and everything nested in it) was torn down on
    // lock and rebuilt from scratch on unlock. Hoisted above the gate so
    // the nav graph, and every screen's own state, stays composed and
    // alive across a lock/unlock cycle; LockScreen now renders as an
    // overlay near the end of this function instead of an early return.
    val navController = rememberNavController()
    val navBackStackEntry by navController.currentBackStackEntryAsState()
    val currentDestination = navBackStackEntry?.destination

    // Consume the onboarding "restore backup" request once the NavHost is
    // up (the LaunchedEffect body runs after this composition, so the nav
    // graph is set by then).
    // 4.6.3 (4.7.0 item 19 E, Play crash): the NavHost sits inside the
    // Scaffold's content, which is composed during layout, so an effect here
    // can run before the graph is set, and navController.graph then throws
    // IllegalStateException (a cold start from a share or open-with intent).
    // Each navigating effect waits for the first back-stack entry, which
    // exists only once the graph does.
    LaunchedEffect(pendingOpenBackup) {
        if (pendingOpenBackup) {
            navController.currentBackStackEntryFlow.first()
            pendingOpenBackup = false
            navController.navigate("backup")
        }
    }

    // #58 (CertainBot): a shared public key can jump to Encrypt with itself
    // preselected as recipient. The import flow sets the fingerprint; consume
    // it once the nav graph exists, preselect the recipient, and route over.
    val keyringStateForEncryptJump by keyringVm.state.collectAsState()
    LaunchedEffect(keyringStateForEncryptJump.pendingEncryptToFingerprint) {
        val encryptToFp = keyringStateForEncryptJump.pendingEncryptToFingerprint
        if (encryptToFp != null) {
            navController.currentBackStackEntryFlow.first() // 4.6.3: see above
            keyringVm.consumeEncryptToFingerprint()
            encDecVm.preselectRecipient(encryptToFp)
            navController.navigate(Screen.Encrypt.route) {
                popUpTo(navController.graph.startDestinationId) { saveState = true }
                launchSingleTop = true
            }
        }
    }

    // 4.7.0 (item 38, #72): a share that mixes encrypted and other files
    // waits here for the user's choice.
    var sharedFilesChoice by remember { mutableStateOf<IntentAction.ChooseSharedFiles?>(null) }
    sharedFilesChoice?.let { choice ->
        AlertDialog(
            onDismissRequest = { sharedFilesChoice = null },
            title = { Text(stringResource(R.string.share_files_choice_title)) },
            text = {
                Text(
                    stringResource(
                        R.string.share_files_choice_message,
                        choice.encrypted.size,
                        choice.all.size
                    )
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    sharedFilesChoice = null
                    pendingAction.value = IntentAction.DecryptFiles(choice.encrypted)
                }) {
                    Text(stringResource(R.string.share_files_choice_decrypt_format, choice.encrypted.size))
                }
            },
            dismissButton = {
                Row {
                    TextButton(onClick = { sharedFilesChoice = null }) {
                        Text(stringResource(R.string.common_button_cancel))
                    }
                    TextButton(onClick = {
                        sharedFilesChoice = null
                        pendingAction.value = IntentAction.ComposeBundle(choice.all)
                    }) {
                        Text(stringResource(R.string.share_files_choice_encrypt))
                    }
                }
            }
        )
    }

    // Handle pending intent actions
    val action = pendingAction.value
    LaunchedEffect(action) {
        // 4.6.3: see the note above LaunchedEffect(pendingOpenBackup).
        if (action !is IntentAction.None) navController.currentBackStackEntryFlow.first()
        when (action) {
            is IntentAction.EncryptText -> {
                encDecVm.updateEncryptInput(action.text)
                navController.navigate(Screen.Encrypt.route) {
                    popUpTo(navController.graph.startDestinationId) { saveState = true }
                    launchSingleTop = true
                }
                pendingAction.value = IntentAction.None
            }
            is IntentAction.DecryptText -> {
                encDecVm.updateDecryptInput(action.armoredMessage)
                navController.navigate(Screen.Decrypt.route) {
                    popUpTo(navController.graph.startDestinationId) { saveState = true }
                    launchSingleTop = true
                }
                pendingAction.value = IntentAction.None
            }
            is IntentAction.VerifyText -> {
                // 4.6.0 (item 6): nothing to unlock for a signed-only message,
                // so verify at once; the banner shows the signer and trust.
                encDecVm.updateDecryptInput(action.signedMessage)
                navController.navigate(Screen.Decrypt.route) {
                    popUpTo(navController.graph.startDestinationId) { saveState = true }
                    launchSingleTop = true
                }
                encDecVm.decrypt()
                pendingAction.value = IntentAction.None
            }
            is IntentAction.ImportKey -> {
                keyringVm.showImport()
                keyringVm.updateImportText(action.armoredKey)
                navController.navigate(Screen.Keyring.route) {
                    popUpTo(navController.graph.startDestinationId) { saveState = true }
                    launchSingleTop = true
                }
                pendingAction.value = IntentAction.None
            }
            is IntentAction.DecryptFile -> {
                // ── 3.1.0 Phase 1 (C1/C3) — pre-3.1.0 handler, superseded.
                // The old path base64-encoded the binary into the TEXT
                // editor, which (a) produced input the decrypt path could
                // never parse (a "(Binary PGP file: …)" prefix + base64 is
                // not an OpenPGP message) and (b) rendered a giant string
                // for large files — Diego's freeze, the exact anti-pattern
                // C3 removes. Kept for reference:
                //
                // val b64 = android.util.Base64.encodeToString(action.data, android.util.Base64.NO_WRAP)
                // encDecVm.updateDecryptInput("(Binary PGP file: ${action.filename ?: "unknown"})\n$b64")
                //
                // New path: land on the Decrypt tab's FILE mode with the
                // file card populated — the same surface as picking the
                // file manually, so card detection, the password-message
                // note, and the passphrase prompt all work unchanged.
                encDecVm.setDecryptMode(DecryptMode.FILE)
                // 4.0.4 — a large share arrives as a URI with no bytes;
                // the VM streams it instead of buffering.
                val decBytes = action.data
                if (decBytes != null) {
                    encDecVm.setFileToDecrypt(
                        name = action.filename ?: "encrypted_file",
                        size = decBytes.size.toLong(),
                        bytes = decBytes
                    )
                } else if (action.uri != null) {
                    encDecVm.setFileToDecrypt(
                        name = action.filename ?: "encrypted_file",
                        size = com.pgpony.android.intent.DocumentBytes
                            .declaredSize(PGPonyApp.instance.contentResolver, action.uri) ?: -1L,
                        uri = action.uri
                    )
                }
                navController.navigate(Screen.Decrypt.route) {
                    popUpTo(navController.graph.startDestinationId) { saveState = true }
                    launchSingleTop = true
                }
                pendingAction.value = IntentAction.None
            }
            is IntentAction.EncryptFile -> {
                // 3.1.0 Phase 1 (C1) — any non-PGP file opened/shared into
                // the app lands on the Encrypt tab's FILE mode with the
                // file preloaded (iOS "everything else opens to Encrypt
                // with recipients ready" parity — the default-recipient
                // preselection already runs in the Encrypt screen).
                encDecVm.setMode(EncryptMode.FILE)
                // 4.0.4 — see the DecryptFile branch above.
                val encBytes = action.data
                if (encBytes != null) {
                    encDecVm.setFileToEncrypt(
                        name = action.filename ?: "shared_file",
                        size = encBytes.size.toLong(),
                        bytes = encBytes
                    )
                } else if (action.uri != null) {
                    encDecVm.setFileToEncrypt(
                        name = action.filename ?: "shared_file",
                        size = com.pgpony.android.intent.DocumentBytes
                            .declaredSize(PGPonyApp.instance.contentResolver, action.uri) ?: -1L,
                        uri = action.uri
                    )
                }
                navController.navigate(Screen.Encrypt.route) {
                    popUpTo(navController.graph.startDestinationId) { saveState = true }
                    launchSingleTop = true
                }
                pendingAction.value = IntentAction.None
            }
            is IntentAction.ComposeBundle -> {
                // 3.1.0 Phase 6 (J5): multi-file share lands pre-loaded in
                // Bundle mode; the user adds an optional note, picks
                // recipients, and encrypts (J3/J4 UI unchanged).
                // 4.2.0 RC6 (#32): the share now hands over uri refs,
                // never bytes; clear any draft, then add each ref so the
                // attachments stream at encrypt time.
                encDecVm.startBundleFromShare(emptyList())
                for (f in action.files) {
                    encDecVm.addBundleAttachmentRef(f.filename, f.contentType, f.size, f.uri)
                }
                navController.navigate(Screen.Encrypt.route) {
                    popUpTo(navController.graph.startDestinationId) { saveState = true }
                    launchSingleTop = true
                }
                pendingAction.value = IntentAction.None
            }
            is IntentAction.DecryptFiles -> {
                // 4.7.0 (item 38, #72): several encrypted files shared in.
                // Each one decrypts and verifies on its own in the batch
                // sheet on the Decrypt tab, instead of being wrapped into a
                // new encrypted package.
                encDecVm.setDecryptMode(DecryptMode.FILE)
                encDecVm.startDecryptBatch(action.files.map { it.toBundleRef() })
                navController.navigate(Screen.Decrypt.route) {
                    popUpTo(navController.graph.startDestinationId) { saveState = true }
                    launchSingleTop = true
                }
                pendingAction.value = IntentAction.None
            }
            is IntentAction.ChooseSharedFiles -> {
                // 4.7.0 (item 38, #72): encrypted and other files together.
                // The dialog below asks; nothing is guessed.
                sharedFilesChoice = action
                pendingAction.value = IntentAction.None
            }
            is IntentAction.VerifyDetachedSignature -> {
                // 3.1.0 Phase 1 (C1) — a standalone detached signature
                // opens the Verify-a-file sheet with the signature side
                // preloaded; the user picks the original file. Open the
                // sheet FIRST (it resets both slots), then set the sig.
                encDecVm.openVerifyFileSheet()
                encDecVm.setVerifyFileSignature(
                    name = action.filename ?: "signature.asc",
                    bytes = action.data
                )
                navController.navigate(Screen.Decrypt.route) {
                    popUpTo(navController.graph.startDestinationId) { saveState = true }
                    launchSingleTop = true
                }
                pendingAction.value = IntentAction.None
            }
            is IntentAction.RestoreBackup -> {
                pendingRestoreBytes.value = action.data
                navController.navigate("backup") {
                    popUpTo(navController.graph.startDestinationId) { saveState = true }
                    launchSingleTop = true
                }
                pendingAction.value = IntentAction.None
            }
            IntentAction.None -> { /* no-op */ }
        }
    }

    Box(modifier = Modifier.fillMaxSize()) {
        Scaffold(
            // 4.0.0 Phase 6c (GitHub Issue B) — edge-to-edge. The window
            // background is black (themes.xml); enableEdgeToEdge() makes the
            // system bars transparent, so any area the app doesn't paint
            // shows through as a black strip. This root Scaffold previously
            // consumed the system-bar insets and padded the whole NavHost
            // inward, leaving the status- and nav-bar regions unpainted —
            // the reporter's dead black bands. Setting contentWindowInsets
            // to zero here hands inset handling DOWN: each screen's own
            // Scaffold/TopAppBar draws its surface behind the status bar,
            // and the NavigationBar below draws its surface behind the
            // navigation bar. Content now fills the display; no black strips.
            contentWindowInsets = WindowInsets(0, 0, 0, 0),
            bottomBar = {
                // 4.8.4 (item 6, #127): tabs hidden in Settings leave the bar.
                val hiddenTabs by com.pgpony.android.ui.settings.TabVisibility.hidden
                val visibleRoutes = visibleTabRoutes(hiddenTabs)
                NavigationBar {
                    bottomNavScreens.filter { it.route in visibleRoutes }.forEach { screen ->
                        // #45 (RC4, CertainBot): the Keyring tab stays UN-highlighted on
                        // Key Detail on purpose. An unlit tab reads as "tap me to go back",
                        // the cue for returning to the list.
                        // 4.8.0 RC6 (tabs): Contacts, now pushed from the Keyring, is
                        // treated the same as the other Keyring sub-screens: the bar
                        // stays, no tab is lit, and a tap on Keyring pops back to the list.
                        val selected = currentDestination?.hierarchy?.any { it.route == screen.route } == true
                        NavigationBarItem(
                            icon = {
                                Icon(
                                    imageVector = if (selected) screen.selectedIcon else screen.unselectedIcon,
                                    contentDescription = stringResource(screen.titleResId)
                                )
                            },
                            label = { NavBarLabel(stringResource(screen.titleResId)) },
                            selected = selected,
                            onClick = {
                                val current = currentDestination?.route
                                // Sub-screens of the tapped tab return to the tab's own root
                                // instead of the save/restore navigate, which would saveState
                                // the sub-screen and restoreState it straight back, leaving the
                                // view stuck where it was. This covers Key Detail
                                // ("keyring/{fingerprint}") and the Keyring's top-level
                                // sub-screens — the NFC/card flow and Recently Deleted — which
                                // are registered as their own routes but belong to the Keyring
                                // tab (#45).
                                // 4.8.0 RC6 (tabs): the rule moved to isSubScreenOfTab
                                // (NavTabs.kt) and now covers Contacts too.
                                val onSubScreenOfTappedTab = isSubScreenOfTab(current, screen.route)
                                if (onSubScreenOfTappedTab) {
                                    navController.popBackStack(screen.route, inclusive = false)
                                } else {
                                    navController.navigate(screen.route) {
                                        popUpTo(navController.graph.startDestinationId) { saveState = true }
                                        launchSingleTop = true
                                        restoreState = true
                                    }
                                }
                            }
                        )
                    }
                }
            }
        ) { padding ->
            NavHost(
                navController = navController,
                startDestination = Screen.Keyring.route,
                // consumeWindowInsets: the root Scaffold already reserves the
                // bottom nav-bar region via `padding`. Marking it consumed stops
                // each screen's own Scaffold from re-applying the system nav-bar
                // inset, which otherwise doubled up as a black band above the tab
                // bar, tall on 3-button nav, short on gesture nav (CertainBot).
                modifier = Modifier.padding(padding).consumeWindowInsets(padding)
            ) {
                composable(Screen.Keyring.route) {
                    // Phase A4a: tapping a key card navigates to the new
                    // KeyDetailScreen. The route uses the key's fingerprint
                    // as a path arg; the detail VM loads the key in a
                    // LaunchedEffect on the resolved arg.
                    KeyringScreen(
                        viewModel = keyringVm,
                        onKeyClick = { fingerprint ->
                            navController.navigate("keyring/$fingerprint")
                        },
                        onScanCard = { navController.navigate("card_scan") },
                        onOpenRecycleBin = { navController.navigate("recently_deleted") },
                        onOpenPair = { navController.navigate("pair") },
                        // 4.8.0 RC8 (item 4n): recipient groups, from the More menu.
                        onOpenGroups = {
                            navController.navigate(NavRoutes.GROUPS) { launchSingleTop = true }
                        },
                        // 4.8.0 RC6 (tabs): Contacts left the bottom bar and opens
                        // from the Keyring's top bar as a pushed page.
                        onOpenContacts = {
                            navController.navigate(NavRoutes.CONTACTS) { launchSingleTop = true }
                        },
                        // 4.7.0 RC6 (item 64, #92): the Exchange tab for that method.
                        onOpenExchange = { method ->
                            exchangeVm.setSection(
                                if (method == com.pgpony.android.ui.keyring.ImportMethod.QR_CODE) {
                                    com.pgpony.android.ui.exchange.ExchangeSection.SCAN_KEY
                                } else {
                                    com.pgpony.android.ui.exchange.ExchangeSection.KEY_SERVER
                                }
                            )
                            navController.navigate(Screen.Exchange.route) {
                                popUpTo(navController.graph.startDestinationId) { saveState = true }
                                launchSingleTop = true
                                restoreState = true
                            }
                        }
                    )
                }
                // Phase A4a: KeyDetailScreen route.
                composable(
                    route = "keyring/{fingerprint}",
                    arguments = listOf(navArgument("fingerprint") { type = NavType.StringType })
                ) { backStackEntry ->
                    val fingerprint = backStackEntry.arguments?.getString("fingerprint").orEmpty()
                    // viewModel() with a factory parameter produces a
                    // back-stack-entry-scoped VM — fresh instance per
                    // navigation, disposed when popped. Matches the
                    // ephemeral semantics of a per-key detail screen.
                    val detailVm: KeyDetailViewModel = viewModel(factory = factory)
                    KeyDetailScreen(
                        fingerprint = fingerprint,
                        viewModel = detailVm,
                        onBack = { navController.popBackStack() },
                        onChangeCardPin = { navController.navigate("card_pin_change") },
                        onEncryptToKey = { fp ->
                            encDecVm.preselectRecipient(fp)
                            navController.navigate(Screen.Encrypt.route) {
                                popUpTo(navController.graph.startDestinationId) { saveState = true }
                                launchSingleTop = true
                            }
                        },
                        onDecryptWithKey = { fp ->
                            // 4.6.0 (item 5, #63): carry the key into "Decrypt with".
                            encDecVm.preselectDecryptKey(fp)
                            navController.navigate(Screen.Decrypt.route) {
                                popUpTo(navController.graph.startDestinationId) { saveState = true }
                                launchSingleTop = true
                            }
                        }
                    )
                }
                // HW Phase 1: NFC hardware-key scan destination. Reached from
                // the Keyring FAB. Self-contained — talks to KeyRepository and
                // the Activity's reader-mode helpers directly, no shared VM.
                composable("card_scan") {
                    CardScanScreen(
                        onBack = { navController.popBackStack() },
                        onChangePin = { navController.navigate("card_pin_change") },
                        onSignTest = { navController.navigate("card_sign") },
                        onDecryptTest = { navController.navigate("card_decrypt") },
                        onManageCard = { navController.navigate("card_management") },
                        onGenerateKey = { navController.navigate("card_keygen") }
                    )
                }
                // HW Phase 2: Change the card's user PIN (PW1).
                composable("card_pin_change") {
                    CardPinChangeScreen(
                        onBack = { navController.popBackStack() },
                        // After a successful change there's nothing left to do on
                        // the card screens, so return straight to the Keyring tab
                        // (popping card_scan + card_pin_change off the stack).
                        onDone = {
                            navController.navigate(Screen.Keyring.route) {
                                popUpTo(Screen.Keyring.route) { inclusive = false }
                                launchSingleTop = true
                            }
                        }
                    )
                }
                // Phase C0: Password Store (pass) — list + import. Opt-in via Settings.
                composable("pass_store") {
                    PassStoreListScreen(
                        onBack = { navController.popBackStack() },
                        onOpenStore = { storeId -> navController.navigate("pass_browser/$storeId") }
                    )
                }
                // Phase C1: browse a store's folder tree.
                composable(
                    "pass_browser/{storeId}",
                    arguments = listOf(navArgument("storeId") { type = NavType.StringType })
                ) { entry ->
                    val storeId = entry.arguments?.getString("storeId") ?: ""
                    PassBrowserScreen(
                        storeId = storeId,
                        onBack = { navController.popBackStack() },
                        onOpenEntry = { sid, rel ->
                            navController.navigate("pass_entry/$sid/${android.net.Uri.encode(rel)}")
                        }
                    )
                }
                // Phase C1: decrypt + view a single entry.
                composable(
                    "pass_entry/{storeId}/{relPath}",
                    arguments = listOf(
                        navArgument("storeId") { type = NavType.StringType },
                        navArgument("relPath") { type = NavType.StringType }
                    )
                ) { entry ->
                    val storeId = entry.arguments?.getString("storeId") ?: ""
                    val relPath = entry.arguments?.getString("relPath") ?: ""
                    PassEntryScreen(
                        storeId = storeId,
                        relativePath = relPath,
                        onBack = { navController.popBackStack() }
                    )
                }
                // Phase B1: on-card key generation.
                composable("card_keygen") {
                    CardKeygenScreen(
                        onBack = { navController.popBackStack() },
                        onDone = {
                            navController.navigate(Screen.Keyring.route) {
                                popUpTo(Screen.Keyring.route) { inclusive = false }
                                launchSingleTop = true
                            }
                        }
                    )
                }
                // Phase B2: admin-PIN lifecycle (change admin PIN, unblock user
                // PIN, factory reset).
                composable("card_management") {
                    CardManagementScreen(
                        onBack = { navController.popBackStack() },
                        onDone = {
                            navController.navigate(Screen.Keyring.route) {
                                popUpTo(Screen.Keyring.route) { inclusive = false }
                                launchSingleTop = true
                            }
                        }
                    )
                }
                // HW Phase 2b: clear-sign a test message with the card key.
                composable("card_sign") {
                    CardSignScreen(onBack = { navController.popBackStack() })
                }
                // HW Phase 3b: decrypt a test message with the card key.
                composable("card_decrypt") {
                    CardDecryptScreen(onBack = { navController.popBackStack() })
                }
                composable(Screen.Encrypt.route) { EncryptScreen(viewModel = encDecVm) }
                composable(Screen.Decrypt.route) { DecryptScreen(viewModel = encDecVm) }
                composable(Screen.Exchange.route) { ExchangeScreen(viewModel = exchangeVm, keyringViewModel = keyringVm) }
                // 4.8.0 RC6 (tabs): a pushed destination under the Keyring, not a
                // tab. contactsVm stays activity-scoped, so the search query and the
                // loaded list outlive the page; Back (arrow or system) pops to the Keyring.
                composable(NavRoutes.CONTACTS) {
                    ContactsScreen(viewModel = contactsVm, onBack = { navController.popBackStack() })
                }
                composable("backup") {
                    // Consume the pending bytes exactly once so navigating
                    // back and forth doesn't re-trigger the restore.
                    val initial = remember {
                        pendingRestoreBytes.value.also { pendingRestoreBytes.value = null }
                    }
                    com.pgpony.android.ui.backup.BackupScreen(
                        onDismiss = { navController.popBackStack() },
                        initialRestoreBytes = initial,
                        onRestored = { keyringVm.loadKeys() }
                    )
                }
                composable(Screen.Settings.route) {
                    SettingsScreen(
                        viewModel = settingsVm,
                        onReplayOnboarding = { onboardingDone = false },
                        onOpenPassStore = { navController.navigate("pass_store") },
                        onKeysChanged = { keyringVm.loadKeys() },
                        onOpenRecycleBin = { navController.navigate("recently_deleted") },
                        onOpenPair = { navController.navigate("pair") },
                        onOpenSshKeys = { navController.navigate("ssh_keys") { launchSingleTop = true } }
                    )
                }
                // 4.8.0 RC7 (item 1): Settings > SSH keys, the experimental
                // ssh-mldsa44-ed25519 keys held outside the OpenPGP keyring.
                composable("ssh_keys") {
                    com.pgpony.android.ui.settings.SshKeysScreen(
                        onBack = { navController.popBackStack() }
                    )
                }
                // 4.6.3 (4.7.0 item 21): pair with PGPony Desktop or another phone.
                composable("pair") {
                    com.pgpony.android.ui.pair.PairScreen(
                        onBack = { navController.popBackStack() },
                        onKeysChanged = { keyringVm.loadKeys() },
                        // From the summary, after the session ended: the pairing
                        // screen leaves the stack, so Back from the key lands on the Keyring.
                        onOpenKey = { fingerprint ->
                            navController.navigate("keyring/$fingerprint") {
                                popUpTo(Screen.Keyring.route) { inclusive = false }
                            }
                        },
                        onOpenKeyring = {
                            navController.navigate(Screen.Keyring.route) {
                                popUpTo(Screen.Keyring.route) { inclusive = false }
                                launchSingleTop = true
                            }
                        }
                    )
                }
                // 4.8.0 RC8 (item 4n): Keyring > Groups. Its own view model;
                // Back (arrow or system) pops to the Keyring.
                composable(NavRoutes.GROUPS) {
                    com.pgpony.android.ui.groups.GroupsScreen(onBack = { navController.popBackStack() })
                }
                // §5.6.1 (#36 part 1): key recycle bin. Reuses the shared
                // KeyringViewModel for its repo-backed list + actions.
                composable("recently_deleted") {
                    RecentlyDeletedScreen(
                        viewModel = keyringVm,
                        onBack = { navController.popBackStack() }
                    )
                }
            }
        }

        // 4.2.0 RC2 (D#19): LockScreen renders as an overlay on top of
        // the still-composed NavHost rather than replacing it, so
        // navigation and screen state (e.g. mid Password Store flow)
        // survive a lock/unlock cycle instead of being torn down and
        // rebuilt on unlock. FLAG_SECURE is deliberately NOT what keeps
        // this content out of the recents thumbnail (see the G8 note
        // below this function): FLAG_SECURE stays scoped to the secure
        // screens unless Block screenshots is on. Recents protection is API 33+'s
        // setRecentsScreenshotEnabled(false) plus the G8 privacy cover
        // on pre-33, both already scoped to the whole activity task and
        // unaffected by whether the NavHost is composed underneath.
        if (isLocked) {
            LockScreen(onUnlock = { isLocked = false })
        }
    }
}

// ── 4.0.0 Phase 9 (G8): privacy cover ──────────────────────────────────
//
// Full-screen cover shown while the activity is paused, so the app
// switcher / Recents shows branding instead of keys or plaintext.
// ON_PAUSE raises it unless a suppressed excursion (our own document /
// photo pickers, save flows, NFC — the same suppressAutoLock flag the
// ON_STOP app-lock honors) caused the pause; ON_RESUME drops it. On
// API 33+ setRecentsScreenshotEnabled(false) in onCreate blanks the
// snapshot outright and this cover is the belt-and-suspenders visual
// during the switcher transition; pre-33 the cover IS what the
// snapshot captures. FLAG_SECURE stays scoped to the secure screens by
// default, since applied globally it breaks in-app screenshots of QR key
// sharing; 4.8.5 RC2 (item 11) lets the user turn it on everywhere.
//
// Succession note (Phases 3/4): ProviderInteractionActivity coming to
// the front pauses MainActivity, and the cover behind an activity that
// covers the whole screen anyway is harmless — no suppression needed.
// If a provider surface ever renders MainActivity partially visible,
// wrap its launch in the same suppress pattern the pickers use.
/**
 * 4.1.0 Phase 12b — a bottom-nav label that shrinks instead of truncating.
 *
 * `fontSize = 10.sp, maxLines = 1` gave "Keyrin", "Encryp", "Settin" on One
 * UI, which ships a larger default font scale than stock. It is visible in
 * every Samsung screenshot we have.
 *
 * Compose Foundation 1.8 does this with one parameter, `TextAutoSize`. The
 * BOM here is 2024.12.01, and bumping Compose in the release that is trying
 * to become byte-for-byte reproducible on F-Droid is not a trade worth
 * making for a nav label — the same reasoning that pinned buildTools to
 * 35.0.0 in Phase 12a rather than "upgrading" it to match compileSdk.
 *
 * So: the pre-1.8 idiom. Start at the size the user's scale asks for, and
 * step down only when the measured result actually overflows. Someone on
 * default settings sees no change whatsoever, and someone who has turned
 * their font up gets a smaller label rather than half a word — which is the
 * right way round, since a truncated label is not more accessible for being
 * larger.
 *
 * Drawing is held until the size settles so the shrink passes do not flash
 * a clipped label for a frame or two. Both bits of state are keyed on the
 * text, so switching locale re-measures from scratch.
 */
@Composable
private fun NavBarLabel(text: String) {
    var scale by remember(text) { mutableStateOf(1f) }
    var settled by remember(text) { mutableStateOf(false) }
    Text(
        text = text,
        fontSize = 10.sp * scale,
        maxLines = 1,
        softWrap = false,
        modifier = Modifier.drawWithContent { if (settled) drawContent() },
        onTextLayout = { result ->
            if (result.hasVisualOverflow && scale > 0.7f) {
                scale *= 0.9f
            } else {
                settled = true
            }
        },
    )
}

@Composable
private fun PrivacyCover(isSuppressed: () -> Boolean) {
    var visible by remember { mutableStateOf(false) }
    val lifecycleOwner = LocalLifecycleOwner.current
    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            when (event) {
                Lifecycle.Event.ON_PAUSE -> if (!isSuppressed()) visible = true
                Lifecycle.Event.ON_RESUME -> visible = false
                else -> {}
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }
    if (visible) {
        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(MaterialTheme.colorScheme.background),
            contentAlignment = Alignment.Center
        ) {
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Icon(
                    imageVector = Icons.Filled.Lock,
                    contentDescription = null,
                    tint = Color(0xFF8B5CF6),
                    modifier = Modifier.size(56.dp)
                )
                Spacer(modifier = Modifier.height(12.dp))
                Text(
                    text = stringResource(R.string.app_name),
                    style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.SemiBold
                )
            }
        }
    }
}

/** 4.7.0 (item 38, #72): a shared file as the ref the batch decrypt reads. */
private fun IntentAction.ShareFileRef.toBundleRef() =
    com.pgpony.android.ui.encrypt.BundleAttachmentRef(
        filename = filename,
        contentType = contentType,
        size = size,
        uri = uri
    )
