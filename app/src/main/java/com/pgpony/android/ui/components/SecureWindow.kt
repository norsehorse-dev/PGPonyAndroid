// SecureWindow.kt
// PGPony Android 4.8.5 RC2 (item 11): FLAG_SECURE in one place.
//
// The backup recovery code is the only secret protecting a .pgpony file, and
// its screen did not set FLAG_SECURE, so a screenshot or a screen recording
// captured it. The recovery code screen now always blocks screenshots, like
// the pass entry screen and the SSH passphrase dialogs, and Settings,
// Security has "Block screenshots" for every PGPony window. The setting is
// off by default.
//
// [SecureWindow] adds FLAG_SECURE while it is shown. Leaving it clears the
// flag only when the app-wide setting is off, so closing a secure screen
// never lifts the app-wide block. The OpenPGP API's own screens already set
// FLAG_SECURE (ProviderWindowGuard) and are not affected by the setting.

package com.pgpony.android.ui.components

import android.app.Activity
import android.content.Context
import android.content.ContextWrapper
import android.view.WindowManager
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.ui.platform.LocalContext

object ScreenshotBlock {
    const val PREF_KEY = "block_screenshots"
    private const val PREFS_NAME = "pgpony_prefs"

    /** Default OFF, for new and existing installs. */
    fun isEnabled(context: Context): Boolean =
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).getBoolean(PREF_KEY, false)

    fun setEnabled(context: Context, enabled: Boolean) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit().putBoolean(PREF_KEY, enabled).apply()
    }

    /** Whether leaving a secure screen clears FLAG_SECURE: only when the app-wide block is off. */
    fun clearsOnLeave(appWideBlock: Boolean): Boolean = !appWideBlock

    /** Sets or clears FLAG_SECURE on [activity]'s window to match the setting. */
    fun apply(activity: Activity) {
        if (isEnabled(activity)) {
            activity.window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        } else {
            activity.window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
    }

    /** [apply] on the activity behind [context], when there is one. */
    fun applyTo(context: Context) {
        context.findHostActivity()?.let { apply(it) }
    }
}

/** Keeps the window out of screenshots, screen recording and screen sharing while shown. */
@Composable
fun SecureWindow() {
    val context = LocalContext.current
    DisposableEffect(Unit) {
        val window = context.findHostActivity()?.window
        window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        onDispose {
            if (ScreenshotBlock.clearsOnLeave(ScreenshotBlock.isEnabled(context))) {
                window?.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
            }
        }
    }
}

private tailrec fun Context.findHostActivity(): Activity? = when (this) {
    is Activity -> this
    is ContextWrapper -> baseContext.findHostActivity()
    else -> null
}
