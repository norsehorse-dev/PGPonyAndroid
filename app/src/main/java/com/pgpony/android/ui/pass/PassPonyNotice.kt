// PassPonyNotice.kt
// PGPony Android 4.8.4 (item 8): pointing Password Store users to PassPony.
//
// PGPony's Password Store reads pass stores in place and stays as it is, with
// no new pass features. PassPony is the pass app: autofill, editing, git sync,
// one-time codes, and (3.0) PGPony as its key app. The notice shows in three
// places: a line under the Settings toggle, a dialog the first time the
// Password Store is turned on, and a card on the store list that can be hidden
// until the next PGPony update.
//
// The button opens PassPony when it is installed (AndroidManifest <queries>
// lists com.passpony.android), and passpony.app otherwise, which links to every
// place PassPony is published.

package com.pgpony.android.ui.pass

import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.pgpony.android.BuildConfig
import com.pgpony.android.R

object PassPonyLinks {
    const val PACKAGE = "com.passpony.android"
    const val SITE = "https://passpony.app"

    private const val PREFS = "pgpony_prefs"
    private const val KEY_CARD_HIDDEN_AT = "passpony_notice_hidden_version"
    private const val KEY_DIALOG_SHOWN = "passpony_notice_dialog_shown"

    fun launchIntent(context: Context): Intent? =
        runCatching { context.packageManager.getLaunchIntentForPackage(PACKAGE) }.getOrNull()

    fun open(context: Context, url: String) {
        runCatching {
            context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        }
    }

    /** Open PassPony when it is installed, else passpony.app. */
    fun openOrGet(context: Context) {
        val launch = launchIntent(context)
        if (launch != null) {
            runCatching { context.startActivity(launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
        } else {
            open(context, SITE)
        }
    }

    private fun prefs(context: Context) = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    /** The store list's card shows until hidden, and again after the next PGPony update. */
    fun cardHidden(context: Context): Boolean =
        prefs(context).getInt(KEY_CARD_HIDDEN_AT, -1) >= BuildConfig.VERSION_CODE

    fun hideCard(context: Context) {
        prefs(context).edit().putInt(KEY_CARD_HIDDEN_AT, BuildConfig.VERSION_CODE).apply()
    }

    /** True the first time it is asked, then false: the dialog when the Password Store is turned on. */
    fun takeFirstEnableDialog(context: Context): Boolean {
        val p = prefs(context)
        if (p.getBoolean(KEY_DIALOG_SHOWN, false)) return false
        p.edit().putBoolean(KEY_DIALOG_SHOWN, true).apply()
        return true
    }
}

@Composable
private fun primaryLabel(installed: Boolean): String =
    stringResource(if (installed) R.string.passpony_notice_open else R.string.passpony_notice_get)

/** The card on the Password Store list, and (without [onHide]) the Settings line. */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun PassPonyNoticeCard(
    modifier: Modifier = Modifier,
    compact: Boolean = false,
    onHide: (() -> Unit)? = null
) {
    val context = LocalContext.current
    val installed = remember { PassPonyLinks.launchIntent(context) != null }
    Card(
        modifier = modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.secondaryContainer)
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            if (!compact) {
                Text(
                    stringResource(R.string.passpony_notice_title),
                    style = MaterialTheme.typography.titleSmall,
                    color = MaterialTheme.colorScheme.onSecondaryContainer
                )
            }
            Text(
                stringResource(if (compact) R.string.passpony_notice_short else R.string.passpony_notice_body),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSecondaryContainer
            )
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = { PassPonyLinks.openOrGet(context) }) { Text(primaryLabel(installed)) }
                if (onHide != null) {
                    TextButton(onClick = onHide) { Text(stringResource(R.string.passpony_notice_hide)) }
                }
            }
        }
    }
}

/** Shown once, the first time the Password Store is turned on in Settings. */
@Composable
fun PassPonyEnableDialog(onDismiss: () -> Unit) {
    val context = LocalContext.current
    val installed = remember { PassPonyLinks.launchIntent(context) != null }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.passpony_notice_title)) },
        text = { Text(stringResource(R.string.passpony_notice_body)) },
        confirmButton = {
            TextButton(onClick = {
                PassPonyLinks.openOrGet(context)
                onDismiss()
            }) { Text(primaryLabel(installed)) }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text(stringResource(R.string.passpony_notice_keep)) }
        }
    )
}
