// TabVisibility.kt
// PGPony Android 4.8.4 (item 6, #127): hiding bottom bar tabs.
//
// Settings > Appearance lists the tabs that can be hidden (hideableTabRoutes:
// Encrypt, Decrypt, Exchange) with a switch each. The choice is stored in
// pgpony_prefs as a comma-separated list and held in an observable state the
// bar reads, seeded in PGPonyApp.onCreate like ThemeState, so the first frame
// already has the right tabs. A hidden tab's screen is still reachable from
// inside the app (Encrypt to this key, a shared file, and so on). Clear All
// Data clears pgpony_prefs, which brings every tab back.

package com.pgpony.android.ui.settings

import android.content.Context
import androidx.compose.runtime.MutableState
import androidx.compose.runtime.mutableStateOf
import com.pgpony.android.formatHiddenTabs
import com.pgpony.android.parseHiddenTabs

object TabVisibility {
    private const val PREFS = "pgpony_prefs"
    private const val KEY = "hidden_tabs"

    /** The hidden tab routes. Read by the bottom bar and Settings. */
    val hidden: MutableState<Set<String>> = mutableStateOf(emptySet())

    fun initFromPrefs(context: Context) {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        hidden.value = parseHiddenTabs(prefs.getString(KEY, null))
    }

    /** Show or hide the tab at [route]; routes that can't be hidden are ignored. */
    fun setHidden(context: Context, route: String, hide: Boolean) {
        val next = if (hide) hidden.value + route else hidden.value - route
        val clean = parseHiddenTabs(formatHiddenTabs(next))
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putString(KEY, formatHiddenTabs(clean)).apply()
        hidden.value = clean
    }
}
