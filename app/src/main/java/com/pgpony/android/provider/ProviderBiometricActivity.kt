// ProviderBiometricActivity.kt
// PGPony Android 4.8.6 RC2: the fingerprint prompt for an app linked over the
// OpenPGP API, shown when "Require fingerprint to sign" or "Require for
// Decryption" is on (see ProviderBiometricGrant). Launched only through the
// PendingIntent the service attaches (not exported). On success the app's
// grant is recorded in this process and the client's original request is
// echoed back, so the client runs it again and the service lets it through.

package com.pgpony.android.provider

import android.app.Activity
import android.content.Intent
import android.os.Build
import android.os.Bundle
import androidx.fragment.app.FragmentActivity
import com.pgpony.android.R
import com.pgpony.android.ui.keyring.BiometricGate

class ProviderBiometricActivity : FragmentActivity() {

    companion object {
        const val EXTRA_API_DATA = "com.pgpony.android.provider.BIOMETRIC_API_DATA"
        const val EXTRA_CALLING_PACKAGE = "com.pgpony.android.provider.BIOMETRIC_CALLING_PACKAGE"
        const val EXTRA_PURPOSE = "com.pgpony.android.provider.BIOMETRIC_PURPOSE"
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        ProviderWindowGuard.harden(this)

        @Suppress("DEPRECATION")
        val apiData: Intent? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent.getParcelableExtra(EXTRA_API_DATA, Intent::class.java)
        } else {
            intent.getParcelableExtra(EXTRA_API_DATA)
        }
        val callingPackage = intent.getStringExtra(EXTRA_CALLING_PACKAGE)
        val purpose = intent.getStringExtra(EXTRA_PURPOSE)
            ?.let { runCatching { ProviderBiometricGrant.Purpose.valueOf(it) }.getOrNull() }
        if (apiData == null || callingPackage.isNullOrBlank() || purpose == null) {
            setResult(Activity.RESULT_CANCELED)
            finish()
            return
        }

        val (title, subtitle) = when (purpose) {
            ProviderBiometricGrant.Purpose.SIGN ->
                getString(R.string.sign_biometric_prompt_title) to getString(R.string.sign_biometric_prompt_subtitle)
            ProviderBiometricGrant.Purpose.DECRYPT ->
                getString(R.string.decrypt_biometric_prompt_title) to getString(R.string.decrypt_biometric_prompt_subtitle)
        }
        BiometricGate.authenticate(
            activity = this,
            title = title,
            subtitle = subtitle,
            onSuccess = {
                ProviderBiometricGrant.grant(callingPackage, purpose)
                setResult(Activity.RESULT_OK, Intent(apiData))
                finish()
            },
            onError = { _, _ ->
                setResult(Activity.RESULT_CANCELED)
                finish()
            }
        )
    }

    /** Ignore touches delivered through an obscuring overlay, as the other provider screens do. */
    override fun dispatchTouchEvent(ev: android.view.MotionEvent): Boolean {
        if (ProviderWindowGuard.isObscured(ev)) return false
        return super.dispatchTouchEvent(ev)
    }
}
