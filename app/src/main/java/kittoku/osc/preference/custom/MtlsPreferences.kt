package kittoku.osc.preference.custom

import android.content.Context
import android.util.AttributeSet
import androidx.preference.Preference
import kittoku.osc.preference.OscPrefKey
import kittoku.osc.preference.accessor.getURIPrefValue


internal class SSLDoEnableMtlsPreference(context: Context, attrs: AttributeSet) : SwitchPreference(context, attrs) {
    override val oscPrefKey = OscPrefKey.SSL_DO_ENABLE_MTLS
    override val parentKey: OscPrefKey? = null
    override val preferenceTitle = "Use mTLS"
}

internal class SSLMTLSCertUriPreference(context: Context, attrs: AttributeSet) : Preference(context, attrs), OscPreference {
    override val oscPrefKey = OscPrefKey.SSL_MTLS_CERT_URI
    override val parentKey = OscPrefKey.SSL_DO_ENABLE_MTLS
    override val preferenceTitle = "Select PKCS#12 Certificate (.p12 / .pfx)"

    override fun updateView() {
        summary = getURIPrefValue(oscPrefKey, sharedPreferences!!)?.path ?: "[No Certificate Selected]"
    }

    override fun onAttached() {
        initialize()
    }
}

internal class SSLMTLSPasswordPreference(context: Context, attrs: AttributeSet) : PasswordPreference(context, attrs) {
    override val oscPrefKey = OscPrefKey.SSL_MTLS_PASSWORD
    override val parentKey = OscPrefKey.SSL_DO_ENABLE_MTLS
    override val preferenceTitle = "Certificate Password (optional)"
}
