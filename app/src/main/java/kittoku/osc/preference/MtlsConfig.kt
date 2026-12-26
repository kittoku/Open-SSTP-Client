package kittoku.osc.preference

import android.net.Uri


internal data class MtlsConfig(
    val enabled: Boolean,
    val certUri: Uri?,
    val password: String
) {
    fun isValid(): Boolean = !enabled || certUri != null
}
