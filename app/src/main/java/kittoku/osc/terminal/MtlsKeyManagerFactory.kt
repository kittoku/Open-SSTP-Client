package kittoku.osc.terminal

import android.content.Context
import android.net.Uri
import java.io.InputStream
import java.security.KeyStore
import javax.net.ssl.KeyManager
import javax.net.ssl.KeyManagerFactory


internal object MtlsKeyManagerFactory {
    internal fun createKeyManagers(context: Context, certUri: Uri, password: String): Array<KeyManager>? {
        val passwordChars = password.toCharArray()
        var inputStream: InputStream? = null

        return try {
            inputStream = context.contentResolver.openInputStream(certUri) ?: return null
            val keyStore = KeyStore.getInstance("PKCS12").apply {
                load(inputStream, passwordChars)
            }

            val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply {
                init(keyStore, passwordChars)
            }

            kmf.keyManagers
        } catch (_: Throwable) {
            null
        } finally {
            try {
                inputStream?.close()
            } catch (_: Throwable) {}
        }
    }
}
