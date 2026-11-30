package pl.bastion.hardening

import android.app.Activity
import android.app.KeyguardManager
import android.content.Context
import android.os.Build
import android.provider.Settings
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.util.Base64
import android.view.WindowManager
import android.webkit.WebView
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

@InvokeArg
class DataArgs {
    lateinit var data: String
}

/**
 * Ochrona na poziomie Androida:
 *  - FLAG_SECURE: brak zrzutów ekranu, nagrywania i podglądu w „ostatnich”,
 *  - filterTouchesWhenObscured: ochrona przed nakładkami (tapjacking),
 *  - klucz AES-256-GCM w Android Keystore (StrongBox, jeśli jest; inaczej TEE),
 *    nieeksportowalny – owija 32-bajtowy sekret urządzenia mieszany z hasłem.
 *    Skopiowany plik sejfu jest bezużyteczny poza tym telefonem.
 */
@TauriPlugin
class HardeningPlugin(private val activity: Activity) : Plugin(activity) {
    private val alias = "bastion-device-key-v1"
    private var strongbox = false

    override fun load(webView: WebView) {
        activity.runOnUiThread {
            activity.window.setFlags(
                WindowManager.LayoutParams.FLAG_SECURE,
                WindowManager.LayoutParams.FLAG_SECURE
            )
            if (Build.VERSION.SDK_INT >= 33) {
                activity.setRecentsScreenshotEnabled(false)
            }
            webView.filterTouchesWhenObscured = true
            WebView.setWebContentsDebuggingEnabled(false)
            if (Build.VERSION.SDK_INT >= 26) {
                webView.settings.safeBrowsingEnabled = false // brak wysyłania URL-i do usług zewnętrznych
            }
            webView.settings.allowFileAccess = false
            webView.settings.allowContentAccess = false
            webView.settings.setGeolocationEnabled(false)
            webView.settings.saveFormData = false
        }
    }

    private fun keyStore(): KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    private fun generate(useStrongBox: Boolean, unlockedRequired: Boolean): SecretKey {
        val b = KeyGenParameterSpec.Builder(
            alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
        if (Build.VERSION.SDK_INT >= 28) {
            if (useStrongBox) b.setIsStrongBoxBacked(true)
            if (unlockedRequired) b.setUnlockedDeviceRequired(true)
        }
        val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        kg.init(b.build())
        return kg.generateKey()
    }

    private fun key(): SecretKey {
        val ks = keyStore()
        (ks.getKey(alias, null) as? SecretKey)?.let { return it }
        val attempts = listOf(Pair(true, true), Pair(true, false), Pair(false, true), Pair(false, false))
        var last: Exception? = null
        for ((sb, ul) in attempts) {
            try {
                val k = generate(sb, ul)
                strongbox = sb
                return k
            } catch (e: StrongBoxUnavailableException) {
                last = e
            } catch (e: Exception) {
                last = e
                try { ks.deleteEntry(alias) } catch (_: Exception) {}
            }
        }
        throw last ?: IllegalStateException("keystore")
    }

    @Command
    fun wrap(invoke: Invoke) {
        try {
            val args = invoke.parseArgs(DataArgs::class.java)
            val plain = Base64.decode(args.data, Base64.NO_WRAP)
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.ENCRYPT_MODE, key())
            val ct = c.doFinal(plain)
            java.util.Arrays.fill(plain, 0)
            val out = ByteArray(1 + c.iv.size + ct.size)
            out[0] = c.iv.size.toByte()
            System.arraycopy(c.iv, 0, out, 1, c.iv.size)
            System.arraycopy(ct, 0, out, 1 + c.iv.size, ct.size)
            val r = JSObject()
            r.put("data", Base64.encodeToString(out, Base64.NO_WRAP))
            invoke.resolve(r)
        } catch (e: Exception) {
            invoke.reject("keystore wrap: " + e.javaClass.simpleName)
        }
    }

    @Command
    fun unwrap(invoke: Invoke) {
        try {
            val args = invoke.parseArgs(DataArgs::class.java)
            val blob = Base64.decode(args.data, Base64.NO_WRAP)
            val ivLen = blob[0].toInt()
            if (ivLen < 12 || ivLen > 16 || blob.size < 1 + ivLen + 16) throw IllegalArgumentException("blob")
            val ks = keyStore()
            val k = ks.getKey(alias, null) as? SecretKey ?: throw IllegalStateException("no key")
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.DECRYPT_MODE, k, GCMParameterSpec(128, blob, 1, ivLen))
            val plain = c.doFinal(blob, 1 + ivLen, blob.size - 1 - ivLen)
            val r = JSObject()
            r.put("data", Base64.encodeToString(plain, Base64.NO_WRAP))
            java.util.Arrays.fill(plain, 0)
            invoke.resolve(r)
        } catch (e: Exception) {
            invoke.reject("keystore unwrap: " + e.javaClass.simpleName)
        }
    }

    @Command
    fun info(invoke: Invoke) {
        val r = JSObject()
        try {
            val ks = keyStore()
            val k = ks.getKey(alias, null) as? SecretKey
            r.put("keystore", k != null)
            if (k != null) {
                val f = SecretKeyFactory.getInstance(k.algorithm, "AndroidKeyStore")
                val ki = f.getKeySpec(k, KeyInfo::class.java) as KeyInfo
                val level = if (Build.VERSION.SDK_INT >= 31) {
                    when (ki.securityLevel) {
                        KeyProperties.SECURITY_LEVEL_STRONGBOX -> "strongbox"
                        KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "tee"
                        KeyProperties.SECURITY_LEVEL_SOFTWARE -> "software"
                        else -> "unknown"
                    }
                } else {
                    @Suppress("DEPRECATION")
                    if (ki.isInsideSecureHardware) "tee" else "software"
                }
                r.put("securityLevel", level)
                r.put("strongbox", level == "strongbox")
            }
        } catch (e: Exception) {
            r.put("keystore", false)
        }
        val cr = activity.contentResolver
        r.put("adbEnabled", Settings.Global.getInt(cr, Settings.Global.ADB_ENABLED, 0) == 1)
        r.put("devOptions", Settings.Global.getInt(cr, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) == 1)
        val km = activity.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
        r.put("secureLock", km.isDeviceSecure)
        r.put("sdk", Build.VERSION.SDK_INT)
        r.put("secureFlag", (activity.window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE) != 0)
        invoke.resolve(r)
    }
}
