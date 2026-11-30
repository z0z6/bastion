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
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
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

@InvokeArg
class BioArgs {
    lateinit var data: String
    var title: String? = null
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

    // ---------------- biometria (odcisk palca) ----------------

    private val bioAlias = "bastion-bio-v1"

    private fun bioKey(create: Boolean): SecretKey? {
        val ks = keyStore()
        (ks.getKey(bioAlias, null) as? SecretKey)?.let { return it }
        if (!create) return null
        val b = KeyGenParameterSpec.Builder(bioAlias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)
        if (Build.VERSION.SDK_INT >= 30) {
            b.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
        }
        val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        kg.init(b.build())
        return kg.generateKey()
    }

    @Command
    fun bioAvailable(invoke: Invoke) {
        val r = JSObject()
        val bm = BiometricManager.from(activity)
        r.put("available", bm.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) == BiometricManager.BIOMETRIC_SUCCESS)
        invoke.resolve(r)
    }

    private fun prompt(title: String, cipher: Cipher, onOk: (Cipher) -> Unit, invoke: Invoke) {
        activity.runOnUiThread {
            try {
                val fa = activity as FragmentActivity
                val cb = object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        val c = result.cryptoObject?.cipher
                        if (c == null) { invoke.reject("bio: brak szyfru"); return }
                        try { onOk(c) } catch (e: Exception) { invoke.reject("bio: " + e.javaClass.simpleName) }
                    }
                    override fun onAuthenticationError(code: Int, msg: CharSequence) {
                        invoke.reject("bio-cancel: $msg")
                    }
                }
                val info = BiometricPrompt.PromptInfo.Builder()
                    .setTitle(title)
                    .setSubtitle("Bastion")
                    .setNegativeButtonText("Anuluj")
                    .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                    .setConfirmationRequired(false)
                    .build()
                BiometricPrompt(fa, ContextCompat.getMainExecutor(activity), cb)
                    .authenticate(info, BiometricPrompt.CryptoObject(cipher))
            } catch (e: Exception) {
                invoke.reject("bio: " + e.javaClass.simpleName)
            }
        }
    }

    @Command
    fun bioEnroll(invoke: Invoke) {
        try {
            val args = invoke.parseArgs(BioArgs::class.java)
            try { keyStore().deleteEntry(bioAlias) } catch (_: Exception) {}
            val key = bioKey(true)!!
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.ENCRYPT_MODE, key)
            val plain = Base64.decode(args.data, Base64.NO_WRAP)
            prompt(args.title ?: "Włącz odblokowanie odciskiem", c, { cc ->
                val ct = cc.doFinal(plain)
                java.util.Arrays.fill(plain, 0)
                val out = ByteArray(1 + cc.iv.size + ct.size)
                out[0] = cc.iv.size.toByte()
                System.arraycopy(cc.iv, 0, out, 1, cc.iv.size)
                System.arraycopy(ct, 0, out, 1 + cc.iv.size, ct.size)
                val r = JSObject()
                r.put("data", Base64.encodeToString(out, Base64.NO_WRAP))
                invoke.resolve(r)
            }, invoke)
        } catch (e: Exception) {
            invoke.reject("bio: " + e.javaClass.simpleName)
        }
    }

    @Command
    fun bioUnlock(invoke: Invoke) {
        try {
            val args = invoke.parseArgs(BioArgs::class.java)
            val blob = Base64.decode(args.data, Base64.NO_WRAP)
            val ivLen = blob[0].toInt()
            val key = bioKey(false) ?: throw IllegalStateException("no key")
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, blob, 1, ivLen))
            prompt(args.title ?: "Odblokuj portfel", c, { cc ->
                val plain = cc.doFinal(blob, 1 + ivLen, blob.size - 1 - ivLen)
                val r = JSObject()
                r.put("data", Base64.encodeToString(plain, Base64.NO_WRAP))
                java.util.Arrays.fill(plain, 0)
                invoke.resolve(r)
            }, invoke)
        } catch (e: android.security.keystore.KeyPermanentlyInvalidatedException) {
            invoke.reject("bio-invalidated")
        } catch (e: Exception) {
            invoke.reject("bio: " + e.javaClass.simpleName)
        }
    }

    @Command
    fun bioDelete(invoke: Invoke) {
        try { keyStore().deleteEntry(bioAlias) } catch (_: Exception) {}
        invoke.resolve(JSObject())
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
