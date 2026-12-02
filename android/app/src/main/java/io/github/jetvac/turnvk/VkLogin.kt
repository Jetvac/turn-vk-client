package io.github.jetvac.turnvk

import android.annotation.SuppressLint
import android.app.Activity
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import android.view.ViewGroup
import android.webkit.CookieManager
import android.webkit.WebResourceRequest
import android.webkit.WebStorage
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Small secrets kept encrypted with an AES key that never leaves the
 * Android Keystore: the VK login.
 */
object Secret {
    private const val ALIAS = "turnvk_secrets"

    private fun key(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(ALIAS, null) as? SecretKey)?.let { return it }
        val g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        g.init(
            KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build(),
        )
        return g.generateKey()
    }

    /** The IV and the ciphertext, Base64. */
    fun seal(plain: String): String {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, key())
        return Base64.encodeToString(c.iv + c.doFinal(plain.toByteArray()), Base64.NO_WRAP)
    }

    /** What [seal] sealed, or null (another key, damaged). */
    fun open(sealed: String): String? = runCatching {
        val b = Base64.decode(sealed, Base64.NO_WRAP)
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, b, 0, 12))
        String(c.doFinal(b, 12, b.size - 12))
    }.getOrNull()
}

/**
 * Signs the user in to VK on VK's own page. Since 2 December 2026 VK lets
 * no anonymous guest into calls; a signed-in account still joins them.
 * TurnVK never sees the password: once the page has signed in (VK takes
 * the cookies it set for login.vk.ru, the engine's CheckVKLogin), the app
 * keeps those cookies, encrypted ([Secret]), and clears the web view.
 */
class VkLoginActivity : Activity() {

    companion object {
        private const val START = "https://vk.ru/"

        // The desktop site: its login leaves the cookies the engine uses
        // (as a browser on a computer would).
        private const val UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36"

        /** Forgets every web login of the app's web views (VK's and the captcha's). */
        fun clearWeb(after: () -> Unit = {}) {
            WebStorage.getInstance().deleteAllData()
            CookieManager.getInstance().removeAllCookies {
                CookieManager.getInstance().flush()
                after()
            }
        }
    }

    private lateinit var web: WebView
    private lateinit var status: TextView
    private val main = Handler(Looper.getMainLooper())
    private var checking = false
    private var tried = ""
    private var done = false

    // Pages that sign in without a full page load are noticed too.
    private val poll = object : Runnable {
        override fun run() {
            check()
            main.postDelayed(this, 2000)
        }
    }

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        web = WebView(this)
        web.settings.javaScriptEnabled = true
        web.settings.domStorageEnabled = true
        web.settings.userAgentString = UA
        web.settings.useWideViewPort = true
        web.settings.loadWithOverviewMode = true
        web.settings.builtInZoomControls = true
        web.settings.displayZoomControls = false
        CookieManager.getInstance().setAcceptCookie(true)
        CookieManager.getInstance().setAcceptThirdPartyCookies(web, true)
        web.webViewClient = object : WebViewClient() {
            // Web pages only: no VK app, no other schemes.
            override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
                val s = request.url.scheme
                return s != "https" && s != "http"
            }

            override fun onPageFinished(view: WebView, url: String?) = check()
        }

        val title = TextView(this).apply {
            text = "Войдите в VK. Лучше в отдельный аккаунт, не основной: VK видит, кто подключается к звонку, и может его заблокировать. " +
                "Пароль вы вводите на странице VK, TurnVK его не видит. Он сохранит только данные входа, в зашифрованном виде на этом телефоне."
            setPadding(32, 48, 32, 8)
            textSize = 14f
        }
        status = TextView(this).apply {
            text = "Окно закроется само, когда вход выполнен."
            setPadding(32, 0, 32, 16)
            textSize = 12f
        }
        val cancel = Button(this).apply {
            text = "Отмена"
            setOnClickListener { finish() }
        }
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            addView(title)
            addView(status)
            addView(web, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f))
            addView(cancel)
        }
        setContentView(root)
        // An earlier login left in the web view would sign in as that account.
        clearWeb { main.post { if (!isDestroyed) web.loadUrl(START) } }
    }

    override fun onResume() {
        super.onResume()
        main.postDelayed(poll, 2000)
    }

    override fun onPause() {
        main.removeCallbacks(poll)
        super.onPause()
    }

    /** Asks VK whether the page's cookies are a signed-in session (when they changed). */
    private fun check() {
        if (checking || done) return
        val cookie = CookieManager.getInstance().getCookie("https://login.vk.ru/") ?: return
        if (cookie.isBlank() || cookie == tried) return
        tried = cookie
        checking = true
        Thread {
            val r = runCatching { mobile.Mobile.checkVKLogin(cookie) }
            main.post {
                checking = false
                r.onSuccess { name -> signedIn(cookie, name) }
                r.onFailure { e ->
                    // Not signed in yet: the page goes on. Anything else
                    // (no network) is asked again on the next check.
                    if (e.message?.contains("VK login is not valid") != true) tried = ""
                }
            }
        }.start()
    }

    private fun signedIn(cookie: String, name: String) {
        if (done || isDestroyed) return
        done = true
        val saved = runCatching { Store(this).setVkLogin(cookie, name) }
        if (saved.isFailure) {
            done = false
            status.text = "Не удалось сохранить вход: ${saved.exceptionOrNull()?.message}"
            return
        }
        TunnelState.log("вход в VK: $name")
        clearWeb()
        setResult(RESULT_OK)
        finish()
    }

    override fun onDestroy() {
        main.removeCallbacksAndMessages(null)
        if (::web.isInitialized) web.destroy()
        super.onDestroy()
    }
}
