package com.aiagent.spaces

import android.annotation.SuppressLint
import android.graphics.Color
import android.graphics.Typeface
import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.Uri
import android.os.Bundle
import android.provider.OpenableColumns
import android.text.InputType
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.webkit.JavascriptInterface
import android.webkit.ValueCallback
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Button
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.TextView
import androidx.activity.OnBackPressedCallback
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.webkit.WebViewAssetLoader
import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.io.File
import java.io.FileOutputStream
import java.security.MessageDigest
import java.util.UUID
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong

/**
 * Thin Android OS host bridging:
 * - Native fresh-install login / server origin configuration & logout overlay (outside WebView JS)
 * - Keystore AES-256-GCM origin-bound credential storage (never exposed to WebView JS)
 * - WebViewAssetLoader local-only Rust-authored incremental DOM shell
 * - Edge-to-Edge WindowInsets, predictive back gestures, and Gboard Japanese IME
 * - Real SAF (`OpenDocument`) chunked streaming attachment uploads (25 MiB cap, SHA-256, temp cleanup)
 * - Single serial event pump with `lifecycleGeneration` race protection
 *
 * Zero business logic, zero main-thread network/file I/O, and zero external React site wrapping.
 */
class MainActivity : AppCompatActivity() {

    private lateinit var rootContainer: FrameLayout
    private lateinit var workspaceContainer: LinearLayout
    private lateinit var webView: WebView
    private lateinit var authOverlay: ScrollView
    private lateinit var originInput: EditText
    private lateinit var tokenInput: EditText
    private lateinit var authErrorView: TextView
    private lateinit var authStatusView: TextView
    private lateinit var authProgress: ProgressBar
    private lateinit var loginButton: Button

    private lateinit var secretStore: KeystoreSecretStore
    private var connectivityManager: ConnectivityManager? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private lateinit var assetLoader: WebViewAssetLoader

    private val workerExecutor: ExecutorService = Executors.newSingleThreadExecutor()
    private val uploadExecutor: ExecutorService = Executors.newSingleThreadExecutor()
    private val eventPumpExecutor: ScheduledExecutorService = Executors.newSingleThreadScheduledExecutor()
    private var eventPumpFuture: ScheduledFuture<*>? = null

    private val lifecycleGeneration = AtomicLong(0L)
    private val authSessionGeneration = AtomicLong(0L)
    private val nextSafOpId = AtomicLong(1L)
    @Volatile
    private var pendingPickerAuthGen: Long = 0L

    @Volatile
    private var sessionHandle: Long = 0L

    @Volatile
    private var hasBackgroundedOnce: Boolean = false

    @Volatile
    private var workspaceRequestedForEpoch: Long = -1L

    @Volatile
    private var pendingLoginOrigin: String? = null

    @Volatile
    private var pendingLoginToken: String? = null

    private var pendingWebFileCallback: ValueCallback<Array<Uri>>? = null

    private val openDocumentLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        val pickerAuthGen = pendingPickerAuthGen
        pendingPickerAuthGen = 0L
        val currentAuthGen = authSessionGeneration.get()
        val authStillValid = pickerAuthGen != 0L && pickerAuthGen == currentAuthGen
        val webCallback = pendingWebFileCallback
        pendingWebFileCallback = null
        if (webCallback != null) {
            webCallback.onReceiveValue(if (uri != null && authStillValid) arrayOf(uri) else emptyArray())
        }
        val handle = sessionHandle
        val gen = lifecycleGeneration.get()
        if (uri != null && handle != 0L && authStillValid) {
            handleSafAttachmentPicked(uri, handle, gen, pickerAuthGen)
        }
    }

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)

        // Sweep any orphaned temporary SAF attachment files left behind after a crash.
        cleanupResidualSafTempFiles()
        secretStore = KeystoreSecretStore(applicationContext)
        sessionHandle = RustBridge.nativeCreateSession()
        val initialGen = lifecycleGeneration.incrementAndGet()
        authSessionGeneration.incrementAndGet()

        assetLoader = WebViewAssetLoader.Builder()
            .setDomain(ASSET_DOMAIN)
            .addPathHandler("/assets/", WebViewAssetLoader.AssetsPathHandler(this))
            .build()

        buildViewHierarchy()
        setContentView(rootContainer)
        applyEdgeToEdgeInsets(rootContainer)
        registerBackGestureHandler()

        webView.loadUrl(LOCAL_SHELL_URL)

        // Check stored origin-bound credentials and verify against real backend off main thread.
        val savedSession = runCatching { secretStore.loadVerifiedSession() }.getOrNull()
        val savedOrigin = runCatching { secretStore.getSavedOrigin() }.getOrNull()
        if (!savedOrigin.isNullOrBlank()) {
            originInput.setText(savedOrigin)
        }

        if (savedSession == null) {
            showNativeAuthOverlay(
                statusMessage = "Enter your HTTPS backend URL and access token to sign in.",
                errorMessage = null,
                busy = false
            )
        } else {
            showNativeAuthOverlay(
                statusMessage = "Verifying saved session with ${savedSession.origin}...",
                errorMessage = null,
                busy = true
            )
            dispatchVerifyStoredSessionAsync(initialGen)
        }
        registerNetworkCallback()
        startSingleEventPump(initialGen)
    }

    private fun registerNetworkCallback() {
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        connectivityManager = cm
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val handle = sessionHandle
                if (handle != 0L) {
                    workerExecutor.execute {
                        if (sessionHandle == handle) {
                            runCatching { RustBridge.nativeNotifyNetworkChanged(handle) }
                        }
                    }
                }
            }
        }
        networkCallback = cb
        runCatching { cm.registerDefaultNetworkCallback(cb) }
    }

    private fun dp(value: Int): Int {
        return (value * resources.displayMetrics.density).toInt().coerceAtLeast(1)
    }

    @SuppressLint("SetJavaScriptEnabled")
    private fun buildViewHierarchy() {
        rootContainer = FrameLayout(this).apply {
            setBackgroundColor(Color.parseColor("#181A1F"))
            layoutParams = ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
            )
        }

        // 1. Workspace layer: native account/logout bar + WebView
        workspaceContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT
            )
        }

        val nativeTopBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setBackgroundColor(Color.parseColor("#14161B"))
            setPadding(dp(10), dp(4), dp(10), dp(4))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
        }

        val appTitle = TextView(this).apply {
            text = "Spaces V8"
            setTextColor(Color.parseColor("#F2F3F5"))
            textSize = 15f
            setTypeface(null, Typeface.BOLD)
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }

        val switchServerBtn = Button(this).apply {
            text = "Server"
            minHeight = dp(48)
            minWidth = dp(48)
            isAllCaps = false
            setTextColor(Color.parseColor("#D4D7DC"))
            setBackgroundColor(Color.TRANSPARENT)
            setOnClickListener { performNativeLogoutAndSwitchServer() }
        }

        val signOutBtn = Button(this).apply {
            text = "Sign Out"
            minHeight = dp(48)
            minWidth = dp(48)
            isAllCaps = false
            setTextColor(Color.parseColor("#F0B232"))
            setBackgroundColor(Color.TRANSPARENT)
            setOnClickListener { performNativeLogout() }
        }

        nativeTopBar.addView(appTitle)
        nativeTopBar.addView(switchServerBtn)
        nativeTopBar.addView(signOutBtn)

        webView = WebView(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                0,
                1f
            )
            settings.javaScriptEnabled = true
            settings.domStorageEnabled = false
            settings.allowFileAccess = false
            settings.allowContentAccess = false
            settings.setSupportMultipleWindows(false)
            settings.mixedContentMode = android.webkit.WebSettings.MIXED_CONTENT_NEVER_ALLOW

            // Preserve native Gboard Japanese IME InputConnection & composition events.
            isFocusable = true
            isFocusableInTouchMode = true

            val webBridge = WebAppBridge()
            addJavascriptInterface(webBridge, "AiAgentBridge")
            addJavascriptInterface(webBridge, "AndroidBridge")

            webViewClient = object : WebViewClient() {
                override fun shouldInterceptRequest(
                    view: WebView,
                    request: WebResourceRequest
                ): WebResourceResponse? {
                    return assetLoader.shouldInterceptRequest(request.url)
                }

                override fun shouldOverrideUrlLoading(
                    view: WebView,
                    request: WebResourceRequest
                ): Boolean {
                    val uri = request.url
                    val isLocalBundledAsset = uri.scheme == "https" &&
                        uri.host == ASSET_DOMAIN &&
                        (uri.path?.startsWith("/assets/") == true)
                    // Fail closed: reject all arbitrary external URL navigations inside WebView.
                    return !isLocalBundledAsset
                }
            }

            webChromeClient = object : WebChromeClient() {
                override fun onShowFileChooser(
                    webView: WebView?,
                    filePathCallback: ValueCallback<Array<Uri>>?,
                    fileChooserParams: FileChooserParams?
                ): Boolean {
                    pendingWebFileCallback?.onReceiveValue(null)
                    pendingWebFileCallback = filePathCallback
                    val mimeTypes = fileChooserParams?.acceptTypes
                        ?.filter { it.isNotBlank() }
                        ?.toTypedArray()
                        ?.takeIf { it.isNotEmpty() }
                        ?: arrayOf("*/*")
                    pendingPickerAuthGen = authSessionGeneration.get()
                    openDocumentLauncher.launch(mimeTypes)
                    return true
                }
            }
        }

        workspaceContainer.addView(nativeTopBar)
        workspaceContainer.addView(webView)
        rootContainer.addView(workspaceContainer)

        // 2. Native Fresh-Install Login / Re-Auth Overlay (Android View hierarchy, NOT WebView JS)
        authOverlay = ScrollView(this).apply {
            isFillViewport = true
            setBackgroundColor(Color.parseColor("#181A1F"))
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT
            )
        }

        val authCard = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(24), dp(32), dp(24), dp(32))
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.WRAP_CONTENT
            )
        }

        val titleView = TextView(this).apply {
            text = "Spaces V8 Sign In"
            setTextColor(Color.parseColor("#F2F3F5"))
            textSize = 22f
            setTypeface(null, Typeface.BOLD)
            setPadding(0, 0, 0, dp(8))
        }

        authStatusView = TextView(this).apply {
            text = "Connect to your Spaces V8 server over HTTPS."
            setTextColor(Color.parseColor("#B5BAC1"))
            textSize = 14f
            setPadding(0, 0, 0, dp(16))
        }

        val originLabel = TextView(this).apply {
            text = "Backend URL (HTTPS only)"
            setTextColor(Color.parseColor("#D4D7DC"))
            textSize = 13f
            setPadding(0, 0, 0, dp(4))
        }

        originInput = EditText(this).apply {
            hint = "https://spaces.example.com"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI
            minHeight = dp(48)
            setTextColor(Color.parseColor("#F2F3F5"))
            setHintTextColor(Color.parseColor("#72767D"))
            setBackgroundColor(Color.parseColor("#262932"))
            setPadding(dp(12), dp(12), dp(12), dp(12))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(14) }
        }

        val tokenLabel = TextView(this).apply {
            text = "Access Token"
            setTextColor(Color.parseColor("#D4D7DC"))
            textSize = 13f
            setPadding(0, 0, 0, dp(4))
        }

        tokenInput = EditText(this).apply {
            hint = "Enter access token"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            minHeight = dp(48)
            setTextColor(Color.parseColor("#F2F3F5"))
            setHintTextColor(Color.parseColor("#72767D"))
            setBackgroundColor(Color.parseColor("#262932"))
            setPadding(dp(12), dp(12), dp(12), dp(12))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(12) }
        }

        authErrorView = TextView(this).apply {
            setTextColor(Color.parseColor("#F28B82"))
            textSize = 13f
            visibility = View.GONE
            setPadding(0, dp(4), 0, dp(12))
        }

        authProgress = ProgressBar(this).apply {
            isIndeterminate = true
            visibility = View.GONE
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply {
                gravity = Gravity.CENTER_HORIZONTAL
                bottomMargin = dp(12)
            }
        }

        loginButton = Button(this).apply {
            text = "Sign In"
            minHeight = dp(48)
            isAllCaps = false
            setTextColor(Color.WHITE)
            setBackgroundColor(Color.parseColor("#5865F2"))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
            setOnClickListener { submitNativeLogin() }
        }

        authCard.addView(titleView)
        authCard.addView(authStatusView)
        authCard.addView(originLabel)
        authCard.addView(originInput)
        authCard.addView(tokenLabel)
        authCard.addView(tokenInput)
        authCard.addView(authErrorView)
        authCard.addView(authProgress)
        authCard.addView(loginButton)
        authOverlay.addView(authCard)
        rootContainer.addView(authOverlay)
    }

    private fun showNativeAuthOverlay(
        statusMessage: String,
        errorMessage: String?,
        busy: Boolean
    ) {
        runOnUiThread {
            authOverlay.visibility = View.VISIBLE
            authStatusView.text = statusMessage
            if (errorMessage.isNullOrBlank()) {
                authErrorView.visibility = View.GONE
                authErrorView.text = ""
            } else {
                authErrorView.visibility = View.VISIBLE
                authErrorView.text = errorMessage
            }
            authProgress.visibility = if (busy) View.VISIBLE else View.GONE
            loginButton.isEnabled = !busy
            originInput.isEnabled = !busy
            tokenInput.isEnabled = !busy
        }
    }

    private fun hideNativeAuthOverlay() {
        runOnUiThread {
            authOverlay.visibility = View.GONE
            authErrorView.visibility = View.GONE
            authErrorView.text = ""
            authProgress.visibility = View.GONE
            loginButton.isEnabled = true
            originInput.isEnabled = true
            tokenInput.isEnabled = true
            tokenInput.setText("")
        }
    }

    private fun submitNativeLogin() {
        val handle = sessionHandle
        if (handle == 0L) return

        val rawOrigin = originInput.text?.toString()?.trim().orEmpty()
        val rawToken = tokenInput.text?.toString()?.trim().orEmpty()

        if (!RustBridge.nativeValidateOrigin(rawOrigin)) {
            showNativeAuthOverlay(
                statusMessage = "Backend URL must use a valid HTTPS origin.",
                errorMessage = "Invalid or non-HTTPS backend URL rejected.",
                busy = false
            )
            return
        }
        if (rawToken.isEmpty()) {
            showNativeAuthOverlay(
                statusMessage = "Enter your access token to authenticate.",
                errorMessage = "Access token cannot be empty.",
                busy = false
            )
            return
        }

        val gen = lifecycleGeneration.get()
        authSessionGeneration.incrementAndGet()
        showNativeAuthOverlay(
            statusMessage = "Authenticating with $rawOrigin...",
            errorMessage = null,
            busy = true
        )

        workerExecutor.execute {
            if (gen != lifecycleGeneration.get() || sessionHandle != handle) return@execute

            // If backend origin changed, wipe old Keystore credentials before starting new login.
            val previousOrigin = runCatching { secretStore.getSavedOrigin() }.getOrNull()
            if (!previousOrigin.isNullOrBlank() && previousOrigin != rawOrigin) {
                runCatching { secretStore.clearSessionCredentials() }
            }

            pendingLoginOrigin = rawOrigin
            pendingLoginToken = rawToken
            workspaceRequestedForEpoch = -1L

            val respRaw = runCatching {
                RustBridge.nativeLoginWithToken(handle, rawOrigin, rawToken)
            }.getOrNull()

            val resp = respRaw?.let { runCatching { JSONObject(it) }.getOrNull() }
            val ok = resp?.optBoolean("ok", false) ?: false
            if (!ok) {
                pendingLoginOrigin = null
                pendingLoginToken = null
                val errMsg = resp?.optString("error", "Login request failed")
                    ?.takeIf { it.isNotBlank() }
                    ?: "Login request failed"
                showNativeAuthOverlay(
                    statusMessage = "Authentication failed. Check your URL and token.",
                    errorMessage = sanitizeErrorMessage(errMsg),
                    busy = false
                )
            }
            // Server response is consumed asynchronously by the single serial event pump.
        }
    }

    private fun dispatchVerifyStoredSessionAsync(gen: Long) {
        val handle = sessionHandle
        if (handle == 0L) return

        workerExecutor.execute {
            if (gen != lifecycleGeneration.get() || sessionHandle != handle) return@execute

            val creds = runCatching { secretStore.loadVerifiedSession() }.getOrNull()
            if (creds == null) {
                showNativeAuthOverlay(
                    statusMessage = "Sign in to continue.",
                    errorMessage = null,
                    busy = false
                )
                return@execute
            }

            val originPayload = JSONObject()
                .put("type", "set_backend_origin")
                .put("origin_url", creds.origin)
                .toString()
            val originResp = runCatching {
                JSONObject(RustBridge.nativeDispatchJson(handle, originPayload))
            }.getOrNull()
            if (originResp?.optBoolean("ok", false) != true) {
                showNativeAuthOverlay(
                    statusMessage = "Saved server origin is no longer valid.",
                    errorMessage = originResp?.optString("error", "Invalid backend origin"),
                    busy = false
                )
                return@execute
            }

            val verifyPayload = JSONObject()
                .put("type", "verify_session_with_server")
                .apply {
                    if (!creds.bearerToken.isNullOrBlank()) put("bearer_token", creds.bearerToken)
                    if (!creds.sessionCookie.isNullOrBlank()) put("session_cookie", creds.sessionCookie)
                    if (!creds.csrfToken.isNullOrBlank()) put("csrf_token", creds.csrfToken)
                }
                .toString()
            val verifyResp = runCatching {
                JSONObject(RustBridge.nativeDispatchJson(handle, verifyPayload))
            }.getOrNull()
            if (verifyResp?.optBoolean("ok", false) != true) {
                showNativeAuthOverlay(
                    statusMessage = "Session verification could not start.",
                    errorMessage = verifyResp?.optString("error", "Verification failed"),
                    busy = false
                )
            }
            // No polling loop here: the single serial event pump processes session_verified / failed.
        }
    }

    private fun performNativeLogout() {
        val handle = sessionHandle
        val gen = lifecycleGeneration.incrementAndGet()
        authSessionGeneration.incrementAndGet()
        pendingPickerAuthGen = 0L
        cleanupResidualSafTempFiles()
        pendingLoginOrigin = null
        pendingLoginToken = null
        workspaceRequestedForEpoch = -1L

        showNativeAuthOverlay(
            statusMessage = "Signed out. Enter your credentials to sign in.",
            errorMessage = null,
            busy = false
        )

        workerExecutor.execute {
            runCatching { secretStore.clearSessionCredentials() }
            if (handle != 0L && sessionHandle == handle) {
                runCatching {
                    RustBridge.nativeDispatchJson(handle, """{"type":"logout"}""")
                }
                applyRustDomPatch()
            }
        }
        startSingleEventPump(gen)
    }

    private fun performNativeLogoutAndSwitchServer() {
        val handle = sessionHandle
        val gen = lifecycleGeneration.incrementAndGet()
        authSessionGeneration.incrementAndGet()
        pendingPickerAuthGen = 0L
        cleanupResidualSafTempFiles()
        pendingLoginOrigin = null
        pendingLoginToken = null
        workspaceRequestedForEpoch = -1L

        // Preserve per-origin credentials in KeystoreSecretStore when switching servers;
        // only explicit Sign Out / profile removal purges stored credentials.
        showNativeAuthOverlay(
            statusMessage = "Switch server profile. Saved credentials remain isolated per origin.",
            errorMessage = null,
            busy = false
        )

        workerExecutor.execute {
            if (handle != 0L && sessionHandle == handle) {
                runCatching {
                    RustBridge.nativeDispatchJson(handle, """{"type":"logout"}""")
                }
                applyRustDomPatch()
            }
        }
        startSingleEventPump(gen)
        runOnUiThread {
            originInput.requestFocus()
        }
    }

    /**
     * Single serial event pump: the ONLY caller of `RustBridge.nativePollEventsJson`.
     * Eliminates event-queue race conditions between session verification and regular polling.
     */
    private fun startSingleEventPump(expectedGen: Long) {
        networkCallback?.let { cb -> runCatching { connectivityManager?.unregisterNetworkCallback(cb) } }
        networkCallback = null
        connectivityManager = null
        stopEventPump()
        eventPumpFuture = eventPumpExecutor.scheduleWithFixedDelay(
            {
                if (expectedGen != lifecycleGeneration.get()) return@scheduleWithFixedDelay
                val handle = sessionHandle
                if (handle == 0L) return@scheduleWithFixedDelay

                val raw = runCatching { RustBridge.nativePollEventsJson(handle) }.getOrNull()
                    ?: return@scheduleWithFixedDelay
                val polled = runCatching { JSONObject(raw) }.getOrNull()
                    ?: return@scheduleWithFixedDelay

                val eventCount = polled.optInt("eventCount", 0)
                if (eventCount <= 0) return@scheduleWithFixedDelay

                val events = polled.optJSONArray("events")
                val status = polled.optJSONObject("status")

                if (events != null) {
                    for (i in 0 until events.length()) {
                        val evt = events.optJSONObject(i) ?: continue
                        val kind = evt.optString("kind", "")
                        val detail = evt.optString("detail", "")
                        val outcomeUnknown = evt.optBoolean("outcomeUnknown", false)
                        handlePolledEvent(handle, expectedGen, kind, detail, outcomeUnknown, status)
                    }
                }
                applyRustDomPatch()
            },
            100L,
            100L,
            TimeUnit.MILLISECONDS
        )
    }

    private fun handlePolledEvent(
        handle: Long,
        expectedGen: Long,
        kind: String,
        detail: String,
        outcomeUnknown: Boolean,
        status: JSONObject?
    ) {
        if (expectedGen != lifecycleGeneration.get() || sessionHandle != handle) return

        when (kind) {
            "session_verified" -> {
                val loginOrigin = pendingLoginOrigin
                val loginToken = pendingLoginToken
                pendingLoginOrigin = null
                pendingLoginToken = null

                // Persist credentials to Keystore AES-256-GCM ONLY after real server confirmation.
                if (!loginOrigin.isNullOrBlank() && !loginToken.isNullOrBlank()) {
                    val normalizedOrigin = status?.optString("backendOrigin", loginOrigin)
                        ?.takeIf { it.isNotBlank() }
                        ?: loginOrigin
                    runCatching {
                        secretStore.saveVerifiedSession(
                            normalizedOrigin = normalizedOrigin,
                            bearerToken = loginToken
                        )
                    }
                }
                hideNativeAuthOverlay()
                pushErrorBannerToWebView(null, requiresReauth = false, outcomeUnknown = false)

                if (workspaceRequestedForEpoch != expectedGen) {
                    workspaceRequestedForEpoch = expectedGen
                    workerExecutor.execute {
                        if (expectedGen == lifecycleGeneration.get() && sessionHandle == handle) {
                            runCatching {
                                RustBridge.nativeDispatchJson(handle, """{"type":"load_workspace"}""")
                            }
                        }
                    }
                }
            }

            "session_verification_failed" -> {
                pendingLoginOrigin = null
                pendingLoginToken = null
                workspaceRequestedForEpoch = -1L
                val safeMsg = sanitizeErrorMessage(
                    detail.ifBlank { "Session verification failed. Please sign in again." }
                )
                showNativeAuthOverlay(
                    statusMessage = "Session could not be verified. Please sign in again.",
                    errorMessage = safeMsg,
                    busy = false
                )
            }

            "logged_out" -> {
                pendingLoginOrigin = null
                pendingLoginToken = null
                workspaceRequestedForEpoch = -1L
                showNativeAuthOverlay(
                    statusMessage = "Signed out.",
                    errorMessage = null,
                    busy = false
                )
            }

            "message_send_failed" -> {
                val msg = sanitizeErrorMessage(detail.ifBlank { "Message send failed" })
                pushErrorBannerToWebView(msg, requiresReauth = false, outcomeUnknown = outcomeUnknown)
            }

            "attachment_upload_failed", "transport_error" -> {
                val msg = sanitizeErrorMessage(detail.ifBlank { "Network operation failed" })
                pushErrorBannerToWebView(msg, requiresReauth = false, outcomeUnknown = false)
            }
        }
    }

    private fun stopEventPump() {
        eventPumpFuture?.cancel(false)
        eventPumpFuture = null
    }

    /**
     * Real SAF (`OpenDocument`) chunked streaming copy + SHA-256 + 25 MiB cap on background thread.
     * Never reads on main thread and never loads oversized files into memory.
     */
    private fun handleSafAttachmentPicked(
        uri: Uri,
        handle: Long,
        expectedGen: Long,
        expectedAuthGen: Long
    ) {
        uploadExecutor.execute {
            if (expectedGen != lifecycleGeneration.get()
                || expectedAuthGen != authSessionGeneration.get()
                || sessionHandle != handle
            ) return@execute

            var fileName = "attachment"
            var reportedSize = -1L
            val mimeType = contentResolver.getType(uri)?.trim()?.takeIf { it.isNotEmpty() }
                ?: "application/octet-stream"

            runCatching {
                contentResolver.query(uri, null, null, null, null)?.use { cursor ->
                    val nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    val sizeIdx = cursor.getColumnIndex(OpenableColumns.SIZE)
                    if (cursor.moveToFirst()) {
                        if (nameIdx >= 0) {
                            fileName = cursor.getString(nameIdx)?.takeIf { it.isNotBlank() } ?: fileName
                        }
                        if (sizeIdx >= 0 && !cursor.isNull(sizeIdx)) {
                            reportedSize = cursor.getLong(sizeIdx)
                        }
                    }
                }
            }

            if (reportedSize > MAX_ATTACHMENT_BYTES) {
                pushErrorBannerToWebView(
                    "Attachment exceeds 25 MiB limit.",
                    requiresReauth = false,
                    outcomeUnknown = false
                )
                return@execute
            }

            val stagingDir = File(cacheDir, SAF_STAGING_DIR).apply { mkdirs() }
            val opId = nextSafOpId.getAndIncrement()
            val tempFile = File(stagingDir, "${SAF_TEMP_PREFIX}op-${opId}-${UUID.randomUUID()}.staged")
            var handedOffToRust = false
            try {
                val inputStream = contentResolver.openInputStream(uri)
                if (inputStream == null) {
                    pushErrorBannerToWebView(
                        "Unable to open selected file.",
                        requiresReauth = false,
                        outcomeUnknown = false
                    )
                    return@execute
                }

                val digest = MessageDigest.getInstance("SHA-256")
                var totalBytes = 0L
                val buffer = ByteArray(64 * 1024)

                inputStream.use { input ->
                    FileOutputStream(tempFile).use { output ->
                        while (true) {
                            if (expectedGen != lifecycleGeneration.get()
                                || expectedAuthGen != authSessionGeneration.get()
                                || sessionHandle != handle
                            ) {
                                return@execute
                            }
                            val read = input.read(buffer)
                            if (read < 0) break
                            if (read == 0) continue
                            totalBytes += read.toLong()
                            if (totalBytes > MAX_ATTACHMENT_BYTES) {
                                pushErrorBannerToWebView(
                                    "Attachment exceeds 25 MiB limit.",
                                    requiresReauth = false,
                                    outcomeUnknown = false
                                )
                                return@execute
                            }
                            digest.update(buffer, 0, read)
                            output.write(buffer, 0, read)
                        }
                        output.flush()
                    }
                }

                if (totalBytes == 0L) {
                    pushErrorBannerToWebView(
                        "Cannot upload an empty file.",
                        requiresReauth = false,
                        outcomeUnknown = false
                    )
                    return@execute
                }

                val sha256Hex = digest.digest().joinToString("") { "%02x".format(it) }
                val idempotencyKey = "android-saf-${sha256Hex.take(16)}-${UUID.randomUUID()}"

                if (expectedGen != lifecycleGeneration.get()
                    || expectedAuthGen != authSessionGeneration.get()
                    || sessionHandle != handle
                ) {
                    return@execute
                }

                val rawResp = RustBridge.nativeUploadAttachmentFile(
                    handle,
                    tempFile.absolutePath,
                    fileName,
                    mimeType,
                    idempotencyKey
                )
                val resp = runCatching { JSONObject(rawResp) }.getOrNull()
                if (resp?.optBoolean("ok", false) == true) {
                    handedOffToRust = true
                } else {
                    val err = resp?.optString("error", "Attachment upload rejected")
                        ?.takeIf { it.isNotBlank() }
                        ?: "Attachment upload rejected"
                    pushErrorBannerToWebView(
                        sanitizeErrorMessage(err),
                        requiresReauth = resp?.optBoolean("requires_reauth", false) ?: false,
                        outcomeUnknown = false
                    )
                }
                applyRustDomPatch()
            } catch (ex: Exception) {
                pushErrorBannerToWebView(
                    sanitizeErrorMessage("Attachment read failed: ${ex.message ?: "I/O error"}"),
                    requiresReauth = false,
                    outcomeUnknown = false
                )
            } finally {
                if (!handedOffToRust && tempFile.exists()) {
                    tempFile.delete()
                }
            }
        }
    }

    private fun cleanupResidualSafTempFiles() {
        runCatching {
            val stagingDir = File(cacheDir, SAF_STAGING_DIR)
            if (stagingDir.isDirectory) {
                stagingDir.listFiles()?.forEach { it.delete() }
            }
            cacheDir.listFiles { file ->
                file.isFile && file.name.startsWith(SAF_TEMP_PREFIX)
            }?.forEach { it.delete() }
        }
    }

    private fun applyEdgeToEdgeInsets(targetView: View) {
        ViewCompat.setOnApplyWindowInsetsListener(targetView) { view, windowInsets ->
            val systemBars = windowInsets.getInsets(WindowInsetsCompat.Type.systemBars())
            val imeInsets = windowInsets.getInsets(WindowInsetsCompat.Type.ime())
            val bottomInset = maxOf(systemBars.bottom, imeInsets.bottom)

            view.setPadding(systemBars.left, systemBars.top, systemBars.right, bottomInset)
            pushSafeAreaInsetsToDom(systemBars.top, bottomInset, imeInsets.bottom)
            windowInsets
        }
    }

    private fun pushSafeAreaInsetsToDom(topPx: Int, bottomPx: Int, imePx: Int) {
        val density = resources.displayMetrics.density.coerceAtLeast(1f)
        val topDp = (topPx / density).toInt()
        val bottomDp = (bottomPx / density).toInt()
        val imeDp = (imePx / density).toInt()
        webView.post {
            webView.evaluateJavascript(
                "window.__v8ApplyInsets && window.__v8ApplyInsets($topDp, $bottomDp, $imeDp);",
                null
            )
        }
    }

    private fun registerBackGestureHandler() {
        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                val handle = sessionHandle
                if (handle == 0L || authOverlay.visibility == View.VISIBLE) {
                    isEnabled = false
                    onBackPressedDispatcher.onBackPressed()
                    return
                }
                val raw = RustBridge.nativeDispatchJson(
                    handle,
                    """{"type":"back_pressed"}"""
                )
                val consumed = runCatching { JSONObject(raw).optBoolean("consumed", false) }
                    .getOrDefault(false)
                if (consumed) {
                    applyRustDomPatch()
                } else {
                    isEnabled = false
                    onBackPressedDispatcher.onBackPressed()
                }
            }
        })
    }

    override fun onStop() {
        super.onStop()
        lifecycleGeneration.incrementAndGet()
        stopEventPump()
        cleanupResidualSafTempFiles()
        val handle = sessionHandle
        if (handle != 0L) {
            hasBackgroundedOnce = true
            // Cancels real SSE stream via AtomicBool, disconnects Observe WS, and wipes Observe frames in Rust.
            RustBridge.nativeOnLifecycleBackground(handle)
            applyRustDomPatch()
        }
    }

    override fun onResume() {
        super.onResume()
        val handle = sessionHandle
        if (handle != 0L) {
            val gen = lifecycleGeneration.incrementAndGet()
            if (hasBackgroundedOnce) {
                // Sets requires_reauth = true and triggers real server GET /v1/auth/session verification off main thread.
                RustBridge.nativeOnLifecycleResume(handle)
                applyRustDomPatch()
                showNativeAuthOverlay(
                    statusMessage = "Re-verifying session with server...",
                    errorMessage = null,
                    busy = true
                )
                dispatchVerifyStoredSessionAsync(gen)
            }
            startSingleEventPump(gen)
        }
    }

    override fun onDestroy() {
        lifecycleGeneration.incrementAndGet()
        authSessionGeneration.incrementAndGet()
        pendingPickerAuthGen = 0L
        stopEventPump()
        pendingWebFileCallback?.onReceiveValue(null)
        pendingWebFileCallback = null

        val handle = sessionHandle
        sessionHandle = 0L
        if (handle != 0L) {
            RustBridge.nativeDestroySession(handle)
        }

        workerExecutor.shutdownNow()
        uploadExecutor.shutdownNow()
        eventPumpExecutor.shutdownNow()
        runCatching { workerExecutor.awaitTermination(300L, TimeUnit.MILLISECONDS) }
        runCatching { uploadExecutor.awaitTermination(300L, TimeUnit.MILLISECONDS) }
        runCatching { eventPumpExecutor.awaitTermination(300L, TimeUnit.MILLISECONDS) }

        cleanupResidualSafTempFiles()
        webView.destroy()
        super.onDestroy()
    }

    private fun applyRustDomPatch() {
        webView.post {
            webView.evaluateJavascript("window.__v8ApplyPatch && window.__v8ApplyPatch();", null)
        }
    }

    private fun drainV2RequestsAsync(handle: Long) {
        if (handle == 0L) return
        workerExecutor.execute {
            while (sessionHandle == handle) {
                val queuedRaw = runCatching { RustBridge.nativePollV2Requests(handle) }.getOrNull()
                    ?: break
                val queued = runCatching { JSONArray(queuedRaw) }.getOrNull() ?: break
                if (queued.length() == 0) break

                val creds = runCatching { secretStore.loadVerifiedSession() }.getOrNull()
                for (i in 0 until queued.length()) {
                    if (sessionHandle != handle) return@execute
                    val req = queued.optJSONObject(i) ?: continue
                    val requestId = req.optString("requestId", "")
                    if (requestId.isBlank()) continue
                    val idempotencyKey = if (req.isNull("idempotencyKey")) {
                        requestId
                    } else {
                        req.optString("idempotencyKey", "").ifBlank { requestId }
                    }
                    val method = req.optString("method", "POST").uppercase()
                    val path = req.optString("path", "")
                    val rawUrl = req.optString("url", "")
                    val bodyJson = if (req.isNull("bodyJson")) null else req.optString("bodyJson", "")
                    val targetUrl = when {
                        rawUrl.startsWith("https://") || rawUrl.startsWith("http://") -> rawUrl
                        creds != null && creds.origin.isNotBlank() ->
                            creds.origin.trimEnd('/') + path
                        else -> ""
                    }

                    var statusCode = 0
                    var responseBody = ""
                    if (targetUrl.isBlank()) {
                        statusCode = 401
                        responseBody = JSONObject().put("error", "missing_verified_session_origin").toString()
                    } else {
                        var conn: HttpURLConnection? = null
                        try {
                            conn = (URL(targetUrl).openConnection() as HttpURLConnection).apply {
                                requestMethod = method
                                connectTimeout = 15_000
                                readTimeout = 20_000
                                instanceFollowRedirects = false
                                setRequestProperty("Accept", "application/json")
                                setRequestProperty("Content-Type", "application/json")
                                if (method != "GET") {
                                    setRequestProperty("Idempotency-Key", idempotencyKey)
                                }
                                creds?.sessionCookie?.takeIf { it.isNotBlank() }?.let {
                                    setRequestProperty("Cookie", it)
                                }
                                creds?.bearerToken?.takeIf { it.isNotBlank() }?.let {
                                    setRequestProperty("Authorization", "Bearer $it")
                                }
                                creds?.csrfToken?.takeIf { it.isNotBlank() }?.let {
                                    setRequestProperty("X-CSRF-Token", it)
                                }
                                if (method != "GET" && bodyJson != null) {
                                    doOutput = true
                                    outputStream.use { os ->
                                        os.write(bodyJson.toByteArray(Charsets.UTF_8))
                                    }
                                }
                            }
                            statusCode = conn.responseCode
                            val stream = if (statusCode in 200..299) conn.inputStream else conn.errorStream
                            responseBody = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() } ?: ""
                        } catch (ex: Exception) {
                            statusCode = 599
                            responseBody = JSONObject()
                                .put("error", sanitizeErrorMessage(ex.message ?: "network_error"))
                                .toString()
                        } finally {
                            conn?.disconnect()
                        }
                    }

                    val deliveryPayload = JSONObject()
                        .put("requestId", requestId)
                        .put("status", statusCode)
                        .put("bodyJson", responseBody)
                        .toString()
                    runCatching { RustBridge.nativeDeliverV2Response(handle, deliveryPayload) }
                    applyRustDomPatch()
                }
            }
        }
    }

    private fun pushErrorBannerToWebView(
        message: String?,
        requiresReauth: Boolean,
        outcomeUnknown: Boolean
    ) {
        val payload = JSONObject()
            .put("error", message ?: JSONObject.NULL)
            .put("requires_reauth", requiresReauth)
            .put("outcome_unknown", outcomeUnknown)
            .toString()
        val quoted = JSONObject.quote(payload)
        webView.post {
            webView.evaluateJavascript(
                "window.__v8ShowBanner && window.__v8ShowBanner(JSON.parse($quoted));",
                null
            )
        }
    }

    private fun sanitizeErrorMessage(raw: String): String {
        return raw
            .replace(Regex("Bearer\\s+[A-Za-z0-9._~+/=-]+", RegexOption.IGNORE_CASE), "Bearer [REDACTED]")
            .take(240)
    }

    private inner class WebAppBridge {
        @JavascriptInterface
        fun renderSkeletonHtml(): String {
            val handle = sessionHandle
            return if (handle != 0L) {
                RustBridge.nativeRenderSkeletonHtml(handle)
            } else {
                ""
            }
        }

        @JavascriptInterface
        fun renderPatchJson(): String {
            val handle = sessionHandle
            return if (handle != 0L) {
                RustBridge.nativeRenderPatchJson(handle)
            } else {
                """{"changedRegions":[],"attrsChanged":false}"""
            }
        }

        @JavascriptInterface
        fun dispatchJson(actionJson: String): String {
            val handle = sessionHandle
            if (handle == 0L) {
                return """{"ok":false,"error":"session_not_ready","requires_reauth":false,"outcome_unknown":false}"""
            }
            if (actionJson.toByteArray(Charsets.UTF_8).size > MAX_WEB_BRIDGE_PAYLOAD_BYTES) {
                return """{"ok":false,"error":"payload_too_large","requires_reauth":false,"outcome_unknown":false}"""
            }
            // Strict allowlist parsed via JSONObject (immune to Unicode-escape bypasses);
            // additionally enforced by Rust `nativeDispatchWebViewJson` (duplicate-key & contract check).
            val actionType = runCatching { JSONObject(actionJson).optString("type", "") }.getOrDefault("")
            if (actionType !in ALLOWED_WEB_ACTIONS) {
                return """{"ok":false,"error":"privileged_or_unknown_action_denied_from_webview","requires_reauth":false,"outcome_unknown":false}"""
            }
            return RustBridge.nativeDispatchWebViewJson(handle, actionJson)
        }

        @JavascriptInterface
        fun postCommand(commandJson: String): String {
            val handle = sessionHandle
            if (handle == 0L) {
                return """{"ok":false,"error":"session_not_ready","requires_reauth":false,"outcome_unknown":false}"""
            }
            if (commandJson.toByteArray(Charsets.UTF_8).size > MAX_WEB_BRIDGE_PAYLOAD_BYTES) {
                return """{"ok":false,"error":"bridge_payload_too_large","requires_reauth":false,"outcome_unknown":false}"""
            }
            val parsedType = try {
                JSONObject(commandJson).optString("type", "")
            } catch (_: Exception) {
                return """{"ok":false,"error":"invalid_json","requires_reauth":false,"outcome_unknown":false}"""
            }
            val allowedV2Commands = setOf(
                "studio_v2_generate",
                "studio_v2_patch",
                "studio_v2_approve",
                "studio_v2_activate",
                "studio_v2_rollback",
                "extension_v2_toggle",
                "extension_v2_revoke",
                "sync_v2",
                "lkg_v2_promote",
                "capability_v2_execute",
                "confirm_capability_v2",
                "cancel_capability_confirm_v2",
                "set_declarative_form_input_v2",
                "fetch_capability_receipt_v2",
                "enter_safe_mode_v2",
                "exit_safe_mode_v2",
                "workspace_hub_select_section",
                "workspace_hub_set_locale",
                "workspace_hub_dispatch",
            )
            if (!allowedV2Commands.contains(parsedType)) {
                return """{"ok":false,"error":"v2_command_denied","requires_reauth":false,"outcome_unknown":false}"""
            }
            val dispatchResult = RustBridge.nativeDispatchJson(handle, commandJson)
            drainV2RequestsAsync(handle)
            return dispatchResult
        }

        @JavascriptInterface
        fun shouldSubmitOnEnter(
            isComposing: Boolean,
            keyCode: Int,
            shiftKey: Boolean,
            nowMs: Long
        ): Boolean {
            val handle = sessionHandle
            return handle != 0L && RustBridge.nativeShouldSubmitOnEnter(
                handle,
                isComposing,
                keyCode,
                shiftKey,
                nowMs
            )
        }

        @JavascriptInterface
        fun openDocumentPicker() {
            runOnUiThread {
                pendingPickerAuthGen = authSessionGeneration.get()
                openDocumentLauncher.launch(arrayOf("*/*"))
            }
        }
    }

    companion object {
        private const val ASSET_DOMAIN = "appassets.androidplatform.net"
        private const val LOCAL_SHELL_URL =
            "https://appassets.androidplatform.net/assets/spaces_v8_mobile.html"
        private const val MAX_ATTACHMENT_BYTES: Long = 25L * 1024L * 1024L
        private const val MAX_WEB_BRIDGE_PAYLOAD_BYTES: Int = 64 * 1024
        private const val SAF_STAGING_DIR = "attachment-staging"
        private const val SAF_TEMP_PREFIX = "saf-upload-"

        /**
         * Authoritative Kotlin-side WebView allowlist.
         * Must match `client-app-android::bridge_contract::BRIDGE_ACTION_CONTRACTS` (WebViewAllowed)
         * and `spaces_v8_mobile.html` 100% (verified by automated Rust parity test).
         */
        val ALLOWED_WEB_ACTIONS: Set<String> = setOf(
            "open_home",
            "select_space",
            "select_channel",
            "toggle_channel_drawer",
            "close_channel_drawer",
            "cycle_theme",
            "update_draft",
            "submit_draft",
            "composition_start",
            "composition_end",
            "fetch_messages",
            "close_right_panel",
            "remove_attachment_draft",
            "cancel_attachment_upload",
            "workspace_hub_select_section",
            "workspace_hub_set_locale",
            "workspace_hub_dispatch"
        )
    }
}
