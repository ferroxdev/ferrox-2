package dev.ferrox.client

import android.Manifest
import android.app.Activity
import android.app.AlertDialog
import android.app.KeyguardManager
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import dev.ferrox.client.data.bestEffort
import dev.ferrox.client.data.FerroxClient
import dev.ferrox.client.model.ProxyMode
import dev.ferrox.client.ui.FerroxApp

class MainActivity : FragmentActivity() {
    private val client by lazy { FerroxClient.get(this) }
    private var contentSet = false
    private var unlocked by mutableStateOf(false)
    private var authenticating = false
    private var pendingIntent: Intent? = null
    private var processedIntent: String? = null
    private var confirmingIntent: String? = null

    private val vpnConsent = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            client.autoConnect()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        enableEdgeToEdge()
        requestNotifications()
        val firstCreate = savedInstanceState == null
        if (!firstCreate) {
            processedIntent = savedInstanceState.getString(STATE_PROCESSED)
            @Suppress("DEPRECATION")
            pendingIntent = savedInstanceState.getParcelable<Intent>(STATE_PENDING)
        }
        val autoConnect = firstCreate && automaticIntent(intent)
        if (client.state.value.settings.biometricLock) {
            authenticate { enter(firstCreate, autoConnect) }
        } else {
            unlocked = true
            enter(firstCreate, autoConnect)
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        outState.putString(STATE_PROCESSED, processedIntent)
        outState.putParcelable(STATE_PENDING, pendingIntent)
        super.onSaveInstanceState(outState)
    }

    override fun onResume() {
        super.onResume()
        if (contentSet && client.state.value.settings.biometricLock && !unlocked && !authenticating) {
            authenticate { enter(firstCreate = false, autoConnect = false) }
        }
    }

    override fun onStop() {
        if (client.state.value.settings.biometricLock) unlocked = false
        super.onStop()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        if (client.state.value.settings.biometricLock && !unlocked) {
            pendingIntent = intent
        } else {
            processIntent(intent)
        }
    }

    private fun enter(firstCreate: Boolean, autoConnect: Boolean) {
        showContent()
        val next = pendingIntent ?: intent
        pendingIntent = null
        processIntent(next)
        if (firstCreate && autoConnect) {
            val settings = client.state.value.settings
            val wantsTun = settings.tun || settings.mode == ProxyMode.TUN
            val prepare = if (wantsTun) VpnService.prepare(this) else null
            if (prepare != null) {
                vpnConsent.launch(prepare)
            } else {
                client.autoConnect()
            }
        }
    }

    private fun automaticIntent(intent: Intent?): Boolean =
        intent?.action == Intent.ACTION_MAIN &&
            intent.categories?.contains(Intent.CATEGORY_LAUNCHER) == true

    private fun processIntent(intent: Intent?) {
        if (intent == null) return
        val key = intentKey(intent)
        if (key == processedIntent) return
        if (isExternal(intent)) {
            confirmIntent(intent, key)
            return
        }
        processedIntent = key
        handleIntent(intent)
    }

    private fun isExternal(intent: Intent): Boolean =
        intent.action == Intent.ACTION_SEND ||
            (intent.action == Intent.ACTION_VIEW && intent.data?.scheme == "ferrox")

    private fun confirmIntent(intent: Intent, key: String) {
        if (confirmingIntent == key || isFinishing || isDestroyed) return
        confirmingIntent = key
        val host = intent.data?.host.orEmpty()
        val target = intent.data?.getQueryParameter("url")
            ?.let { url ->
                runCatching {
                    val uri = java.net.URI(url)
                    val uriHost = uri.host.orEmpty()
                    if (uriHost.isEmpty()) {
                        ""
                    } else {
                        listOfNotNull(uri.scheme?.takeIf { it.isNotBlank() }, uriHost)
                            .joinToString("://")
                    }
                }.getOrDefault("")
            }
            .orEmpty()
        val payload = if (intent.action == Intent.ACTION_SEND) {
            intent.getStringExtra(Intent.EXTRA_TEXT).orEmpty()
        } else {
            intent.data?.getQueryParameter("data").orEmpty()
        }
        val replacesFoxy = payload.trim().startsWith("foxy://")
        val foxyMessage =
            "Import this Foxy link? It replaces the saved Foxy account and switches the lane to Foxy."
        val message = when {
            intent.action == Intent.ACTION_SEND ->
                if (replacesFoxy) foxyMessage else "Import the shared configuration into Ferrox?"
            host == "subscribe" -> "Subscribe to ${target.ifBlank { "this link" }}?"
            else -> if (replacesFoxy) foxyMessage else "Import this shared configuration into Ferrox?"
        }
        AlertDialog.Builder(this)
            .setTitle("Shared configuration")
            .setMessage(message)
            .setPositiveButton("Import") { _, _ ->
                confirmingIntent = null
                processedIntent = key
                handleIntent(intent)
            }
            .setNegativeButton("Cancel") { _, _ ->
                confirmingIntent = null
                processedIntent = key
            }
            .setOnCancelListener {
                confirmingIntent = null
                processedIntent = key
            }
            .show()
    }

    private fun intentKey(intent: Intent): String = buildString {
        append(intent.action.orEmpty())
        append('|')
        append(intent.dataString.orEmpty())
        append('|')
        append(intent.getStringExtra(Intent.EXTRA_TEXT).orEmpty())
    }

    private fun handleIntent(intent: Intent) {
        if (intent.action == Intent.ACTION_SEND) {
            intent.getStringExtra(Intent.EXTRA_TEXT)
                ?.takeIf { it.isNotBlank() }
                ?.let { client.importFromText(it) }
            return
        }
        val data = intent.data ?: return
        if (data.scheme != "ferrox") return
        when (data.host) {
            "import" -> data.getQueryParameter("data")
                ?.takeIf { it.isNotBlank() }
                ?.let { client.importFromText(it) }
            "subscribe" -> data.getQueryParameter("url")
                ?.takeIf { it.isNotBlank() }
                ?.let { client.addSubscription(it, data.getQueryParameter("name").orEmpty()) }
        }
    }

    private fun showContent() {
        if (contentSet) return
        contentSet = true
        setContent {
            if (unlocked) {
                FerroxApp(client)
            } else {
                Surface(modifier = Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
                    Box(Modifier.fillMaxSize())
                }
            }
        }
    }

    private fun requestNotifications() {
        if (Build.VERSION.SDK_INT < 33) return
        if (checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED) return
        requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), NOTIFICATION_REQUEST)
    }

    private fun authenticate(onSuccess: () -> Unit) {
        if (authenticating) return
        authenticating = true
        val authenticators = if (Build.VERSION.SDK_INT >= 30) {
            BiometricManager.Authenticators.BIOMETRIC_STRONG or
                BiometricManager.Authenticators.DEVICE_CREDENTIAL
        } else {
            BiometricManager.Authenticators.BIOMETRIC_STRONG
        }
        val manager = BiometricManager.from(this)
        val available = if (Build.VERSION.SDK_INT >= 30) {
            manager.canAuthenticate(authenticators) == BiometricManager.BIOMETRIC_SUCCESS
        } else {
            val keyguard = getSystemService(KeyguardManager::class.java)
            manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
                BiometricManager.BIOMETRIC_SUCCESS || keyguard?.isDeviceSecure == true
        }
        if (!available) {
            authenticating = false
            toastLockUnavailable()
            finish()
            return
        }
        val prompt = BiometricPrompt(
            this,
            ContextCompat.getMainExecutor(this),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    authenticating = false
                    unlocked = true
                    onSuccess()
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    authenticating = false
                    finish()
                }
            },
        )
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Unlock Ferrox")
            .setSubtitle("Confirm it is you")
        if (Build.VERSION.SDK_INT >= 30) {
            info.setAllowedAuthenticators(authenticators)
        } else {
            @Suppress("DEPRECATION")
            info.setDeviceCredentialAllowed(true)
        }
        runCatching { prompt.authenticate(info.build()) }
            .onFailure {
                authenticating = false
                finish()
            }
    }

    private fun toastLockUnavailable() {
        android.widget.Toast.makeText(
            this,
            "Set a screen lock to use Ferrox",
            android.widget.Toast.LENGTH_LONG,
        ).show()
    }

    companion object {
        private const val NOTIFICATION_REQUEST = 7
        private const val STATE_PROCESSED = "processed_intent"
        private const val STATE_PENDING = "pending_intent"
    }
}
