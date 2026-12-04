package com.kurowall.guard.ui

import android.app.Activity
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import com.kurowall.guard.mdm.KuroGuardDeviceAdminReceiver
import com.kurowall.guard.net.CoreApiClient
import com.kurowall.guard.policy.PolicyCacheStore
import com.kurowall.guard.security.OfflineUnlockVerifier
import com.kurowall.guard.telemetry.TelemetryCollector
import com.kurowall.guard.vpn.KuroGuardVpnService
import java.util.concurrent.Executors

class MainActivity : AppCompatActivity() {

    private lateinit var cacheStore: PolicyCacheStore
    private lateinit var statusText: TextView
    private val ioExecutor = Executors.newSingleThreadExecutor()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        cacheStore = PolicyCacheStore(applicationContext)

        val root = ScrollView(this)
        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(40, 48, 40, 48)
        }

        val title = TextView(this).apply {
            text = "KuroGuard — Device Protection"
            textSize = 20f
        }
        statusText = TextView(this).apply {
            textSize = 14f
            setPadding(0, 16, 0, 24)
        }

        val serverInput = EditText(this).apply {
            hint = "KuroWall Core URL (e.g. http://10.0.2.2:4000)"
            setText(cacheStore.serverUrl)
        }
        val inviteInput = EditText(this).apply {
            hint = "Add-to-Family Invite Token"
        }
        val enrollBtn = Button(this).apply { text = "Join Family / Enroll Device" }
        val vpnBtn = Button(this).apply { text = "Enable KuroGuard DNS Firewall (VPN)" }
        val accessibilityBtn = Button(this).apply { text = "Enable App Blocker (Accessibility)" }
        val adminBtn = Button(this).apply { text = "Enable Uninstall Guard (Device Admin)" }

        val blockedExtra = intent?.getStringExtra("blocked_target")
        val targetInput = EditText(this).apply {
            hint = "Blocked app or domain"
            if (!blockedExtra.isNullOrBlank()) setText(blockedExtra)
        }
        val askBtn = Button(this).apply { text = "Ask Admin to Unlock (Online)" }

        val offlineCodeInput = EditText(this).apply {
            hint = "8-Digit Offline Unlock Code"
        }
        val offlineUnlockBtn = Button(this).apply { text = "Verify Offline Unlock (30m)" }

        layout.addView(title)
        layout.addView(statusText)
        layout.addView(serverInput)
        layout.addView(inviteInput)
        layout.addView(enrollBtn)
        layout.addView(vpnBtn)
        layout.addView(accessibilityBtn)
        layout.addView(adminBtn)
        layout.addView(targetInput)
        layout.addView(askBtn)
        layout.addView(offlineCodeInput)
        layout.addView(offlineUnlockBtn)
        root.addView(layout)
        setContentView(root)

        // Check if opened via "kurowall://enroll?token=..." deep link
        intent?.data?.getQueryParameter("token")?.let { token ->
            inviteInput.setText(token)
        }

        enrollBtn.setOnClickListener {
            val url = serverInput.text.toString().trim()
            val token = inviteInput.text.toString().trim()
            if (url.isBlank() || token.isBlank()) {
                Toast.makeText(this, "Enter server URL and invite token", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            cacheStore.serverUrl = url
            ioExecutor.submit {
                runCatching {
                    val res = CoreApiClient.enroll(url, token, "${Build.MANUFACTURER} ${Build.MODEL}")
                    cacheStore.deviceId = res.deviceId
                    cacheStore.deviceToken = res.deviceToken
                    cacheStore.offlineSecretHex = res.offlineUnlockSecretHex
                    cacheStore.signingPublicKeyPem = res.bundleSigningPublicKeyPem
                    cacheStore.saveVerifiedBundle(res.initialPolicyBundleJson)
                    val telemetry = TelemetryCollector.buildTelemetryJson(applicationContext, res.deviceId)
                    CoreApiClient.uploadTelemetry(url, res.deviceId, res.deviceToken, telemetry)
                }.onSuccess {
                    runOnUiThread {
                        refreshStatus()
                        Toast.makeText(this, "Enrolled into Family!", Toast.LENGTH_LONG).show()
                    }
                }.onFailure { err ->
                    runOnUiThread {
                        Toast.makeText(this, "Enroll failed: ${err.message}", Toast.LENGTH_LONG).show()
                    }
                }
            }
        }

        vpnBtn.setOnClickListener {
            val prep = VpnService.prepare(this)
            if (prep != null) {
                @Suppress("DEPRECATION")
                startActivityForResult(prep, 1001)
            } else {
                startService(Intent(this, KuroGuardVpnService::class.java))
            }
        }

        accessibilityBtn.setOnClickListener {
            startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
        }

        adminBtn.setOnClickListener {
            val comp = ComponentName(this, KuroGuardDeviceAdminReceiver::class.java)
            val addIntent = Intent(DevicePolicyManager.ACTION_ADD_DEVICE_ADMIN).apply {
                putExtra(DevicePolicyManager.EXTRA_DEVICE_ADMIN, comp)
                putExtra(
                    DevicePolicyManager.EXTRA_ADD_EXPLANATION,
                    "Protects KuroGuard against unauthorized uninstallation.",
                )
            }
            startActivity(addIntent)
        }

        askBtn.setOnClickListener {
            val devId = cacheStore.deviceId ?: return@setOnClickListener
            val devTok = cacheStore.deviceToken ?: return@setOnClickListener
            val target = targetInput.text.toString().trim()
            if (target.isEmpty()) return@setOnClickListener
            ioExecutor.submit {
                runCatching {
                    CoreApiClient.requestUnlock(
                        cacheStore.serverUrl,
                        devId,
                        devTok,
                        target,
                        "Requested from KuroGuard Android",
                    )
                }.onSuccess {
                    runOnUiThread {
                        Toast.makeText(this, "Sent request to Admin!", Toast.LENGTH_SHORT).show()
                    }
                }.onFailure { err ->
                    runOnUiThread {
                        Toast.makeText(this, "Request failed: ${err.message}", Toast.LENGTH_SHORT).show()
                    }
                }
            }
        }

        offlineUnlockBtn.setOnClickListener {
            val devId = cacheStore.deviceId ?: return@setOnClickListener
            val secret = cacheStore.offlineSecretHex ?: return@setOnClickListener
            val code = offlineCodeInput.text.toString().trim()
            if (OfflineUnlockVerifier.verifyCode(secret, devId, code)) {
                cacheStore.offlineUnlockUntilMs = System.currentTimeMillis() + 30 * 60 * 1000L
                refreshStatus()
                Toast.makeText(this, "Unlocked for 30 minutes (unless Hard-Locked)", Toast.LENGTH_LONG).show()
            } else {
                Toast.makeText(this, "Invalid 8-digit Offline Unlock Code", Toast.LENGTH_SHORT).show()
            }
        }

        refreshStatus()
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == 1001 && resultCode == Activity.RESULT_OK) {
            startService(Intent(this, KuroGuardVpnService::class.java))
        }
    }

    private fun refreshStatus() {
        val bundle = cacheStore.loadCachedBundle()
        val devId = cacheStore.deviceId
        val strict = KuroGuardDeviceAdminReceiver.enforceStrictMdmLocks(applicationContext)
        statusText.text = if (devId == null) {
            "Not enrolled yet. Open an Add-to-Family link or paste token."
        } else {
            "Device ID: $devId\nMode: ${bundle?.activeMode?.wire ?: "unknown"}\n" +
                "Blocked Apps: ${bundle?.blockedAppIds?.size ?: 0} · Blocked Domains: ${bundle?.blockedDomains?.size ?: 0}\n" +
                "Strict MDM Device Owner: $strict"
        }
    }
}
