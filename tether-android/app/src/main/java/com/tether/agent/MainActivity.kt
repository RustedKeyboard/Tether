package com.tether.agent

import android.Manifest
import android.app.Activity
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.media.projection.MediaProjectionManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.provider.Settings
import android.widget.EditText
import android.widget.Toast
import androidx.activity.SystemBarStyle
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import com.tether.agent.databinding.ActivityMainBinding

class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding

    private val qrLauncher = registerForActivityResult(ScanContract()) { result ->
        val raw = result.contents ?: return@registerForActivityResult
        enrollProfile(raw)
    }

    private val filePickerLauncher =
        registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
            if (uri == null) return@registerForActivityResult
            val text = runCatching {
                contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText() }
            }.getOrNull()
            if (text.isNullOrBlank()) {
                toast("Could not read selected .tethercfg file")
            } else {
                enrollProfile(text)
            }
        }

    private val screenCaptureLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { res ->
            if (res.resultCode == Activity.RESULT_OK && res.data != null) {
                val svc = Intent(this, TetherAgentService::class.java).apply {
                    action = TetherAgentService.ACTION_ENABLE_SCREEN
                    putExtra(TetherAgentService.EXTRA_PROJ_CODE, res.resultCode)
                    putExtra(TetherAgentService.EXTRA_PROJ_DATA, res.data)
                }
                ContextCompat.startForegroundService(this, svc)
                toast("Screen sharing enabled")
                refreshUi()
            } else {
                toast("Screen sharing permission was declined")
            }
        }

    private val notifPermLauncher =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { _ -> }

    private val legacyStoragePermLauncher =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
            toast(if (granted) "Storage access granted" else "Storage access declined")
            refreshUi()
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.dark(Color.TRANSPARENT),
            navigationBarStyle = SystemBarStyle.dark(Color.TRANSPARENT)
        )
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        val baseLeft = binding.root.paddingLeft
        val baseTop = binding.root.paddingTop
        val baseRight = binding.root.paddingRight
        val baseBottom = binding.root.paddingBottom
        ViewCompat.setOnApplyWindowInsetsListener(binding.root) { v, insets ->
            val bars = insets.getInsets(
                WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout()
            )
            v.setPadding(
                baseLeft + bars.left,
                baseTop + bars.top,
                baseRight + bars.right,
                baseBottom + bars.bottom
            )
            insets
        }
        ViewCompat.requestApplyInsets(binding.root)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            notifPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }

        binding.btnScanQr.setOnClickListener {
            val opts = ScanOptions().apply {
                setPrompt("Scan the Tether Android QR code from Settings")
                setBeepEnabled(false)
                setOrientationLocked(false)
            }
            qrLauncher.launch(opts)
        }

        binding.btnImportFile.setOnClickListener {
            filePickerLauncher.launch(arrayOf("*/*"))
        }

        binding.btnPasteUri.setOnClickListener {
            val input = EditText(this).apply {
                hint = "tethercfg1:... or .tethercfg JSON"
            }
            AlertDialog.Builder(this)
                .setTitle("Paste Signed Profile")
                .setView(input)
                .setPositiveButton("Enroll") { _, _ ->
                    enrollProfile(input.text.toString())
                }
                .setNegativeButton("Cancel", null)
                .show()
        }

        binding.btnEnableScreen.setOnClickListener {
            val mgr = getSystemService(Context.MEDIA_PROJECTION_SERVICE) as MediaProjectionManager
            screenCaptureLauncher.launch(mgr.createScreenCaptureIntent())
        }

        binding.btnEnableAccessibility.setOnClickListener {
            if (TetherAccessibilityService.isEnabled()) {
                startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
                return@setOnClickListener
            }
            AlertDialog.Builder(this)
                .setTitle(R.string.accessibility_disclosure_title)
                .setMessage(R.string.accessibility_disclosure_body)
                .setPositiveButton("Continue to Settings") { _, _ ->
                    startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
                    toast("Enable 'Tether Remote Control' in Accessibility")
                }
                .setNegativeButton("Decline", null)
                .show()
        }

        binding.btnEnableFiles.setOnClickListener {
            if (hasAllFilesAccess()) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    openAllFilesAccessSettings()
                } else {
                    toast("Storage access is already enabled")
                }
                return@setOnClickListener
            }
            AlertDialog.Builder(this)
                .setTitle(R.string.all_files_disclosure_title)
                .setMessage(R.string.all_files_disclosure_body)
                .setPositiveButton("Continue to Settings") { _, _ ->
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                        openAllFilesAccessSettings()
                    } else {
                        legacyStoragePermLauncher.launch(Manifest.permission.WRITE_EXTERNAL_STORAGE)
                    }
                }
                .setNegativeButton("Decline", null)
                .show()
        }

        binding.switchAutoStart.setOnCheckedChangeListener { _, isChecked ->
            ProfileStore.setAutoStartOnBoot(this, isChecked)
        }

        binding.btnConnectToggle.setOnClickListener {
            if (NativeBridge.nativeIsRunning()) {
                val stop = Intent(this, TetherAgentService::class.java).apply {
                    action = TetherAgentService.ACTION_STOP
                }
                startService(stop)
            } else {
                if (ProfileStore.loadRawProfile(this) == null) {
                    toast("Enroll a server profile first")
                    return@setOnClickListener
                }
                startAgentService()
            }
        }

        binding.btnUnpair.setOnClickListener {
            AlertDialog.Builder(this)
                .setTitle("Unpair Device?")
                .setMessage("Disconnect and wipe the stored Ed25519 client keypair from this device?")
                .setPositiveButton("Unpair") { _, _ ->
                    startService(Intent(this, TetherAgentService::class.java).apply {
                        action = TetherAgentService.ACTION_STOP
                    })
                    ProfileStore.clearProfile(this)
                    refreshUi()
                    toast("Device unpaired")
                }
                .setNegativeButton("Cancel", null)
                .show()
        }

        binding.btnPrivacyPolicy.setOnClickListener {
            val url = getString(R.string.privacy_policy_url)
            runCatching {
                startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
            }.onFailure {
                toast("Privacy Policy: $url")
            }
        }
    }

    override fun onResume() {
        super.onResume()
        TetherAgentService.onStatusListener = { _, _ -> refreshUi() }
        refreshUi()
    }

    override fun onPause() {
        TetherAgentService.onStatusListener = null
        super.onPause()
    }

    private fun hasAllFilesAccess(): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            Environment.isExternalStorageManager()
        } else {
            ContextCompat.checkSelfPermission(
                this,
                Manifest.permission.WRITE_EXTERNAL_STORAGE
            ) == PackageManager.PERMISSION_GRANTED
        }
    }

    private fun openAllFilesAccessSettings() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return
        val pkgIntent = Intent(
            Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
            Uri.parse("package:$packageName")
        )
        runCatching { startActivity(pkgIntent) }.onFailure {
            startActivity(Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION))
        }
    }

    private fun enrollProfile(rawInput: String) {
        val res = ProfileStore.saveVerifiedProfile(this, rawInput)
        res.onSuccess { meta ->
            toast("Enrolled '${meta.deviceName}' in group '${meta.groupName}'")
            startAgentService()
            refreshUi()
        }.onFailure { err ->
            AlertDialog.Builder(this)
                .setTitle("Profile Verification Failed")
                .setMessage(err.message ?: "Invalid or tampered .tethercfg profile")
                .setPositiveButton("OK", null)
                .show()
        }
    }

    private fun startAgentService() {
        val intent = Intent(this, TetherAgentService::class.java).apply {
            action = TetherAgentService.ACTION_START
        }
        ContextCompat.startForegroundService(this, intent)
    }

    private fun refreshUi() {
        val meta = ProfileStore.loadVerifiedMeta(this)
        val running = NativeBridge.nativeIsRunning()
        binding.statusBadge.text = if (meta == null) {
            "Not Paired — Scan QR or import a signed .tethercfg profile"
        } else {
            "[${TetherAgentService.currentState.uppercase()}] ${TetherAgentService.currentDetail}"
        }
        binding.profileSummary.text = if (meta == null) {
            "No server profile enrolled yet."
        } else {
            val fb = meta.fallbackServerAddr?.let { "\nFallback: $it" } ?: ""
            "Device: ${meta.deviceName}\nGroup: ${meta.groupName} (${meta.groupId})\nKey ID: ${meta.clientKeyId}\nServer: ${meta.serverAddr}$fb"
        }
        val screenTxt = if (TetherAgentService.screenSharingActive) "Active" else "Inactive"
        val accTxt = if (TetherAccessibilityService.isEnabled()) "Enabled" else "Disabled"
        val filesTxt = if (hasAllFilesAccess()) "Allowed" else "Restricted"
        binding.permStatusText.text = "Screen: $screenTxt | Touch: $accTxt | Files: $filesTxt"
        binding.switchAutoStart.isChecked = ProfileStore.isAutoStartOnBoot(this)
        binding.btnConnectToggle.text = if (running) "Disconnect" else "Connect"
        binding.btnConnectToggle.isEnabled = meta != null
        binding.btnUnpair.isEnabled = meta != null
    }

    private fun toast(msg: String) {
        Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
    }
}
