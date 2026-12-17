package com.tether.agent

import android.app.ActivityManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.Environment
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.StatFs
import android.os.SystemClock
import androidx.core.app.NotificationCompat
import org.json.JSONArray
import org.json.JSONObject
import java.net.Inet4Address
import java.net.NetworkInterface

class TetherAgentService : Service(), NativeBridge.CallbackHandler {

    companion object {
        const val ACTION_START = "com.tether.agent.START"
        const val ACTION_STOP = "com.tether.agent.STOP"
        const val ACTION_ENABLE_SCREEN = "com.tether.agent.ENABLE_SCREEN"
        const val EXTRA_PROJ_CODE = "proj_code"
        const val EXTRA_PROJ_DATA = "proj_data"

        private const val CHANNEL_ID = "tether_agent_channel"
        private const val NOTIF_ID = 4431

        @Volatile
        var currentState: String = "disconnected"
            private set

        @Volatile
        var currentDetail: String = "Not connected"
            private set

        @Volatile
        var screenSharingActive: Boolean = false
            private set

        @Volatile
        var onStatusListener: ((String, String) -> Unit)? = null
    }

    private lateinit var screenCapture: ScreenCaptureManager
    private val mainHandler = Handler(Looper.getMainLooper())

    override fun onCreate() {
        super.onCreate()
        screenCapture = ScreenCaptureManager(this)
        ensureNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopAll()
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_ENABLE_SCREEN -> {
                startForegroundCompat("Screen sharing active", includeMediaProjection = true)
                val code = intent.getIntExtra(EXTRA_PROJ_CODE, 0)
                val projData = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    intent.getParcelableExtra(EXTRA_PROJ_DATA, Intent::class.java)
                } else {
                    @Suppress("DEPRECATION")
                    intent.getParcelableExtra(EXTRA_PROJ_DATA)
                }
                if (projData != null && screenCapture.startProjection(code, projData)) {
                    screenSharingActive = true
                    notifyUi(currentState, currentDetail)
                }
                return START_STICKY
            }
            else -> {
                startForegroundCompat("Connecting to Tether server...", includeMediaProjection = screenCapture.isActive())
                val rawProfile = ProfileStore.loadRawProfile(this)
                if (rawProfile == null) {
                    notifyUi("disconnected", "No enrolled profile")
                    stopSelf()
                    return START_NOT_STICKY
                }
                val storageRoot = filesDir.absolutePath
                val err = NativeBridge.nativeStartAgent(rawProfile, storageRoot, this)
                if (err.isNotEmpty()) {
                    notifyUi("error", err)
                    stopSelf()
                    return START_NOT_STICKY
                }
                return START_STICKY
            }
        }
    }

    private fun stopAll() {
        screenCapture.stop()
        screenSharingActive = false
        NativeBridge.nativeStopAgent()
        notifyUi("disconnected", "Disconnected")
    }

    override fun onDestroy() {
        stopAll()
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val ch = NotificationChannel(
                CHANNEL_ID,
                "Tether Background Agent",
                NotificationManager.IMPORTANCE_LOW
            )
            val nm = getSystemService(NotificationManager::class.java)
            nm.createNotificationChannel(ch)
        }
    }

    private fun buildNotification(text: String): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("Tether Agent")
            .setContentText(text)
            .setSmallIcon(R.drawable.ic_stat_tether)
            .setOngoing(true)
            .setContentIntent(openIntent)
            .build()
    }

    private fun startForegroundCompat(text: String, includeMediaProjection: Boolean) {
        val notif = buildNotification(text)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val fgsType = if (includeMediaProjection) {
                ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC or ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION
            } else {
                ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
            }
            startForeground(NOTIF_ID, notif, fgsType)
        } else {
            startForeground(NOTIF_ID, notif)
        }
    }

    private fun updateNotification(text: String) {
        val nm = getSystemService(NotificationManager::class.java)
        nm.notify(NOTIF_ID, buildNotification(text))
    }

    private fun notifyUi(state: String, detail: String) {
        currentState = state
        currentDetail = detail
        mainHandler.post {
            updateNotification("$state: $detail")
            onStatusListener?.invoke(state, detail)
        }
    }

    override fun onNativeStateChanged(state: String, detail: String) {
        if (state == "revoked") {
            ProfileStore.clearProfile(this)
            screenCapture.stop()
            screenSharingActive = false
            notifyUi("revoked", "Revoked by server — profile wiped")
            mainHandler.post { stopSelf() }
            return
        }
        notifyUi(state, detail)
    }

    override fun onNativeDesktopControl(active: Boolean, quality: Int, fps: Int) {
        screenCapture.updateParams(quality, fps)
    }

    override fun onNativePointerEvent(action: String, nx: Float, ny: Float, button: Int, deltaY: Int) {
        TetherAccessibilityService.instance?.handlePointerEvent(action, nx, ny, button, deltaY)
    }

    override fun onNativeKeyEvent(action: String, code: String, key: String) {
        TetherAccessibilityService.instance?.handleKeyEvent(action, code, key)
    }

    override fun onNativeClipboardSet(text: String) {
        mainHandler.post {
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            cm.setPrimaryClip(ClipData.newPlainText("Tether", text))
        }
    }

    override fun onNativeClipboardGet(): String? {
        return runCatching {
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            cm.primaryClip?.getItemAt(0)?.coerceToText(this)?.toString()
        }.getOrNull()
    }

    override fun onNativeTelemetryJson(): String {
        val am = getSystemService(Context.ACTIVITY_SERVICE) as ActivityManager
        val memInfo = ActivityManager.MemoryInfo()
        am.getMemoryInfo(memInfo)
        val memTotal = memInfo.totalMem
        val memUsed = (memTotal - memInfo.availMem).coerceAtLeast(0L)

        val stat = StatFs(Environment.getDataDirectory().path)
        val diskTotal = stat.totalBytes
        val diskUsed = (diskTotal - stat.availableBytes).coerceAtLeast(0L)

        val ips = JSONArray()
        runCatching {
            val ifaces = NetworkInterface.getNetworkInterfaces()
            while (ifaces.hasMoreElements()) {
                val iface = ifaces.nextElement()
                if (!iface.isUp || iface.isLoopback) continue
                val addrs = iface.inetAddresses
                while (addrs.hasMoreElements()) {
                    val addr = addrs.nextElement()
                    if (addr is Inet4Address && !addr.isLoopbackAddress) {
                        ips.put(addr.hostAddress)
                    }
                }
            }
        }

        return JSONObject().apply {
            put("cpu_percent", 0.0)
            put("mem_used_bytes", memUsed)
            put("mem_total_bytes", memTotal)
            put("disk_used_bytes", diskUsed)
            put("disk_total_bytes", diskTotal)
            put("system_uptime_secs", SystemClock.elapsedRealtime() / 1000L)
            put("local_ips", ips)
            put("os_version", "Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})")
        }.toString()
    }

    override fun onNativeDeviceModel(): String {
        val mfr = Build.MANUFACTURER?.trim().orEmpty()
        val mdl = Build.MODEL?.trim().orEmpty()
        return if (mdl.startsWith(mfr, ignoreCase = true)) mdl else "$mfr $mdl".trim().ifEmpty { "Android" }
    }
}
