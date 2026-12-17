package com.tether.agent

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import androidx.core.content.ContextCompat

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return
        if (!ProfileStore.isAutoStartOnBoot(context)) return
        if (ProfileStore.loadRawProfile(context) == null) return

        val svc = Intent(context, TetherAgentService::class.java).apply {
            action = TetherAgentService.ACTION_START
        }
        ContextCompat.startForegroundService(context, svc)
    }
}
