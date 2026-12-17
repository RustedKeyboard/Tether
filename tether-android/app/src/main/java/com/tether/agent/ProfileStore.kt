package com.tether.agent

import android.content.Context
import org.json.JSONObject
import java.io.File

data class VerifiedProfileMeta(
    val deviceName: String,
    val groupName: String,
    val groupId: String,
    val clientKeyId: String,
    val serverAddr: String,
    val fallbackServerAddr: String?,
    val autoPersist: Boolean
)

object ProfileStore {
    private const val PREFS_NAME = "tether_agent_prefs"
    private const val KEY_AUTO_START = "auto_start_boot"
    private const val PROFILE_FILENAME = "profile.tethercfg"

    fun saveVerifiedProfile(context: Context, rawProfileInput: String): Result<VerifiedProfileMeta> {
        val resp = NativeBridge.nativeVerifyProfile(rawProfileInput.trim())
        val json = JSONObject(resp)
        if (!json.optBoolean("ok", false)) {
            return Result.failure(IllegalArgumentException(json.optString("error", "Invalid profile")))
        }
        val meta = VerifiedProfileMeta(
            deviceName = json.optString("device_name", "Android"),
            groupName = json.optString("group_name", ""),
            groupId = json.optString("group_id", ""),
            clientKeyId = json.optString("client_key_id", ""),
            serverAddr = json.optString("server_addr", ""),
            fallbackServerAddr = json.optString("fallback_server_addr", "").ifBlank { null },
            autoPersist = json.optBoolean("auto_persist", false)
        )
        File(context.filesDir, PROFILE_FILENAME).writeText(rawProfileInput.trim(), Charsets.UTF_8)
        if (meta.autoPersist) {
            setAutoStartOnBoot(context, true)
        }
        return Result.success(meta)
    }

    fun loadRawProfile(context: Context): String? {
        val f = File(context.filesDir, PROFILE_FILENAME)
        return if (f.isFile) f.readText(Charsets.UTF_8).trim().ifBlank { null } else null
    }

    fun loadVerifiedMeta(context: Context): VerifiedProfileMeta? {
        val raw = loadRawProfile(context) ?: return null
        val resp = NativeBridge.nativeVerifyProfile(raw)
        val json = runCatching { JSONObject(resp) }.getOrNull() ?: return null
        if (!json.optBoolean("ok", false)) return null
        return VerifiedProfileMeta(
            deviceName = json.optString("device_name", "Android"),
            groupName = json.optString("group_name", ""),
            groupId = json.optString("group_id", ""),
            clientKeyId = json.optString("client_key_id", ""),
            serverAddr = json.optString("server_addr", ""),
            fallbackServerAddr = json.optString("fallback_server_addr", "").ifBlank { null },
            autoPersist = json.optBoolean("auto_persist", false)
        )
    }

    fun clearProfile(context: Context) {
        File(context.filesDir, PROFILE_FILENAME).delete()
        setAutoStartOnBoot(context, false)
    }

    fun isAutoStartOnBoot(context: Context): Boolean {
        return context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getBoolean(KEY_AUTO_START, false)
    }

    fun setAutoStartOnBoot(context: Context, enabled: Boolean) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putBoolean(KEY_AUTO_START, enabled)
            .apply()
    }
}
