package com.tether.agent

object NativeBridge {
    init {
        System.loadLibrary("tether_android_core")
    }

    external fun nativeVerifyProfile(profileInput: String): String

    external fun nativeStartAgent(
        profileInput: String,
        storageRoot: String,
        callback: CallbackHandler
    ): String

    external fun nativePushScreenFrame(width: Int, height: Int, jpegBytes: ByteArray)

    external fun nativeStopAgent()

    external fun nativeIsRunning(): Boolean

    interface CallbackHandler {
        fun onNativeStateChanged(state: String, detail: String)
        fun onNativeDesktopControl(active: Boolean, quality: Int, fps: Int)
        fun onNativePointerEvent(action: String, nx: Float, ny: Float, button: Int, deltaY: Int)
        fun onNativeKeyEvent(action: String, code: String, key: String)
        fun onNativeClipboardSet(text: String)
        fun onNativeClipboardGet(): String?
        fun onNativeTelemetryJson(): String
        fun onNativeDeviceModel(): String
    }
}
