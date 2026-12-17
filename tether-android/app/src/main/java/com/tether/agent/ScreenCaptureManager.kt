package com.tether.agent

import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.PixelFormat
import android.hardware.display.DisplayManager
import android.hardware.display.VirtualDisplay
import android.media.ImageReader
import android.media.projection.MediaProjection
import android.media.projection.MediaProjectionManager
import android.os.Handler
import android.os.HandlerThread
import java.io.ByteArrayOutputStream

class ScreenCaptureManager(private val context: Context) {

    private var mediaProjection: MediaProjection? = null
    private var virtualDisplay: VirtualDisplay? = null
    private var imageReader: ImageReader? = null
    private var handlerThread: HandlerThread? = null
    private var handler: Handler? = null

    @Volatile
    private var quality: Int = 70

    @Volatile
    private var minFrameIntervalMs: Long = 100L

    @Volatile
    private var lastFrameMs: Long = 0L

    @Volatile
    private var active: Boolean = false

    fun isActive(): Boolean = active && mediaProjection != null

    fun startProjection(resultCode: Int, data: Intent): Boolean {
        stop()
        val mgr = context.getSystemService(Context.MEDIA_PROJECTION_SERVICE) as MediaProjectionManager
        val proj = mgr.getMediaProjection(resultCode, data) ?: return false
        mediaProjection = proj

        val dm = context.resources.displayMetrics
        val maxDim = 1080
        val scale = if (dm.widthPixels > maxDim || dm.heightPixels > maxDim) {
            maxDim.toFloat() / maxOf(dm.widthPixels, dm.heightPixels).toFloat()
        } else {
            1.0f
        }
        val capWidth = ((dm.widthPixels * scale).toInt() and 0xFFFE).coerceAtLeast(320)
        val capHeight = ((dm.heightPixels * scale).toInt() and 0xFFFE).coerceAtLeast(320)

        val thread = HandlerThread("tether-screen-capture").apply { start() }
        handlerThread = thread
        val h = Handler(thread.looper)
        handler = h

        val reader = ImageReader.newInstance(capWidth, capHeight, PixelFormat.RGBA_8888, 2)
        imageReader = reader

        proj.registerCallback(object : MediaProjection.Callback() {
            override fun onStop() {
                stop()
            }
        }, h)

        reader.setOnImageAvailableListener({ r ->
            val image = r.acquireLatestImage() ?: return@setOnImageAvailableListener
            try {
                val now = System.currentTimeMillis()
                if (now - lastFrameMs < minFrameIntervalMs) {
                    return@setOnImageAvailableListener
                }
                lastFrameMs = now

                val plane = image.planes[0]
                val buffer = plane.buffer
                val pixelStride = plane.pixelStride
                val rowStride = plane.rowStride
                val rowPadding = rowStride - pixelStride * capWidth
                val paddedWidth = capWidth + rowPadding / pixelStride

                val paddedBitmap = Bitmap.createBitmap(paddedWidth, capHeight, Bitmap.Config.ARGB_8888)
                paddedBitmap.copyPixelsFromBuffer(buffer)
                val cropped = if (paddedWidth != capWidth) {
                    Bitmap.createBitmap(paddedBitmap, 0, 0, capWidth, capHeight).also {
                        paddedBitmap.recycle()
                    }
                } else {
                    paddedBitmap
                }
                val out = ByteArrayOutputStream()
                cropped.compress(Bitmap.CompressFormat.JPEG, quality.coerceIn(30, 95), out)
                cropped.recycle()
                NativeBridge.nativePushScreenFrame(capWidth, capHeight, out.toByteArray())
            } catch (_: Throwable) {
            } finally {
                image.close()
            }
        }, h)

        virtualDisplay = proj.createVirtualDisplay(
            "Tether-Capture",
            capWidth,
            capHeight,
            dm.densityDpi,
            DisplayManager.VIRTUAL_DISPLAY_FLAG_AUTO_MIRROR,
            reader.surface,
            null,
            h
        )
        active = true
        return true
    }

    fun updateParams(newQuality: Int, newFps: Int) {
        quality = newQuality.coerceIn(30, 95)
        val clampedFps = newFps.coerceIn(1, 20)
        minFrameIntervalMs = (1000L / clampedFps).coerceAtLeast(50L)
    }

    fun stop() {
        active = false
        runCatching { virtualDisplay?.release() }
        virtualDisplay = null
        runCatching { imageReader?.close() }
        imageReader = null
        runCatching { mediaProjection?.stop() }
        mediaProjection = null
        runCatching { handlerThread?.quitSafely() }
        handlerThread = null
        handler = null
    }
}
