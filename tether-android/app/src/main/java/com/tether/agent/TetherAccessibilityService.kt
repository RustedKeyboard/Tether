package com.tether.agent

import android.accessibilityservice.AccessibilityService
import android.accessibilityservice.GestureDescription
import android.graphics.Path
import android.os.Build
import android.os.Bundle
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import kotlin.math.hypot

class TetherAccessibilityService : AccessibilityService() {

    companion object {
        @Volatile
        var instance: TetherAccessibilityService? = null
            private set

        fun isEnabled(): Boolean = instance != null
    }

    private var dragStartX = -1f
    private var dragStartY = -1f
    private var dragStartMs = 0L

    override fun onServiceConnected() {
        super.onServiceConnected()
        instance = this
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        // Passive listener; gestures and actions are dispatched on demand from Rust mTLS callbacks.
    }

    override fun onInterrupt() {}

    override fun onDestroy() {
        if (instance === this) {
            instance = null
        }
        super.onDestroy()
    }

    fun handlePointerEvent(action: String, nx: Float, ny: Float, button: Int, deltaY: Int) {
        val dm = resources.displayMetrics
        val x = (nx.coerceIn(0f, 1f) * dm.widthPixels).coerceIn(1f, (dm.widthPixels - 1).toFloat())
        val y = (ny.coerceIn(0f, 1f) * dm.heightPixels).coerceIn(1f, (dm.heightPixels - 1).toFloat())

        when (action) {
            "down" -> {
                if (button == 1) {
                    performGlobalAction(GLOBAL_ACTION_BACK)
                    return
                }
                dragStartX = x
                dragStartY = y
                dragStartMs = System.currentTimeMillis()
            }
            "up" -> {
                if (button == 1) return
                val sx = if (dragStartX >= 0f) dragStartX else x
                val sy = if (dragStartY >= 0f) dragStartY else y
                val dist = hypot((x - sx).toDouble(), (y - sy).toDouble())
                val elapsed = (System.currentTimeMillis() - dragStartMs).coerceIn(40L, 1200L)
                dragStartX = -1f
                dragStartY = -1f

                val path = Path()
                path.moveTo(sx, sy)
                val duration = if (dist > 24.0) {
                    path.lineTo(x, y)
                    elapsed.coerceIn(120L, 450L)
                } else {
                    elapsed.coerceIn(50L, 600L)
                }
                dispatchSimpleGesture(path, duration)
            }
            "wheel" -> {
                val cx = dm.widthPixels * 0.5f
                val cy = dm.heightPixels * 0.5f
                val dyPx = (if (deltaY > 0) -280f else 280f)
                val path = Path().apply {
                    moveTo(cx, cy)
                    lineTo(cx, (cy + dyPx).coerceIn(50f, dm.heightPixels - 50f))
                }
                dispatchSimpleGesture(path, 220L)
            }
        }
    }

    fun handleKeyEvent(action: String, code: String, key: String) {
        when (action) {
            "shortcut" -> when (code) {
                "esc" -> performGlobalAction(GLOBAL_ACTION_BACK)
                "win", "win_d" -> performGlobalAction(GLOBAL_ACTION_HOME)
                "alt_tab", "ctrl_shift_esc" -> performGlobalAction(GLOBAL_ACTION_RECENTS)
                "lock" -> if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    performGlobalAction(GLOBAL_ACTION_LOCK_SCREEN)
                }
            }
            "down" -> when (code) {
                "Escape" -> performGlobalAction(GLOBAL_ACTION_BACK)
                "MetaLeft", "MetaRight" -> performGlobalAction(GLOBAL_ACTION_HOME)
                "Backspace" -> deleteLastCharInFocusedInput()
                "Enter", "NumpadEnter" -> appendTextToFocusedInput("\n")
                else -> if (key.length == 1) appendTextToFocusedInput(key)
            }
            "text" -> if (key.isNotEmpty()) appendTextToFocusedInput(key)
        }
    }

    private fun dispatchSimpleGesture(path: Path, durationMs: Long) {
        val stroke = GestureDescription.StrokeDescription(path, 0L, durationMs)
        val gesture = GestureDescription.Builder().addStroke(stroke).build()
        dispatchGesture(gesture, null, null)
    }

    private fun appendTextToFocusedInput(addition: String) {
        val root = rootInActiveWindow ?: return
        val focused = root.findFocus(AccessibilityNodeInfo.FOCUS_INPUT) ?: return
        val current = focused.text?.toString() ?: ""
        val args = Bundle().apply {
            putCharSequence(
                AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE,
                current + addition
            )
        }
        focused.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, args)
    }

    private fun deleteLastCharInFocusedInput() {
        val root = rootInActiveWindow ?: return
        val focused = root.findFocus(AccessibilityNodeInfo.FOCUS_INPUT) ?: return
        val current = focused.text?.toString() ?: return
        if (current.isEmpty()) return
        val args = Bundle().apply {
            putCharSequence(
                AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE,
                current.dropLast(1)
            )
        }
        focused.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, args)
    }
}
