package com.noleak.noleak.vault

import android.app.AlertDialog
import android.content.Context
import android.os.Build
import android.view.MotionEvent
import android.view.WindowManager
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleOwner
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withTimeoutOrNull
import java.io.File
import kotlin.coroutines.resume

/** A remembered decline only suppresses a suggestion. It never authorizes a write. */
class KdfPrompt(context: Context) {
    private val declined = context.getSharedPreferences("noleak_kdf_choices", Context.MODE_PRIVATE)

    fun rememberDecline(path: String, profile: KdfProfile) {
        val key = File(path).name
        val previous = declined.getStringSet(key, emptySet()).orEmpty()
        if (profile.description !in previous) {
            declined.edit().putStringSet(key, previous + profile.description).apply()
        }
    }

    suspend fun choose(host: FragmentActivity, plan: KdfPlan, path: String? = null): KdfProfile? {
        val target = plan.stronger ?: return plan.baseline
        if (path != null && target.description in
            declined.getStringSet(File(path).name, emptySet()).orEmpty()) {
            return plan.baseline
        }
        if (!inForeground(host)) return null
        val creating = path == null
        val title = if (creating) "Choose unlock protection" else "Upgrade unlock protection?"
        val message = (if (creating) "Automatic" else "Current") + " · " + plan.baseline.description +
            "\nStronger · " + target.description +
            "\n\nStronger Argon2id settings make password guesses more expensive. Unlocking may take longer." +
            (if (target.bytes > plan.baseline.bytes) " Devices with less memory may not open new backups." else "") +
            (if (creating) "" else "\n\nYour password stays the same. Older backups are unchanged.") +
            "\n\nYou cannot lower these settings later."
        val dialog = AlertDialog.Builder(host, android.R.style.Theme_Material_Dialog_Alert)
            .setTitle(title)
            .setMessage(message)
            .setPositiveButton(if (creating) "Use stronger" else "Upgrade", null)
            .setNegativeButton(if (creating) "Use automatic" else "Keep current", null)
            .create()
        dialog.window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) dialog.window?.setHideOverlayWindows(true)
        val observer = object : DefaultLifecycleObserver {
            override fun onStop(owner: LifecycleOwner) = dialog.dismiss()
        }
        host.lifecycle.addObserver(observer)
        return try {
            withTimeoutOrNull(45_000L) {
                suspendCancellableCoroutine<KdfProfile?> { continuation ->
                    fun finish(answer: KdfProfile?) {
                        if (continuation.isActive) continuation.resume(answer)
                    }
                    dialog.setOnDismissListener { finish(null) }
                    dialog.show()
                    dialog.getButton(AlertDialog.BUTTON_POSITIVE).apply {
                        filterTouchesWhenObscured = true
                        setOnTouchListener { _, event ->
                            Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q &&
                                event.flags and MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED != 0
                        }
                        setOnClickListener { finish(target) }
                    }
                    dialog.getButton(AlertDialog.BUTTON_NEGATIVE).setOnClickListener { finish(plan.baseline) }
                }
            }?.takeIf { inForeground(host) }
        } finally {
            host.lifecycle.removeObserver(observer)
            dialog.dismiss()
        }
    }

    companion object {
        fun forget(context: Context, file: File) {
            context.getSharedPreferences("noleak_kdf_choices", Context.MODE_PRIVATE)
                .edit().remove(file.name).apply()
        }

        fun inForeground(host: FragmentActivity) = !host.isFinishing && !host.isDestroyed &&
            host.lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)
    }
}
