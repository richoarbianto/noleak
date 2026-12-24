package com.noleak.noleak.vault

import android.app.AlertDialog
import android.widget.ArrayAdapter
import android.widget.Spinner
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

    suspend fun choose(host: FragmentActivity, plan: KdfPlan, path: String? = null,
                       manual: List<KdfProfile>? = null): KdfProfile? {
        val options = manual ?: listOfNotNull(plan.stronger)
        val target = options.firstOrNull() ?: return plan.baseline
        if (manual == null && path != null && target.description in
            declined.getStringSet(File(path).name, emptySet()).orEmpty()) {
            return plan.baseline
        }
        if (!inForeground(host)) return null
        val creating = path == null
        val builder = AlertDialog.Builder(host, android.R.style.Theme_Material_Dialog_Alert)
        val picker = if (options.size > 1) Spinner(builder.context, Spinner.MODE_DROPDOWN).apply {
            adapter = ArrayAdapter(builder.context, android.R.layout.simple_spinner_item,
                options.map { it.description + if (it == plan.stronger) " (recommended)" else "" }
            ).also { it.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item) }
            filterTouchesWhenObscured = true
            builder.setView(this)
        } else null
        val message = (if (creating) "Automatic" else "Current") + " · " + plan.baseline.description +
            (if (picker != null) "" else "\n" +
                (if (target == plan.stronger) "Recommended" else "Manual") + " · " + target.description) +
            "\n\nMore passes slow password guessing and can make unlocking much slower." +
            (if (options.any { it.bytes > plan.baseline.bytes }) " Lower-memory devices may not open new backups." else "") +
            (if (creating) "" else "\n\nYour password and older backups stay unchanged.") +
            "\n\nYou cannot lower these settings later." +
            (if (picker != null) "\n\nTap below to choose up to 12 passes." else "")
        val dialog = builder.setTitle(if (creating) "Choose Argon2id KDF" else "Upgrade Argon2id KDF?")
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
                        setOnClickListener { finish(options.getOrNull(picker?.selectedItemPosition ?: 0)) }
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
