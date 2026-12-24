package com.noleak.noleak.vault

import android.app.Dialog
import android.graphics.drawable.GradientDrawable
import android.view.View
import android.view.Window
import android.content.Context
import android.os.Build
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
        val dialog = Dialog(host, android.R.style.Theme_Material_Dialog_NoActionBar)
        dialog.requestWindowFeature(Window.FEATURE_NO_TITLE)
        val content = KdfChoiceView(dialog.context, plan, options, path == null)
        dialog.setContentView(content)
        val density = host.resources.displayMetrics.density
        dialog.window?.setBackgroundDrawable(GradientDrawable().apply {
            setColor(0xff121414.toInt())
            setStroke(density.toInt().coerceAtLeast(1), 0xff343939.toInt())
            cornerRadius = 22 * density
        })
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
                    val width = minOf(420, host.resources.configuration.screenWidthDp - 32)
                    dialog.window?.setLayout((width * density).toInt(), WindowManager.LayoutParams.WRAP_CONTENT)
                    content.findViewById<View>(android.R.id.button1).setOnClickListener {
                        finish(content.selection)
                    }
                    content.findViewById<View>(android.R.id.button2).setOnClickListener {
                        finish(plan.baseline)
                    }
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
