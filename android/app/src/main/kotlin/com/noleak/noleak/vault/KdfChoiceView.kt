package com.noleak.noleak.vault

import android.content.Context
import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.RippleDrawable
import android.os.Build
import android.view.Gravity
import android.view.MotionEvent
import android.view.View
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import com.noleak.noleak.R
import kotlin.math.roundToInt

/** Render only profiles returned by the native-backed policy. */
internal class KdfChoiceView(
    context: Context,
    private val plan: KdfPlan,
    private val choices: List<KdfProfile>,
    private val creating: Boolean
) : ScrollView(context) {
    private val accent = Color.rgb(0, 255, 156)
    private val secondary = Color.rgb(186, 191, 191)
    private val surface = Color.rgb(31, 33, 33)
    private val edge = Color.rgb(55, 59, 59)
    private fun dp(value: Int) = (value * resources.displayMetrics.density).roundToInt()
    private fun panel(fill: Int, stroke: Int, radius: Int) = GradientDrawable().apply {
        setColor(fill)
        setStroke(dp(1), stroke)
        cornerRadius = dp(radius).toFloat()
    }

    private val body = LinearLayout(context).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(dp(20), dp(20), dp(20), dp(12))
    }

    private fun add(view: View, gap: Int = 0) {
        body.addView(view, LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply {
            topMargin = dp(gap)
        })
    }

    private fun label(value: String, size: Int, color: Int = secondary, bold: Boolean = false) =
        TextView(context).apply {
            text = value
            textSize = size.toFloat()
            setTextColor(color)
            setLineSpacing(0f, 1.12f)
            if (bold) typeface = Typeface.DEFAULT_BOLD
        }

    private fun button(value: String) = Button(context).apply {
        text = value
        isAllCaps = false
        textSize = 14f
        typeface = Typeface.DEFAULT_BOLD
        minWidth = 0
        minimumWidth = 0
        minHeight = dp(48)
        minimumHeight = dp(48)
        setPadding(dp(3), dp(6), dp(3), dp(6))
        stateListAnimator = null
        filterTouchesWhenObscured = true
    }

    private fun Button.style(selected: Boolean) {
        isSelected = selected
        setTextColor(if (selected) accent else Color.WHITE)
        background = RippleDrawable(ColorStateList.valueOf(0x33ffffff),
            panel(if (selected) 0xff09382a.toInt() else surface,
                if (selected) accent else edge, 10), null)
    }

    private val memoryButtons = mutableMapOf<Int, Button>()
    private val passRows = LinearLayout(context).apply { orientation = LinearLayout.VERTICAL }
    private val confirm = button("").apply {
        id = android.R.id.button1
        setTextColor(Color.BLACK)
        background = RippleDrawable(ColorStateList.valueOf(0x33000000),
            panel(accent, accent, 12), null)
    }
    private val detail = label("", 13)
    var selection = choices.first()
        private set

    init {
        addView(body, LayoutParams(MATCH_PARENT, WRAP_CONTENT))
        add(label("ARGON2ID   /   KDF", 12, accent, true).apply {
            gravity = Gravity.CENTER_VERTICAL
            letterSpacing = 0.1f
            setCompoundDrawablesRelativeWithIntrinsicBounds(R.drawable.ic_vault_shield, 0, 0, 0)
            compoundDrawablePadding = dp(9)
        })
        add(label(if (creating) "Unlock protection" else "Upgrade protection", 23, Color.WHITE, true), 10)
        val baseline = if (creating) "Automatic" else "Current"
        add(label("$baseline   ·   ${plan.baseline.description}", 14), 5)

        plan.stronger?.takeIf { it in choices }?.let { recommended ->
            add(button("Recommended   ·   ${recommended.description}").apply {
                style(false)
                setTextColor(accent)
                setOnClickListener { select(recommended) }
            }, 14)
        }

        val memory = choices.map { it.bytes }.distinct().sorted()
        if (memory.size > 1) {
            add(label("Memory", 14, Color.WHITE, true), 16)
            val row = LinearLayout(context)
            memory.forEach { bytes ->
                val option = button("${bytes / (1024 * 1024)} MiB")
                option.setOnClickListener {
                    val available = choices.filter { it.bytes == bytes }
                    select(available.find { it.passes == selection.passes }
                        ?: available.minBy { it.passes })
                }
                memoryButtons[bytes] = option
                row.cell(option)
            }
            add(row, 6)
        }
        if (choices.size > 1) {
            add(label("Iterations", 14, Color.WHITE, true), 16)
            add(passRows, 2)
        }
        add(detail, 13)
        add(label("These settings cannot be lowered later.", 13, 0xffffbb63.toInt(), true), 6)
        add(confirm, 16)
        add(button(if (creating) "Use automatic" else "Keep current settings").apply {
            id = android.R.id.button2
            setTextColor(secondary)
            background = RippleDrawable(ColorStateList.valueOf(0x22ffffff), null,
                panel(Color.WHITE, Color.WHITE, 10))
        }, 3)
        select(selection)
    }

    private fun LinearLayout.cell(view: View) {
        addView(view, LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f).apply {
            if (childCount > 0) marginStart = dp(5)
        })
    }

    private fun select(profile: KdfProfile) {
        selection = profile
        memoryButtons.forEach { (bytes, button) -> button.style(bytes == profile.bytes) }
        passRows.removeAllViews()
        val available = choices.filter { it.bytes == profile.bytes }.sortedBy { it.passes }
        val columns = if (resources.configuration.fontScale > 1.3f) 3 else 5
        available.chunked(columns).forEach { group ->
            val row = LinearLayout(context)
            group.forEach { option ->
                row.cell(button(option.passes.toString()).apply {
                    contentDescription = "${option.passes} passes"
                    style(option == profile)
                    setOnClickListener { select(option) }
                })
            }
            if (available.size > columns) repeat(columns - group.size) { row.cell(View(context)) }
            passRows.addView(row, LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply {
                topMargin = dp(5)
            })
        }
        val moreMemory = profile.bytes > plan.baseline.bytes
        val morePasses = profile.passes > plan.baseline.passes
        val effort = when {
            moreMemory && morePasses -> "Higher memory and more passes slow down guessing and unlocking."
            moreMemory -> "Higher memory slows down guessing and unlocking."
            else -> "More passes slow down guessing and unlocking."
        }
        val warning = if (moreMemory)
            " Devices with less memory may not open new backups." else ""
        detail.text = effort + warning +
            (if (creating) "" else " Your password stays the same.")
        val action = if (creating) "Use" else "Upgrade to"
        confirm.text = "$action ${profile.description}"
    }

    override fun dispatchTouchEvent(event: MotionEvent): Boolean {
        val partial = Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q &&
            event.flags and MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED != 0
        return partial || event.flags and MotionEvent.FLAG_WINDOW_IS_OBSCURED != 0 ||
            super.dispatchTouchEvent(event)
    }
}
