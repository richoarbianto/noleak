package com.noleak.noleak.vault

import android.content.Intent
import android.view.inspector.WindowInspector
import android.widget.Button
import android.view.ViewGroup
import androidx.core.view.descendants
import androidx.test.filters.SdkSuppress
import androidx.test.platform.app.InstrumentationRegistry
import com.noleak.noleak.MainActivity
import java.io.File
import java.util.UUID
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.junit.Assert.*
import org.junit.Test

class KdfPromptTest {
    // WindowInspector is public from API 29. Only the dialog uses this test host.
    @Test @SdkSuppress(minSdkVersion = 29)
    fun approvalDeclineAndBackgroundDismissal() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val context = instrumentation.targetContext
        val intent = Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        val host = instrumentation.startActivitySync(intent) as MainActivity
        val prompt = KdfPrompt(context)
        val file = File(context.cacheDir, "${UUID.randomUUID()}.dat")
        val auto = KdfProfile(64 * 1024 * 1024, 3)
        val higher = auto.copy(passes = 4)
        val plan = KdfPlan(auto, higher)
        try {
            instrumentation.waitForIdleSync()
            runBlocking {
                withTimeout(10_000L) {
                    suspend fun select(
                        path: String?, buttonId: Int, manual: Boolean = false
                    ): KdfProfile? {
                        val answer = async(Dispatchers.Main) {
                            if (manual) {
                                val slow = KdfPlan.recommend(auto, auto.bytes, 1800)
                                prompt.choose(host, slow, path, slow.choices(auto.bytes))
                            } else prompt.choose(host, plan, path)
                        }
                        withContext(Dispatchers.Main) {
                            val button = WindowInspector.getGlobalWindowViews()
                                .mapNotNull { it.findViewById<Button>(buttonId) }.single()
                            if (manual) {
                                val passes = (button.rootView as ViewGroup).descendants
                                    .filterIsInstance<Button>()
                                    .filter { it.text.toString().toIntOrNull() != null }.toList()
                                assertEquals((4..12).map { it.toString() }, passes.map { it.text.toString() })
                                assertTrue(passes.last().performClick())
                                assertTrue(button.rootView.findViewById<Button>(android.R.id.button1)
                                    .text.contains("12 passes"))
                            }
                            if (buttonId == android.R.id.button1) assertTrue(button.filterTouchesWhenObscured)
                            assertTrue(button.performClick())
                        }
                        return answer.await()
                    }
                    assertEquals(higher, select(null, android.R.id.button1))
                    assertEquals(auto, select(null, android.R.id.button2))
                    assertEquals(higher, select(file.path, android.R.id.button1))
                    assertEquals(auto, select(file.path, android.R.id.button2))
                    prompt.rememberDecline(file.path, higher)
                    withContext(Dispatchers.Main) {
                        assertEquals(auto, prompt.choose(host, plan, file.path))
                    }
                    // Manual selection must work despite slow timing and an earlier decline.
                    val maximum = auto.copy(passes = 12)
                    assertEquals(maximum, select(null, android.R.id.button1, manual = true))
                    assertEquals(maximum, select(file.path, android.R.id.button1, manual = true))
                    assertEquals(auto, select(null, android.R.id.button2, manual = true))
                    val cancelled = async(Dispatchers.Main) { prompt.choose(host, plan) }
                    withContext(Dispatchers.Main) { host.finish() }
                    assertNull(cancelled.await())
                }
            }
        } finally {
            KdfPrompt.forget(context, file)
            instrumentation.runOnMainSync { if (!host.isFinishing) host.finish() }
        }
    }
}
