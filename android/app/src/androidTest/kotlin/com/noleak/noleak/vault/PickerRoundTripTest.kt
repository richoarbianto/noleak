package com.noleak.noleak.vault

import android.content.Intent
import android.net.Uri
import android.provider.DocumentsContract
import androidx.test.platform.app.InstrumentationRegistry
import com.noleak.noleak.MainActivity
import com.noleak.noleak.VaultPlugin
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.TimeUnit
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test

class PickerRoundTripTest {
    @Test fun temporaryTestFolder() {
        assumeTrue(InstrumentationRegistry.getArguments().getString("roundTrip") == "true")
        val runner = InstrumentationRegistry.getInstrumentation()
        val context = runner.targetContext
        val intent = Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        val host = runner.startActivitySync(intent)
        val answers = ArrayBlockingQueue<String>(1)
        val callback = object : MethodChannel.Result {
            override fun success(result: Any?) { answers.add((result as? Map<*, *>)?.get("uri")?.toString() ?: "cancel") }
            override fun error(code: String, message: String?, details: Any?) { answers.add(code) }
            override fun notImplemented() { answers.add("notImplemented") }
        }
        try {
            runner.runOnMainSync {
                requireNotNull(VaultPlugin.getInstance()).onMethodCall(MethodCall("pickFolder", null), callback)
            }
            val reply = requireNotNull(answers.poll(150, TimeUnit.SECONDS))
            val root = requireNotNull(LocalDocument.fromGrant(host, Uri.parse(reply), LocalPicker.EXPORT)) { reply }
            assertEquals("primary:NoLeakTest", root.id)
            val resolver = host.contentResolver
            val file = root.createFile(resolver, "application/octet-stream", "vault_export.dat")
            val marker = "offline test".toByteArray()
            try {
                resolver.openOutputStream(file.uri)!!.use { it.write(marker) }
                assertArrayEquals(marker, SafFileHandler(context).readFileBytes(file))
                runner.runOnMainSync {
                    requireNotNull(VaultPlugin.getInstance()).onMethodCall(MethodCall("pickFile", null), callback)
                }
                val selected = requireNotNull(answers.poll(150, TimeUnit.SECONDS))
                val input = requireNotNull(LocalDocument.fromGrant(host, Uri.parse(selected), LocalPicker.FILE)) { selected }
                assertArrayEquals(marker, SafFileHandler(context).readFileBytes(input))
            } finally {
                DocumentsContract.deleteDocument(resolver, file.uri)
            }
        } finally {
            runner.runOnMainSync { host.finish() }
        }
    }
}
