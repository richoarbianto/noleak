package com.noleak.noleak.vault

import android.app.KeyguardManager
import android.content.Context
import androidx.test.platform.app.InstrumentationRegistry
import com.noleak.noleak.security.PasswordRateLimiter
import com.noleak.noleak.security.SecureKeyManager
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import java.io.File
import java.util.UUID
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test

class VaultStorageTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val engine = VaultEngine.getInstance(context)
    private val dir = File(context.cacheDir, UUID.randomUUID().toString())
    private val active = File(dir, "${UUID.randomUUID()}.dat")
    private val backup = File(dir, "${UUID.randomUUID()}.dat")
    private val first = "initial test password#1".toByteArray()
    private val second = "replacement test password#2".toByteArray()

    @Before fun create() {
        assertTrue(dir.mkdir())
        engine.initialize().getOrThrow()
        engine.createAtPath(active.path, first).getOrThrow()
    }

    @After fun cleanup() {
        engine.close()
        for (file in listOf(active, backup)) VaultCheckpoint(context, file.path).delete()
        context.getSharedPreferences("vault_cleanup", android.content.Context.MODE_PRIVATE)
            .edit().remove(active.name).remove(backup.name).commit()
        dir.deleteRecursively()
    }

    @Test fun authenticationGateSpansSuspensionAndPreservesBackoff() = runBlocking {
        val limiter = PasswordRateLimiter.getInstance(context)
        val oldId = UUID.randomUUID().toString()
        val filename = active.name
        val started = CompletableDeferred<Unit>()
        val resume = CompletableDeferred<Unit>()
        try {
            val firstAttempt = async {
                limiter.tryAttempt {
                    started.complete(Unit)
                    resume.await()
                    assertEquals(4, limiter.recordFailure(oldId))
                }
            }
            started.await()
            val overlapping = limiter.tryAttempt { fail("Unexpected concurrent check") }
            resume.complete(Unit)
            assertFalse(overlapping)
            assertTrue(firstAttempt.await())
            assertTrue(limiter.tryAttempt {
                assertTrue(limiter.carryOver(filename, oldId))
                assertEquals(1, limiter.getFailedAttempts(filename))
                assertEquals(0, limiter.getFailedAttempts(oldId))
                assertTrue(limiter.getBackoffMs(filename) > 0)
            })
            val cancelled = async {
                limiter.tryAttempt {
                    started.await()
                    kotlinx.coroutines.awaitCancellation()
                }
            }
            kotlinx.coroutines.yield()
            cancelled.cancel()
            cancelled.join()
            assertTrue(limiter.tryAttempt {})
        } finally {
            resume.complete(Unit)
            limiter.recordSuccess(filename)
            limiter.recordSuccess(oldId)
        }
    }

    @Test fun recommendationsRespectTimeMemoryAndExistingCosts() {
        val low = 64 * 1024 * 1024
        val high = 4 * low
        val auto = KdfProfile(low, 3)
        val slow = KdfPlan.recommend(auto, low, 1800)
        assertNull(slow.stronger)
        assertEquals((4..12).map { KdfProfile(low, it) }, slow.choices(low))
        assertEquals(29, slow.choices(high).size)
        for (passes in 3..12) {
            val current = KdfProfile(high, passes)
            assertEquals(((passes + 1)..12).map { current.copy(passes = it) },
                KdfPlan(current).choices(high))
            val lower = current.copy(bytes = low)
            assertTrue(KdfPlan(lower).choices(high).all {
                it.passes in passes..12 && it.bytes >= low && it != lower
            })
        }
        val fast = KdfPlan.recommend(auto, high, 100)
        assertEquals(KdfProfile(high, 4), fast.choices(high).first())
        assertEquals(KdfProfile(low, 4), KdfPlan.recommend(auto, low, 750).stronger)
        assertNull(KdfPlan.recommend(auto, low, 751).stronger)
        assertNull(KdfPlan.recommend(auto, low, 0).stronger)
        assertEquals(KdfProfile(high, 4), KdfPlan.recommend(auto, high, 150).stronger)
        assertEquals(KdfProfile(high, 3), KdfPlan.recommend(auto, high, 250).stronger)
        assertNull(KdfPlan.recommend(KdfProfile(high, 3), low, 10).stronger)
        assertNull(KdfPlan.recommend(KdfProfile(low, 12), high, 10).stronger)
        assertNull(KdfPlan.recommend(KdfProfile(high, 4), high, 1).stronger)
    }

    @Test fun selectedCreationAndUpgradeKeepPasswordAndInvalidateOldSession() {
        val plan = engine.creationPlan()
        assertEquals(3, plan.baseline.passes)
        val target = plan.baseline.copy(passes = 12)
        engine.createAtPath(backup.path, first, target).getOrThrow()
        engine.openAtPath(backup.path, first).getOrThrow()
        assertEquals(12L, engine.getKdfInfo()["opslimit"])
        engine.close()
        engine.openAtPath(active.path, first).getOrThrow()
        val stale = checkNotNull(engine.unlockSession(active.path))
        engine.close()
        engine.openAtPath(active.path, first).getOrThrow()
        val live = checkNotNull(engine.unlockSession(active.path))
        assertTrue(target in engine.manualChoices(live).second)
        val original = active.readBytes()
        assertTrue(engine.upgradeKdf(stale, first, target).isFailure)
        assertTrue(engine.upgradeKdf(live, second, target).isFailure)
        assertArrayEquals(original, active.readBytes())
        engine.upgradeKdf(live, first, target).getOrThrow()
        assertNotEquals(live, engine.unlockSession(active.path))
        assertTrue(engine.upgradeKdf(live, first, target).isFailure)
        engine.close()
        engine.openAtPath(active.path, first).getOrThrow()
        assertEquals(12L, engine.getKdfInfo()["opslimit"])
        val reopened = checkNotNull(engine.unlockSession(active.path))
        assertTrue(engine.upgradeKdf(reopened, first, plan.baseline).isFailure)
        engine.changePassword(first, second).getOrThrow()
        engine.close()
        engine.openAtPath(active.path, second).getOrThrow()
        assertEquals(12L, engine.getKdfInfo()["opslimit"])
    }

    @Test fun batchCleanupResumesAfterLockAndReportsVerifiedBytes() {
        engine.openAtPath(active.path, first).getOrThrow()
        fun current() = checkNotNull(engine.unlockSession(active.path))
        val progress = mutableListOf<Pair<Long, Long>>()
        fun cleanup(manual: Boolean = false) = engine.compact(current(), 25, manual) { done, total ->
            progress.add(done to total)
        }
        assertEquals("idle", cleanup().getOrThrow())
        val data = ByteArray(512 * 1024) { it.toByte() }
        val keep = engine.importFile(data, 1, "keep", "text/plain").getOrThrow()
        val small = engine.importFile(byteArrayOf(2), 1, "small", "text/plain").getOrThrow()
        val tiny = engine.importFile(byteArrayOf(3), 1, "tiny", "text/plain").getOrThrow()
        assertTrue(engine.deleteSelection(current(), small + tiny).getOrThrow())
        assertEquals("below", cleanup().getOrThrow())
        assertTrue(progress.isEmpty())
        val before = active.length()
        val stale = current()
        engine.interruptCopies()
        assertTrue(cleanup(manual = true).isFailure)
        assertEquals(before, active.length())
        assertFalse(progress.any { it.first == it.second })
        engine.close()
        engine.openAtPath(active.path, first).getOrThrow()
        assertTrue(engine.compact(stale, 25, true) { _, _ -> fail() }.isFailure)
        progress.clear()
        assertEquals("cleaned", cleanup().getOrThrow())
        assertTrue(active.length() < before)
        assertEquals(0L, progress.first().first)
        assertEquals(active.length() to active.length(), progress.last())
        assertTrue(progress.zipWithNext().all { (a, b) -> a.first < b.first && a.second == b.second })
        assertEquals("idle", cleanup().getOrThrow())
        assertTrue(engine.deleteFile(ByteArray(32)).isFailure)
        engine.streamingInit().getOrThrow()
        val pending = engine.streamingStart(
            "pending", ByteArray(32), "part.bin", "application/octet-stream",
            VaultEngine.FILE_TYPE_TXT, 4096L
        ).getOrThrow()
        assertTrue(cleanup(manual = true).isFailure)
        engine.streamingAbort(pending.importId).getOrThrow()
        assertEquals("idle", cleanup().getOrThrow())
        assertArrayEquals(data, engine.readFile(keep).getOrThrow())
        assertTrue(engine.deleteSelection(current(), keep).getOrThrow())
        assertEquals("cleaned", cleanup().getOrThrow())
        assertEquals("idle", cleanup().getOrThrow())
    }

    @Test fun newPassphrasesCheckedAtBothBoundaries() {
        val original = active.readBytes()
        engine.openAtPath(active.path, first).getOrThrow()
        assertTrue(VaultEngine.newPassphraseRating("🔐oR4!dGzBqW9".toByteArray()) >= 2)
        for (pattern in listOf(
            "Alhamdulillah1!", "Sayangkamu123!", "Ganteng_banget1",
            "IndonesiaMerdeka45!", "RahasiaNegara99!", "B1sm1llah_Sukses!",
            "NoLeak123456!", "aaaaaaaaaaa1!", "🔐".repeat(12) + "1!", "Qwerty123456!"
        )) {
            val bytes = pattern.toByteArray()
            assertEquals(1, VaultEngine.newPassphraseRating(bytes))
            assertTrue(engine.changePassword(first, bytes).isFailure)
        }
        for (input in listOf("missingdigit!", "missingsymbol1", "🔐🔐🔐1!", "a".repeat(1023) + "1!")) {
            val bytes = input.toByteArray()
            assertEquals(0, VaultEngine.newPassphraseRating(bytes))
            assertTrue(engine.changePassword(first, bytes).isFailure)
        }
        assertEquals(0, VaultEngine.newPassphraseRating(ByteArray(15) { 0xff.toByte() }))
        assertArrayEquals(original, active.readBytes())
    }

    @Test fun localCheckpointRejectsRollbackAndKeepsImportsIndependent() {
        val baseline = active.readBytes()
        assertFalse(engine.inspectVaultKdfInfo(active.path).getOrThrow()["verified"] as Boolean)
        assertTrue(engine.beginVaultExport(active.path).isFailure)
        assertTrue(engine.openAtPath(active.path, second).isFailure)
        engine.openAtPath(active.path, first).getOrThrow()
        assertArrayEquals(baseline, active.readBytes())
        val content = "storage test".toByteArray()
        val id = engine.importFile(content, 1, "note.txt", "text/plain").getOrThrow()
        val removed = engine.importFile(ByteArray(65536), 1, "removed", "text/plain").getOrThrow()
        engine.deleteFile(removed).getOrThrow()
        val token = engine.beginVaultExport(active.path).getOrThrow()
        val latest = active.readBytes()
        assertTrue(engine.beginVaultExport(backup.path).isFailure)
        engine.cleanSnapshot(active.path, token, backup)
        assertTrue(backup.length() < active.length())
        assertArrayEquals(latest, active.readBytes())
        engine.close()
        active.writeBytes(baseline)
        val failure = engine.openAtPath(active.path, first).exceptionOrNull() as VaultException
        assertEquals(VaultEngine.VAULT_ERR_STATE_MISMATCH, failure.errorCode)
        assertArrayEquals(baseline, active.readBytes())
        active.writeBytes(latest)
        engine.openAtPath(active.path, first).getOrThrow()
        assertFalse(engine.isVaultExportCurrent(active.path, token))
        assertArrayEquals(content, engine.readFile(id).getOrThrow())
        engine.close()
        engine.openAtPath(backup.path, first).getOrThrow()
        assertEquals(1, engine.getEntryCount())
        assertArrayEquals(content, engine.readFile(id).getOrThrow())
        assertArrayEquals(latest, active.readBytes())
    }

    @Test fun failedImportLeavesEveryActiveFileAlone() {
        val registry = VaultRegistry.getInstance(context)
        val before = registry.listVaults().map { it.id }
        val original = active.readBytes()
        assertNull(registry.addImportedVault(active.path))
        assertNull(registry.addImportedVault(registry.createImportTempFile().path))
        assertEquals(before, registry.listVaults().map { it.id })
        assertArrayEquals(original, active.readBytes())
        val staged = registry.createImportTempFile()
        var id: String? = null
        try {
            active.copyTo(staged)
            val added = checkNotNull(registry.addImportedVault(staged.absolutePath))
            id = added.id
            val restored = checkNotNull(registry.getVaultPath(added.id))
            assertNotEquals(active.path, restored)
            assertNull(registry.getVaultPath("./" + added.filename))
            assertNull(registry.getVaultPath(restored))
            if (added.id != added.filename) assertNull(registry.getVaultPath(added.filename))
            assertFalse(registry.deleteVault("./" + added.filename))
            assertEquals(before.size + 1, registry.listVaults().size)
            engine.openAtPath(restored, first).getOrThrow()
            engine.close()
            assertArrayEquals(original, active.readBytes())
        } finally {
            if (id != null) assertTrue(registry.deleteVault(id))
            staged.delete()
        }
    }

    @Test fun forceDeleteTierAndCorruptVaultCleanupWorkEndToEnd() {
        val keyManager = SecureKeyManager(context)
        val keyguard = context.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
        val expected = when {
            keyManager.isBiometricAvailable() -> SecureKeyManager.ForceDeleteAuthMethod.BIOMETRIC_STRONG
            keyguard.isDeviceSecure -> SecureKeyManager.ForceDeleteAuthMethod.DEVICE_CREDENTIAL
            else -> SecureKeyManager.ForceDeleteAuthMethod.NONE
        }
        assertEquals(expected, keyManager.forceDeleteAuthMethod())

        // Corrupt / unopenable vaults must still be removable with full local cleanup.
        val registry = VaultRegistry.getInstance(context)
        val staged = registry.createImportTempFile()
        staged.writeBytes("corrupted-unopenable-vault-bytes".toByteArray())
        val added = checkNotNull(registry.addImportedVault(staged.absolutePath))
        val vaultPath = checkNotNull(registry.getVaultPath(added.id))
        val vaultFile = File(vaultPath)
        val tmpFile = File("$vaultPath.tmp").apply { writeBytes(byteArrayOf(1, 2, 3)) }
        val cleanupPrefs = context.getSharedPreferences("vault_cleanup", Context.MODE_PRIVATE)
        assertTrue(cleanupPrefs.edit().putBoolean(vaultFile.name, true).commit())
        assertTrue(engine.openAtPath(vaultPath, first).isFailure)
        assertTrue(registry.deleteVault(added.id))
        assertFalse(vaultFile.exists())
        assertFalse(tmpFile.exists())
        assertFalse(cleanupPrefs.contains(vaultFile.name))
        assertNull(registry.getVaultPath(added.id))
    }

    @Test fun passwordChangeKeepsStreamedContentInPlace() {
        engine.openAtPath(active.path, first).getOrThrow()
        engine.streamingInit().getOrThrow()
        val data = ByteArray(8192) { (it % 113).toByte() }
        val start = engine.streamingStart("test", ByteArray(32), "stream", "application/octet-stream",
            VaultEngine.FILE_TYPE_TXT, data.size.toLong()).getOrThrow()
        engine.streamingWriteChunk(start.importId, data.copyOf(), 0).getOrThrow()
        val id = engine.streamingFinish(start.importId).getOrThrow()
        val before = active.readBytes()
        engine.changePassword(first, second).getOrThrow()
        val after = active.readBytes()
        val header = 28 + 2 * 244
        assertArrayEquals(before.copyOfRange(header, before.size), after.copyOfRange(header, before.size))
        assertEquals(4096, after.size - before.size)
        engine.close()
        val failure = engine.openAtPath(active.path, first).exceptionOrNull() as VaultException
        assertTrue(failure.isAuthError())
        assertArrayEquals(after, active.readBytes())
        engine.openAtPath(active.path, second).getOrThrow()
        assertArrayEquals(data, engine.readChunk(id, 0).getOrThrow())
        assertArrayEquals(after, active.readBytes())
    }
}
