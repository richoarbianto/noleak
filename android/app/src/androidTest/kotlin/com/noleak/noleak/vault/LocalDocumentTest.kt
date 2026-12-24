package com.noleak.noleak.vault

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.provider.DocumentsContract
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.*
import org.junit.Test

class LocalDocumentTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val provider = "com.android.externalstorage.documents"
    private val file = DocumentsContract.buildDocumentUri(provider, "primary:Documents/test.txt")
    private val tree = DocumentsContract.buildTreeDocumentUri(provider, "primary:Documents")

    @Test fun pickersAreLocalAndNeverSendExportMetadata() {
        for (kind in LocalPicker.values()) {
            val intent = kind.intent(context)
            assertEquals(if (kind == LocalPicker.FILE) Intent.ACTION_OPEN_DOCUMENT
                else Intent.ACTION_OPEN_DOCUMENT_TREE, intent.action)
            assertTrue(intent.getBooleanExtra(Intent.EXTRA_LOCAL_ONLY, false))
            assertFalse(intent.hasExtra(Intent.EXTRA_TITLE))
            assertNotNull(intent.component)
        }
    }

    @Test fun platformStorageIsAcceptedOnlyForTheExpectedOperation() {
        assertNotNull(LocalDocument.select(context, file, LocalPicker.FILE))
        assertNull(LocalDocument.select(context, tree, LocalPicker.FILE))
        for (kind in listOf(LocalPicker.FOLDER, LocalPicker.EXPORT)) {
            assertNotNull(LocalDocument.select(context, tree, kind))
            assertNull(LocalDocument.select(context, file, kind))
        }
    }

    @Test fun cloudUnknownAndMalformedLocationsAreRejected() {
        val fake = listOf(
            "com.google.android.apps.docs.storage", "com.android.providers.downloads.documents",
            "com.android.providers.media.documents", "unknown", "$provider.example", "10@$provider"
        )
        for (kind in LocalPicker.values()) {
            val valid = if (kind == LocalPicker.FILE) file else tree
            val invalid = fake.map { valid.buildUpon().encodedAuthority(it).build() } + listOf(
                Uri.parse("file:///sdcard/Documents/test.txt"),
                Uri.parse("https://$provider/document/primary%3Atest"),
                Uri.parse("content://$provider/document"),
                valid.buildUpon().appendQueryParameter("remote", "true").build(),
                valid.buildUpon().fragment("unexpected").build(),
                valid.buildUpon().appendPath("extra").build(),
                DocumentsContract.buildDocumentUriUsingTree(tree, "primary:Documents/test.txt")
            )
            for (uri in invalid) assertNull(uri.toString(), LocalDocument.select(context, uri, kind))
            for (id in listOf("unmounted:test", "home:test", "primary:/a", "primary:a/../b", "primary:a//b", "bad")) {
                assertNull(LocalDocument.select(context, DocumentsContract.buildDocumentUri(provider, id), kind))
                assertNull(LocalDocument.select(context, DocumentsContract.buildTreeDocumentUri(provider, id), kind))
            }
        }
    }

    @Test fun missingGrantsAreRejectedEvenForLocalDocuments() {
        assertNull(LocalDocument.fromGrant(context, file, LocalPicker.FILE))
        assertNull(LocalDocument.fromGrant(context, tree, LocalPicker.FOLDER))
        assertNull(LocalDocument.fromGrant(context, tree, LocalPicker.EXPORT))
    }

    @Test fun recursiveImportStaysWithinEachParent() {
        val folder = requireNotNull(LocalDocument.select(context, tree, LocalPicker.FOLDER))
        val parent = "primary:Documents"
        val child = folder.child("$parent/photos")
        assertEquals("$parent/photos", DocumentsContract.getDocumentId(child.uri))
        for (id in listOf("primary:Documents2/x", "$parent/../x", "$parent/.", "other:Documents/x", "$parent/x/y")) {
            assertTrue(runCatching { folder.child(id) }.isFailure)
        }
    }

    @Test fun nativeEngineLoadsWithoutNetworkPermission() {
        assertEquals(PackageManager.PERMISSION_DENIED, context.checkSelfPermission(Manifest.permission.INTERNET))
        System.loadLibrary("vault_engine")
    }
}
