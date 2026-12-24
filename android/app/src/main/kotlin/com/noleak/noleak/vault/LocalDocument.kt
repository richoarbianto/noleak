package com.noleak.noleak.vault

import android.Manifest
import android.content.ContentResolver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.os.storage.StorageManager
import android.provider.DocumentsContract
import java.io.IOException

private const val AUTHORITY = "com.android.externalstorage.documents"
private const val PROVIDER = "com.android.externalstorage"

enum class LocalPicker {
    FILE, FOLDER, EXPORT;

    // Pick a folder for exports. ACTION_CREATE_DOCUMENT could send the filename
    // and create an empty remote file before NoLeak could check the result.
    fun intent(context: Context): Intent {
        val intent = if (this == FILE) {
            Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                addCategory(Intent.CATEGORY_OPENABLE)
                type = "*/*"
            }
        } else {
            Intent(Intent.ACTION_OPEN_DOCUMENT_TREE)
        }
        intent.putExtra(Intent.EXTRA_LOCAL_ONLY, true)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            intent.putExtra(
                DocumentsContract.EXTRA_INITIAL_URI,
                DocumentsContract.buildDocumentUri(AUTHORITY, "primary:")
            )
        }
        val pm = context.packageManager
        val picker = intent.resolveActivity(pm) ?: throw SecurityException()
        check(pm.checkPermission(Manifest.permission.MANAGE_DOCUMENTS, picker.packageName) ==
            PackageManager.PERMISSION_GRANTED)
        return intent.setComponent(picker)
    }
}

/** Only verified local URIs may reach metadata, streaming, or export code. */
class LocalDocument private constructor(val uri: Uri, val id: String) {
    companion object {
        fun fromGrant(context: Context, uri: Uri, picker: LocalPicker): LocalDocument? {
            val document = select(context, uri, picker) ?: return null
            val mode = if (picker == LocalPicker.EXPORT) Intent.FLAG_GRANT_WRITE_URI_PERMISSION
                else Intent.FLAG_GRANT_READ_URI_PERMISSION
            val granted = context.checkUriPermission(uri, android.os.Process.myPid(), android.os.Process.myUid(), mode)
            return document.takeIf { granted == PackageManager.PERMISSION_GRANTED }
        }

        // The picker hint alone also permits cached cloud files. Resolve the
        // provider via PackageManager before making any ContentResolver calls.
        fun select(context: Context, uri: Uri, picker: LocalPicker): LocalDocument? {
            return try {
                if (uri.scheme != ContentResolver.SCHEME_CONTENT || uri.encodedAuthority != AUTHORITY) return null
                val id = if (picker == LocalPicker.FILE) {
                    DocumentsContract.getDocumentId(uri).also {
                        if (uri != DocumentsContract.buildDocumentUri(AUTHORITY, it)) return null
                    }
                } else {
                    DocumentsContract.getTreeDocumentId(uri).also {
                        if (uri != DocumentsContract.buildTreeDocumentUri(AUTHORITY, it)) return null
                    }
                }
                val volumeId = id.substringBefore(':')
                val path = id.substringAfter(':', "")
                if (volumeId.isEmpty() || ':' !in id) return null
                if (path.isEmpty() && picker == LocalPicker.FILE) return null
                if (path.isNotEmpty() && !path.split('/').all(::validName)) return null

                val pm = context.packageManager
                val provider = pm.resolveContentProvider(AUTHORITY, 0) ?: return null
                if (provider.packageName != PROVIDER ||
                    pm.checkSignatures("android", PROVIDER) != PackageManager.SIGNATURE_MATCH ||
                    pm.checkPermission(Manifest.permission.INTERNET, PROVIDER) != PackageManager.PERMISSION_DENIED
                ) return null

                val storage = context.getSystemService(StorageManager::class.java) ?: return null
                val mounted = storage.storageVolumes.any { volume ->
                    val matches = if (volume.isPrimary) volumeId == "primary" else volume.uuid == volumeId
                    matches && (volume.state == Environment.MEDIA_MOUNTED ||
                        (picker != LocalPicker.EXPORT && volume.state == Environment.MEDIA_MOUNTED_READ_ONLY))
                }
                if (mounted) LocalDocument(uri, id) else null
            } catch (_: RuntimeException) {
                // Malformed URI, invisible package, or unavailable storage service.
                null
            }
        }

        private fun validName(name: String) = name.isNotEmpty() && name != "." && name != ".." &&
            '/' !in name && '\\' !in name && '\u0000' !in name
    }

    // Accept only direct children of the directory being enumerated. Every
    // directory queued for recursion must have passed this same check.
    fun child(childId: String): LocalDocument {
        val prefix = if (id.substringAfter(':').isEmpty()) id else "$id/"
        require(childId.startsWith(prefix) && validName(childId.substring(prefix.length)))
        return LocalDocument(DocumentsContract.buildDocumentUriUsingTree(uri, childId), childId)
    }

    fun createFile(resolver: ContentResolver, mime: String, name: String): LocalDocument {
        require(validName(name))
        val parent = DocumentsContract.buildDocumentUriUsingTree(uri, id)
        val created = DocumentsContract.createDocument(resolver, parent, mime, name)
            ?: throw IOException("Could not create local file")
        val document = child(DocumentsContract.getDocumentId(created))
        require(created == document.uri)
        return document
    }
}
