/**
 * NoLeak Vault Engine - JNI Bridge
 * 
 * Exposes vault functions to Kotlin/Java
 */

#include "vault_engine.h"
#include <jni.h>
#include <string.h>
#include <stdlib.h>
#include <android/log.h>

#define LOG_TAG "VaultJNI"

// SECURITY: Disable logging in release builds
#ifdef NDEBUG
    #define LOGI(...) ((void)0)
    #define LOGE(...) ((void)0)
#else
    #define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
    #define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)
#endif
#define UNUSED(x) (void)(x)

// JNI package name
#define JNI_PACKAGE "com/noleak/noleak/vault"

// Helper: Convert Java byte array to C array
static uint8_t* jbytearray_to_uint8(JNIEnv* env, jbyteArray array, size_t* len_out) {
    if (!array) {
        *len_out = 0;
        return NULL;
    }
    
    jsize len = (*env)->GetArrayLength(env, array);
    uint8_t* buf = malloc(len);
    if (!buf) {
        *len_out = 0;
        return NULL;
    }
    
    (*env)->GetByteArrayRegion(env, array, 0, len, (jbyte*)buf);
    *len_out = len;
    return buf;
}

// Helper: Zeroize Java byte array contents
static void jbytearray_zeroize(JNIEnv* env, jbyteArray array) {
    if (!array) return;
    jsize len = (*env)->GetArrayLength(env, array);
    if (len <= 0) return;
    jbyte* data = (*env)->GetByteArrayElements(env, array, NULL);
    if (!data) return;
    memset(data, 0, len);
    (*env)->ReleaseByteArrayElements(env, array, data, 0);
}

// Helper: Convert C array to Java byte array
static jbyteArray uint8_to_jbytearray(JNIEnv* env, const uint8_t* data, size_t len) {
    if (!data || len == 0) {
        return NULL;
    }
    
    jbyteArray array = (*env)->NewByteArray(env, len);
    if (!array) {
        return NULL;
    }
    
    (*env)->SetByteArrayRegion(env, array, 0, len, (const jbyte*)data);
    return array;
}

// Helper: Convert Java string to C string
static char* jstring_to_cstring(JNIEnv* env, jstring str) {
    if (!str) {
        return NULL;
    }
    
    const char* utf = (*env)->GetStringUTFChars(env, str, NULL);
    if (!utf) {
        return NULL;
    }
    
    char* result = strdup(utf);
    (*env)->ReleaseStringUTFChars(env, str, utf);
    return result;
}

// ============================================================================
// JNI Functions
// ============================================================================

// The application singleton owns the engine. Commit hooks execute on its
// calling thread, inside the same synchronized operation as the native write.
static JavaVM *vault_vm;
static jobject vault_engine;
static jmethodID checkpoint_method;

int vault_checkpoint(const char *path, const uint8_t digest[VAULT_HASH_LEN],
                     int operation) {
    JNIEnv *env = NULL;
    if (!vault_engine || !checkpoint_method ||
        (*vault_vm)->GetEnv(vault_vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK)
        return VAULT_ERR_STATE_MISMATCH;
    jint result = VAULT_ERR_STATE_MISMATCH;
    jstring file = (*env)->NewStringUTF(env, path);
    jbyteArray hash = file ? uint8_to_jbytearray(env, digest, VAULT_HASH_LEN) : NULL;
    if (file && hash && !(*env)->ExceptionCheck(env))
        result = (*env)->CallIntMethod(env, vault_engine, checkpoint_method, file, hash, operation);
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        result = VAULT_ERR_STATE_MISMATCH;
    }
    if (file) (*env)->DeleteLocalRef(env, file);
    if (hash) (*env)->DeleteLocalRef(env, hash);
    return result;
}

static void native_interrupt_copies(JNIEnv *env, jobject self, jboolean interrupt) {
    UNUSED(env);
    UNUSED(self);
    vault_interrupt_copies(interrupt == JNI_TRUE);
}

// Time one automatic-profile derivation with public inputs before creation.
static jint native_measure_kdf(JNIEnv *env, jobject self) {
    UNUSED(env);
    UNUSED(self);
    size_t memory;
    uint32_t iterations;
    vault_get_kdf_params(&memory, &iterations, NULL);
    const uint8_t sample[] = "NoLeak local timing";
    const uint8_t salt[VAULT_SALT_LEN] = {0};
    uint8_t key[VAULT_KEY_LEN];
    int status = vault_kdf_derive_with_params(sample, sizeof(sample) - 1, salt,
                                              (uint32_t)memory, iterations, key);
    vault_zeroize(key, sizeof(key));
    return status;
}

static jint native_upgrade_kdf(JNIEnv *env, jobject self, jbyteArray passphrase,
                               jint memory, jint iterations) {
    UNUSED(self);
    size_t len;
    uint8_t *pass = jbytearray_to_uint8(env, passphrase, &len);
    if (!pass) return VAULT_ERR_MEMORY;
    jbytearray_zeroize(env, passphrase);
    int result = vault_upgrade_kdf(pass, len, memory, iterations);
    vault_zeroize(pass, len);
    free(pass);
    return result;
}

static jint native_snapshot(JNIEnv *env, jobject self, jstring target) {
    UNUSED(self);
    char *path = jstring_to_cstring(env, target);
    if (!path) return VAULT_ERR_INVALID_PARAM;
    int result = vault_clean_snapshot(path);
    free(path);
    return result;
}

static jboolean native_ready(JNIEnv *env, jobject self) {
    UNUSED(env);
    UNUSED(self);
    return vault_ready() ? JNI_TRUE : JNI_FALSE;
}

static jboolean native_pending(JNIEnv *env, jobject self) {
    UNUSED(env);
    UNUSED(self);
    return g_vault.root_retirement_pending ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jint JNICALL
Java_com_noleak_noleak_vault_VaultEngine_nativeInit(JNIEnv* env, jobject self) {
    if (!vault_engine) {
        if ((*env)->GetJavaVM(env, &vault_vm) != JNI_OK)
            return VAULT_ERR_IO;
        jclass type = (*env)->GetObjectClass(env, self);
        if (!type) return VAULT_ERR_IO;
        checkpoint_method = (*env)->GetMethodID(env, type, "checkpoint", "(Ljava/lang/String;[BI)I");
        if (!checkpoint_method) return VAULT_ERR_IO;
        vault_engine = (*env)->NewGlobalRef(env, self);
        if (!vault_engine) return VAULT_ERR_MEMORY;
    }
    return vault_init();
}

JNIEXPORT void JNICALL
Java_com_noleak_noleak_vault_VaultEngine_nativeSetKdfProfile(
    JNIEnv* env, jclass clazz, jlong totalRamMb, jlong availableRamMb,
    jboolean isLowRamDevice, jboolean is64BitProcess
) {
    UNUSED(env);
    UNUSED(clazz);
    vault_set_kdf_profile_by_ram((size_t)totalRamMb, (size_t)availableRamMb,
                                 isLowRamDevice == JNI_TRUE,
                                 is64BitProcess == JNI_TRUE);
}

JNIEXPORT jlongArray JNICALL
Java_com_noleak_noleak_vault_VaultEngine_nativeGetKdfInfo(JNIEnv* env,
                                                           jclass clazz) {
    UNUSED(clazz);
    size_t memory;
    uint32_t iterations;
    uint32_t parallel;
    if (g_vault.is_open) {
        memory = g_vault.kdf_mem;
        iterations = g_vault.kdf_iter;
        parallel = g_vault.kdf_parallel;
    } else {
        vault_get_kdf_params(&memory, &iterations, &parallel);
    }
    size_t device_memory;
    vault_get_kdf_params(&device_memory, NULL, NULL);
    jlong values[5] = {(jlong)memory, (jlong)iterations, (jlong)parallel,
                       g_vault.is_open ? 1 : 0, (jlong)device_memory};
    jlongArray result = (*env)->NewLongArray(env, 5);
    if (result) (*env)->SetLongArrayRegion(env, result, 0, 5, values);
    return result;
}

JNIEXPORT jlongArray JNICALL
Java_com_noleak_noleak_vault_VaultEngine_nativeInspectKdfInfo(
    JNIEnv* env, jclass clazz, jstring path) {
    UNUSED(clazz);
    char* c_path = jstring_to_cstring(env, path);
    if (!c_path) return NULL;

    uint32_t memory;
    uint32_t iterations;
    uint32_t parallelism;
    int retirement_pending;
    int status = vault_inspect_kdf_params(c_path, &memory, &iterations,
                                          &parallelism, &retirement_pending);
    free(c_path);
    if (status != VAULT_OK) return NULL;

    size_t device_memory;
    uint32_t device_iterations;
    uint32_t device_parallelism;
    vault_get_kdf_params(&device_memory, &device_iterations,
                         &device_parallelism);

    jlong values[7] = {(jlong)memory, (jlong)iterations, (jlong)parallelism,
                       (jlong)device_memory, (jlong)device_iterations,
                       (jlong)device_parallelism, (jlong)retirement_pending};
    jlongArray result = (*env)->NewLongArray(env, 7);
    if (result) (*env)->SetLongArrayRegion(env, result, 0, 7, values);
    return result;
}

JNIEXPORT jint JNICALL
Java_com_noleak_noleak_vault_VaultEngine_newPassphraseRating(
    JNIEnv* env, jclass clazz, jbyteArray passphrase) {
    UNUSED(clazz);
    if (!passphrase || (*env)->GetArrayLength(env, passphrase) > 1024)
        return 0;
    size_t len;
    uint8_t* pass = jbytearray_to_uint8(env, passphrase, &len);
    if (!pass) return 0;
    int rating = vault_new_passphrase_rating(pass, len);
    vault_zeroize(pass, len);
    free(pass);
    return rating;
}

JNIEXPORT jint JNICALL
Java_com_noleak_noleak_vault_VaultEngine_nativeCreate(
    JNIEnv* env, jclass clazz,
    jstring path,
    jbyteArray passphrase, jint memory, jint iterations
) {
    UNUSED(clazz);
    char* c_path = jstring_to_cstring(env, path);
    if (!c_path) {
        return VAULT_ERR_INVALID_PARAM;
    }
    
    size_t pass_len;
    uint8_t* pass = jbytearray_to_uint8(env, passphrase, &pass_len);
    if (!pass) {
        free(c_path);
        return VAULT_ERR_INVALID_PARAM;
    }
    jbytearray_zeroize(env, passphrase);
    
    int result = vault_create_profile(c_path, pass, pass_len, memory, iterations);
    
    vault_zeroize(pass, pass_len);
    free(pass);
    free(c_path);
    
    return result;
}

JNIEXPORT jint JNICALL
Java_com_noleak_noleak_vault_VaultEngine_nativeOpen(
    JNIEnv* env, jclass clazz,
    jstring path,
    jbyteArray passphrase
) {
    UNUSED(clazz);
    char* c_path = jstring_to_cstring(env, path);
    if (!c_path) {
        return VAULT_ERR_INVALID_PARAM;
    }
    
    size_t pass_len;
    uint8_t* pass = jbytearray_to_uint8(env, passphrase, &pass_len);
    if (!pass) {
        free(c_path);
        return VAULT_ERR_INVALID_PARAM;
    }
    jbytearray_zeroize(env, passphrase);
    
    int result = vault_open(c_path, pass, pass_len);
    
    vault_zeroize(pass, pass_len);
    free(pass);
    free(c_path);
    
    return result;
}

JNIEXPORT jint JNICALL
Java_com_noleak_noleak_vault_VaultEngine_nativeVerifyPassword(
    JNIEnv* env, jclass clazz, jbyteArray passphrase
) {
    UNUSED(clazz);
    size_t pass_len;
    uint8_t* pass = jbytearray_to_uint8(env, passphrase, &pass_len);
    if (!pass) return VAULT_ERR_INVALID_PARAM;
    jbytearray_zeroize(env, passphrase);
    int result = vault_verify_password(pass, pass_len);
    vault_zeroize(pass, pass_len);
    free(pass);
    return result;
}

JNIEXPORT void JNICALL
Java_com_noleak_noleak_vault_VaultEngine_nativeClose(JNIEnv* env, jclass clazz) {
    UNUSED(env);
    UNUSED(clazz);
    vault_close();
}

JNIEXPORT jboolean JNICALL
Java_com_noleak_noleak_vault_VaultEngine_nativeIsOpen(JNIEnv* env, jclass clazz) {
    UNUSED(env);
    UNUSED(clazz);
    return vault_is_open() ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jbyteArray JNICALL
Java_com_noleak_noleak_vault_VaultEngine_nativeImportFile(
    JNIEnv* env, jclass clazz,
    jbyteArray data,
    jint type,
    jstring name,
    jstring mime
) {
    UNUSED(clazz);
    LOGI("nativeImportFile: starting, type=%d", type);
    
    size_t data_len;
    uint8_t* c_data = jbytearray_to_uint8(env, data, &data_len);
    if (!c_data) {
        LOGE("nativeImportFile: failed to convert data array");
        return NULL;
    }
    LOGI("nativeImportFile: data_len=%zu", data_len);
    
    char* c_name = jstring_to_cstring(env, name);
    char* c_mime = jstring_to_cstring(env, mime);
    LOGI("nativeImportFile: name=%s, mime=%s", c_name ? c_name : "null", c_mime ? c_mime : "null");
    
    uint8_t file_id[VAULT_ID_LEN];
    int result = vault_import_file(c_data, data_len, type, c_name, c_mime, file_id);
    LOGI("nativeImportFile: vault_import_file returned %d", result);
    
    // SECURITY: Zeroize plaintext data before freeing to prevent memory forensics
    vault_zeroize(c_data, data_len);
    free(c_data);
    free(c_name);
    if (c_mime) free(c_mime);
    
    if (result != VAULT_OK) {
        LOGE("nativeImportFile: import failed with error %d", result);
        return NULL;
    }
    
    LOGI("nativeImportFile: success");
    return uint8_to_jbytearray(env, file_id, VAULT_ID_LEN);
}

JNIEXPORT jbyteArray JNICALL
Java_com_noleak_noleak_vault_VaultEngine_nativeReadFile(
    JNIEnv* env, jclass clazz,
    jbyteArray fileId
) {
    UNUSED(clazz);
    size_t id_len;
    uint8_t* c_id = jbytearray_to_uint8(env, fileId, &id_len);
    if (!c_id || id_len != VAULT_ID_LEN) {
        if (c_id) free(c_id);
        return NULL;
    }
    
    uint8_t* data = NULL;
    size_t data_len = 0;
    int result = vault_read_file(c_id, &data, &data_len);
    
    free(c_id);
    
    if (result != VAULT_OK || !data) {
        return NULL;
    }
    
    jbyteArray array = uint8_to_jbytearray(env, data, data_len);
    
    vault_zeroize(data, data_len);
    vault_free(data);
    
    return array;
}

JNIEXPORT jbyteArray JNICALL
Java_com_noleak_noleak_vault_VaultEngine_nativeReadChunk(
    JNIEnv* env, jclass clazz,
    jbyteArray fileId,
    jint chunkIndex
) {
    UNUSED(clazz);
    size_t id_len;
    uint8_t* c_id = jbytearray_to_uint8(env, fileId, &id_len);
    if (!c_id || id_len != VAULT_ID_LEN) {
        if (c_id) free(c_id);
        return NULL;
    }
    
    uint8_t* data = NULL;
    size_t data_len = 0;
    int result = vault_read_chunk(c_id, chunkIndex, &data, &data_len);
    
    free(c_id);
    
    if (result != VAULT_OK || !data) {
        return NULL;
    }
    
    jbyteArray array = uint8_to_jbytearray(env, data, data_len);
    
    vault_zeroize(data, data_len);
    vault_free(data);
    
    return array;
}

JNIEXPORT jint JNICALL
Java_com_noleak_noleak_vault_VaultEngine_nativeDeleteFile(
    JNIEnv* env, jclass clazz,
    jbyteArray fileId
) {
    UNUSED(clazz);
    size_t id_len;
    uint8_t* c_id = jbytearray_to_uint8(env, fileId, &id_len);
    if (!c_id || !id_len || id_len % VAULT_ID_LEN) {
        free(c_id);
        return VAULT_ERR_INVALID_PARAM;
    }
    int result = vault_delete_files(c_id, id_len / VAULT_ID_LEN);
    free(c_id);
    
    return result;
}

JNIEXPORT jint JNICALL
Java_com_noleak_noleak_vault_VaultEngine_nativeRenameFile(
    JNIEnv* env, jclass clazz,
    jbyteArray fileId,
    jstring newName
) {
    UNUSED(clazz);
    size_t id_len;
    uint8_t* c_id = jbytearray_to_uint8(env, fileId, &id_len);
    if (!c_id || id_len != VAULT_ID_LEN) {
        if (c_id) free(c_id);
        return VAULT_ERR_INVALID_PARAM;
    }

    char* c_name = jstring_to_cstring(env, newName);
    if (!c_name) {
        free(c_id);
        return VAULT_ERR_INVALID_PARAM;
    }

    int result = vault_rename_file(c_id, c_name);
    vault_zeroize(c_name, strlen(c_name));
    free(c_name);
    free(c_id);

    return result;
}

// The callback is synchronous on the same IO thread and never outlives JNI.
typedef struct {
    JNIEnv *env;
    jobject engine;
    jmethodID method;
    int last_percent;
} compact_callback;

static void compact_progress(void *data, uint64_t done, uint64_t total) {
    compact_callback *cb = data;
    if (total == 0) return;
    int percent;
    if (done >= total) {
        percent = 100;
    } else {
        percent = (int)((double)done / (double)total * 100.0);
        if (percent >= 100) percent = 99;
    }
    if (percent == cb->last_percent) return;
    cb->last_percent = percent;
    JNIEnv *env = cb->env;
    (*env)->CallVoidMethod(env, cb->engine, cb->method, (jlong)done, (jlong)total);
    // A UI reporting error must not invalidate a successful commit.
    if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
}

JNIEXPORT jint JNICALL
Java_com_noleak_noleak_vault_VaultEngine_nativeCompact(JNIEnv* env, jobject self,
                                                        jint threshold) {
    if (threshold < 0 || threshold > 100) return VAULT_ERR_INVALID_PARAM;
    jclass type = (*env)->GetObjectClass(env, self);
    if (!type) return VAULT_ERR_IO;
    jmethodID method = (*env)->GetMethodID(env, type, "onCompactProgress", "(JJ)V");
    (*env)->DeleteLocalRef(env, type);
    if (!method) {
        if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
        return VAULT_ERR_IO;
    }
    compact_callback cb = {env, self, method, -1};
    return vault_compact_at((unsigned)threshold, compact_progress, &cb);
}

JNIEXPORT jint JNICALL
Java_com_noleak_noleak_vault_VaultEngine_nativeGetEntryCount(JNIEnv* env, jclass clazz) {
    UNUSED(env);
    UNUSED(clazz);
    vault_entry_t* entries;
    uint32_t count;
    
    if (vault_list_files(&entries, &count) != VAULT_OK) {
        return 0;
    }
    
    return count;
}

JNIEXPORT jobjectArray JNICALL
Java_com_noleak_noleak_vault_VaultEngine_nativeListFiles(JNIEnv* env, jclass clazz) {
    UNUSED(clazz);
    vault_entry_t* entries;
    uint32_t count;
    
    if (vault_list_files(&entries, &count) != VAULT_OK) {
        return NULL;
    }
    
    // Find VaultFileEntry class
    jclass entryClass = (*env)->FindClass(env, "com/noleak/noleak/vault/VaultFileEntry");
    if (!entryClass) {
        LOGE("Failed to find VaultFileEntry class");
        return NULL;
    }
    
    // Get constructor
    jmethodID constructor = (*env)->GetMethodID(env, entryClass, "<init>", 
        "([BLjava/lang/String;IJJLjava/lang/String;I)V");
    if (!constructor) {
        LOGE("Failed to find VaultFileEntry constructor");
        return NULL;
    }
    
    // Create array
    jobjectArray result = (*env)->NewObjectArray(env, count, entryClass, NULL);
    if (!result) {
        return NULL;
    }
    
    // Populate array
    for (uint32_t i = 0; i < count; i++) {
        vault_entry_t* entry = &entries[i];
        
        jbyteArray fileId = uint8_to_jbytearray(env, entry->file_id, VAULT_ID_LEN);
        jstring name = (*env)->NewStringUTF(env, entry->name ? entry->name : "");
        jstring mime = entry->mime ? (*env)->NewStringUTF(env, entry->mime) : NULL;
        
        jobject entryObj = (*env)->NewObject(env, entryClass, constructor,
            fileId,
            name,
            (jint)entry->type,
            (jlong)entry->size,
            (jlong)entry->created_at,
            mime,
            (jint)entry->chunk_count
        );
        
        (*env)->SetObjectArrayElement(env, result, i, entryObj);
        
        // Clean up local refs
        (*env)->DeleteLocalRef(env, fileId);
        (*env)->DeleteLocalRef(env, name);
        if (mime) (*env)->DeleteLocalRef(env, mime);
        (*env)->DeleteLocalRef(env, entryObj);
    }
    
    return result;
}

JNIEXPORT jint JNICALL
Java_com_noleak_noleak_vault_VaultEngine_nativeChangePassword(
    JNIEnv* env, jclass clazz,
    jbyteArray oldPassphrase,
    jbyteArray newPassphrase
) {
    UNUSED(clazz);
    
    size_t old_pass_len, new_pass_len;
    uint8_t* old_pass = jbytearray_to_uint8(env, oldPassphrase, &old_pass_len);
    uint8_t* new_pass = jbytearray_to_uint8(env, newPassphrase, &new_pass_len);
    
    if (!old_pass || !new_pass) {
        jbytearray_zeroize(env, oldPassphrase);
        jbytearray_zeroize(env, newPassphrase);
        if (old_pass) {
            vault_zeroize(old_pass, old_pass_len);
            free(old_pass);
        }
        if (new_pass) {
            vault_zeroize(new_pass, new_pass_len);
            free(new_pass);
        }
        return VAULT_ERR_INVALID_PARAM;
    }

    jbytearray_zeroize(env, oldPassphrase);
    jbytearray_zeroize(env, newPassphrase);
    
    int result = vault_change_password(old_pass, old_pass_len, new_pass, new_pass_len);
    
    vault_zeroize(old_pass, old_pass_len);
    vault_zeroize(new_pass, new_pass_len);
    free(old_pass);
    free(new_pass);
    
    return result;
}

// Secure wipe file before deletion
JNIEXPORT jboolean JNICALL
Java_com_noleak_noleak_vault_VaultEngine_nativeSecureWipeFile(
    JNIEnv* env, jclass clazz, jstring path
) {
    UNUSED(clazz);
    
    if (!path) {
        return JNI_FALSE;
    }
    
    const char* c_path = (*env)->GetStringUTFChars(env, path, NULL);
    if (!c_path) {
        return JNI_FALSE;
    }
    
    int result = vault_secure_wipe_file(c_path);
    
    (*env)->ReleaseStringUTFChars(env, path, c_path);
    
    return result == VAULT_OK ? JNI_TRUE : JNI_FALSE;
}

// Register native methods
static JNINativeMethod gMethods[] = {
    {"nativeInit", "()I", (void*)Java_com_noleak_noleak_vault_VaultEngine_nativeInit},
    {"nativeSetKdfProfile", "(JJZZ)V", (void*)Java_com_noleak_noleak_vault_VaultEngine_nativeSetKdfProfile},
    {"nativeGetKdfInfo", "()[J", (void*)Java_com_noleak_noleak_vault_VaultEngine_nativeGetKdfInfo},
    {"nativeInspectKdfInfo", "(Ljava/lang/String;)[J", (void*)Java_com_noleak_noleak_vault_VaultEngine_nativeInspectKdfInfo},
    {"nativeCreate", "(Ljava/lang/String;[BII)I", (void*)Java_com_noleak_noleak_vault_VaultEngine_nativeCreate},
    {"nativeOpen", "(Ljava/lang/String;[B)I", (void*)Java_com_noleak_noleak_vault_VaultEngine_nativeOpen},
    {"nativeVerifyPassword", "([B)I", (void*)Java_com_noleak_noleak_vault_VaultEngine_nativeVerifyPassword},
    {"nativeClose", "()V", (void*)Java_com_noleak_noleak_vault_VaultEngine_nativeClose},
    {"nativeIsOpen", "()Z", (void*)Java_com_noleak_noleak_vault_VaultEngine_nativeIsOpen},
    {"nativeImportFile", "([BILjava/lang/String;Ljava/lang/String;)[B", (void*)Java_com_noleak_noleak_vault_VaultEngine_nativeImportFile},
    {"nativeReadFile", "([B)[B", (void*)Java_com_noleak_noleak_vault_VaultEngine_nativeReadFile},
    {"nativeReadChunk", "([BI)[B", (void*)Java_com_noleak_noleak_vault_VaultEngine_nativeReadChunk},
    {"nativeDeleteFile", "([B)I", (void*)Java_com_noleak_noleak_vault_VaultEngine_nativeDeleteFile},
    {"nativeRenameFile", "([BLjava/lang/String;)I", (void*)Java_com_noleak_noleak_vault_VaultEngine_nativeRenameFile},
    {"nativeInterruptCopies", "(Z)V", (void*)native_interrupt_copies},
    {"nativeMeasureKdf", "()I", (void*)native_measure_kdf},
    {"nativeUpgradeKdf", "([BII)I", (void*)native_upgrade_kdf},
    {"nativeSnapshot", "(Ljava/lang/String;)I", (void*)native_snapshot},
    {"nativeReady", "()Z", (void*)native_ready},
    {"nativePending", "()Z", (void*)native_pending},
    {"nativeCompact", "(I)I", (void*)Java_com_noleak_noleak_vault_VaultEngine_nativeCompact},
    {"nativeGetEntryCount", "()I", (void*)Java_com_noleak_noleak_vault_VaultEngine_nativeGetEntryCount},
    {"nativeListFiles", "()[Lcom/noleak/noleak/vault/VaultFileEntry;", (void*)Java_com_noleak_noleak_vault_VaultEngine_nativeListFiles},
    {"nativeChangePassword", "([B[B)I", (void*)Java_com_noleak_noleak_vault_VaultEngine_nativeChangePassword},
    {"nativeSecureWipeFile", "(Ljava/lang/String;)Z", (void*)Java_com_noleak_noleak_vault_VaultEngine_nativeSecureWipeFile},
};

// Register streaming natives (defined in vault_streaming_jni.c)
extern int register_streaming_natives(JNIEnv* env);

JNIEXPORT jint JNI_OnLoad(JavaVM* vm, void* reserved) {
    UNUSED(reserved);
    JNIEnv* env;
    if ((*vm)->GetEnv(vm, (void**)&env, JNI_VERSION_1_6) != JNI_OK) {
        return JNI_ERR;
    }
    
    jclass clazz = (*env)->FindClass(env, "com/noleak/noleak/vault/VaultEngine");
    if (!clazz) {
        LOGE("Failed to find VaultEngine class");
        return JNI_ERR;
    }
    
    if ((*env)->RegisterNatives(env, clazz, gMethods, sizeof(gMethods) / sizeof(gMethods[0])) < 0) {
        LOGE("Failed to register native methods");
        return JNI_ERR;
    }
    
    // Register streaming methods
    if (register_streaming_natives(env) < 0) {
        LOGE("Failed to register streaming native methods");
        return JNI_ERR;
    }
    
    LOGI("JNI loaded successfully");
    return JNI_VERSION_1_6;
}
