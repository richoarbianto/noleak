/**
 * NoLeak Vault Engine - Container Operations
 *
 * Handles vault file format:
 * - Header (plaintext metadata + wrapped MK)
 * - Encrypted Index
 * - Encrypted Data Section
 */

#include "vault_engine.h"
#include "third_party/zxcvbn/zxcvbn.h"
#include "passphrase_id.h"
#include <android/log.h>
#include <errno.h>
#include <fcntl.h>
#include <sodium.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>

#define LOG_TAG "VaultContainer"

// SECURITY: Disable logging in release builds
#ifdef NDEBUG
#define LOGI(...) ((void)0)
#define LOGE(...) ((void)0)
#else
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)
#endif

// External declarations
extern vault_state_t g_vault;
void vault_random_bytes(uint8_t *buf, size_t len);
void vault_generate_id(uint8_t id_out[VAULT_ID_LEN]);

// Forward declarations
static int read_index(int fd, const uint8_t mk[VAULT_KEY_LEN]);
static uint32_t calculate_crc32(const uint8_t *data, size_t len);
static size_t header_total_size(const void *header);
static int calculate_index_plaintext_size(const vault_entry_t *entries,
                                          uint32_t count, size_t *size_out);
static int serialize_index(const vault_entry_t *entries, uint32_t count,
                           uint8_t **out, size_t *len_out);
static int deserialize_index(const uint8_t *data, size_t len,
                             vault_entry_t **entries_out, uint32_t *count_out);
static void free_entries_array(vault_entry_t *entries, uint32_t count);
static int validate_kdf_params(uint32_t mem_limit, uint32_t iterations,
                               uint32_t parallel);
static void fsync_parent_dir(const char *path);
static int migrate_active_to_log(const char *path);
extern int clone_entries(const vault_entry_t *source, uint32_t count,
                         vault_entry_t **dest_out);

// Header structure (binary layout)
#pragma pack(push, 1)
typedef struct {
  char magic[VAULT_MAGIC_LEN];
  uint32_t version;
  uint8_t vault_id[VAULT_ID_LEN];
  uint8_t kdf_salt[VAULT_SALT_LEN];
  uint32_t kdf_mem;
  uint32_t kdf_iter;
  uint32_t kdf_parallel;
  uint32_t wrapped_mk_len;
  // followed by: wrapped_mk[wrapped_mk_len]
  // followed by: header_crc (uint32_t)
} vault_header_t;
#pragma pack(pop)

#define HEADER_BASE_SIZE sizeof(vault_header_t)
#define WRAPPED_MK_SIZE (VAULT_KEY_LEN + VAULT_TAG_LEN + VAULT_NONCE_LEN)
#define WRAPPED_INDEX_KEY_SIZE WRAPPED_MK_SIZE
#define VAULT_JOURNAL_MAGIC "VAULTJ1"
#define VAULT_JOURNAL_SLOT_COUNT 2
#define VAULT_INDEX_PAD_FLAG 0x80000000u
#define VAULT_INDEX_COUNT_MASK 0x7FFFFFFFu
#define VAULT_MAX_INDEX_BYTES (100u * 1024 * 1024)
#define VAULT_MAX_ENTRIES 1000000u
#define INDEX_CHUNK_BYTES (sizeof(uint64_t) + sizeof(uint32_t) + VAULT_NONCE_LEN)
#define VAULT_CONTAINER_V1 1u
#define VAULT_CONTAINER_LOG 2u
#define VAULT_CONTAINER_LOG_LEGACY 3u
#define VAULT_LOG_MAGIC "VAULTL2"
#define VAULT_LOG_VERSION 2u
#define VAULT_LOG_SLOT_COUNT 2u
#define VAULT_ROOT_TAG_LEN 16u

#pragma pack(push, 1)
typedef struct {
  char magic[VAULT_MAGIC_LEN];
  uint32_t version;
  uint32_t slot_size;
  uint32_t slot_count;
  uint32_t flags;
  uint32_t crc;
} vault_journal_super_t;

typedef struct {
  uint32_t seq;
  uint8_t vault_id[VAULT_ID_LEN];
  uint8_t kdf_salt[VAULT_SALT_LEN];
  uint32_t kdf_mem;
  uint32_t kdf_iter;
  uint32_t kdf_parallel;
  uint32_t wrapped_mk_len;
  uint8_t wrapped_mk[WRAPPED_MK_SIZE];
  uint32_t crc;
} vault_journal_slot_t;

typedef struct {
  char magic[VAULT_MAGIC_LEN];
  uint32_t version;
  uint32_t slot_size;
  uint32_t slot_count;
  uint32_t flags;
  uint32_t crc;
} vault_log_super_t;

typedef struct {
  uint64_t seq;
  uint8_t vault_id[VAULT_ID_LEN];
  uint8_t kdf_salt[VAULT_SALT_LEN];
  uint32_t kdf_mem;
  uint32_t kdf_iter;
  uint32_t kdf_parallel;
  uint32_t wrapped_mk_len;
  uint8_t wrapped_mk[WRAPPED_MK_SIZE];
  uint8_t wrapped_index_key[WRAPPED_INDEX_KEY_SIZE];
  uint64_t index_offset;
  uint64_t index_length;
  uint64_t committed_size;
  uint8_t root_tag[VAULT_ROOT_TAG_LEN];
  uint32_t crc;
} vault_log_slot_t;

// Compatibility layout used by the first VAULTL2 builds. Those builds
// encrypted the index directly with the master key and therefore did not
// store a wrapped per-commit index key in the root slot.
typedef struct {
  uint64_t seq;
  uint8_t vault_id[VAULT_ID_LEN];
  uint8_t kdf_salt[VAULT_SALT_LEN];
  uint32_t kdf_mem;
  uint32_t kdf_iter;
  uint32_t kdf_parallel;
  uint32_t wrapped_mk_len;
  uint8_t wrapped_mk[WRAPPED_MK_SIZE];
  uint64_t index_offset;
  uint64_t index_length;
  uint64_t committed_size;
  uint8_t root_tag[VAULT_ROOT_TAG_LEN];
  uint32_t crc;
} vault_log_legacy_slot_t;

typedef struct {
  char domain[VAULT_MAGIC_LEN];
  uint8_t vault_id[VAULT_ID_LEN];
  uint64_t sequence;
} vault_log_index_aad_t;
#pragma pack(pop)

_Static_assert(sizeof(vault_log_legacy_slot_t) == 172,
               "Unexpected legacy VAULTL2 root size");
_Static_assert(sizeof(vault_log_slot_t) == 244,
               "Unexpected current VAULTL2 root size");

static size_t header_total_size(const void *header_ptr) {
  const vault_header_t *header = (const vault_header_t *)header_ptr;
  if (!header)
    return 0;
  return sizeof(vault_header_t) + header->wrapped_mk_len + sizeof(uint32_t);
}

static size_t journal_total_size(const vault_journal_super_t *super) {
  if (!super)
    return 0;
  return sizeof(vault_journal_super_t) +
         (size_t)super->slot_count * (size_t)super->slot_size;
}

static uint32_t journal_super_crc(const vault_journal_super_t *super) {
  return calculate_crc32((const uint8_t *)super,
                         offsetof(vault_journal_super_t, crc));
}

static uint32_t journal_slot_crc(const vault_journal_slot_t *slot) {
  return calculate_crc32((const uint8_t *)slot,
                         offsetof(vault_journal_slot_t, crc));
}

static int journal_read_super(int fd, vault_journal_super_t *super) {
  if (pread(fd, super, sizeof(*super), 0) != sizeof(*super)) {
    return VAULT_ERR_IO;
  }
  if (memcmp(super->magic, VAULT_JOURNAL_MAGIC, VAULT_MAGIC_LEN) != 0 ||
      super->version != VAULT_VERSION ||
      super->slot_count != VAULT_JOURNAL_SLOT_COUNT ||
      super->slot_size != sizeof(vault_journal_slot_t) ||
      super->crc != journal_super_crc(super)) {
    return VAULT_ERR_CORRUPTED;
  }
  return VAULT_OK;
}

static int journal_read_slot(int fd, const vault_journal_super_t *super,
                             uint32_t slot_index,
                             vault_journal_slot_t *slot) {
  if (!super || !slot || slot_index >= super->slot_count)
    return VAULT_ERR_INVALID_PARAM;

  off_t offset = (off_t)sizeof(vault_journal_super_t) +
                 (off_t)slot_index * (off_t)super->slot_size;
  if (pread(fd, slot, sizeof(*slot), offset) != sizeof(*slot)) {
    return VAULT_ERR_IO;
  }
  if (slot->seq == 0) {
    return VAULT_ERR_NOT_FOUND;
  }
  if (slot->wrapped_mk_len != WRAPPED_MK_SIZE ||
      slot->crc != journal_slot_crc(slot)) {
    return VAULT_ERR_CORRUPTED;
  }
  return VAULT_OK;
}

static int journal_select_slot(int fd, const vault_journal_super_t *super,
                               vault_journal_slot_t *slot_out) {
  int found = 0;
  uint32_t best_seq = 0;
  vault_journal_slot_t best_slot;
  memset(&best_slot, 0, sizeof(best_slot));

  for (uint32_t i = 0; i < super->slot_count; i++) {
    vault_journal_slot_t slot;
    if (journal_read_slot(fd, super, i, &slot) != VAULT_OK) {
      continue;
    }
    if (!found || slot.seq > best_seq) {
      found = 1;
      best_seq = slot.seq;
      best_slot = slot;
    }
  }

  if (!found)
    return VAULT_ERR_CORRUPTED;
  *slot_out = best_slot;
  return VAULT_OK;
}

static int read_all_at(int fd, void *buffer, size_t len, uint64_t offset) {
  uint8_t *cursor = (uint8_t *)buffer;
  while (len > 0) {
    ssize_t n = pread(fd, cursor, len, (off_t)offset);
    if (n < 0 && errno == EINTR)
      continue;
    if (n <= 0)
      return VAULT_ERR_IO;
    cursor += n;
    len -= (size_t)n;
    offset += (uint64_t)n;
  }
  return VAULT_OK;
}

static int io_error(int err) {
  return (err == ENOSPC || err == EDQUOT) ? VAULT_ERR_NO_SPACE : VAULT_ERR_IO;
}

static int write_all(int fd, const void *buffer, size_t len) {
  const uint8_t *cursor = (const uint8_t *)buffer;
  while (len > 0) {
    ssize_t n = write(fd, cursor, len);
    if (n < 0 && errno == EINTR)
      continue;
    if (n <= 0)
      return n < 0 ? io_error(errno) : VAULT_ERR_IO;
    cursor += n;
    len -= (size_t)n;
  }
  return VAULT_OK;
}

static int write_all_at(int fd, const void *buffer, size_t len,
                        uint64_t offset) {
  const uint8_t *cursor = (const uint8_t *)buffer;
  while (len > 0) {
    ssize_t n = pwrite(fd, cursor, len, (off_t)offset);
    if (n < 0 && errno == EINTR)
      continue;
    if (n <= 0)
      return n < 0 ? io_error(errno) : VAULT_ERR_IO;
    cursor += n;
    len -= (size_t)n;
    offset += (uint64_t)n;
  }
  return VAULT_OK;
}

static size_t log_header_size(void) {
  return sizeof(vault_log_super_t) +
         VAULT_LOG_SLOT_COUNT * sizeof(vault_log_slot_t);
}

static size_t log_legacy_header_size(void) {
  return sizeof(vault_log_super_t) +
         VAULT_LOG_SLOT_COUNT * sizeof(vault_log_legacy_slot_t);
}

static uint32_t log_super_crc(const vault_log_super_t *super) {
  return calculate_crc32((const uint8_t *)super,
                         offsetof(vault_log_super_t, crc));
}

static uint32_t log_slot_crc(const vault_log_slot_t *slot) {
  return calculate_crc32((const uint8_t *)slot,
                         offsetof(vault_log_slot_t, crc));
}

static uint32_t
log_legacy_slot_crc(const vault_log_legacy_slot_t *slot) {
  return calculate_crc32((const uint8_t *)slot,
                         offsetof(vault_log_legacy_slot_t, crc));
}

static int log_set_root_tag(vault_log_slot_t *slot,
                            const uint8_t master_key[VAULT_KEY_LEN]) {
  if (crypto_generichash(slot->root_tag, sizeof(slot->root_tag),
                         (const uint8_t *)slot,
                         offsetof(vault_log_slot_t, root_tag), master_key,
                         VAULT_KEY_LEN) != 0) {
    return VAULT_ERR_CRYPTO;
  }
  return VAULT_OK;
}

static int log_root_tag_valid(const vault_log_slot_t *slot,
                              const uint8_t master_key[VAULT_KEY_LEN]) {
  uint8_t expected[VAULT_ROOT_TAG_LEN];
  int result = crypto_generichash(
      expected, sizeof(expected), (const uint8_t *)slot,
      offsetof(vault_log_slot_t, root_tag), master_key, VAULT_KEY_LEN);
  if (result != 0)
    return 0;
  result = sodium_memcmp(expected, slot->root_tag, sizeof(expected)) == 0;
  vault_zeroize(expected, sizeof(expected));
  return result;
}

static int log_legacy_root_tag_valid(
    const vault_log_legacy_slot_t *slot,
    const uint8_t master_key[VAULT_KEY_LEN]) {
  uint8_t expected[VAULT_ROOT_TAG_LEN];
  int result = crypto_generichash(
      expected, sizeof(expected), (const uint8_t *)slot,
      offsetof(vault_log_legacy_slot_t, root_tag), master_key, VAULT_KEY_LEN);
  if (result != 0)
    return 0;
  result = sodium_memcmp(expected, slot->root_tag, sizeof(expected)) == 0;
  vault_zeroize(expected, sizeof(expected));
  return result;
}

static int log_read_super(int fd, vault_log_super_t *super) {
  if (read_all_at(fd, super, sizeof(*super), 0) != VAULT_OK)
    return VAULT_ERR_IO;
  if (memcmp(super->magic, VAULT_LOG_MAGIC, VAULT_MAGIC_LEN) != 0 ||
      super->version != VAULT_LOG_VERSION ||
      super->slot_count != VAULT_LOG_SLOT_COUNT ||
      (super->slot_size != sizeof(vault_log_slot_t) &&
       super->slot_size != sizeof(vault_log_legacy_slot_t)) ||
      super->crc != log_super_crc(super)) {
    return VAULT_ERR_CORRUPTED;
  }
  return VAULT_OK;
}

static int log_read_slot(int fd, const vault_log_super_t *super,
                         uint32_t slot_index, uint64_t file_size,
                         vault_log_slot_t *slot) {
  if (!super || !slot || slot_index >= super->slot_count)
    return VAULT_ERR_INVALID_PARAM;
  if (super->slot_size != sizeof(vault_log_slot_t))
    return VAULT_ERR_CORRUPTED;

  uint64_t slot_offset = sizeof(vault_log_super_t) +
                         (uint64_t)slot_index * super->slot_size;
  if (read_all_at(fd, slot, sizeof(*slot), slot_offset) != VAULT_OK)
    return VAULT_ERR_IO;
  if (slot->seq == 0)
    return VAULT_ERR_NOT_FOUND;
  if (slot->wrapped_mk_len != WRAPPED_MK_SIZE ||
      slot->crc != log_slot_crc(slot) ||
      !validate_kdf_params(slot->kdf_mem, slot->kdf_iter,
                           slot->kdf_parallel) ||
      slot->index_offset < log_header_size() ||
      slot->index_length < VAULT_NONCE_LEN + sizeof(uint64_t) + VAULT_TAG_LEN ||
      slot->index_offset > UINT64_MAX - slot->index_length ||
      slot->committed_size != slot->index_offset + slot->index_length ||
      slot->committed_size > file_size) {
    return VAULT_ERR_CORRUPTED;
  }
  return VAULT_OK;
}

static int log_read_legacy_slot(int fd, const vault_log_super_t *super,
                                uint32_t slot_index, uint64_t file_size,
                                vault_log_legacy_slot_t *slot) {
  if (!super || !slot || slot_index >= super->slot_count)
    return VAULT_ERR_INVALID_PARAM;
  if (super->slot_size != sizeof(vault_log_legacy_slot_t))
    return VAULT_ERR_CORRUPTED;

  uint64_t slot_offset = sizeof(vault_log_super_t) +
                         (uint64_t)slot_index * super->slot_size;
  if (read_all_at(fd, slot, sizeof(*slot), slot_offset) != VAULT_OK)
    return VAULT_ERR_IO;
  if (slot->seq == 0)
    return VAULT_ERR_NOT_FOUND;
  if (slot->wrapped_mk_len != WRAPPED_MK_SIZE ||
      slot->crc != log_legacy_slot_crc(slot) ||
      !validate_kdf_params(slot->kdf_mem, slot->kdf_iter,
                           slot->kdf_parallel) ||
      slot->index_offset < log_legacy_header_size() ||
      slot->index_length < VAULT_NONCE_LEN + sizeof(uint64_t) + VAULT_TAG_LEN ||
      slot->index_offset > UINT64_MAX - slot->index_length ||
      slot->committed_size != slot->index_offset + slot->index_length ||
      slot->committed_size > file_size) {
    return VAULT_ERR_CORRUPTED;
  }
  return VAULT_OK;
}

static int log_inspect_slots(int fd, const vault_log_super_t *super,
                             uint64_t size, vault_log_slot_t *hint,
                             int *pending) {
  vault_log_slot_t slots[2];
  int a = log_read_slot(fd, super, 0, size, &slots[0]) == VAULT_OK;
  int b = log_read_slot(fd, super, 1, size, &slots[1]) == VAULT_OK;
  if (!a && !b)
    return VAULT_ERR_CORRUPTED;
  *hint = slots[a ? 0 : 1];
  *pending = !a || !b || hint->committed_size != size ||
             memcmp(&slots[0], &slots[1], sizeof(*hint)) != 0;
  return VAULT_OK;
}

static int log_select_legacy_slot(int fd, const vault_log_super_t *super,
                                  uint64_t file_size,
                                  vault_log_legacy_slot_t *slot_out,
                                  uint32_t *slot_index_out) {
  int found = 0;
  for (uint32_t i = 0; i < super->slot_count; i++) {
    vault_log_legacy_slot_t candidate;
    if (log_read_legacy_slot(fd, super, i, file_size, &candidate) != VAULT_OK ||
        candidate.committed_size != file_size)
      continue;
    if (found && memcmp(&candidate, slot_out, sizeof(candidate)) != 0)
      return VAULT_ERR_STATE_MISMATCH;
    *slot_out = candidate;
    if (slot_index_out)
      *slot_index_out = i;
    found = 1;
  }
  return found ? VAULT_OK : VAULT_ERR_CORRUPTED;
}

static int validate_kdf_params(uint32_t mem_limit, uint32_t iterations,
                               uint32_t parallel) {
  return vault_kdf_params_valid(mem_limit, iterations, parallel);
}

int vault_inspect_kdf_params(const char *path, uint32_t *mem_out,
                             uint32_t *iter_out, uint32_t *parallel_out,
                             int *retirement_pending_out) {
  if (!path || !mem_out || !iter_out || !parallel_out ||
      !retirement_pending_out)
    return VAULT_ERR_INVALID_PARAM;

  *retirement_pending_out = 0;

  int fd = open(path, O_RDONLY);
  if (fd < 0)
    return VAULT_ERR_IO;

  int result = VAULT_OK;
  uint32_t memory = 0;
  uint32_t iterations = 0;
  uint32_t parallelism = 0;
  uint8_t magic[VAULT_MAGIC_LEN];
  struct stat st;

  if (fstat(fd, &st) != 0 || st.st_size <= 0) {
    result = VAULT_ERR_IO;
    goto cleanup;
  }

  if (pread(fd, magic, sizeof(magic), 0) != sizeof(magic)) {
    result = VAULT_ERR_IO;
    goto cleanup;
  }

  if (memcmp(magic, VAULT_LOG_MAGIC, VAULT_MAGIC_LEN) == 0) {
    vault_log_super_t super;
    result = log_read_super(fd, &super);
    if (result != VAULT_OK)
      goto cleanup;
    if (super.slot_size == sizeof(vault_log_legacy_slot_t)) {
      vault_log_legacy_slot_t slot;
      result = log_select_legacy_slot(fd, &super, (uint64_t)st.st_size, &slot,
                                      NULL);
      if (result != VAULT_OK)
        goto cleanup;
      memory = slot.kdf_mem;
      iterations = slot.kdf_iter;
      parallelism = slot.kdf_parallel;
    } else {
      vault_log_slot_t slot;
      result = log_inspect_slots(fd, &super, (uint64_t)st.st_size, &slot,
                                 retirement_pending_out);
      if (result != VAULT_OK)
        goto cleanup;
      if (g_vault.is_open && g_vault.path &&
          strcmp(g_vault.path, path) == 0 &&
          g_vault.root_retirement_pending) {
        *retirement_pending_out = 1;
      }
      memory = slot.kdf_mem;
      iterations = slot.kdf_iter;
      parallelism = slot.kdf_parallel;
    }
  } else if (memcmp(magic, VAULT_JOURNAL_MAGIC, VAULT_MAGIC_LEN) == 0) {
    vault_journal_super_t super;
    vault_journal_slot_t slot;
    result = journal_read_super(fd, &super);
    if (result != VAULT_OK)
      goto cleanup;
    result = journal_select_slot(fd, &super, &slot);
    if (result != VAULT_OK)
      goto cleanup;
    memory = slot.kdf_mem;
    iterations = slot.kdf_iter;
    parallelism = slot.kdf_parallel;
  } else if (memcmp(magic, VAULT_MAGIC, VAULT_MAGIC_LEN) == 0) {
    vault_header_t header;
    if (pread(fd, &header, sizeof(header), 0) != sizeof(header)) {
      result = VAULT_ERR_IO;
      goto cleanup;
    }
    if (header.version != VAULT_VERSION ||
        header.wrapped_mk_len != WRAPPED_MK_SIZE) {
      result = VAULT_ERR_CORRUPTED;
      goto cleanup;
    }

    uint32_t stored_crc;
    off_t crc_offset = (off_t)sizeof(header) + (off_t)header.wrapped_mk_len;
    if (pread(fd, &stored_crc, sizeof(stored_crc), crc_offset) !=
            sizeof(stored_crc) ||
        stored_crc != calculate_crc32((const uint8_t *)&header,
                                      sizeof(header))) {
      result = VAULT_ERR_CORRUPTED;
      goto cleanup;
    }
    memory = header.kdf_mem;
    iterations = header.kdf_iter;
    parallelism = header.kdf_parallel;
  } else {
    result = VAULT_ERR_CORRUPTED;
    goto cleanup;
  }

  if (!validate_kdf_params(memory, iterations, parallelism)) {
    result = VAULT_ERR_CORRUPTED;
    goto cleanup;
  }

  *mem_out = memory;
  *iter_out = iterations;
  *parallel_out = parallelism;

cleanup:
  close(fd);
  return result;
}

static void fsync_parent_dir(const char *path) {
  if (!path)
    return;
  char *copy = strdup(path);
  if (!copy)
    return;
  char *slash = strrchr(copy, '/');
  if (slash) {
    *slash = '\0';
  } else {
    strcpy(copy, ".");
  }
  int dir_fd = open(copy[0] ? copy : "/", O_RDONLY | O_DIRECTORY);
  if (dir_fd >= 0) {
    fsync(dir_fd);
    close(dir_fd);
  }
  free(copy);
}

static void remove_stale_temp_file(const char *path) {
  if (!path)
    return;
  size_t path_len = strlen(path);
  char *temp_path = malloc(path_len + 5);
  if (!temp_path)
    return;
  snprintf(temp_path, path_len + 5, "%s.tmp", path);
  unlink(temp_path);
  free(temp_path);
}

#define LOG_BUCKET 4096u
#define INDEX_OVERHEAD (VAULT_NONCE_LEN + sizeof(uint64_t) + VAULT_TAG_LEN)

static size_t log_padding(uint64_t bytes) {
  return (LOG_BUCKET - bytes % LOG_BUCKET) % LOG_BUCKET;
}

// Compute plaintext index size (without encryption overhead)
static int calculate_index_plaintext_size(const vault_entry_t *entries,
                                          uint32_t count, size_t *size_out) {
  if (!size_out || count > VAULT_MAX_ENTRIES)
    return VAULT_ERR_INVALID_PARAM;

  size_t total = sizeof(uint32_t); // entry_count

  for (uint32_t i = 0; i < count; i++) {
    const vault_entry_t *entry = &entries[i];
    size_t name_len = entry->name ? strlen(entry->name) : 0;
    size_t mime_len = entry->mime ? strlen(entry->mime) : 0;
    if (!vault_metadata_lengths_valid(name_len, mime_len))
      return VAULT_ERR_INVALID_PARAM;

    total += VAULT_ID_LEN;     // file_id
    total += 1;                // type
    total += sizeof(uint64_t); // created_at
    total += sizeof(uint16_t) + name_len;
    total += sizeof(uint16_t) + mime_len;
    total += sizeof(uint64_t); // size
    total += sizeof(uint16_t) + entry->wrapped_dek_len;

    // FIX: Always write chunk_count first, then either chunk data or
    // offset/length This allows deserialize to read chunk_count and decide
    // which format to use
    total += sizeof(uint32_t); // chunk_count (always present)

    if (entry->chunk_count > 0) {
      // Chunked format: chunk data follows
      if (entry->chunk_count > VAULT_MAX_INDEX_BYTES / INDEX_CHUNK_BYTES)
        return VAULT_ERR_INVALID_PARAM;
      total += entry->chunk_count * INDEX_CHUNK_BYTES;
    } else {
      // Non-chunked format: offset/length follows
      total += sizeof(uint64_t) * 2; // data_offset + data_length
    }
    if (total > VAULT_MAX_INDEX_BYTES)
      return VAULT_ERR_INVALID_PARAM;
  }

  *size_out = total;
  return VAULT_OK;
}

// Serialize entries into plaintext index buffer
static int serialize_index(const vault_entry_t *entries, uint32_t count,
                           uint8_t **out, size_t *len_out) {
  if (!out || !len_out)
    return VAULT_ERR_INVALID_PARAM;

  uint8_t *buffer = NULL;
  size_t offset = 0;

  size_t expected_size;
  int res = calculate_index_plaintext_size(entries, count, &expected_size);
  if (res != VAULT_OK)
    return res;

  size_t padding = log_padding(expected_size + INDEX_OVERHEAD);
  if (padding > VAULT_MAX_INDEX_BYTES - expected_size)
    padding = 0;
  buffer = malloc(expected_size + padding);
  if (!buffer)
    return VAULT_ERR_MEMORY;

  uint32_t count_field = padding ? count | VAULT_INDEX_PAD_FLAG : count;
  memcpy(buffer + offset, &count_field, sizeof(count_field));
  offset += sizeof(uint32_t);

  for (uint32_t i = 0; i < count; i++) {
    const vault_entry_t *entry = &entries[i];
    uint16_t name_len = entry->name ? (uint16_t)strlen(entry->name) : 0;
    uint16_t mime_len = entry->mime ? (uint16_t)strlen(entry->mime) : 0;

    memcpy(buffer + offset, entry->file_id, VAULT_ID_LEN);
    offset += VAULT_ID_LEN;

    buffer[offset++] = entry->type;

    memcpy(buffer + offset, &entry->created_at, sizeof(uint64_t));
    offset += sizeof(uint64_t);

    memcpy(buffer + offset, &name_len, sizeof(uint16_t));
    offset += sizeof(uint16_t);
    if (name_len > 0) {
      memcpy(buffer + offset, entry->name, name_len);
      offset += name_len;
    }

    memcpy(buffer + offset, &mime_len, sizeof(uint16_t));
    offset += sizeof(uint16_t);
    if (mime_len > 0) {
      memcpy(buffer + offset, entry->mime, mime_len);
      offset += mime_len;
    }

    memcpy(buffer + offset, &entry->size, sizeof(uint64_t));
    offset += sizeof(uint64_t);

    memcpy(buffer + offset, &entry->wrapped_dek_len, sizeof(uint16_t));
    offset += sizeof(uint16_t);
    if (entry->wrapped_dek_len > 0) {
      memcpy(buffer + offset, entry->wrapped_dek, entry->wrapped_dek_len);
      offset += entry->wrapped_dek_len;
    }

    // FIX: Always write chunk_count first, then either chunk data or
    // offset/length This allows deserialize to read chunk_count and decide
    // which format to use
    memcpy(buffer + offset, &entry->chunk_count, sizeof(uint32_t));
    offset += sizeof(uint32_t);

    if (entry->chunk_count > 0) {
      // Chunked format: write chunk data
      for (uint32_t c = 0; c < entry->chunk_count; c++) {
        memcpy(buffer + offset, &entry->chunks[c].offset, sizeof(uint64_t));
        offset += sizeof(uint64_t);
        memcpy(buffer + offset, &entry->chunks[c].length, sizeof(uint32_t));
        offset += sizeof(uint32_t);
        memcpy(buffer + offset, entry->chunks[c].nonce, VAULT_NONCE_LEN);
        offset += VAULT_NONCE_LEN;
      }
    } else {
      // Non-chunked format: write offset/length
      memcpy(buffer + offset, &entry->data_offset, sizeof(uint64_t));
      offset += sizeof(uint64_t);
      memcpy(buffer + offset, &entry->data_length, sizeof(uint64_t));
      offset += sizeof(uint64_t);
    }
  }

  if (padding)
    vault_random_bytes(buffer + offset, padding);
  *out = buffer;
  *len_out = offset + padding;
  return VAULT_OK;
}

// Parse plaintext index into vault entries (caller owns returned entries)
static int deserialize_index(const uint8_t *data, size_t len,
                             vault_entry_t **entries_out, uint32_t *count_out) {
  if (!data || !entries_out || !count_out)
    return VAULT_ERR_INVALID_PARAM;
  if (len < sizeof(uint32_t))
    return VAULT_ERR_CORRUPTED;

  size_t offset = 0;
  uint32_t count_field = 0;
  memcpy(&count_field, data + offset, sizeof(uint32_t));
  uint32_t count = count_field & VAULT_INDEX_COUNT_MASK;
  offset += sizeof(uint32_t);

  // Smallest record has empty strings, one wrapped key and two data offsets.
  const size_t min_entry_bytes =
      VAULT_ID_LEN + 1 + 4 * sizeof(uint64_t) + 3 * sizeof(uint16_t) +
      VAULT_NONCE_LEN + VAULT_KEY_LEN + VAULT_TAG_LEN + sizeof(uint32_t);
  if (count > VAULT_MAX_ENTRIES || count > (len - offset) / min_entry_bytes) {
    return VAULT_ERR_CORRUPTED;
  }

  vault_entry_t *entries = count ? calloc(count, sizeof(vault_entry_t)) : NULL;
  if (count && !entries)
    return VAULT_ERR_MEMORY;

  for (uint32_t i = 0; i < count; i++) {
    if (offset + VAULT_ID_LEN + 1 + sizeof(uint64_t) > len) {
      free_entries_array(entries, i);
      return VAULT_ERR_CORRUPTED;
    }

    vault_entry_t *entry = &entries[i];
    memcpy(entry->file_id, data + offset, VAULT_ID_LEN);
    offset += VAULT_ID_LEN;

    entry->type = data[offset++];

    memcpy(&entry->created_at, data + offset, sizeof(uint64_t));
    offset += sizeof(uint64_t);

    if (offset + sizeof(uint16_t) > len) {
      free_entries_array(entries, i + 1);
      return VAULT_ERR_CORRUPTED;
    }
    uint16_t name_len;
    memcpy(&name_len, data + offset, sizeof(uint16_t));
    offset += sizeof(uint16_t);

    if (name_len > 0) {
      if (offset + name_len > len || name_len > VAULT_MAX_NAME_BYTES) {
        free_entries_array(entries, i + 1);
        return VAULT_ERR_CORRUPTED;
      }
      entry->name = calloc(name_len + 1, 1);
      if (!entry->name) {
        free_entries_array(entries, i + 1);
        return VAULT_ERR_MEMORY;
      }
      memcpy(entry->name, data + offset, name_len);
      offset += name_len;
    } else {
      entry->name = strdup("");
    }

    if (offset + sizeof(uint16_t) > len) {
      free_entries_array(entries, i + 1);
      return VAULT_ERR_CORRUPTED;
    }
    uint16_t mime_len;
    memcpy(&mime_len, data + offset, sizeof(uint16_t));
    offset += sizeof(uint16_t);

    if (mime_len > 0) {
      if (offset + mime_len > len || mime_len > VAULT_MAX_MIME_BYTES) {
        free_entries_array(entries, i + 1);
        return VAULT_ERR_CORRUPTED;
      }
      entry->mime = calloc(mime_len + 1, 1);
      if (!entry->mime) {
        free_entries_array(entries, i + 1);
        return VAULT_ERR_MEMORY;
      }
      memcpy(entry->mime, data + offset, mime_len);
      offset += mime_len;
    } else {
      entry->mime = strdup("");
    }

    if (offset + sizeof(uint64_t) > len) {
      free_entries_array(entries, i + 1);
      return VAULT_ERR_CORRUPTED;
    }
    memcpy(&entry->size, data + offset, sizeof(uint64_t));
    offset += sizeof(uint64_t);

    if (offset + sizeof(uint16_t) > len) {
      free_entries_array(entries, i + 1);
      return VAULT_ERR_CORRUPTED;
    }
    memcpy(&entry->wrapped_dek_len, data + offset, sizeof(uint16_t));
    offset += sizeof(uint16_t);

    if (entry->wrapped_dek_len !=
            VAULT_NONCE_LEN + VAULT_KEY_LEN + VAULT_TAG_LEN ||
        offset + entry->wrapped_dek_len > len) {
      free_entries_array(entries, i + 1);
      return VAULT_ERR_CORRUPTED;
    }
    entry->wrapped_dek = malloc(entry->wrapped_dek_len);
    if (!entry->wrapped_dek) {
      free_entries_array(entries, i + 1);
      return VAULT_ERR_MEMORY;
    }
    memcpy(entry->wrapped_dek, data + offset, entry->wrapped_dek_len);
    offset += entry->wrapped_dek_len;

    // FIX: Read chunk_count first (always present in new format)
    // Then decide whether to read chunk data or offset/length based on its
    // value
    if (offset + sizeof(uint32_t) > len) {
      free_entries_array(entries, i + 1);
      return VAULT_ERR_CORRUPTED;
    }
    memcpy(&entry->chunk_count, data + offset, sizeof(uint32_t));
    offset += sizeof(uint32_t);

    if (entry->chunk_count > 0) {
      // Chunked format: read chunk data
      if (entry->chunk_count > (len - offset) / INDEX_CHUNK_BYTES) {
        free_entries_array(entries, i + 1);
        return VAULT_ERR_CORRUPTED;
      }
      entry->chunks = calloc(entry->chunk_count, sizeof(entry->chunks[0]));
      if (!entry->chunks) {
        free_entries_array(entries, i + 1);
        return VAULT_ERR_MEMORY;
      }

      for (uint32_t c = 0; c < entry->chunk_count; c++) {
        memcpy(&entry->chunks[c].offset, data + offset, sizeof(uint64_t));
        offset += sizeof(uint64_t);
        memcpy(&entry->chunks[c].length, data + offset, sizeof(uint32_t));
        offset += sizeof(uint32_t);
        memcpy(entry->chunks[c].nonce, data + offset, VAULT_NONCE_LEN);
        offset += VAULT_NONCE_LEN;
      }
    } else {
      // Non-chunked format: read offset/length
      if (offset + sizeof(uint64_t) * 2 > len) {
        free_entries_array(entries, i + 1);
        return VAULT_ERR_CORRUPTED;
      }
      memcpy(&entry->data_offset, data + offset, sizeof(uint64_t));
      offset += sizeof(uint64_t);
      memcpy(&entry->data_length, data + offset, sizeof(uint64_t));
      offset += sizeof(uint64_t);
    }
  }

  *entries_out = entries;
  *count_out = count;
  return VAULT_OK;
}

static void log_index_aad_init(vault_log_index_aad_t *aad,
                               const uint8_t vault_id[VAULT_ID_LEN],
                               uint64_t sequence) {
  memset(aad, 0, sizeof(*aad));
  memcpy(aad->domain, "IDXLOG2", VAULT_MAGIC_LEN);
  memcpy(aad->vault_id, vault_id, VAULT_ID_LEN);
  aad->sequence = sequence;
}

static void log_index_key_aad_init(vault_log_index_aad_t *aad,
                                   const uint8_t vault_id[VAULT_ID_LEN],
                                   uint64_t sequence) {
  memset(aad, 0, sizeof(*aad));
  memcpy(aad->domain, "IDXKEY2", VAULT_MAGIC_LEN);
  memcpy(aad->vault_id, vault_id, VAULT_ID_LEN);
  aad->sequence = sequence;
}

static int log_wrap_index_key(
    const uint8_t master_key[VAULT_KEY_LEN],
    const uint8_t vault_id[VAULT_ID_LEN], uint64_t sequence,
    const uint8_t index_key[VAULT_KEY_LEN],
    uint8_t wrapped_index_key[WRAPPED_INDEX_KEY_SIZE]) {
  vault_log_index_aad_t aad;
  log_index_key_aad_init(&aad, vault_id, sequence);
  return vault_aead_encrypt(
      master_key, NULL, (const uint8_t *)&aad, sizeof(aad), index_key,
      VAULT_KEY_LEN, wrapped_index_key + VAULT_NONCE_LEN, wrapped_index_key);
}

static int log_unwrap_index_key(
    const uint8_t master_key[VAULT_KEY_LEN],
    const uint8_t vault_id[VAULT_ID_LEN], uint64_t sequence,
    const uint8_t wrapped_index_key[WRAPPED_INDEX_KEY_SIZE],
    uint8_t index_key[VAULT_KEY_LEN]) {
  vault_log_index_aad_t aad;
  log_index_key_aad_init(&aad, vault_id, sequence);
  size_t index_key_len = 0;
  int result = vault_aead_decrypt(
      master_key, wrapped_index_key, (const uint8_t *)&aad, sizeof(aad),
      wrapped_index_key + VAULT_NONCE_LEN, VAULT_KEY_LEN + VAULT_TAG_LEN,
      index_key, VAULT_KEY_LEN, &index_key_len);
  if (result != VAULT_OK || index_key_len != VAULT_KEY_LEN) {
    vault_zeroize(index_key, VAULT_KEY_LEN);
    return result == VAULT_OK ? VAULT_ERR_CORRUPTED : result;
  }
  return VAULT_OK;
}

static int pad_payload(int fd, uint64_t start, uint64_t *end) {
  size_t padding = log_padding(*end - start);
  if (padding == 0)
    return VAULT_OK;
  uint8_t random[LOG_BUCKET];
  vault_random_bytes(random, padding);
  *end += padding;
  return write_all(fd, random, padding);
}

// Keep increasing sequence numbers within each log without publishing the
// exact commit count since creation. Freshness is checked by root digest.
static uint64_t initial_sequence(void) {
  uint64_t sequence;
  vault_random_bytes((uint8_t *)&sequence, sizeof(sequence));
  return (sequence >> 1) + 1;
}

static int build_log_index_record(const vault_entry_t *entries,
                                  uint32_t count,
                                  const uint8_t index_key[VAULT_KEY_LEN],
                                  const uint8_t vault_id[VAULT_ID_LEN],
                                  uint64_t sequence, uint8_t **record_out,
                                  size_t *record_len_out) {
  uint8_t *plaintext = NULL;
  uint8_t *record = NULL;
  size_t plaintext_len = 0;
  int result = serialize_index(entries, count, &plaintext, &plaintext_len);
  if (result != VAULT_OK)
    return result;

  size_t ciphertext_len = plaintext_len + VAULT_TAG_LEN;
  size_t record_len = VAULT_NONCE_LEN + sizeof(uint64_t) + ciphertext_len;
  record = malloc(record_len);
  if (!record) {
    result = VAULT_ERR_MEMORY;
    goto cleanup;
  }

  uint64_t ciphertext_len_u64 = ciphertext_len;
  memcpy(record + VAULT_NONCE_LEN, &ciphertext_len_u64,
         sizeof(ciphertext_len_u64));

  vault_log_index_aad_t aad;
  log_index_aad_init(&aad, vault_id, sequence);
  result = vault_aead_encrypt(
      index_key, NULL, (const uint8_t *)&aad, sizeof(aad), plaintext,
      plaintext_len, record + VAULT_NONCE_LEN + sizeof(uint64_t), record);
  if (result != VAULT_OK)
    goto cleanup;

  *record_out = record;
  *record_len_out = record_len;
  record = NULL;

cleanup:
  if (plaintext) {
    vault_zeroize(plaintext, plaintext_len);
    free(plaintext);
  }
  if (record) {
    vault_zeroize(record, record_len);
    free(record);
  }
  return result;
}

static int read_log_index(int fd, const vault_log_slot_t *slot,
                          const uint8_t index_key[VAULT_KEY_LEN]) {
  if (!slot || slot->index_length > VAULT_MAX_INDEX_BYTES + VAULT_NONCE_LEN +
                                        sizeof(uint64_t) + VAULT_TAG_LEN) {
    return VAULT_ERR_CORRUPTED;
  }

  size_t record_len = (size_t)slot->index_length;
  uint8_t *record = malloc(record_len);
  if (!record)
    return VAULT_ERR_MEMORY;

  int result = read_all_at(fd, record, record_len, slot->index_offset);
  if (result != VAULT_OK)
    goto cleanup;

  uint64_t ciphertext_len = 0;
  memcpy(&ciphertext_len, record + VAULT_NONCE_LEN, sizeof(ciphertext_len));
  if (ciphertext_len < VAULT_TAG_LEN ||
      ciphertext_len !=
          record_len - VAULT_NONCE_LEN - sizeof(uint64_t)) {
    result = VAULT_ERR_CORRUPTED;
    goto cleanup;
  }

  size_t plaintext_len = (size_t)ciphertext_len - VAULT_TAG_LEN;
  uint8_t *plaintext = malloc(plaintext_len);
  if (!plaintext) {
    result = VAULT_ERR_MEMORY;
    goto cleanup;
  }

  vault_log_index_aad_t aad;
  log_index_aad_init(&aad, slot->vault_id, slot->seq);
  size_t actual_len = 0;
  result = vault_aead_decrypt(
      index_key, record, (const uint8_t *)&aad, sizeof(aad),
      record + VAULT_NONCE_LEN + sizeof(uint64_t), (size_t)ciphertext_len,
      plaintext, plaintext_len, &actual_len);
  if (result == VAULT_OK) {
    vault_entry_t *entries = NULL;
    uint32_t count = 0;
    result = deserialize_index(plaintext, actual_len, &entries, &count);
    if (result == VAULT_OK) {
      if (g_vault.entries)
        free_entries_array(g_vault.entries, g_vault.entry_count);
      g_vault.entries = entries;
      g_vault.entry_count = count;
    }
  }

  vault_zeroize(plaintext, plaintext_len);
  free(plaintext);

cleanup:
  vault_zeroize(record, record_len);
  free(record);
  return result;
}

static void log_init_super(vault_log_super_t *super) {
  memset(super, 0, sizeof(*super));
  memcpy(super->magic, VAULT_LOG_MAGIC, VAULT_MAGIC_LEN);
  super->version = VAULT_LOG_VERSION;
  super->slot_size = sizeof(vault_log_slot_t);
  super->slot_count = VAULT_LOG_SLOT_COUNT;
  super->crc = log_super_crc(super);
}

static int log_fill_slot(vault_log_slot_t *slot, uint64_t sequence,
                         const uint8_t vault_id[VAULT_ID_LEN],
                         const uint8_t salt[VAULT_SALT_LEN], uint32_t kdf_mem,
                         uint32_t kdf_iter, uint32_t kdf_parallel,
                         const uint8_t wrapped_mk[WRAPPED_MK_SIZE],
                         const uint8_t wrapped_index_key[WRAPPED_INDEX_KEY_SIZE],
                         uint64_t index_offset, uint64_t index_length,
                         uint64_t committed_size,
                         const uint8_t master_key[VAULT_KEY_LEN]) {
  memset(slot, 0, sizeof(*slot));
  slot->seq = sequence;
  memcpy(slot->vault_id, vault_id, VAULT_ID_LEN);
  memcpy(slot->kdf_salt, salt, VAULT_SALT_LEN);
  slot->kdf_mem = kdf_mem;
  slot->kdf_iter = kdf_iter;
  slot->kdf_parallel = kdf_parallel;
  slot->wrapped_mk_len = WRAPPED_MK_SIZE;
  memcpy(slot->wrapped_mk, wrapped_mk, WRAPPED_MK_SIZE);
  memcpy(slot->wrapped_index_key, wrapped_index_key,
         WRAPPED_INDEX_KEY_SIZE);
  slot->index_offset = index_offset;
  slot->index_length = index_length;
  slot->committed_size = committed_size;
  int result = log_set_root_tag(slot, master_key);
  if (result != VAULT_OK)
    return result;
  slot->crc = log_slot_crc(slot);
  return VAULT_OK;
}

static int log_write_slot(int fd, uint32_t slot_index,
                          const vault_log_slot_t *slot) {
  if (slot_index >= VAULT_LOG_SLOT_COUNT)
    return VAULT_ERR_INVALID_PARAM;
  uint64_t offset = sizeof(vault_log_super_t) +
                    (uint64_t)slot_index * sizeof(vault_log_slot_t);
  return write_all_at(fd, slot, sizeof(*slot), offset);
}

static int log_validate_entry_ranges(const vault_log_slot_t *slot,
                                     size_t minimum_data_offset) {
  for (uint32_t i = 0; i < g_vault.entry_count; i++) {
    const vault_entry_t *entry = &g_vault.entries[i];
    if (entry->chunk_count > 0) {
      for (uint32_t c = 0; c < entry->chunk_count; c++) {
        uint64_t offset = entry->chunks[c].offset;
        uint64_t length = entry->chunks[c].length;
        if (length < VAULT_TAG_LEN || offset < minimum_data_offset ||
            offset > UINT64_MAX - length ||
            offset + length > slot->index_offset) {
          return VAULT_ERR_CORRUPTED;
        }
      }
    } else {
      uint64_t offset = entry->data_offset;
      uint64_t length = entry->data_length;
      if (length < VAULT_NONCE_LEN + VAULT_TAG_LEN ||
          offset < minimum_data_offset || offset > UINT64_MAX - length ||
          offset + length > slot->index_offset) {
        return VAULT_ERR_CORRUPTED;
      }
    }
  }
  return VAULT_OK;
}

static int checkpoint_root(const char *path, const vault_log_slot_t *root,
                           int operation) {
  uint8_t digest[VAULT_HASH_LEN];
  crypto_hash_sha256(digest, (const uint8_t *)root, sizeof(*root));
  return vault_checkpoint(path, digest, operation);
}

static int matches_session(int fd) {
  struct stat st;
  vault_log_super_t super;
  vault_log_slot_t root;
  int pending;
  if (fstat(fd, &st) != 0 || (uint64_t)st.st_size != g_vault.committed_size ||
      log_read_super(fd, &super) != VAULT_OK ||
      log_inspect_slots(fd, &super, (uint64_t)st.st_size, &root, &pending) !=
          VAULT_OK ||
      pending)
    return 0;
  uint8_t digest[VAULT_HASH_LEN];
  crypto_hash_sha256(digest, (const uint8_t *)&root, sizeof(root));
  return sodium_memcmp(digest, g_vault.root_digest, sizeof(digest)) == 0;
}

int vault_ready(void) {
  if (!g_vault.is_open || !g_vault.path || g_vault.root_retirement_pending)
    return 0;
  int fd = open(g_vault.path, O_RDONLY);
  if (fd < 0)
    return 0;
  int valid = matches_session(fd);
  close(fd);
  return valid;
}

static int seal_root(const char *path, const vault_log_slot_t *root) {
  crypto_hash_sha256(g_vault.root_digest, (const uint8_t *)root, sizeof(*root));
  return vault_checkpoint(path, g_vault.root_digest, SEAL_ROOT);
}

// Only space that a rewrite can actually reclaim counts. Padding is retained.
static int compact_size(uint64_t *size_out) {
  size_t index_size;
  int result = calculate_index_plaintext_size(g_vault.entries,
                                              g_vault.entry_count, &index_size);
  if (result != VAULT_OK)
    return result;
  size_t pad = log_padding(index_size + INDEX_OVERHEAD);
  if (pad > VAULT_MAX_INDEX_BYTES - index_size)
    pad = 0;
  uint64_t required = log_header_size() + index_size + INDEX_OVERHEAD + pad;
  for (uint32_t i = 0; i < g_vault.entry_count; ++i) {
    const vault_entry_t *entry = &g_vault.entries[i];
    uint64_t overhead = entry->chunk_count
                            ? (uint64_t)entry->chunk_count * VAULT_TAG_LEN
                            : VAULT_NONCE_LEN + VAULT_TAG_LEN;
    if (entry->size > INT64_MAX - overhead)
      return VAULT_ERR_CORRUPTED;
    uint64_t size = entry->size + overhead;
    if (required > INT64_MAX - size || required + size > INT64_MAX - log_padding(size))
      return VAULT_ERR_CORRUPTED;
    required += size + log_padding(size);
  }
  *size_out = required;
  return VAULT_OK;
}

static void log_refresh_metrics(void) {
  uint64_t used;
  g_vault.total_size = g_vault.committed_size;
  g_vault.free_space = compact_size(&used) == VAULT_OK && used < g_vault.total_size
                           ? g_vault.total_size - used : 0;
}

static void free_entries_array(vault_entry_t *entries, uint32_t count) {
  if (!entries)
    return;
  for (uint32_t i = 0; i < count; i++) {
    vault_free_entry(&entries[i]);
  }
  free(entries);
}

// Count Unicode scalar values without making another copy. Apply these rules
// only to newly chosen passphrases, never to an existing unlock credential.
static int new_passphrase_format(const uint8_t *pass, size_t len) {
  if (!pass || len < VAULT_MIN_PASSPHRASE_LEN || len > 1024)
    return 0;
  size_t count = 0;
  int digit = 0, symbol = 0;
  for (size_t i = 0; i < len; count++) {
    uint8_t b = pass[i++];
    if (b < 0x80) {
      if (b < 0x20 || b == 0x7f)
        return 0;
      digit |= b >= '0' && b <= '9';
      symbol |= (b >= '!' && b <= '/') || (b >= ':' && b <= '@') ||
                (b >= '[' && b <= '`') || (b >= '{' && b <= '~');
      continue;
    }
    if (b < 0xc2 || b > 0xf4)
      return 0;
    size_t more = b < 0xe0 ? 1 : b < 0xf0 ? 2 : 3;
    if (more > len - i)
      return 0;
    // Reject overlong sequences, surrogates and values above U+10FFFF.
    if ((b == 0xe0 && pass[i] < 0xa0) || (b == 0xed && pass[i] >= 0xa0) ||
        (b == 0xf0 && pass[i] < 0x90) || (b == 0xf4 && pass[i] >= 0x90))
      return 0;
    for (size_t j = 0; j < more; j++)
      if ((pass[i++] & 0xc0) != 0x80)
        return 0;
  }
  return count >= VAULT_MIN_PASSPHRASE_LEN && digit && symbol;
}

int vault_new_passphrase_rating(const uint8_t *pass, size_t len) {
  if (!new_passphrase_format(pass, len))
    return 0;

  // zxcvbn-c scores single-byte input. Map each non-ASCII scalar to one
  // high byte for estimation only. Repeated characters stay repeated.
  // Bound work to the library's detailed matching window. Always derive
  // the key from the full, unmodified UTF-8 bytes.
  char estimate[101] = {0};
  size_t n = 0;
  for (size_t i = 0; i < len && n < sizeof(estimate) - 1;) {
    uint8_t b = pass[i++];
    if (b < 0x80) {
      estimate[n++] = (char)b;
    } else {
      size_t more = b < 0xe0 ? 1 : b < 0xf0 ? 2 : 3;
      uint32_t value = b & (0x3f >> more);
      for (size_t j = 0; j < more; j++)
        value = (value << 6) | (pass[i++] & 0x3f);
      estimate[n++] = (char)(0x80 | (value & 0x7f));
    }
  }
  double bits = ZxcvbnMatch(estimate, indonesian_context, NULL);
  sodium_memzero(estimate, sizeof(estimate));
  // Local policy cutoffs, not measured entropy or a time-to-crack promise.
  if (bits >= 60.0)
    return 3;
  return bits >= 40.0 ? 2 : 1;
}

int vault_valid_new_passphrase(const uint8_t *pass, size_t len) {
  return vault_new_passphrase_rating(pass, len) >= 2;
}

int vault_create(const char *path, const uint8_t *passphrase, size_t pass_len) {
  size_t memory;
  uint32_t iterations;
  vault_get_kdf_params(&memory, &iterations, NULL);
  return vault_create_profile(path, passphrase, pass_len, (uint32_t)memory,
                              iterations);
}

static int selectable_profile(uint32_t memory, uint32_t iterations) {
  return (memory == VAULT_KDF_MEM_LOW || memory == VAULT_KDF_MEM_MEDIUM ||
          memory == VAULT_KDF_MEM_HIGH) &&
         vault_kdf_params_valid(memory, iterations, VAULT_KDF_PARALLEL_EFFECTIVE);
}

int vault_create_profile(const char *path, const uint8_t *passphrase,
                         size_t pass_len, uint32_t memory, uint32_t iterations) {
  size_t baseline;
  vault_get_kdf_params(&baseline, NULL, NULL);
  // A profile selected on another memory snapshot must be reconfirmed.
  if (memory != baseline || !selectable_profile(memory, iterations))
    return VAULT_ERR_INVALID_PARAM;
  if (!path || !passphrase)
    return VAULT_ERR_INVALID_PARAM;

  int result = vault_init();
  if (result != VAULT_OK)
    return result;
  if (!vault_valid_new_passphrase(passphrase, pass_len))
    return VAULT_ERR_WEAK_PASSPHRASE;

  remove_stale_temp_file(path);
  if (access(path, F_OK) == 0)
    return VAULT_ERR_ALREADY_EXISTS;

  char *path_copy = strdup(path);
  if (!path_copy)
    return VAULT_ERR_MEMORY;
  char *last_slash = strrchr(path_copy, '/');
  if (last_slash) {
    *last_slash = '\0';
    struct stat directory;
    if (stat(path_copy, &directory) != 0 &&
        mkdir(path_copy, 0700) != 0 && errno != EEXIST) {
      free(path_copy);
      return VAULT_ERR_IO;
    }
  }
  free(path_copy);

  int fd = -1;
  char *temp_path = NULL;
  uint8_t salt[VAULT_SALT_LEN];
  uint8_t kek[VAULT_KEY_LEN];
  uint8_t master_key[VAULT_KEY_LEN];
  uint8_t wrapped_mk[WRAPPED_MK_SIZE];
  uint8_t index_key[VAULT_KEY_LEN];
  uint8_t wrapped_index_key[WRAPPED_INDEX_KEY_SIZE];
  uint8_t nonce[VAULT_NONCE_LEN];
  uint8_t vault_id[VAULT_ID_LEN];
  uint8_t *index_record = NULL;
  size_t index_record_len = 0;
  memset(kek, 0, sizeof(kek));
  memset(master_key, 0, sizeof(master_key));
  memset(wrapped_mk, 0, sizeof(wrapped_mk));
  memset(index_key, 0, sizeof(index_key));
  memset(wrapped_index_key, 0, sizeof(wrapped_index_key));

  vault_random_bytes(salt, sizeof(salt));
  vault_random_bytes(master_key, sizeof(master_key));
  vault_generate_id(vault_id);

  result = vault_kdf_derive_with_params(passphrase, pass_len, salt, memory,
                                        iterations, kek);
  if (result != VAULT_OK)
    goto cleanup;

  vault_random_bytes(nonce, sizeof(nonce));
  memcpy(wrapped_mk, nonce, sizeof(nonce));
  result = vault_aead_encrypt(
      kek, nonce, vault_id, VAULT_ID_LEN, master_key, VAULT_KEY_LEN,
      wrapped_mk + VAULT_NONCE_LEN, nonce);
  if (result != VAULT_OK)
    goto cleanup;

  const uint32_t kdf_mem = memory;
  const uint32_t kdf_iter = iterations;
  const uint32_t kdf_parallel = VAULT_KDF_PARALLEL_EFFECTIVE;

  size_t path_len = strlen(path);
  temp_path = malloc(path_len + 5);
  if (!temp_path) {
    result = VAULT_ERR_MEMORY;
    goto cleanup;
  }
  snprintf(temp_path, path_len + 5, "%s.tmp", path);
  fd = open(temp_path, O_RDWR | O_CREAT | O_TRUNC, 0600);
  if (fd < 0) {
    result = VAULT_ERR_IO;
    goto cleanup;
  }

  vault_log_super_t super;
  log_init_super(&super);
  vault_log_slot_t empty_slots[VAULT_LOG_SLOT_COUNT];
  memset(empty_slots, 0, sizeof(empty_slots));
  result = write_all(fd, &super, sizeof(super));
  if (result == VAULT_OK)
    result = write_all(fd, empty_slots, sizeof(empty_slots));
  if (result != VAULT_OK)
    goto cleanup;

  const uint64_t sequence = initial_sequence();
  vault_random_bytes(index_key, sizeof(index_key));
  result = log_wrap_index_key(master_key, vault_id, sequence, index_key,
                              wrapped_index_key);
  if (result != VAULT_OK)
    goto cleanup;
  result = build_log_index_record(NULL, 0, index_key, vault_id, sequence,
                                  &index_record, &index_record_len);
  if (result != VAULT_OK)
    goto cleanup;

  uint64_t index_offset = log_header_size();
  result = write_all(fd, index_record, index_record_len);
  if (result != VAULT_OK || fsync(fd) != 0) {
    result = VAULT_ERR_IO;
    goto cleanup;
  }

  uint64_t committed_size = index_offset + index_record_len;
  vault_log_slot_t root;
  result = log_fill_slot(&root, sequence, vault_id, salt, kdf_mem, kdf_iter,
                         kdf_parallel, wrapped_mk, wrapped_index_key,
                         index_offset,
                         index_record_len, committed_size, master_key);
  if (result != VAULT_OK)
    goto cleanup;
  result = log_write_slot(fd, 0, &root);
  if (result == VAULT_OK)
    result = log_write_slot(fd, 1, &root);
  if (result != VAULT_OK || fsync(fd) != 0) {
    result = VAULT_ERR_IO;
    goto cleanup;
  }

  close(fd);
  fd = -1;
  if (rename(temp_path, path) != 0) {
    result = VAULT_ERR_IO;
    goto cleanup;
  }
  fsync_parent_dir(path);
  result = checkpoint_root(path, &root, SEAL_ROOT);

cleanup:
  vault_zeroize(kek, sizeof(kek));
  vault_zeroize(master_key, sizeof(master_key));
  vault_zeroize(wrapped_mk, sizeof(wrapped_mk));
  vault_zeroize(index_key, sizeof(index_key));
  vault_zeroize(wrapped_index_key, sizeof(wrapped_index_key));
  if (index_record) {
    vault_zeroize(index_record, index_record_len);
    free(index_record);
  }
  if (fd >= 0)
    close(fd);
  if (result != VAULT_OK && temp_path)
    unlink(temp_path);
  free(temp_path);
  return result;
}

// A root at EOF is only a proposal. Before doing one bounded KDF, require
// agreement, an exact local checkpoint, or a unique complete candidate.
// Never retry an older password when authentication of the proposal fails.
static int propose_root(int fd, const vault_log_super_t *super, uint64_t size,
                        const char *path, vault_log_slot_t roots[2],
                        int valid[2], uint32_t *choice, int *repair, int *pin) {
  int status[2] = {-1, -1};
  for (int i = 0; i < 2; ++i) {
    int read_result = log_read_slot(fd, super, i, size, &roots[i]);
    if (read_result == VAULT_ERR_IO)
      return read_result;
    valid[i] = read_result == VAULT_OK;
    if (valid[i]) {
      if (i == 1 && valid[0] && !memcmp(roots, roots + 1, sizeof(*roots)))
        status[i] = status[0];
      else
        status[i] = checkpoint_root(path, &roots[i], CHECK_ROOT);
    }
  }
  if (!valid[0] && !valid[1])
    return VAULT_ERR_CORRUPTED;

  int identical =
      valid[0] && valid[1] && memcmp(roots, roots + 1, sizeof(*roots)) == 0;
  int best = -1;
  for (int i = 0; i < 2; ++i) {
    if (!valid[i] || status[i] < 0)
      continue;
    // Uncommitted trailing bytes are never discarded on a first unlock.
    if (roots[i].committed_size != size && status[i] == 0)
      continue;
    if (best >= 0 && !identical && status[i] == status[best])
      return VAULT_ERR_STATE_MISMATCH;
    if (best < 0 || status[i] > status[best])
      best = i;
  }
  if (best < 0)
    return VAULT_ERR_STATE_MISMATCH;
  if (roots[best].committed_size != size && valid[1 - best] &&
      roots[1 - best].committed_size > roots[best].committed_size)
    return VAULT_ERR_STATE_MISMATCH;
  *choice = (uint32_t)best;
  *repair = !identical || roots[best].committed_size != size;
  *pin = status[best];
  return VAULT_OK;
}

static int legacy_allowed(const char *path) {
  const uint8_t unset[VAULT_HASH_LEN] = {0};
  return vault_checkpoint(path, unset, CHECK_ROOT) == 0;
}

static int open_log_container(int fd, uint64_t file_size, const char *path,
                              const uint8_t *passphrase, size_t pass_len) {
  vault_log_super_t super;
  vault_log_slot_t slot;
  uint32_t slot_index = 0;
  uint8_t kek[VAULT_KEY_LEN];
  uint8_t index_key[VAULT_KEY_LEN];
  memset(kek, 0, sizeof(kek));
  memset(index_key, 0, sizeof(index_key));

  int result = log_read_super(fd, &super);
  if (result != VAULT_OK)
    goto cleanup;
  if (super.slot_size == sizeof(vault_log_legacy_slot_t)) {
    if (!legacy_allowed(path)) {
      result = VAULT_ERR_STATE_MISMATCH;
      goto cleanup;
    }
    vault_log_legacy_slot_t legacy_slot;
    result = log_select_legacy_slot(fd, &super, file_size, &legacy_slot,
                                    &slot_index);
    if (result != VAULT_OK)
      goto cleanup;

    result = vault_kdf_derive_with_params(
        passphrase, pass_len, legacy_slot.kdf_salt, legacy_slot.kdf_mem,
        legacy_slot.kdf_iter, kek);
    if (result != VAULT_OK)
      goto cleanup;

    size_t master_key_len = 0;
    result = vault_aead_decrypt(
        kek, legacy_slot.wrapped_mk, legacy_slot.vault_id, VAULT_ID_LEN,
        legacy_slot.wrapped_mk + VAULT_NONCE_LEN,
        VAULT_KEY_LEN + VAULT_TAG_LEN, g_vault.master_key, VAULT_KEY_LEN,
        &master_key_len);
    if (result != VAULT_OK || master_key_len != VAULT_KEY_LEN) {
      result = VAULT_ERR_AUTH_FAIL;
      goto cleanup;
    }
    if (!log_legacy_root_tag_valid(&legacy_slot, g_vault.master_key)) {
      result = VAULT_ERR_CORRUPTED;
      goto cleanup;
    }

    memset(&slot, 0, sizeof(slot));
    slot.seq = legacy_slot.seq;
    memcpy(slot.vault_id, legacy_slot.vault_id, VAULT_ID_LEN);
    memcpy(slot.kdf_salt, legacy_slot.kdf_salt, VAULT_SALT_LEN);
    slot.kdf_mem = legacy_slot.kdf_mem;
    slot.kdf_iter = legacy_slot.kdf_iter;
    slot.kdf_parallel = legacy_slot.kdf_parallel;
    slot.wrapped_mk_len = legacy_slot.wrapped_mk_len;
    memcpy(slot.wrapped_mk, legacy_slot.wrapped_mk, WRAPPED_MK_SIZE);
    slot.index_offset = legacy_slot.index_offset;
    slot.index_length = legacy_slot.index_length;
    slot.committed_size = legacy_slot.committed_size;

    memcpy(g_vault.vault_id, slot.vault_id, VAULT_ID_LEN);
    memcpy(g_vault.salt, slot.kdf_salt, VAULT_SALT_LEN);
    memcpy(g_vault.wrapped_mk, slot.wrapped_mk, WRAPPED_MK_SIZE);
    g_vault.wrapped_mk_len = WRAPPED_MK_SIZE;
    g_vault.kdf_mem = slot.kdf_mem;
    g_vault.kdf_iter = slot.kdf_iter;
    g_vault.kdf_parallel = slot.kdf_parallel;
    g_vault.container_format = VAULT_CONTAINER_LOG_LEGACY;
    g_vault.commit_sequence = slot.seq;
    g_vault.committed_size = slot.committed_size;
    g_vault.index_offset = slot.index_offset;
    g_vault.index_length = slot.index_length;
    g_vault.active_root_slot = slot_index;
    g_vault.path = strdup(path);
    if (!g_vault.path) {
      result = VAULT_ERR_MEMORY;
      goto cleanup;
    }

    // The legacy VAULTL2 index was encrypted directly with the master key.
    result = read_log_index(fd, &slot, g_vault.master_key);
    if (result == VAULT_ERR_AUTH_FAIL)
      result = VAULT_ERR_CORRUPTED;
    if (result != VAULT_OK)
      goto cleanup;
    result = log_validate_entry_ranges(&slot, log_legacy_header_size());
    if (result != VAULT_OK)
      goto cleanup;

    g_vault.is_open = 1;
    result = migrate_active_to_log(path);
    if (result != VAULT_OK) {
      LOGE("Legacy VAULTL2 migration failed: %d", result);
      goto cleanup;
    }
    LOGI("Legacy VAULTL2 migrated to protected index-key roots");
    goto cleanup;
  }
  vault_log_slot_t candidates[2] = {0};
  int valid[2], repair, pin;
  result = propose_root(fd, &super, file_size, path, candidates, valid,
                        &slot_index, &repair, &pin);
  if (result != VAULT_OK)
    goto cleanup;
  slot = candidates[slot_index];

  result = vault_kdf_derive_with_params(
      passphrase, pass_len, slot.kdf_salt, slot.kdf_mem, slot.kdf_iter, kek);
  if (result != VAULT_OK)
    goto cleanup;

  size_t master_key_len = 0;
  result = vault_aead_decrypt(
      kek, slot.wrapped_mk, slot.vault_id, VAULT_ID_LEN,
      slot.wrapped_mk + VAULT_NONCE_LEN, VAULT_KEY_LEN + VAULT_TAG_LEN,
      g_vault.master_key, VAULT_KEY_LEN, &master_key_len);
  if (result != VAULT_OK || master_key_len != VAULT_KEY_LEN) {
    result = VAULT_ERR_AUTH_FAIL;
    goto cleanup;
  }
  if (!log_root_tag_valid(&slot, g_vault.master_key)) {
    result = VAULT_ERR_CORRUPTED;
    goto cleanup;
  }
  // Only authenticated generations participate in ordering. Never downgrade
  // when a conflicting valid commit exists or multiple histories are possible.
  const vault_log_slot_t *peer = &candidates[1 - slot_index];
  if (repair && valid[1 - slot_index] && memcmp(peer, &slot, sizeof(slot))) {
    int authenticated = log_root_tag_valid(peer, g_vault.master_key);
    if ((authenticated && (peer->seq >= slot.seq ||
                           peer->committed_size >= slot.committed_size ||
                           memcmp(peer->vault_id, slot.vault_id, VAULT_ID_LEN))) ||
        (!authenticated && !pin)) {
      result = VAULT_ERR_STATE_MISMATCH;
      goto cleanup;
    }
  }
  if (repair && !pin && !valid[1 - slot_index]) {
    // A single untracked mirror at EOF might be a truncated older backup.
    // Permit only the original layout with an unused all-zero mirror.
    const vault_log_slot_t unused = {0};
    if (memcmp(peer, &unused, sizeof(unused))) {
      result = VAULT_ERR_STATE_MISMATCH;
      goto cleanup;
    }
  }
  result = log_unwrap_index_key(g_vault.master_key, slot.vault_id, slot.seq,
                                slot.wrapped_index_key, index_key);
  if (result != VAULT_OK) {
    result = VAULT_ERR_CORRUPTED;
    goto cleanup;
  }

  memcpy(g_vault.vault_id, slot.vault_id, VAULT_ID_LEN);
  memcpy(g_vault.salt, slot.kdf_salt, VAULT_SALT_LEN);
  memcpy(g_vault.wrapped_mk, slot.wrapped_mk, WRAPPED_MK_SIZE);
  g_vault.wrapped_mk_len = WRAPPED_MK_SIZE;
  g_vault.kdf_mem = slot.kdf_mem;
  g_vault.kdf_iter = slot.kdf_iter;
  g_vault.kdf_parallel = slot.kdf_parallel;
  g_vault.container_format = VAULT_CONTAINER_LOG;
  g_vault.commit_sequence = slot.seq;
  g_vault.committed_size = slot.committed_size;
  g_vault.index_offset = slot.index_offset;
  g_vault.index_length = slot.index_length;
  g_vault.active_root_slot = slot_index;
  g_vault.path = strdup(path);
  if (!g_vault.path) {
    result = VAULT_ERR_MEMORY;
    goto cleanup;
  }

  result = read_log_index(fd, &slot, index_key);
  if (result == VAULT_ERR_AUTH_FAIL)
    result = VAULT_ERR_CORRUPTED;
  if (result != VAULT_OK)
    goto cleanup;
  result = log_validate_entry_ranges(&slot, log_header_size());
  if (result != VAULT_OK)
    goto cleanup;

  g_vault.is_open = 1;
  log_refresh_metrics();
  if (repair) {
    // Recovery never opens the source for writing. Publish a verified copy
    // only after all active records have been authenticated.
    result = seal_root(path, &slot);
    if (result == VAULT_OK)
      result = migrate_active_to_log(path);
  } else if (pin == 1) {
    crypto_hash_sha256(g_vault.root_digest, (const uint8_t *)&slot, sizeof(slot));
  } else {
    result = seal_root(path, &slot);
  }

cleanup:
  vault_zeroize(kek, sizeof(kek));
  vault_zeroize(index_key, sizeof(index_key));
  if (result != VAULT_OK)
    vault_close();
  return result;
}

int vault_open(const char *path, const uint8_t *passphrase, size_t pass_len) {
  if (!path || !passphrase) {
    return VAULT_ERR_INVALID_PARAM;
  }

  if (g_vault.is_open) {
    vault_close();
  }

  int result = VAULT_OK;
  int fd = -1;
  uint8_t kek[VAULT_KEY_LEN];
  uint8_t wrapped_mk[WRAPPED_MK_SIZE];

  fd = open(path, O_RDONLY);
  if (fd < 0) {
    LOGE("Failed to open vault: %s", path);
    return VAULT_ERR_IO;
  }

  struct stat st;
  if (fstat(fd, &st) != 0) {
    LOGE("Failed to stat vault file");
    result = VAULT_ERR_IO;
    goto cleanup;
  }

  uint8_t file_magic[VAULT_MAGIC_LEN];
  if (read_all_at(fd, file_magic, sizeof(file_magic), 0) != VAULT_OK) {
    result = VAULT_ERR_IO;
    goto cleanup;
  }
  if (memcmp(file_magic, VAULT_LOG_MAGIC, VAULT_MAGIC_LEN) == 0) {
    result = open_log_container(fd, (uint64_t)st.st_size, path, passphrase,
                                pass_len);
    close(fd);
    return result;
  }

  if (!legacy_allowed(path)) {
    result = VAULT_ERR_STATE_MISMATCH;
    goto cleanup;
  }
  if (st.st_size <= VAULT_HASH_LEN) {
    result = VAULT_ERR_CORRUPTED;
    goto cleanup;
  }

  uint8_t stored_hash[VAULT_HASH_LEN];
  uint8_t calculated_hash[VAULT_HASH_LEN];
  if (lseek(fd, st.st_size - VAULT_HASH_LEN, SEEK_SET) < 0 ||
      read(fd, stored_hash, VAULT_HASH_LEN) != VAULT_HASH_LEN) {
    result = VAULT_ERR_IO;
    goto cleanup;
  }
  result = vault_compute_file_hash(fd, (uint64_t)st.st_size, calculated_hash);
  if (result != VAULT_OK) {
    goto cleanup;
  }
  if (sodium_memcmp(stored_hash, calculated_hash, VAULT_HASH_LEN) != 0) {
    uint8_t legacy_magic[VAULT_MAGIC_LEN];
    if (pread(fd, legacy_magic, sizeof(legacy_magic), 0) ==
            sizeof(legacy_magic) &&
        memcmp(legacy_magic, VAULT_JOURNAL_MAGIC, VAULT_MAGIC_LEN) == 0) {
      // The original journal layout did not require a trailing hash.
    } else {
      LOGE("Container integrity hash mismatch");
      result = VAULT_ERR_CORRUPTED;
      goto cleanup;
    }
  }
  if (lseek(fd, 0, SEEK_SET) != 0) {
    result = VAULT_ERR_IO;
    goto cleanup;
  }
  LOGI("Vault file size: %lld bytes", (long long)st.st_size);

  uint8_t header_vault_id[VAULT_ID_LEN];
  uint8_t header_salt[VAULT_SALT_LEN];
  uint32_t header_kdf_mem = 0;
  uint32_t header_kdf_iter = 0;
  uint32_t header_kdf_parallel = 0;
  uint32_t header_wrapped_mk_len = WRAPPED_MK_SIZE;
  size_t header_size = 0;

  uint8_t magic[VAULT_MAGIC_LEN];
  if (pread(fd, magic, sizeof(magic), 0) != sizeof(magic)) {
    result = VAULT_ERR_IO;
    goto cleanup;
  }

  if (memcmp(magic, VAULT_JOURNAL_MAGIC, VAULT_MAGIC_LEN) == 0) {
    vault_journal_super_t super;
    vault_journal_slot_t slot;

    result = journal_read_super(fd, &super);
    if (result != VAULT_OK) {
      goto cleanup;
    }
    result = journal_select_slot(fd, &super, &slot);
    if (result != VAULT_OK) {
      goto cleanup;
    }

    header_size = journal_total_size(&super);
    memcpy(header_vault_id, slot.vault_id, VAULT_ID_LEN);
    memcpy(header_salt, slot.kdf_salt, VAULT_SALT_LEN);
    header_kdf_mem = slot.kdf_mem;
    header_kdf_iter = slot.kdf_iter;
    header_kdf_parallel = slot.kdf_parallel;
    header_wrapped_mk_len = slot.wrapped_mk_len;
    memcpy(wrapped_mk, slot.wrapped_mk, WRAPPED_MK_SIZE);
  } else if (memcmp(magic, VAULT_MAGIC, VAULT_MAGIC_LEN) == 0) {
    vault_header_t header;
    if (pread(fd, &header, sizeof(header), 0) != sizeof(header)) {
      result = VAULT_ERR_IO;
      goto cleanup;
    }

    // Verify version
    if (header.version != VAULT_VERSION) {
      LOGE("Unsupported vault version: %u", header.version);
      result = VAULT_ERR_CORRUPTED;
      goto cleanup;
    }

    // Read wrapped MK
    if (header.wrapped_mk_len != WRAPPED_MK_SIZE) {
      result = VAULT_ERR_CORRUPTED;
      goto cleanup;
    }

    if (pread(fd, wrapped_mk, WRAPPED_MK_SIZE, sizeof(header)) !=
        WRAPPED_MK_SIZE) {
      result = VAULT_ERR_IO;
      goto cleanup;
    }

    // Read and verify CRC
    uint32_t stored_crc, calculated_crc;
    off_t crc_offset = (off_t)sizeof(header) + (off_t)header.wrapped_mk_len;
    if (pread(fd, &stored_crc, sizeof(stored_crc), crc_offset) !=
        sizeof(stored_crc)) {
      result = VAULT_ERR_IO;
      goto cleanup;
    }

    calculated_crc = calculate_crc32((uint8_t *)&header, sizeof(header));
    if (stored_crc != calculated_crc) {
      LOGE("Header CRC mismatch");
      result = VAULT_ERR_CORRUPTED;
      goto cleanup;
    }

    memcpy(header_vault_id, header.vault_id, VAULT_ID_LEN);
    memcpy(header_salt, header.kdf_salt, VAULT_SALT_LEN);
    header_kdf_mem = header.kdf_mem;
    header_kdf_iter = header.kdf_iter;
    header_kdf_parallel = header.kdf_parallel;
    header_wrapped_mk_len = header.wrapped_mk_len;
    header_size = header_total_size(&header);
  } else {
    LOGE("Invalid vault magic");
    result = VAULT_ERR_CORRUPTED;
    goto cleanup;
  }

  if (!validate_kdf_params(header_kdf_mem, header_kdf_iter,
                           header_kdf_parallel)) {
    LOGE("Invalid KDF parameters in header");
    result = VAULT_ERR_CORRUPTED;
    goto cleanup;
  }

  // Derive KEK using params stored in vault header (NOT global adaptive)
  // This ensures vaults created with different profiles can always be opened
  result = vault_kdf_derive_with_params(passphrase, pass_len, header_salt,
                                        header_kdf_mem, header_kdf_iter, kek);
  if (result != VAULT_OK) {
    goto cleanup;
  }

  // Unwrap MK
  // wrapped_mk = nonce || ciphertext || tag
  uint8_t *nonce = wrapped_mk;
  uint8_t *ciphertext = wrapped_mk + VAULT_NONCE_LEN;
  size_t ct_len = VAULT_KEY_LEN + VAULT_TAG_LEN;
  size_t pt_len;

  result = vault_aead_decrypt(kek, nonce, header_vault_id,
                              VAULT_ID_LEN, // AAD = vault_id
                              ciphertext, ct_len, g_vault.master_key,
                              VAULT_KEY_LEN, &pt_len);

  if (result != VAULT_OK) {
    LOGE("Failed to unwrap master key - wrong passphrase?");
    result = VAULT_ERR_AUTH_FAIL;
    goto cleanup;
  }

  // Store vault state
  memcpy(g_vault.vault_id, header_vault_id, VAULT_ID_LEN);
  memcpy(g_vault.salt, header_salt, VAULT_SALT_LEN);
  g_vault.kdf_mem = header_kdf_mem;
  g_vault.kdf_iter = header_kdf_iter;
  g_vault.kdf_parallel = header_kdf_parallel;
  g_vault.container_format = VAULT_CONTAINER_V1;
  g_vault.path = strdup(path);
  if (!g_vault.path) {
    result = VAULT_ERR_MEMORY;
    goto cleanup;
  }
  g_vault.wrapped_mk_len = header_wrapped_mk_len;
  memcpy(g_vault.wrapped_mk, wrapped_mk, header_wrapped_mk_len);

  // Read index
  if (lseek(fd, (off_t)header_size, SEEK_SET) < 0) {
    result = VAULT_ERR_IO;
    goto cleanup;
  }
  result = read_index(fd, g_vault.master_key);
  if (result != VAULT_OK) {
    goto cleanup;
  }

  g_vault.is_open = 1;

  // All legacy formats converge on the same verified encrypted copy.
  result = migrate_active_to_log(path);
  if (result != VAULT_OK)
    goto cleanup;
  LOGI("Vault opened successfully");

cleanup:
  vault_zeroize(kek, VAULT_KEY_LEN);
  vault_zeroize(wrapped_mk, WRAPPED_MK_SIZE);

  if (fd >= 0) {
    close(fd);
  }

  if (result != VAULT_OK) {
    vault_close();
  }

  return result;
}

static int copy_ciphertext_range(int fd_in, uint64_t source_offset,
                                 uint64_t length, int fd_out,
                                 uint8_t *buffer, size_t buffer_size) {
  while (length > 0) {
    size_t chunk = length > buffer_size ? buffer_size : (size_t)length;
    int result = read_all_at(fd_in, buffer, chunk, source_offset);
    if (result != VAULT_OK)
      return result;
    result = write_all(fd_out, buffer, chunk);
    if (result != VAULT_OK)
      return result;
    source_offset += chunk;
    length -= chunk;
  }
  return VAULT_OK;
}

// Compare what reached the filesystem with the authenticated bytes we wrote.
// Keep the readback buffer independent of payload size.
static int verify_bytes(int fd, uint64_t offset, const uint8_t *expected,
                        size_t len) {
  uint8_t buf[16384];
  while (len) {
    size_t n = len < sizeof(buf) ? len : sizeof(buf);
    if (read_all_at(fd, buf, n, offset) != VAULT_OK || memcmp(expected, buf, n))
      return VAULT_ERR_IO;
    len -= n;
    expected += n;
    offset += n;
  }
  return VAULT_OK;
}

static int unwrap_file_key(const vault_entry_t *entry, const vault_aad_t *aad,
                           uint8_t dek[VAULT_KEY_LEN]) {
  size_t actual = 0;
  if (entry->wrapped_dek_len != WRAPPED_MK_SIZE || !entry->wrapped_dek ||
      vault_aead_decrypt(g_vault.master_key, entry->wrapped_dek,
                         (const uint8_t *)aad, sizeof(*aad),
                         entry->wrapped_dek + VAULT_NONCE_LEN,
                         VAULT_KEY_LEN + VAULT_TAG_LEN, dek, VAULT_KEY_LEN,
                         &actual) != VAULT_OK ||
      actual != VAULT_KEY_LEN)
    return VAULT_ERR_CORRUPTED;
  return VAULT_OK;
}

static int rewrap_file_keys(vault_entry_t *copy, const uint8_t *new_master) {
  vault_aad_t aad = {0};
  memcpy(aad.vault_id, g_vault.vault_id, VAULT_ID_LEN);
  aad.format_version = VAULT_VERSION;
  for (uint32_t i = 0; i < g_vault.entry_count; ++i) {
    uint8_t dek[VAULT_KEY_LEN] = {0};
    memcpy(aad.file_id, copy[i].file_id, VAULT_ID_LEN);
    int result = unwrap_file_key(&copy[i], &aad, dek);
    if (result == VAULT_OK)
      result = vault_aead_encrypt(new_master, NULL, (const uint8_t *)&aad,
                                  sizeof(aad), dek, sizeof(dek),
                                  copy[i].wrapped_dek + VAULT_NONCE_LEN,
                                  copy[i].wrapped_dek);
    vault_zeroize(dek, sizeof(dek));
    if (result != VAULT_OK)
      return result;
  }
  return VAULT_OK;
}

// A lifecycle lock can arrive while a large encrypted backup is being
// verified. Stop at the next chunk so close need not wait for the whole file.
static atomic_int interrupt_copies = 0;

void vault_interrupt_copies(int interrupt) {
  atomic_store(&interrupt_copies, interrupt);
}

typedef struct {
  vault_progress_fn notify;
  void *context;
  uint64_t total;
} compact_progress_t;

static void report_copy(const compact_progress_t *progress, uint64_t done) {
  if (progress->notify)
    progress->notify(progress->context, done, progress->total);
}

static int copy_verified_entry(int src, int dst, vault_entry_t *entry,
                               uint64_t *end, const compact_progress_t *progress) {
  vault_aad_t aad = {0};
  memcpy(aad.vault_id, g_vault.vault_id, VAULT_ID_LEN);
  memcpy(aad.file_id, entry->file_id, VAULT_ID_LEN);
  aad.format_version = VAULT_VERSION;
  uint8_t dek[VAULT_KEY_LEN] = {0};
  uint8_t *blob = NULL, *plain = NULL;
  uint64_t start = *end, remaining = entry->size;
  size_t actual = 0, capacity = 0;
  int result = VAULT_ERR_CORRUPTED;
  if (unwrap_file_key(entry, &aad, dek) != VAULT_OK)
    goto cleanup;
  uint32_t count = entry->chunk_count ? entry->chunk_count : 1;
  for (uint32_t c = 0; c < count; c++) {
    if (atomic_load(&interrupt_copies)) {
      result = VAULT_ERR_NOT_OPEN;
      goto cleanup;
    }
    int chunk = entry->chunk_count != 0;
    uint64_t *offset = chunk ? &entry->chunks[c].offset : &entry->data_offset;
    uint64_t bytes = chunk ? entry->chunks[c].length : entry->data_length;
    size_t prefix = chunk ? 0 : VAULT_NONCE_LEN;
    result = VAULT_ERR_CORRUPTED;
    if (bytes < prefix + VAULT_TAG_LEN || bytes > INT64_MAX ||
        bytes > SIZE_MAX || bytes - prefix - VAULT_TAG_LEN > remaining ||
        *offset > INT64_MAX - bytes || *end > INT64_MAX - bytes)
      goto cleanup;
    capacity = (size_t)bytes - prefix - VAULT_TAG_LEN;
    blob = malloc((size_t)bytes);
    plain = malloc(capacity ? capacity : 1);
    if (!blob || !plain) {
      result = VAULT_ERR_MEMORY;
      goto cleanup;
    }
    if (read_all_at(src, blob, (size_t)bytes, *offset) != VAULT_OK) {
      result = VAULT_ERR_IO;
      goto cleanup;
    }
    uint8_t *nonce = chunk ? entry->chunks[c].nonce : blob;
    aad.chunk_index = c;
    if (vault_aead_decrypt(dek, nonce, (const uint8_t *)&aad, sizeof(aad),
                           blob + prefix, bytes - prefix, plain, capacity,
                           &actual) != VAULT_OK ||
        actual != capacity)
      goto cleanup;
    vault_zeroize(plain, capacity);
    free(plain);
    plain = NULL;
    if (atomic_load(&interrupt_copies)) {
      result = VAULT_ERR_NOT_OPEN;
      goto cleanup;
    }
    result = write_all(dst, blob, bytes);
    if (result != VAULT_OK)
      goto cleanup;
    if (verify_bytes(dst, *end, blob, bytes) != VAULT_OK) {
      result = VAULT_ERR_IO;
      goto cleanup;
    }
    free(blob);
    blob = NULL;
    *offset = *end;
    *end += bytes;
    // The header is reserved until the root and checkpoint are durable.
    report_copy(progress, *end - log_header_size());
    remaining -= actual;
  }
  result = remaining ? VAULT_ERR_CORRUPTED : pad_payload(dst, start, end);
cleanup:
  vault_zeroize(plain, capacity);
  free(plain);
  free(blob);
  vault_zeroize(dek, sizeof(dek));
  return result;
}

static int check_copy_space(int fd, uint64_t required) {
  struct statvfs storage;
  if (fstatvfs(fd, &storage) != 0 || !storage.f_frsize)
    return VAULT_ERR_IO;
  return required / storage.f_frsize < storage.f_bavail ? VAULT_OK
                                                        : VAULT_ERR_NO_SPACE;
}

// All rewrites operate on a sibling encrypted file. Export uses a unique
// destination and never modifies the open session or its local checkpoint.
static int rewrite_log(const char *path, int snapshot,
                       vault_progress_fn notify, void *context) {
  const uint8_t *master = g_vault.master_key;
  if (!path || !g_vault.is_open)
    return VAULT_ERR_INVALID_PARAM;

  int result = VAULT_OK;
  int fd_in = -1;
  int fd_out = -1;
  char *temp_path = NULL;
  uint8_t *index_record = NULL;
  size_t index_record_len = 0;
  uint8_t index_key[VAULT_KEY_LEN] = {0};
  uint8_t wrapped_index_key[WRAPPED_INDEX_KEY_SIZE] = {0};
  vault_entry_t *entries = NULL;

  result = clone_entries(g_vault.entries, g_vault.entry_count, &entries);
  if (result != VAULT_OK)
    return result;

  fd_in = open(g_vault.path, O_RDONLY);
  if (fd_in < 0) {
    result = VAULT_ERR_IO;
    goto cleanup;
  }

  compact_progress_t progress = {notify, context, 0};
  result = compact_size(&progress.total);
  if (result != VAULT_OK)
    goto cleanup;
  result = check_copy_space(fd_in, progress.total);
  if (result != VAULT_OK)
    goto cleanup;
  size_t path_len = strlen(path);
  temp_path = malloc(path_len + 5);
  if (!temp_path) {
    result = VAULT_ERR_MEMORY;
    goto cleanup;
  }
  snprintf(temp_path, path_len + 5, "%s.tmp", path);
  fd_out = open(temp_path, O_RDWR | O_CREAT | O_TRUNC, 0600);
  if (fd_out < 0) {
    result = VAULT_ERR_IO;
    goto cleanup;
  }

  vault_log_super_t super;
  log_init_super(&super);
  vault_log_slot_t empty_slots[VAULT_LOG_SLOT_COUNT];
  memset(empty_slots, 0, sizeof(empty_slots));
  result = write_all(fd_out, &super, sizeof(super));
  if (result == VAULT_OK)
    result = write_all(fd_out, empty_slots, sizeof(empty_slots));
  if (result != VAULT_OK)
    goto cleanup;

  report_copy(&progress, 0);
  uint64_t output_offset = log_header_size();
  for (uint32_t i = 0; i < g_vault.entry_count; i++) {
    result = copy_verified_entry(fd_in, fd_out, &entries[i], &output_offset,
                                 &progress);
    if (result != VAULT_OK)
      goto cleanup;
  }
  if (atomic_load(&interrupt_copies)) {
    result = VAULT_ERR_NOT_OPEN;
    goto cleanup;
  }

  const uint64_t sequence = initial_sequence();
  vault_random_bytes(index_key, sizeof(index_key));
  result = log_wrap_index_key(master, g_vault.vault_id, sequence, index_key,
                              wrapped_index_key);
  if (result != VAULT_OK)
    goto cleanup;
  result = build_log_index_record(entries, g_vault.entry_count, index_key,
                                  g_vault.vault_id, sequence, &index_record,
                                  &index_record_len);
  if (result != VAULT_OK)
    goto cleanup;

  uint64_t index_offset = output_offset;
  result = write_all(fd_out, index_record, index_record_len);
  if (result != VAULT_OK)
    goto cleanup;
  uint64_t committed_size = index_offset + index_record_len;

  if (fsync(fd_out) != 0) {
    result = io_error(errno);
    goto cleanup;
  }

  vault_log_slot_t root;
  result =
      log_fill_slot(&root, sequence, g_vault.vault_id, g_vault.salt,
                    g_vault.kdf_mem, g_vault.kdf_iter, g_vault.kdf_parallel,
                    g_vault.wrapped_mk, wrapped_index_key, index_offset,
                    index_record_len, committed_size, master);
  if (result != VAULT_OK)
    goto cleanup;
  result = log_write_slot(fd_out, 0, &root);
  if (result == VAULT_OK)
    result = log_write_slot(fd_out, 1, &root);
  if (result != VAULT_OK)
    goto cleanup;
  if (fsync(fd_out) != 0) {
    result = io_error(errno);
    goto cleanup;
  }

  vault_log_super_t checked_super;
  vault_log_slot_t checked_root;
  int pending;
  struct stat st;
  if (committed_size != progress.total || fstat(fd_out, &st) ||
      (uint64_t)st.st_size != committed_size ||
      log_read_super(fd_out, &checked_super) != VAULT_OK ||
      log_inspect_slots(fd_out, &checked_super, committed_size, &checked_root,
                        &pending) != VAULT_OK ||
      pending || memcmp(&root, &checked_root, sizeof(root)) ||
      !log_root_tag_valid(&checked_root, master) ||
      verify_bytes(fd_out, index_offset, index_record, index_record_len) !=
          VAULT_OK) {
    result = VAULT_ERR_IO;
    goto cleanup;
  }
  report_copy(&progress, committed_size - log_header_size());
  int close_result = close(fd_out);
  fd_out = -1;
  if (close_result != 0) {
    result = io_error(errno);
    goto cleanup;
  }
  close(fd_in);
  fd_in = -1;
  if (atomic_load(&interrupt_copies)) {
    result = VAULT_ERR_NOT_OPEN;
    goto cleanup;
  }
  if (!snapshot) {
    result = checkpoint_root(path, &root, STAGE_ROOT);
    if (result != VAULT_OK)
      goto cleanup;
  }
  if (atomic_load(&interrupt_copies)) {
    result = VAULT_ERR_NOT_OPEN;
    goto cleanup;
  }
  if (rename(temp_path, path) != 0) {
    result = VAULT_ERR_IO;
    goto cleanup;
  }
  fsync_parent_dir(path);
  if (snapshot)
    goto cleanup;
  g_vault.root_retirement_pending = seal_root(path, &root) != VAULT_OK;
  if (g_vault.root_retirement_pending)
    result = VAULT_ERR_RETIREMENT_PENDING;

  free_entries_array(g_vault.entries, g_vault.entry_count);
  g_vault.entries = entries;
  entries = NULL;
  g_vault.container_format = VAULT_CONTAINER_LOG;
  g_vault.commit_sequence = sequence;
  g_vault.committed_size = committed_size;
  g_vault.index_offset = index_offset;
  g_vault.index_length = index_record_len;
  g_vault.active_root_slot = 0;
  log_refresh_metrics();
  if (result == VAULT_OK)
    report_copy(&progress, committed_size);

cleanup:
  if (fd_in >= 0)
    close(fd_in);
  if (fd_out >= 0)
    close(fd_out);
  if (result != VAULT_OK && temp_path)
    unlink(temp_path);
  free(temp_path);
  vault_zeroize(index_key, sizeof(index_key));
  vault_zeroize(wrapped_index_key, sizeof(wrapped_index_key));
  if (index_record) {
    vault_zeroize(index_record, index_record_len);
    free(index_record);
  }
  if (entries)
    free_entries_array(entries, g_vault.entry_count);
  return result;
}

static int migrate_active_to_log(const char *path) {
  return rewrite_log(path, 0, NULL, NULL);
}

int vault_clean_snapshot(const char *destination) {
  if (!destination || access(destination, F_OK) == 0)
    return VAULT_ERR_INVALID_PARAM;
  if (!vault_ready())
    return VAULT_ERR_STATE_MISMATCH;
  return rewrite_log(destination, 1, NULL, NULL);
}

int vault_compact_at(unsigned threshold, vault_progress_fn progress, void *context) {
  if (threshold > 100)
    return VAULT_ERR_INVALID_PARAM;
  if (!g_vault.is_open || !g_vault.path)
    return VAULT_ERR_NOT_OPEN;
  if (!vault_ready())
    return VAULT_ERR_STATE_MISMATCH;
  if (threshold) {
    // ceil(total * threshold / 100), without overflowing on large vaults.
    uint64_t total = g_vault.total_size;
    uint64_t minimum = total / 100 * threshold +
                       ((total % 100) * threshold + 99) / 100;
    if (!total || g_vault.free_space < minimum)
      return VAULT_COMPACT_SKIPPED;
  }
  return rewrite_log(g_vault.path, 0, progress, context);
}

int vault_compact_storage(void) {
  return vault_compact_at(0, NULL, NULL);
}

// Read and decrypt index
static int read_index(int fd, const uint8_t mk[VAULT_KEY_LEN]) {
  uint8_t nonce[VAULT_NONCE_LEN];
  uint64_t ct_len;

  if (read(fd, nonce, VAULT_NONCE_LEN) != VAULT_NONCE_LEN) {
    return VAULT_ERR_IO;
  }

  if (read(fd, &ct_len, sizeof(ct_len)) != sizeof(ct_len)) {
    return VAULT_ERR_IO;
  }

  if (ct_len < VAULT_TAG_LEN ||
      ct_len > VAULT_MAX_INDEX_BYTES) {
    return VAULT_ERR_CORRUPTED;
  }

  uint8_t *ciphertext = malloc(ct_len);
  if (!ciphertext) {
    return VAULT_ERR_MEMORY;
  }

  if (read(fd, ciphertext, ct_len) != (ssize_t)ct_len) {
    free(ciphertext);
    return VAULT_ERR_IO;
  }

  size_t pt_len = ct_len - VAULT_TAG_LEN;
  uint8_t *plaintext = malloc(pt_len);
  if (!plaintext) {
    free(ciphertext);
    return VAULT_ERR_MEMORY;
  }

  size_t actual_pt_len;
  int result =
      vault_aead_decrypt(mk, nonce, NULL, 0, // No AAD for index
                         ciphertext, ct_len, plaintext, pt_len,
                         &actual_pt_len);

  free(ciphertext);

  if (result != VAULT_OK) {
    vault_zeroize(plaintext, pt_len);
    free(plaintext);
    return result == VAULT_ERR_AUTH_FAIL ? VAULT_ERR_CORRUPTED : result;
  }

  // Parse index
  vault_entry_t *entries = NULL;
  uint32_t count = 0;
  result = deserialize_index(plaintext, actual_pt_len, &entries, &count);
  if (result == VAULT_OK) {
    // Free previous entries if any
    if (g_vault.entries) {
      free_entries_array(g_vault.entries, g_vault.entry_count);
    }
    g_vault.entries = entries;
    g_vault.entry_count = count;
  }

  vault_zeroize(plaintext, pt_len);
  free(plaintext);
  return result;
}

// Simple CRC32 implementation
static uint32_t calculate_crc32(const uint8_t *data, size_t len) {
  uint32_t crc = 0xFFFFFFFF;

  for (size_t i = 0; i < len; i++) {
    crc ^= data[i];
    for (int j = 0; j < 8; j++) {
      crc = (crc >> 1) ^ (0xEDB88320 & -(crc & 1));
    }
  }

  return ~crc;
}

static int publish_root(int fd, uint32_t next, const vault_log_slot_t *root) {
  int result = checkpoint_root(g_vault.path, root, STAGE_ROOT);
  if (result != VAULT_OK)
    return result;
  uint64_t first = sizeof(vault_log_super_t);
  result = log_write_slot(fd, next, root);
  if (result != VAULT_OK)
    return result;
  if (fsync(fd) != 0)
    return io_error(errno);
  if (verify_bytes(fd, first + next * sizeof(*root), (const uint8_t *)root,
                   sizeof(*root)) != VAULT_OK)
    return VAULT_ERR_IO;
  int mirrored = log_write_slot(fd, 1 - next, root) == VAULT_OK &&
                 fsync(fd) == 0 &&
                 verify_bytes(fd, first + (1 - next) * sizeof(*root),
                              (const uint8_t *)root, sizeof(*root)) == VAULT_OK;
  int sealed = seal_root(g_vault.path, root) == VAULT_OK;
  g_vault.root_retirement_pending = !mirrored || !sealed;
  return g_vault.root_retirement_pending ? VAULT_ERR_RETIREMENT_PENDING
                                         : VAULT_OK;
}

// A credential change prepares replacement wrappers in a private copy of
// the index. Keep the original session until the first root is durable.
static int log_commit_index(const uint8_t *new_master, const uint8_t *salt,
                            const uint8_t *wrapped_mk, uint32_t memory,
                            uint32_t iterations) {
  const uint8_t *master = new_master ? new_master : g_vault.master_key;
  vault_entry_t *copy = NULL;
  if (g_vault.container_format != VAULT_CONTAINER_LOG ||
      g_vault.commit_sequence == UINT64_MAX) {
    return VAULT_ERR_CORRUPTED;
  }

  int result = VAULT_OK;
  int fd = -1;
  uint8_t *index_record = NULL;
  size_t index_record_len = 0;
  uint8_t index_key[VAULT_KEY_LEN] = {0};
  uint8_t wrapped_index_key[WRAPPED_INDEX_KEY_SIZE] = {0};
  uint64_t sequence = g_vault.commit_sequence + 1;

  if (new_master) {
    result = clone_entries(g_vault.entries, g_vault.entry_count, &copy);
    if (result != VAULT_OK)
      goto cleanup;
    result = rewrap_file_keys(copy, new_master);
    if (result != VAULT_OK)
      goto cleanup;
  }
  vault_random_bytes(index_key, sizeof(index_key));
  result = log_wrap_index_key(master, g_vault.vault_id, sequence, index_key,
                              wrapped_index_key);
  if (result != VAULT_OK)
    goto cleanup;
  result = build_log_index_record(
      new_master ? copy : g_vault.entries, g_vault.entry_count, index_key,
      g_vault.vault_id, sequence, &index_record, &index_record_len);
  if (result != VAULT_OK)
    goto cleanup;

  fd = open(g_vault.path, O_RDWR);
  if (fd < 0) {
    result = VAULT_ERR_IO;
    goto cleanup;
  }
  if (g_vault.root_retirement_pending || !matches_session(fd)) {
    result = VAULT_ERR_STATE_MISMATCH;
    goto cleanup;
  }
  if (lseek(fd, (off_t)g_vault.committed_size, SEEK_SET) < 0) {
    result = VAULT_ERR_IO;
    goto cleanup;
  }

  struct statvfs space;
  if (fstatvfs(fd, &space) != 0 || !space.f_frsize) {
    result = VAULT_ERR_IO;
    goto cleanup;
  }
  if (index_record_len / space.f_frsize + 2 >= space.f_bavail) {
    result = VAULT_ERR_NO_SPACE;
    goto cleanup;
  }
  uint64_t index_offset = g_vault.committed_size;
  result = write_all(fd, index_record, index_record_len);
  if (result != VAULT_OK)
    goto cleanup;
  if (fsync(fd) != 0) {
    result = io_error(errno);
    goto cleanup;
  }
  if (verify_bytes(fd, index_offset, index_record, index_record_len) !=
      VAULT_OK) {
    result = VAULT_ERR_IO;
    goto cleanup;
  }

  uint64_t committed_size = index_offset + index_record_len;
  uint32_t next_slot = (g_vault.active_root_slot + 1) % VAULT_LOG_SLOT_COUNT;
  vault_log_slot_t root;
  result = log_fill_slot(
      &root, sequence, g_vault.vault_id, salt, memory, iterations,
      g_vault.kdf_parallel, wrapped_mk, wrapped_index_key,
      index_offset, index_record_len, committed_size, master);
  if (result != VAULT_OK)
    goto cleanup;
  result = publish_root(fd, next_slot, &root);
  if (result != VAULT_OK && result != VAULT_ERR_RETIREMENT_PENDING)
    goto cleanup;

  if (new_master) {
    free_entries_array(g_vault.entries, g_vault.entry_count);
    g_vault.entries = copy;
    copy = NULL;
    memcpy(g_vault.master_key, master, VAULT_KEY_LEN);
    g_vault.kdf_mem = memory;
    g_vault.kdf_iter = iterations;
    memcpy(g_vault.salt, salt, VAULT_SALT_LEN);
    memcpy(g_vault.wrapped_mk, wrapped_mk, WRAPPED_MK_SIZE);
  }
  g_vault.commit_sequence = sequence;
  g_vault.committed_size = committed_size;
  g_vault.index_offset = index_offset;
  g_vault.index_length = index_record_len;
  g_vault.active_root_slot = next_slot;
  log_refresh_metrics();

cleanup:
  free_entries_array(copy, g_vault.entry_count);
  if (fd >= 0)
    close(fd);
  if (index_record) {
    vault_zeroize(index_record, index_record_len);
    free(index_record);
  }
  vault_zeroize(index_key, sizeof(index_key));
  vault_zeroize(wrapped_index_key, sizeof(wrapped_index_key));
  return result;
}

int vault_verify_password(const uint8_t *passphrase, size_t pass_len) {
  if (!passphrase || pass_len == 0) {
    return VAULT_ERR_INVALID_PARAM;
  }
  if (!g_vault.is_open) {
    return VAULT_ERR_NOT_OPEN;
  }

  uint8_t kek[VAULT_KEY_LEN];
  uint8_t candidate_mk[VAULT_KEY_LEN];
  size_t candidate_len = 0;
  int result =
      vault_kdf_derive_with_params(passphrase, pass_len, g_vault.salt,
                                   g_vault.kdf_mem, g_vault.kdf_iter, kek);
  if (result == VAULT_OK) {
    result = vault_aead_decrypt(
        kek, g_vault.wrapped_mk, g_vault.vault_id, VAULT_ID_LEN,
        g_vault.wrapped_mk + VAULT_NONCE_LEN, VAULT_KEY_LEN + VAULT_TAG_LEN,
        candidate_mk, VAULT_KEY_LEN, &candidate_len);
    if (result != VAULT_OK || candidate_len != VAULT_KEY_LEN ||
        sodium_memcmp(candidate_mk, g_vault.master_key, VAULT_KEY_LEN) != 0) {
      result = VAULT_ERR_AUTH_FAIL;
    }
  }
  vault_zeroize(kek, sizeof(kek));
  vault_zeroize(candidate_mk, sizeof(candidate_mk));
  return result;
}

static int rotate_master(const uint8_t *new_passphrase, size_t new_pass_len,
                         uint32_t memory, uint32_t iterations) {
  uint8_t new_master[VAULT_KEY_LEN] = {0};
  uint8_t new_kek[VAULT_KEY_LEN] = {0};
  uint8_t new_salt[VAULT_SALT_LEN];
  uint8_t new_wrapped_mk[WRAPPED_MK_SIZE];
  uint8_t nonce[VAULT_NONCE_LEN];
  vault_random_bytes(new_salt, VAULT_SALT_LEN);
  int result = vault_kdf_derive_with_params(new_passphrase, new_pass_len,
                                            new_salt, memory, iterations, new_kek);
  if (result != VAULT_OK)
    goto cleanup;

  // Rotate the master key only. Existing file keys and ciphertext stay put.
  vault_random_bytes(new_master, sizeof(new_master));
  result = vault_aead_encrypt(new_kek, NULL, g_vault.vault_id, VAULT_ID_LEN,
                              new_master, sizeof(new_master),
                              new_wrapped_mk + VAULT_NONCE_LEN, nonce);
  if (result != VAULT_OK)
    goto cleanup;
  memcpy(new_wrapped_mk, nonce, sizeof(nonce));
  if (atomic_load(&interrupt_copies)) {
    result = VAULT_ERR_NOT_OPEN;
    goto cleanup;
  }
  result = log_commit_index(new_master, new_salt, new_wrapped_mk, memory,
                            iterations);

cleanup:
  vault_zeroize(new_master, sizeof(new_master));
  vault_zeroize(new_kek, VAULT_KEY_LEN);
  vault_zeroize(new_wrapped_mk, WRAPPED_MK_SIZE);

  return result;
}

int vault_upgrade_kdf(const uint8_t *passphrase, size_t pass_len,
                      uint32_t memory, uint32_t iterations) {
  size_t device_memory;
  vault_get_kdf_params(&device_memory, NULL, NULL);
  if (!passphrase || !pass_len || pass_len > 1024 || memory > device_memory ||
      !selectable_profile(memory, iterations))
    return VAULT_ERR_INVALID_PARAM;
  if (!vault_ready())
    return VAULT_ERR_STATE_MISMATCH;
  if (memory < g_vault.kdf_mem || iterations < g_vault.kdf_iter ||
      (memory == g_vault.kdf_mem && iterations == g_vault.kdf_iter))
    return VAULT_ERR_INVALID_PARAM;
  if (atomic_load(&interrupt_copies))
    return VAULT_ERR_NOT_OPEN;
  // An upgrade must keep the same password, including legacy credentials.
  int result = vault_verify_password(passphrase, pass_len);
  if (result != VAULT_OK)
    return result;
  if (atomic_load(&interrupt_copies))
    return VAULT_ERR_NOT_OPEN;
  return rotate_master(passphrase, pass_len, memory, iterations);
}

int vault_change_password(const uint8_t *old_passphrase, size_t old_pass_len,
                          const uint8_t *new_passphrase, size_t new_pass_len) {
  if (!old_passphrase || !new_passphrase) {
    return VAULT_ERR_INVALID_PARAM;
  }

  if (!old_pass_len || !vault_valid_new_passphrase(new_passphrase, new_pass_len)) {
    return VAULT_ERR_WEAK_PASSPHRASE;
  }

  if (!g_vault.is_open || !g_vault.path) {
    LOGE("vault_change_password: Vault not open");
    return VAULT_ERR_NOT_OPEN;
  }

  if (!vault_ready())
    return VAULT_ERR_STATE_MISMATCH;
  if (old_pass_len == new_pass_len &&
      sodium_memcmp(old_passphrase, new_passphrase, new_pass_len) == 0)
    return VAULT_ERR_INVALID_PARAM;
  int result = vault_verify_password(old_passphrase, old_pass_len);
  if (result != VAULT_OK)
    return result;

  return rotate_master(new_passphrase, new_pass_len, g_vault.kdf_mem,
                       g_vault.kdf_iter);
}

// Appending a new authenticated index does not rewrite payloads.
int vault_save_index_only(void) {
  if (!g_vault.is_open || !g_vault.path) {
    LOGE("vault_save_index_only: vault not open");
    return VAULT_ERR_NOT_OPEN;
  }

  if (g_vault.container_format != VAULT_CONTAINER_LOG)
    return VAULT_ERR_STATE_MISMATCH;
  return log_commit_index(NULL, g_vault.salt, g_vault.wrapped_mk,
                          g_vault.kdf_mem, g_vault.kdf_iter);
}

static int log_append_entry(const vault_entry_t *new_entry,
                            const vault_payload_t *payload,
                            const char *chunk_dir) {
  int result = VAULT_OK;
  int fd = -1;
  uint8_t *index_record = NULL;
  size_t index_record_len = 0;
  uint8_t index_key[VAULT_KEY_LEN] = {0};
  uint8_t wrapped_index_key[WRAPPED_INDEX_KEY_SIZE] = {0};
  uint8_t *copy_buffer = NULL;
  vault_entry_t *entries = NULL;
  vault_entry_t *entry_copy = NULL;
  uint32_t new_count = g_vault.entry_count + 1;
  uint32_t entries_count = g_vault.entry_count;

  if (g_vault.commit_sequence == UINT64_MAX || new_count == 0)
    return VAULT_ERR_CORRUPTED;

  result = clone_entries(g_vault.entries, g_vault.entry_count, &entries);
  if (result != VAULT_OK)
    goto cleanup;
  vault_entry_t *resized =
      realloc(entries, new_count * sizeof(vault_entry_t));
  if (!resized) {
    result = VAULT_ERR_MEMORY;
    goto cleanup;
  }
  entries = resized;
  memset(&entries[g_vault.entry_count], 0, sizeof(vault_entry_t));
  entries_count = new_count;

  result = clone_entries(new_entry, 1, &entry_copy);
  if (result != VAULT_OK)
    goto cleanup;
  entries[g_vault.entry_count] = entry_copy[0];
  free(entry_copy);
  entry_copy = NULL;
  vault_entry_t *destination = &entries[g_vault.entry_count];

  fd = open(g_vault.path, O_RDWR);
  if (fd < 0) {
    result = VAULT_ERR_IO;
    goto cleanup;
  }
  if (g_vault.root_retirement_pending || !matches_session(fd)) {
    result = VAULT_ERR_STATE_MISMATCH;
    goto cleanup;
  }
  if (lseek(fd, (off_t)g_vault.committed_size, SEEK_SET) < 0) {
    result = VAULT_ERR_IO;
    goto cleanup;
  }

  uint64_t output_offset = g_vault.committed_size;
  if (new_entry->chunk_count > 0) {
    if (chunk_dir) {
      copy_buffer = malloc(1024 * 1024);
      if (!copy_buffer) {
        result = VAULT_ERR_MEMORY;
        goto cleanup;
      }
    }
    for (uint32_t c = 0; c < new_entry->chunk_count; c++) {
      destination->chunks[c].offset = output_offset;
      if (payload) {
        size_t length = payload->chunk_lens[c];
        if (length > UINT32_MAX) {
          result = VAULT_ERR_INVALID_PARAM;
          goto cleanup;
        }
        destination->chunks[c].length = (uint32_t)length;
        result = write_all(fd, payload->chunks[c], length);
        if (result != VAULT_OK)
          goto cleanup;
        output_offset += length;
        continue;
      }

      size_t chunk_path_len = strlen(chunk_dir) + 32;
      char *chunk_path = malloc(chunk_path_len);
      if (!chunk_path) {
        result = VAULT_ERR_MEMORY;
        goto cleanup;
      }
      snprintf(chunk_path, chunk_path_len, "%s/chunk_%08u.enc", chunk_dir, c);
      int chunk_fd = open(chunk_path, O_RDONLY);
      free(chunk_path);
      if (chunk_fd < 0) {
        result = VAULT_ERR_IO;
        goto cleanup;
      }

      uint8_t nonce[VAULT_NONCE_LEN];
      result = read_all_at(chunk_fd, nonce, sizeof(nonce), 0);
      uint64_t length = new_entry->chunks[c].length;
      if (result == VAULT_OK &&
          sodium_memcmp(nonce, new_entry->chunks[c].nonce, sizeof(nonce)) != 0)
        result = VAULT_ERR_CORRUPTED;
      if (result == VAULT_OK)
        result = copy_ciphertext_range(chunk_fd, VAULT_NONCE_LEN, length, fd,
                                       copy_buffer, 1024 * 1024);
      close(chunk_fd);
      if (result != VAULT_OK)
        goto cleanup;
      destination->chunks[c].length = (uint32_t)length;
      output_offset += length;
    }
  } else {
    destination->data_offset = output_offset;
    destination->data_length = payload->data_len;
    result = write_all(fd, payload->data, payload->data_len);
    if (result != VAULT_OK)
      goto cleanup;
    output_offset += payload->data_len;
  }

  result = pad_payload(fd, g_vault.committed_size, &output_offset);
  if (result != VAULT_OK)
    goto cleanup;
  uint64_t sequence = g_vault.commit_sequence + 1;
  vault_random_bytes(index_key, sizeof(index_key));
  result = log_wrap_index_key(g_vault.master_key, g_vault.vault_id, sequence,
                              index_key, wrapped_index_key);
  if (result != VAULT_OK)
    goto cleanup;
  result = build_log_index_record(
      entries, new_count, index_key, g_vault.vault_id, sequence,
      &index_record, &index_record_len);
  if (result != VAULT_OK)
    goto cleanup;
  uint64_t index_offset = output_offset;
  result = write_all(fd, index_record, index_record_len);
  if (result != VAULT_OK)
    goto cleanup;
  if (fsync(fd) != 0) {
    result = io_error(errno);
    goto cleanup;
  }
  if (verify_bytes(fd, index_offset, index_record, index_record_len) != VAULT_OK) {
    result = VAULT_ERR_IO;
    goto cleanup;
  }

  uint64_t committed_size = index_offset + index_record_len;
  uint32_t next_slot = (g_vault.active_root_slot + 1) % VAULT_LOG_SLOT_COUNT;
  vault_log_slot_t root;
  result = log_fill_slot(
      &root, sequence, g_vault.vault_id, g_vault.salt, g_vault.kdf_mem,
      g_vault.kdf_iter, g_vault.kdf_parallel, g_vault.wrapped_mk,
      wrapped_index_key, index_offset, index_record_len, committed_size,
      g_vault.master_key);
  if (result != VAULT_OK)
    goto cleanup;
  result = publish_root(fd, next_slot, &root);
  if (result != VAULT_OK && result != VAULT_ERR_RETIREMENT_PENDING)
    goto cleanup;

  free_entries_array(g_vault.entries, g_vault.entry_count);
  g_vault.entries = entries;
  g_vault.entry_count = new_count;
  entries = NULL;
  g_vault.commit_sequence = sequence;
  g_vault.committed_size = committed_size;
  g_vault.index_offset = index_offset;
  g_vault.index_length = index_record_len;
  g_vault.active_root_slot = next_slot;
  log_refresh_metrics();

cleanup:
  if (fd >= 0)
    close(fd);
  if (index_record) {
    vault_zeroize(index_record, index_record_len);
    free(index_record);
  }
  vault_zeroize(index_key, sizeof(index_key));
  vault_zeroize(wrapped_index_key, sizeof(wrapped_index_key));
  free(copy_buffer);
  if (entry_copy)
    free_entries_array(entry_copy, 1);
  if (entries)
    free_entries_array(entries, entries_count);
  return result;
}

/**
 * Append a new entry to the vault without rebuilding entire container.
 * Appends encrypted payload at end of file and updates index only.
 *
 * SECURITY:
 * - New payload is encrypted before write
 * - Existing data blobs remain untouched
 * - A fresh per-commit key authenticates the encrypted index
 * - The durable root-slot switch makes the append crash-safe
 *
 * @param new_entry Entry metadata (will be copied, caller retains ownership)
 * @param payload Encrypted payload data to append
 * @return VAULT_OK on success
 */
static int vault_append_entry_internal(const vault_entry_t *new_entry,
                                       const vault_payload_t *payload,
                                       const char *chunk_dir) {
  if (!g_vault.is_open || !g_vault.path) {
    LOGE("vault_append_entry: vault not open");
    return VAULT_ERR_NOT_OPEN;
  }
  if (!new_entry || (!payload && !chunk_dir) ||
      (chunk_dir && new_entry->chunk_count == 0) ||
      (payload && new_entry->chunk_count > 0 &&
       payload->chunk_count != new_entry->chunk_count)) {
    return VAULT_ERR_INVALID_PARAM;
  }

  if (g_vault.container_format != VAULT_CONTAINER_LOG)
    return VAULT_ERR_STATE_MISMATCH;
  return log_append_entry(new_entry, payload, chunk_dir);
}

int vault_append_entry(const vault_entry_t *new_entry,
                       const vault_payload_t *payload) {
  return vault_append_entry_internal(new_entry, payload, NULL);
}

int vault_append_entry_from_chunk_dir(const vault_entry_t *new_entry,
                                      const char *chunk_dir) {
  return vault_append_entry_internal(new_entry, NULL, chunk_dir);
}
