// Functional storage tests using the production codec and libsodium. Only
// filesystem faults and the Android checkpoint store are simulated here.
#include "vault_engine.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/statvfs.h>
#include <unistd.h>

#define CHECK(expr)                                                            \
  do {                                                                         \
    if (!(expr)) {                                                             \
      fprintf(stderr, "%d: %s\n", __LINE__, #expr);                            \
      exit(1);                                                                 \
    }                                                                          \
  } while (0)
#define OK(expr)                                                               \
  do {                                                                         \
    int rc = (expr);                                                           \
    if (rc) {                                                                  \
      fprintf(stderr, "%d: %s returned %d\n", __LINE__, #expr, rc);            \
      exit(1);                                                                 \
    }                                                                          \
  } while (0)

static int no_space, fail_replace, fail_slot, fail_write_enospc, fail_seal, fail_stage;
static int test_space(int fd, struct statvfs *s) {
  int code = fstatvfs(fd, s);
  if (no_space)
    s->f_bavail = 0;
  return code;
}
static int test_rename(const char *from, const char *to) {
  return fail_replace ? -1 : rename(from, to);
}
static ssize_t test_write(int fd, const void *p, size_t n) {
  if (fail_write_enospc > 0 && --fail_write_enospc == 0) {
    errno = ENOSPC;
    return -1;
  }
  return write(fd, p, n);
}
static ssize_t test_pwrite(int fd, const void *p, size_t n, off_t pos) {
  if (fail_slot > 0 && --fail_slot == 0) {
    errno = ENOSPC;
    return -1;
  }
  return pwrite(fd, p, n, pos);
}

#define fstatvfs test_space
#define rename test_rename
#define write test_write
#define pwrite test_pwrite
#include "vault_container.c"
#undef fstatvfs
#undef rename
#undef write
#undef pwrite

static const char *active = "active.dat";
static const char *backup = "backup.dat";
static const uint8_t original[] = "first test passphrase#1";
static const uint8_t changed[] = "second test passphrase#2";
#define PASS(x) x, sizeof(x) - 1

int vault_checkpoint(const char *path, const uint8_t *digest, int op) {
  static uint8_t current[32], next[32];
  if (strcmp(path, active))
    return 0;
  if (op == CHECK_ROOT) {
    if (!memcmp(next, digest, 32) && !sodium_is_zero(next, 32))
      return 2;
    if (sodium_is_zero(current, 32))
      return 0;
    return !memcmp(current, digest, 32) ? 1 : VAULT_ERR_STATE_MISMATCH;
  }
  if (op == STAGE_ROOT) {
    if (fail_stage)
      return VAULT_ERR_IO;
    memcpy(next, digest, 32);
  } else {
    if (fail_seal)
      return VAULT_ERR_IO;
    memcpy(current, digest, 32);
    memset(next, 0, 32);
  }
  return 0;
}

static size_t fingerprint(const char *path, uint8_t hash[32]) {
  FILE *file = fopen(path, "rb");
  CHECK(file != NULL);
  crypto_hash_sha256_state state;
  crypto_hash_sha256_init(&state);
  uint8_t data[4096];
  size_t n, total = 0;
  while ((n = fread(data, 1, sizeof(data), file))) {
    crypto_hash_sha256_update(&state, data, n);
    total += n;
  }
  CHECK(feof(file) && fclose(file) == 0);
  crypto_hash_sha256_final(&state, hash);
  return total;
}
static void unchanged(const uint8_t expected[32]) {
  uint8_t actual[32];
  fingerprint(active, actual);
  CHECK(!memcmp(expected, actual, 32));
}
static void check_files(uint8_t id[16], uint8_t video[16]) {
  uint8_t *bytes = NULL;
  size_t n;
  OK(vault_read_file(id, &bytes, &n));
  CHECK(n == 3 && !memcmp(bytes, "abc", 3));
  free(bytes);
  OK(vault_read_chunk(video, 1, &bytes, &n));
  CHECK(n == 2 && bytes[0] == 42 && bytes[1] == 42);
  free(bytes);
}

static uint64_t last_done, final_size;
static int callbacks, cancel_during_copy;
static void track_copy(void *ctx, uint64_t done, uint64_t total) {
  (void)ctx;
  CHECK(total > 0 && done <= total);
  if (callbacks == 0) {
    CHECK(done == 0);
    final_size = total;
  } else {
    CHECK(total == final_size && done >= last_done);
  }
  ++callbacks;
  last_done = done;
  if (cancel_during_copy && done && done < total)
    vault_interrupt_copies(1);
}

int main(void) {
  OK(vault_init());
  vault_set_kdf_profile_by_ram(1024, 512, 1, 1);
  uint8_t hash[32], buf[32], id[16], removed[16], video[16];
  static const uint8_t weak[] = "letters alone";
  static const uint8_t short_utf8[] = "🔐🔐🔐1!";
  static const uint8_t predictable[] = "NoLeak123456!";
  static const uint8_t strong[] = "oR4!dGzBqW9x";
  CHECK(!vault_valid_new_passphrase(PASS(short_utf8)));
  CHECK(vault_new_passphrase_rating(PASS(predictable)) == 1);
  const char *patterns[] = {"Alhamdulillah1!", "Sayangkamu123!", "Ganteng_banget1",
                            "Akucintakamu1!", "Bismillah123!", "IndonesiaMerdeka45!",
                            "AnakSholeh123!", "RahasiaNegara99!", "PersibBandung33!",
                            "NasiGoreng123!", "B1sm1llah_Sukses!", "KopiHitam2026!",
                            "SemangatKerja1!", "CintaSejati99!", "J@kartaSelatan1!"};
  for (size_t i = 0; i < sizeof(patterns) / sizeof(patterns[0]); ++i)
    CHECK(vault_new_passphrase_rating((const uint8_t *)patterns[i],
                                      strlen(patterns[i])) == 1);
  static const uint8_t random_strong[] = "k9!Qp7#vM2xR";
  CHECK(vault_valid_new_passphrase(PASS(random_strong)));
  puts("PASS Indonesian password patterns rejected");
  CHECK(vault_create(active, PASS(predictable)) == VAULT_ERR_WEAK_PASSPHRASE);
  CHECK(vault_valid_new_passphrase(PASS(strong)));
  CHECK(vault_create(active, PASS(weak)) == VAULT_ERR_WEAK_PASSPHRASE);
  CHECK(access(active, F_OK) != 0);
  OK(vault_create(active, PASS(original)));
  size_t initial = fingerprint(active, hash);
  CHECK(vault_open(active, PASS(changed)) == VAULT_ERR_AUTH_FAIL);
  unchanged(hash);
  OK(vault_open(active, PASS(original)));
  CHECK(vault_change_password(PASS(original), PASS(weak)) ==
        VAULT_ERR_WEAK_PASSPHRASE);
  unchanged(hash);
  OK(vault_import_file((const uint8_t *)"abc", 3, 1, "active.txt", "text/plain",
                       id));
  CHECK(fingerprint(active, buf) - initial == 8192);
  uint8_t *big = malloc(VAULT_CHUNK_SIZE + 2);
  CHECK(big);
  memset(big, 42, VAULT_CHUNK_SIZE + 2);
  OK(vault_import_file(big, VAULT_CHUNK_SIZE + 2, 3, "clip", "video/mp4",
                       video));
  OK(vault_import_file(big, VAULT_CHUNK_SIZE + 2, 3, "gone", "video/mp4",
                       removed));
  free(big);
  uint8_t batch[2 * VAULT_ID_LEN];
  memcpy(batch, removed, VAULT_ID_LEN);
  memcpy(batch + VAULT_ID_LEN, removed, VAULT_ID_LEN);
  fingerprint(active, hash);
  CHECK(vault_delete_files(batch, 2) == VAULT_ERR_INVALID_PARAM);
  memset(batch + VAULT_ID_LEN, 0, VAULT_ID_LEN);
  CHECK(vault_delete_files(batch, 2) == VAULT_ERR_NOT_FOUND);
  unchanged(hash);
  OK(vault_delete_file(removed));
  check_files(id, video);
  size_t before = fingerprint(active, hash);
  vault_interrupt_copies(1);
  CHECK(vault_clean_snapshot(backup) == VAULT_ERR_NOT_OPEN);
  CHECK(access(backup, F_OK) != 0 && access("backup.dat.tmp", F_OK) != 0);
  vault_interrupt_copies(0);
  unchanged(hash);
  OK(vault_clean_snapshot(backup));
  CHECK(fingerprint(backup, buf) + VAULT_CHUNK_SIZE < before);
  unchanged(hash);
  no_space = 1;
  CHECK(vault_compact_storage() == VAULT_ERR_NO_SPACE);
  CHECK(vault_change_password(PASS(original), PASS(changed)) ==
        VAULT_ERR_NO_SPACE);
  no_space = 0;
  unchanged(hash);
  fail_replace = 1;
  CHECK(vault_compact_storage() == VAULT_ERR_IO);

  CHECK(access("active.dat.tmp", F_OK) != 0);
  fail_replace = 0;
  unchanged(hash);
  vault_close();
  OK(vault_open(active, PASS(original)));
  unchanged(hash);
  puts("PASS clean open, wrong password, padding, export, ENOSPC, failed "
       "rename");
  CHECK(vault_change_password(PASS(changed), PASS(original)) ==
        VAULT_ERR_AUTH_FAIL);
  unchanged(hash);
  uint8_t old_key[32], old_file_key[32], new_file_key[32];
  vault_aad_t aad = {.format_version = VAULT_VERSION};
  memcpy(aad.vault_id, g_vault.vault_id, 16);
  memcpy(aad.file_id, id, 16);
  OK(unwrap_file_key(&g_vault.entries[0], &aad, old_file_key));
  uint64_t data_offset = g_vault.entries[0].data_offset;
  uint64_t last_chunk = g_vault.entries[1].chunks[1].offset;
  uint8_t payload_hash[32];
  FILE *payload = fopen(active, "rb");
  CHECK(payload && fseek(payload, log_header_size(), SEEK_SET) == 0);
  uint8_t *prefix = malloc(before);
  size_t history = before - log_header_size();
  CHECK(prefix && fread(prefix, 1, history, payload) == history);
  fclose(payload);
  crypto_hash_sha256(payload_hash, prefix, history);
  memcpy(old_key, g_vault.master_key, 32);
  OK(vault_change_password(PASS(original), PASS(changed)));
  CHECK(memcmp(old_key, g_vault.master_key, 32));
  OK(unwrap_file_key(&g_vault.entries[0], &aad, new_file_key));
  CHECK(!memcmp(old_file_key, new_file_key, 32));
  CHECK(g_vault.entries[0].data_offset == data_offset);
  CHECK(g_vault.entries[1].chunks[1].offset == last_chunk);
  CHECK(fingerprint(active, buf) == before + g_vault.index_length);
  payload = fopen(active, "rb");
  CHECK(payload && fseek(payload, log_header_size(), SEEK_SET) == 0);
  CHECK(fread(prefix, 1, history, payload) == history);
  fclose(payload);
  crypto_hash_sha256(buf, prefix, history);
  CHECK(!memcmp(payload_hash, buf, 32));
  free(prefix);
  vault_zeroize(old_file_key, 32);
  vault_zeroize(new_file_key, 32);
  vault_zeroize(old_key, 32);
  check_files(id, video);
  vault_close();
  CHECK(vault_open(active, PASS(original)) == VAULT_ERR_AUTH_FAIL);
  OK(vault_open(active, PASS(changed)));
  check_files(id, video);
  vault_close();
  OK(vault_open(backup, PASS(original)));
  CHECK(g_vault.entry_count == 2);
  check_files(id, video);
  vault_close();
  puts("PASS master rotated, same file key and payload bytes, portable backup");

  OK(vault_open(active, PASS(changed)));
  fail_seal = 1;
  CHECK(vault_rename_file(id, "durable") == VAULT_ERR_RETIREMENT_PENDING);
  CHECK(!vault_ready());
  CHECK(vault_clean_snapshot("pending.dat") == VAULT_ERR_STATE_MISMATCH);
  fail_seal = 0;
  vault_close();
  OK(vault_open(active, PASS(changed)));
  CHECK(!strcmp(g_vault.entries[0].name, "durable"));
  fail_slot = 2;
  CHECK(vault_rename_file(id, "newest") == VAULT_ERR_RETIREMENT_PENDING);
  CHECK(vault_rename_file(id, "blocked") == VAULT_ERR_STATE_MISMATCH);
  vault_close();
  fingerprint(active, hash);
  CHECK(vault_open(active, PASS(original)) == VAULT_ERR_AUTH_FAIL);
  unchanged(hash);
  no_space = 1;
  CHECK(vault_open(active, PASS(changed)) == VAULT_ERR_NO_SPACE);
  unchanged(hash);
  no_space = 0;
  OK(vault_open(active, PASS(changed)));
  CHECK(vault_ready() && !strcmp(g_vault.entries[0].name, "newest"));
  fail_stage = 1;
  CHECK(vault_rename_file(id, "not saved") == VAULT_ERR_IO);
  fail_stage = 0;
  CHECK(!vault_ready());
  vault_close();
  OK(vault_open(active, PASS(changed)));
  CHECK(vault_ready() && !strcmp(g_vault.entries[0].name, "newest"));
  check_files(id, video);
  // Recovery above already rewrote the file. Create fresh reclaimable bytes.
  big = calloc(1, VAULT_CHUNK_SIZE);
  CHECK(big);
  OK(vault_import_file(big, VAULT_CHUNK_SIZE, 3, "discard", "video/mp4", removed));
  free(big);
  OK(vault_delete_file(removed));
  CHECK(vault_compact_at(100, track_copy, NULL) == VAULT_COMPACT_SKIPPED);
  CHECK(!callbacks);
  CHECK(vault_compact_at(101, track_copy, NULL) == VAULT_ERR_INVALID_PARAM);
  fingerprint(active, hash);
  cancel_during_copy = 1;
  CHECK(vault_compact_at(25, track_copy, NULL) == VAULT_ERR_NOT_OPEN);
  CHECK(callbacks > 1 && last_done < final_size);
  vault_interrupt_copies(0);
  unchanged(hash);
  CHECK(access("active.dat.tmp", F_OK) != 0);
  cancel_during_copy = 0;
  fail_write_enospc = 3;
  callbacks = 0;
  CHECK(vault_compact_at(25, track_copy, NULL) == VAULT_ERR_NO_SPACE);
  fail_write_enospc = 0;
  unchanged(hash);
  CHECK(access("active.dat.tmp", F_OK) != 0);
  callbacks = 0;
  uint64_t expected = g_vault.total_size - g_vault.free_space;
  OK(vault_compact_at(25, track_copy, NULL));
  CHECK(callbacks >= 4 && last_done == final_size && final_size == expected);
  CHECK(fingerprint(active, hash) == final_size && g_vault.free_space == 0);
  CHECK(vault_compact_at(1, track_copy, NULL) == VAULT_COMPACT_SKIPPED);
  unchanged(hash);
  puts("PASS threshold, padding, byte progress, mid-write ENOSPC, cancelled copy and retry");
  vault_close();
  OK(vault_open(active, PASS(changed)));
  check_files(id, video);
  vault_close();
  puts("PASS interrupted writes, pending state, verified recovery, compaction");

  CHECK(rename(active, "current.dat") == 0 && rename(backup, active) == 0);
  fingerprint(active, hash);
  CHECK(vault_open(active, PASS(original)) == VAULT_ERR_STATE_MISMATCH);
  unchanged(hash);
  CHECK(rename(active, backup) == 0 && rename("current.dat", active) == 0);
  OK(vault_open(active, PASS(changed)));
  vault_close();
  puts("PASS local rollback blocked, original still opens");

  OK(vault_open(active, PASS(changed)));
  fail_slot = 2;
  CHECK(vault_change_password(PASS(changed), PASS(original)) ==
        VAULT_ERR_RETIREMENT_PENDING);
  CHECK(!vault_ready());
  vault_close();
  fingerprint(active, hash);
  CHECK(vault_open(active, PASS(changed)) == VAULT_ERR_AUTH_FAIL);
  unchanged(hash);
  OK(vault_open(active, PASS(original)));
  check_files(id, video);
  CHECK(vault_ready());
  vault_close();
  puts("PASS interrupted password commit accepts only new credentials");

  const uint32_t low = VAULT_KDF_MEM_LOW, medium = VAULT_KDF_MEM_MEDIUM;
  CHECK(vault_create_profile("new.dat", PASS(original), low, 2) ==
        VAULT_ERR_INVALID_PARAM);
  CHECK(vault_create_profile("new.dat", PASS(original), medium, 4) ==
        VAULT_ERR_INVALID_PARAM);
  CHECK(vault_create_profile("new.dat", PASS(original), low, 13) ==
        VAULT_ERR_INVALID_PARAM);
  OK(vault_create_profile("new.dat", PASS(original), low, 12));
  OK(vault_open("new.dat", PASS(original)));
  CHECK(g_vault.kdf_mem == low && g_vault.kdf_iter == 12);
  CHECK(vault_upgrade_kdf(PASS(original), low, 11) == VAULT_ERR_INVALID_PARAM);
  vault_close();
  OK(vault_open(active, PASS(original)));
  fingerprint(active, hash);
  CHECK(vault_upgrade_kdf(PASS(changed), low, 4) == VAULT_ERR_AUTH_FAIL);
  CHECK(vault_upgrade_kdf(PASS(original), low, 3) == VAULT_ERR_INVALID_PARAM);
  CHECK(vault_upgrade_kdf(PASS(original), medium, 4) == VAULT_ERR_INVALID_PARAM);
  CHECK(vault_upgrade_kdf(PASS(original), low, 13) == VAULT_ERR_INVALID_PARAM);
  vault_interrupt_copies(1);
  CHECK(vault_upgrade_kdf(PASS(original), low, 4) == VAULT_ERR_NOT_OPEN);
  vault_interrupt_copies(0);
  no_space = 1;
  CHECK(vault_upgrade_kdf(PASS(original), low, 4) == VAULT_ERR_NO_SPACE);
  no_space = 0;
  unchanged(hash);
  fail_stage = 1;
  CHECK(vault_upgrade_kdf(PASS(original), low, 4) == VAULT_ERR_IO);
  fail_stage = 0;
  vault_close();
  OK(vault_open(active, PASS(original)));
  CHECK(g_vault.kdf_mem == low && g_vault.kdf_iter == 3);
  check_files(id, video);
  uint8_t old_salt[VAULT_SALT_LEN];
  memcpy(old_salt, g_vault.salt, sizeof(old_salt));
  memcpy(old_key, g_vault.master_key, 32);
  OK(unwrap_file_key(&g_vault.entries[0], &aad, old_file_key));
  data_offset = g_vault.entries[0].data_offset;
  last_chunk = g_vault.entries[1].chunks[1].offset;
  before = fingerprint(active, hash);
  OK(vault_upgrade_kdf(PASS(original), low, 4));
  CHECK(memcmp(old_salt, g_vault.salt, sizeof(old_salt)));
  CHECK(memcmp(old_key, g_vault.master_key, 32));
  OK(unwrap_file_key(&g_vault.entries[0], &aad, new_file_key));
  CHECK(!memcmp(old_file_key, new_file_key, 32));
  CHECK(data_offset == g_vault.entries[0].data_offset);
  CHECK(last_chunk == g_vault.entries[1].chunks[1].offset);
  CHECK(fingerprint(active, hash) == before + g_vault.index_length);
  vault_zeroize(old_key, 32);
  vault_zeroize(old_file_key, 32);
  vault_zeroize(new_file_key, 32);
  vault_close();
  OK(vault_open(active, PASS(original)));
  CHECK(g_vault.kdf_mem == low && g_vault.kdf_iter == 4);
  vault_set_kdf_profile_by_ram(4096, 2048, 0, 1);
  CHECK(vault_upgrade_kdf(PASS(original), medium, 3) == VAULT_ERR_INVALID_PARAM);
  unchanged(hash);
  fail_slot = 2;
  CHECK(vault_upgrade_kdf(PASS(original), medium, 4) ==
        VAULT_ERR_RETIREMENT_PENDING);
  CHECK(!vault_ready());
  vault_close();
  OK(vault_open(active, PASS(original)));
  CHECK(vault_ready() && g_vault.kdf_mem == medium && g_vault.kdf_iter == 4);
  CHECK(vault_upgrade_kdf(PASS(original), low, 12) == VAULT_ERR_INVALID_PARAM);
  OK(vault_upgrade_kdf(PASS(original), medium, 7));
  OK(vault_upgrade_kdf(PASS(original), medium, 12));
  vault_close();
  OK(vault_open(active, PASS(original)));
  CHECK(g_vault.kdf_mem == medium && g_vault.kdf_iter == 12);
  fingerprint(active, hash);
  vault_set_kdf_profile_by_ram(8192, 2048, 0, 1);
  CHECK(vault_upgrade_kdf(PASS(original), VAULT_KDF_MEM_HIGH, 11) ==
        VAULT_ERR_INVALID_PARAM);
  CHECK(vault_upgrade_kdf(PASS(original), medium, 12) == VAULT_ERR_INVALID_PARAM);
  unchanged(hash);
  check_files(id, video);
  puts("PASS manual 7 and 12 passes, reopen, reject 13 and mixed downgrades");
  vault_close();
  OK(vault_open(backup, PASS(original)));
  CHECK(g_vault.kdf_mem == low && g_vault.kdf_iter == 3);
  check_files(id, video);
  vault_close();
  puts("PASS selected creation, monotone KDF upgrade, same credentials and "
       "file keys, failure recovery, old backup");

  OK(vault_open(active, PASS(original)));
  uint8_t extra[16];
  OK(vault_import_file((const uint8_t *)"small", 5, 1, "extra.txt", "text/plain", extra));
  memcpy(batch, id, VAULT_ID_LEN);
  memcpy(batch + VAULT_ID_LEN, extra, VAULT_ID_LEN);
  uint64_t seq = g_vault.commit_sequence;
  no_space = 1;
  CHECK(vault_delete_files(batch, 2) == VAULT_ERR_NO_SPACE);
  CHECK(g_vault.entry_count == 3 && g_vault.commit_sequence == seq);
  no_space = 0;
  OK(vault_delete_files(batch, 2));
  CHECK(g_vault.entry_count == 1 && g_vault.commit_sequence == seq + 1);
  CHECK(!memcmp(g_vault.entries[0].file_id, video, VAULT_ID_LEN));
  CHECK(vault_compact_at(25, NULL, NULL) == VAULT_COMPACT_SKIPPED);
  callbacks = 0;
  OK(vault_compact_at(0, track_copy, NULL));
  CHECK(callbacks && last_done == final_size && !g_vault.free_space);
  OK(vault_delete_file(video));
  OK(vault_compact_storage());
  vault_close();
  OK(vault_open(active, PASS(original)));
  CHECK(g_vault.entry_count == 0 && !g_vault.free_space);
  vault_close();
  puts("PASS single-commit batch, failed batch, forced cleanup and empty vault");

  FILE *partial = fopen(active, "r+b");
  CHECK(partial && ftruncate(fileno(partial), 512) == 0 &&
        fclose(partial) == 0);
  fingerprint(active, hash);
  CHECK(vault_open(active, PASS(original)) != VAULT_OK);
  unchanged(hash);
  CHECK(!vault_is_open());
  puts("PASS incomplete header left unchanged");
  vault_cleanup();
  return 0;
}
