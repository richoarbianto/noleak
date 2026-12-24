#include "vault_engine.h"
#include <assert.h>

int main(void) {
  assert(vault_metadata_lengths_valid(0, 0));
  assert(vault_metadata_lengths_valid(4096, 512));
  assert(!vault_metadata_lengths_valid(4097, 512));
  assert(!vault_metadata_lengths_valid(4096, 513));
  assert(!vault_metadata_lengths_valid(SIZE_MAX, 0));
  assert(!vault_metadata_lengths_valid(0, SIZE_MAX));
  return 0;
}
