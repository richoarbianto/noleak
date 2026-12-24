#!/bin/sh
# Requires a host C compiler and libsodium development files.
set -eu
tests="$(cd "$(dirname "$0")" && pwd)"
src="$tests/../../main/cpp"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cd "$work"
mkdir android
touch android/log.h
cc="${CC:-cc}"
for name in kdf_profile metadata_limits streaming_bounds; do
  "$cc" -Wall -Wextra -Werror -I"$src" "$tests/${name}_test.c" -o "$name"
  "./$name"
done
"$cc" -DNDEBUG -Wall -Wextra -Werror -I. -I"$src" \
  -I"$src/third_party/zxcvbn" "$src/third_party/zxcvbn/zxcvbn.c" \
  "$tests/storage_test.c" "$src/vault_crypto.c" "$src/vault_index.c" "$src/vault_engine.c" \
  $(pkg-config --cflags --libs libsodium) -lm -o storage_test
./storage_test
