# zxcvbn-c

[Upstream v2.7](https://github.com/tsyrogit/zxcvbn-c/tree/4011582de2ee7885c8f29560f86716829cfdfd44) is distributed under the MIT license in LICENSE.txt. The same license ships in the Android assets.

The source files and embedded dictionary build without a network connection. To reproduce the dictionary, check out the linked revision and run `make dict-src.h` in its directory. Copy the generated header here and strip trailing whitespace. Keep the license and source revision in sync during updates.

The only local change to the upstream C file explicitly clears the temporary reversed input before the allocator releases it. NoLeak passes a bounded estimate input and requests no match details.
