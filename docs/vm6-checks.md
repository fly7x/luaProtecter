# VM 6 validation log

Baseline `b9dcf69`, pinned Luau `6dafc0d`, CMake Release. Each section describes the commit introducing it. The two modes use the same VM. The default remains Mode 2. The tests compile generated source with the official Luau compiler, load it in the reference VM and compare captured print bytes and scalar returns. The differential matrix uses two modes, three seeds and five source headers. Error comparisons use the reason and ordering of effects because generated source line numbers differ.

No original hub source was available. [The Studio fixture](../tests/studio_hub.luau) is a new standalone navigation UI. The [test host](../tests/hub_host.luau) supplies mocked Roblox APIs and triggers the registered callback. The plain fixture and the baseline compiler in both modes printed this sequence.

```text
ready
opening Settings
opened Settings
opening Missing
attempt to index nil with 'Visible'
```

The columns above use spaces for display. The captured output contains tabs and totals 91 bytes. A separate [failure fixture](../tests/ui_errors.luau) covers a missing child, a missing callback, a bad argument and successful recovery. Neither test reproduces the original Instance report or verifies engine behavior, real event scheduling or frame times.

## Output compatibility and error propagation

- Before this change all 28 existing tests passed. The new syntax check failed because two expressions emitted the floor-division token. The pinned interpreter accepts that token. The generated-source contract now avoids it.
- The replacement uses `math.floor`, handles three-component native vectors and preserves left/right `__idiv` selection. A weak table remembers metatables assigned through the script's own `setmetatable`, even if subsequently locked. A locked metatable supplied by an external module, four-component vectors and Roblox-specific userdata operators remain unverified. The guest setter is a wrapper, so its identity and stack frame can differ.
- Release passed 30/30. Both modes matched the 91-byte UI trace, 102-byte error fixture, 125-byte operator fixture and 294-byte scoring transcript on both builds. The new tests separately check that uncaught nil errors escape the VM. The scoring fingerprints changed only with the reviewed interpreter source changes.
- In a 12-round interleaved comparison, median 200,000-iteration execution was 3.76 ms plain, 409.42 ms baseline Mode 2 and 404.14 ms after this change. Every run printed `loop 19997700057 50000`. These runs measure local Luau with fresh builds and states. Timing differences this small can be noise.

Reproduce a comparison with two previously built CLIs.

```sh
python3 tests/measure.py --runner build/profile_vm --fixture loop200k --rounds 12 \
  --build before=path/to/previous --build after=build/bin/luaProtecter --csv build/loop.csv
```

The profile runner records compilation, loading, time to the entry print and execution after entry separately. The comparisons here use the execution column.

## Loader limits and package consistency

- Before the change the new non-root entry fixture was accepted. The loader now enforces the compiler's size limits before copying declared sections, checks unique ownership of the postorder function tree and verifies that the dispatch metadata describes a complete permutation with inactive slots marked invalid.
- The two payload checksums are updated during assembly and the existing per-function sum is updated during decoding. This removes three separate scans. The version, serialization, periodic samples, frozen program tables and instruction budget are unchanged. Structural checks can catch corruption. Even a structurally valid program may be untrusted. The optional Ed25519 release check still needs an independently trusted public key.
- Release passed 30/30. Both modes rejected 132 malformed fixtures in total with `invalid VM package`, including nine new cases per mode. Prints and the UI failure point matched the reference and the previous commit. Truncations exercised short inputs. Maximum aggregate sizes were not stress-tested.
- Twelve interleaved 200,000-iteration rounds gave median execution times of 2.77 ms plain, 370.72 ms at `0c4f43b` and 391.22 ms after loader validation. Median startup went from 0.302 to 0.359 ms. Every run produced the expected totals. The execution sample starts after loading, so this measurement alone cannot attribute its variation to the loader.
