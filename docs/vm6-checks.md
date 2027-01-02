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

## Branch, operand and frame validation

- The translator now distinguishes instruction zero from unmapped words. It rejects invalid opcodes and jumps to auxiliary words, capture records or past the function. The generated loader validates branch destinations, register ranges, constant references and types, closure captures and variable-length argument/result chains while decoding. Execution checks the live result count before use, clears consumed ranges and raises a package error on an invalid program counter.
- The loader allocates temporary scratch storage per prototype. Its buffer uses one byte per code word plus up to 10,000 bytes for constant usage. The capture array is bounded by the number of preceding functions. The validator adds no separate instruction scan or per-instruction allocation. Generated code now requires the standard Luau buffer library. Existing guest calls, table creation and string handling can still allocate.
- Release and AddressSanitizer/UndefinedBehaviorSanitizer with leak detection each passed 31/31. Six translator checks passed. In three seeds and both modes, 47 malformed programs per combination were rejected before the first host call, including faults in unreachable code. Five valid controls per combination called the host exactly once. The independent loader suite still rejected 132 damaged packages. These checks enforce structural properties. They cannot authenticate the publisher or prevent edits to the client-side verifier.
- Plain Luau and both modes matched the UI failure point and the print bytes above. The one-line example printed `Hello from FLY` on the original and all three revisions. The local API passed 18/18 benchmark cases with 2,500 callbacks under the mock host in each of default, Mode 1 and Mode 2.
- In an additional load-only check, 51 of 55 upstream conformance files compiled as uncalled local functions under the pinned interpreter. All 51 loaded through both baseline and updated Mode 2. The reference compiler rejected the classes fixture and three integer-language fixtures. Eight upstream programs were also executed in a limited host, returning `OK` under plain Luau and Mode 2 (assert, bitwise, clear, ifelseexpr, sort, strconv, stringinterp, tpack).

### Final 12-round interleaved comparison

| Build | Median execution (ms) | Median startup (ms) | Median source bytes | Peak Luau allocation, median (KiB) |
| --- | ---: | ---: | ---: | ---: |
| Plain | 2.958 | 0.002 | 309 | 79.88 |
| Baseline Mode 2, b9dcf69 | 395.42 | 0.381 | 22,656.5 | 603.61 |
| Loader checks, 924c4cf | 405.99 | 0.385 | 24,318 | 603.83 |
| With frame checks, Mode 2 | 382.20 | 0.333 | 28,294.5 | 591.16 |

The 200,000-iteration workload produced the same totals throughout. The final script grew by about 5.6 KB in this test. The timings vary across runs and do not demonstrate a speedup or a Roblox frame-time guarantee. No resistance to reverse engineering was measured. Live data and client-visible behavior remain observable.
