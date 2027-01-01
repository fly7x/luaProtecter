# October VM 6 and Luau tests

This release builds on the [October rollback](https://github.com/fly7x/luaProtecter/commit/1baef3efa3831a46b400a734c78fa1f73e013a74) of [82dbbf3](https://github.com/fly7x/luaProtecter/commit/82dbbf33e15a9decb13786e0de0b6f78c3a6dd06). Mode 2 remains the default and wraps the same full interpreter as Mode 1. Hybrid still requires a dynamic loader. Existing files carry their original interpreter. Generate a new file to use these changes.

## What leaves the compiler

- [Private data](../src/private_data.cpp) tracks local bindings, aliases, direct calls and simple table factories. With a closed set of known uses, the compiler can replace named fields with numeric slots, fold literal reads including nested settings, and drop unused static data. An unknown use, observable table key, reassignment or escape can prevent the transformation. Do not rely on any individual field being removed.
- The same pass can remove unused local functions and inline small calculations. Inlining may change stack traces. The compiler retries without inlining on Luau compilation errors.
- [Translation](../src/translator.cpp) emits referenced constants and child functions, shares identical numbers and strings within each function, and preserves floating-point bit patterns. The VM path still uses the official lexer, preserves string contents and ignores optimization and native mode directives.
- [Runtime](../src/virtualizer.cpp) retains the October payload layout in four parts, build-specific opcode map, full handler set, checksums and sampled checks. Format 6 adds explicit upvalue closing, generic loop preparation and the loop result count. Loader and bytecode must match. The loader freezes program tables and reports malformed package errors. Sampled checks can miss corruption. They do not establish publisher identity.

The reader of a standalone file has the logic needed to run it. Removing source data limits what travels with the script. Readers can still infer formulas, reconstruct behavior and observe values used at runtime. No resistance time was measured. Keep credentials and decisions requiring trust out of LocalScripts.

## Running the checks

Use the pinned Luau submodule. Node enables the release-signature and web request checks.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON
cmake --build build --target luaProtecter comment_tests runtime_tests differential_tests http_tests profile_vm -j2
ctest --test-dir build --output-on-failure
```

The local Release suite and a separate AddressSanitizer and UndefinedBehaviorSanitizer build with leak detection each passed 21/21 tests. The seven comparisons under `ctest --test-dir build -L v5_compatibility` all failed on the October rollback. They now pass with corrected nil and variable result handling, temporary register reuse, closure lifetimes, loop handling, recursive calls and global bindings. The tests include the 10,000-call fixture and simulated sequence constructors. The earlier v5 verifier test in [v5/verification.cpp](v5/verification.cpp) still requires its own [v5 checkout](https://github.com/fly7x/luaProtecter/tree/be08bcdfa1c90f71b8bc776277ce084bd864f7bd).

- `vm_privacy` changes private names and unused data and requires identical translated programs and generated files with fixed seeds. It also compares a constant calculation with its literal result. Production requests still choose fresh seeds.
- The scoring, record and calculation checks compare prints and return values with plain Luau across two modes, three seeds and five source headers. The scoring transcript includes 147 and 132, verification values 24922 and 24367, and all six history entries.
- `vm_october_output` pins both complete format 6 scoring files at seed 1. The old fingerprints are recorded at the rollback commit. Behavioral comparisons run separately.
- `vm_rejection` rejects 114 damaged samples across both modes, covering a changed data digit, truncations, trailing data, an old format version and a cyclic child reference. This is a sample of invalid inputs. It does not establish complete bytecode validation.
- The HTTP smoke test outside CTest passed 18 benchmark cases with 2,500 callbacks in each of the default, explicit Mode 1 and explicit Mode 2 runs using mocked Roblox services. The original Instance argument error and actual Studio behavior remain unverified.

The following counts come from the translator before packaging, using seed 1 and the same input for each comparison.

| Fixture | Version | Functions | Code and auxiliary words | Constant slots | Distinct strings | Serialized bytes |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| private_records | October rollback | 8 | 218 | 67 | 17 | 1924 |
| private_records | VM 6 | 5 | 100 | 13 | 1 | 632 |
| scoring | October rollback | 5 | 212 | 69 | 21 | 1741 |
| scoring | VM 6 | 4 | 195 | 37 | 15 | 1329 |

## Compatibility and limits

The VM gives each script its own global table with selected Luau and Roblox bindings. Services load on demand. Custom host globals, environment accessors and dynamic loaders are unavailable. Shared objects, Roblox modules and services still carry their real permissions. Run only trusted code. Signed 16-bit jump overflow now fails the build. The per-call instruction limit raises an error. Deep recursion and large result lists can still exhaust memory.

In a separate exploratory run of 25 Luau conformance files under a restricted local harness, eight completed on plain Luau. All eight also completed with Mode 2, including a retry of the sort test with a longer timeout. The other 17 failed even on plain Luau in this harness, which lacks some host functions and test setup. The protected upstream pcall stress test hit the harness memory limit of 768 MiB. These results do not establish general compatibility.

In a local 16-round comparison of the active fixture, four simulated UI updates took a median 0.028 ms in plain Luau, 21.023 ms with the October rollback and 6.266 ms with VM 6. The median VM 6 startup took 1.279 ms and the peak Luau allocation was about 913 KiB. These figures exclude Roblox rendering and scheduling. The simulated workload still has substantial overhead.

## Comparing performance

Use the same input files with every build. The CLI defaults to Mode 2.

For a local comparison with unprotected Luau, run the following command on the trusted fixtures in this repository. Repeat the `--build` argument with additional labels and paths to include other binaries. The runner requires an entry print added to each input by the driver. It measures loading, startup, execution, VM allocator peaks and the UI workload's internal timer. The CSV preserves the individual samples. The [archived v5.2 audit](../docs/audit-v5.2.md) describes the measurement method.

```sh
python3 tests/measure.py --runner build/profile_vm --build current=build/bin/luaProtecter --rounds 24 --csv build/measure.csv
```

To generate individual scripts without the timing marker, use the CLI directly.

```sh
build/bin/luaProtecter tests/active.luau build/active-protected.luau 2
build/bin/luaProtecter tests/runtime.luau build/runtime-protected.luau 2
build/bin/luaProtecter tests/callbacks.luau build/callbacks-protected.luau 2
```

Run the original and generated scripts separately in the same Luau runtime or as LocalScripts in separate Roblox Studio Play sessions. In Studio, keep the place, graphics settings, and frame cap fixed.

- `active.luau` measures four consecutive updates to 128 simulated UI rows. It takes the median of nine timed batches after a warmup. The expected checksum is 390429. It excludes rendering and scheduling.
- `callbacks.luau` measures 1,024 short calls per batch. It discards two warmup batches and reports the median of nine timed batches. The expected checksum is 468377.
- `runtime.luau` prints seven samples of a branch loop and a loop calling a small local function. The compiler can inline the latter. Both columns are in milliseconds.

Alternate run order and compare medians over multiple independently generated outputs. Timers inside the script exclude startup. To evaluate real frame drops, measure the actual workload with an independent, unprotected frame monitor.

## Measuring a toggle in Roblox Studio

Put `toggle_monitor.luau` in StarterPlayerScripts as a separate **unprotected** LocalScript. Open Output. Enable only the original version of the UI and press Play. Leave the feature off until the prompt, then turn it on for the rest of the test. Stop Play and repeat with just the protected UI. Use the same place, camera, and graphics settings in each run.

The monitor reports 10 seconds off, a 5-second transition, and 10 seconds on. Compare the ON frame times, including the 95th percentile, across separate Play sessions. The SWITCH window includes your reaction time. Repeat each test a few times to check for variation. Frame time includes rendering and other scripts.
