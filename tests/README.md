# October VM rollback and Luau tests

The generated interpreter, translator, instruction set, bytecode and obfuscator match [82dbbf3](https://github.com/fly7x/luaProtecter/commit/82dbbf33e15a9decb13786e0de0b6f78c3a6dd06). Both modes include the same interpreter. Mode 2 adds an entry wrapper and remains the default. Hybrid still needs dynamic loading.

The rollback retains the official Luau lexer, compiler error messages, build size checks, HTTP request handling, browser cancellation and optional offline release signing. The VM path ignores `--!optimize` and `--!native` comments as October did. Passing these through to the compiler could break the scoring script. It preserves `--!strict`, string contents and token boundaries. The public API still chooses a new seed for each request.

## Test results

Build with the pinned Luau submodule. The full test run includes the known differences below and returns a nonzero status.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON
cmake --build build --target luaProtecter comment_tests runtime_tests differential_tests http_tests profile_vm -j2
ctest --test-dir build --output-on-failure
```

Nine checks passed and seven failed in the full local Release run with Node installed. Use `ctest --test-dir build -L v5_compatibility --output-on-failure` to see the seven comparisons separately. All seven failed at the same first assertion or error when linked against an independent build of October. The first failure can prevent later assertions in the same test from running.

| Check | Observed behavior on October and the rollback |
| --- | --- |
| `vm_semantics`, `diff_semantics` | A call with nil values returned the wrong variable argument count. |
| `vm_large` | A table literal produced incorrect fields in a function with many constants. |
| `vm_recursion` | The VM exhausted the stack during 10,000 recursive calls. |
| `diff_edge_cases` | The combined fixture raised an assertion. The specific source assertion remains unidentified. |
| `diff_constructors` | A simulated sequence constructor received a different argument table. |
| `diff_environment` | The loader accessed the simulated host at startup. The October VM can also read and write host globals. |

The passing checks cover comment handling, a hot loop with large field indices, binary strings, input diagnostics and limits, the complete scoring transcript, October output, HTTP requests, offline release signatures and browser request handling. The last two require Node. The verifier test in [v5/verification.cpp](v5/verification.cpp) depends on the removed v5 serializer and verifier. Run that test in a checkout of [be08bcd](https://github.com/fly7x/luaProtecter/tree/be08bcdfa1c90f71b8bc776277ce084bd864f7bd) with its matching CMake configuration.

The scoring check compares prints and return values against plain Luau across two modes, three seeds and five source headers. It checks scores 147 and 132, verification values 24922 and 24367, and all six history entries. The October output check compares the entire generated file for seed 1 in each mode with reference hashes from 82dbbf3.

A separate local comparison matched 36 of 36 generated files byte for byte using `scoring`, `active`, `callbacks`, `semantics`, `edge_cases` and `runtime`, both modes and seeds 1, 0x5acd5a13 and 0xffffffff. The reference used the same Luau submodule and explicitly selected the mode. This tests output parity only. A separate mock of Roblox services passed 18 benchmark cases and 2,500 callbacks with default mode, explicit Mode 1 and explicit Mode 2. Studio performance and the reported trading build remain unverified.

In a 16-round local comparison using `measure.py`, the median four-update batch took 0.028 ms in plain Luau, 0.723 ms in v5.2 and 20.793 ms after rollback. This measures a simulated workload without rendering or scheduling. Actual frame times depend on the device and experience.

## Client limits

Both builds ship the logic needed to execute the script. A file match or a successful benchmark cannot measure resistance to reconstruction. October uses checksums and sampled instruction checks. It lacks v5.2's complete program verifier and restricted global bindings. Use only trusted input and keep credentials and authoritative decisions out of client code. Already generated scripts retain their own VM until regenerated.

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
