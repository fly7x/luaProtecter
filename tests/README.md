# October VM 6 and Luau tests

This release builds on the [October rollback](https://github.com/fly7x/luaProtecter/commit/1baef3efa3831a46b400a734c78fa1f73e013a74) of [82dbbf3](https://github.com/fly7x/luaProtecter/commit/82dbbf33e15a9decb13786e0de0b6f78c3a6dd06). Mode 2 remains the default and wraps the same full interpreter as Mode 1. Hybrid still requires a dynamic loader. Existing files carry their original interpreter. Generate a new file to use these changes.

## What leaves the compiler

- [Private data](../src/private_data.cpp) tracks local bindings, aliases, direct calls and simple table factories. With a closed set of known uses, the compiler can replace named fields with numeric slots, fold literal reads including nested settings, and drop unused static data. An unknown use, observable table key, reassignment or escape can prevent the transformation. Do not rely on any individual field being removed.
- The same pass can remove unused local functions and inline small calculations. Inlining may change stack traces. For unmarked programs the compiler retries without inlining on Luau compilation errors.
- [Translation](../src/translator.cpp) emits referenced constants and child functions, shares identical numbers and strings within each function, and preserves floating-point bit patterns. The VM path still uses the official lexer, preserves string contents and ignores optimization and native mode directives.
- [Runtime](../src/virtualizer.cpp) retains the October payload layout in four parts, build-specific opcode map, full handler set, checksums and sampled checks. Format 6 adds explicit upvalue closing, generic loop preparation and the loop result count. Loader and bytecode must match. The loader validates operands while reading the instruction stream, checks child ownership and freezes program tables. It uses the standard Luau buffer library for temporary validation flags. Sampled checks can miss corruption. They do not establish publisher identity.

The reader of a standalone file has the logic needed to run it. Removing source data limits what travels with the script. Readers can still infer formulas, reconstruct behavior and observe values used at runtime. No resistance time was measured. Keep credentials and decisions requiring trust out of LocalScripts.

## Which calculations can stay off the client?

[Static evaluation](../src/static_values.cpp) considers private top-level Luau functions where the compiler can account for all calls. It can replace a pure calculation with its result, or compute a function's initial steps and give the remaining code just the values it uses. A final reachability check removes helpers that were only used for that work.

A runtime choice can still select between precomputed results. For example, the player can choose a price tier in a menu. When the choices are fixed, the client can receive prices without the calculation used to set them. The choice still happens in the LocalScript. The prices are visible to its reader.

The pass operates on the parsed syntax tree. It has no Luau execution state, module loader, service access or system calls to evaluate input. It models selected operations on small integers, booleans, strings, private closures and simple tables. It assumes standard Luau behavior for direct calls to `math.min`, `math.max` and two-argument `table.insert` when those bindings appear unmodified. The compiler leaves unsupported work in the VM. Some limits include 16 direct call sites, a 64-element numeric loop index domain, 256 iterations per folded loop and a shared work budget per compilation. Generated data can increase file size and affect startup.

When only one calculation reads a selector, the compiler can replace its private labels with the corresponding results at the declaration. This keeps the original evaluation order even when the caller is a callback. Shared selectors retain their labels. A short arithmetic helper may use a writable local when the expression reads it exactly once and every other argument is a numeric literal.

## Require removal before distribution

Place one `--!compiletime functionName` comment per function before any code. See [the table and callback fixture](compiletime.luau). The name must identify one non-exported top-level `local function`. Only the named declaration is covered. A nested function with the same name is a separate binding.

The VM compiler checks after static evaluation and reachability analysis, before runtime inlining. A marked function must be gone, either because its uses were evaluated or because it was unreachable. A partially evaluated function, alias passed to a live callback, unsupported calculation or exhausted budget can prevent removal. In that case the build fails. Hybrid rejects the directive. With an unfamiliar deployment, first check that `--!compiletime missing` followed by a newline and `return 1` fails. Earlier versions can ignore the comment.

A marked call with fixed inputs can return a fresh array or record built by a private calculation. The compiler rejects cycles, shared references and captured tables as results. The emitted data can be larger than its recipe. A client can recover every emitted result, infer an equivalent formula, inspect runtime behavior or modify the program. The build service receives the submitted source. This check does not authenticate the file or make client-side decisions trustworthy.

The guard tests compare two different implementations that agree for the inputs the caller supplies. In both modes and at each of three fixed seeds, they must produce identical complete files. Changing a selected result must change the file. This tests whether the specific implementations remain distinguishable. An equivalent client program can still produce all the same results. The test measures neither time to reconstruct behavior nor resistance relative to a commercial product.

## Running the checks

Use the pinned Luau submodule. Node enables the release-signature and web request checks.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON
cmake --build build --target luaProtecter comment_tests runtime_tests differential_tests vm_validation http_tests profile_vm -j2
ctest --test-dir build --output-on-failure
```

The local Release suite and a separate AddressSanitizer and UndefinedBehaviorSanitizer build with leak detection each passed 31/31 tests. The [VM 6 validation log](../docs/vm6-checks.md) records per-change checks and limitations. The seven comparisons under `ctest --test-dir build -L v5_compatibility` all failed on the October rollback. They now pass with corrected nil and variable result handling, temporary register reuse, closure lifetimes, loop handling, recursive calls and global bindings. The tests include the 10,000-call fixture and simulated sequence constructors. The earlier v5 verifier test in [v5/verification.cpp](v5/verification.cpp) still requires its own [v5 checkout](https://github.com/fly7x/luaProtecter/tree/be08bcdfa1c90f71b8bc776277ce084bd864f7bd).

- `vm_specialization` checks complete outputs, the absence of selected formula operands, removal of unreachable helpers and fallback on a very large loop.
- `vm_compiletime` checks fresh data on repeated calls, nested calculations, condition effects, rejected live or ambiguous functions, table ownership, malformed directives and directives inside strings.
- `vm_projection` checks single-use and shared choices, an unsupported call after a supported call, a captured operand changed by a metamethod, and fixed-seed output equality with changed-result controls.
- `vm_closed_values`, `vm_finite_inputs`, `vm_static_fallbacks` and `vm_live_inputs` compare original and generated behavior on stateful closures, fresh and aliased tables, changing attributes, reassigned globals, variable returns and callbacks that mutate a calculation in progress.
- `vm_privacy` changes private names and unused data and requires identical translated programs and generated files with fixed seeds. It also compares a constant calculation with its literal result. Production requests still choose fresh seeds.
- The scoring, record and calculation checks compare prints and return values with plain Luau across two modes, three seeds and five source headers. The scoring transcript includes 147 and 132, verification values 24922 and 24367, and all six history entries.
- `vm_october_output` pins both complete format 6 scoring files at seed 1. The old fingerprints are recorded at the rollback commit. Behavioral comparisons run separately.
- `vm_rejection` rejects 132 damaged samples across both modes, including truncations, stale versions, invalid child relationships, malformed arrays and inactive opcode metadata.
- `vm_validation` tests translation boundaries and 47 malformed programs across three seeds and both modes. Each contains a host call followed by an early return and then a fault. Every fault must be rejected before the host call. Positive controls must execute exactly once. This is a sample of invalid inputs.
- `vm_portable_ops` compares floor division, vector results and operator metamethods, and checks the output syntax contract. `vm_ui_errors` checks caught and uncaught errors, including a standalone [navigation LocalScript](studio_hub.luau) with a mock host. To try it in Studio, put the LocalScript in StarterPlayerScripts, click Open tab, then set the Tab string attribute to Missing and click again. The second click should raise a nil-index error for Visible.
- The HTTP smoke test outside CTest passed 18 benchmark cases with 2,500 callbacks in each of the default, explicit Mode 1 and explicit Mode 2 runs using mocked Roblox services. The original Instance argument error and actual Studio behavior remain unverified.

The following counts come from the translator before packaging, using seed 1 and the same input for each comparison.

| Fixture | Version | Functions | Code and auxiliary words | Constant slots | Distinct strings | Serialized bytes |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| private_records | October rollback | 8 | 218 | 67 | 17 | 1924 |
| private_records | VM 6 | 5 | 100 | 13 | 1 | 632 |
| scoring | October rollback | 5 | 212 | 69 | 21 | 1741 |
| scoring | VM 6 | 4 | 195 | 37 | 15 | 1329 |
| closed_values | VM 6 at 68215b0 | 5 | 178 | 29 | 10 | 1093 |
| closed_values | VM 6 with static evaluation | 2 | 152 | 22 | 6 | 863 |
| finite_inputs | VM 6 at 68215b0 | 5 | 174 | 21 | 2 | 1001 |
| finite_inputs | VM 6 at 1305070 | 5 | 169 | 25 | 2 | 1017 |
| finite_inputs | VM 6 with single-use selectors | 5 | 153 | 23 | 2 | 935 |

## Compatibility and limits

The VM gives each script its own global table with selected Luau and Roblox bindings. Services load on demand. Custom host globals, environment accessors and dynamic loaders are unavailable. Shared objects, Roblox modules and services still carry their real permissions. Run only trusted code. Signed 16-bit jump overflow now fails the build. The per-call instruction limit raises an error. Deep recursion and large result lists can still exhaust memory.

At the previous VM 6 revision (68215b0), in a separate exploratory run of 25 Luau conformance files under a restricted local harness, eight completed on plain Luau. All eight also completed with Mode 2, including a retry of the sort test with a longer timeout. The other 17 failed even on plain Luau in this harness, which lacks some host functions and test setup. The protected upstream pcall stress test hit the harness memory limit of 768 MiB. These results do not establish general compatibility.

In the earlier 16-round comparison at 68215b0 of the active fixture, four simulated UI updates took a median 0.028 ms in plain Luau, 21.023 ms with the October rollback and 6.266 ms with VM 6. The median VM 6 startup took 1.279 ms and the peak Luau allocation was about 913 KiB. These figures exclude Roblox rendering and scheduling. The simulated workload still has substantial overhead.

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

- `loop200k.luau` runs 200,000 arithmetic and branch iterations. Select it with `--fixture loop200k`. The default fixtures remain scoring and active.
- `active.luau` measures four consecutive updates to 128 simulated UI rows. It takes the median of nine timed batches after a warmup. The expected checksum is 390429. It excludes rendering and scheduling.
- `callbacks.luau` measures 1,024 short calls per batch. It discards two warmup batches and reports the median of nine timed batches. The expected checksum is 468377.
- `runtime.luau` prints seven samples of a branch loop and a loop calling a small local function. The compiler can inline the latter. Both columns are in milliseconds.

Alternate run order and compare medians over multiple independently generated outputs. Timers inside the script exclude startup. To evaluate real frame drops, measure the actual workload with an independent, unprotected frame monitor.

## Measuring a toggle in Roblox Studio

Put `toggle_monitor.luau` in StarterPlayerScripts as a separate **unprotected** LocalScript. Open Output. Enable only the original version of the UI and press Play. Leave the feature off until the prompt, then turn it on for the rest of the test. Stop Play and repeat with just the protected UI. Use the same place, camera, and graphics settings in each run.

The monitor reports 10 seconds off, a 5-second transition, and 10 seconds on. Compare the ON frame times, including the 95th percentile, across separate Play sessions. The SWITCH window includes your reaction time. Repeat each test a few times to check for variation. Frame time includes rendering and other scripts.
