# Luau runtime checks

Build from the project root with the pinned Luau submodule checked out.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON
cmake --build build --target luaProtecter comment_tests runtime_tests verification_tests differential_tests http_tests profile_vm -j2
ctest --test-dir build --output-on-failure
```

The comment test covers lexer regressions. The VM test runs the original Luau program and generated Mode 1 and Mode 2 programs in fresh sandboxed Luau states. It checks return values as well as assertions so an early loader exit fails. Fixtures exercise 100 table literals, more than 255 distinct keys, binary strings, jumps into a loop tail, and closures sharing the same instructions. Three seeds check that the output changes and that the test marker is absent from the emitted source. These checks do not measure resistance to reverse engineering.

The verification test builds valid programs and malformed fixtures using the same serializer. It exercises every shortened prefix of a small program, bad lengths, invalid tags, branch and capture boundaries, the execution budget, cache transitions, long jumps, and elimination of private settings. It requires either a numeric return marker or a specific diagnostic. The release signing test runs when Node is installed and uses ephemeral Ed25519 keys in a temporary directory.

The differential test runs four fixtures in fresh sandboxed Luau states. It checks the complete scoring transcript and compares printed output and scalar return values across compiler levels 0, 1 and 2, three seeds, both VM modes and three cache policies. The constructor test uses stand-ins for engine types. Separate checks verify private global assignments and lazy service lookups. The verifier test includes malformed open argument and result lists. The HTTP tests use local socket pairs. Node 18+ enables offline signing and browser request tests, including late responses after Clear.

## Checking what Mode 2 discloses

The verification test compares six small programs across three build seeds. Within one size range all files must have the same length. At a fixed seed the verifier, pair table and interpreter must match across different programs. The test also covers the two sides of the first two frame boundaries, damaged padding, trailing data and truncation.

The private-record fixtures compare compiler constants and entire fixed-seed outputs. Changing only the private field names and discarded settings must leave the output identical. Additional fixtures check quoted keys, closures, aliases, computed indices, initializer side effects and crowded functions. The production API continues to pick a fresh seed for each request.

For a separate behavior comparison, use a new, non-sensitive script that takes several inputs. Keep the source and expected results separate from the generated file. Compare outputs on additional inputs as well as the initial example. A matching printed message by itself does not verify the original implementation.

## Comparing performance

Use the same input files with every build. The CLI defaults to Mode 2.

For a local comparison with unprotected Luau, run the following command on the trusted fixtures in this repository. Repeat the `--build` argument with additional labels and paths to include other binaries. The runner requires an entry print added to each input by the driver. It measures loading, startup, execution, VM allocator peaks and the UI workload's internal timer. The CSV preserves the individual samples. See the [audit](../docs/audit-v5.2.md) for the precise definitions and results.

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

## Scope

The bundled VM uses [internal instruction format 5](../docs/vm-v5.md). Existing generated scripts include their own interpreter. The browser API keeps the same inputs and outputs. Responses use `Cache-Control: no-store`. Mode 2 stays the default and Hybrid is unchanged. The VM caches up to 64 strings of at most 64 bytes per active function call. A suspended call may retain its cache until it finishes. Keep credentials and authoritative decisions out of LocalScripts.

Frequently executed functions can reuse frozen numeric operands and run common instruction pairs together. The operand cache holds at most 4,096 instruction words per generated script, with five numeric slots per word plus table overhead. It applies to functions of up to 1,024 words. Larger functions and functions that do not fit in the remaining budget keep the regular interpreter. Both paths count individual instructions for the per-call limit. The loader verifies the whole program before execution.

Exact source locations, stack limits, environment manipulation and weak-table collection timing can differ from plain Luau. Passing these tests does not establish full engine compatibility.
