# Luau runtime checks

Build from the project root with the pinned Luau submodule checked out.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON
cmake --build build --target luaProtecter comment_tests runtime_tests -j2
ctest --test-dir build --output-on-failure
```

The comment test covers lexer regressions. The VM test runs the original Luau program and generated Mode 1 and Mode 2 programs in fresh sandboxed Luau states. It checks return values as well as assertions so an early loader exit fails. A generated fixture exercises 100 table literals and more than 255 distinct keys. Three seeds check that the output changes and that the test marker is absent from the emitted source. These checks do not measure resistance to reverse engineering.

## Comparing performance

Use the same input files with every build. The CLI defaults to Mode 2.

```sh
build/bin/luaProtecter tests/active.luau build/active-protected.luau 2
build/bin/luaProtecter tests/runtime.luau build/runtime-protected.luau 2
```

Run the original and generated scripts separately in the same Luau runtime or as LocalScripts in separate Roblox Studio Play sessions. In Studio, keep the place, graphics settings, and frame cap fixed.

- `active.luau` measures four consecutive updates to 128 simulated UI rows. It takes the median of nine timed batches after a warmup. The expected checksum is 390429. It excludes rendering and scheduling.
- `runtime.luau` prints seven samples of a branch loop and a loop calling a small local function. The compiler can inline the latter. Both columns are in milliseconds.

Alternate run order and compare medians over multiple independently generated outputs. Timers inside the script exclude startup. To evaluate real frame drops, measure the actual workload with an independent, unprotected frame monitor.

## Scope

The bundled VM uses internal instruction format 4. Existing generated scripts include their own interpreter. The browser API, default mode and Hybrid path are unchanged. Only short strings are cached, up to 64 entries of at most 64 bytes per active function call. A suspended call may retain its cache until it finishes. Keep credentials and authoritative decisions on the server.

Exact source locations, stack limits, environment manipulation and weak-table collection timing can differ from plain Luau. Passing these tests does not establish full engine compatibility.
