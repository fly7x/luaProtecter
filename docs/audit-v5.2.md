# FLYX v5.1 audit and v5.2 validation

> Archived for [v5.2 at be08bcd](https://github.com/fly7x/luaProtecter/tree/be08bcdfa1c90f71b8bc776277ce084bd864f7bd). The current build uses the [October VM](../tests/README.md). Its behavior and limits differ.

**Decision.** Use v5.2 for its stricter runtime checks, script-local globals and smaller private settings representation. Treat all behavior delivered in a LocalScript as recoverable. There is no verified basis for ranking v5.2 above October for resistance to decompilation.

| Reference | What was examined |
| --- | --- |
| October 31, 2026 [82dbbf3](https://github.com/fly7x/luaProtecter/commit/82dbbf33e15a9decb13786e0de0b6f78c3a6dd06) | Historical source, executable and freshly generated Mode 2 scripts |
| v5.1 [e86cc19](https://github.com/fly7x/luaProtecter/commit/e86cc196a847590d5e8f838613c4eb6374beccfc) | Starting source, executable, compiler output and freshly generated scripts |
| Reported build `abea7373` | Supplied reconstruction and description only. The exact protected file and recovery transcript were unavailable for independent validation. |
| v5.2 | Changes in this revision. All versions use Luau `6dafc0dd9909efe534c825d1b1184644e1f7a4e4`. |

The reconstructed scoring program matches the live inputs, closure state, scoring rule, printed history and verification arithmetic. The original private setting names and two unused strings are absent. Fresh v5.1 compilation has six prototypes, consistent with the report. No recovery tool was run. One unsuccessful attempt on October and one successful attempt on v5.1 do not measure the difference between them. Guessing a greeting or comparing output file lengths is even less informative.

## Threat model and design

- A recipient can copy a file, inspect it indefinitely, control its execution and change local decisions. Any values needed for local execution are available to that recipient. Neither the publisher nor a LocalScript can enforce a secret on this device.
- The publisher can keep a signing key off the client. An independent verifier with a trusted public key and expected release ID can check the delivered file before import. A check performed entirely inside editable code has no independent root of trust.
- The website accepts untrusted text. Its job is to compile and translate, never to run submitted application logic. The site and its hosting provider see the submitted source. Use the CLI when source must remain on the publisher's machine. Use HTTPS for hosted submissions.
- The requested standalone deployment has no server script. Keep credentials, economic state and authoritative access checks out of it. If a trusted server becomes available later, enforce those decisions there. No server dependency was added.

The production path is the Luau lexer, AST pass, official compiler, translator, instruction compaction, serialization and the generated Luau interpreter. The CLI and website share `Transformer::protect`. The C++ placeholder in `src/vm.cpp` does not execute protected scripts. The tests run the actual generated code in the pinned official VM. The translator depends on Luau internals, so an upstream revision change needs a fresh compatibility run.

Mode 2 retains October's full instruction coverage and entry wrapper, along with the standard Roblox mappings inherited from that generator. October also used a single interpreter behind the entry wrapper. Its array assembly, decoy work, permissive parsing and sampled checks were not restored. October's loader could supply a zero on a missing byte and its arithmetic handlers could substitute numbers for false or absent operands. Its generated scoring program passed, but its output failed the vararg-count assertion in `tests/semantics.luau` and an assertion in `tests/edge_cases.luau`. Replacing the entire runtime would reintroduce tested regressions. Mode 1 remains compact. Hybrid still needs dynamic loading and falls outside the standalone VM guarantees.

## Findings and dispositions

High severity denotes exposure of a required trust boundary or a material release risk. Medium covers correctness, availability or reliance on an unintended host capability. Low covers limited metadata or maintainability. Severity depends on the intended use. Source references use this revision unless the older version is named. Timing effects in this table are qualitative unless a number is given. The benchmark compares complete builds and does not isolate individual changes.

| Severity and finding | Affected code | Evidence, action and residual risk | Cost |
| --- | --- | --- | --- |
| High if secrets are shipped. Self-contained program | `src/transformer.cpp` protect, `src/virtualizer.cpp` 89–257 | The running client has the program, per-build parameters and runtime. The reported reconstruction is consistent with this design. No client secrecy guarantee. Remove unnecessary information before shipping. | More local encoding would add work without moving the trust boundary. |
| High if treated as authentication. Embedded checksums | `src/virtualizer.cpp` 184–224, `tools/release.mjs` | Corruption checks remain useful. Only the independent Ed25519 release step authenticates publisher-controlled bytes. Tested with a real generated file, changed bytes, wrong key, wrong ID and damaged signature. See [signing](vm-v5.md#optional-offline-release-verification). | Signing and verification run offline. No Roblox cost. |
| High if treated as encryption. Instruction and string encodings | `src/isa.hpp` 116–140, `src/translator.cpp` 586–626 | Per-build encoding is shared across functions and strings. No independent secret or security proof. No change to the primitives. Keep required strings public by design. | Startup work per word and per-use string conversion remain. |
| Medium. Reconstructible function structure and control flow | `src/program.cpp`, `src/translator.cpp` 586–629, `src/virtualizer.cpp` 249–307, 522–716 | The running VM needs operands, branch destinations, children and captures. Static inspection confirms the representation. The verifier and dispatch expose semantics. Keep the checks. Live logic remains recoverable. | The verifier scans the program before entry. |
| Low. File shape, IDs, diagnostics and local names | `src/virtualizer.cpp` 40–55, 90–108, 158–232, 761–800 | Mode 2 uses full handlers and 1 KiB frames. Six fixtures and three seeds check size classes and runtime equality. Padding obscures precise length in the wrapper only. Diagnostic IDs, renaming and the version are not security controls. | Up to 1,027 additional framed bytes plus source escaping. Full handlers increase file size. |
| Low. Paired instructions | `src/virtualizer.cpp` 25–39, 435–463, 720–738 | Treat fusion as an optimization. The underlying program still exists. Disabled, immediate and adaptive caching are compared. Budget checks count both instructions. | At most 4,096 cached words, five numeric slots per word plus tables. |
| Medium. Excess settings metadata | `src/ast_pipeline.cpp` 120–286, `src/compiler.cpp` | Read-only primitive settings declared once at the top level can now become locals across closures. Reassignment, loop instances, public tables, aliases, dynamic keys and initializer effects are guarded. Slot and original-source fallbacks can retain metadata. | Scoring shrank from 172 to 155 instruction and auxiliary words. Required constant counts did not change. |
| High in a privileged host. Ambient globals and write-through | v5.1 `src/virtualizer.cpp` 313–382, now 310–363 | The baseline consulted external environments and looked up services at startup. Both modes now use explicit bindings, private global writes and lazy aliases. Mock host reads, writes, service counts and removed accessors are checked. `game`, `shared`, `require` and passed objects still carry real authority. This is not a sandbox for untrusted programs. | No eager service lookups in the mock. First alias use incurs one lookup. Compatibility cost below. |
| Medium. Variable-result validation | `src/verification.cpp` 19–55, 125–186 | v5.1 checked static ranges but did not track an open result list. Following Luau's `BytecodeBuilder::validateVariadic`, v5.2 checks producers, consumers, intervening setup writes and branch entry. Fourteen malformed cases in both VM configurations reject before application execution. | Constant extra tracking during validation. Variable results may legitimately extend past fixed registers. No arbitrary 255-result limit. |
| Medium. Roblox constructor argument rewriting | v5.1 `src/virtualizer.cpp` 447–458 and 592–622, now 561–588 | A mock constructor saw a replacement table and the old special case could drop entries. Removed filtering. A list of 80 entries now keeps identity and an invalid element reaches the simulated constructor and raises an error. Actual engine type handling still needs Studio. | Removes constructor probes, per-call special cases and copying. |
| Medium. Malformed data and resource limits | `src/isa.hpp` 16–24, `src/translator.cpp` 488–521, `src/verification.cpp`, `src/virtualizer.cpp` 225–307 and 487–513 | Bounds, structure, typed operands, closures, branches, budget and exact consumption tested. A 3,515,253-byte source and a 512-function program passed separately. Oversized aggregate data and 513 functions were rejected. A 50-million-step allowance per invocation cannot bound nested invocations, native calls, callbacks, allocations or entire frames. | Runtime work and memory still scale with live data. Peak allocation is not evidence of a leak. |
| Medium. Incomplete or malformed API inputs | v5.1 `src/main.cpp` 52–154, now `src/http.cpp` and `src/main.cpp` 81–151 | Replaced substring extraction and partial reads. The server checks lengths, deadlines, JSON fields, escapes and UTF-8. Socket-pair tests cover truncation, ambiguous lengths, unsupported transfers, limits, timeouts and closed peers. Unicode round-tripped through the local API. | One bounded parse. 64 KiB headers, 16 MiB JSON body, 15 s read deadline, 30 s per send operation. Requests must use a flat object of strings and Content-Length. |
| Medium. Availability under concurrent load | `src/main.cpp` 182–208, `Dockerfile` | The single-client loop still serializes work. Network deadlines do not bound compiler CPU time or process memory. Keep rate, concurrency and process resource limits at the hosting boundary. No load or exhaustion claim. | Slow or very large requests can still delay other users. |
| Medium. Stale editor output | `web/app.js` request lifecycle | A late response restored cleared code in the baseline browser simulation. Clear, edits, mode changes and newer submissions now invalidate old requests. Failed requests leave no previous file ready to copy. Cancellation cannot recall bytes already submitted. | No generated-script cost. |
| Low. Legacy C++ options | `src/transformer.hpp`, `src/virtualizer.hpp` | Some fields were accepted without changing behavior. Retained for source compatibility. Removed misleading internal assignments. Both VM modes always perform validation and scope their globals. | No runtime toggle or new mode. |

## Verification results

The seven CTest suites passed in Release and in a debug build with AddressSanitizer, UndefinedBehaviorSanitizer and leak detection enabled. No sanitizer findings appeared in these runs. The HTTP and sanitizer runs used local socket and leak-check permissions. The [test guide](../tests/README.md) gives build commands.

| Test | Result |
| --- | --- |
| Lexer | Seven existing comment and string regressions passed. |
| VM semantics | Both modes passed the existing fixtures including deep recursion, large functions, extended operands and binary strings. |
| Verifier | 206 execution checks passed. Tests use the project serializer for malformed programs and require explicit rejection diagnostics. A valid zero-length open list also passed. |
| Differential | 216 comparisons passed, plus two scoped-environment checks. Four fixtures × three compiler levels × three seeds × two modes × three cache policies. Adaptive output must match the production transformer. |
| HTTP inputs | Parsing, Unicode, framing, size, timeout and peer-close fixtures passed. |
| Release signatures | Ephemeral Ed25519 keys verified an actual Mode 2 scoring artifact. A single added newline invalidated the signature. No key was shipped. |
| Browser | Mocked request completion, edits, clearing, failure and out-of-order responses passed. No visual browser or production deployment check was made. |

The differential test compares output, return counts, scalar types, exact number bits and string bytes. It covers arithmetic, signed zero, large doubles, NaN, branches, stepped and generic loops, recursive and nested functions, shared and closed upvalues, table operations, metamethods, coroutine suspension, varargs, nil holes, 513 dynamic values, constructor behavior and long binary strings. A separate set of 12 randomized workloads also passed in both VM modes.

### Scoring regression

The original and generated [scoring fixture](../tests/scoring.luau) produced all 12 expected lines. The six intermediate scores were 38, 66, 72, 114, 123 and 147. The verification results were checked independently from the two final scores. Six fresh local API outputs differed in bytes and matched the same complete transcript.

| Input | Score | Verification |
| --- | ---: | ---: |
| A | 147 | 24,922 |
| B | 132 | 24,367 |

Compiler-side counts before delivery, using the unchanged fixture, show which information was removed. The two unused private strings were already absent in v5.1. The new optimization removes extra table operations. It does not remove the scoring rule.

| Mode 2 | Prototypes | Instruction and data words | Constants | String entries | Serialized bytes before framing | Output bytes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| v5.1 | 6 | 172 | 29 | 18 | 1,205 | 42,718 |
| v5.2 | 6 | 155 | 29 | 18 | 1,137 | 41,991 |

### Compatibility limits

A separate diagnostic ran 25 files from the pinned upstream Luau conformance suite in two host configurations with a 768 MiB process limit. Passing required the file to return its success marker. These are selected files under custom runners, not the full upstream suite.

| Host | Plain passing | v5.1 passing among plain passes | v5.2 passing among plain passes |
| --- | ---: | ---: | ---: |
| Extra host functions including dynamic loading and native-test helpers | 20/25 | 15/20 | 9/20 |
| Restricted standalone libraries without those additions or environment accessors | 8/25 | 8/8 | 8/8 |

- The five existing failures under the extended host are `basic`, `calls`, `closure`, `events` and `locals`. The exact cause of every failure remains unresolved. An earlier failure can mask later assertions.
- Six additional files that passed under v5.1 failed on v5.2 in that host. `constructs`, `literals`, `strings`, `utf8` and `vararg` call `loadstring`. `vector_library` calls `is_native_if_supported`. Those functions are unavailable in the scoped VM. All six also failed without protection under the restricted host. The narrower scope is a deliberate compatibility change for nonstandard hosts. Do not count those files as passing.
- The older 18-case workload passed through the local HTTP service in both VM modes with 2,500 callbacks using simulated Roblox objects. This does not test Roblox rendering, device FPS or real engine scheduling. No Studio run was available. The original large UI's Instance/string error remains unreproduced. The constructor and result-list fixes do not establish a cause for it.
- Previously generated files embed their old runtime. Regenerate from the original when testing this revision. In Studio, compare separate Play sessions, watch the real toggle and collect full error traces. Verify service access, custom globals, shared state, sequence inputs and method calls with nil or multiple trailing arguments.

## Measured cost

Each cell is the median of 24 rounds per version and workload in the same Linux workspace. There were 192 runs, each in a fresh pinned Luau state. The order rotates and reverses. Each protected trial generates a fresh Mode 2 script. The benchmark adds the same entry print to every input. The size column measures this instrumented source. The compile column measures Luau source compilation on the client model, excluding the C++ protection step. Load covers `luau_load`. Startup runs from the end of load to the first application print. Execution covers the remainder until return, including test output. The UI batch is a separate internal median of nine timed groups of four non-rendering updates after warmup.

| Workload | Build | Source bytes | Compile ms | Load ms | Startup ms | Execution ms | UI batch ms | Startup peak KiB | Overall peak KiB |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Scoring | Plain | 1,602 | 0.2000 | 0.0237 | 0.0016 | 0.0476 | — | 175.8 | 177.3 |
| Scoring | October | 29,890 | 4.3249 | 0.0821 | 1.7817 | 1.5551 | — | 701.8 | 752.8 |
| Scoring | v5.1 | 42,718 | 4.3708 | 0.0833 | 2.1182 | 0.1821 | — | 590.7 | 606.7 |
| Scoring | v5.2 | 41,991 | 3.7172 | 0.0797 | 1.8018 | 0.2542 | — | 607.7 | 607.7 |
| UI | Plain | 1,214 | 0.1843 | 0.0231 | 0.0017 | 0.4517 | 0.0278 | 159.8 | 159.8 |
| UI | October | 28,438.5 | 4.0129 | 0.0856 | 1.8843 | 216.1860 | 19.4959 | 695.1 | 929.9 |
| UI | v5.1 | 38,574 | 4.0346 | 0.0836 | 1.4377 | 10.5592 | 0.7814 | 588.6 | 645.1 |
| UI | v5.2 | 37,847 | 3.9517 | 0.0845 | 0.8129 | 12.3125 | 0.7534 | 557.9 | 630.3 |

Memory is additional high-water allocation reported by the Luau allocator after library initialization and a full collection. It excludes compiler allocations, other process memory and Roblox resources. The startup and overall peaks each start at the same baseline. The timer and allocator instrument the run. The four-update median was slightly lower than v5.1, but both full execution medians were higher. Scoring peak memory was also slightly higher. Short timings vary with machine load. These results establish neither a general speedup nor real frame rates.

For reproduction use [tests/measure.py](../tests/measure.py) and [tests/profile.cpp](../tests/profile.cpp) with the three release executables. Each historical checkout must use its pinned submodule. From the current checkout after building the targets in the test guide, supply the paths to those binaries.

```sh
python3 tests/measure.py --runner build/profile_vm --rounds 24 --csv build/results.csv \
  --build October=/path/to/october/bin/luaProtecter \
  --build v5.1=/path/to/v51/bin/luaProtecter \
  --build v5.2=build/bin/luaProtecter
```

## Release recommendations

1. Keep Mode 2 as the standalone default for trusted LocalScripts. Do not describe the build as confidential or irreversible. Use private, unpublished input fixtures for independent behavior comparisons.
2. Where provenance matters, sign the exact final file offline and verify it independently before publishing. Generation does not automatically sign the output. Do not upload signing keys to the API.
3. Test in Studio before distributing a larger UI. In particular, scripts relying on environment manipulation, implicit host globals, dynamic loading or accidental constructor argument repair can behave differently.
4. For public hosting, monitor process memory and queue latency. Enforce transport security and deployment limits independently of the VM. The HTTP boundary covers individual requests only.
