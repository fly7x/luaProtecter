# FLYX VM v5.2

> Archived for [v5.2 at be08bcd](https://github.com/fly7x/luaProtecter/tree/be08bcdfa1c90f71b8bc776277ce084bd864f7bd). The current build uses the [October VM](../tests/README.md). Its behavior and limits differ.

Mode 2 produces a single Luau file for a current Roblox LocalScript. It runs without a network request, a server script, a supplied key, or dynamic source loading. Mode 2 is the default in the CLI, website and Transformer API. Hybrid is unchanged and needs dynamic loading.

## What a recipient can learn

**Treat the logic you ship to the client as recoverable.** A recipient has the interpreter and everything needed to execute it. The compiler can eliminate data that the program never needs. It cannot hide observable behavior, UI text or Roblox API names required at runtime. Keep credentials and authoritative permission checks out of a LocalScript. If the whole application must run locally, keep its decisions cosmetic or otherwise safe for a player to change.

### What changed in v5.2

See the [audit and measurements](audit-v5.2.md) for the October comparison, test results and compatibility limits. Both VM modes now use a list of standard Luau and Roblox globals, private global assignments and lazy service aliases. They do not import arbitrary host globals, dynamic loaders or host environment accessors. Explicitly shared objects, services and modules retain their capabilities. Run only trusted source.

The verifier checks variable-length argument and return lists before execution. The runtime passes sequence constructor arguments through unchanged. Small, read-only settings declared once at the top level can become local values even when nested functions read them. The changes preserve the version 5 instruction format and existing encoding.

### What changed in v5.1

The October 31 generator (82dbbf3) included its full instruction set for every Mode 2 script. The v5 generator (6cb464a) specialized its interpreter, verifier and candidate instruction pairs for each program. This disclosed which operations could occur. For example, the website's greeting produced four dispatch cases and a constant return produced two.

Mode 2 now emits the full interpreter, verifier and pair table with an entry wrapper. It stores the program and a four-byte length inside a checked frame rounded up to a multiple of 1,024 bytes. The generated file uses fixed-width byte escapes. Programs in the same size range use the same amount of source text for the same generator settings. The loader rejects a damaged frame, invalid padding or extra data before running the program. The inner instruction format remains version 5.

This removes two clues from the wrapper at the cost of larger files and additional startup work. The approximate size is visible and the exact length, executed instructions and required strings remain available to the client. Mode 1 keeps the compact, specialized interpreter. Neither mode runs a second interpreter inside the first.

The website ships the example greeting as its default input. A correct prediction of that greeting alone says little about reconstruction of a new script. Tests check semantics, data elimination, output structure and corruption handling. They do not measure time to reconstruct a program.

## What leaves the compiler

The official lexer still handles comments and Luau directives. The additional AST pass uses local binding identity to find private records. It skips tables that are returned, passed to another function, aliased, iterated, used as a method receiver or indexed dynamically. A local with a matching spelling in another scope has its own classification.

Dot accesses and constant string indices share the same private key, including escaped spellings. Small records with distinct, literal initializers and no captured references can become local variables. This lets Luau fold constant expressions. Other eligible records use numeric slots, including records shared by nested closures. Unreferenced fields can lose literal values and nested static data. The compiler preserves calls, computed keys and their effects. If extra locals exceed Luau's limits, the compiler retries with slots before falling back to the original input. A private key that is also a UI label or other visible value can still appear in the program.

The translator builds instructions with separate operands, auxiliary data and target labels. It follows both edges of conditionals and retains calls and their possible effects. It removes unreachable instructions, unused child functions and unreferenced constants. After compaction it recalculates field widths and branch offsets. The generated verifier and interpreter use the assembler's assigned opcode values directly.

For a small example, the default compiler can reduce the following private settings and calculation to the result `73`. The test checks that no constant pool entries remain.

```luau
local config = {factor = 7, offset = 3, note = "unused", active = true}
if config.active then return config.factor * 10 + config.offset end
return 0
```

Returning `config` itself would expose the keys and values to the caller. The optimization deliberately skips that case.

## Status of the 29 review items

| Items | What v5.2 does | Remaining limit |
| --- | --- | --- |
| 01–02, 07–08 | Keeps the existing reversible byte and string encoding. Short strings are resolved on demand and cached per call. | Values required on the client can be recovered. No confidentiality claim is made for the encoding. |
| 03–04 | Uses a single bounded binary literal and a Luau buffer. Checks the full program before the first application instruction. | Startup still processes the whole payload. The VM must retain executable instructions. |
| 05–06 | Mode 2 includes every handler. Both modes dispatch on the assigned byte directly. | Handler behavior is observable. |
| 09 | Prunes unused constants and functions and lowers eligible private records. | Live metadata, required strings, constants and control flow remain available to the program. |
| 10–12 | Treats paired instructions as a speed optimization. Removes the unused timer and deterministic decoy path. | Different build IDs, local names and opcode assignments do not prove stronger protection. |
| 13 | Fails closed on payload checksum errors. Optional detached signatures authenticate an exact release during a trusted publishing step. | Client-side checks cannot establish publisher identity if the client controls the verifier. |
| 14–17 | Replaces redundant header tests, dead state and periodic spot checks with exact header checks, complete structural validation and frozen instruction storage. | The verifier checks the issued program's structure. A modified interpreter is outside that guarantee. |
| 18 | Freezes program tables, function metadata, code, constant pools, child lists and operand arrays. Keeps mutable execution state separate. | User values, live captures, cache counters and the runtime remain mutable. |
| 19–22 | Verifies every read against the remaining bytes, requires exact consumption, enforces aggregate limits, and rejects unknown tags and invalid values. | Roblox and the device can impose smaller limits. |
| 23–25 | Checks opcodes, register and constant ranges, field types, branch destinations, child links and capture counts before dispatch. Emits errors with a build ID and word offset when available. | Structural checks cannot prove application correctness or make untrusted code safe to execute. |
| 26, 28 | Marks instruction starts and branch targets. Pairing skips inline data and never crosses a jump destination. Tests exercise immediate, adaptive and disabled caching. | Only adaptive caching is used in released scripts. Coverage is finite. |
| 27 | Counts both instructions in each pair. Reports exhaustion of the 50 million instruction allowance per invocation. | Nested calls, future callbacks and native API work have separate costs. This is no global CPU or frame-time guarantee. |
| 29 | Removes dead payload data and uses compact key operands where possible. Only Mode 1 removes unused handlers. | Mode 2 adds the full runtime and up to 1,027 framing bytes. |

## Compatibility and limits

Previously generated files include their own VM and keep running independently. The v5 loader accepts its own format only. Regenerate from the original source. Keep a private original for debugging and compare against it in Studio.

| Resource | Maximum |
| --- | ---: |
| Serialized VM payload | 8 MiB |
| Functions including the root | 512 |
| Instruction and auxiliary words | 500,000 total, 250,000 per function |
| Constants | 100,000 total, 10,000 per function |
| String data | 4 MiB total, 100,000 bytes per string |
| Cached words | 4,096 total, 1,024 per function |
| Cached strings | 64 values up to 64 bytes per active call |

The output requires `buffer` and `table.freeze`. Error locations refer to the generated file. Exact stack depth, environment manipulation and garbage collection can differ from ordinary Luau. A suspended call can keep its short-string cache alive. Test the real toggle and inspect frame times on the target device.

## Optional offline release verification

This step is for a publisher who needs to detect a changed or substituted file before importing it. It does not change the generated script or require Node on Roblox or Render. Skip it if you only need the standalone output.

Use a private Ed25519 key stored outside the repository and distribute the matching public key through a trusted channel. With Node 18+ and OpenSSL installed, the following example creates a fresh key pair in a new local directory. Use a new release ID for each release and keep the signing key private.

```sh
umask 077
keydir=$(mktemp -d "$HOME/flyx-keys.XXXXXXXX")
openssl genpkey -algorithm Ed25519 -out "$keydir/private.pem"
openssl pkey -in "$keydir/private.pem" -pubout -out "$keydir/public.pem"
node tools/release.mjs sign build/output.luau release-001 "$keydir/private.pem"
node tools/release.mjs verify build/output.luau release-001 "$keydir/public.pem"
```

Signing creates `build/output.luau.sig` and refuses to overwrite it. The signature binds the release ID, byte count and SHA-256 digest with a fixed format identifier. Verify the exact bytes with an independently known release ID and public key before publishing. Copying through an editor or changing line endings can change the bytes. A signature does not prevent copying, protect a leaked key or enforce a decision inside a LocalScript.

See the [test instructions](../tests/README.md) for the build and comparison procedure.
