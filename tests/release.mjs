import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import { readFileSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const cli = fileURLToPath(new URL("../tools/release.mjs", import.meta.url));
const dir = mkdtempSync(join(tmpdir(), "luaprotec-release-"));
try {
    const artifact = join(dir, "script.luau");
    const original = "return 'test'\n";
    writeFileSync(artifact, original);
    for (const name of ["one", "two"]) {
        const { privateKey, publicKey } = generateKeyPairSync("ed25519");
        writeFileSync(join(dir, name + ".pem"), privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 });
        writeFileSync(join(dir, name + ".pub"), publicKey.export({ type: "spki", format: "pem" }));
    }
    function check(expected, action, key, release = "1.0", target = artifact) {
        const result = spawnSync(process.execPath, [cli, action, target, release, join(dir, key)], { encoding: "utf8" });
        assert.equal(result.status, expected, result.stdout + result.stderr);
    }
    check(0, "sign", "one.pem");
    assert.equal(readFileSync(artifact, "utf8"), original);
    check(0, "verify", "one.pub");
    check(1, "sign", "two.pem");
    check(1, "verify", "two.pub");
    check(1, "verify", "one.pub", "1.1");
    check(1, "verify", "one.pem");
    writeFileSync(artifact, original.replace("test", "TEST"));
    check(1, "verify", "one.pub");
    writeFileSync(artifact, original);
    const signature = readFileSync(artifact + ".sig");
    signature[0] ^= 1;
    writeFileSync(artifact + ".sig", signature);
    check(1, "verify", "one.pub");
    writeFileSync(artifact + ".sig", signature.subarray(0, 63));
    check(1, "verify", "one.pub");
    if (process.argv[2]) {
        const source = fileURLToPath(new URL("./scoring.luau", import.meta.url));
        const target = join(dir, "protected.luau");
        const build = spawnSync(process.argv[2], [source, target, "2"], {encoding: "utf8"});
        assert.equal(build.status, 0, build.stderr);
        check(0, "sign", "one.pem", "scoring-1", target);
        check(0, "verify", "one.pub", "scoring-1", target);
        writeFileSync(target, readFileSync(target, "utf8") + "\n");
        check(1, "verify", "one.pub", "scoring-1", target);
    }
} finally {
    rmSync(dir, { recursive: true, force: true });
}
