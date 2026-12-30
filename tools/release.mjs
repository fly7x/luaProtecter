// Optional, local release step. Never ship the private key or invoke this from
// the obfuscation endpoint. Verification requires an independently trusted key.
import { createHash, createPrivateKey, createPublicKey, sign, verify } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";

function run([action, artifact, release, keyFile, ...rest]) {
    if (!["sign", "verify"].includes(action) || !artifact || !release || !keyFile || rest.length) {
        throw new Error("Usage: node tools/release.mjs sign|verify script.luau release-id key.pem");
    }
    if (!/^[a-zA-Z0-9._-]{1,128}$/.test(release)) throw new Error("Invalid release ID");
    const file = readFileSync(artifact);
    if (!file.length) throw new Error("Empty artifact");
    const digest = createHash("sha256").update(file).digest("hex");
    const message = Buffer.from(JSON.stringify(["luaProtecter/release/v1", release, file.length, digest]));
    const pem = readFileSync(keyFile);
    const signatureFile = artifact + ".sig";
    if (action === "sign") {
        const key = createPrivateKey(pem);
        if (key.asymmetricKeyType !== "ed25519") throw new Error("Expected an Ed25519 private key");
        // Exclusive create prevents replacing an existing signature by mistake.
        writeFileSync(signatureFile, sign(null, message, key), { flag: "wx" });
        console.log("Signed", release, digest);
    } else {
        if (!pem.includes("-----BEGIN PUBLIC KEY-----")) throw new Error("Expected a public key");
        const key = createPublicKey(pem);
        if (key.asymmetricKeyType !== "ed25519") throw new Error("Expected an Ed25519 public key");
        const signature = readFileSync(signatureFile);
        if (signature.length !== 64 || !verify(null, message, key, signature)) {
            throw new Error("Signature verification failed");
        }
        console.log("Verified", release, digest);
    }
}

try {
    run(process.argv.slice(2));
} catch (error) {
    console.error(error.message);
    process.exitCode = 1;
}
