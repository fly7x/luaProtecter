// Exercise the real browser request handlers without sending source off-device.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { runInNewContext } from "node:vm";

const elements = {};
const html = readFileSync(new URL("../web/obfuscator.html", import.meta.url), "utf8");
for (const [, id] of html.matchAll(/\bid="(\w+)"/g)) {
    elements[id] = {value: "", addEventListener(event, listener) {
        const previous = this[event];
        this[event] = () => { previous?.(); listener(); };
    }};
}
const { source, output, mode, protectButton, clearButton, status } = elements;
mode.value = "2";
const pending = [];
runInNewContext(readFileSync(new URL("../web/app.js", import.meta.url), "utf8"), {
    document: {getElementById: id => elements[id]},
    TextEncoder, AbortController,
    fetch(url, opts) {
        assert.equal(url, "/api/obfuscate");
        assert.equal(opts.cache, "no-store");
        assert.equal(opts.redirect, "error");
        assert.deepEqual(JSON.parse(opts.body), {code: source.value, mode: mode.value});
        // Deliver late responses even after cancellation.
        return new Promise(resolve => pending.push(data => resolve({text: async () => JSON.stringify(data)})));
    }
});

source.value = "print(1)";
const first = protectButton.onclick();
clearButton.onclick();
pending.shift()({success: true, code: "cleared script"});
await first;
assert.equal(output.value, "", "Clear must discard late responses");
assert.equal(status.textContent, "Ready");

source.value = "print(2)";
const older = protectButton.onclick();
const newer = protectButton.onclick();
pending.pop()({success: true, code: "newest"});
await newer;
pending.shift()({success: true, code: "old"});
await older;
assert.equal(output.value, "newest");

const failed = protectButton.onclick();
pending.shift()({success: false, error: "compile error"});
await failed;
assert.equal(output.value, "");
assert.equal(status.textContent, "compile error");

for (const [field, event] of [[source,"input"], [mode,"change"]]) {
    const work = protectButton.onclick();
    field[event]();
    pending.shift()({success: true, code: "stale"});
    await work;
    assert.equal(output.value, "");
}
