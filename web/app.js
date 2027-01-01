const source = document.getElementById("source");
const output = document.getElementById("output");
const status = document.getElementById("status");
const modeEl = document.getElementById("mode");
const modeHint = document.getElementById("modeHint");

function setStatus(text, state) {
    if (!status) return;
    status.textContent = text;
    status.className = state || "";
}

function updateHint() {
    if (!modeHint || !modeEl) return;
    const m = modeEl.value;
    if (m === "hybrid") {
        modeHint.textContent = "mode: hybrid · encrypted payload · loadstring · POST /api/obfuscate";
    } else if (m === "1") {
        modeHint.textContent = "mode: 1 · compact VM · verified bytecode · POST /api/obfuscate";
    } else {
        modeHint.textContent = "mode: 2 · full VM with entry wrapper · verified bytecode · POST /api/obfuscate";
    }
}

if (modeEl) {
    modeEl.addEventListener("change", updateHint);
    updateHint();
}

if (source) {
    let active;
    function discardOutput() {
        active?.abort();
        active = undefined;
        output.value = "";
        setStatus("Ready");
    }
    source.addEventListener("input", discardOutput);
    if (modeEl) modeEl.addEventListener("change", discardOutput);

    document.getElementById("protectButton").onclick = async () => {
        discardOutput();
        if (!source.value.trim()) {
            setStatus("Paste source first", "error");
            return;
        }
        const mode = (modeEl && modeEl.value) || "2";
        const request = new AbortController();
        active = request;
        setStatus("Protecting (" + mode + ")…", "busy");
        try {
            const res = await fetch("/api/obfuscate", {
                signal: request.signal,
                method: "POST",
                cache: "no-store",
                redirect: "error",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ code: source.value, mode: mode })
            });
            const text = await res.text();
            if (request !== active) return;
            let data;
            try {
                data = JSON.parse(text);
            } catch {
                throw new Error("Bad server response");
            }
            if (!data.success || typeof data.code !== "string" || !data.code)
                throw new Error(data.error || "Protect failed");
            output.value = data.code;
            setStatus("Done [" + (data.mode || mode) + "] — " + new TextEncoder().encode(data.code).length + " bytes", "done");
        } catch (e) {
            if (request === active) setStatus(String(e.message || e), "error");
        } finally {
            if (request === active) active = undefined;
        }
    };

    document.getElementById("copyButton").onclick = async () => {
        if (!output.value) return;
        await navigator.clipboard.writeText(output.value);
        setStatus("Copied to clipboard", "done");
    };

    document.getElementById("clearButton").onclick = () => {
        source.value = "";
        discardOutput();
    };

    source.addEventListener("keydown", (e) => {
        if (e.key === "Tab") {
            e.preventDefault();
            discardOutput();
            const start = source.selectionStart;
            const end = source.selectionEnd;
            source.value = source.value.slice(0, start) + "    " + source.value.slice(end);
            source.selectionStart = source.selectionEnd = start + 4;
        }
    });
}
