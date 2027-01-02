"""Compare already-built CLIs on identical trusted fixtures in the pinned Luau VM."""
import argparse
import csv
import statistics
import subprocess
import tempfile
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument("--runner", required=True, type=Path)
parser.add_argument("--build", required=True, action="append", metavar="LABEL=CLI")
parser.add_argument("--rounds", default=16, type=int)
parser.add_argument("--fixture", choices=["scoring", "active", "loop200k"], action="append")
parser.add_argument("--csv", required=True, type=Path)
args = parser.parse_args()
builds = {"plain": None}
for spec in args.build:
    label, path = spec.split("=", 1)
    if label in builds:
        parser.error("duplicate label")
    builds[label] = Path(path).resolve()
if args.rounds < 1:
    parser.error("at least one round is required")

columns = ["file_bytes", "luau_bytes", "compile_ms", "load_ms", "startup_ms",
           "execution_ms", "startup_peak_KiB", "total_peak_KiB", "batch_ms"]
rows = {}
root = Path(__file__).resolve().parent
with tempfile.TemporaryDirectory() as folder, args.csv.open("w", newline="") as stream:
    writer = csv.writer(stream)
    writer.writerow(["fixture", "build", "round", *columns])
    src = Path(folder) / "plain.luau"
    dest = Path(folder) / "generated.luau"
    for fixture in args.fixture or ["scoring", "active"]:
        text = (root / (fixture + ".luau")).read_text()
        src.write_text('print("PROFILE_ENTRY")\n' + text)
        transcript = None
        for iteration in range(args.rounds):
            order = list(builds)
            shift = iteration % len(order)
            order = order[shift:] + order[:shift]
            if (iteration // len(order)) % 2:
                order.reverse()
            for label in order:
                cmd = builds[label]
                if cmd:
                    subprocess.run([cmd, src, dest, "2"], check=True, timeout=30,
                                   stdout=subprocess.DEVNULL)
                out = subprocess.check_output([args.runner.resolve(), dest if cmd else src],
                                              text=True, timeout=30).splitlines()
                metrics = out.pop().split()
                if metrics[0] != "PROFILE" or out[0] != "PROFILE_ENTRY":
                    raise RuntimeError((label, out))
                values = list(map(float, metrics[1:]))
                if fixture == "active":
                    if out[1] != "checksum\t390429" or not out[-1].startswith("01 Four UI updates "):
                        raise RuntimeError((label, out))
                    values.append(float(out[-1].split()[-2]))
                else:
                    if transcript is None:
                        transcript = out
                    expected = "loop\t19997700057\t50000" if fixture == "loop200k" else "ALL TESTS PASSED"
                    if out != transcript or out[-1] != expected:
                        raise RuntimeError((label, out))
                if len(values) != len(columns)-(fixture != "active"):
                    raise RuntimeError(metrics)
                rows.setdefault((fixture, label), []).append(values)
                writer.writerow([fixture, label, iteration, *values] + [""]*(len(columns)-len(values)))
print("Medians", *columns)
for key, data in rows.items():
    print(*key, *(f"{statistics.median(v):.5f}" for v in zip(*data)))
