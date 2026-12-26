#!/bin/sh
# Lightweight overhead benchmark comparing baseline vs tattle run
# on a 20-subprocess + 200-file-op Python workload.
set -eu

TATTLE_BIN="${1:-./target/release/tattle}"
WORKLOAD='
import os, subprocess, sys, tempfile
with tempfile.TemporaryDirectory() as d:
    for i in range(200):
        p = os.path.join(d, f"f{i}.txt")
        with open(p, "w") as f:
            f.write("data")
        with open(p, "r") as f:
            _ = f.read()
    for _ in range(20):
        subprocess.run([sys.executable, "-c", "pass"], check=True)
'

measure_ms() {
  python3 -c '
import subprocess, sys, time
t0 = time.perf_counter()
subprocess.run(sys.argv[1:], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
print(f"{(time.perf_counter() - t0) * 1000:.1f}")
' "$@"
}

BASE_MS="$(measure_ms python3 -c "$WORKLOAD")"
TRACED_MS="$(measure_ms "$TATTLE_BIN" run -- python3 -c "$WORKLOAD")"

echo "Baseline: ${BASE_MS} ms"
echo "Traced:   ${TRACED_MS} ms"
python3 -c "
base = float('$BASE_MS')
traced = float('$TRACED_MS')
ratio = traced / base if base > 0 else 0.0
print(f'Overhead: +{traced - base:.1f} ms ({ratio:.2f}x)')
"
