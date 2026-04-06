#!/usr/bin/env bash
# run_test.sh — runs baseline and noisy-neighbor TCP latency tests.
#
# Usage:
#   ./tests/run_test.sh            # defaults
#   CORE=2 COUNT=5000 ./tests/run_test.sh
#
# Run  sudo ./build/trace  in another terminal to capture eBPF events.
set -euo pipefail

CORE=${CORE:-0}
CLIENT_CORE=${CLIENT_CORE:-1}
PORT=${PORT:-3490}
COUNT=${COUNT:-1000}
BUILD=${BUILD:-./build}

SERVER="$BUILD/tcp_echo_server"
CLIENT="$BUILD/tcp_flood_client"
NOISE="$BUILD/noise"

for bin in "$SERVER" "$CLIENT" "$NOISE"; do
  if [ ! -x "$bin" ]; then
    echo "error: $bin not found — run 'cmake --build build' first" >&2
    exit 1
  fi
done

SERVER_PID=""
NOISE_PID=""

cleanup() {
  [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null || true
  [ -n "$NOISE_PID" ]  && kill "$NOISE_PID"  2>/dev/null || true
  wait 2>/dev/null || true
}
trap cleanup EXIT

echo "======================================"
echo " eBPF Noise-Injection Latency Test"
echo " server + noise pinned to core $CORE"
echo " client pinned to core $CLIENT_CORE"
echo " packets per test: $COUNT"
echo "======================================"

# ── 1. Baseline ──────────────────────────────────────────────────
echo ""
echo "--- Baseline (no noise) ---"
taskset -c "$CORE" "$SERVER" "$PORT" &
SERVER_PID=$!
sleep 0.3

taskset -c "$CLIENT_CORE" "$CLIENT" 127.0.0.1 "$COUNT" "$PORT"

kill "$SERVER_PID" && wait "$SERVER_PID" 2>/dev/null || true
SERVER_PID=""
sleep 0.2

# ── 2. Cache-thrashing noise ─────────────────────────────────────
echo ""
echo "--- Cache-thrashing noise ---"
taskset -c "$CORE" "$SERVER" "$PORT" &
SERVER_PID=$!
taskset -c "$CORE" "$NOISE" cache &
NOISE_PID=$!
sleep 0.3

taskset -c "$CLIENT_CORE" "$CLIENT" 127.0.0.1 "$COUNT" "$PORT"

kill "$NOISE_PID" && wait "$NOISE_PID" 2>/dev/null || true
NOISE_PID=""
kill "$SERVER_PID" && wait "$SERVER_PID" 2>/dev/null || true
SERVER_PID=""
sleep 0.2

# ── 3. CPU-burn noise ────────────────────────────────────────────
echo ""
echo "--- CPU-burn noise ---"
taskset -c "$CORE" "$SERVER" "$PORT" &
SERVER_PID=$!
taskset -c "$CORE" "$NOISE" cpu &
NOISE_PID=$!
sleep 0.3

taskset -c "$CLIENT_CORE" "$CLIENT" 127.0.0.1 "$COUNT" "$PORT"

kill "$NOISE_PID" && wait "$NOISE_PID" 2>/dev/null || true
NOISE_PID=""
kill "$SERVER_PID" && wait "$SERVER_PID" 2>/dev/null || true
SERVER_PID=""

echo ""
echo "======================================"
echo " Done. Compare p50/p99/max across the"
echo " three runs above."
echo "======================================"
