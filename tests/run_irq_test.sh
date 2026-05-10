#!/usr/bin/env bash
# run_irq_test.sh — runs baseline and interrupt-pressure TCP latency tests.
#
# Intended tracer command in another terminal:
#   sudo ./build/trace -t 20000 -o alerts_irq.log
#
# Usage examples:
#   COUNT=10000 ./tests/run_irq_test.sh
#   CORE=0 CLIENT_CORE=1 IRQ_CPU=1 IO_DIR=/var/tmp COUNT=10000 ./tests/run_irq_test.sh
#   RUN_PERF=1 COUNT=10000 ./tests/run_irq_test.sh
#
# The key experiment is not "server noisy-neighbor scheduling". It is:
#   packet processing likely on CLIENT_CORE/IRQ_CPU
#   unrelated device/PMU interrupt pressure also targeted at that CPU
#   tracer reports only same-CPU IRQs inside packet-stage alert windows
set -euo pipefail

CORE=${CORE:-0}
CLIENT_CORE=${CLIENT_CORE:-1}
IRQ_CPU=${IRQ_CPU:-$CLIENT_CORE}
PORT=${PORT:-3490}
COUNT=${COUNT:-10000}
BUILD=${BUILD:-./build}
RUN_PERF=${RUN_PERF:-0}
NOISE_MODE=${NOISE_MODE:-disk}

SERVER="$BUILD/tcp_echo_server"
CLIENT="$BUILD/tcp_flood_client"
IRQ_NOISE="./tests/irq_noise.sh"

for bin in "$SERVER" "$CLIENT"; do
  if [ ! -x "$bin" ]; then
    echo "error: $bin not found — run 'cmake --build build' first" >&2
    exit 1
  fi
done

if [ ! -x "$IRQ_NOISE" ]; then
  echo "error: $IRQ_NOISE not found or not executable" >&2
  exit 1
fi

SERVER_PID=""
IRQ_NOISE_PID=""

cleanup() {
  [ -n "$IRQ_NOISE_PID" ] && kill "$IRQ_NOISE_PID" 2>/dev/null || true
  [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null || true
  wait 2>/dev/null || true
}
trap cleanup EXIT

run_client_once() {
  local label="$1"
  echo ""
  echo "--- $label ---"
  taskset -c "$CORE" "$SERVER" "$PORT" &
  SERVER_PID=$!
  sleep 0.3
  taskset -c "$CLIENT_CORE" "$CLIENT" 127.0.0.1 "$COUNT" "$PORT"
  kill "$SERVER_PID" && wait "$SERVER_PID" 2>/dev/null || true
  SERVER_PID=""
  sleep 0.2
}

print_irq_hint() {
  echo ""
  echo "[hint] To see whether device IRQs are landing on CPU $IRQ_CPU, run:"
  echo "       watch -n 0.5 cat /proc/interrupts"
  echo "[hint] If needed, set a specific IRQ affinity to CPU $IRQ_CPU manually:"
  echo "       echo $((1 << IRQ_CPU)) | sudo tee /proc/irq/<IRQ_NUMBER>/smp_affinity"
  echo "       Be careful: changing IRQ affinity affects the whole machine."
}

echo "=============================================="
echo " eBPF IRQ-Context Packet Latency Test"
echo " server core:       $CORE"
echo " client core:       $CLIENT_CORE"
echo " IRQ/noise target:  $IRQ_CPU"
echo " packets per test:  $COUNT"
echo " noise mode:        $NOISE_MODE"
echo "=============================================="
# print_irq_hint

run_client_once "Baseline: no interrupt pressure"

# Disk/device interrupt pressure run.
echo ""
echo "--- IRQ pressure: $NOISE_MODE noise while client runs ---"
IRQ_CPU="$IRQ_CPU" ./tests/irq_noise.sh "$NOISE_MODE" &
IRQ_NOISE_PID=$!
sleep 0.5
run_client_once "Client under $NOISE_MODE interrupt pressure"
kill "$IRQ_NOISE_PID" && wait "$IRQ_NOISE_PID" 2>/dev/null || true
IRQ_NOISE_PID=""

# Optional perf/PMU interrupt pressure run.
if [ "$RUN_PERF" = "1" ]; then
  echo ""
  echo "--- IRQ pressure: perf sampling while client runs ---"
  DURATION=30 IRQ_CPU="$IRQ_CPU" ./tests/irq_noise.sh perf &
  IRQ_NOISE_PID=$!
  sleep 0.5
  run_client_once "Client under perf interrupt pressure"
  kill "$IRQ_NOISE_PID" && wait "$IRQ_NOISE_PID" 2>/dev/null || true
  IRQ_NOISE_PID=""
fi

echo ""
echo "=============================================="
echo " Done. Compare client p99/max and tracer alerts."
echo "=============================================="
