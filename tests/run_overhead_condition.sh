#!/usr/bin/env bash
# run_overhead_condition.sh — run exactly one workload condition for overhead / threshold tests.
#
# Purpose:
#   Use one workload condition per tracer run so the tracer's end-of-run summary
#   (runtime, alerts emitted, alerts/sec) lines up with one experiment row.
#
# Typical usage with no tracer:
#   CONDITION=baseline COUNT=100000 ./tests/run_overhead_condition.sh
#
# Typical usage with tracer in another terminal:
#   # Terminal 1:
#   sudo ./build/trace -t 20000 -o alerts_baseline_20us.log
#   # Terminal 2:
#   CONDITION=baseline COUNT=100000 ./tests/run_overhead_condition.sh
#   # Then Ctrl-C Terminal 1 shortly after the workload finishes.
#
# Conditions:
#   baseline  - server + client only
#   cpu       - CPU-burn noise process co-located with server/noise CPU
#   cache     - cache-thrashing noise process co-located with server/noise CPU
#   disk      - disk/device pressure using tests/irq_noise.sh disk
#
# Config env vars:
#   BUILD=./build
#   PORT=3490
#   COUNT=100000
#   CORE=0              server CPU
#   CLIENT_CORE=1       client CPU
#   NOISE_CPU=$CORE     CPU for cpu/cache noise process
#   IRQ_CPU=$CLIENT_CORE CPU for disk-noise process; does NOT pin hardware IRQs
#   REPS=1              number of repeated client runs for same condition
#   WARMUP_SEC=0.3      wait after server/noise start before client
#   COOLDOWN_SEC=0.2    wait after cleanup
#   IO_DIR=/tmp         passed to irq_noise.sh disk if set
#   IO_MB=256           passed to irq_noise.sh disk if set
set -euo pipefail

CONDITION=${CONDITION:-baseline}
BUILD=${BUILD:-./build}
PORT=${PORT:-3490}
COUNT=${COUNT:-100000}
CORE=${CORE:-0}
CLIENT_CORE=${CLIENT_CORE:-1}
NOISE_CPU=${NOISE_CPU:-$CORE}
IRQ_CPU=${IRQ_CPU:-$CLIENT_CORE}
REPS=${REPS:-1}
WARMUP_SEC=${WARMUP_SEC:-0.3}
COOLDOWN_SEC=${COOLDOWN_SEC:-0.2}

SERVER="$BUILD/tcp_echo_server"
CLIENT="$BUILD/tcp_flood_client"
NOISE="$BUILD/noise"
IRQ_NOISE="./tests/irq_noise.sh"

SERVER_PID=""
NOISE_PID=""

cleanup() {
  if [ -n "${NOISE_PID:-}" ]; then
    kill "$NOISE_PID" 2>/dev/null || true
    wait "$NOISE_PID" 2>/dev/null || true
    NOISE_PID=""
  fi
  if [ -n "${SERVER_PID:-}" ]; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
    SERVER_PID=""
  fi
}
trap cleanup EXIT INT TERM

need_exec() {
  local f="$1"
  if [ ! -x "$f" ]; then
    echo "error: $f not found or not executable — run 'cmake --build build' first" >&2
    exit 1
  fi
}

case "$CONDITION" in
  baseline|cpu|cache|disk) ;;
  *)
    echo "error: unknown CONDITION=$CONDITION" >&2
    echo "valid: baseline, cpu, cache, disk" >&2
    exit 1
    ;;
esac

need_exec "$SERVER"
need_exec "$CLIENT"
if [ "$CONDITION" = "cpu" ] || [ "$CONDITION" = "cache" ]; then
  need_exec "$NOISE"
fi
if [ "$CONDITION" = "disk" ]; then
  need_exec "$IRQ_NOISE"
fi

now_ns() { date +%s%N; }
ns_to_sec() {
  awk -v ns="$1" 'BEGIN { printf "%.6f", ns / 1000000000.0 }'
}

print_header() {
  echo "=================================================="
  echo " CS523 overhead / threshold workload condition"
  echo " condition:        $CONDITION"
  echo " server core:      $CORE"
  echo " client core:      $CLIENT_CORE"
  if [ "$CONDITION" = "cpu" ] || [ "$CONDITION" = "cache" ]; then
    echo " noise core:       $NOISE_CPU"
  fi
  if [ "$CONDITION" = "disk" ]; then
    echo " disk-noise CPU:   $IRQ_CPU  (process pin only; hardware IRQs may land elsewhere)"
    echo " disk IO_DIR:      ${IO_DIR:-/tmp}"
    echo " disk IO_MB:       ${IO_MB:-256}"
  fi
  echo " packets/run:      $COUNT"
  echo " repetitions:      $REPS"
  echo " build dir:        $BUILD"
  echo "=================================================="
}

start_noise_if_needed() {
  case "$CONDITION" in
    baseline)
      ;;
    cpu|cache)
      echo "[setup] starting $CONDITION noise on CPU $NOISE_CPU"
      taskset -c "$NOISE_CPU" "$NOISE" "$CONDITION" &
      NOISE_PID=$!
      ;;
    disk)
      echo "[setup] starting disk pressure process on CPU $IRQ_CPU"
      echo "[note] IRQ_CPU pins only the disk-noise process. Check /proc/interrupts for actual IRQ CPU."
      IRQ_CPU="$IRQ_CPU" IO_DIR="${IO_DIR:-/tmp}" IO_MB="${IO_MB:-256}" "$IRQ_NOISE" disk &
      NOISE_PID=$!
      ;;
  esac
}

run_one_rep() {
  local rep="$1"
  echo ""
  echo "--- condition=$CONDITION rep=$rep/$REPS ---"

  start_noise_if_needed

  echo "[setup] starting echo server on CPU $CORE, port $PORT"
  taskset -c "$CORE" "$SERVER" "$PORT" &
  SERVER_PID=$!
  sleep "$WARMUP_SEC"

  local start_ns end_ns dur_ns
  start_ns=$(now_ns)
  echo "[workload] start_ns=$start_ns"
  echo "[workload] running client on CPU $CLIENT_CORE for $COUNT packets"
  taskset -c "$CLIENT_CORE" "$CLIENT" 127.0.0.1 "$COUNT" "$PORT"
  end_ns=$(now_ns)
  dur_ns=$((end_ns - start_ns))
  echo "[workload] end_ns=$end_ns"
  echo "[workload] duration_sec=$(ns_to_sec "$dur_ns")"

  cleanup
  sleep "$COOLDOWN_SEC"
}

print_header
overall_start_ns=$(now_ns)
echo "[overall] start_ns=$overall_start_ns"

for rep in $(seq 1 "$REPS"); do
  run_one_rep "$rep"
done

overall_end_ns=$(now_ns)
overall_dur_ns=$((overall_end_ns - overall_start_ns))
echo ""
echo "=================================================="
echo " Workload condition complete"
echo " condition:             $CONDITION"
echo " overall_end_ns:        $overall_end_ns"
echo " overall_duration_sec:  $(ns_to_sec "$overall_dur_ns")"
echo ""
echo " If a tracer was running, stop it now with Ctrl-C."
echo " Record tracer threshold, runtime_sec, alerts emitted, and alerts/sec."
echo "=================================================="
