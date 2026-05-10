#!/usr/bin/env bash
# irq_noise.sh — generate same-host interrupt pressure for the eBPF profiler.
#
# Modes:
#   disk  : repeated direct-ish disk reads/writes to create block-device IRQs
#   perf  : high-frequency perf sampling on one CPU to create PMU/NMI activity
#
# This script is best-effort: whether the resulting IRQs land on the packet CPU
# depends on the VM/kernel/device IRQ affinity. Check /proc/interrupts and the
# tracer's IRQ alert output to confirm.
set -euo pipefail

MODE=${1:-disk}
IRQ_CPU=${IRQ_CPU:-${CPU:-1}}
IO_DIR=${IO_DIR:-/tmp}
IO_FILE=${IO_FILE:-$IO_DIR/cs523_irq_noise_file.$$}
IO_MB=${IO_MB:-256}
PERF_FREQ=${PERF_FREQ:-9999}
DURATION=${DURATION:-30}

cleanup() {
  rm -f "$IO_FILE" 2>/dev/null || true
}
trap cleanup EXIT

case "$MODE" in
  disk)
    echo "[irq_noise] disk mode on CPU $IRQ_CPU, file=$IO_FILE, size=${IO_MB}MB" >&2
    echo "[irq_noise] Tip: use a disk-backed IO_DIR, not tmpfs, if possible." >&2
    while true; do
      # Try direct I/O first to avoid measuring only page cache behavior. If the
      # filesystem does not support O_DIRECT, fall back to buffered + fdatasync.
      if ! taskset -c "$IRQ_CPU" dd if=/dev/zero of="$IO_FILE" bs=1M count="$IO_MB" oflag=direct status=none 2>/dev/null; then
        taskset -c "$IRQ_CPU" dd if=/dev/zero of="$IO_FILE" bs=1M count="$IO_MB" conv=fdatasync status=none 2>/dev/null || true
      fi

      if ! taskset -c "$IRQ_CPU" dd if="$IO_FILE" of=/dev/null bs=1M iflag=direct status=none 2>/dev/null; then
        taskset -c "$IRQ_CPU" dd if="$IO_FILE" of=/dev/null bs=1M status=none 2>/dev/null || true
      fi
    done
    ;;

  perf)
    if ! command -v perf >/dev/null 2>&1; then
      echo "error: perf not found" >&2
      exit 1
    fi
    echo "[irq_noise] perf mode on CPU $IRQ_CPU, freq=$PERF_FREQ Hz, duration=${DURATION}s" >&2
    # This may require sudo/perf_event_paranoid settings. It creates PMU/NMI-like
    # sampling activity on the selected CPU.
    perf record -F "$PERF_FREQ" -C "$IRQ_CPU" -o /tmp/cs523_perf_irq_noise.data -- sleep "$DURATION" >/dev/null 2>&1 || true
    ;;

  *)
    echo "usage: IRQ_CPU=1 $0 {disk|perf}" >&2
    exit 1
    ;;
esac
