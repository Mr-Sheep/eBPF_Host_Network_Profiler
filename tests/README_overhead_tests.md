# CS523 overhead / threshold test workflow

This script runs exactly one workload condition at a time.
NOTE: "conservative" and "sensitive" thresholds are likely system dependent

## Workflow

### 1. No-tracer baseline

```bash
CONDITION=baseline CORE=0 CLIENT_CORE=1 COUNT=100000 ./tests/run_overhead_condition.sh
```

Record the client's min/p50/p90/p99/max/avg.

### 2. Tracer with conservative threshold

Terminal 1:

```bash
sudo ./build/trace -t 40000 -o alerts_overhead_baseline_100us.log
```

Terminal 2:

```bash
CONDITION=baseline CORE=0 CLIENT_CORE=1 COUNT=100000 ./tests/run_overhead_condition.sh
```

Run tracer tool first, then immediately run workload. After the workload finishes, immediately stop the tracer with Ctrl-C and record:

- threshold_ns
- runtime_sec
- alerts emitted
- alert_rate_per_sec
- client min/p50/p90/p99/max/avg

### 3. Tracer with sensitive threshold

Terminal 1:

```bash
sudo ./build/trace -t 20000 -o alerts_overhead_baseline_20us.log
```

Terminal 2:

```bash
CONDITION=baseline CORE=0 CLIENT_CORE=1 COUNT=100000 ./tests/run_overhead_condition.sh
```

This shows how a lower threshold changes alert volume and possible output overhead.

### 4. Optional noisy conditions

Application noisy-neighbor condition:

```bash
CONDITION=cpu CORE=0 CLIENT_CORE=1 NOISE_CPU=0 COUNT=100000 ./tests/run_overhead_condition.sh
```

Disk-pressure condition:

```bash
CONDITION=disk CORE=1 CLIENT_CORE=0 IRQ_CPU=0 COUNT=100000 ./tests/run_overhead_condition.sh
```

For disk pressure, remember: `IRQ_CPU` only pins the disk-noise process. Actual
hardware IRQ placement must be interpreted using `/proc/interrupts` and the
tracer's stage CPU / IRQ output.

