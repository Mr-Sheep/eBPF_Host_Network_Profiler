# IRQ-context experiment

This experiment is for the revised project direction: kernel packet-stage latency
should be correlated with CPU-local kernel context, not only with ordinary
`sched_switch` events.

## Motivation

The original noisy-neighbor test pins `tcp_echo_server` and `noise` to the same
core. That is still useful for showing application-level scheduler contention,
but it is weak evidence for direct delay inside `ip_rcv -> tcp_v4_rcv`, because
that receive path usually runs in softirq/kernel context and is not normally
preempted by a user task.

The IRQ-context test instead creates unrelated interrupt pressure and checks
whether packet-stage latency alerts overlap with hardware IRQ activity on the
same CPU as the packet-stage interval.

## Files

- `tests/irq_noise.sh`
  - `disk` mode: repeatedly performs disk reads/writes to create block-device
    interrupt activity when the backing storage generates IRQs.
  - `perf` mode: uses high-frequency perf sampling on one CPU to create PMU/NMI
    style interrupt activity. This may require root or lower perf restrictions.

- `tests/run_irq_test.sh`
  - runs baseline and interrupt-pressure versions of the TCP echo benchmark.

## How to run

Terminal 1: start the updated tracer with IRQ tracking:

```bash
sudo ./build/trace -t 20000 -o alerts_irq.log
```

Terminal 2: run the IRQ experiment:

```bash
COUNT=10000 ./tests/run_irq_test.sh
```

Useful overrides:

```bash
CORE=0 CLIENT_CORE=1 IRQ_CPU=1 COUNT=10000 ./tests/run_irq_test.sh
IO_DIR=/var/tmp COUNT=10000 ./tests/run_irq_test.sh
RUN_PERF=1 COUNT=10000 ./tests/run_irq_test.sh
```

## What to look for

In the tracer alert output, focus on IRQs reported during the packet-stage
windows on the same CPU as that stage. Same-CPU IRQ overlap is much stronger
evidence for kernel-stage perturbation than cross-CPU scheduler events.

Example interpretation:

- `hardware IRQs on cpu1 during ip->tcp window: none`
  - no IRQ evidence for that specific interval.

- `hardware IRQs on cpu1 during tcp->do_rcv window: irq entry/exit nvme0q1`
  - a same-CPU hardware interrupt overlapped with the measured packet-stage
    delay, which is plausible kernel-local context.

## Caveats

Disk I/O does not guarantee device IRQs on the packet CPU. On VMs, IRQ routing
and `/proc/irq/*/smp_affinity` determine where interrupts land. Use:

```bash
watch -n 0.5 cat /proc/interrupts
```

to confirm which CPU is receiving interrupts. If needed, manually set a selected
IRQ's affinity to the desired CPU, for example CPU 1:

```bash
echo 2 | sudo tee /proc/irq/<IRQ_NUMBER>/smp_affinity
```

Be careful: IRQ affinity changes affect the whole machine.
