# eBPF Host Network Profiler
Team: Abrar Murtaza (abraram2), Sharvil Garg (sharvil2), Peter Lu (wenpeng6)

## Setup

Dependencies: 

```sh
apt -y install build-essential cmake libbpf-dev clang bpftool clang-format
```

```sh
mkdir build && cd build
cmake ..
make
```

-----

## Abstract

Current network profiling tools (traceroute, mtr) trace packet latency but often do not explain the underlying “why” of tail latency events. Our project aims to build an eBPF-based tool that correlates packet delay with system events like cache misses and context switches in real-time. We want to design and implement a conditional snapshot mechanism that queries hardware counters when there’s high latency events, such that we can provide real-time root-cause analysis for network jitter while keeping a negligible system overhead.

## Questions

### 2.1 What is the research problem?

How to find the root-cause of a network jitter caused by CPU noise.

### 2.2 Why is this problem important?

Latency-sensitive systems, for example robot control, could fail due to rare jitter spikes; current tools usually show that latency occurred but do not provide insights into the cause of such jitters. A tool that helps with “why jitter” can help shorten debug cycles. 

### 2.3 Why is this problem hard?

There are a few factors that made this problem hard: 
1. Packet timestamps alone does not show the reason for the delay;
2. Constantly monitoring hardware metrics with tracing can add significant overhead;
3. It is nontrivial to validate the causality between a delay and its potential causes;
4. Packets having high latency are only known after the event causing the delay has passed and means that using high latency packets as triggers is not possible. 

### 2.4 What is your high-level idea to solve the problem?

Configure a continuous, low-overhead ring buffer using perf_event_open to sample system-wide metrics (context switches, cache misses). Use eBPF to timestamp packets at critical checkpoints across host network stack (driver, IP, TCP, socket), calculating per-layer latency in real-time. If any segment’s latency exceeds a threshold, trigger the analysis tool to look back into the ring buffer and correlate the delay with system events that occurred during that specific processing stage.

### 2.5 What are the concrete steps you plan to take to validate the feasibility?

Probe building: record metrics related to the delay
Trigger building: logic to be triggered if latency is greater than a threshold
Testing: create a program that introduce noise and other stress testing traffic
Validation: valid that the tool correctly identifies the PID of the cause of noise

### 2.6 What are your success metrics that can be fairly evaluated?

Correctness: attribution accuracy in controlled environments where the reported cause matches the injected cause
Performance: low CPU utilization and low packet latency introduced by the tool

### 2.7 What are the related papers and their relevance? Please list three papers.

- Fast Packet Processing with eBPF and XDP: Concepts, Code, Challenges, and Applications. https://dl.acm.org/doi/abs/10.1145/3371038

  Relevance: fundamental survey of the XDP and potential hook points to use.

- Performance Implications of Packet Filtering with Linux eBPF. https://ieeexplore.ieee.org/abstract/document/8493077

  Relevance: establishes a baseline overhead. The paper also provided evidence that eBPF can run at high rates.

- eBPF: A New Approach to Cloud-Native Observability, Networking and Security for Current (5G) and Future Mobile Networks (6G and Beyond). https://ieeexplore.ieee.org/abstract/document/10138542 

  Relevance: motivates future industry needs for our system (real-time, low-overhead)

Other tools that are related to this project:
- https://github.com/cilium/pwru
- https://github.com/bpftrace/bpftrace 
- https://www.man7.org/linux/man-pages/man2/perf_event_open.2.html
- https://blog.cloudflare.com/introducing-ebpf_exporter/



### 2.8 What are the prior experiences you have with regards to solving the problem?

Members of this group have backgrounds in system, security, and networking. We’ve previously taken related courses like (CS438 computer networking) and have experience working on Linux kernel modules. This gives us sufficient background in working with Linux host network stack.

### 2.9 What are the risks to carry out this project (e.g., in terms of time)?

Some events can be hard to prove causally, need to think of how to report information back to the user
Overhead risks if conditional sampling is being triggered too often, need to think of rate limiting, especially under heavy loads.

### 2.10 What are the resources (e.g., hardware, human subjects, etc) you would need?

1-2 Linux servers (machines) with root access
Traffic generator

2.11 Concrete Example 

- Experimental Setup
  - Program A (latency critical) runs on Core 0
  - Program B (heavy background job) runs on Core 0

- Flight Recorder
  - Monitors system context
  - Every sched_switch (context switch), eBPF writes to a per-core ring buffer: [Timestamp, Old_PID, New_PID, LLC_Cache_Misses]

- Packet’s Journey 
  - Program A is running and eBPF hooks record the timestamps of packet X’s journey across the network layers:
  - T0 (XDP / Driver Layer): packet X arrives at the NIC
  - T1 (IP / TCP Layer): packet X passes through ip_rcv and tcp_v4_rcv
  - T2 (Context Switch): OS decides to context switch to Program B, flight recorder logs this event
  - T3 (Socket / App Layer): Program A resumes, packet X finally reaches sock_def_readable

- Root Cause Analysis
  a. Consider at T3, if T3 - T1 > predefined_threshold, then trigger a lookup into the flight recorder ring buffer to find if Program B’s preemption and/or cache misses caused network jitter
  b. Sample Output for Packet X:
    - Packet: Program A, TCP Port 1234
    -Total Latency: 150us
    - Delay Location: Between TCP layer and socket handoff
    - Cause: Program B preempted Program A’s packet processing for 140us, and subsequently inflicted a x% spike in cache misses
- Industry use cases:
  - Use eBPF to measure things like run-queue latency so they can show when a host is being CPU-starved: https://netflixtechblog.com/noisy-neighbor-detection-with-ebpf-64b1f4b3bbdd
  - Finding where packets get dropped: https://blog.cloudflare.com/lost-in-transit-debugging-dropped-packets-from-negative-header-lengths/
