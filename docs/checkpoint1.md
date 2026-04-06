Project Title: eBPF Host Network Profiler
Team: Abrar Murtaza (abraram2), Sharvil Garg (sharvil2), Peter Lu (wenpeng6)

1. Proposal 

https://docs.google.com/document/d/1lclR6l5qrXc6uz_-4H_wkWt2HuRT2LemZJssJ5cN_3Y/edit?usp=sharing 

2. Project Repo

https://github.com/Mr-Sheep/CS523 

3. Questions

3.1 Please describe the technical work you have done.

We implemented a simple eBPF tracing prototype that will help us build packet-delay probes at key points in the Linux network stack. Specifically we set up a libbpf-based project that compiles an eBPF trace, and runs a userspaceloader that reads those events from a ring buffer. 

The current prototype attaches only to tcp_v4_rcv using fentry (since it uses BPF Trampoline that is less costly compared to kprobe) and records basic metadata for each event. 

3.2 Please present your preliminary results. This can be a working example, a performance measurement on the target hardware, or a prototype.

The current system can load an eBPF program into the kernel, attach it to tcp_v4_rcv, and print timestamped events in userspace whenever that function is hit with a very small overhead. This demonstrates that the core mechanism proposed in the project is feasible.

We have not yet completed controlled experiments for correctness or overhead.

3.3 You have discussed the risks in the proposal. Can you review these risks and describe how they are addressed?

One of the risks mentioned in the proposal was overhead, our current approach keeps event payload small and starts with a single hook point. This gives us the chance to validate our design/architecture before enabling more aggressive sampling/adding more expensive analysis.

4. Action Plan

We want to extend the current prototype into a multi-stage packet tracer, the first step would be to add more hook points (ip_rcv,sock_def_readable, sched_switch, etc.)  so that we can measure latency across different layers. 
Implement a trigger mechanism that detects when latency between two stages exceeds a threshold;
Begin controlled testing with synthetic traffic/injected CPU noise
Check whether our system correctly identifies the process responsible for the interference introduced above, and measure the overhead introduced by our tool.

