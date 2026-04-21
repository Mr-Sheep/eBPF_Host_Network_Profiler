#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#include "events.h"

char LICENSE[] SEC("license") = "GPL";

/* ── ring buffers ────────────────────────────────────────────────── */

struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 1 << 24);
} events SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 1 << 22);
} sched_events SEC(".maps");

/* ── helpers ─────────────────────────────────────────────────────── */

static __always_inline void emit_packet_event(struct sk_buff *skb,
                                              __u32 stage) {
  struct packet_event *e;

  e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
  if (!e)
    return;

  e->ts_ns = bpf_ktime_get_ns();
  e->cpu = bpf_get_smp_processor_id();
  e->pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
  e->stage = stage;
  e->skb_addr = (__u64)skb;
  bpf_get_current_comm(e->comm, sizeof(e->comm));

  bpf_ringbuf_submit(e, 0);
}

/* ── packet hooks ────────────────────────────────────────────────── */

SEC("fentry/ip_rcv")
int BPF_PROG(handle_ip_rcv, struct sk_buff *skb) {
  emit_packet_event(skb, STAGE_IP_RCV);
  return 0;
}

SEC("fentry/tcp_v4_rcv")
int BPF_PROG(handle_tcp_v4_rcv, struct sk_buff *skb) {
  emit_packet_event(skb, STAGE_TCP_V4_RCV);
  return 0;
}

SEC("fentry/tcp_v4_do_rcv")
int BPF_PROG(handle_tcp_v4_do_rcv, struct sock *sk, struct sk_buff *skb) {
  emit_packet_event(skb, STAGE_TCP_V4_DO_RCV);
  return 0;
}

/* ── scheduler hook (flight recorder) ──────────────────────────── */
SEC("tp_btf/sched_switch")
int BPF_PROG(handle_sched_switch, bool preempt, struct task_struct *prev,
             struct task_struct *next) {
  struct sched_event *e;

  e = bpf_ringbuf_reserve(&sched_events, sizeof(*e), 0);
  if (!e)
    return 0;

  e->ts_ns = bpf_ktime_get_ns();
  e->cpu = bpf_get_smp_processor_id();
  e->prev_pid = prev->pid;
  e->next_pid = next->pid;
  bpf_probe_read_kernel_str(e->prev_comm, sizeof(e->prev_comm), prev->comm);
  bpf_probe_read_kernel_str(e->next_comm, sizeof(e->next_comm), next->comm);

  bpf_ringbuf_submit(e, 0);
  return 0;
}
