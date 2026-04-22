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

/* ── socket owner tracking ──────────────────────────────────────── */

struct sock_owner {
  __u32 pid;
  char comm[TASK_COMM_LEN];
};

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 4096);
  __type(key, __u64);
  __type(value, struct sock_owner);
} sock_owners SEC(".maps");

/* ── helpers ─────────────────────────────────────────────────────── */

static __always_inline void emit_packet_event(struct sk_buff *skb,
                                              __u32 stage, struct sock *sk) {
  struct packet_event *e;

  e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
  if (!e)
    return;

  e->ts_ns = bpf_ktime_get_ns();
  e->cpu = bpf_get_smp_processor_id();
  e->pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
  e->stage = stage;
  e->skb_addr = (__u64)skb;

  if (sk) {
    __u64 sk_key = (__u64)sk;
    struct sock_owner *owner = bpf_map_lookup_elem(&sock_owners, &sk_key);
    if (owner) {
      e->pid = owner->pid;
      __builtin_memcpy(e->comm, owner->comm, TASK_COMM_LEN);
    } else {
      bpf_get_current_comm(e->comm, sizeof(e->comm));
    }
  } else {
    bpf_get_current_comm(e->comm, sizeof(e->comm));
  }

  bpf_ringbuf_submit(e, 0);
}

/* ── packet hooks ────────────────────────────────────────────────── */

SEC("fentry/ip_rcv")
int BPF_PROG(handle_ip_rcv, struct sk_buff *skb) {
  emit_packet_event(skb, STAGE_IP_RCV, NULL);
  return 0;
}

SEC("fentry/tcp_v4_rcv")
int BPF_PROG(handle_tcp_v4_rcv, struct sk_buff *skb) {
  emit_packet_event(skb, STAGE_TCP_V4_RCV, NULL);
  return 0;
}

SEC("fentry/tcp_v4_do_rcv")
int BPF_PROG(handle_tcp_v4_do_rcv, struct sock *sk, struct sk_buff *skb) {
  emit_packet_event(skb, STAGE_TCP_V4_DO_RCV, sk);
  return 0;
}

/* ── socket owner hooks ─────────────────────────────────────────── */

SEC("fexit/inet_csk_accept")
int BPF_PROG(handle_accept, struct sock *sk, int flags,
             struct sock *ret) {
  if (!ret)
    return 0;
  __u64 key = (__u64)ret;
  struct sock_owner val = {};
  val.pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
  bpf_get_current_comm(val.comm, sizeof(val.comm));
  bpf_map_update_elem(&sock_owners, &key, &val, BPF_ANY);
  return 0;
}

SEC("fentry/tcp_v4_connect")
int BPF_PROG(handle_connect, struct sock *sk, struct sockaddr *uaddr,
             int addr_len) {
  __u64 key = (__u64)sk;
  struct sock_owner val = {};
  val.pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
  bpf_get_current_comm(val.comm, sizeof(val.comm));
  bpf_map_update_elem(&sock_owners, &key, &val, BPF_ANY);
  return 0;
}

SEC("fentry/tcp_close")
int BPF_PROG(handle_tcp_close, struct sock *sk, long timeout) {
  __u64 key = (__u64)sk;
  bpf_map_delete_elem(&sock_owners, &key);
  return 0;
}

/* ── scheduler hook (flight recorder) ──────────────────────────── */

// skip switches that only involve the idle thread (swapper, pid 0).
static __always_inline bool is_idle_switch(__u32 prev_pid, __u32 next_pid) {
  return prev_pid == 0 || next_pid == 0;
}

SEC("tp_btf/sched_switch")
int BPF_PROG(handle_sched_switch, bool preempt, struct task_struct *prev,
             struct task_struct *next) {
  if (is_idle_switch(prev->pid, next->pid))
    return 0;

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
