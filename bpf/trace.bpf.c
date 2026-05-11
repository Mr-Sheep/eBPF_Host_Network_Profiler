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

struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 1 << 22);
} irq_events SEC(".maps");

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

static __always_inline void save_sock_owner(struct sock *sk) {
  if (!sk)
    return;

  __u64 key = (__u64)sk;
  struct sock_owner val = {};

  val.pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
  bpf_get_current_comm(val.comm, sizeof(val.comm));
  bpf_map_update_elem(&sock_owners, &key, &val, BPF_ANY);
}

static __always_inline void emit_packet_event(struct sk_buff *skb,
                                              __u32 stage, struct sock *sk) {
  struct packet_event *e;

  e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
  if (!e)
    return;

  __builtin_memset(e, 0, sizeof(*e));

  e->ts_ns = bpf_ktime_get_ns();
  e->cpu = bpf_get_smp_processor_id();
  e->current_pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
  e->owner_pid = 0;
  e->stage = stage;
  e->owner_known = 0;
  e->skb_addr = (__u64)skb;
  __builtin_memcpy(e->owner_comm, "unknown", sizeof("unknown"));
  bpf_get_current_comm(e->current_comm, sizeof(e->current_comm));

  if (sk) {
    __u64 sk_key = (__u64)sk;
    struct sock_owner *owner = bpf_map_lookup_elem(&sock_owners, &sk_key);
    if (owner) {
      e->owner_pid = owner->pid;
      e->owner_known = 1;
      __builtin_memcpy(e->owner_comm, owner->comm, TASK_COMM_LEN);
    }
  }

  bpf_ringbuf_submit(e, 0);
}

static __always_inline void emit_irq_event(__u32 irq, __u32 type,
                                           const char *name) {
  struct irq_event *e;

  e = bpf_ringbuf_reserve(&irq_events, sizeof(*e), 0);
  if (!e)
    return;

  __builtin_memset(e, 0, sizeof(*e));

  e->ts_ns = bpf_ktime_get_ns();
  e->cpu = bpf_get_smp_processor_id();
  e->irq = irq;
  e->type = type;
  __builtin_memset(e->name, 0, sizeof(e->name));
  if (name)
    bpf_probe_read_kernel_str(e->name, sizeof(e->name), name);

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

SEC("fentry/tcp_v4_connect")
int BPF_PROG(handle_tcp_v4_connect, struct sock *sk, struct sockaddr *uaddr,
             int addr_len) {
  save_sock_owner(sk);
  return 0;
}

SEC("fexit/inet_csk_accept")
int BPF_PROG(handle_inet_csk_accept_exit, struct sock *sk, int flags, int *err,
             bool kern, struct sock *newsk) {
  save_sock_owner(newsk);
  return 0;
}

SEC("fentry/tcp_set_state")
int BPF_PROG(handle_tcp_set_state, struct sock *sk, int state) {
  if (state != 1)
    return 0;
  save_sock_owner(sk);
  return 0;
}

SEC("fentry/tcp_close")
int BPF_PROG(handle_tcp_close, struct sock *sk, long timeout) {
  __u64 key = (__u64)sk;
  bpf_map_delete_elem(&sock_owners, &key);
  return 0;
}

/* ── hardware interrupt hooks ───────────────────────────────────── */

SEC("tracepoint/irq/irq_handler_entry")
int handle_irq_handler_entry(struct trace_event_raw_irq_handler_entry *ctx) {
  const char *name = (const char *)ctx + (ctx->__data_loc_name & 0xffff);
  emit_irq_event(ctx->irq, IRQ_EVENT_ENTRY, name);
  return 0;
}

SEC("tracepoint/irq/irq_handler_exit")
int handle_irq_handler_exit(struct trace_event_raw_irq_handler_exit *ctx) {
  emit_irq_event(ctx->irq, IRQ_EVENT_EXIT, "");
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

  __builtin_memset(e, 0, sizeof(*e));

  e->ts_ns = bpf_ktime_get_ns();
  e->cpu = bpf_get_smp_processor_id();
  e->prev_pid = prev->pid;
  e->next_pid = next->pid;
  bpf_probe_read_kernel_str(e->prev_comm, sizeof(e->prev_comm), prev->comm);
  bpf_probe_read_kernel_str(e->next_comm, sizeof(e->next_comm), next->comm);

  bpf_ringbuf_submit(e, 0);
  return 0;
}
