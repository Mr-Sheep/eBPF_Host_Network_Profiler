#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#include "events.h"

// ring buffer configuration
struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 1 << 24);
} events SEC(".maps");

SEC("fentry/tcp_v4_rcv")
int BPF_PROG(handle_tcp_v4_rcv, struct sk_buff *skb) {
  struct packet_event *e;

  e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
  if (!e)
    return 0;

  e->ts_ns = bpf_ktime_get_ns();
  e->cpu = bpf_get_smp_processor_id();
  e->pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
  e->stage = STAGE_TCP_V4_RCV;
  e->skb_addr = (__u64)skb;

  bpf_ringbuf_submit(e, 0);
  return 0;
}
