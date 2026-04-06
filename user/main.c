#include <bpf/libbpf.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "../bpf/events.h"
#include "trace.skel.h"

static volatile sig_atomic_t stop;

static void on_sigint(int signo) { stop = 1; }

/* ── stage enum → string ─────────────────────────────────────────── */

static const char *stage_name(__u32 stage) {
  switch (stage) {
  case STAGE_IP_RCV:
    return "ip_rcv";
  case STAGE_TCP_V4_RCV:
    return "tcp_v4_rcv";
  case STAGE_TCP_V4_DO_RCV:
    return "tcp_v4_do_rcv";
  default:
    return "unknown";
  }
}

/* ── simple hash table to correlate skb across stages ────────────── */

#define SKB_TABLE_SIZE 1024
#define SKB_PROBE_LIMIT 16

struct skb_record {
  __u64 skb_addr;
  __u64 ts[NUM_STAGES];
  __u32 pid;
  __u32 cpu;
};

static struct skb_record skb_table[SKB_TABLE_SIZE];

static unsigned int skb_hash(__u64 addr) {
  return (unsigned int)(addr >> 4) % SKB_TABLE_SIZE;
}

static struct skb_record *skb_find_or_create(__u64 addr) {
  unsigned int h = skb_hash(addr);
  for (int i = 0; i < SKB_PROBE_LIMIT; i++) {
    unsigned int idx = (h + i) % SKB_TABLE_SIZE;
    if (skb_table[idx].skb_addr == addr)
      return &skb_table[idx];
    if (skb_table[idx].skb_addr == 0) {
      skb_table[idx].skb_addr = addr;
      return &skb_table[idx];
    }
  }
  return NULL;
}

static void skb_clear(struct skb_record *rec) {
  memset(rec, 0, sizeof(*rec));
}

/* ── event callbacks ─────────────────────────────────────────────── */

static int handle_packet_event(void *ctx, void *data, size_t len) {
  if (stop)
    return -1; /* abort ring_buffer__poll */
  const struct packet_event *e = data;

  printf("[PKT]   ts=%-20llu cpu=%-2u pid=%-6u stage=%-16s skb=0x%llx\n",
         (unsigned long long)e->ts_ns, e->cpu, e->pid, stage_name(e->stage),
         (unsigned long long)e->skb_addr);

  struct skb_record *rec = skb_find_or_create(e->skb_addr);
  if (!rec)
    return 0;

  rec->ts[e->stage] = e->ts_ns;
  rec->pid = e->pid;
  rec->cpu = e->cpu;

  // last stage
  if (e->stage == STAGE_TCP_V4_DO_RCV) {
    if (rec->ts[STAGE_IP_RCV] && rec->ts[STAGE_TCP_V4_RCV]) {
      __u64 ip_tcp = rec->ts[STAGE_TCP_V4_RCV] - rec->ts[STAGE_IP_RCV];
      __u64 tcp_dorcv =
          rec->ts[STAGE_TCP_V4_DO_RCV] - rec->ts[STAGE_TCP_V4_RCV];
      __u64 total = rec->ts[STAGE_TCP_V4_DO_RCV] - rec->ts[STAGE_IP_RCV];
      printf("        => LATENCY skb=0x%llx  ip->tcp %lluns  "
             "tcp->do_rcv %lluns  total %lluns\n",
             (unsigned long long)e->skb_addr, (unsigned long long)ip_tcp,
             (unsigned long long)tcp_dorcv, (unsigned long long)total);
    }
    skb_clear(rec);
  }

  return 0;
}

static int handle_sched_event(void *ctx, void *data, size_t len) {
  if (stop)
    return -1;
  const struct sched_event *e = data;

  printf("[SCHED] ts=%-20llu cpu=%-2u %s(%u) -> %s(%u)\n",
         (unsigned long long)e->ts_ns, e->cpu, e->prev_comm, e->prev_pid,
         e->next_comm, e->next_pid);

  return 0;
}

/* ── main ────────────────────────────────────────────────────────── */

int main(void) {
  struct trace_bpf *skel;
  struct ring_buffer *rb = NULL;
  int err;

  signal(SIGINT, on_sigint);
  signal(SIGTERM, on_sigint);

  skel = trace_bpf__open_and_load();
  if (!skel) {
    fprintf(stderr, "failed to open/load BPF skeleton\n");
    return 1;
  }

  err = trace_bpf__attach(skel);
  if (err) {
    fprintf(stderr, "failed to attach BPF programs: %d\n", err);
    trace_bpf__destroy(skel);
    return 1;
  }

  /* single ring_buffer manager polling both maps */
  rb = ring_buffer__new(bpf_map__fd(skel->maps.events), handle_packet_event,
                        NULL, NULL);
  if (!rb) {
    fprintf(stderr, "failed to create ring buffer\n");
    trace_bpf__destroy(skel);
    return 1;
  }

  err = ring_buffer__add(rb, bpf_map__fd(skel->maps.sched_events),
                         handle_sched_event, NULL);
  if (err) {
    fprintf(stderr, "failed to add sched ring buffer: %d\n", err);
    ring_buffer__free(rb);
    trace_bpf__destroy(skel);
    return 1;
  }

  printf("tracing... hit Ctrl-C to stop\n");

  while (!stop) {
    err = ring_buffer__poll(rb, 100);
    if (err < 0 && err != -EINTR) {
      fprintf(stderr, "ring_buffer__poll error: %d\n", err);
      break;
    }
  }

  ring_buffer__free(rb);
  trace_bpf__destroy(skel);
  return 0;
}
