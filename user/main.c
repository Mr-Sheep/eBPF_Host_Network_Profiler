#include <bpf/libbpf.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../bpf/events.h"
#include "trace.skel.h"

static volatile sig_atomic_t stop;

static void on_sigint(int signo) { stop = 1; }

/* ── configurable options ────────────────────────────────────────── */

static __u64 threshold_ns = 10000; /* default 10 us */
static FILE *alert_log;            /* if set, alerts also go here */
static int verbose;                /* -v: print every sched event  */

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
  char comm[TASK_COMM_LEN];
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

/* ── sched event circular buffer (flight recorder lookback) ──────── */

static struct sched_record sched_buf[SCHED_BUF_CAPACITY];
static unsigned int sched_head;

static void sched_buf_push(const struct sched_event *e) {
  struct sched_record *r = &sched_buf[sched_head % SCHED_BUF_CAPACITY];
  r->ts_ns = e->ts_ns;
  r->cpu = e->cpu;
  r->prev_pid = e->prev_pid;
  r->next_pid = e->next_pid;
  memcpy(r->prev_comm, e->prev_comm, TASK_COMM_LEN);
  memcpy(r->next_comm, e->next_comm, TASK_COMM_LEN);
  sched_head++;
}

/* Write a formatted string to stdout and, if open, the alert log. */
__attribute__((format(printf, 1, 2))) static void alert_printf(const char *fmt,
                                                               ...) {
  va_list ap;

  va_start(ap, fmt);
  vprintf(fmt, ap);
  va_end(ap);

  if (alert_log) {
    va_start(ap, fmt);
    vfprintf(alert_log, fmt, ap);
    va_end(ap);
  }
}

/* Search the flight recorder for context switches across ALL cpus whose
 * timestamp falls within [ts_start, ts_end].  Print an alert with
 * every matching switch. */
static void check_preemption(__u32 cpu, const char *comm, __u64 ts_start,
                             __u64 ts_end, __u64 skb_addr, __u64 total_ns,
                             __u64 ip_tcp, __u64 tcp_dorcv) {
  unsigned int oldest =
      sched_head > SCHED_BUF_CAPACITY ? sched_head - SCHED_BUF_CAPACITY : 0;
  int found = 0;

  for (unsigned int i = oldest; i < sched_head; i++) {
    const struct sched_record *r = &sched_buf[i % SCHED_BUF_CAPACITY];
    if (r->ts_ns < ts_start || r->ts_ns > ts_end)
      continue;

    if (!found) {
      alert_printf("\n  *** ALERT ***  high latency detected\n"
                   "  process=%s  skb=0x%llx  cpu=%u  total=%lluns "
                   "(threshold: %lluns)\n",
                   comm, (unsigned long long)skb_addr, cpu,
                   (unsigned long long)total_ns,
                   (unsigned long long)threshold_ns);
      if (ip_tcp)
        alert_printf("  breakdown:  ip->tcp %lluns | tcp->do_rcv %lluns\n",
                     (unsigned long long)ip_tcp,
                     (unsigned long long)tcp_dorcv);
      else
        alert_printf("  breakdown:  tcp->do_rcv %lluns\n",
                     (unsigned long long)tcp_dorcv);
      alert_printf("  context switches in latency window:\n");
      found = 1;
    }

    __u64 offset = r->ts_ns - ts_start;
    alert_printf("    +%-12lluns  [cpu%-2u]  %s(%u) -> %s(%u)\n",
                 (unsigned long long)offset, r->cpu, r->prev_comm,
                 r->prev_pid, r->next_comm, r->next_pid);
  }

  if (!found) {
    alert_printf(
        "\n  *** ALERT ***  high latency %lluns on process=%s cpu=%u "
        "skb=0x%llx (threshold: %lluns) — no context switches found in "
        "window\n",
        (unsigned long long)total_ns, comm, cpu,
        (unsigned long long)skb_addr, (unsigned long long)threshold_ns);
  }

  alert_printf("\n");
  if (alert_log)
    fflush(alert_log);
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
  memcpy(rec->comm, e->comm, TASK_COMM_LEN);

  /* last stage — compute latency from whatever earlier stages we saw */
  if (e->stage == STAGE_TCP_V4_DO_RCV && rec->ts[STAGE_TCP_V4_RCV]) {
    __u64 tcp_dorcv =
        rec->ts[STAGE_TCP_V4_DO_RCV] - rec->ts[STAGE_TCP_V4_RCV];
    __u64 ip_tcp = 0;
    __u64 total;
    __u64 window_start;

    if (rec->ts[STAGE_IP_RCV]) {
      ip_tcp = rec->ts[STAGE_TCP_V4_RCV] - rec->ts[STAGE_IP_RCV];
      total = rec->ts[STAGE_TCP_V4_DO_RCV] - rec->ts[STAGE_IP_RCV];
      window_start = rec->ts[STAGE_IP_RCV];
    } else {
      /* ip_rcv not seen (common on loopback) — use tcp_v4_rcv as start */
      total = tcp_dorcv;
      window_start = rec->ts[STAGE_TCP_V4_RCV];
    }

    if (ip_tcp)
      printf("        => LATENCY skb=0x%llx  ip->tcp %lluns  "
             "tcp->do_rcv %lluns  total %lluns\n",
             (unsigned long long)e->skb_addr, (unsigned long long)ip_tcp,
             (unsigned long long)tcp_dorcv, (unsigned long long)total);
    else
      printf("        => LATENCY skb=0x%llx  tcp->do_rcv %lluns\n",
             (unsigned long long)e->skb_addr, (unsigned long long)tcp_dorcv);

    if (total > threshold_ns)
      check_preemption(rec->cpu, rec->comm, window_start,
                       rec->ts[STAGE_TCP_V4_DO_RCV], e->skb_addr, total,
                       ip_tcp, tcp_dorcv);

    skb_clear(rec);
  }

  return 0;
}

static int handle_sched_event(void *ctx, void *data, size_t len) {
  if (stop)
    return -1;
  const struct sched_event *e = data;

  sched_buf_push(e);

  /* only print sched events in verbose mode — they are always
   * recorded in the flight recorder for alert correlation */
  if (verbose)
    printf("[SCHED] ts=%-20llu cpu=%-2u %s(%u) -> %s(%u)\n",
           (unsigned long long)e->ts_ns, e->cpu, e->prev_comm, e->prev_pid,
           e->next_comm, e->next_pid);

  return 0;
}

/* ── main ────────────────────────────────────────────────────────── */

int main(int argc, char *argv[]) {
  struct trace_bpf *skel;
  struct ring_buffer *rb = NULL;
  int err, opt;

  while ((opt = getopt(argc, argv, "t:o:vh")) != -1) {
    switch (opt) {
    case 't':
      threshold_ns = strtoull(optarg, NULL, 10);
      break;
    case 'o':
      alert_log = fopen(optarg, "a");
      if (!alert_log) {
        perror(optarg);
        return 1;
      }
      break;
    case 'v':
      verbose = 1;
      break;
    default:
      fprintf(stderr, "usage: %s [-t threshold_ns] [-o logfile] [-v]\n",
              argv[0]);
      fprintf(stderr, "  -t  latency threshold in ns (default: 10000)\n");
      fprintf(stderr, "  -o  append alerts to this file\n");
      fprintf(stderr, "  -v  verbose: print every sched_switch event\n");
      return opt == 'h' ? 0 : 1;
    }
  }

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

  printf("tracing (threshold=%llu ns)... hit Ctrl-C to stop\n",
         (unsigned long long)threshold_ns);

  while (!stop) {
    err = ring_buffer__poll(rb, 100);
    if (err < 0 && err != -EINTR && !stop) {
      fprintf(stderr, "ring_buffer__poll error: %d\n", err);
      break;
    }
  }

  ring_buffer__free(rb);
  trace_bpf__destroy(skel);
  if (alert_log)
    fclose(alert_log);
  return 0;
}
