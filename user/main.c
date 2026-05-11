#include <bpf/libbpf.h>
#include <errno.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "../bpf/events.h"
#include "trace.skel.h"

static volatile sig_atomic_t stop;

static void on_sigint(int signo) { stop = 1; }

/* ── configurable options ────────────────────────────────────────── */

static __u64 threshold_ns = 10000; /* default 10 us */
static FILE *alert_log;            /* if set, alerts also go here */
static int verbose;                /* -v: print every sched/irq event */
static int print_packets;          /* -p: print every packet event */
static unsigned long long alert_count; /* total high-latency alerts emitted */
static __u64 tracer_start_ns;       /* monotonic tracer start time */


static __u64 monotonic_time_ns(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
    return 0;
  return (__u64)ts.tv_sec * 1000000000ULL + (__u64)ts.tv_nsec;
}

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

static const char *irq_type_name(__u32 type) {
  return type == IRQ_EVENT_ENTRY ? "entry" : "exit";
}

/* ── simple hash table to correlate skb across stages ────────────── */

#define SKB_TABLE_SIZE 1024
#define SKB_PROBE_LIMIT 16

struct skb_record {
  __u64 skb_addr;
  __u64 ts[NUM_STAGES];
  __u32 cpu[NUM_STAGES];
  __u32 owner_pid;
  __u32 current_pid;
  __u32 owner_known;
  char owner_comm[TASK_COMM_LEN];
  char current_comm[TASK_COMM_LEN];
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

/* ── irq event circular buffer (flight recorder lookback) ────────── */

static struct irq_record irq_buf[IRQ_BUF_CAPACITY];
static unsigned int irq_head;

#define IRQ_NAME_CACHE_SIZE 1024
static char irq_name_cache[IRQ_NAME_CACHE_SIZE][IRQ_NAME_LEN];

static void irq_buf_push(const struct irq_event *e) {
  struct irq_record *r = &irq_buf[irq_head % IRQ_BUF_CAPACITY];
  r->ts_ns = e->ts_ns;
  r->cpu = e->cpu;
  r->irq = e->irq;
  r->type = e->type;

  if (e->name[0]) {
    memcpy(r->name, e->name, IRQ_NAME_LEN);
    if (e->irq < IRQ_NAME_CACHE_SIZE)
      memcpy(irq_name_cache[e->irq], e->name, IRQ_NAME_LEN);
  } else if (e->irq < IRQ_NAME_CACHE_SIZE && irq_name_cache[e->irq][0]) {
    memcpy(r->name, irq_name_cache[e->irq], IRQ_NAME_LEN);
  } else {
    memset(r->name, 0, IRQ_NAME_LEN);
  }

  irq_head++;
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

static void print_irq_window_one_cpu(const char *label, __u32 cpu,
                                     __u64 ts_start, __u64 ts_end) {
  unsigned int oldest =
      irq_head > IRQ_BUF_CAPACITY ? irq_head - IRQ_BUF_CAPACITY : 0;
  int found = 0;

  alert_printf("  same-CPU IRQs during %s on cpu%u:\n", label, cpu);

  for (unsigned int i = oldest; i < irq_head; i++) {
    const struct irq_record *r = &irq_buf[i % IRQ_BUF_CAPACITY];
    if (r->cpu != cpu || r->ts_ns < ts_start || r->ts_ns > ts_end)
      continue;

    __u64 offset = r->ts_ns - ts_start;
    const char *name = r->name[0] ? r->name : "unknown";

    alert_printf("    +%-12lluns  irq %-5s irq=%u name=%s\n",
                 (unsigned long long)offset, irq_type_name(r->type), r->irq,
                 name);
    found = 1;
  }

  if (!found)
    alert_printf("    none\n");
}

static void print_irq_window(const char *label, __u32 start_cpu, __u32 end_cpu,
                             __u64 ts_start, __u64 ts_end) {
  if (start_cpu == end_cpu) {
    print_irq_window_one_cpu(label, start_cpu, ts_start, ts_end);
    return;
  }

  alert_printf("  same-CPU IRQs during %s crossed cpu%u->cpu%u:\n", label,
               start_cpu, end_cpu);
  alert_printf("    interval crossed CPUs; direct same-CPU IRQ attribution is ambiguous\n");
  print_irq_window_one_cpu(label, start_cpu, ts_start, ts_end);
  print_irq_window_one_cpu(label, end_cpu, ts_start, ts_end);
}

static void print_sched_window_one_cpu(const char *label, __u32 cpu,
                                       __u64 ts_start, __u64 ts_end) {
  unsigned int oldest =
      sched_head > SCHED_BUF_CAPACITY ? sched_head - SCHED_BUF_CAPACITY : 0;
  int found = 0;

  alert_printf("  same-CPU context switches during %s on cpu%u:\n", label, cpu);

  for (unsigned int i = oldest; i < sched_head; i++) {
    const struct sched_record *r = &sched_buf[i % SCHED_BUF_CAPACITY];
    if (r->cpu != cpu || r->ts_ns < ts_start || r->ts_ns > ts_end)
      continue;

    __u64 offset = r->ts_ns - ts_start;
    alert_printf("    +%-12lluns  [cpu%-2u]  %s(%u) -> %s(%u)\n",
                 (unsigned long long)offset, r->cpu, r->prev_comm,
                 r->prev_pid, r->next_comm, r->next_pid);
    found = 1;
  }

  if (!found)
    alert_printf("    none\n");
}

static void print_sched_window(const char *label, __u32 start_cpu,
                               __u32 end_cpu, __u64 ts_start,
                               __u64 ts_end) {
  if (start_cpu == end_cpu) {
    print_sched_window_one_cpu(label, start_cpu, ts_start, ts_end);
    return;
  }

  alert_printf("  same-CPU context switches during %s crossed cpu%u->cpu%u:\n",
               label, start_cpu, end_cpu);
  alert_printf("    interval crossed CPUs; direct same-CPU scheduler attribution is ambiguous\n");
  print_sched_window_one_cpu(label, start_cpu, ts_start, ts_end);
  print_sched_window_one_cpu(label, end_cpu, ts_start, ts_end);
}

/* Print packet alert and only include same-core hardware interrupts. */
static void report_alert(const struct skb_record *rec, __u64 skb_addr,
                         __u64 total_ns, __u64 ip_tcp, __u64 tcp_dorcv) {
  const char *owner = rec->owner_known ? rec->owner_comm : "unknown";

  alert_count++;

  alert_printf("\n  *** ALERT ***  high latency detected\n");
  if (rec->owner_known)
    alert_printf("  owner=%s(%u)  current_task=%s(%u)\n", owner,
                 rec->owner_pid, rec->current_comm, rec->current_pid);
  else
    alert_printf("  owner=unknown  current_task=%s(%u)\n", rec->current_comm,
                 rec->current_pid);

  alert_printf("  skb=0x%llx  total=%lluns (threshold: %lluns)\n",
               (unsigned long long)skb_addr, (unsigned long long)total_ns,
               (unsigned long long)threshold_ns);

  if (ip_tcp) {
    alert_printf("  breakdown:  ip->tcp %lluns | tcp->do_rcv %lluns\n",
                 (unsigned long long)ip_tcp,
                 (unsigned long long)tcp_dorcv);
    alert_printf("  stage CPUs: ip_rcv=%u | tcp_v4_rcv=%u | "
                 "tcp_v4_do_rcv=%u\n",
                 rec->cpu[STAGE_IP_RCV], rec->cpu[STAGE_TCP_V4_RCV],
                 rec->cpu[STAGE_TCP_V4_DO_RCV]);
  } else {
    alert_printf("  breakdown:  tcp->do_rcv %lluns\n",
                 (unsigned long long)tcp_dorcv);
    alert_printf("  stage CPUs: tcp_v4_rcv=%u | tcp_v4_do_rcv=%u\n",
                 rec->cpu[STAGE_TCP_V4_RCV], rec->cpu[STAGE_TCP_V4_DO_RCV]);
  }

  if (ip_tcp) {
    print_irq_window("ip->tcp window", rec->cpu[STAGE_IP_RCV],
                     rec->cpu[STAGE_TCP_V4_RCV], rec->ts[STAGE_IP_RCV],
                     rec->ts[STAGE_TCP_V4_RCV]);
    print_sched_window("ip->tcp window", rec->cpu[STAGE_IP_RCV],
                       rec->cpu[STAGE_TCP_V4_RCV], rec->ts[STAGE_IP_RCV],
                       rec->ts[STAGE_TCP_V4_RCV]);
  }

  print_irq_window("tcp->do_rcv window", rec->cpu[STAGE_TCP_V4_RCV],
                   rec->cpu[STAGE_TCP_V4_DO_RCV], rec->ts[STAGE_TCP_V4_RCV],
                   rec->ts[STAGE_TCP_V4_DO_RCV]);
  print_sched_window("tcp->do_rcv window", rec->cpu[STAGE_TCP_V4_RCV],
                     rec->cpu[STAGE_TCP_V4_DO_RCV],
                     rec->ts[STAGE_TCP_V4_RCV],
                     rec->ts[STAGE_TCP_V4_DO_RCV]);

  alert_printf("\n");
  if (alert_log)
    fflush(alert_log);
}

/* ── event callbacks ─────────────────────────────────────────────── */

static int handle_packet_event(void *ctx, void *data, size_t len) {
  if (stop)
    return -1; /* abort ring_buffer__poll */
  const struct packet_event *e = data;

  if (print_packets) {
    const char *owner = e->owner_known ? e->owner_comm : "unknown";
    printf("[PKT]   ts=%-20llu cpu=%-2u current=%s(%u) owner=%s",
           (unsigned long long)e->ts_ns, e->cpu, e->current_comm,
           e->current_pid, owner);
    if (e->owner_known)
      printf("(%u)", e->owner_pid);
    printf(" stage=%-16s skb=0x%llx\n", stage_name(e->stage),
           (unsigned long long)e->skb_addr);
  }

  struct skb_record *rec = skb_find_or_create(e->skb_addr);
  if (!rec)
    return 0;

  rec->ts[e->stage] = e->ts_ns;
  rec->cpu[e->stage] = e->cpu;
  rec->owner_pid = e->owner_pid;
  rec->current_pid = e->current_pid;
  rec->owner_known = e->owner_known;
  memcpy(rec->owner_comm, e->owner_comm, TASK_COMM_LEN);
  memcpy(rec->current_comm, e->current_comm, TASK_COMM_LEN);

  /* last stage — compute latency from whatever earlier stages we saw */
  if (e->stage == STAGE_TCP_V4_DO_RCV && rec->ts[STAGE_TCP_V4_RCV]) {
    __u64 tcp_dorcv =
        rec->ts[STAGE_TCP_V4_DO_RCV] - rec->ts[STAGE_TCP_V4_RCV];
    __u64 ip_tcp = 0;
    __u64 total;

    if (rec->ts[STAGE_IP_RCV]) {
      ip_tcp = rec->ts[STAGE_TCP_V4_RCV] - rec->ts[STAGE_IP_RCV];
      total = rec->ts[STAGE_TCP_V4_DO_RCV] - rec->ts[STAGE_IP_RCV];
    } else {
      /* ip_rcv not seen (common on loopback) — use tcp_v4_rcv as start */
      total = tcp_dorcv;
    }

    if (print_packets) {
      if (ip_tcp)
        printf("        => LATENCY skb=0x%llx  ip->tcp %lluns  "
               "tcp->do_rcv %lluns  total %lluns\n",
               (unsigned long long)e->skb_addr, (unsigned long long)ip_tcp,
               (unsigned long long)tcp_dorcv, (unsigned long long)total);
      else
        printf("        => LATENCY skb=0x%llx  tcp->do_rcv %lluns\n",
               (unsigned long long)e->skb_addr, (unsigned long long)tcp_dorcv);
    }

    if (total > threshold_ns)
      report_alert(rec, e->skb_addr, total, ip_tcp, tcp_dorcv);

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

static int handle_irq_event(void *ctx, void *data, size_t len) {
  if (stop)
    return -1;
  const struct irq_event *e = data;

  irq_buf_push(e);

  if (verbose) {
    const char *name = "unknown";
    if (e->name[0])
      name = e->name;
    else if (e->irq < IRQ_NAME_CACHE_SIZE && irq_name_cache[e->irq][0])
      name = irq_name_cache[e->irq];
    printf("[IRQ]   ts=%-20llu cpu=%-2u irq=%-4u %-5s %s\n",
           (unsigned long long)e->ts_ns, e->cpu, e->irq,
           irq_type_name(e->type), name);
  }

  return 0;
}

/* ── main ────────────────────────────────────────────────────────── */

int main(int argc, char *argv[]) {
  struct trace_bpf *skel;
  struct ring_buffer *rb = NULL;
  int err, opt;

  while ((opt = getopt(argc, argv, "t:o:vph")) != -1) {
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
    case 'p':
      print_packets = 1;
      break;
    default:
      fprintf(stderr, "usage: %s [-t threshold_ns] [-o logfile] [-v] [-p]\n",
              argv[0]);
      fprintf(stderr, "  -t  latency threshold in ns (default: 10000)\n");
      fprintf(stderr, "  -o  append alerts to this file\n");
      fprintf(stderr, "  -v  verbose: print every sched_switch and IRQ event\n");
      fprintf(stderr, "  -p  print every packet event and latency summary\n");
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

  /* single ring_buffer manager polling all maps */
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

  err = ring_buffer__add(rb, bpf_map__fd(skel->maps.irq_events),
                         handle_irq_event, NULL);
  if (err) {
    fprintf(stderr, "failed to add irq ring buffer: %d\n", err);
    ring_buffer__free(rb);
    trace_bpf__destroy(skel);
    return 1;
  }

  tracer_start_ns = monotonic_time_ns();

  printf("tracing (threshold=%llu ns)... hit Ctrl-C to stop\n",
         (unsigned long long)threshold_ns);

  while (!stop) {
    err = ring_buffer__poll(rb, 100);
    if (err < 0 && err != -EINTR && !stop) {
      fprintf(stderr, "ring_buffer__poll error: %d\n", err);
      break;
    }
  }

  __u64 tracer_end_ns = monotonic_time_ns();
  double runtime_sec = 0.0;
  double alert_rate = 0.0;
  if (tracer_start_ns && tracer_end_ns > tracer_start_ns) {
    runtime_sec = (double)(tracer_end_ns - tracer_start_ns) / 1000000000.0;
    if (runtime_sec > 0.0)
      alert_rate = (double)alert_count / runtime_sec;
  }

  alert_printf("\n--- tracer summary ---\n");
  alert_printf("  threshold_ns: %llu\n", (unsigned long long)threshold_ns);
  alert_printf("  runtime_sec: %.3f\n", runtime_sec);
  alert_printf("  alerts emitted: %llu\n", alert_count);
  alert_printf("  alert_rate_per_sec: %.3f\n", alert_rate);
  if (alert_log)
    fflush(alert_log);

  ring_buffer__free(rb);
  trace_bpf__destroy(skel);
  if (alert_log)
    fclose(alert_log);
  return 0;
}
