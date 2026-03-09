#include <bpf/libbpf.h>
#include <signal.h>
#include <stdio.h>
#include <unistd.h>

#include "../bpf/events.h"
#include "trace.skel.h"

static volatile sig_atomic_t stop;

static void on_sigint(int signo) { stop = 1; }

// converting tage enum to string
static const char *stage_to_string(__u32 stage) {
  switch (stage) {
  case STAGE_TCP_V4_RCV:
    return "tcp_v4_rcv";
  default:
    return "unknown";
  }
}

static int handle_event(void *ctx, void *data, size_t len) {
  const struct packet_event *e = data;

  printf("ts=%llu cpu=%u pid=%u stage=%s skb=0x%llx\n",
         (unsigned long long)e->ts_ns, e->cpu, e->pid,
         stage_to_string(e->stage), (unsigned long long)e->skb_addr);

  return 0;
}

int main(void) {
  struct trace_bpf *skel;
  struct ring_buffer *rb = NULL;
  int err;

  signal(SIGINT, on_sigint);
  signal(SIGTERM, on_sigint);

  skel = trace_bpf__open_and_load();
  if (!skel) {
    fprintf(stderr, "failed to open/load\n");
    return 1;
  }

  err = trace_bpf__attach(skel);
  if (err) {
    fprintf(stderr, "failed to attach skeleton: %d\n", err);
    trace_bpf__destroy(skel);
    return 1;
  }

  rb = ring_buffer__new(bpf_map__fd(skel->maps.events), handle_event, NULL,
                        NULL);
  if (!rb) {
    fprintf(stderr, "failed to create ring buffer\n");
    trace_bpf__destroy(skel);
    return 1;
  }

  while (!stop) {
    err = ring_buffer__poll(rb, 100);
    if (err < 0) {
      fprintf(stderr, "ring_buffer__poll failed: %d\n", err);
      break;
    }
  }

  ring_buffer__free(rb);
  trace_bpf__destroy(skel);
  return 0;
}