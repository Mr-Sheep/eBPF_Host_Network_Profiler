#ifndef EVENTS_H
#define EVENTS_H

// #include <linux/types.h>

enum stage_id {
  STAGE_TCP_V4_RCV = 1,
  // todo: add MORE HERE
};

struct packet_event {
  __u64 ts_ns;
  __u32 cpu;
  __u32 pid;
  __u32 stage;
  __u64 skb_addr;
};

#endif
