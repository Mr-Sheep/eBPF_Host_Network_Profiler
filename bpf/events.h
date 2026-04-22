#ifndef EVENTS_H
#define EVENTS_H

// #include <linux/types.h>

#define TASK_COMM_LEN 16

enum stage_id {
  STAGE_IP_RCV = 0,
  STAGE_TCP_V4_RCV = 1,
  STAGE_TCP_V4_DO_RCV = 2,
  NUM_STAGES = 3,
};

struct packet_event {
  __u64 ts_ns;
  __u32 cpu;
  __u32 pid;
  __u32 stage;
  __u64 skb_addr;
  char comm[TASK_COMM_LEN];
};

struct sched_event {
  __u64 ts_ns;
  __u32 cpu;
  __u32 prev_pid;
  __u32 next_pid;
  char prev_comm[TASK_COMM_LEN];
  char next_comm[TASK_COMM_LEN];
};

#define SCHED_BUF_CAPACITY 65536

struct sched_record {
  __u64 ts_ns;
  __u32 cpu;
  __u32 prev_pid;
  __u32 next_pid;
  char prev_comm[TASK_COMM_LEN];
  char next_comm[TASK_COMM_LEN];
};

#endif
