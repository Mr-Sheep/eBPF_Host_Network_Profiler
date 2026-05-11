#ifndef EVENTS_H
#define EVENTS_H

// #include <linux/types.h>

#define TASK_COMM_LEN 16
#define IRQ_NAME_LEN 32

enum stage_id {
  STAGE_IP_RCV = 0,
  STAGE_TCP_V4_RCV = 1,
  STAGE_TCP_V4_DO_RCV = 2,
  NUM_STAGES = 3,
};

enum irq_event_type {
  IRQ_EVENT_ENTRY = 0,
  IRQ_EVENT_EXIT = 1,
};

struct packet_event {
  __u64 ts_ns;
  __u32 cpu;
  __u32 current_pid;
  __u32 owner_pid;
  __u32 stage;
  __u32 owner_known;
  __u64 skb_addr;
  char owner_comm[TASK_COMM_LEN];
  char current_comm[TASK_COMM_LEN];
};

struct sched_event {
  __u64 ts_ns;
  __u32 cpu;
  __u32 prev_pid;
  __u32 next_pid;
  char prev_comm[TASK_COMM_LEN];
  char next_comm[TASK_COMM_LEN];
};

struct irq_event {
  __u64 ts_ns;
  __u32 cpu;
  __u32 irq;
  __u32 type;
  char name[IRQ_NAME_LEN];
};

#define SCHED_BUF_CAPACITY 65536
#define IRQ_BUF_CAPACITY 65536

struct sched_record {
  __u64 ts_ns;
  __u32 cpu;
  __u32 prev_pid;
  __u32 next_pid;
  char prev_comm[TASK_COMM_LEN];
  char next_comm[TASK_COMM_LEN];
};

struct irq_record {
  __u64 ts_ns;
  __u32 cpu;
  __u32 irq;
  __u32 type;
  char name[IRQ_NAME_LEN];
};

#endif
