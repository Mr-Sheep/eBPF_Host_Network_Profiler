#include <linux/types.h>

struct packet_event {
  __u64 ts_ns;
  __u32 cpu;
  __u32 pid;
  __u32 stage;
  __u64 skb_addr;
};
