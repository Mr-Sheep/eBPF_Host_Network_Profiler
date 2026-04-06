/*
 * tcp_flood_client - sends N packets to an echo server, measures per-packet
 * round-trip latency, and prints percentile statistics.
 * Usage: tcp_flood_client <host> [count] [port]
 */

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define DEFAULT_PORT 3490
#define DEFAULT_COUNT 1000
#define MSG_SIZE 64

static int cmp_u64(const void *a, const void *b) {
  unsigned long long va = *(const unsigned long long *)a;
  unsigned long long vb = *(const unsigned long long *)b;
  return (va > vb) - (va < vb);
}

int main(int argc, char *argv[]) {
  if (argc < 2) {
    fprintf(stderr, "usage: %s <host> [count] [port]\n", argv[0]);
    return 1;
  }

  const char *host = argv[1];
  int count = argc > 2 ? atoi(argv[2]) : DEFAULT_COUNT;
  int port = argc > 3 ? atoi(argv[3]) : DEFAULT_PORT;

  int sockfd = socket(AF_INET, SOCK_STREAM, 0);
  if (sockfd < 0) {
    perror("socket");
    return 1;
  }

  /* disable Nagle for accurate per-packet timing */
  int flag = 1;
  setsockopt(sockfd, IPPROTO_TCP, TCP_NODELAY, &flag, sizeof(flag));

  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  if (inet_pton(AF_INET, host, &addr.sin_addr) != 1) {
    fprintf(stderr, "invalid address: %s\n", host);
    close(sockfd);
    return 1;
  }

  if (connect(sockfd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
    perror("connect");
    close(sockfd);
    return 1;
  }

  char send_buf[MSG_SIZE];
  char recv_buf[MSG_SIZE];
  memset(send_buf, 'A', MSG_SIZE);

  unsigned long long *latencies = calloc(count, sizeof(*latencies));
  if (!latencies) {
    perror("calloc");
    close(sockfd);
    return 1;
  }

  int completed = 0;
  struct timespec t0, t1;

  for (int i = 0; i < count; i++) {
    clock_gettime(CLOCK_MONOTONIC, &t0);

    if (send(sockfd, send_buf, MSG_SIZE, 0) != MSG_SIZE) {
      perror("send");
      break;
    }

    /* read the full echo */
    ssize_t total = 0;
    while (total < MSG_SIZE) {
      ssize_t n = recv(sockfd, recv_buf + total, MSG_SIZE - total, 0);
      if (n <= 0) {
        fprintf(stderr, "recv failed at packet %d\n", i);
        goto done;
      }
      total += n;
    }

    clock_gettime(CLOCK_MONOTONIC, &t1);
    latencies[i] = (unsigned long long)(t1.tv_sec - t0.tv_sec) * 1000000000ULL +
                   (unsigned long long)(t1.tv_nsec - t0.tv_nsec);
    completed++;
  }

done:
  close(sockfd);

  if (completed == 0) {
    fprintf(stderr, "no packets completed\n");
    free(latencies);
    return 1;
  }

  qsort(latencies, completed, sizeof(*latencies), cmp_u64);

  unsigned long long sum = 0;
  for (int i = 0; i < completed; i++)
    sum += latencies[i];

  printf("--- %d packets ---\n", completed);
  printf("min:  %12llu ns\n", latencies[0]);
  printf("p50:  %12llu ns\n", latencies[completed / 2]);
  printf("p90:  %12llu ns\n", latencies[(int)(completed * 0.90)]);
  printf("p99:  %12llu ns\n", latencies[(int)(completed * 0.99)]);
  printf("max:  %12llu ns\n", latencies[completed - 1]);
  printf("avg:  %12llu ns\n", sum / completed);

  free(latencies);
  return 0;
}
