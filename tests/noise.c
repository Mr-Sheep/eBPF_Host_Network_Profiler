/*
 * noise - generates CPU or cache pressure on the current core.
 * Usage: noise [cpu|cache]
 *   cpu   — tight arithmetic loop (causes context-switch contention)
 *   cache — sweeps a 32 MB buffer in cache-line strides (thrashes LLC)
 *
 * Pin to the same core as the echo server:
 *   taskset -c 0 ./noise cache
 */

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CACHE_SIZE (32 * 1024 * 1024) /* 32 MB — exceeds most L3 caches */
#define CACHE_LINE 64

static volatile sig_atomic_t stop;
static void on_signal(int sig) { stop = 1; }

static void burn_cpu(void) {
  volatile unsigned long x = 0;
  while (!stop)
    x++;
  (void)x;
}

static void thrash_cache(void) {
  volatile char sink;
  char *buf = malloc(CACHE_SIZE);
  if (!buf) {
    perror("malloc");
    exit(1);
  }
  memset(buf, 0, CACHE_SIZE);

  while (!stop) {
    for (int i = 0; i < CACHE_SIZE; i += CACHE_LINE)
      buf[i]++;
    sink = buf[0]; /* prevent dead-store elimination */
  }

  free(buf);
  (void)sink;
}

int main(int argc, char *argv[]) {
  signal(SIGINT, on_signal);
  signal(SIGTERM, on_signal);

  const char *mode = argc > 1 ? argv[1] : "cache";

  printf("noise: mode=%s pid=%d\n", mode, getpid());

  if (strcmp(mode, "cpu") == 0)
    burn_cpu();
  else if (strcmp(mode, "cache") == 0)
    thrash_cache();
  else {
    fprintf(stderr, "usage: %s [cpu|cache]\n", argv[0]);
    return 1;
  }

  return 0;
}
