/*
 * tcp_echo_server - single-threaded TCP echo server for latency testing.
 * Usage: tcp_echo_server [port]
 * Pin to a core with: taskset -c 0 ./tcp_echo_server
 */

#include <netinet/in.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define DEFAULT_PORT 3490
#define BUF_SIZE 256

static volatile sig_atomic_t stop;
static void on_signal(int sig) { stop = 1; }

int main(int argc, char *argv[]) {
  int port = argc > 1 ? atoi(argv[1]) : DEFAULT_PORT;

  /* Must NOT set SA_RESTART — accept()/recv() need to return EINTR
     so the while(!stop) check runs after a signal. */
  struct sigaction sa;
  sa.sa_handler = on_signal;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = 0;
  sigaction(SIGINT, &sa, NULL);
  sigaction(SIGTERM, &sa, NULL);

  int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
  if (listen_fd < 0) {
    perror("socket");
    return 1;
  }

  int opt = 1;
  setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  addr.sin_addr.s_addr = INADDR_ANY;

  if (bind(listen_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
    perror("bind");
    close(listen_fd);
    return 1;
  }

  if (listen(listen_fd, 1) < 0) {
    perror("listen");
    close(listen_fd);
    return 1;
  }

  printf("echo server listening on port %d (pid %d)\n", port, getpid());

  while (!stop) {
    int client_fd = accept(listen_fd, NULL, NULL);
    if (client_fd < 0)
      continue;

    /* disable Nagle so small echoes go out immediately */
    int flag = 1;
    setsockopt(client_fd, IPPROTO_TCP, TCP_NODELAY, &flag, sizeof(flag));

    char buf[BUF_SIZE];
    ssize_t n;
    while (!stop && (n = recv(client_fd, buf, sizeof(buf), 0)) > 0) {
      ssize_t sent = 0;
      while (sent < n) {
        ssize_t s = send(client_fd, buf + sent, n - sent, 0);
        if (s <= 0)
          break;
        sent += s;
      }
    }
    close(client_fd);
  }

  close(listen_fd);
  return 0;
}
