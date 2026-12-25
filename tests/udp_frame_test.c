/* Offline checks for the minimal DNS-UDP frame helpers. Includes the shim
 * source directly to reach its internal static helpers. */
#define _GNU_SOURCE
#include "../src/libpxy.c"

static void fail(const char *what) {
  fprintf(stderr, "FAIL: %s (errno=%d: %s)\n", what, errno, strerror(errno));
  exit(1);
}

#define CHECK(cond)                                                           \
  do {                                                                        \
    if (!(cond))                                                              \
      fail(#cond);                                                            \
  } while (0)

static void make_addr(struct sockaddr_in *sin, const char *ip, uint16_t port) {
  memset(sin, 0, sizeof(*sin));
  sin->sin_family = AF_INET;
  sin->sin_port = htons(port);
  CHECK(inet_pton(AF_INET, ip, &sin->sin_addr) == 1);
}

static void test_build_frame(void) {
  struct sockaddr_in sin;
  unsigned char frame[UDP_MAX_FRAME];
  const unsigned char payload[] = {'a', 'b', 'c'};
  const unsigned char want[] = {1, 0, 0x12, 0x34, 192, 0, 2, 10,
                                'a', 'b', 'c'};
  size_t len = 0;

  make_addr(&sin, "192.0.2.10", 0x1234);
  CHECK(pxy_udp_build_frame(frame, sizeof(frame),
                            (const struct sockaddr *)&sin, sizeof(sin),
                            payload, sizeof(payload), &len) == 0);
  CHECK(len == sizeof(want));
  CHECK(memcmp(frame, want, sizeof(want)) == 0);

  /* Empty datagram is an 8-byte frame. */
  CHECK(pxy_udp_build_frame(frame, sizeof(frame),
                            (const struct sockaddr *)&sin, sizeof(sin), NULL,
                            0, &len) == 0);
  CHECK(len == UDP_FRAME_HEADER_SIZE);
  CHECK(memcmp(frame, want, UDP_FRAME_HEADER_SIZE) == 0);

  /* Invalid arguments and sizes. */
  errno = 0;
  CHECK(pxy_udp_build_frame(NULL, sizeof(frame),
                            (const struct sockaddr *)&sin, sizeof(sin),
                            payload, sizeof(payload), &len) == -1);
  CHECK(errno == EINVAL);
  errno = 0;
  CHECK(pxy_udp_build_frame(frame, sizeof(frame), NULL, sizeof(sin), payload,
                            sizeof(payload), &len) == -1);
  CHECK(errno == EINVAL);
  sin.sin_port = 0;
  errno = 0;
  CHECK(pxy_udp_build_frame(frame, sizeof(frame),
                            (const struct sockaddr *)&sin, sizeof(sin),
                            payload, sizeof(payload), &len) == -1);
  CHECK(errno == EINVAL);
  make_addr(&sin, "192.0.2.10", 53);
  errno = 0;
  CHECK(pxy_udp_build_frame(frame, UDP_FRAME_HEADER_SIZE,
                            (const struct sockaddr *)&sin, sizeof(sin),
                            payload, sizeof(payload), &len) == -1);
  CHECK(errno == EMSGSIZE);
}

static void test_send_frame_roundtrip(void) {
  struct sockaddr_in sin;
  int sv[2];
  unsigned char recv_buf[UDP_MAX_FRAME];
  const unsigned char payload[] = {'h', 'e', 'l', 'l', 'o'};

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  make_addr(&sin, "192.0.2.1", 53);
  CHECK(pxy_udp_send_message(sv[0], payload, sizeof(payload), 0,
                             (const struct sockaddr *)&sin, sizeof(sin)) ==
        (ssize_t)sizeof(payload));
  ssize_t n = real_recv(sv[1], recv_buf, sizeof(recv_buf), 0);
  CHECK(n == (ssize_t)(UDP_FRAME_HEADER_SIZE + sizeof(payload)));
  CHECK(recv_buf[0] == UDP_FLAG_DEST && recv_buf[1] == 0);
  CHECK(recv_buf[2] == 0 && recv_buf[3] == 53);
  CHECK(memcmp(recv_buf + 4, &sin.sin_addr.s_addr, 4) == 0);
  CHECK(memcmp(recv_buf + UDP_FRAME_HEADER_SIZE, payload,
               sizeof(payload)) == 0);

  /* A maximum-size payload travels as one intact record. */
  unsigned char *big = malloc(UDP_MAX_PAYLOAD);
  CHECK(big != NULL);
  for (size_t i = 0; i < UDP_MAX_PAYLOAD; i++)
    big[i] = (unsigned char)(i ^ 0x5Au);
  CHECK(pxy_udp_send_message(sv[0], big, UDP_MAX_PAYLOAD, 0,
                             (const struct sockaddr *)&sin, sizeof(sin)) ==
        UDP_MAX_PAYLOAD);
  n = real_recv(sv[1], recv_buf, sizeof(recv_buf), 0);
  CHECK(n == (ssize_t)UDP_MAX_FRAME);
  CHECK(memcmp(recv_buf + UDP_FRAME_HEADER_SIZE, big, UDP_MAX_PAYLOAD) == 0);
  free(big);

  CHECK(pxy_udp_send_frame(sv[0], recv_buf, UDP_FRAME_HEADER_SIZE, 0) == 0);
  n = real_recv(sv[1], recv_buf, sizeof(recv_buf), 0);
  CHECK(n == UDP_FRAME_HEADER_SIZE);

  errno = 0;
  CHECK(pxy_udp_send_frame(-1, recv_buf, sizeof(recv_buf), 0) == -1);
  CHECK(errno == EBADF);
  CHECK(real_close(sv[0]) == 0 && real_close(sv[1]) == 0);
}

static size_t make_response_frame(unsigned char *frame,
                                  const struct sockaddr_in *src,
                                  const void *payload, size_t payload_len) {
  frame[0] = 0;
  frame[1] = 0;
  memcpy(frame + 2, &src->sin_port, sizeof(src->sin_port));
  memcpy(frame + 4, &src->sin_addr.s_addr, sizeof(src->sin_addr.s_addr));
  if (payload_len > 0)
    memcpy(frame + UDP_FRAME_HEADER_SIZE, payload, payload_len);
  return UDP_FRAME_HEADER_SIZE + payload_len;
}

static void test_recv_message(void) {
  int sv[2];
  struct sockaddr_in src, got;
  socklen_t gotlen;
  unsigned char frame[128];
  unsigned char out[32];
  const unsigned char payload[] = "abcdefghij";

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  make_addr(&src, "198.51.100.8", 53);

  /* Payload and source address. */
  size_t flen = make_response_frame(frame, &src, payload, 5);
  CHECK(real_send(sv[0], frame, flen, 0) == (ssize_t)flen);
  gotlen = sizeof(got);
  memset(&got, 0xAA, sizeof(got));
  CHECK(pxy_udp_recv_message(sv[1], out, sizeof(out), 0,
                             (struct sockaddr *)&got, &gotlen) == 5);
  CHECK(memcmp(out, payload, 5) == 0);
  CHECK(gotlen == sizeof(struct sockaddr_in));
  CHECK(got.sin_family == AF_INET);
  CHECK(got.sin_port == src.sin_port);
  CHECK(got.sin_addr.s_addr == src.sin_addr.s_addr);

  /* Short buffer returns a prefix; MSG_TRUNC returns the full length. */
  flen = make_response_frame(frame, &src, payload, 10);
  CHECK(real_send(sv[0], frame, flen, 0) == (ssize_t)flen);
  memset(out, 0xCC, sizeof(out));
  CHECK(pxy_udp_recv_message(sv[1], out, 4, MSG_TRUNC, NULL, NULL) == 10);
  CHECK(memcmp(out, "abcd", 4) == 0);

  /* MSG_PEEK leaves the valid record queued. */
  flen = make_response_frame(frame, &src, "peek", 4);
  CHECK(real_send(sv[0], frame, flen, 0) == (ssize_t)flen);
  CHECK(pxy_udp_recv_message(sv[1], out, sizeof(out), MSG_PEEK, NULL, NULL) ==
        4);
  CHECK(pxy_udp_recv_message(sv[1], out, sizeof(out), 0, NULL, NULL) == 4);
  CHECK(memcmp(out, "peek", 4) == 0);

  /* Malformed records (short header, non-zero flags) are skipped. */
  memset(frame, 0, 3);
  CHECK(real_send(sv[0], frame, 3, 0) == 3);
  flen = make_response_frame(frame, &src, "ok", 2);
  frame[0] = 1;
  CHECK(real_send(sv[0], frame, flen, 0) == (ssize_t)flen);
  flen = make_response_frame(frame, &src, "ok", 2);
  CHECK(real_send(sv[0], frame, flen, 0) == (ssize_t)flen);
  CHECK(pxy_udp_recv_message(sv[1], out, sizeof(out), 0, NULL, NULL) == 2);
  CHECK(memcmp(out, "ok", 2) == 0);

  /* Nonblocking empty queue. */
  errno = 0;
  CHECK(pxy_udp_recv_message(sv[1], out, sizeof(out), MSG_DONTWAIT, NULL,
                             NULL) == -1);
  CHECK(errno == EAGAIN || errno == EWOULDBLOCK);

  CHECK(real_close(sv[0]) == 0 && real_close(sv[1]) == 0);
}

int main(void) {
  initialize();
  test_build_frame();
  test_send_frame_roundtrip();
  test_recv_message();
  printf("udp frame helper tests: ok\n");
  return 0;
}
