/* Offline checks for the UDP IPC frame and datagram helpers (Stages 11.1,
 * 11.4, 11.7, 11.8 and 11.9). Includes the shim source directly to reach its
 * internal static helpers. */
#define _GNU_SOURCE
#include "../src/libpxy.c"
#include <signal.h>
#include <poll.h>
#include <sys/epoll.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/wait.h>

static void fail(const char *what) {
  fprintf(stderr, "FAIL: %s (errno=%d: %s)\n", what, errno, strerror(errno));
  exit(1);
}

#define CHECK(cond)                                                           \
  do {                                                                        \
    if (!(cond))                                                              \
      fail(#cond);                                                            \
  } while (0)

static void check_frame_bytes(const unsigned char *got,
                              const unsigned char *want, size_t len,
                              const char *what) {
  if (memcmp(got, want, len) != 0)
    fail(what);
}

static void make_addr(struct sockaddr_in *sin, const char *ip, uint16_t port) {
  memset(sin, 0, sizeof(*sin));
  sin->sin_family = AF_INET;
  sin->sin_port = htons(port);
  CHECK(inet_pton(AF_INET, ip, &sin->sin_addr) == 1);
}

static void expect_build_error(unsigned char *frame, size_t cap,
                               const struct sockaddr *addr, socklen_t addrlen,
                               const void *payload, size_t payload_len,
                               int want_errno, const char *what) {
  unsigned char snapshot[128];
  size_t len = 0x5A5A5A5A;
  CHECK(cap <= sizeof(snapshot));
  memset(frame, 0xA5, cap);
  memcpy(snapshot, frame, cap);
  errno = 0;
  if (pxy_udp_build_frame(frame, cap, addr, addrlen, payload, payload_len,
                          &len) != -1 ||
      errno != want_errno || len != 0x5A5A5A5A ||
      memcmp(frame, snapshot, cap) != 0)
    fail(what);
}

static void test_build_valid(void) {
  struct sockaddr_in sin;
  unsigned char frame[UDP_MAX_FRAME];
  size_t len = 0;

  make_addr(&sin, "192.0.2.10", 0x1234);
  const unsigned char payload[] = {'a', 'b', 'c'};
  const unsigned char want[] = {1, 0, 0x12, 0x34, 192, 0, 2, 10,
                                'a', 'b', 'c'};
  memset(frame, 0xCC, sizeof(frame));
  CHECK(pxy_udp_build_frame(frame, sizeof(frame),
                            (const struct sockaddr *)&sin, sizeof(sin),
                            payload, sizeof(payload), &len) == 0);
  CHECK(len == sizeof(want));
  check_frame_bytes(frame, want, sizeof(want), "plain frame bytes");
  CHECK(frame[len] == 0xCC);

  /* Empty payload with NULL data is an 8-byte frame. */
  memset(frame, 0xCC, sizeof(frame));
  len = 0;
  CHECK(pxy_udp_build_frame(frame, sizeof(frame),
                            (const struct sockaddr *)&sin, sizeof(sin), NULL,
                            0, &len) == 0);
  CHECK(len == UDP_FRAME_HEADER_SIZE);
  check_frame_bytes(frame, want, UDP_FRAME_HEADER_SIZE, "empty frame header");
  CHECK(frame[len] == 0xCC);

  /* 0.0.0.0 is a valid explicit destination when the port is non-zero. */
  make_addr(&sin, "0.0.0.0", 0xBEEF);
  const unsigned char zero_want[8] = {1, 0, 0xBE, 0xEF, 0, 0, 0, 0};
  CHECK(pxy_udp_build_frame(frame, sizeof(frame),
                            (const struct sockaddr *)&sin, sizeof(sin), NULL,
                            0, &len) == 0);
  CHECK(len == sizeof(zero_want));
  check_frame_bytes(frame, zero_want, sizeof(zero_want), "zero IPv4 frame");

  /* Maximum direct IPv4 payload and frame. */
  unsigned char *big = malloc(UDP_MAX_PAYLOAD);
  CHECK(big != NULL);
  for (size_t i = 0; i < UDP_MAX_PAYLOAD; i++)
    big[i] = (unsigned char)(i * 31u + 7u);
  make_addr(&sin, "198.51.100.7", 5353);
  CHECK(pxy_udp_build_frame(frame, sizeof(frame),
                            (const struct sockaddr *)&sin, sizeof(sin), big,
                            UDP_MAX_PAYLOAD, &len) == 0);
  CHECK(len == UDP_MAX_FRAME);
  CHECK(frame[0] == UDP_FLAG_DEST && frame[1] == 0);
  CHECK(frame[2] == 0x14 && frame[3] == 0xE9);
  const unsigned char ip_want[4] = {198, 51, 100, 7};
  check_frame_bytes(frame + 4, ip_want, 4, "max frame IPv4");
  check_frame_bytes(frame + UDP_FRAME_HEADER_SIZE, big, UDP_MAX_PAYLOAD,
                    "max frame payload");
  free(big);
}

static void test_build_errors(void) {
  struct sockaddr_in sin;
  unsigned char frame[64];
  unsigned char payload[4] = {1, 2, 3, 4};
  size_t len = 0x77777777;

  make_addr(&sin, "203.0.113.9", 4000);
  const struct sockaddr *sa = (const struct sockaddr *)&sin;

  errno = 0;
  CHECK(pxy_udp_build_frame(NULL, sizeof(frame), sa, sizeof(sin), payload,
                            sizeof(payload), &len) == -1);
  CHECK(errno == EINVAL && len == 0x77777777);
  errno = 0;
  CHECK(pxy_udp_build_frame(frame, sizeof(frame), sa, sizeof(sin), payload,
                            sizeof(payload), NULL) == -1);
  CHECK(errno == EINVAL);

  expect_build_error(frame, sizeof(frame), NULL, sizeof(sin), payload,
                     sizeof(payload), EINVAL, "NULL address");
  expect_build_error(frame, sizeof(frame), sa, sizeof(sin) - 1, payload,
                     sizeof(payload), EINVAL, "short sockaddr length");

  /* Reading only the declared short length must not touch past the buffer
   * (run under ASan to make an over-read fatal). */
  const unsigned char tiny[2] = {0, 0};
  expect_build_error(frame, sizeof(frame), (const struct sockaddr *)tiny, 2,
                     payload, sizeof(payload), EINVAL, "tiny sockaddr");

  sin.sin_family = AF_INET6;
  expect_build_error(frame, sizeof(frame), sa, sizeof(sin), payload,
                     sizeof(payload), EINVAL, "wrong address family");
  make_addr(&sin, "203.0.113.9", 0);
  expect_build_error(frame, sizeof(frame), sa, sizeof(sin), payload,
                     sizeof(payload), EINVAL, "zero destination port");
  make_addr(&sin, "203.0.113.9", 4000);
  expect_build_error(frame, sizeof(frame), sa, sizeof(sin), NULL, 1, EINVAL,
                     "NULL payload with length");

  /* Check size before dereferencing payload. */
  expect_build_error(frame, sizeof(frame), sa, sizeof(sin),
                     (const void *)(uintptr_t)1, UDP_MAX_PAYLOAD + 1, EMSGSIZE,
                     "oversized payload");
  expect_build_error(frame, UDP_FRAME_HEADER_SIZE + sizeof(payload) - 1, sa,
                     sizeof(sin), payload, sizeof(payload), EMSGSIZE,
                     "short frame capacity");
  expect_build_error(frame, UDP_FRAME_HEADER_SIZE + 3 - 1, sa, sizeof(sin),
                     payload, 3, EMSGSIZE, "capacity one byte short");
  expect_build_error(frame, UDP_FRAME_HEADER_SIZE - 1, sa, sizeof(sin), NULL, 0,
                     EMSGSIZE, "capacity below header");
}

static void test_send_roundtrip(void) {
  struct sockaddr_in sin;
  int sv[2];
  unsigned char frame[UDP_MAX_FRAME];
  unsigned char recv_buf[UDP_MAX_FRAME];
  size_t len = 0;

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  make_addr(&sin, "192.0.2.1", 9999);
  const unsigned char payload[] = {'h', 'e', 'l', 'l', 'o'};
  CHECK(pxy_udp_build_frame(frame, sizeof(frame),
                            (const struct sockaddr *)&sin, sizeof(sin),
                            payload, sizeof(payload), &len) == 0);
  CHECK(pxy_udp_send_frame(sv[0], frame, len, 0) == 0);
  ssize_t n = real_recv(sv[1], recv_buf, sizeof(recv_buf), 0);
  CHECK(n == (ssize_t)len);
  check_frame_bytes(recv_buf, frame, len, "roundtrip frame");

  /* Empty frame remains its own 8-byte record. */
  CHECK(pxy_udp_build_frame(frame, sizeof(frame),
                            (const struct sockaddr *)&sin, sizeof(sin), NULL,
                            0, &len) == 0);
  CHECK(pxy_udp_send_frame(sv[0], frame, len, 0) == 0);
  n = real_recv(sv[1], recv_buf, sizeof(recv_buf), 0);
  CHECK(n == UDP_FRAME_HEADER_SIZE);
  check_frame_bytes(recv_buf, frame, UDP_FRAME_HEADER_SIZE, "roundtrip empty");

  /* A maximum-size frame is one record and stays intact. */
  unsigned char *big = malloc(UDP_MAX_PAYLOAD);
  CHECK(big != NULL);
  for (size_t i = 0; i < UDP_MAX_PAYLOAD; i++)
    big[i] = (unsigned char)(i ^ 0x5Au);
  CHECK(pxy_udp_build_frame(frame, sizeof(frame),
                            (const struct sockaddr *)&sin, sizeof(sin), big,
                            UDP_MAX_PAYLOAD, &len) == 0);
  CHECK(pxy_udp_send_frame(sv[0], frame, len, 0) == 0);
  n = real_recv(sv[1], recv_buf, sizeof(recv_buf), 0);
  CHECK(n == (ssize_t)UDP_MAX_FRAME);
  check_frame_bytes(recv_buf, frame, UDP_MAX_FRAME, "roundtrip max frame");
  free(big);

  errno = 0;
  CHECK(real_recv(sv[1], recv_buf, sizeof(recv_buf), MSG_DONTWAIT) == -1);
  CHECK(errno == EAGAIN || errno == EWOULDBLOCK);
  CHECK(real_close(sv[0]) == 0 && real_close(sv[1]) == 0);
}

static ssize_t (*test_libc_sendmsg)(int, const struct msghdr *, int);
static int test_sendmsg_calls;
static int test_sendmsg_flags;
static int test_sendmsg_mode;

static ssize_t test_fake_sendmsg(int fd, const struct msghdr *msg, int flags) {
  test_sendmsg_calls++;
  test_sendmsg_flags = flags;
  if (test_sendmsg_mode == 1 && test_sendmsg_calls == 1) {
    errno = EINTR;
    return -1;
  }
  if (test_sendmsg_mode == 2)
    return (ssize_t)(msg->msg_iov[0].iov_len - 1);
  return test_libc_sendmsg(fd, msg, flags);
}

static void test_send_eintr_and_short_record(void) {
  struct sockaddr_in sin;
  int sv[2];
  unsigned char frame[UDP_MAX_FRAME];
  unsigned char recv_buf[UDP_MAX_FRAME];
  size_t len = 0;

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  make_addr(&sin, "192.0.2.2", 5000);
  const unsigned char payload[] = {'x', 'y'};
  CHECK(pxy_udp_build_frame(frame, sizeof(frame),
                            (const struct sockaddr *)&sin, sizeof(sin),
                            payload, sizeof(payload), &len) == 0);

  test_libc_sendmsg = real_sendmsg;
  real_sendmsg = test_fake_sendmsg;

  /* EINTR before queueing is retried and the frame arrives once intact. */
  test_sendmsg_mode = 1;
  test_sendmsg_calls = 0;
  test_sendmsg_flags = 0;
  CHECK(pxy_udp_send_frame(sv[0], frame, len, MSG_DONTWAIT) == 0);
  CHECK(test_sendmsg_calls == 2);
  CHECK((test_sendmsg_flags & (MSG_NOSIGNAL | MSG_DONTWAIT)) ==
        (MSG_NOSIGNAL | MSG_DONTWAIT));
  ssize_t n = real_recv(sv[1], recv_buf, sizeof(recv_buf), 0);
  CHECK(n == (ssize_t)len);
  check_frame_bytes(recv_buf, frame, len, "EINTR retry frame");
  errno = 0;
  CHECK(real_recv(sv[1], recv_buf, sizeof(recv_buf), MSG_DONTWAIT) == -1);
  CHECK(errno == EAGAIN || errno == EWOULDBLOCK);

  /* A positive short SEQPACKET record is an error, not a second record. */
  test_sendmsg_mode = 2;
  test_sendmsg_calls = 0;
  errno = 0;
  CHECK(pxy_udp_send_frame(sv[0], frame, len, 0) == -1);
  CHECK(errno == EIO && test_sendmsg_calls == 1);
  errno = 0;
  CHECK(real_recv(sv[1], recv_buf, sizeof(recv_buf), MSG_DONTWAIT) == -1);
  CHECK(errno == EAGAIN || errno == EWOULDBLOCK);

  real_sendmsg = test_libc_sendmsg;
  CHECK(real_close(sv[0]) == 0 && real_close(sv[1]) == 0);
}

static void test_send_errors_and_flags(void) {
  unsigned char frame[UDP_FRAME_HEADER_SIZE] = {1, 0, 0, 1, 127, 0, 0, 1};

  errno = 0;
  CHECK(pxy_udp_send_frame(-1, frame, sizeof(frame), 0) == -1);
  CHECK(errno == EBADF);
  errno = 0;
  CHECK(pxy_udp_send_frame(0, NULL, sizeof(frame), 0) == -1);
  CHECK(errno == EINVAL);
  errno = 0;
  CHECK(pxy_udp_send_frame(0, frame, UDP_FRAME_HEADER_SIZE - 1, 0) == -1);
  CHECK(errno == EINVAL);
  errno = 0;
  CHECK(pxy_udp_send_frame(0, frame, UDP_MAX_FRAME + 1, 0) == -1);
  CHECK(errno == EMSGSIZE);

  /* MSG_NOSIGNAL turns a closed peer into an errno instead of SIGPIPE. */
  int sv[2];
  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  CHECK(real_close(sv[1]) == 0);
  errno = 0;
  CHECK(pxy_udp_send_frame(sv[0], frame, sizeof(frame), 0) == -1);
  CHECK(errno == EPIPE || errno == ECONNRESET);
  CHECK(real_close(sv[0]) == 0);

  /* A full nonblocking queue returns EAGAIN/EWOULDBLOCK unchanged. */
  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  unsigned char small_frame[16];
  memset(small_frame, 0, sizeof(small_frame));
  small_frame[0] = UDP_FLAG_DEST;
  small_frame[3] = 1;
  small_frame[7] = 1;
  int queued = 0;
  for (;;) {
    errno = 0;
    if (pxy_udp_send_frame(sv[0], small_frame, sizeof(small_frame),
                           MSG_DONTWAIT) == 0) {
      queued++;
      CHECK(queued < 100000);
      continue;
    }
    CHECK(errno == EAGAIN || errno == EWOULDBLOCK);
    break;
  }
  CHECK(queued > 0);
  CHECK(real_close(sv[0]) == 0 && real_close(sv[1]) == 0);
}

static void init_test_socket(struct pxy_socket *obj) {
  memset(obj, 0, sizeof(*obj));
  CHECK(pthread_mutex_init(&obj->lock, NULL) == 0);
  obj->state = PXY_SOCKET_CREATED;
}

static void destroy_test_socket(struct pxy_socket *obj) {
  CHECK(pthread_mutex_destroy(&obj->lock) == 0);
}

static size_t make_response_frame(unsigned char *frame,
                                  const struct sockaddr_in *src,
                                  const void *payload, size_t payload_len,
                                  unsigned char flags, unsigned char reserved) {
  CHECK(payload_len <= UDP_MAX_DATAGRAM);
  frame[0] = flags;
  frame[1] = reserved;
  memcpy(frame + 2, &src->sin_port, sizeof(src->sin_port));
  memcpy(frame + 4, &src->sin_addr.s_addr, sizeof(src->sin_addr.s_addr));
  if (payload_len > 0)
    memcpy(frame + UDP_FRAME_HEADER_SIZE, payload, payload_len);
  return UDP_FRAME_HEADER_SIZE + payload_len;
}

static void send_test_record(int fd, const unsigned char *frame, size_t len) {
  CHECK(real_send(fd, frame, len, 0) == (ssize_t)len);
}

static void test_recv_message_address_and_payload(void) {
  int sv[2];
  struct pxy_socket obj;
  struct sockaddr_in src, got;
  struct sockaddr_in expected;
  socklen_t gotlen;
  unsigned char frame[128];
  unsigned char out[32];
  const unsigned char payload[] = {'h', 'e', 'l', 'l', 'o'};

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  init_test_socket(&obj);
  make_addr(&src, "192.0.2.55", 4321);
  memset(&expected, 0, sizeof(expected));
  expected.sin_family = AF_INET;
  expected.sin_port = src.sin_port;
  expected.sin_addr.s_addr = src.sin_addr.s_addr;

  /* Full source address and payload, with *addrlen updated to 16. */
  size_t flen = make_response_frame(frame, &src, payload, sizeof(payload), 0, 0);
  send_test_record(sv[0], frame, flen);
  gotlen = sizeof(got);
  memset(&got, 0xAA, sizeof(got));
  CHECK(pxy_udp_recv_message(sv[1], &obj, out, sizeof(out), 0,
                             (struct sockaddr *)&got, &gotlen) == 5);
  CHECK(memcmp(out, payload, sizeof(payload)) == 0);
  CHECK(gotlen == sizeof(struct sockaddr_in));
  CHECK(got.sin_family == AF_INET);
  CHECK(got.sin_port == src.sin_port);
  CHECK(got.sin_addr.s_addr == src.sin_addr.s_addr);

  /* NULL addr and NULL addrlen are both accepted; source is not reported. */
  flen = make_response_frame(frame, &src, payload, sizeof(payload), 0, 0);
  send_test_record(sv[0], frame, flen);
  CHECK(pxy_udp_recv_message(sv[1], &obj, out, sizeof(out), 0, NULL, NULL) ==
        5);
  CHECK(memcmp(out, payload, sizeof(payload)) == 0);

  /* NULL addr ignores a non-NULL addrlen and leaves it untouched. */
  flen = make_response_frame(frame, &src, payload, sizeof(payload), 0, 0);
  send_test_record(sv[0], frame, flen);
  gotlen = 12345;
  CHECK(pxy_udp_recv_message(sv[1], &obj, out, sizeof(out), 0, NULL,
                             &gotlen) == 5);
  CHECK(gotlen == 12345);

  /* Non-NULL addr with NULL addrlen fails EFAULT without consuming. */
  flen = make_response_frame(frame, &src, payload, sizeof(payload), 0, 0);
  send_test_record(sv[0], frame, flen);
  errno = 0;
  CHECK(pxy_udp_recv_message(sv[1], &obj, out, sizeof(out), 0,
                             (struct sockaddr *)&got, NULL) == -1);
  CHECK(errno == EFAULT);
  gotlen = sizeof(got);
  CHECK(pxy_udp_recv_message(sv[1], &obj, out, sizeof(out), 0,
                             (struct sockaddr *)&got, &gotlen) == 5);

  /* Short address buffer gets only its prefix; *addrlen still reports 16. */
  const unsigned char two[] = {'o', 'k'};
  flen = make_response_frame(frame, &src, two, sizeof(two), 0, 0);
  send_test_record(sv[0], frame, flen);
  gotlen = 4;
  memset(&got, 0xAA, sizeof(got));
  CHECK(pxy_udp_recv_message(sv[1], &obj, out, sizeof(out), 0,
                             (struct sockaddr *)&got, &gotlen) == 2);
  CHECK(gotlen == sizeof(struct sockaddr_in));
  CHECK(memcmp(&got, &expected, 4) == 0);
  CHECK(((unsigned char *)&got)[4] == 0xAA);
  CHECK(((unsigned char *)&got)[sizeof(got) - 1] == 0xAA);

  /* Empty datagram is an 8-byte frame returning payload length 0. */
  flen = make_response_frame(frame, &src, NULL, 0, 0, 0);
  send_test_record(sv[0], frame, flen);
  gotlen = sizeof(got);
  CHECK(pxy_udp_recv_message(sv[1], &obj, NULL, 0, 0,
                             (struct sockaddr *)&got, &gotlen) == 0);
  CHECK(gotlen == sizeof(struct sockaddr_in));
  CHECK(got.sin_port == src.sin_port);

  destroy_test_socket(&obj);
  CHECK(real_close(sv[0]) == 0 && real_close(sv[1]) == 0);
}

static void test_recv_message_flags_and_short_buffers(void) {
  int sv[2];
  struct pxy_socket obj;
  struct sockaddr_in src;
  socklen_t gotlen;
  unsigned char frame[128];
  unsigned char out[32];
  unsigned char shortbuf[4];
  const unsigned char payload[] = "abcdefghij";

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  init_test_socket(&obj);
  make_addr(&src, "198.51.100.8", 9999);

  /* Default short buffer copies a prefix and discards the rest. */
  size_t flen =
      make_response_frame(frame, &src, payload, sizeof(payload) - 1, 0, 0);
  send_test_record(sv[0], frame, flen);
  memset(shortbuf, 0xCC, sizeof(shortbuf));
  CHECK(pxy_udp_recv_message(sv[1], &obj, shortbuf, sizeof(shortbuf), 0, NULL,
                             NULL) == 4);
  CHECK(memcmp(shortbuf, "abcd", 4) == 0);
  errno = 0;
  CHECK(pxy_udp_recv_message(sv[1], &obj, out, sizeof(out), MSG_DONTWAIT,
                             NULL, NULL) == -1);
  CHECK(errno == EAGAIN || errno == EWOULDBLOCK);

  /* MSG_TRUNC copies the prefix and returns the full datagram length. */
  flen = make_response_frame(frame, &src, payload, sizeof(payload) - 1, 0, 0);
  send_test_record(sv[0], frame, flen);
  memset(shortbuf, 0xCC, sizeof(shortbuf));
  CHECK(pxy_udp_recv_message(sv[1], &obj, shortbuf, sizeof(shortbuf),
                             MSG_TRUNC, NULL, NULL) == 10);
  CHECK(memcmp(shortbuf, "abcd", 4) == 0);
  errno = 0;
  CHECK(pxy_udp_recv_message(sv[1], &obj, out, sizeof(out), MSG_DONTWAIT,
                             NULL, NULL) == -1);
  CHECK(errno == EAGAIN || errno == EWOULDBLOCK);

  /* MSG_PEEK leaves the valid frame queued for the next receive. */
  flen = make_response_frame(frame, &src, "peek", 4, 0, 0);
  send_test_record(sv[0], frame, flen);
  gotlen = sizeof(src);
  CHECK(pxy_udp_recv_message(sv[1], &obj, out, sizeof(out), MSG_PEEK,
                             (struct sockaddr *)&src, &gotlen) == 4);
  gotlen = sizeof(src);
  CHECK(pxy_udp_recv_message(sv[1], &obj, out, sizeof(out), 0,
                             (struct sockaddr *)&src, &gotlen) == 4);
  CHECK(memcmp(out, "peek", 4) == 0);

  /* MSG_WAITALL and MSG_CMSG_CLOEXEC are accepted and ignored. */
  flen = make_response_frame(frame, &src, "wait", 4, 0, 0);
  send_test_record(sv[0], frame, flen);
  CHECK(pxy_udp_recv_message(sv[1], &obj, out, sizeof(out),
                             MSG_WAITALL | MSG_CMSG_CLOEXEC, NULL, NULL) == 4);

  /* Unsupported flags fail before consuming the queued frame. */
  flen = make_response_frame(frame, &src, "flag", 4, 0, 0);
  send_test_record(sv[0], frame, flen);
  errno = 0;
  CHECK(pxy_udp_recv_message(sv[1], &obj, out, sizeof(out), MSG_OOB, NULL,
                             NULL) == -1);
  CHECK(errno == EOPNOTSUPP);
  CHECK(pxy_udp_recv_message(sv[1], &obj, out, sizeof(out), 0, NULL, NULL) ==
        4);

  /* NULL buffer with non-zero length fails EFAULT before consuming. */
  flen = make_response_frame(frame, &src, "x", 1, 0, 0);
  send_test_record(sv[0], frame, flen);
  errno = 0;
  CHECK(pxy_udp_recv_message(sv[1], &obj, NULL, 1, 0, NULL, NULL) == -1);
  CHECK(errno == EFAULT);
  CHECK(pxy_udp_recv_message(sv[1], &obj, out, sizeof(out), 0, NULL, NULL) ==
        1);

  errno = 0;
  CHECK(pxy_udp_recv_message(sv[1], &obj, out, sizeof(out), MSG_DONTWAIT,
                             NULL, NULL) == -1);
  CHECK(errno == EAGAIN || errno == EWOULDBLOCK);

  destroy_test_socket(&obj);
  CHECK(real_close(sv[0]) == 0 && real_close(sv[1]) == 0);
}

static void test_recv_message_malformed_filter_and_eof(void) {
  int sv[2];
  struct pxy_socket obj;
  struct sockaddr_in src, other, got;
  socklen_t gotlen;
  unsigned char frame[128];
  unsigned char out[32];

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  init_test_socket(&obj);
  make_addr(&src, "203.0.113.4", 4000);
  make_addr(&other, "203.0.113.4", 4001);

  /* Truncated header, non-zero flags and non-zero reserved are all skipped. */
  memset(frame, 0, 7);
  frame[6] = '?';
  send_test_record(sv[0], frame, 7);
  size_t flen = make_response_frame(frame, &src, "bad-flags", 9, 1, 0);
  send_test_record(sv[0], frame, flen);
  flen = make_response_frame(frame, &src, "bad-reserved", 12, 0, 1);
  send_test_record(sv[0], frame, flen);
  flen = make_response_frame(frame, &src, "ok", 2, 0, 0);
  send_test_record(sv[0], frame, flen);
  gotlen = sizeof(got);
  CHECK(pxy_udp_recv_message(sv[1], &obj, out, sizeof(out), 0,
                             (struct sockaddr *)&got, &gotlen) == 2);
  CHECK(memcmp(out, "ok", 2) == 0);
  CHECK(got.sin_port == src.sin_port);

  /* MSG_PEEK consumes skipped malformed records but keeps the valid frame. */
  memset(frame, 0, 3);
  send_test_record(sv[0], frame, 3);
  flen = make_response_frame(frame, &src, "peek-ok", 7, 0, 0);
  send_test_record(sv[0], frame, flen);
  gotlen = sizeof(got);
  CHECK(pxy_udp_recv_message(sv[1], &obj, out, sizeof(out), MSG_PEEK,
                             (struct sockaddr *)&got, &gotlen) == 7);
  CHECK(memcmp(out, "peek-ok", 7) == 0);
  CHECK(pxy_udp_recv_message(sv[1], &obj, out, sizeof(out), 0, NULL, NULL) ==
        7);
  CHECK(memcmp(out, "peek-ok", 7) == 0);
  errno = 0;
  CHECK(pxy_udp_recv_message(sv[1], &obj, out, sizeof(out), MSG_DONTWAIT,
                             NULL, NULL) == -1);
  CHECK(errno == EAGAIN || errno == EWOULDBLOCK);

  /* Connected filter skips a non-matching source (including with MSG_PEEK). */
  flen = make_response_frame(frame, &src, "keep", 4, 0, 0);
  send_test_record(sv[0], frame, flen);
  CHECK(pxy_udp_recv_message(sv[1], &obj, out, sizeof(out), 0, NULL, NULL) ==
        4);
  CHECK(memcmp(out, "keep", 4) == 0);
  obj.state = PXY_SOCKET_CONNECTED;
  obj.connected = 1;
  obj.peer = src;
  flen = make_response_frame(frame, &other, "drop", 4, 0, 0);
  send_test_record(sv[0], frame, flen);
  flen = make_response_frame(frame, &src, "keep2", 5, 0, 0);
  send_test_record(sv[0], frame, flen);
  gotlen = sizeof(got);
  CHECK(pxy_udp_recv_message(sv[1], &obj, out, sizeof(out), MSG_PEEK,
                             (struct sockaddr *)&got, &gotlen) == 5);
  CHECK(memcmp(out, "keep2", 5) == 0);
  CHECK(got.sin_port == src.sin_port);
  CHECK(pxy_udp_recv_message(sv[1], &obj, out, sizeof(out), 0, NULL, NULL) ==
        5);

  /* Endpoint EOF is ECONNRESET, not a zero-length datagram, on every call
   * (blocking, nonblocking and peeking: EOF is stable, never a successful
   * zero-length datagram and never EAGAIN). */
  CHECK(real_close(sv[0]) == 0);
  for (int i = 0; i < 3; i++) {
    errno = 0;
    CHECK(pxy_udp_recv_message(sv[1], &obj, out, sizeof(out), 0, NULL, NULL) ==
          -1);
    CHECK(errno == ECONNRESET);
    errno = 0;
    CHECK(pxy_udp_recv_message(sv[1], &obj, out, sizeof(out),
                               MSG_PEEK | MSG_DONTWAIT, NULL, NULL) == -1);
    CHECK(errno == ECONNRESET);
  }

  destroy_test_socket(&obj);
  CHECK(real_close(sv[1]) == 0);
}

/* ---- Stage 11.9: EINTR, EAGAIN, unexpected EOF and corrupted/oversized
 * IPC frames. A signal is retried on the endpoint syscalls so it can never
 * lose, duplicate or split a record and is never leaked to the application;
 * a record above UDP_MAX_FRAME or above the caller's frame buffer is
 * malformed (the internal MSG_TRUNC read reports the true record length) and
 * its header and payload are never exposed as a datagram. ---- */

#include <stdatomic.h>

#define IS_EAGAIN (errno == EAGAIN || errno == EWOULDBLOCK)

static ssize_t (*test_libc_recvfrom)(int, void *, size_t, int,
                                     struct sockaddr *, socklen_t *);
static int test_recvfrom_calls;
/* 1-based receive call to fail with EINTR once, or 0 for none. */
static int test_recvfrom_eintr_call;

static ssize_t test_eintr_recvfrom(int fd, void *buf, size_t len, int flags,
                                   struct sockaddr *src, socklen_t *addrlen) {
  test_recvfrom_calls++;
  if (test_recvfrom_eintr_call != 0 &&
      test_recvfrom_calls == test_recvfrom_eintr_call) {
    test_recvfrom_eintr_call = 0;
    errno = EINTR;
    return -1;
  }
  return test_libc_recvfrom(fd, buf, len, flags, src, addrlen);
}

static void test_recv_eintr_retry(void) {
  int sv[2];
  struct pxy_socket obj;
  struct sockaddr_in src, got;
  socklen_t gotlen;
  unsigned char frame[64], buf[32];

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  init_test_socket(&obj);
  make_addr(&src, "192.0.2.41", 4141);
  test_libc_recvfrom = real_recvfrom;
  real_recvfrom = test_eintr_recvfrom;

  /* EINTR before the record is read is retried: the frame arrives once,
   * intact, and the caller never sees EINTR. */
  size_t len = make_response_frame(frame, &src, "once", 4, 0, 0);
  send_test_record(sv[0], frame, len);
  test_recvfrom_calls = 0;
  test_recvfrom_eintr_call = 1;
  memset(buf, 0xCC, sizeof(buf));
  CHECK(pxy_udp_recv_message(sv[1], &obj, buf, sizeof(buf), 0, NULL, NULL) ==
        4);
  CHECK(memcmp(buf, "once\xCC", 5) == 0);
  CHECK(test_recvfrom_calls == 2);
  test_recvfrom_eintr_call = 0;
  errno = 0;
  CHECK(pxy_udp_recv_message(sv[1], &obj, buf, sizeof(buf), MSG_DONTWAIT, NULL,
                             NULL) == -1);
  CHECK(IS_EAGAIN); /* exactly one record was consumed, none duplicated */

  /* EINTR during the nonblocking peek-discard of a malformed record is also
   * retried: the bad record is consumed once and the valid frame behind it
   * stays queued for the peek. */
  memset(frame, 0, 3);
  send_test_record(sv[0], frame, 3);
  len = make_response_frame(frame, &src, "peek2", 5, 0, 0);
  send_test_record(sv[0], frame, len);
  test_recvfrom_calls = 0;
  test_recvfrom_eintr_call = 2; /* first discard attempt after the peek */
  gotlen = sizeof(got);
  CHECK(pxy_udp_recv_message(sv[1], &obj, buf, sizeof(buf), MSG_PEEK,
                             (struct sockaddr *)&got, &gotlen) == 5);
  CHECK(memcmp(buf, "peek2\xCC", 6) == 0 && got.sin_port == src.sin_port);
  /* peek, interrupted discard, discard retry, peek of the valid frame. */
  CHECK(test_recvfrom_calls == 4);
  test_recvfrom_eintr_call = 0;
  CHECK(pxy_udp_recv_message(sv[1], &obj, buf, sizeof(buf), 0, NULL, NULL) ==
        5);
  CHECK(memcmp(buf, "peek2", 5) == 0);
  errno = 0;
  CHECK(pxy_udp_recv_message(sv[1], &obj, buf, sizeof(buf), MSG_DONTWAIT, NULL,
                             NULL) == -1);
  CHECK(IS_EAGAIN);

  real_recvfrom = test_libc_recvfrom;
  destroy_test_socket(&obj);
  CHECK(real_close(sv[0]) == 0 && real_close(sv[1]) == 0);
}

/* Deliver SIGUSR1 to the blocked caller and then perform one follow-up
 * endpoint operation, proving that a real signal interrupting a blocking
 * endpoint syscall is retried instead of being leaked: the record is
 * delivered exactly once and intact. */
static volatile sig_atomic_t test_usr1_seen;

static void test_usr1_handler(int sig) {
  (void)sig;
  test_usr1_seen = 1;
}

static atomic_int test_inside_recv;
static atomic_int test_inside_send;

static ssize_t test_signal_recvfrom(int fd, void *buf, size_t len, int flags,
                                    struct sockaddr *src, socklen_t *addrlen) {
  atomic_store(&test_inside_recv, 1);
  return test_libc_recvfrom(fd, buf, len, flags, src, addrlen);
}

static ssize_t test_signal_sendmsg(int fd, const struct msghdr *msg,
                                   int flags) {
  atomic_store(&test_inside_send, 1);
  return test_libc_sendmsg(fd, msg, flags);
}

struct signal_kick {
  pthread_t target;
  int fd;
  int write; /* 1: write job.len bytes after the kick, 0: read records */
  unsigned char frame[64];
  size_t len;
  int records; /* records to read when write == 0 */
  const atomic_int *inside;
};

static void *signal_kick_thread(void *arg) {
  struct signal_kick *job = arg;
  struct timespec ts = {0, 2000000L};
  while (!atomic_load(job->inside))
    CHECK(nanosleep(&ts, &ts) == 0);
  CHECK(pthread_kill(job->target, SIGUSR1) == 0);
  /* Give the interrupted syscall time to observe EINTR first. */
  while (nanosleep(&ts, &ts) != 0 && errno == EINTR)
    ;
  if (job->write) {
    send_test_record(job->fd, job->frame, job->len);
    return NULL;
  }
  for (int i = 0; i < job->records; i++) {
    unsigned char raw[64];
    CHECK(real_recv(job->fd, raw, sizeof(raw), 0) == (ssize_t)job->len);
  }
  return NULL;
}

static void test_signal_interrupts_recv(void) {
  int sv[2];
  struct pxy_socket obj;
  struct sockaddr_in src;
  struct pxy_udp_datagram datagram;
  unsigned char frame[128];
  struct sigaction sa, old;
  pthread_t thread;
  struct signal_kick job;

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  init_test_socket(&obj);
  make_addr(&src, "192.0.2.42", 4242);
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = test_usr1_handler;
  CHECK(sigemptyset(&sa.sa_mask) == 0);
  /* No SA_RESTART: the kernel must report EINTR to the blocked receive. */
  CHECK(sigaction(SIGUSR1, &sa, &old) == 0);

  test_libc_recvfrom = real_recvfrom;
  real_recvfrom = test_signal_recvfrom;
  atomic_store(&test_inside_recv, 0);
  test_usr1_seen = 0;
  memset(&job, 0, sizeof(job));
  job.target = pthread_self();
  job.fd = sv[0];
  job.write = 1;
  job.len = make_response_frame(job.frame, &src, "kick", 4, 0, 0);
  job.inside = &test_inside_recv;
  CHECK(pthread_create(&thread, NULL, signal_kick_thread, &job) == 0);

  /* Blocking receive of an empty queue: the signal interrupts the read, the
   * retry loop waits again and the frame is delivered exactly once. */
  CHECK(pxy_udp_recv_frame(sv[1], NULL, frame, sizeof(frame), 0, &datagram) ==
        0);
  CHECK(datagram.payload_len == 4);
  CHECK(memcmp(frame + UDP_FRAME_HEADER_SIZE, "kick", 4) == 0);
  CHECK(datagram.source.sin_port == src.sin_port);
  CHECK(test_usr1_seen == 1);
  CHECK(pthread_join(thread, NULL) == 0);
  errno = 0;
  CHECK(real_recv(sv[1], frame, sizeof(frame), MSG_DONTWAIT) == -1);
  CHECK(IS_EAGAIN); /* one record in, one record out: no loss, no duplicate */

  real_recvfrom = test_libc_recvfrom;
  destroy_test_socket(&obj);
  CHECK(real_close(sv[0]) == 0 && real_close(sv[1]) == 0);
  CHECK(sigaction(SIGUSR1, &old, NULL) == 0);
}

static void test_signal_interrupts_send(void) {
  int sv[2];
  unsigned char filler[16];
  unsigned char frame[64];
  struct sockaddr_in src;
  size_t len = 0;
  struct sigaction sa, old;
  pthread_t thread;
  struct signal_kick job;
  int queued = 0;
  const int sndbuf = 16384;

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  /* Small send buffer: the queue then holds only a few dozen records, so the
   * helper can free enough space for a wake-up by reading all but one. */
  CHECK(setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf)) == 0);
  make_addr(&src, "192.0.2.43", 4343);
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = test_usr1_handler;
  CHECK(sigemptyset(&sa.sa_mask) == 0);
  CHECK(sigaction(SIGUSR1, &sa, &old) == 0);

  /* Fill the queue, then block a sender on it. */
  memset(filler, 0x11, sizeof(filler));
  for (;;) {
    errno = 0;
    if (pxy_udp_send_frame(sv[0], filler, sizeof(filler), MSG_DONTWAIT) == 0) {
      queued++;
      CHECK(queued < 100000);
      continue;
    }
    CHECK(IS_EAGAIN);
    break;
  }
  len = make_response_frame(frame, &src, "final", 5, 0, 0);

  test_libc_sendmsg = real_sendmsg;
  real_sendmsg = test_signal_sendmsg;
  atomic_store(&test_inside_send, 0);
  test_usr1_seen = 0;
  memset(&job, 0, sizeof(job));
  job.target = pthread_self();
  job.fd = sv[1];
  job.write = 0;
  job.len = sizeof(filler);
  /* Free every record but one: Linux wakes a SEQPACKET sender blocked on a
   * full queue only once enough queue space has been freed (see the
   * delayed_io note in the Stage 11.7 section), so a fixed small read count
   * would deadlock the retried send. */
  job.records = queued - 1;
  job.inside = &test_inside_send;
  CHECK(pthread_create(&thread, NULL, signal_kick_thread, &job) == 0);

  /* The signal interrupts the blocking send; the retry completes after the
   * reader frees space, and the frame is queued exactly once. */
  CHECK(pxy_udp_send_frame(sv[0], frame, len, 0) == 0);
  CHECK(pthread_join(thread, NULL) == 0);
  CHECK(test_usr1_seen == 1);

  real_sendmsg = test_libc_sendmsg;
  unsigned char raw[64];
  CHECK(real_recv(sv[1], raw, sizeof(raw), 0) == (ssize_t)sizeof(filler));
  CHECK(memcmp(raw, filler, sizeof(filler)) == 0);
  CHECK(real_recv(sv[1], raw, sizeof(raw), 0) == (ssize_t)len);
  CHECK(memcmp(raw, frame, len) == 0); /* one intact record, not split */
  errno = 0;
  CHECK(real_recv(sv[1], raw, sizeof(raw), MSG_DONTWAIT) == -1);
  CHECK(IS_EAGAIN); /* queued fillers + exactly one final frame */

  CHECK(real_close(sv[0]) == 0 && real_close(sv[1]) == 0);
  CHECK(sigaction(SIGUSR1, &old, NULL) == 0);
}

static void test_oversized_records_skipped(void) {
  int sv[2];
  struct pxy_socket obj;
  struct sockaddr_in src;
  struct pxy_udp_datagram datagram;
  unsigned char frame[64], buf[32];

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  init_test_socket(&obj);
  make_addr(&src, "203.0.113.42", 4200);

  /* A record above UDP_MAX_FRAME is malformed even with a header that looks
   * valid: it is consumed whole and neither its header nor its payload
   * reaches the application. Without the internal MSG_TRUNC read the record
   * would be silently shortened into a plausible frame instead. */
  size_t over_len = UDP_MAX_FRAME + 1; /* payload above every route limit */
  unsigned char *over = malloc(over_len);
  CHECK(over != NULL);
  memset(over, 0xA5, over_len);
  over[0] = 0;
  over[1] = 0;
  memcpy(over + 2, &src.sin_port, sizeof(src.sin_port));
  memcpy(over + 4, &src.sin_addr.s_addr, sizeof(src.sin_addr.s_addr));
  CHECK(real_send(sv[0], over, over_len, 0) == (ssize_t)over_len);
  size_t len = make_response_frame(frame, &src, "ok", 2, 0, 0);
  send_test_record(sv[0], frame, len);
  memset(buf, 0xCC, sizeof(buf));
  CHECK(pxy_udp_recv_message(sv[1], &obj, buf, sizeof(buf), 0, NULL, NULL) ==
        2);
  CHECK(memcmp(buf, "ok\xCC", 3) == 0); /* no 0xA5 filler, no header bytes */
  errno = 0;
  CHECK(pxy_udp_recv_message(sv[1], &obj, buf, sizeof(buf), MSG_DONTWAIT, NULL,
                             NULL) == -1);
  CHECK(IS_EAGAIN); /* the oversized record was consumed, not left queued */

  /* MSG_PEEK: the oversized record is discarded even when the valid frame is
   * only peeked, so the peek advances to it. */
  CHECK(real_send(sv[0], over, over_len, 0) == (ssize_t)over_len);
  len = make_response_frame(frame, &src, "peek", 4, 0, 0);
  send_test_record(sv[0], frame, len);
  CHECK(pxy_udp_recv_message(sv[1], &obj, buf, sizeof(buf), MSG_PEEK, NULL,
                             NULL) == 4);
  CHECK(memcmp(buf, "peek\xCC", 5) == 0);
  CHECK(pxy_udp_recv_message(sv[1], &obj, buf, sizeof(buf), 0, NULL, NULL) ==
        4);
  CHECK(memcmp(buf, "peek", 4) == 0);

  /* A record larger than the caller's frame buffer is detected via the true
   * record length instead of being truncated into a valid-looking frame. A
   * plain read would shorten the 100-byte record into 32 plausible header
   * bytes plus payload and hand "hidden" to the application; with the
   * internal MSG_TRUNC it is skipped and the next valid frame is returned
   * instead. */
  unsigned char small[32];
  unsigned char raw_over[100];
  memset(raw_over, 0, sizeof(raw_over));
  memcpy(raw_over + UDP_FRAME_HEADER_SIZE, "hidden", 6);
  CHECK(real_send(sv[0], raw_over, sizeof(raw_over), 0) ==
        (ssize_t)sizeof(raw_over));
  len = make_response_frame(frame, &src, "after", 5, 0, 0);
  send_test_record(sv[0], frame, len);
  memset(small, 0xCC, sizeof(small));
  CHECK(pxy_udp_recv_frame(sv[1], NULL, small, sizeof(small), MSG_DONTWAIT,
                           &datagram) == 0);
  /* The returned datagram is the valid frame, never the oversized record's
   * header or payload (the kernel's truncated copy of the skipped record is
   * overwritten by the valid frame in the shim-owned buffer). */
  CHECK(datagram.payload_len == 5);
  CHECK(memcmp(small + UDP_FRAME_HEADER_SIZE, "after", 5) == 0);
  CHECK(small[0] == 0 && small[1] == 0);
  CHECK(datagram.source.sin_port == src.sin_port);
  errno = 0;
  CHECK(pxy_udp_recv_frame(sv[1], NULL, frame, sizeof(frame), MSG_DONTWAIT,
                           &datagram) == -1);
  CHECK(IS_EAGAIN); /* the queue held exactly the two records above */

  free(over);
  destroy_test_socket(&obj);
  CHECK(real_close(sv[0]) == 0 && real_close(sv[1]) == 0);
}

/* ---- Stage 11.7: MSG_PEEK, MSG_TRUNC, MSG_DONTWAIT, zero-length datagrams
 * and short receive buffers, exercised on the shim helpers over a raw
 * SOCK_SEQPACKET socketpair that stands in for the broker endpoint. ---- */

static long long monotonic_ms(void) {
  struct timespec ts;
  CHECK(clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
  return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* Sleep, then either write one frame to the endpoint's peer or read a fixed
 * number of records from it; proves that a blocking call really waits. The
 * read count must empty the queue: Linux does not resume a SOCK_SEQPACKET
 * sender blocked on a full queue after a single record is read, only once
 * enough of the queue has been freed. */
struct delayed_io {
  int fd;
  int write; /* 1: write one frame, 0: read len records */
  unsigned char frame[64];
  size_t len;
  long delay_ms;
};

static void *delayed_io_thread(void *arg) {
  struct delayed_io *job = arg;
  struct timespec ts = {job->delay_ms / 1000,
                        (job->delay_ms % 1000) * 1000000L};
  while (nanosleep(&ts, &ts) != 0 && errno == EINTR)
    ;
  if (job->write) {
    send_test_record(job->fd, job->frame, job->len);
    return NULL;
  }
  for (size_t i = 0; i < job->len; i++)
    CHECK(real_recv(job->fd, job->frame, sizeof(job->frame), 0) >= 0);
  return NULL;
}

/* MSG_PEEK: the next datagram is returned with its source without being
 * consumed, so repeated peeks and the final receive all see the same data.
 * Short buffers and MSG_TRUNC follow Linux, a zero-length datagram is a real
 * queue entry rather than EOF, and the connected filter still applies. */
static void test_peek_keeps_datagram_and_source(void) {
  int sv[2];
  struct pxy_socket obj;
  struct sockaddr_in src, other, got;
  socklen_t gotlen;
  unsigned char frame[64];
  unsigned char buf[32];
  pthread_t thread;
  struct delayed_io job;

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  init_test_socket(&obj);
  make_addr(&src, "192.0.2.77", 7777);
  make_addr(&other, "192.0.2.78", 7778);

  /* Two queued datagrams: every peek returns the head and its source. */
  size_t len = make_response_frame(frame, &src, "head", 4, 0, 0);
  send_test_record(sv[0], frame, len);
  len = make_response_frame(frame, &other, "tail", 4, 0, 0);
  send_test_record(sv[0], frame, len);
  for (int i = 0; i < 3; i++) {
    memset(&got, 0, sizeof(got));
    gotlen = sizeof(got);
    memset(buf, 0xCC, sizeof(buf));
    CHECK(pxy_udp_recv_message(sv[1], &obj, buf, sizeof(buf), MSG_PEEK,
                               (struct sockaddr *)&got, &gotlen) == 4);
    CHECK(memcmp(buf, "head\xCC", 5) == 0);
    CHECK(gotlen == sizeof(struct sockaddr_in) && got.sin_family == AF_INET);
    CHECK(got.sin_port == src.sin_port &&
          got.sin_addr.s_addr == src.sin_addr.s_addr);
  }
  struct iovec iov = {buf, sizeof(buf)};
  struct msghdr msg = {0};
  msg.msg_name = &got;
  msg.msg_namelen = sizeof(got);
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  msg.msg_flags = 0x1234;
  memset(&got, 0, sizeof(got));
  CHECK(pxy_udp_recvmsg_message(sv[1], &obj, &msg, MSG_PEEK) == 4);
  CHECK(memcmp(buf, "head", 4) == 0 && msg.msg_flags == 0);
  CHECK(msg.msg_namelen == sizeof(got) && got.sin_port == src.sin_port);

  /* The consuming receive returns the same data and source; the next peek
   * shows the following datagram. */
  memset(&got, 0, sizeof(got));
  gotlen = sizeof(got);
  memset(buf, 0xCC, sizeof(buf));
  CHECK(pxy_udp_recv_message(sv[1], &obj, buf, sizeof(buf), 0,
                             (struct sockaddr *)&got, &gotlen) == 4);
  CHECK(memcmp(buf, "head\xCC", 5) == 0 && got.sin_port == src.sin_port);
  memset(&got, 0, sizeof(got));
  gotlen = sizeof(got);
  CHECK(pxy_udp_recv_message(sv[1], &obj, buf, sizeof(buf), MSG_PEEK,
                             (struct sockaddr *)&got, &gotlen) == 4);
  CHECK(memcmp(buf, "tail", 4) == 0 && got.sin_port == other.sin_port);
  CHECK(pxy_udp_recv_message(sv[1], &obj, buf, sizeof(buf), 0, NULL, NULL) ==
        4);
  CHECK(memcmp(buf, "tail", 4) == 0);

  /* Short buffer: the peek copies a prefix and leaves the whole datagram. */
  len = make_response_frame(frame, &src, "0123456789", 10, 0, 0);
  send_test_record(sv[0], frame, len);
  memset(buf, 0xCC, sizeof(buf));
  CHECK(pxy_udp_recv_message(sv[1], &obj, buf, 4, MSG_PEEK, NULL, NULL) == 4);
  CHECK(memcmp(buf, "0123\xCC", 5) == 0);
  /* MSG_PEEK|MSG_TRUNC reports the full length and still keeps it queued. */
  CHECK(pxy_udp_recv_message(sv[1], &obj, buf, 4, MSG_PEEK | MSG_TRUNC, NULL,
                             NULL) == 10);
  CHECK(memcmp(buf, "0123\xCC", 5) == 0);
  /* recvmsg peek with a short buffer sets MSG_TRUNC and keeps the frame. */
  char a[2] = {0}, b[2] = {0};
  struct iovec siov[2] = {{a, 2}, {b, 2}};
  struct msghdr smsg = {0};
  smsg.msg_iov = siov;
  smsg.msg_iovlen = 2;
  CHECK(pxy_udp_recvmsg_message(sv[1], &obj, &smsg, MSG_PEEK) == 4);
  CHECK(memcmp(a, "01", 2) == 0 && memcmp(b, "23", 2) == 0);
  CHECK(smsg.msg_flags == MSG_TRUNC);
  CHECK(pxy_udp_recvmsg_message(sv[1], &obj, &smsg, MSG_PEEK | MSG_TRUNC) ==
        10);
  CHECK(smsg.msg_flags == MSG_TRUNC);
  CHECK(pxy_udp_recv_message(sv[1], &obj, buf, sizeof(buf), 0, NULL, NULL) ==
        10);
  CHECK(memcmp(buf, "0123456789", 10) == 0);

  /* Peeking a zero-length datagram returns 0 and does not consume it. */
  len = make_response_frame(frame, &src, NULL, 0, 0, 0);
  send_test_record(sv[0], frame, len);
  memset(&got, 0, sizeof(got));
  gotlen = sizeof(got);
  CHECK(pxy_udp_recv_message(sv[1], &obj, buf, sizeof(buf), MSG_PEEK,
                             (struct sockaddr *)&got, &gotlen) == 0);
  CHECK(gotlen == sizeof(got) && got.sin_port == src.sin_port);
  CHECK(pxy_udp_recv_message(sv[1], &obj, buf, sizeof(buf), MSG_PEEK, NULL,
                             NULL) == 0);
  CHECK(pxy_udp_recv_message(sv[1], &obj, buf, sizeof(buf), 0, NULL, NULL) ==
        0);

  /* Empty queue: MSG_PEEK|MSG_DONTWAIT reports EAGAIN; a frame arriving
   * later is seen by a blocking peek, which then leaves it queued. */
  errno = 0;
  CHECK(pxy_udp_recv_message(sv[1], &obj, buf, sizeof(buf),
                             MSG_PEEK | MSG_DONTWAIT, NULL, NULL) == -1);
  CHECK(IS_EAGAIN);
  job.fd = sv[0];
  job.write = 1;
  job.len = make_response_frame(job.frame, &src, "late", 4, 0, 0);
  job.delay_ms = 200;
  CHECK(pthread_create(&thread, NULL, delayed_io_thread, &job) == 0);
  long long started = monotonic_ms();
  CHECK(pxy_udp_recv_message(sv[1], &obj, buf, sizeof(buf), MSG_PEEK, NULL,
                             NULL) == 4);
  CHECK(monotonic_ms() - started >= 150);
  CHECK(memcmp(buf, "late", 4) == 0);
  CHECK(pthread_join(thread, NULL) == 0);
  CHECK(pxy_udp_recv_message(sv[1], &obj, buf, sizeof(buf), MSG_DONTWAIT, NULL,
                             NULL) == 4);
  errno = 0;
  CHECK(pxy_udp_recv_message(sv[1], &obj, buf, sizeof(buf), MSG_DONTWAIT, NULL,
                             NULL) == -1);
  CHECK(IS_EAGAIN);

  /* Connected filter applies to peeks on a blocking socket: the non-matching
   * head is discarded and the peer's datagram is returned. */
  obj.state = PXY_SOCKET_CONNECTED;
  obj.connected = 1;
  obj.peer = src;
  len = make_response_frame(frame, &other, "drop", 4, 0, 0);
  send_test_record(sv[0], frame, len);
  len = make_response_frame(frame, &src, "keep", 4, 0, 0);
  send_test_record(sv[0], frame, len);
  memset(&got, 0, sizeof(got));
  gotlen = sizeof(got);
  CHECK(pxy_udp_recv_message(sv[1], &obj, buf, sizeof(buf), MSG_PEEK,
                             (struct sockaddr *)&got, &gotlen) == 4);
  CHECK(memcmp(buf, "keep", 4) == 0 && got.sin_port == src.sin_port);
  CHECK(pxy_udp_recv_message(sv[1], &obj, buf, sizeof(buf), 0, NULL, NULL) ==
        4);
  CHECK(memcmp(buf, "keep", 4) == 0);
  errno = 0;
  CHECK(pxy_udp_recv_message(sv[1], &obj, buf, sizeof(buf), MSG_DONTWAIT, NULL,
                             NULL) == -1);
  CHECK(IS_EAGAIN);

  destroy_test_socket(&obj);
  CHECK(real_close(sv[0]) == 0 && real_close(sv[1]) == 0);
}

/* MSG_TRUNC: a short buffer returns the full datagram length and copies the
 * prefix; recvmsg records MSG_TRUNC in msg_flags whenever the datagram did
 * not fit. The remainder is discarded so the queue continues with the next
 * datagram, and the send side accepts and ignores the flag. */
static void test_trunc_reports_full_length(void) {
  int sv[2];
  struct pxy_socket obj;
  struct sockaddr_in src, got;
  socklen_t gotlen;
  unsigned char frame[64], raw[64];
  unsigned char buf[32];

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  init_test_socket(&obj);
  make_addr(&src, "198.51.100.9", 6000);

  /* recvfrom: full length, prefix copied, source reported, consumed. */
  size_t len = make_response_frame(frame, &src, "truncation", 10, 0, 0);
  send_test_record(sv[0], frame, len);
  memset(buf, 0xCC, sizeof(buf));
  memset(&got, 0, sizeof(got));
  gotlen = sizeof(got);
  CHECK(pxy_udp_recv_message(sv[1], &obj, buf, 5, MSG_TRUNC,
                             (struct sockaddr *)&got, &gotlen) == 10);
  CHECK(memcmp(buf, "trunc\xCC", 6) == 0);
  CHECK(gotlen == sizeof(got) && got.sin_port == src.sin_port);
  errno = 0;
  CHECK(pxy_udp_recv_message(sv[1], &obj, buf, sizeof(buf), MSG_DONTWAIT, NULL,
                             NULL) == -1);
  CHECK(IS_EAGAIN);

  /* A zero-length buffer still returns the full length and consumes. */
  len = make_response_frame(frame, &src, "zero-buffer", 11, 0, 0);
  send_test_record(sv[0], frame, len);
  CHECK(pxy_udp_recv_message(sv[1], &obj, NULL, 0, MSG_TRUNC, NULL, NULL) ==
        11);
  errno = 0;
  CHECK(pxy_udp_recv_message(sv[1], &obj, buf, sizeof(buf), MSG_DONTWAIT, NULL,
                             NULL) == -1);
  CHECK(IS_EAGAIN);

  /* A buffer that fits returns the ordinary length. */
  len = make_response_frame(frame, &src, "fits", 4, 0, 0);
  send_test_record(sv[0], frame, len);
  CHECK(pxy_udp_recv_message(sv[1], &obj, buf, sizeof(buf), MSG_TRUNC, NULL,
                             NULL) == 4);
  CHECK(memcmp(buf, "fits", 4) == 0);

  /* A zero-length datagram is not truncated: 0, not an error. */
  len = make_response_frame(frame, &src, NULL, 0, 0, 0);
  send_test_record(sv[0], frame, len);
  errno = 0;
  CHECK(pxy_udp_recv_message(sv[1], &obj, buf, sizeof(buf), MSG_TRUNC, NULL,
                             NULL) == 0);
  CHECK(errno == 0);

  /* recvmsg: MSG_TRUNC is set with or without the flag in the call. */
  char a[2] = {0}, b[3] = {0}, c[1] = {0};
  struct iovec iov[4] = {{a, 2}, {NULL, 0}, {b, 3}, {c, 1}};
  struct msghdr msg = {0};
  msg.msg_iov = iov;
  msg.msg_iovlen = 4;
  len = make_response_frame(frame, &src, "abcdefghijkl", 12, 0, 0);
  send_test_record(sv[0], frame, len);
  msg.msg_flags = 0;
  CHECK(pxy_udp_recvmsg_message(sv[1], &obj, &msg, 0) == 6);
  CHECK(memcmp(a, "ab", 2) == 0 && memcmp(b, "cde", 3) == 0 && c[0] == 'f');
  CHECK(msg.msg_flags == MSG_TRUNC);
  send_test_record(sv[0], frame, len);
  msg.msg_flags = 0;
  CHECK(pxy_udp_recvmsg_message(sv[1], &obj, &msg, MSG_TRUNC) == 12);
  CHECK(memcmp(a, "ab", 2) == 0 && memcmp(b, "cde", 3) == 0 && c[0] == 'f');
  CHECK(msg.msg_flags == MSG_TRUNC);
  errno = 0;
  CHECK(pxy_udp_recvmsg_message(sv[1], &obj, &msg, MSG_DONTWAIT) == -1);
  CHECK(IS_EAGAIN);

  /* A fitting datagram leaves msg_flags clear, even with MSG_TRUNC passed. */
  len = make_response_frame(frame, &src, "fits", 4, 0, 0);
  send_test_record(sv[0], frame, len);
  msg.msg_flags = 0;
  CHECK(pxy_udp_recvmsg_message(sv[1], &obj, &msg, 0) == 4);
  CHECK(msg.msg_flags == 0);
  send_test_record(sv[0], frame, len);
  msg.msg_flags = 0;
  CHECK(pxy_udp_recvmsg_message(sv[1], &obj, &msg, MSG_TRUNC) == 4);
  CHECK(msg.msg_flags == 0);

  /* Zero total capacity returns 0: MSG_TRUNC for data, clear for empty. */
  struct msghdr zmsg = {0};
  len = make_response_frame(frame, &src, "0123456789", 10, 0, 0);
  send_test_record(sv[0], frame, len);
  zmsg.msg_flags = 0;
  CHECK(pxy_udp_recvmsg_message(sv[1], &obj, &zmsg, 0) == 0);
  CHECK(zmsg.msg_flags == MSG_TRUNC);
  errno = 0;
  CHECK(pxy_udp_recvmsg_message(sv[1], &obj, &zmsg, MSG_DONTWAIT) == -1);
  CHECK(IS_EAGAIN);
  len = make_response_frame(frame, &src, NULL, 0, 0, 0);
  send_test_record(sv[0], frame, len);
  zmsg.msg_flags = 0;
  CHECK(pxy_udp_recvmsg_message(sv[1], &obj, &zmsg, 0) == 0);
  CHECK(zmsg.msg_flags == 0);

  /* Send side: MSG_TRUNC is accepted and ignored; the frame is unchanged. */
  CHECK(pxy_udp_send_message(sv[1], &obj, "x", 1, MSG_TRUNC,
                             (const struct sockaddr *)&src, sizeof(src)) == 1);
  ssize_t n = real_recv(sv[0], raw, sizeof(raw), 0);
  CHECK(n == (ssize_t)UDP_FRAME_HEADER_SIZE + 1);
  CHECK(raw[0] == UDP_FLAG_DEST && raw[UDP_FRAME_HEADER_SIZE] == 'x');

  destroy_test_socket(&obj);
  CHECK(real_close(sv[0]) == 0 && real_close(sv[1]) == 0);
}

/* MSG_DONTWAIT: per-call nonblocking behaviour on receive and send that is
 * independent of O_NONBLOCK, never changes the descriptor flags, and leaves
 * a queued datagram untouched. Without the flag a blocking endpoint waits. */
static void test_dontwait_independent_of_nonblock(void) {
  int sv[2], full[2];
  struct pxy_socket obj;
  struct sockaddr_in src;
  unsigned char buf[32], raw[64];
  pthread_t thread;
  struct delayed_io job;

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  init_test_socket(&obj);
  make_addr(&src, "203.0.113.5", 5000);
  CHECK((fcntl(sv[1], F_GETFL) & O_NONBLOCK) == 0);

  /* Blocking endpoint: MSG_DONTWAIT turns an empty-queue receive into
   * EAGAIN/EWOULDBLOCK for every receive API, leaves the msghdr untouched
   * and does not set O_NONBLOCK. */
  errno = 0;
  CHECK(pxy_udp_recv_message(sv[1], &obj, buf, sizeof(buf), MSG_DONTWAIT, NULL,
                             NULL) == -1);
  CHECK(IS_EAGAIN);
  struct iovec iov = {buf, sizeof(buf)};
  struct msghdr msg = {0};
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  msg.msg_flags = 0x1234;
  msg.msg_controllen = 0x5A5A;
  errno = 0;
  CHECK(pxy_udp_recvmsg_message(sv[1], &obj, &msg, MSG_DONTWAIT) == -1);
  CHECK(IS_EAGAIN);
  CHECK(msg.msg_flags == 0x1234 && msg.msg_controllen == 0x5A5A);
  CHECK((fcntl(sv[1], F_GETFL) & O_NONBLOCK) == 0);

  /* Without the flag the same blocking endpoint waits for the datagram. */
  job.fd = sv[0];
  job.write = 1;
  job.len = make_response_frame(job.frame, &src, "wait", 4, 0, 0);
  job.delay_ms = 200;
  CHECK(pthread_create(&thread, NULL, delayed_io_thread, &job) == 0);
  long long started = monotonic_ms();
  CHECK(pxy_udp_recv_message(sv[1], &obj, buf, sizeof(buf), 0, NULL, NULL) ==
        4);
  CHECK(monotonic_ms() - started >= 150 && memcmp(buf, "wait", 4) == 0);
  CHECK(pthread_join(thread, NULL) == 0);

  /* With a datagram queued, MSG_DONTWAIT returns it at once. */
  size_t len = make_response_frame(raw, &src, "now", 3, 0, 0);
  send_test_record(sv[0], raw, len);
  CHECK(pxy_udp_recv_message(sv[1], &obj, buf, sizeof(buf), MSG_DONTWAIT, NULL,
                             NULL) == 3);
  CHECK(memcmp(buf, "now", 3) == 0);
  CHECK((fcntl(sv[1], F_GETFL) & O_NONBLOCK) == 0);

  /* Nonblocking endpoint: plain calls fail with EAGAIN without MSG_DONTWAIT
   * for recv/recvmsg and read/readv alike, and still deliver queued data. */
  CHECK(fcntl(sv[1], F_SETFL, O_NONBLOCK) == 0);
  errno = 0;
  CHECK(pxy_udp_recv_message(sv[1], &obj, buf, sizeof(buf), 0, NULL, NULL) ==
        -1);
  CHECK(IS_EAGAIN);
  errno = 0;
  CHECK(pxy_udp_recvmsg_message(sv[1], &obj, &msg, 0) == -1);
  CHECK(IS_EAGAIN);
  errno = 0;
  CHECK(pxy_udp_read_message(sv[1], &obj, buf, sizeof(buf)) == -1);
  CHECK(IS_EAGAIN);
  errno = 0;
  CHECK(pxy_udp_readv_message(sv[1], &obj, &iov, 1) == -1);
  CHECK(IS_EAGAIN);
  len = make_response_frame(raw, &src, "nb", 2, 0, 0);
  send_test_record(sv[0], raw, len);
  CHECK(pxy_udp_recv_message(sv[1], &obj, buf, sizeof(buf), 0, NULL, NULL) ==
        2);
  send_test_record(sv[0], raw, len);
  CHECK(pxy_udp_read_message(sv[1], &obj, buf, sizeof(buf)) == 2);
  send_test_record(sv[0], raw, len);
  CHECK(pxy_udp_readv_message(sv[1], &obj, &iov, 1) == 2);
  CHECK(memcmp(buf, "nb", 2) == 0);

  /* Send side: a full queue is reported as EAGAIN by MSG_DONTWAIT on a
   * blocking endpoint and by O_NONBLOCK alone; without either the send
   * waits until the peer drains the queue. */
  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, full) == 0);
  int queued = 0;
  for (;;) {
    errno = 0;
    if (pxy_udp_send_message(full[0], &obj, "f", 1, MSG_DONTWAIT,
                             (const struct sockaddr *)&src, sizeof(src)) == 1) {
      queued++;
      CHECK(queued < 100000);
      continue;
    }
    CHECK(IS_EAGAIN);
    break;
  }
  CHECK(queued > 0 && (fcntl(full[0], F_GETFL) & O_NONBLOCK) == 0);
  errno = 0;
  CHECK(pxy_udp_send_message(full[0], &obj, "f", 1, MSG_DONTWAIT,
                             (const struct sockaddr *)&src, sizeof(src)) == -1);
  CHECK(IS_EAGAIN);
  CHECK(fcntl(full[0], F_SETFL, O_NONBLOCK) == 0);
  errno = 0;
  CHECK(pxy_udp_send_message(full[0], &obj, "f", 1, 0,
                             (const struct sockaddr *)&src, sizeof(src)) == -1);
  CHECK(IS_EAGAIN);
  CHECK(fcntl(full[0], F_SETFL, 0) == 0);
  job.fd = full[1];
  job.write = 0;
  job.len = (size_t)queued;
  job.delay_ms = 200;
  CHECK(pthread_create(&thread, NULL, delayed_io_thread, &job) == 0);
  started = monotonic_ms();
  CHECK(pxy_udp_send_message(full[0], &obj, "f", 1, 0,
                             (const struct sockaddr *)&src, sizeof(src)) == 1);
  CHECK(monotonic_ms() - started >= 150);
  CHECK(pthread_join(thread, NULL) == 0);
  /* The drained frames are gone, so the waited-for frame is the only one. */
  CHECK(real_recv(full[1], raw, sizeof(raw), MSG_DONTWAIT) ==
        (ssize_t)UDP_FRAME_HEADER_SIZE + 1);
  errno = 0;
  CHECK(real_recv(full[1], raw, sizeof(raw), MSG_DONTWAIT) == -1);
  CHECK(IS_EAGAIN);

  destroy_test_socket(&obj);
  CHECK(real_close(sv[0]) == 0 && real_close(sv[1]) == 0);
  CHECK(real_close(full[0]) == 0 && real_close(full[1]) == 0);
}

/* Stage 13.1: O_NONBLOCK and MSG_DONTWAIT follow one EAGAIN contract on the
 * covered UDP path. On a blocking endpoint MSG_DONTWAIT fails at once while
 * the plain call waits (bounded by SO_RCVTIMEO/SO_SNDTIMEO); O_NONBLOCK set
 * after activation through the fcntl hook's F_SETFL forwarding (12.4) and
 * SOCK_NONBLOCK at creation behave exactly like MSG_DONTWAIT on the same
 * calls: EAGAIN on an empty receive queue and on a full send queue, never a
 * block and never another errno such as EIO, and draining the queue restores
 * sendability. The timing assertions and the alarm() watchdog in main bound
 * every wait. */
static struct pxy_socket *install_covered_endpoint(int fd);
static void connect_test_socket(struct pxy_socket *obj,
                                const struct sockaddr_in *dest);
static void test_nonblock_contract(void) {
  int sv[2], nb[2], queued = 0;
  struct pxy_socket *obj, obj2;
  struct sockaddr_in src;
  unsigned char buf[32], raw[64];
  struct timeval tv = {0, 80000};
  pthread_t thread;
  struct delayed_io job;
  long long started, waited;

  /* Covered endpoint with O_NONBLOCK raised after activation, through the
   * fcntl hook's F_SETFL forwarding (Stage 12.4). */
  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  obj = install_covered_endpoint(sv[1]);
  make_addr(&src, "203.0.113.9", 9000);
  connect_test_socket(obj, &src);
  CHECK((fcntl(sv[1], F_GETFL) & O_NONBLOCK) == 0);

  /* Blocking fd + MSG_DONTWAIT, empty queue: EAGAIN at once, not a wait. */
  started = monotonic_ms();
  errno = 0;
  CHECK(recv(sv[1], buf, sizeof(buf), MSG_DONTWAIT) == -1);
  CHECK(IS_EAGAIN);
  CHECK(monotonic_ms() - started < 100);

  /* F_SETFL reaches the endpoint and changes the next receive: the plain
   * call joins MSG_DONTWAIT in immediate EAGAIN and the flag survives. */
  CHECK(fcntl(sv[1], F_SETFL, O_NONBLOCK) == 0);
  CHECK((fcntl(sv[1], F_GETFL) & O_NONBLOCK) != 0);
  errno = 0;
  CHECK(recv(sv[1], buf, sizeof(buf), 0) == -1);
  CHECK(IS_EAGAIN);
  started = monotonic_ms();
  errno = 0;
  CHECK(recv(sv[1], buf, sizeof(buf), MSG_DONTWAIT) == -1);
  CHECK(IS_EAGAIN);
  CHECK(monotonic_ms() - started < 100);
  CHECK((fcntl(sv[1], F_GETFL) & O_NONBLOCK) != 0);

  /* Full send queue on the same nonblocking fd: EAGAIN for both flag
   * choices, nothing queued on failure. */
  for (;;) {
    errno = 0;
    if (send(sv[1], "f", 1, 0) == 1) {
      queued++;
      CHECK(queued < 100000);
      continue;
    }
    CHECK(IS_EAGAIN);
    break;
  }
  CHECK(queued > 0);
  errno = 0;
  CHECK(send(sv[1], "f", 1, MSG_DONTWAIT) == -1);
  CHECK(IS_EAGAIN);
  errno = 0;
  CHECK(send(sv[1], "f", 1, 0) == -1);
  CHECK(IS_EAGAIN);

  /* Back to blocking through the hook: MSG_DONTWAIT still fails at once on
   * the full queue, SO_SNDTIMEO bounds the plain call with EAGAIN. */
  CHECK(fcntl(sv[1], F_SETFL, 0) == 0);
  started = monotonic_ms();
  errno = 0;
  CHECK(send(sv[1], "f", 1, MSG_DONTWAIT) == -1);
  CHECK(IS_EAGAIN);
  CHECK(monotonic_ms() - started < 100);
  CHECK(setsockopt(sv[1], SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) == 0);
  started = monotonic_ms();
  errno = 0;
  CHECK(send(sv[1], "f", 1, 0) == -1);
  CHECK(IS_EAGAIN);
  waited = monotonic_ms() - started;
  CHECK(waited >= 70 && waited < 1000);
  /* Disable the timeout again so the drain wait below is unbounded. */
  struct timeval none = {0, 0};
  CHECK(setsockopt(sv[1], SOL_SOCKET, SO_SNDTIMEO, &none, sizeof(none)) == 0);

  /* A drainer empties the queue and the next blocking send succeeds: full
   * queue is recoverable backpressure, not a dead endpoint. */
  job.fd = sv[0];
  job.write = 0;
  job.len = (size_t)queued;
  job.delay_ms = 200;
  CHECK(pthread_create(&thread, NULL, delayed_io_thread, &job) == 0);
  started = monotonic_ms();
  CHECK(send(sv[1], "d", 1, 0) == 1);
  CHECK(monotonic_ms() - started >= 150);
  CHECK(pthread_join(thread, NULL) == 0);
  CHECK(real_recv(sv[0], raw, sizeof(raw), MSG_DONTWAIT) ==
        (ssize_t)UDP_FRAME_HEADER_SIZE + 1);
  CHECK(raw[UDP_FRAME_HEADER_SIZE] == 'd');

  /* SO_RCVTIMEO observable: the blocking receive returns EAGAIN after the
   * timeout, while MSG_DONTWAIT on the same fd is still immediate. */
  CHECK(setsockopt(sv[1], SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) == 0);
  started = monotonic_ms();
  errno = 0;
  CHECK(recv(sv[1], buf, sizeof(buf), 0) == -1);
  CHECK(IS_EAGAIN);
  waited = monotonic_ms() - started;
  CHECK(waited >= 70 && waited < 1000);
  started = monotonic_ms();
  errno = 0;
  CHECK(recv(sv[1], buf, sizeof(buf), MSG_DONTWAIT) == -1);
  CHECK(IS_EAGAIN);
  CHECK(monotonic_ms() - started < 100);

  CHECK(close(sv[1]) == 0);
  CHECK(real_close(sv[0]) == 0);

  /* SOCK_NONBLOCK at creation (the flag Stage 3.4 preserves onto the
   * endpoint): the same contract with the internal helpers on a raw
   * socketpair, receive and send alike. */
  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK, 0, nb) == 0);
  CHECK((fcntl(nb[1], F_GETFL) & O_NONBLOCK) != 0);
  init_test_socket(&obj2);
  connect_test_socket(&obj2, &src);
  errno = 0;
  CHECK(pxy_udp_recv_message(nb[1], &obj2, buf, sizeof(buf), 0, NULL, NULL) ==
        -1);
  CHECK(IS_EAGAIN);
  errno = 0;
  CHECK(pxy_udp_recv_message(nb[1], &obj2, buf, sizeof(buf), MSG_DONTWAIT,
                             NULL, NULL) == -1);
  CHECK(IS_EAGAIN);
  queued = 0;
  for (;;) {
    errno = 0;
    if (pxy_udp_send_message(nb[1], &obj2, "f", 1, 0,
                             (const struct sockaddr *)&src,
                             sizeof(src)) == 1) {
      queued++;
      CHECK(queued < 100000);
      continue;
    }
    CHECK(IS_EAGAIN);
    break;
  }
  errno = 0;
  CHECK(pxy_udp_send_message(nb[1], &obj2, "f", 1, MSG_DONTWAIT,
                             (const struct sockaddr *)&src,
                             sizeof(src)) == -1);
  CHECK(IS_EAGAIN);
  for (int i = 0; i < queued; i++)
    CHECK(real_recv(nb[0], raw, sizeof(raw), 0) ==
          (ssize_t)UDP_FRAME_HEADER_SIZE + 1);
  errno = 0;
  CHECK(real_recv(nb[0], raw, sizeof(raw), MSG_DONTWAIT) == -1);
  CHECK(IS_EAGAIN);

  destroy_test_socket(&obj2);
  CHECK(real_close(nb[0]) == 0 && real_close(nb[1]) == 0);
}

/* Stage 13.2: poll and select are not intercepted; the covered descriptor is
 * the Unix SOCK_SEQPACKET endpoint from socket() (early activation, 3.4), so
 * readiness is the kernel readiness of that endpoint (Stage 2 matrix and the
 * Stage 3 readiness section). Before the first datagram POLLIN is absent and
 * POLLOUT is set; a frame the broker side queued raises POLLIN for poll and
 * readability for select, level-triggered; blocking waits wake on the frame
 * write; timeouts return 0 without events after the requested interval; a
 * full send queue drops POLLOUT until the peer drains (13.1 semantics); a
 * mixed fd set reports each fd's own events; broker close surfaces as
 * POLLIN|POLLHUP with the queued frame delivered first and raw EOF mapped to
 * ECONNRESET by the receive hook (Stage 5.3). The timing assertions and the
 * alarm() watchdog bound every wait. */
static void test_poll_select_readiness(void) {
  int sv[2], pp[2], queued, nfds_max;
  struct pxy_socket *obj;
  struct sockaddr_in src;
  unsigned char frame[64], buf[64];
  size_t frame_len;
  struct pollfd fds[2];
  fd_set readfds;
  struct timeval tv;
  struct delayed_io job;
  pthread_t thread;
  long long started, waited;

  alarm(30);

  /* Empty endpoint: no spurious readability, POLLOUT while the send queue
   * has room, zero timeout returns at once and a non-zero timeout really
   * waits without reporting readiness. */
  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  obj = install_covered_endpoint(sv[1]);
  make_addr(&src, "203.0.113.9", 9000);
  connect_test_socket(obj, &src);

  fds[0].fd = sv[1];
  fds[0].events = POLLIN;
  fds[0].revents = 0;
  CHECK(poll(fds, 1, 0) == 0);
  CHECK(fds[0].revents == 0);

  FD_ZERO(&readfds);
  FD_SET(sv[1], &readfds);
  tv.tv_sec = 0;
  tv.tv_usec = 0;
  CHECK(select(sv[1] + 1, &readfds, NULL, NULL, &tv) == 0);
  CHECK(!FD_ISSET(sv[1], &readfds));

  fds[0].events = POLLOUT;
  CHECK(poll(fds, 1, 0) == 1);
  CHECK(fds[0].revents == POLLOUT);
  fds[0].events = POLLIN | POLLOUT;
  CHECK(poll(fds, 1, 0) == 1);
  CHECK(fds[0].revents == POLLOUT);

  started = monotonic_ms();
  fds[0].events = POLLIN;
  CHECK(poll(fds, 1, 150) == 0);
  CHECK(fds[0].revents == 0);
  waited = monotonic_ms() - started;
  CHECK(waited >= 100 && waited < 1000);

  FD_ZERO(&readfds);
  FD_SET(sv[1], &readfds);
  tv.tv_sec = 0;
  tv.tv_usec = 150000;
  started = monotonic_ms();
  CHECK(select(sv[1] + 1, &readfds, NULL, NULL, &tv) == 0);
  CHECK(!FD_ISSET(sv[1], &readfds));
  waited = monotonic_ms() - started;
  CHECK(waited >= 100 && waited < 1000);

  /* A queued broker frame raises POLLIN beside POLLOUT, and select reports
   * readability; both stay level-triggered until the frame is consumed. */
  frame_len = make_response_frame(frame, &src, "poll-ready", 10, 0, 0);
  send_test_record(sv[0], frame, frame_len);
  fds[0].events = POLLIN | POLLOUT;
  CHECK(poll(fds, 1, 0) == 1);
  CHECK(fds[0].revents == (short)(POLLIN | POLLOUT));
  FD_ZERO(&readfds);
  FD_SET(sv[1], &readfds);
  tv.tv_sec = 0;
  tv.tv_usec = 0;
  CHECK(select(sv[1] + 1, &readfds, NULL, NULL, &tv) == 1);
  CHECK(FD_ISSET(sv[1], &readfds));
  fds[0].events = POLLIN;
  CHECK(poll(fds, 1, 0) == 1);
  CHECK(fds[0].revents == POLLIN);
  CHECK(recv(sv[1], buf, sizeof(buf), MSG_DONTWAIT) == 10);
  CHECK(memcmp(buf, "poll-ready", 10) == 0);

  /* A blocking poll with a timeout wakes early on the frame write. */
  job.fd = sv[0];
  job.write = 1;
  job.len = make_response_frame(job.frame, &src, "late-frame", 10, 0, 0);
  job.delay_ms = 200;
  CHECK(pthread_create(&thread, NULL, delayed_io_thread, &job) == 0);
  started = monotonic_ms();
  fds[0].events = POLLIN;
  CHECK(poll(fds, 1, 2000) == 1);
  waited = monotonic_ms() - started;
  CHECK(waited >= 150 && waited < 1500);
  CHECK(fds[0].revents == POLLIN);
  CHECK(recv(sv[1], buf, sizeof(buf), MSG_DONTWAIT) == 10);
  CHECK(memcmp(buf, "late-frame", 10) == 0);
  CHECK(pthread_join(thread, NULL) == 0);

  /* A blocking select wakes the same way. */
  job.fd = sv[0];
  job.write = 1;
  job.len = make_response_frame(job.frame, &src, "sel-wake", 8, 0, 0);
  job.delay_ms = 200;
  CHECK(pthread_create(&thread, NULL, delayed_io_thread, &job) == 0);
  FD_ZERO(&readfds);
  FD_SET(sv[1], &readfds);
  tv.tv_sec = 2;
  tv.tv_usec = 0;
  started = monotonic_ms();
  CHECK(select(sv[1] + 1, &readfds, NULL, NULL, &tv) == 1);
  waited = monotonic_ms() - started;
  CHECK(waited >= 150 && waited < 1500);
  CHECK(FD_ISSET(sv[1], &readfds));
  CHECK(recv(sv[1], buf, sizeof(buf), MSG_DONTWAIT) == 8);
  CHECK(memcmp(buf, "sel-wake", 8) == 0);
  CHECK(pthread_join(thread, NULL) == 0);

  /* Infinite poll(-1) blocks until the writer thread delivers a frame. */
  job.fd = sv[0];
  job.write = 1;
  job.len = make_response_frame(job.frame, &src, "wake-up", 7, 0, 0);
  job.delay_ms = 150;
  CHECK(pthread_create(&thread, NULL, delayed_io_thread, &job) == 0);
  started = monotonic_ms();
  fds[0].events = POLLIN;
  CHECK(poll(fds, 1, -1) == 1);
  waited = monotonic_ms() - started;
  CHECK(waited >= 100 && waited < 1500);
  CHECK(fds[0].revents == POLLIN);
  CHECK(recv(sv[1], buf, sizeof(buf), MSG_DONTWAIT) == 7);
  CHECK(memcmp(buf, "wake-up", 7) == 0);
  CHECK(pthread_join(thread, NULL) == 0);

  CHECK(close(sv[1]) == 0);
  CHECK(real_close(sv[0]) == 0);

  /* Full send queue: POLLOUT clears and returns after the peer drains, the
   * readiness view of the 13.1 backpressure semantics. */
  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  obj = install_covered_endpoint(sv[1]);
  connect_test_socket(obj, &src);
  queued = 0;
  for (;;) {
    errno = 0;
    if (send(sv[1], "f", 1, MSG_DONTWAIT) == 1) {
      queued++;
      CHECK(queued < 100000);
      continue;
    }
    CHECK(IS_EAGAIN);
    break;
  }
  CHECK(queued > 0);
  fds[0].fd = sv[1];
  fds[0].events = POLLOUT;
  CHECK(poll(fds, 1, 0) == 0);
  CHECK(fds[0].revents == 0);
  for (int i = 0; i < queued; i++)
    CHECK(real_recv(sv[0], buf, sizeof(buf), 0) >=
          (ssize_t)UDP_FRAME_HEADER_SIZE);
  errno = 0;
  CHECK(real_recv(sv[0], buf, sizeof(buf), MSG_DONTWAIT) == -1);
  CHECK(IS_EAGAIN);
  fds[0].events = POLLOUT;
  CHECK(poll(fds, 1, 0) == 1);
  CHECK(fds[0].revents == POLLOUT);
  CHECK(close(sv[1]) == 0);
  CHECK(real_close(sv[0]) == 0);

  /* A mixed wait over the covered endpoint and an unrelated pipe reports
   * each fd's own events, for poll and select alike. */
  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  obj = install_covered_endpoint(sv[1]);
  connect_test_socket(obj, &src);
  CHECK(pipe(pp) == 0);
  CHECK(write(pp[1], "p", 1) == 1);
  fds[0].fd = sv[1];
  fds[0].events = POLLIN;
  fds[1].fd = pp[0];
  fds[1].events = POLLIN;
  CHECK(poll(fds, 2, 0) == 1);
  CHECK(fds[0].revents == 0);
  CHECK(fds[1].revents == POLLIN);
  FD_ZERO(&readfds);
  FD_SET(sv[1], &readfds);
  FD_SET(pp[0], &readfds);
  tv.tv_sec = 0;
  tv.tv_usec = 0;
  nfds_max = sv[1] > pp[0] ? sv[1] : pp[0];
  CHECK(select(nfds_max + 1, &readfds, NULL, NULL, &tv) == 1);
  CHECK(!FD_ISSET(sv[1], &readfds));
  CHECK(FD_ISSET(pp[0], &readfds));
  frame_len = make_response_frame(frame, &src, "mixed", 5, 0, 0);
  send_test_record(sv[0], frame, frame_len);
  fds[0].events = POLLIN;
  fds[1].events = POLLIN;
  CHECK(poll(fds, 2, 0) == 2);
  CHECK(fds[0].revents == POLLIN);
  CHECK(fds[1].revents == POLLIN);
  CHECK(recv(sv[1], buf, sizeof(buf), MSG_DONTWAIT) == 5);
  CHECK(memcmp(buf, "mixed", 5) == 0);
  CHECK(read(pp[0], buf, sizeof(buf)) == 1);
  CHECK(close(pp[0]) == 0);
  CHECK(close(pp[1]) == 0);
  CHECK(close(sv[1]) == 0);
  CHECK(real_close(sv[0]) == 0);

  /* Broker close: POLLIN|POLLHUP while a frame is queued; the frame is
   * delivered first, then raw EOF stays readable (poll and select) and the
   * receive hook maps it to ECONNRESET, repeatedly (Stage 5.3). */
  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  obj = install_covered_endpoint(sv[1]);
  connect_test_socket(obj, &src);
  frame_len = make_response_frame(frame, &src, "hup-frame", 9, 0, 0);
  send_test_record(sv[0], frame, frame_len);
  CHECK(real_close(sv[0]) == 0);
  fds[0].fd = sv[1];
  fds[0].events = POLLIN;
  CHECK(poll(fds, 1, 0) == 1);
  CHECK((fds[0].revents & POLLIN) != 0);
  CHECK((fds[0].revents & POLLHUP) != 0);
  CHECK((fds[0].revents & (POLLERR | POLLNVAL)) == 0);
  FD_ZERO(&readfds);
  FD_SET(sv[1], &readfds);
  tv.tv_sec = 0;
  tv.tv_usec = 0;
  CHECK(select(sv[1] + 1, &readfds, NULL, NULL, &tv) == 1);
  CHECK(FD_ISSET(sv[1], &readfds));
  CHECK(recv(sv[1], buf, sizeof(buf), MSG_DONTWAIT) == 9);
  CHECK(memcmp(buf, "hup-frame", 9) == 0);
  fds[0].events = POLLIN;
  CHECK(poll(fds, 1, 0) == 1);
  CHECK((fds[0].revents & POLLIN) != 0);
  CHECK((fds[0].revents & POLLHUP) != 0);
  FD_ZERO(&readfds);
  FD_SET(sv[1], &readfds);
  tv.tv_sec = 0;
  tv.tv_usec = 0;
  CHECK(select(sv[1] + 1, &readfds, NULL, NULL, &tv) == 1);
  CHECK(FD_ISSET(sv[1], &readfds));
  errno = 0;
  CHECK(recv(sv[1], buf, sizeof(buf), MSG_DONTWAIT) == -1);
  CHECK(errno == ECONNRESET);
  errno = 0;
  CHECK(recv(sv[1], buf, sizeof(buf), MSG_DONTWAIT) == -1);
  CHECK(errno == ECONNRESET);
  CHECK(close(sv[1]) == 0);

  alarm(0);
}

/* Stage 13.3: epoll is not intercepted, and under early activation (3.4) the
 * covered fd is the final Unix endpoint from the moment socket() returns, so
 * every epoll_ctl registration targets that endpoint, is never stale and
 * needs no re-add; readiness is the kernel endpoint's own. Pinned kernel
 * behavior (probe on Linux 7.3.10-200.fc44.x86_64): registrations are keyed
 * by (open file description, fd number), so ADD of a dup'd number succeeds
 * while ADD of the same number fails with EEXIST and both numbers are
 * notified separately; a registration is released when the file's last
 * reference closes, so a reused fd number (12.8) carries no stale entry, DEL
 * through the reused number fails with ENOENT and a fresh ADD works. Stage
 * 13.4 completes the readiness matrix: level-triggered reports one EPOLLIN
 * per wait for any number of queued frames until drained, and EPOLLET is
 * the kernel's own edge semantics on the endpoint (no interception, drain
 * until EAGAIN; EPOLLEXCLUSIVE and other advanced epoll features stay
 * outside the MVP, 2.8). */
static void test_epoll_readiness(void) {
  int sv[2], tv[2], ep, d, number, queued;
  struct pxy_socket *obj, *fresh;
  struct sockaddr_in src;
  struct epoll_event ev[4];
  unsigned char frame[64], buf[64];
  size_t frame_len;
  struct delayed_io job;
  pthread_t thread;
  long long started, waited;

  alarm(30);

  /* Registration at the earliest possible point: the endpoint is added to
   * the epoll instance immediately after it comes to exist (the earliest a
   * covered fd can be observed) and stays correct for its whole life. */
  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  obj = install_covered_endpoint(sv[1]);
  make_addr(&src, "203.0.113.9", 9000);
  connect_test_socket(obj, &src);
  number = sv[1];
  CHECK((ep = epoll_create1(EPOLL_CLOEXEC)) >= 0);

  /* Empty endpoint: exactly one event, EPOLLOUT only, no spurious
   * readability. Level-triggered EPOLLOUT is reported on every wait while
   * the endpoint can accept frames, so the bounded silent wait uses an
   * EPOLLIN-only interest (the MOD also starts the re-registration checks
   * below). */
  ev[0].events = EPOLLIN | EPOLLOUT;
  ev[0].data.fd = number;
  CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, number, &ev[0]) == 0);
  CHECK(epoll_wait(ep, ev, 4, 0) == 1);
  CHECK(ev[0].data.fd == number);
  CHECK(ev[0].events == (uint32_t)EPOLLOUT);
  ev[0].events = EPOLLIN;
  CHECK(epoll_ctl(ep, EPOLL_CTL_MOD, number, &ev[0]) == 0);
  started = monotonic_ms();
  CHECK(epoll_wait(ep, ev, 4, 150) == 0);
  waited = monotonic_ms() - started;
  CHECK(waited >= 100 && waited < 1000);

  /* A queued broker frame raises EPOLLIN; level-triggered, every wait keeps
   * reporting until the frame is consumed. */
  frame_len = make_response_frame(frame, &src, "epoll-ready", 11, 0, 0);
  send_test_record(sv[0], frame, frame_len);
  CHECK(epoll_wait(ep, ev, 4, 0) == 1);
  CHECK(ev[0].data.fd == number);
  CHECK(ev[0].events == (uint32_t)EPOLLIN);
  CHECK(epoll_wait(ep, ev, 4, 0) == 1);
  CHECK(ev[0].events == (uint32_t)EPOLLIN);
  CHECK(recv(number, buf, sizeof(buf), MSG_DONTWAIT) == 11);
  CHECK(memcmp(buf, "epoll-ready", 11) == 0);
  CHECK(epoll_wait(ep, ev, 4, 0) == 0);

  /* Stage 13.4, level-triggered multi-frame: N queued frames are a single
   * level, not one event per frame — every wait reports exactly one EPOLLIN
   * while any datagram remains, and consuming one frame at a time keeps the
   * level up until the queue drains, then falls silent. */
  frame_len = make_response_frame(frame, &src, "lt-frame-1", 10, 0, 0);
  send_test_record(sv[0], frame, frame_len);
  frame_len = make_response_frame(frame, &src, "lt-frame-2", 10, 0, 0);
  send_test_record(sv[0], frame, frame_len);
  CHECK(epoll_wait(ep, ev, 4, 0) == 1);
  CHECK(ev[0].data.fd == number);
  CHECK(ev[0].events == (uint32_t)EPOLLIN);
  CHECK(epoll_wait(ep, ev, 4, 0) == 1);
  CHECK(ev[0].events == (uint32_t)EPOLLIN);
  CHECK(recv(number, buf, sizeof(buf), MSG_DONTWAIT) == 10);
  CHECK(memcmp(buf, "lt-frame-1", 10) == 0);
  CHECK(epoll_wait(ep, ev, 4, 0) == 1);
  CHECK(ev[0].events == (uint32_t)EPOLLIN);
  CHECK(recv(number, buf, sizeof(buf), MSG_DONTWAIT) == 10);
  CHECK(memcmp(buf, "lt-frame-2", 10) == 0);
  CHECK(epoll_wait(ep, ev, 4, 0) == 0);

  /* A blocking epoll_wait wakes early when the fake broker writes a frame. */
  job.fd = sv[0];
  job.write = 1;
  job.len = make_response_frame(job.frame, &src, "epoll-wake", 10, 0, 0);
  job.delay_ms = 200;
  CHECK(pthread_create(&thread, NULL, delayed_io_thread, &job) == 0);
  started = monotonic_ms();
  CHECK(epoll_wait(ep, ev, 4, 2000) == 1);
  waited = monotonic_ms() - started;
  CHECK(waited >= 150 && waited < 1500);
  CHECK(ev[0].data.fd == number);
  CHECK(ev[0].events == (uint32_t)EPOLLIN);
  CHECK(recv(number, buf, sizeof(buf), MSG_DONTWAIT) == 10);
  CHECK(memcmp(buf, "epoll-wake", 10) == 0);
  CHECK(pthread_join(thread, NULL) == 0);

  /* Re-registration: MOD widens the interest back to EPOLLIN|EPOLLOUT so
   * write readiness returns; DEL removes the entry (a second DEL fails
   * ENOENT) and ADD re-arms it. */
  ev[0].events = EPOLLIN | EPOLLOUT;
  ev[0].data.fd = number;
  CHECK(epoll_ctl(ep, EPOLL_CTL_MOD, number, &ev[0]) == 0);
  CHECK(epoll_wait(ep, ev, 4, 0) == 1);
  CHECK(ev[0].events == (uint32_t)EPOLLOUT);
  frame_len = make_response_frame(frame, &src, "epoll-mod", 9, 0, 0);
  send_test_record(sv[0], frame, frame_len);
  CHECK(epoll_wait(ep, ev, 4, 0) == 1);
  CHECK(ev[0].events == (uint32_t)(EPOLLIN | EPOLLOUT));
  CHECK(recv(number, buf, sizeof(buf), MSG_DONTWAIT) == 9);
  CHECK(memcmp(buf, "epoll-mod", 9) == 0);
  CHECK(epoll_ctl(ep, EPOLL_CTL_DEL, number, NULL) == 0);
  errno = 0;
  CHECK(epoll_ctl(ep, EPOLL_CTL_DEL, number, NULL) == -1 && errno == ENOENT);
  CHECK(epoll_wait(ep, ev, 4, 0) == 0);
  CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, number, &ev[0]) == 0);
  CHECK(epoll_wait(ep, ev, 4, 0) == 1);
  CHECK(ev[0].events == (uint32_t)EPOLLOUT);

  /* Duplicated fds share the endpoint open file description: the dup'd
   * number is a separate registration key, one frame is reported through
   * both numbers, and removing the duplicate leaves the original working. */
  CHECK((d = dup(number)) >= 0);
  ev[0].events = EPOLLIN | EPOLLOUT;
  ev[0].data.fd = d;
  CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, d, &ev[0]) == 0);
  errno = 0;
  CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, number, &ev[0]) == -1 &&
        errno == EEXIST);
  frame_len = make_response_frame(frame, &src, "epoll-dup", 9, 0, 0);
  send_test_record(sv[0], frame, frame_len);
  CHECK(epoll_wait(ep, ev, 4, 0) == 2);
  CHECK((ev[0].data.fd == number && ev[1].data.fd == d) ||
        (ev[0].data.fd == d && ev[1].data.fd == number));
  CHECK(ev[0].events == (uint32_t)(EPOLLIN | EPOLLOUT));
  CHECK(ev[1].events == (uint32_t)(EPOLLIN | EPOLLOUT));
  CHECK(recv(number, buf, sizeof(buf), MSG_DONTWAIT) == 9);
  CHECK(memcmp(buf, "epoll-dup", 9) == 0);
  CHECK(epoll_wait(ep, ev, 4, 0) == 2);
  CHECK(ev[0].events == (uint32_t)EPOLLOUT);
  CHECK(ev[1].events == (uint32_t)EPOLLOUT);
  CHECK(epoll_ctl(ep, EPOLL_CTL_DEL, d, NULL) == 0);
  frame_len = make_response_frame(frame, &src, "epoll-one", 9, 0, 0);
  send_test_record(sv[0], frame, frame_len);
  CHECK(epoll_wait(ep, ev, 4, 0) == 1);
  CHECK(ev[0].data.fd == number);
  CHECK(ev[0].events == (uint32_t)(EPOLLIN | EPOLLOUT));
  CHECK(recv(number, buf, sizeof(buf), MSG_DONTWAIT) == 9);
  CHECK(memcmp(buf, "epoll-one", 9) == 0);
  CHECK(close(d) == 0);

  /* Broker close: EPOLLIN|EPOLLHUP while a frame is queued, level-triggered
   * across waits, the frame is delivered first and the raw EOF maps to
   * ECONNRESET on repeated receives (Stage 5.3). */
  frame_len = make_response_frame(frame, &src, "epoll-hup", 9, 0, 0);
  send_test_record(sv[0], frame, frame_len);
  CHECK(real_close(sv[0]) == 0);
  CHECK(epoll_wait(ep, ev, 4, 0) == 1);
  CHECK(ev[0].data.fd == number);
  CHECK((ev[0].events & EPOLLIN) != 0 && (ev[0].events & EPOLLHUP) != 0);
  CHECK((ev[0].events & EPOLLERR) == 0);
  CHECK(epoll_wait(ep, ev, 4, 0) == 1);
  CHECK((ev[0].events & EPOLLIN) != 0 && (ev[0].events & EPOLLHUP) != 0);
  CHECK(recv(number, buf, sizeof(buf), MSG_DONTWAIT) == 9);
  CHECK(memcmp(buf, "epoll-hup", 9) == 0);
  CHECK(epoll_wait(ep, ev, 4, 0) == 1);
  CHECK((ev[0].events & EPOLLIN) != 0 && (ev[0].events & EPOLLHUP) != 0);
  errno = 0;
  CHECK(recv(number, buf, sizeof(buf), MSG_DONTWAIT) == -1);
  CHECK(errno == ECONNRESET);
  errno = 0;
  CHECK(recv(number, buf, sizeof(buf), MSG_DONTWAIT) == -1);
  CHECK(errno == ECONNRESET);
  CHECK(close(number) == 0);

  /* Stage 12.8 fd-number reuse: the registration belongs to the endpoint's
   * open file description and dies with its last close, so the new covered
   * socket at the reused number starts unregistered: its frames do not fire
   * the dead entry, DEL through the reused number fails ENOENT (the kernel
   * looks up the new file), and a fresh ADD carries the new frames. */
  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  obj = install_covered_endpoint(sv[1]);
  make_addr(&src, "203.0.113.9", 9000);
  connect_test_socket(obj, &src);
  number = sv[1];
  ev[0].events = EPOLLIN;
  ev[0].data.fd = number;
  CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, number, &ev[0]) == 0);
  /* The replacement pair is created while the number is still taken. */
  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, tv) == 0);
  CHECK(close(number) == 0);
  fresh = install_covered_endpoint(tv[1]);
  connect_test_socket(fresh, &src);
  CHECK(dup2(tv[1], number) == number);
  frame_len = make_response_frame(frame, &src, "fresh-ep", 8, 0, 0);
  send_test_record(tv[0], frame, frame_len);
  CHECK(epoll_wait(ep, ev, 4, 200) == 0);
  errno = 0;
  CHECK(epoll_ctl(ep, EPOLL_CTL_DEL, number, NULL) == -1 && errno == ENOENT);
  ev[0].events = EPOLLIN | EPOLLOUT;
  ev[0].data.fd = number;
  CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, number, &ev[0]) == 0);
  CHECK(epoll_wait(ep, ev, 4, 0) == 1);
  CHECK(ev[0].data.fd == number);
  CHECK(ev[0].events == (uint32_t)(EPOLLIN | EPOLLOUT));
  CHECK(recv(number, buf, sizeof(buf), MSG_DONTWAIT) == 8);
  CHECK(memcmp(buf, "fresh-ep", 8) == 0);
  CHECK(close(number) == 0);
  CHECK(close(tv[1]) == 0);
  CHECK(real_close(tv[0]) == 0);
  CHECK(real_close(sv[0]) == 0);

  /* Stage 13.4, edge-triggered: the design keeps epoll un-intercepted and
   * declares EPOLLET supported through normal kernel endpoint semantics
   * ("one notification per readiness transition"; EPOLLEXCLUSIVE and other
   * advanced epoll features stay outside the MVP API matrix, 2.8), so what
   * is pinned here is the kernel's own ET behavior on the covered
   * SOCK_SEQPACKET endpoint. Because one frame is one readable record — no
   * partial reads — the standard ET drain loop until EAGAIN never splits a
   * datagram. Pinned: a multi-frame burst while no one waits arrives as
   * exactly one edge; the consumed edge does not re-fire while frames wait
   * unread; draining until EAGAIN consumes every queued frame in order;
   * the next arrival after the drain produces a fresh edge; broker close
   * is its own transition delivering one EPOLLIN|EPOLLHUP edge (the kernel
   * reports HUP in ET too), consumed once. */
  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  obj = install_covered_endpoint(sv[1]);
  connect_test_socket(obj, &src);
  ev[0].events = EPOLLIN | EPOLLET;
  ev[0].data.fd = sv[1];
  CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, sv[1], &ev[0]) == 0);
  CHECK(epoll_wait(ep, ev, 4, 150) == 0);
  frame_len = make_response_frame(frame, &src, "et-first", 8, 0, 0);
  send_test_record(sv[0], frame, frame_len);
  frame_len = make_response_frame(frame, &src, "et-second", 9, 0, 0);
  send_test_record(sv[0], frame, frame_len);
  frame_len = make_response_frame(frame, &src, "et-third", 8, 0, 0);
  send_test_record(sv[0], frame, frame_len);
  CHECK(epoll_wait(ep, ev, 4, 2000) == 1);
  CHECK(ev[0].data.fd == sv[1]);
  CHECK(ev[0].events == (uint32_t)EPOLLIN);
  CHECK(epoll_wait(ep, ev, 4, 150) == 0);
  /* The standard ET practice: drain until EAGAIN. */
  CHECK(recv(sv[1], buf, sizeof(buf), MSG_DONTWAIT) == 8);
  CHECK(memcmp(buf, "et-first", 8) == 0);
  CHECK(recv(sv[1], buf, sizeof(buf), MSG_DONTWAIT) == 9);
  CHECK(memcmp(buf, "et-second", 9) == 0);
  CHECK(recv(sv[1], buf, sizeof(buf), MSG_DONTWAIT) == 8);
  CHECK(memcmp(buf, "et-third", 8) == 0);
  errno = 0;
  CHECK(recv(sv[1], buf, sizeof(buf), MSG_DONTWAIT) == -1);
  CHECK(IS_EAGAIN);
  frame_len = make_response_frame(frame, &src, "et-later", 8, 0, 0);
  send_test_record(sv[0], frame, frame_len);
  CHECK(epoll_wait(ep, ev, 4, 2000) == 1);
  CHECK(ev[0].events == (uint32_t)EPOLLIN);
  CHECK(recv(sv[1], buf, sizeof(buf), MSG_DONTWAIT) == 8);
  CHECK(memcmp(buf, "et-later", 8) == 0);
  CHECK(real_close(sv[0]) == 0);
  CHECK(epoll_wait(ep, ev, 4, 2000) == 1);
  CHECK((ev[0].events & EPOLLIN) != 0 && (ev[0].events & EPOLLHUP) != 0);
  CHECK((ev[0].events & EPOLLERR) == 0);
  CHECK(epoll_wait(ep, ev, 4, 150) == 0);
  errno = 0;
  CHECK(recv(sv[1], buf, sizeof(buf), MSG_DONTWAIT) == -1);
  CHECK(errno == ECONNRESET);
  CHECK(close(sv[1]) == 0);

  /* Stage 13.4, EPOLLOUT edge: write readiness follows the same kernel
   * transition rules. The registration reports the initial writable state
   * once, stays silent while the state does not change — writable or
   * queue-full alike — and each full -> non-full transition (the fake
   * broker draining the frames the covered socket sent) raises exactly one
   * EPOLLOUT edge, on every such transition. */
  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  obj = install_covered_endpoint(sv[1]);
  connect_test_socket(obj, &src);
  ev[0].events = EPOLLOUT | EPOLLET;
  ev[0].data.fd = sv[1];
  CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, sv[1], &ev[0]) == 0);
  CHECK(epoll_wait(ep, ev, 4, 2000) == 1);
  CHECK(ev[0].data.fd == sv[1]);
  CHECK(ev[0].events == (uint32_t)EPOLLOUT);
  CHECK(epoll_wait(ep, ev, 4, 150) == 0);
  /* Fill the endpoint send queue through the covered socket (13.1
   * backpressure): sends succeed while room remains, then EAGAIN. */
  queued = 0;
  for (;;) {
    errno = 0;
    if (send(sv[1], "f", 1, MSG_DONTWAIT) == 1) {
      queued++;
      CHECK(queued < 100000);
      continue;
    }
    CHECK(IS_EAGAIN);
    break;
  }
  CHECK(queued > 0);
  CHECK(epoll_wait(ep, ev, 4, 150) == 0);
  /* The peer draining the queue is the full -> non-full transition. */
  for (int i = 0; i < queued; i++)
    CHECK(real_recv(sv[0], buf, sizeof(buf), 0) >=
          (ssize_t)UDP_FRAME_HEADER_SIZE);
  errno = 0;
  CHECK(real_recv(sv[0], buf, sizeof(buf), MSG_DONTWAIT) == -1);
  CHECK(IS_EAGAIN);
  CHECK(epoll_wait(ep, ev, 4, 2000) == 1);
  CHECK(ev[0].data.fd == sv[1]);
  CHECK(ev[0].events == (uint32_t)EPOLLOUT);
  CHECK(epoll_wait(ep, ev, 4, 150) == 0);
  /* A second fill/drain cycle raises its own edge. */
  queued = 0;
  for (;;) {
    errno = 0;
    if (send(sv[1], "f", 1, MSG_DONTWAIT) == 1) {
      queued++;
      CHECK(queued < 100000);
      continue;
    }
    CHECK(IS_EAGAIN);
    break;
  }
  CHECK(queued > 0);
  for (int i = 0; i < queued; i++)
    CHECK(real_recv(sv[0], buf, sizeof(buf), 0) >=
          (ssize_t)UDP_FRAME_HEADER_SIZE);
  errno = 0;
  CHECK(real_recv(sv[0], buf, sizeof(buf), MSG_DONTWAIT) == -1);
  CHECK(IS_EAGAIN);
  CHECK(epoll_wait(ep, ev, 4, 2000) == 1);
  CHECK(ev[0].events == (uint32_t)EPOLLOUT);
  CHECK(close(sv[1]) == 0);
  CHECK(real_close(sv[0]) == 0);

  CHECK(close(ep) == 0);

  alarm(0);
}

/* Zero-length datagrams: send(NULL, 0), sendto(NULL, 0) and sendmsg with no
 * or empty iovecs each produce one 8-byte frame, and every receive API
 * returns 0 for it (never EOF/EAGAIN) while keeping queue order. read() and
 * readv() with zero capacity return 0 without consuming a queued datagram,
 * whereas recv() with a zero-length buffer consumes it. */
static void test_zero_length_datagrams(void) {
  int sv[2];
  struct pxy_socket obj;
  struct sockaddr_in src, other, got;
  socklen_t gotlen;
  unsigned char frame[64], raw[64];
  unsigned char buf[32];

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  init_test_socket(&obj);
  make_addr(&src, "192.0.2.90", 9000);
  make_addr(&other, "192.0.2.91", 9001);

  /* Every zero-length send form writes exactly one header-only frame. */
  CHECK(pxy_udp_send_message(sv[1], &obj, NULL, 0, 0,
                             (const struct sockaddr *)&src, sizeof(src)) == 0);
  CHECK(real_recv(sv[0], raw, sizeof(raw), 0) == UDP_FRAME_HEADER_SIZE);
  obj.state = PXY_SOCKET_CONNECTED;
  obj.connected = 1;
  obj.peer = src;
  CHECK(pxy_udp_send_message(sv[1], &obj, "", 0, 0, NULL, 0) == 0);
  CHECK(real_recv(sv[0], raw, sizeof(raw), 0) == UDP_FRAME_HEADER_SIZE);
  struct msghdr msg = {0};
  msg.msg_iovlen = 0;
  CHECK(pxy_udp_sendmsg_message(sv[1], &obj, &msg, 0) == 0);
  CHECK(real_recv(sv[0], raw, sizeof(raw), 0) == UDP_FRAME_HEADER_SIZE);
  struct iovec empty[2] = {{NULL, 0}, {"", 0}};
  msg.msg_iov = empty;
  msg.msg_iovlen = 2;
  CHECK(pxy_udp_sendmsg_message(sv[1], &obj, &msg, 0) == 0);
  CHECK(real_recv(sv[0], raw, sizeof(raw), 0) == UDP_FRAME_HEADER_SIZE);
  obj.state = PXY_SOCKET_CREATED;
  obj.connected = 0;

  /* Without a peer the zero-length forms still need a destination. */
  errno = 0;
  CHECK(pxy_udp_send_message(sv[1], &obj, NULL, 0, 0, NULL, 0) == -1);
  CHECK(errno == EDESTADDRREQ);
  errno = 0;
  CHECK(pxy_udp_send_message(sv[1], &obj, "", 0, 0, NULL, 0) == -1);
  CHECK(errno == EDESTADDRREQ);
  errno = 0;
  CHECK(pxy_udp_sendmsg_message(sv[1], &obj, &msg, 0) == -1);
  CHECK(errno == EDESTADDRREQ);

  /* Empty datagrams followed by data: every receive API returns 0 for the
   * empty one with its source and the buffer stays untouched. */
  size_t len = make_response_frame(frame, &src, NULL, 0, 0, 0);
  send_test_record(sv[0], frame, len);
  send_test_record(sv[0], frame, len);
  send_test_record(sv[0], frame, len);
  send_test_record(sv[0], frame, len);
  len = make_response_frame(frame, &other, "x", 1, 0, 0);
  send_test_record(sv[0], frame, len);

  memset(buf, 0xCC, sizeof(buf));
  memset(&got, 0, sizeof(got));
  gotlen = sizeof(got);
  errno = 0;
  CHECK(pxy_udp_recv_message(sv[1], &obj, buf, sizeof(buf), 0,
                             (struct sockaddr *)&got, &gotlen) == 0);
  CHECK(errno == 0 && buf[0] == 0xCC && gotlen == sizeof(got));
  CHECK(got.sin_port == src.sin_port);
  struct iovec iov = {buf, sizeof(buf)};
  struct msghdr rmsg = {0};
  rmsg.msg_name = &got;
  rmsg.msg_namelen = sizeof(got);
  rmsg.msg_iov = &iov;
  rmsg.msg_iovlen = 1;
  rmsg.msg_flags = 0x1234;
  memset(&got, 0, sizeof(got));
  CHECK(pxy_udp_recvmsg_message(sv[1], &obj, &rmsg, 0) == 0);
  CHECK(buf[0] == 0xCC && rmsg.msg_flags == 0 && rmsg.msg_controllen == 0);
  CHECK(rmsg.msg_namelen == sizeof(got) && got.sin_port == src.sin_port);
  CHECK(pxy_udp_read_message(sv[1], &obj, buf, sizeof(buf)) == 0);
  CHECK(buf[0] == 0xCC);
  CHECK(pxy_udp_readv_message(sv[1], &obj, &iov, 1) == 0);
  CHECK(buf[0] == 0xCC);
  CHECK(pxy_udp_read_message(sv[1], &obj, buf, sizeof(buf)) == 1);
  CHECK(buf[0] == 'x' && buf[1] == 0xCC);

  /* read()/readv() with zero capacity do not consume a queued datagram. */
  len = make_response_frame(frame, &other, "kept", 4, 0, 0);
  send_test_record(sv[0], frame, len);
  CHECK(pxy_udp_read_message(sv[1], &obj, NULL, 0) == 0);
  CHECK(pxy_udp_readv_message(sv[1], &obj, empty, 2) == 0);
  CHECK(pxy_udp_readv_message(sv[1], &obj, NULL, 0) == 0);
  CHECK(pxy_udp_read_message(sv[1], &obj, buf, sizeof(buf)) == 4);
  CHECK(memcmp(buf, "kept", 4) == 0);

  /* recv() with a zero-length buffer consumes the datagram and returns 0. */
  len = make_response_frame(frame, &other, "gone", 4, 0, 0);
  send_test_record(sv[0], frame, len);
  CHECK(pxy_udp_recv_message(sv[1], &obj, NULL, 0, 0, NULL, NULL) == 0);
  errno = 0;
  CHECK(pxy_udp_recv_message(sv[1], &obj, buf, sizeof(buf), MSG_DONTWAIT, NULL,
                             NULL) == -1);
  CHECK(IS_EAGAIN);

  /* A dead endpoint is EOF (ECONNRESET), never a zero-length datagram. */
  CHECK(real_close(sv[0]) == 0);
  errno = 0;
  CHECK(pxy_udp_recv_message(sv[1], &obj, buf, sizeof(buf), 0, NULL, NULL) ==
        -1);
  CHECK(errno == ECONNRESET);

  destroy_test_socket(&obj);
  CHECK(real_close(sv[1]) == 0);
}

static void queue_two_datagrams(int fd, unsigned char *frame,
                                const struct sockaddr_in *src) {
  size_t len = make_response_frame(frame, src, "first-datagram!!", 16, 0, 0);
  send_test_record(fd, frame, len);
  len = make_response_frame(frame, src, "second-datagram", 14, 0, 0);
  send_test_record(fd, frame, len);
}

/* Short receive buffers: every receive API copies the prefix, discards the
 * rest of the datagram and leaves the next datagram intact. The whole IPC
 * frame is consumed first, so a short user buffer never truncates the frame
 * itself, not even for a maximum-size datagram. */
static void test_short_buffer_keeps_next_datagram(void) {
  int sv[2];
  struct pxy_socket obj;
  struct sockaddr_in src, got;
  socklen_t gotlen;
  unsigned char frame[64];
  unsigned char buf[32], prefix[1000];
  const char *second = "second-datagram";

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  init_test_socket(&obj);
  make_addr(&src, "203.0.113.20", 2000);

  /* recvfrom/recv. */
  queue_two_datagrams(sv[0], frame, &src);
  memset(buf, 0xCC, sizeof(buf));
  memset(&got, 0, sizeof(got));
  gotlen = sizeof(got);
  CHECK(pxy_udp_recv_message(sv[1], &obj, buf, 7, 0,
                             (struct sockaddr *)&got, &gotlen) == 7);
  CHECK(memcmp(buf, "first-d\xCC", 8) == 0 && got.sin_port == src.sin_port);
  CHECK(pxy_udp_recv_message(sv[1], &obj, buf, sizeof(buf), 0, NULL, NULL) ==
        14);
  CHECK(memcmp(buf, second, 14) == 0);

  /* recvmsg: the prefix is scattered in iovec order and MSG_TRUNC is set. */
  char a[3] = {0}, b[4] = {0};
  struct iovec iov[3] = {{a, 3}, {NULL, 0}, {b, 4}};
  struct msghdr msg = {0};
  msg.msg_iov = iov;
  msg.msg_iovlen = 3;
  queue_two_datagrams(sv[0], frame, &src);
  CHECK(pxy_udp_recvmsg_message(sv[1], &obj, &msg, 0) == 7);
  CHECK(memcmp(a, "fir", 3) == 0 && memcmp(b, "st-d", 4) == 0);
  CHECK(msg.msg_flags == MSG_TRUNC);
  struct iovec whole = {buf, sizeof(buf)};
  msg.msg_iov = &whole;
  msg.msg_iovlen = 1;
  msg.msg_flags = 0;
  CHECK(pxy_udp_recvmsg_message(sv[1], &obj, &msg, 0) == 14);
  CHECK(memcmp(buf, second, 14) == 0 && msg.msg_flags == 0);

  /* read/readv: no flags, so the prefix is returned without indication. */
  queue_two_datagrams(sv[0], frame, &src);
  memset(buf, 0xCC, sizeof(buf));
  CHECK(pxy_udp_read_message(sv[1], &obj, buf, 7) == 7);
  CHECK(memcmp(buf, "first-d\xCC", 8) == 0);
  CHECK(pxy_udp_read_message(sv[1], &obj, buf, sizeof(buf)) == 14);
  CHECK(memcmp(buf, second, 14) == 0);
  queue_two_datagrams(sv[0], frame, &src);
  memset(a, 0, sizeof(a));
  memset(b, 0, sizeof(b));
  CHECK(pxy_udp_readv_message(sv[1], &obj, iov, 3) == 7);
  CHECK(memcmp(a, "fir", 3) == 0 && memcmp(b, "st-d", 4) == 0);
  memset(buf, 0xCC, sizeof(buf));
  CHECK(pxy_udp_readv_message(sv[1], &obj, &whole, 1) == 14);
  CHECK(memcmp(buf, second, 14) == 0 && buf[14] == 0xCC);

  /* One byte short: the missing byte is dropped and nothing leaks. */
  size_t len = make_response_frame(frame, &src, "nine-byte", 9, 0, 0);
  send_test_record(sv[0], frame, len);
  memset(buf, 0xCC, sizeof(buf));
  CHECK(pxy_udp_recv_message(sv[1], &obj, buf, 8, 0, NULL, NULL) == 8);
  CHECK(memcmp(buf, "nine-byt\xCC", 9) == 0);
  errno = 0;
  CHECK(pxy_udp_recv_message(sv[1], &obj, buf, sizeof(buf), MSG_DONTWAIT, NULL,
                             NULL) == -1);
  CHECK(IS_EAGAIN);

  /* A maximum-size frame is consumed whole; only the user copy is short and
   * MSG_TRUNC reports the real size. */
  unsigned char *big = malloc(UDP_MAX_FRAME);
  CHECK(big != NULL);
  for (size_t i = 0; i < UDP_MAX_PAYLOAD; i++)
    big[UDP_FRAME_HEADER_SIZE + i] = (unsigned char)(i * 7u + 3u);
  len = make_response_frame(frame, &src, NULL, 0, 0, 0);
  memcpy(big, frame, UDP_FRAME_HEADER_SIZE);
  CHECK(real_send(sv[0], big, UDP_MAX_FRAME, 0) == UDP_MAX_FRAME);
  len = make_response_frame(frame, &src, second, 14, 0, 0);
  send_test_record(sv[0], frame, len);
  memset(prefix, 0, sizeof(prefix));
  CHECK(pxy_udp_recv_message(sv[1], &obj, prefix, sizeof(prefix), 0, NULL,
                             NULL) == (ssize_t)sizeof(prefix));
  CHECK(memcmp(prefix, big + UDP_FRAME_HEADER_SIZE, sizeof(prefix)) == 0);
  CHECK(pxy_udp_recv_message(sv[1], &obj, buf, sizeof(buf), 0, NULL, NULL) ==
        14);
  CHECK(memcmp(buf, second, 14) == 0);
  CHECK(real_send(sv[0], big, UDP_MAX_FRAME, 0) == UDP_MAX_FRAME);
  CHECK(pxy_udp_recv_message(sv[1], &obj, prefix, sizeof(prefix), MSG_TRUNC,
                             NULL, NULL) == UDP_MAX_PAYLOAD);
  errno = 0;
  CHECK(pxy_udp_recv_message(sv[1], &obj, buf, sizeof(buf), MSG_DONTWAIT, NULL,
                             NULL) == -1);
  CHECK(IS_EAGAIN);
  free(big);

  destroy_test_socket(&obj);
  CHECK(real_close(sv[0]) == 0 && real_close(sv[1]) == 0);
}

/* ---- Stage 11.8: unsupported flags and ancillary data. The Stage 2.8 matrix
 * allows MSG_DONTWAIT, MSG_NOSIGNAL and MSG_TRUNC on send and MSG_DONTWAIT,
 * MSG_PEEK, MSG_TRUNC, MSG_WAITALL and MSG_CMSG_CLOEXEC on receive. Every
 * other flag fails with EOPNOTSUPP before anything is queued, consumed or
 * changed, sendmsg refuses non-empty ancillary data instead of dropping it,
 * and recvmsg never reports cmsgs. The public hooks are driven through a
 * socketpair endpoint installed as a covered descriptor. ---- */

/* Kernel flag values that not every glibc exports. */
#ifndef MSG_PROXY
#define MSG_PROXY 0x10
#endif
#ifndef MSG_FIN
#define MSG_FIN 0x200
#endif
#ifndef MSG_SYN
#define MSG_SYN 0x400
#endif
#ifndef MSG_CONFIRM
#define MSG_CONFIRM 0x800
#endif
#ifndef MSG_RST
#define MSG_RST 0x1000
#endif
#ifndef MSG_ERRQUEUE
#define MSG_ERRQUEUE 0x2000
#endif
#ifndef MSG_WAITFORONE
#define MSG_WAITFORONE 0x10000
#endif
#ifndef MSG_BATCH
#define MSG_BATCH 0x40000
#endif
#ifndef MSG_ZEROCOPY
#define MSG_ZEROCOPY 0x4000000
#endif
#ifndef MSG_FASTOPEN
#define MSG_FASTOPEN 0x20000000
#endif
/* Not exported by glibc at all. */
#define TEST_MSG_SOCK_DEVMEM 0x2000000
#define TEST_MSG_VENDOR_BIT ((int)0x80000000u)

#define UDP_FLAG_COUNT(a) (sizeof(a) / sizeof((a)[0]))

struct udp_flag_case {
  int value;
  const char *name;
};

/* Flags no covered UDP call supports: stream/TCP-only flags, sendmmsg and
 * recvmmsg batching flags, kernel-internal bits, an undefined vendor bit and
 * every bit at once. Linux silently ignores most of these on UDP, reports
 * success but discards the data for MSG_PROXY (its MSG_PROBE) and holds the
 * datagram back for MSG_MORE; the shim rejects them explicitly. */
static const struct udp_flag_case udp_rejected_both[] = {
    {MSG_OOB, "MSG_OOB"},
    {MSG_DONTROUTE, "MSG_DONTROUTE"},
    {MSG_CTRUNC, "MSG_CTRUNC"},
    {MSG_PROXY, "MSG_PROXY"},
    {MSG_EOR, "MSG_EOR"},
    {MSG_FIN, "MSG_FIN"},
    {MSG_SYN, "MSG_SYN"},
    {MSG_CONFIRM, "MSG_CONFIRM"},
    {MSG_RST, "MSG_RST"},
    {MSG_ERRQUEUE, "MSG_ERRQUEUE"},
    {MSG_MORE, "MSG_MORE"},
    {MSG_WAITFORONE, "MSG_WAITFORONE"},
    {MSG_BATCH, "MSG_BATCH"},
    {TEST_MSG_SOCK_DEVMEM, "MSG_SOCK_DEVMEM"},
    {MSG_ZEROCOPY, "MSG_ZEROCOPY"},
    {MSG_FASTOPEN, "MSG_FASTOPEN"},
    {TEST_MSG_VENDOR_BIT, "undefined bit 31"},
    {-1, "all bits set"},
};
/* Receive-only flags are unsupported on send ... */
static const struct udp_flag_case udp_rejected_send[] = {
    {MSG_PEEK, "MSG_PEEK"},
    {MSG_WAITALL, "MSG_WAITALL"},
    {MSG_CMSG_CLOEXEC, "MSG_CMSG_CLOEXEC"},
};
/* ... and the send-only flag is unsupported on receive. */
static const struct udp_flag_case udp_rejected_recv[] = {
    {MSG_NOSIGNAL, "MSG_NOSIGNAL"},
};
/* A supported flag never makes an unsupported one acceptable. */
static const struct udp_flag_case udp_rejected_mixed_send[] = {
    {MSG_DONTWAIT | MSG_OOB, "MSG_DONTWAIT|MSG_OOB"},
    {MSG_NOSIGNAL | MSG_EOR, "MSG_NOSIGNAL|MSG_EOR"},
    {MSG_TRUNC | MSG_DONTROUTE, "MSG_TRUNC|MSG_DONTROUTE"},
    {MSG_DONTWAIT | MSG_NOSIGNAL | MSG_TRUNC | MSG_MORE,
     "MSG_DONTWAIT|MSG_NOSIGNAL|MSG_TRUNC|MSG_MORE"},
    {MSG_NOSIGNAL | MSG_PEEK, "MSG_NOSIGNAL|MSG_PEEK"},
};
static const struct udp_flag_case udp_rejected_mixed_recv[] = {
    {MSG_PEEK | MSG_OOB, "MSG_PEEK|MSG_OOB"},
    {MSG_TRUNC | MSG_DONTROUTE, "MSG_TRUNC|MSG_DONTROUTE"},
    {MSG_WAITALL | MSG_CMSG_CLOEXEC | MSG_MORE,
     "MSG_WAITALL|MSG_CMSG_CLOEXEC|MSG_MORE"},
    {MSG_PEEK | MSG_NOSIGNAL, "MSG_PEEK|MSG_NOSIGNAL"},
    {MSG_DONTWAIT | MSG_PEEK | MSG_TRUNC | MSG_WAITALL | MSG_CMSG_CLOEXEC |
         MSG_ERRQUEUE,
     "all receive flags|MSG_ERRQUEUE"},
};

#define NAMED_REJECT(call, name)                                               \
  do {                                                                         \
    ssize_t named_result_;                                                     \
    errno = 0;                                                                 \
    named_result_ = (call);                                                    \
    if (named_result_ != -1 || errno != EOPNOTSUPP) {                          \
      fprintf(stderr, "FAIL: %s [%s]: result %zd, errno %d (%s)\n", #call,     \
              (name), named_result_, errno, strerror(errno));                  \
      exit(1);                                                                 \
    }                                                                          \
  } while (0)
#define FLAG_REJECT(call, flag) NAMED_REJECT(call, (flag)->name)

/* Install a socketpair endpoint as a covered descriptor so the public send,
 * sendto, sendmsg, recv, recvfrom and recvmsg hooks take the UDP path. The
 * close() hook removes it again. */
static struct pxy_socket *install_covered_endpoint(int fd) {
  struct pxy_socket *obj = pxy_socket_create();
  CHECK(obj != NULL);
  CHECK(pxy_table_install(fd, obj, 0, NULL) == 0);
  return obj;
}

/* Nothing may have reached the endpoint's peer. */
static void expect_endpoint_empty(int fd) {
  unsigned char raw[64];
  errno = 0;
  CHECK(real_recv(fd, raw, sizeof(raw), MSG_DONTWAIT) == -1 && IS_EAGAIN);
}

static void connect_test_socket(struct pxy_socket *obj,
                                const struct sockaddr_in *dest) {
  obj->state = PXY_SOCKET_CONNECTED;
  obj->connected = 1;
  obj->peer = *dest;
}

/* The three send calls reject the flag without queueing a frame. */
static void expect_send_calls_reject(int fd, const struct udp_flag_case *f,
                                     const struct sockaddr_in *dest,
                                     struct msghdr *m, int peer) {
  FLAG_REJECT(send(fd, "drop", 4, f->value), f);
  FLAG_REJECT(sendto(fd, "drop", 4, f->value, (const struct sockaddr *)dest,
                     sizeof(*dest)),
              f);
  FLAG_REJECT(sendmsg(fd, m, f->value), f);
  expect_endpoint_empty(peer);
}

/* The three receive calls reject the flag while a datagram is queued: it
 * stays queued and no caller buffer, address or msghdr field is written. */
static void expect_recv_calls_reject(int fd, const struct udp_flag_case *f,
                                     struct msghdr *rm, unsigned char *buf,
                                     size_t buflen, struct sockaddr_in *got,
                                     socklen_t *gotlen) {
  unsigned char control[64];
  socklen_t namelen = rm->msg_namelen;
  size_t controllen = rm->msg_controllen;
  int msg_flags = rm->msg_flags;
  memset(control, 0x5A, sizeof(control));
  memset(buf, 0xCC, buflen);
  memset(got, 0xAA, sizeof(*got));
  rm->msg_control = control;
  rm->msg_controllen = sizeof(control);
  FLAG_REJECT(recv(fd, buf, buflen, f->value), f);
  FLAG_REJECT(recvfrom(fd, buf, buflen, f->value, (struct sockaddr *)got,
                       gotlen),
              f);
  FLAG_REJECT(recvmsg(fd, rm, f->value), f);
  for (size_t i = 0; i < buflen; i++)
    CHECK(buf[i] == 0xCC);
  for (size_t i = 0; i < sizeof(*got); i++)
    CHECK(((const unsigned char *)got)[i] == 0xAA);
  CHECK(rm->msg_namelen == namelen && rm->msg_flags == msg_flags);
  CHECK(rm->msg_controllen == sizeof(control));
  for (size_t i = 0; i < sizeof(control); i++)
    CHECK(control[i] == 0x5A);
  /* The queued "kept" datagram is still the next one. */
  CHECK(recv(fd, buf, buflen, MSG_PEEK | MSG_DONTWAIT) == 4);
  CHECK(memcmp(buf, "kept", 4) == 0);
  rm->msg_control = NULL;
  rm->msg_controllen = controllen;
}

static void expect_every_call_rejects(int fd, const struct udp_flag_case *f,
                                       const struct sockaddr_in *dest,
                                       struct msghdr *m, struct msghdr *rm,
                                       unsigned char *buf, size_t buflen,
                                       struct sockaddr_in *got,
                                       socklen_t *gotlen, int peer) {
  expect_send_calls_reject(fd, f, dest, m, peer);
  expect_recv_calls_reject(fd, f, rm, buf, buflen, got, gotlen);
}

/* Every unsupported flag fails with EOPNOTSUPP on every covered call before
 * anything is sent, received or changed, while each supported flag is
 * accepted in its own direction, alone and combined. */
static void test_unsupported_flags_rejected_before_io(void) {
  const int all_send = MSG_DONTWAIT | MSG_NOSIGNAL | MSG_TRUNC;
  const int all_recv =
      MSG_DONTWAIT | MSG_PEEK | MSG_TRUNC | MSG_WAITALL | MSG_CMSG_CLOEXEC;
  const struct udp_flag_case oob = {MSG_OOB, "MSG_OOB"};
  const int send_variants[] = {MSG_DONTWAIT, MSG_NOSIGNAL, MSG_TRUNC, all_send};
  int sv[2];
  struct sockaddr_in dest, got;
  socklen_t gotlen;
  unsigned char frame[64], raw[64], buf[16];
  struct iovec iov = {"drop", 4}, riov = {buf, sizeof(buf)};
  struct msghdr m = {0}, rm = {0};
  struct delayed_io job;
  pthread_t thread;
  ssize_t n;
  size_t len;

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  struct pxy_socket *obj = install_covered_endpoint(sv[1]);
  make_addr(&dest, "192.0.2.30", 3030);
  /* The queued datagrams come from the committed peer, so the connected
   * filter (Stage 2.7) admits them. */
  connect_test_socket(obj, &dest);

  m.msg_name = &dest;
  m.msg_namelen = sizeof(dest);
  m.msg_iov = &iov;
  m.msg_iovlen = 1;
  rm.msg_name = &got;
  rm.msg_namelen = 12345;
  rm.msg_iov = &riov;
  rm.msg_iovlen = 1;
  rm.msg_flags = 0x1234;
  gotlen = sizeof(got);

  /* One datagram stays queued across every rejected receive. */
  len = make_response_frame(frame, &dest, "kept", 4, 0, 0);
  send_test_record(sv[0], frame, len);

  for (size_t i = 0; i < UDP_FLAG_COUNT(udp_rejected_both); i++)
    expect_every_call_rejects(sv[1], &udp_rejected_both[i], &dest, &m, &rm,
                              buf, sizeof(buf), &got, &gotlen, sv[0]);
  for (size_t i = 0; i < UDP_FLAG_COUNT(udp_rejected_mixed_send); i++)
    expect_send_calls_reject(sv[1], &udp_rejected_mixed_send[i], &dest, &m,
                             sv[0]);
  for (size_t i = 0; i < UDP_FLAG_COUNT(udp_rejected_mixed_recv); i++)
    expect_recv_calls_reject(sv[1], &udp_rejected_mixed_recv[i], &rm, buf,
                             sizeof(buf), &got, &gotlen);
  /* Receive-only flags on send, send-only flag on receive. */
  for (size_t i = 0; i < UDP_FLAG_COUNT(udp_rejected_send); i++)
    expect_send_calls_reject(sv[1], &udp_rejected_send[i], &dest, &m, sv[0]);
  for (size_t i = 0; i < UDP_FLAG_COUNT(udp_rejected_recv); i++)
    expect_recv_calls_reject(sv[1], &udp_rejected_recv[i], &rm, buf,
                             sizeof(buf), &got, &gotlen);
  expect_endpoint_empty(sv[0]);

  /* Flag validation comes before every other argument check and state
   * lookup: the call reports EOPNOTSUPP where it would otherwise fail with
   * EDESTADDRREQ, EMSGSIZE or EFAULT, and no payload address is read. */
  obj->state = PXY_SOCKET_CREATED;
  obj->connected = 0;
  FLAG_REJECT(send(sv[1], "x", 1, MSG_OOB), &oob);
  FLAG_REJECT(sendto(sv[1], (const void *)(uintptr_t)1, UDP_MAX_PAYLOAD + 1,
                     MSG_OOB, (const struct sockaddr *)&dest, sizeof(dest)),
              &oob);
  m.msg_iovlen = (size_t)IOV_MAX + 1;
  FLAG_REJECT(sendmsg(sv[1], &m, MSG_OOB), &oob);
  m.msg_iovlen = 1;
  rm.msg_iovlen = (size_t)IOV_MAX + 1;
  FLAG_REJECT(recvmsg(sv[1], &rm, MSG_OOB), &oob);
  rm.msg_iovlen = 1;
  FLAG_REJECT(recv(sv[1], NULL, 1, MSG_OOB), &oob);
  FLAG_REJECT(recvfrom(sv[1], buf, sizeof(buf), MSG_OOB,
                       (struct sockaddr *)&got, NULL),
              &oob);
  connect_test_socket(obj, &dest);
  expect_endpoint_empty(sv[0]);

  /* Every supported send flag is accepted alone and together; each call
   * still writes exactly one frame. */
  for (size_t i = 0; i < UDP_FLAG_COUNT(send_variants); i++) {
    CHECK(send(sv[1], "one", 3, send_variants[i]) == 3);
    n = real_recv(sv[0], raw, sizeof(raw), 0);
    CHECK(n == (ssize_t)UDP_FRAME_HEADER_SIZE + 3);
    CHECK(raw[0] == UDP_FLAG_DEST && memcmp(raw + UDP_FRAME_HEADER_SIZE,
                                            "one", 3) == 0);
    CHECK(sendto(sv[1], "two", 3, send_variants[i],
                 (const struct sockaddr *)&dest, sizeof(dest)) == 3);
    n = real_recv(sv[0], raw, sizeof(raw), 0);
    CHECK(n == (ssize_t)UDP_FRAME_HEADER_SIZE + 3);
    CHECK(memcmp(raw + UDP_FRAME_HEADER_SIZE, "two", 3) == 0);
    CHECK(sendmsg(sv[1], &m, send_variants[i]) == 4);
    n = real_recv(sv[0], raw, sizeof(raw), 0);
    CHECK(n == (ssize_t)UDP_FRAME_HEADER_SIZE + 4);
    CHECK(memcmp(raw + UDP_FRAME_HEADER_SIZE, "drop", 4) == 0);
    expect_endpoint_empty(sv[0]);
  }

  /* MSG_WAITALL returns the single queued datagram without waiting to fill
   * the buffer, MSG_CMSG_CLOEXEC changes nothing, and all receive flags
   * combine with MSG_PEEK so the datagram stays queued. */
  memset(buf, 0xCC, sizeof(buf));
  CHECK(recv(sv[1], buf, sizeof(buf), MSG_WAITALL | MSG_PEEK) == 4);
  CHECK(memcmp(buf, "kept\xCC", 5) == 0);
  CHECK(recv(sv[1], buf, sizeof(buf), MSG_CMSG_CLOEXEC | MSG_PEEK) == 4);
  CHECK(recv(sv[1], buf, sizeof(buf), all_recv) == 4);
  CHECK(recvmsg(sv[1], &rm, all_recv) == 4);
  CHECK(rm.msg_flags == 0 && rm.msg_controllen == 0);
  CHECK(recvfrom(sv[1], buf, sizeof(buf), all_recv, (struct sockaddr *)&got,
                 &gotlen) == 4);
  CHECK(gotlen == sizeof(got) && got.sin_port == dest.sin_port);

  /* The same flag sets without MSG_PEEK consume the datagram. */
  CHECK(recv(sv[1], buf, sizeof(buf), all_recv & ~MSG_PEEK) == 4);
  CHECK(memcmp(buf, "kept", 4) == 0);
  errno = 0;
  CHECK(recv(sv[1], buf, sizeof(buf),
             MSG_WAITALL | MSG_CMSG_CLOEXEC | MSG_DONTWAIT) == -1);
  CHECK(IS_EAGAIN);

  /* Without MSG_DONTWAIT, MSG_WAITALL waits for the next datagram like a
   * plain call and still returns only that datagram. */
  job.fd = sv[0];
  job.write = 1;
  job.len = make_response_frame(job.frame, &dest, "late", 4, 0, 0);
  job.delay_ms = 200;
  CHECK(pthread_create(&thread, NULL, delayed_io_thread, &job) == 0);
  long long started = monotonic_ms();
  CHECK(recv(sv[1], buf, sizeof(buf), MSG_WAITALL) == 4);
  CHECK(monotonic_ms() - started >= 150);
  CHECK(memcmp(buf, "late", 4) == 0);
  CHECK(pthread_join(thread, NULL) == 0);

  /* Consuming recvmsg and recvfrom with every receive flag deliver the
   * datagram once, with its source and without control data. */
  len = make_response_frame(frame, &dest, "last", 4, 0, 0);
  send_test_record(sv[0], frame, len);
  CHECK(recvmsg(sv[1], &rm, all_recv & ~MSG_PEEK) == 4);
  CHECK(memcmp(buf, "last", 4) == 0);
  CHECK(rm.msg_flags == 0 && rm.msg_controllen == 0);
  send_test_record(sv[0], frame, len);
  memset(&got, 0, sizeof(got));
  gotlen = sizeof(got);
  CHECK(recvfrom(sv[1], buf, sizeof(buf), all_recv & ~MSG_PEEK,
                 (struct sockaddr *)&got, &gotlen) == 4);
  CHECK(memcmp(buf, "last", 4) == 0 && got.sin_port == dest.sin_port);
  errno = 0;
  CHECK(recv(sv[1], buf, sizeof(buf), all_recv & ~MSG_PEEK) == -1);
  CHECK(IS_EAGAIN);

  /* close() removes the covered descriptor again. */
  CHECK(close(sv[1]) == 0);
  struct pxy_fd_ref ref;
  CHECK(pxy_table_pin(sv[1], &ref) == 0 && ref.obj == NULL);
  CHECK(real_close(sv[0]) == 0);
}

/* Stage 13.5: sendmmsg and recvmmsg stay outside the MVP (API matrix 2.8).
 * On a covered UDP fd both fail explicitly with ENOSYS before any I/O: no
 * raw frame reaches the fake broker peer and no queued datagram is touched,
 * whatever the entries contain (addresses, zero-length payloads, vlen 0, a
 * recvmmsg timeout). On non-covered descriptors the calls pass through to
 * libc and kernel batching keeps working. */
static void test_mmsg_covered_reject_and_native_passthrough(void) {
  int sv[2], ns[2];
  struct sockaddr_in dest;
  unsigned char frame[64], buf[2][16];
  struct iovec siov[2] = {{"mmsg", 4}, {"", 0}};
  struct iovec niov[2] = {{NULL, 0}, {"native", 6}};
  struct mmsghdr out[2], in[2];
  struct timespec ts = {0, 50 * 1000 * 1000}; /* 50 ms, never waited on */
  size_t len;

  CHECK(real_sendmmsg != NULL && real_recvmmsg != NULL);

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  struct pxy_socket *obj = install_covered_endpoint(sv[1]);
  make_addr(&dest, "192.0.2.50", 5050);
  connect_test_socket(obj, &dest);

  /* A connected covered socket would normally route these entries; both
   * batched calls are rejected instead, the entries keep their sentinels
   * and the fake broker peer receives nothing. */
  memset(out, 0, sizeof(out));
  out[0].msg_len = 0x5A5A;
  out[0].msg_hdr.msg_name = &dest;
  out[0].msg_hdr.msg_namelen = sizeof(dest);
  out[0].msg_hdr.msg_iov = &siov[0];
  out[0].msg_hdr.msg_iovlen = 1;
  out[1].msg_len = 0x5A5A;
  out[1].msg_hdr.msg_name = &dest;
  out[1].msg_hdr.msg_namelen = sizeof(dest);
  out[1].msg_hdr.msg_iov = &siov[1]; /* zero-length payload entry */
  out[1].msg_hdr.msg_iovlen = 1;
  errno = 0;
  CHECK(sendmmsg(sv[1], out, 2, 0) == -1 && errno == ENOSYS);
  CHECK(out[0].msg_len == 0x5A5A && out[1].msg_len == 0x5A5A);
  expect_endpoint_empty(sv[0]);

  /* vlen == 0 is rejected too: no silent empty-batch success. */
  errno = 0;
  CHECK(sendmmsg(sv[1], out, 0, 0) == -1 && errno == ENOSYS);
  expect_endpoint_empty(sv[0]);

  /* A queued datagram survives a rejected recvmmsg untouched: buffers,
   * msg_len sentinels and the per-entry msg_namelen are not written and the
   * datagram is still the next one to receive. */
  len = make_response_frame(frame, &dest, "kept", 4, 0, 0);
  send_test_record(sv[0], frame, len);
  memset(buf, 0xCC, sizeof(buf));
  memset(in, 0, sizeof(in));
  struct iovec riov[2] = {{buf[0], sizeof(buf[0])}, {buf[1], sizeof(buf[1])}};
  in[0].msg_len = 0x5A5A;
  in[0].msg_hdr.msg_iov = &riov[0];
  in[0].msg_hdr.msg_iovlen = 1;
  in[1].msg_len = 0x5A5A;
  in[1].msg_hdr.msg_name = &dest;
  in[1].msg_hdr.msg_namelen = 999;
  in[1].msg_hdr.msg_iov = &riov[1];
  in[1].msg_hdr.msg_iovlen = 1;
  errno = 0;
  CHECK(recvmmsg(sv[1], in, 2, MSG_DONTWAIT, NULL) == -1 && errno == ENOSYS);
  CHECK(buf[0][0] == 0xCC && buf[1][0] == 0xCC);
  CHECK(in[0].msg_len == 0x5A5A && in[1].msg_len == 0x5A5A &&
        in[1].msg_hdr.msg_namelen == 999);
  CHECK(recv(sv[1], buf[0], sizeof(buf[0]), MSG_PEEK | MSG_DONTWAIT) == 4);
  CHECK(memcmp(buf[0], "kept", 4) == 0);

  /* The timeout argument is honoured as rejected: no wait, ENOSYS. */
  long long started = monotonic_ms();
  errno = 0;
  CHECK(recvmmsg(sv[1], in, 2, 0, &ts) == -1 && errno == ENOSYS);
  CHECK(monotonic_ms() - started < 40);
  CHECK(close(sv[1]) == 0);
  CHECK(real_close(sv[0]) == 0);

  /* Non-covered descriptors pass through to libc: multiple datagrams,
   * per-entry msg_len accounting and zero-length datagrams behave as the
   * kernel defines them for AF_UNIX SOCK_DGRAM. */
  CHECK(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, ns) == 0);
  memset(out, 0, sizeof(out));
  out[0].msg_hdr.msg_iov = &niov[0];
  out[0].msg_hdr.msg_iovlen = 1;
  out[1].msg_hdr.msg_iov = &niov[1];
  out[1].msg_hdr.msg_iovlen = 1;
  CHECK(sendmmsg(ns[0], out, 2, 0) == 2);
  CHECK(out[0].msg_len == 0 && out[1].msg_len == 6);
  memset(in, 0, sizeof(in));
  struct iovec nriov[2] = {{buf[0], sizeof(buf[0])},
                           {buf[1], sizeof(buf[1])}};
  in[0].msg_hdr.msg_iov = &nriov[0];
  in[0].msg_hdr.msg_iovlen = 1;
  in[1].msg_hdr.msg_iov = &nriov[1];
  in[1].msg_hdr.msg_iovlen = 1;
  CHECK(recvmmsg(ns[1], in, 2, MSG_DONTWAIT, NULL) == 2);
  CHECK(in[0].msg_len == 0 && in[1].msg_len == 6);
  CHECK(memcmp(buf[1], "native", 6) == 0);
  errno = 0;
  CHECK(recvmmsg(ns[1], in, 2, MSG_DONTWAIT, NULL) == -1 && IS_EAGAIN);
  CHECK(close(ns[0]) == 0 && close(ns[1]) == 0);
}

/* Stage 13.6: calls outside the API matrix that could still touch a covered
 * UDP fd either fail explicitly through a hook or fail natively in the
 * kernel. None may inject raw unframed bytes into the association,
 * half-close or fake-EOF the endpoint, re-point it, hang, or report a fake
 * success. Kernel-observed behavior of the non-intercepted calls (probe on
 * Linux, docs/udp-design.md 2.8) is pinned so a future libc/kernel change
 * cannot silently turn a clean failure into a bypass. */
static void test_uncovered_calls_no_bypass(void) {
  int sv[2], pf[2], ns[2], us, amount;
  struct sockaddr_in dest, sa;
  unsigned char frame[64], buf[32];
  socklen_t sl;
  size_t len;
  off64_t off64;

  CHECK(real_shutdown != NULL && real_splice != NULL &&
        real_sendfile != NULL && real_sendfile64 != NULL);

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  struct pxy_socket *obj = install_covered_endpoint(sv[1]);
  make_addr(&dest, "192.0.2.60", 6060);
  connect_test_socket(obj, &dest);

  /* shutdown is never forwarded: every how value, including an invalid one,
   * fails EOPNOTSUPP, the broker peer observes neither EOF nor data, and the
   * endpoint keeps working framed in both directions. */
  errno = 0;
  CHECK(shutdown(sv[1], SHUT_WR) == -1 && errno == EOPNOTSUPP);
  errno = 0;
  CHECK(shutdown(sv[1], SHUT_RD) == -1 && errno == EOPNOTSUPP);
  errno = 0;
  CHECK(shutdown(sv[1], SHUT_RDWR) == -1 && errno == EOPNOTSUPP);
  errno = 0;
  CHECK(shutdown(sv[1], 99) == -1 && errno == EOPNOTSUPP);
  expect_endpoint_empty(sv[0]);
  CHECK(send(sv[1], "alive", 5, 0) == 5);
  CHECK(real_recv(sv[0], buf, sizeof(buf), MSG_DONTWAIT) == 13);
  len = make_response_frame(frame, &dest, "back", 4, 0, 0);
  send_test_record(sv[0], frame, len);
  CHECK(recv(sv[1], buf, sizeof(buf), MSG_DONTWAIT) == 4 &&
        memcmp(buf, "back", 4) == 0);

  /* splice into the covered fd would inject raw unframed bytes past the
   * 8-byte framing: rejected unconditionally, for either descriptor
   * argument, any length (including zero), offsets and flags. */
  CHECK(pipe(pf) == 0);
  CHECK(write(pf[1], "RAWPIPE", 7) == 7);
  errno = 0;
  CHECK(splice(pf[0], NULL, sv[1], NULL, 7, 0) == -1 && errno == ENOSYS);
  expect_endpoint_empty(sv[0]);
  errno = 0;
  CHECK(splice(pf[0], NULL, sv[1], NULL, 0, 0) == -1 && errno == ENOSYS);
  expect_endpoint_empty(sv[0]);
  char spath[] = "/tmp/udp_frame_136_XXXXXX";
  int sfd = mkstemp(spath);
  CHECK(sfd >= 0);
  CHECK(unlink(spath) == 0);
  CHECK(write(sfd, "FILEDATA", 8) == 8);
  CHECK(lseek(sfd, 0, SEEK_SET) == 0);
  off64 = 0;
  errno = 0;
  CHECK(splice(sfd, &off64, sv[1], NULL, 8, SPLICE_F_MOVE) == -1 &&
        errno == ENOSYS);
  expect_endpoint_empty(sv[0]);
  /* sendfile with a rewound regular file would report success while moving
   * 8 raw bytes into the endpoint; both wrappers reject both directions. */
  CHECK(lseek(sfd, 0, SEEK_SET) == 0);
  errno = 0;
  CHECK(sendfile(sv[1], sfd, NULL, 8) == -1 && errno == ENOSYS);
  expect_endpoint_empty(sv[0]);
  off64 = 0;
  errno = 0;
  CHECK(sendfile64(sv[1], sfd, &off64, 8) == -1 && errno == ENOSYS);
  expect_endpoint_empty(sv[0]);
  errno = 0;
  CHECK(sendfile(sfd, sv[1], NULL, 8) == -1 && errno == ENOSYS);
  CHECK(close(sfd) == 0);

  /* splice out of the covered fd can block forever on a blocking endpoint;
   * nothing reaches the pipe and the queued datagram survives untouched. */
  len = make_response_frame(frame, &dest, "kept", 4, 0, 0);
  send_test_record(sv[0], frame, len);
  errno = 0;
  CHECK(splice(sv[1], NULL, pf[1], NULL, 64, 0) == -1 && errno == ENOSYS);
  /* Drain the leftover RAWPIPE bytes so only a rejected splice could have
   * added anything to the pipe. */
  CHECK(read(pf[0], buf, sizeof(buf)) == 7 &&
        memcmp(buf, "RAWPIPE", 7) == 0);
  int pfl = fcntl(pf[0], F_GETFL);
  CHECK(pfl != -1 && fcntl(pf[0], F_SETFL, pfl | O_NONBLOCK) == 0);
  errno = 0;
  CHECK(read(pf[0], buf, sizeof(buf)) == -1 && IS_EAGAIN);
  CHECK(recv(sv[1], buf, sizeof(buf), MSG_PEEK | MSG_DONTWAIT) == 4 &&
        memcmp(buf, "kept", 4) == 0);
  CHECK(recv(sv[1], buf, sizeof(buf), MSG_DONTWAIT) == 4);
  CHECK(close(pf[0]) == 0 && close(pf[1]) == 0);

  /* ioctl is not intercepted; its endpoint behavior is the documented
   * deviation: FIONREAD reports the total queued bytes including every
   * frame's 8-byte header (24 = (8+3) + (8+5)), not the next datagram's
   * payload length. */
  len = make_response_frame(frame, &dest, "abc", 3, 0, 0);
  send_test_record(sv[0], frame, len);
  len = make_response_frame(frame, &dest, "abcde", 5, 0, 0);
  send_test_record(sv[0], frame, len);
  amount = -1;
  errno = 0;
  CHECK(ioctl(sv[1], FIONREAD, &amount) == 0 && amount == 24);
  CHECK(recv(sv[1], buf, sizeof(buf), MSG_DONTWAIT) == 3);
  amount = -1;
  errno = 0;
  CHECK(ioctl(sv[1], FIONREAD, &amount) == 0 && amount == 13);
  CHECK(recv(sv[1], buf, sizeof(buf), MSG_DONTWAIT) == 5);

  /* A real IPv4 UDP socket reports the payload length instead; pin the
   * contrast that defines the deviation above. */
  us = real_socket(AF_INET, SOCK_DGRAM, 0);
  CHECK(us >= 0);
  memset(&sa, 0, sizeof(sa));
  sa.sin_family = AF_INET;
  sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  sa.sin_port = 0;
  CHECK(real_bind(us, (const struct sockaddr *)&sa, sizeof(sa)) == 0);
  sl = sizeof(sa);
  CHECK(real_getsockname(us, (struct sockaddr *)&sa, &sl) == 0);
  CHECK(real_sendto(us, "UDP123", 6, 0, (const struct sockaddr *)&sa, sl) ==
        6);
  amount = -1;
  errno = 0;
  CHECK(ioctl(us, FIONREAD, &amount) == 0 && amount == 6);
  CHECK(real_close(us) == 0);

  /* Out-of-band marks do not exist on the endpoint: EOPNOTSUPP, as the
   * kernel reports SIOCATMARK on AF_UNIX seqpacket sockets. */
  errno = 0;
  CHECK(sockatmark(sv[1]) == -1 && errno == EOPNOTSUPP);
  errno = 0;
  amount = -1;
  CHECK(ioctl(sv[1], SIOCATMARK, &amount) == -1 && errno == EOPNOTSUPP);

  /* Listening and accepting fail natively on the datagram endpoint
   * (EINVAL), and random-access I/O fails with ESPIPE; no shim action is
   * needed and none of them can leak or re-point the fd. */
  errno = 0;
  CHECK(listen(sv[1], 1) == -1 && errno == EINVAL);
  errno = 0;
  CHECK(accept(sv[1], NULL, NULL) == -1 && errno == EINVAL);
  errno = 0;
  CHECK(accept4(sv[1], NULL, NULL, 0) == -1 && errno == EINVAL);
  errno = 0;
  CHECK(pread(sv[1], buf, 4, 0) == -1 && errno == ESPIPE);
  errno = 0;
  CHECK(pwrite(sv[1], "x", 1, 0) == -1 && errno == ESPIPE);

  /* tee needs two pipes and vmsplice needs a pipe fd: clean native
   * failures on the covered fd, nothing sent or received. */
  CHECK(pipe(pf) == 0);
  struct iovec vio = {(void *)"VMS", 3};
  errno = 0;
  CHECK(tee(sv[1], pf[1], 64, 0) == -1 && errno == EINVAL);
  errno = 0;
  CHECK(vmsplice(sv[1], &vio, 1, 0) == -1 && errno == EBADF);
  expect_endpoint_empty(sv[0]);
  CHECK(close(pf[0]) == 0 && close(pf[1]) == 0);

  /* The connect hook rejects non-IPv4 families with EAFNOSUPPORT before the
   * kernel could re-point the endpoint at another Unix socket; the
   * association peer is unchanged. */
  struct sockaddr_un un;
  memset(&un, 0, sizeof(un));
  un.sun_family = AF_UNIX;
  strcpy(un.sun_path, "/tmp/udp_frame_136_missing.sock");
  errno = 0;
  CHECK(connect(sv[1], (const struct sockaddr *)&un, sizeof(un)) == -1 &&
        errno == EAFNOSUPPORT);
  CHECK(send(sv[1], "still", 5, 0) == 5);
  CHECK(real_recv(sv[0], buf, sizeof(buf), MSG_DONTWAIT) == 13);
  CHECK(buf[0] == UDP_FLAG_DEST && buf[1] == 0 &&
        memcmp(buf + 8, "still", 5) == 0);

  CHECK(close(sv[1]) == 0);
  CHECK(real_close(sv[0]) == 0);

  /* Non-covered descriptors keep the native semantics: shutdown still
   * half-closes a plain Unix socket, and splice/sendfile still move bytes
   * between non-covered fds. */
  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, ns) == 0);
  CHECK(shutdown(ns[0], SHUT_WR) == 0);
  CHECK(recv(ns[1], buf, sizeof(buf), MSG_DONTWAIT) == 0);
  CHECK(close(ns[0]) == 0 && close(ns[1]) == 0);

  char npath[] = "/tmp/udp_frame_136_XXXXXX";
  int nfd = mkstemp(npath);
  CHECK(nfd >= 0);
  CHECK(unlink(npath) == 0);
  CHECK(write(nfd, "SPLICED!", 8) == 8);
  CHECK(lseek(nfd, 0, SEEK_SET) == 0);
  CHECK(pipe(pf) == 0);
  errno = 0;
  CHECK(splice(nfd, NULL, pf[1], NULL, 8, 0) == 8);
  CHECK(read(pf[0], buf, sizeof(buf)) == 8 && memcmp(buf, "SPLICED!", 8) == 0);
  CHECK(close(pf[0]) == 0 && close(pf[1]) == 0);
  CHECK(lseek(nfd, 0, SEEK_SET) == 0);
  char dpath[] = "/tmp/udp_frame_136_XXXXXX";
  int dst = mkstemp(dpath);
  CHECK(dst >= 0);
  CHECK(unlink(dpath) == 0);
  CHECK(sendfile(dst, nfd, NULL, 8) == 8);
  CHECK(lseek(nfd, 0, SEEK_SET) == 0);
  off64 = 0;
  CHECK(sendfile64(dst, nfd, &off64, 8) == 8);
  CHECK(close(nfd) == 0 && close(dst) == 0);
}

/* MSG_NOSIGNAL is honoured and in fact implied: every send reports a dead
 * endpoint as EPIPE/ECONNRESET instead of raising SIGPIPE, which UDP sockets
 * never do on Linux either. The process would be killed if one did. Flags are
 * still validated before the endpoint is touched. */
static void test_send_never_raises_sigpipe(void) {
  const struct udp_flag_case oob = {MSG_OOB, "MSG_OOB"};
  const struct udp_flag_case mixed = {MSG_NOSIGNAL | MSG_OOB,
                                      "MSG_NOSIGNAL|MSG_OOB"};
  const int variants[] = {MSG_NOSIGNAL, 0, MSG_DONTWAIT | MSG_NOSIGNAL,
                          MSG_NOSIGNAL | MSG_TRUNC};
  int sv[2];
  struct sockaddr_in dest;
  struct iovec iov = {"x", 1};
  struct msghdr m = {0};

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  struct pxy_socket *obj = install_covered_endpoint(sv[1]);
  make_addr(&dest, "192.0.2.32", 3232);
  connect_test_socket(obj, &dest);
  m.msg_iov = &iov;
  m.msg_iovlen = 1;
  CHECK(real_close(sv[0]) == 0);

  for (size_t i = 0; i < UDP_FLAG_COUNT(variants); i++) {
    errno = 0;
    CHECK(send(sv[1], "x", 1, variants[i]) == -1);
    CHECK(errno == EPIPE || errno == ECONNRESET);
    errno = 0;
    CHECK(sendto(sv[1], "x", 1, variants[i], (const struct sockaddr *)&dest,
                 sizeof(dest)) == -1);
    CHECK(errno == EPIPE || errno == ECONNRESET);
    errno = 0;
    CHECK(sendmsg(sv[1], &m, variants[i]) == -1);
    CHECK(errno == EPIPE || errno == ECONNRESET);
  }
  FLAG_REJECT(send(sv[1], "x", 1, MSG_OOB), &oob);
  FLAG_REJECT(send(sv[1], "x", 1, MSG_NOSIGNAL | MSG_OOB), &mixed);

  CHECK(close(sv[1]) == 0);
}

struct ancillary_case {
  const char *name;
  int level;
  int type;
  size_t cmsg_len;   /* written into the first cmsghdr */
  size_t controllen; /* msg_controllen */
  int two_cmsgs;     /* append a second, well-formed SCM_RIGHTS cmsg */
};

/* sendmsg refuses every non-empty control buffer with EOPNOTSUPP: options
 * Linux would honour, ones it would ignore, and malformed headers it would
 * reject with EINVAL. Nothing is parsed, sent or consumed. */
static void test_sendmsg_refuses_ancillary_data(void) {
  static const struct ancillary_case cases[] = {
      {"IP_PKTINFO", IPPROTO_IP, IP_PKTINFO,
       CMSG_LEN(sizeof(struct in_pktinfo)),
       CMSG_SPACE(sizeof(struct in_pktinfo)), 0},
      {"IP_TTL", IPPROTO_IP, IP_TTL, CMSG_LEN(sizeof(int)),
       CMSG_SPACE(sizeof(int)), 0},
      {"IP_TOS", IPPROTO_IP, IP_TOS, CMSG_LEN(sizeof(int)),
       CMSG_SPACE(sizeof(int)), 0},
      {"SCM_RIGHTS", SOL_SOCKET, SCM_RIGHTS, CMSG_LEN(sizeof(int)),
       CMSG_SPACE(sizeof(int)), 0},
      {"SCM_CREDENTIALS", SOL_SOCKET, SCM_CREDENTIALS,
       CMSG_LEN(sizeof(struct ucred)), CMSG_SPACE(sizeof(struct ucred)), 0},
      {"unknown SOL_SOCKET type", SOL_SOCKET, 0x7FFF, CMSG_LEN(sizeof(int)),
       CMSG_SPACE(sizeof(int)), 0},
      {"IPPROTO_UDP level", IPPROTO_UDP, 1, CMSG_LEN(sizeof(int)),
       CMSG_SPACE(sizeof(int)), 0},
      {"unknown IPPROTO_IP type", IPPROTO_IP, 999, CMSG_LEN(sizeof(int)),
       CMSG_SPACE(sizeof(int)), 0},
      {"IPPROTO_TCP level", IPPROTO_TCP, 1, CMSG_LEN(sizeof(int)),
       CMSG_SPACE(sizeof(int)), 0},
      {"cmsg_len 0", IPPROTO_IP, IP_TTL, 0, CMSG_SPACE(sizeof(int)), 0},
      {"cmsg_len below CMSG_LEN(0)", IPPROTO_IP, IP_TTL,
       sizeof(struct cmsghdr) - 1, CMSG_SPACE(sizeof(int)), 0},
      {"cmsg_len beyond controllen", IPPROTO_IP, IP_TTL,
       CMSG_SPACE(sizeof(int)) + 8, CMSG_SPACE(sizeof(int)), 0},
      {"controllen 1", IPPROTO_IP, IP_TTL, CMSG_LEN(sizeof(int)), 1, 0},
      {"controllen below header", IPPROTO_IP, IP_TTL, CMSG_LEN(sizeof(int)),
       sizeof(struct cmsghdr) - 1, 0},
      {"controllen equal to header", IPPROTO_IP, IP_TTL,
       CMSG_LEN(sizeof(int)), sizeof(struct cmsghdr), 0},
      {"second cmsg", IPPROTO_IP, IP_TTL, CMSG_LEN(sizeof(int)),
       2 * CMSG_SPACE(sizeof(int)), 1},
      {"garbage after cmsg", IPPROTO_IP, IP_TTL, CMSG_LEN(sizeof(int)),
       CMSG_SPACE(sizeof(int)) + 8, 0},
  };
  int sv[2], devnull;
  struct sockaddr_in dest;
  unsigned char raw[64], ctrl[4 * CMSG_SPACE(sizeof(struct in_pktinfo))];
  struct iovec iov = {"drop", 4};
  struct msghdr m = {0};
  struct cmsghdr *first = (struct cmsghdr *)ctrl;
  ssize_t n;

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  struct pxy_socket *obj = install_covered_endpoint(sv[1]);
  make_addr(&dest, "192.0.2.33", 3333);
  connect_test_socket(obj, &dest);
  m.msg_name = &dest;
  m.msg_namelen = sizeof(dest);
  m.msg_iov = &iov;
  m.msg_iovlen = 1;
  devnull = open("/dev/null", O_RDONLY);
  CHECK(devnull >= 0);

  for (size_t i = 0; i < UDP_FLAG_COUNT(cases); i++) {
    const struct ancillary_case *c = &cases[i];
    memset(ctrl, 0, sizeof(ctrl));
    first->cmsg_level = c->level;
    first->cmsg_type = c->type;
    first->cmsg_len = c->cmsg_len;
    if (c->cmsg_len >= CMSG_LEN(sizeof(int)))
      memcpy(CMSG_DATA(first), &devnull, sizeof(devnull));
    if (c->two_cmsgs) {
      struct cmsghdr *second =
          (struct cmsghdr *)(ctrl + CMSG_SPACE(sizeof(int)));
      second->cmsg_level = SOL_SOCKET;
      second->cmsg_type = SCM_RIGHTS;
      second->cmsg_len = CMSG_LEN(sizeof(int));
      memcpy(CMSG_DATA(second), &devnull, sizeof(devnull));
    }
    m.msg_control = ctrl;
    m.msg_controllen = c->controllen;
    NAMED_REJECT(sendmsg(sv[1], &m, 0), c->name);
    expect_endpoint_empty(sv[0]);
    CHECK(fcntl(devnull, F_GETFD) >= 0);
  }

  /* A NULL msg_control with a non-zero length is EFAULT as on Linux. */
  m.msg_control = NULL;
  m.msg_controllen = CMSG_SPACE(sizeof(int));
  errno = 0;
  CHECK(sendmsg(sv[1], &m, 0) == -1);
  CHECK(errno == EFAULT);
  expect_endpoint_empty(sv[0]);

  /* An empty control buffer is accepted whatever msg_control points to. */
  m.msg_controllen = 0;
  CHECK(sendmsg(sv[1], &m, 0) == 4);
  n = real_recv(sv[0], raw, sizeof(raw), 0);
  CHECK(n == (ssize_t)UDP_FRAME_HEADER_SIZE + 4);
  CHECK(memcmp(raw + UDP_FRAME_HEADER_SIZE, "drop", 4) == 0);
  m.msg_control = ctrl;
  CHECK(sendmsg(sv[1], &m, MSG_NOSIGNAL) == 4);
  n = real_recv(sv[0], raw, sizeof(raw), 0);
  CHECK(n == (ssize_t)UDP_FRAME_HEADER_SIZE + 4);
  expect_endpoint_empty(sv[0]);

  /* Ancillary data is refused before the iovec, destination and payload are
   * examined, and after the flags. */
  memset(ctrl, 0, sizeof(ctrl));
  first->cmsg_level = IPPROTO_IP;
  first->cmsg_type = IP_TTL;
  first->cmsg_len = CMSG_LEN(sizeof(int));
  m.msg_controllen = CMSG_SPACE(sizeof(int));
  m.msg_iovlen = (size_t)IOV_MAX + 1;
  NAMED_REJECT(sendmsg(sv[1], &m, 0), "control with oversized iovcnt");
  m.msg_iovlen = 1;
  m.msg_iov = NULL;
  NAMED_REJECT(sendmsg(sv[1], &m, 0), "control with NULL iov");
  m.msg_iov = &iov;
  obj->state = PXY_SOCKET_CREATED;
  obj->connected = 0;
  NAMED_REJECT(sendmsg(sv[1], &m, 0), "control on a socket without peer");
  connect_test_socket(obj, &dest);
  NAMED_REJECT(sendmsg(sv[1], &m, MSG_OOB), "control with MSG_OOB");
  expect_endpoint_empty(sv[0]);

  /* The socket is unchanged and still usable without control data. */
  m.msg_controllen = 0;
  CHECK(sendmsg(sv[1], &m, 0) == 4);
  n = real_recv(sv[0], raw, sizeof(raw), 0);
  CHECK(n == (ssize_t)UDP_FRAME_HEADER_SIZE + 4);
  expect_endpoint_empty(sv[0]);

  CHECK(close(devnull) == 0);
  CHECK(close(sv[1]) == 0);
  CHECK(real_close(sv[0]) == 0);
}

/* recvmsg accepts any control buffer and always reports it as empty: the
 * buffer is never written, msg_controllen is 0 and msg_flags holds at most
 * MSG_TRUNC, never MSG_CTRUNC, with or without MSG_CMSG_CLOEXEC and with a
 * short iovec. */
static void test_recvmsg_reports_no_ancillary_data(void) {
  static const size_t sizes[] = {
      1, sizeof(struct cmsghdr), CMSG_SPACE(sizeof(int)),
      CMSG_SPACE(sizeof(struct in_pktinfo)), 256};
  static const int flagsets[] = {0, MSG_CMSG_CLOEXEC,
                                 MSG_PEEK | MSG_CMSG_CLOEXEC,
                                 MSG_TRUNC | MSG_CMSG_CLOEXEC};
  int sv[2];
  struct sockaddr_in src, got;
  unsigned char frame[64], buf[16], ctrl[256], fill[256];
  struct iovec riov = {buf, sizeof(buf)}, shortiov = {buf, 4};
  struct msghdr rm = {0};
  ssize_t n;
  size_t len;

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  CHECK(install_covered_endpoint(sv[1]) != NULL);
  make_addr(&src, "192.0.2.34", 3434);
  memset(fill, 0x5A, sizeof(fill));
  rm.msg_name = &got;
  rm.msg_namelen = sizeof(got);
  rm.msg_iov = &riov;
  rm.msg_iovlen = 1;

  for (size_t s = 0; s < UDP_FLAG_COUNT(sizes); s++) {
    for (size_t f = 0; f < UDP_FLAG_COUNT(flagsets); f++) {
      int flags = flagsets[f];
      len = make_response_frame(frame, &src, "plain", 5, 0, 0);
      send_test_record(sv[0], frame, len);
      memset(ctrl, 0x5A, sizeof(ctrl));
      memset(buf, 0xCC, sizeof(buf));
      memset(&got, 0xAA, sizeof(got));
      rm.msg_control = ctrl;
      rm.msg_controllen = sizes[s];
      rm.msg_flags = 0x5A5A5A5A;
      errno = 0;
      CHECK(recvmsg(sv[1], &rm, flags) == 5);
      CHECK(errno == 0);
      CHECK(memcmp(buf, "plain\xCC", 6) == 0);
      CHECK(rm.msg_controllen == 0 && rm.msg_flags == 0);
      CHECK(!(rm.msg_flags & MSG_CTRUNC));
      CHECK(rm.msg_namelen == sizeof(got) && got.sin_port == src.sin_port);
      CHECK(memcmp(ctrl, fill, sizeof(ctrl)) == 0);
      if (flags & MSG_PEEK) {
        CHECK(recvmsg(sv[1], &rm, 0) == 5);
        CHECK(rm.msg_controllen == 0 && rm.msg_flags == 0);
      }
      errno = 0;
      CHECK(recvmsg(sv[1], &rm, MSG_CMSG_CLOEXEC | MSG_DONTWAIT) == -1);
      CHECK(IS_EAGAIN);
    }
  }

  /* A truncated datagram sets MSG_TRUNC only, even with a one-byte control
   * buffer that could not hold any cmsg. */
  rm.msg_iov = &shortiov;
  for (int pass = 0; pass < 2; pass++) {
    len = make_response_frame(frame, &src, "0123456789", 10, 0, 0);
    send_test_record(sv[0], frame, len);
    memset(ctrl, 0x5A, sizeof(ctrl));
    rm.msg_control = ctrl;
    rm.msg_controllen = 1;
    rm.msg_flags = 0x5A5A5A5A;
    n = recvmsg(sv[1], &rm, pass ? MSG_TRUNC | MSG_CMSG_CLOEXEC
                                 : MSG_CMSG_CLOEXEC);
    CHECK(n == (pass ? 10 : 4));
    CHECK(memcmp(buf, "0123", 4) == 0);
    CHECK(rm.msg_flags == MSG_TRUNC && rm.msg_controllen == 0);
    CHECK(memcmp(ctrl, fill, sizeof(ctrl)) == 0);
  }
  rm.msg_iov = &riov;

  /* A NULL control buffer with a non-zero length is accepted and reported
   * as empty too. */
  len = make_response_frame(frame, &src, "plain", 5, 0, 0);
  send_test_record(sv[0], frame, len);
  rm.msg_control = NULL;
  rm.msg_controllen = 7;
  rm.msg_flags = 0x5A5A5A5A;
  CHECK(recvmsg(sv[1], &rm, MSG_CMSG_CLOEXEC) == 5);
  CHECK(rm.msg_controllen == 0 && rm.msg_flags == 0);

  /* On EAGAIN the msghdr and the control buffer stay untouched. */
  memset(ctrl, 0x5A, sizeof(ctrl));
  rm.msg_control = ctrl;
  rm.msg_controllen = 32;
  rm.msg_flags = 0x5A5A5A5A;
  errno = 0;
  CHECK(recvmsg(sv[1], &rm, MSG_CMSG_CLOEXEC | MSG_DONTWAIT) == -1);
  CHECK(IS_EAGAIN);
  CHECK(rm.msg_controllen == 32 && rm.msg_flags == 0x5A5A5A5A);
  CHECK(memcmp(ctrl, fill, sizeof(ctrl)) == 0);

  CHECK(close(sv[1]) == 0);
  CHECK(real_close(sv[0]) == 0);
}

/* Stage 12.1: getsockname()/getpeername() are answered from shim logical
 * state. The covered descriptor below is an AF_UNIX SOCK_SEQPACKET endpoint,
 * so any value taken from the kernel fd (an AF_UNIX name or the socketpair
 * peer) instead of the shadow state would fail these checks. */
static void test_getsockname_bind_states(void) {
  int sv[2];
  struct pxy_socket *obj;
  struct sockaddr_in peer, got;
  struct { sa_family_t family; } unspec = {AF_UNSPEC};
  socklen_t len;

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  obj = install_covered_endpoint(sv[1]);

  /* Before any bind or automatic bind the shadow reports 0.0.0.0:0. */
  len = sizeof(got);
  memset(&got, 0xAA, sizeof(got));
  CHECK(getsockname(sv[1], (struct sockaddr *)&got, &len) == 0);
  CHECK(len == sizeof(struct sockaddr_in));
  CHECK(got.sin_family == AF_INET);
  CHECK(got.sin_port == 0 && got.sin_addr.s_addr == htonl(INADDR_ANY));

  /* After an explicit bind the recorded shadow bind is reported exactly. */
  make_addr(&obj->shadow_local, "127.0.0.1", 5353);
  obj->state = PXY_SOCKET_BOUND;
  len = sizeof(got);
  CHECK(getsockname(sv[1], (struct sockaddr *)&got, &len) == 0);
  CHECK(len == sizeof(struct sockaddr_in));
  CHECK(memcmp(&got, &obj->shadow_local, sizeof(got)) == 0);

  /* The value is stable across connect() and connect(AF_UNSPEC). */
  make_addr(&peer, "192.0.2.1", 9999);
  CHECK(connect(sv[1], (struct sockaddr *)&peer, sizeof(peer)) == 0);
  len = sizeof(got);
  CHECK(getsockname(sv[1], (struct sockaddr *)&got, &len) == 0);
  CHECK(len == sizeof(struct sockaddr_in));
  CHECK(memcmp(&got, &obj->shadow_local, sizeof(got)) == 0);
  CHECK(got.sin_port == htons(5353) &&
        got.sin_addr.s_addr == inet_addr("127.0.0.1"));
  CHECK(connect(sv[1], (struct sockaddr *)&unspec, sizeof(unspec)) == 0);
  len = sizeof(got);
  CHECK(getsockname(sv[1], (struct sockaddr *)&got, &len) == 0);
  CHECK(memcmp(&got, &obj->shadow_local, sizeof(got)) == 0);

  /* An INADDR_ANY bind stays 0.0.0.0 with the bound or kernel-chosen port
   * even while connected, and an automatic bind reports 0.0.0.0 with the
   * ephemeral port recorded from the reservation socket. */
  make_addr(&obj->shadow_local, "0.0.0.0", 41000);
  CHECK(connect(sv[1], (struct sockaddr *)&peer, sizeof(peer)) == 0);
  len = sizeof(got);
  CHECK(getsockname(sv[1], (struct sockaddr *)&got, &len) == 0);
  CHECK(len == sizeof(struct sockaddr_in));
  CHECK(got.sin_family == AF_INET && got.sin_port == htons(41000));
  CHECK(got.sin_addr.s_addr == htonl(INADDR_ANY));
  make_addr(&obj->shadow_local, "0.0.0.0", 55555);
  len = sizeof(got);
  CHECK(getsockname(sv[1], (struct sockaddr *)&got, &len) == 0);
  CHECK(got.sin_port == htons(55555) &&
        got.sin_addr.s_addr == htonl(INADDR_ANY));

  CHECK(close(sv[1]) == 0);
  CHECK(real_close(sv[0]) == 0);
}

static void test_getpeername_peer_states(void) {
  int sv[2];
  struct sockaddr_in first, second, got;
  unsigned char raw[16];
  struct { sa_family_t family; } unspec = {AF_UNSPEC};
  socklen_t len;

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  CHECK(install_covered_endpoint(sv[1]) != NULL);
  make_addr(&first, "192.0.2.1", 1111);
  make_addr(&second, "198.51.100.2", 2222);

  /* A socket that was never connected has no peer: ENOTCONN with the caller's
   * buffer and length untouched. A bare socketpair endpoint would answer its
   * real AF_UNIX peer here, so this must come from shim state. */
  memset(raw, 0xAA, sizeof(raw));
  len = 0x5A5A5A5A;
  errno = 0;
  CHECK(getpeername(sv[1], (struct sockaddr *)raw, &len) == -1);
  CHECK(errno == ENOTCONN);
  CHECK(len == 0x5A5A5A5A);
  CHECK(raw[0] == 0xAA && raw[sizeof(raw) - 1] == 0xAA);

  /* connect() commits the peer atomically and getpeername reports it. */
  CHECK(connect(sv[1], (struct sockaddr *)&first, sizeof(first)) == 0);
  len = sizeof(got);
  memset(&got, 0xAA, sizeof(got));
  CHECK(getpeername(sv[1], (struct sockaddr *)&got, &len) == 0);
  CHECK(len == sizeof(struct sockaddr_in));
  CHECK(memcmp(&got, &first, sizeof(got)) == 0);

  /* Re-connect atomically replaces the reported peer. */
  CHECK(connect(sv[1], (struct sockaddr *)&second, sizeof(second)) == 0);
  len = sizeof(got);
  CHECK(getpeername(sv[1], (struct sockaddr *)&got, &len) == 0);
  CHECK(memcmp(&got, &second, sizeof(got)) == 0);

  /* Null addr and null addrlen fail EFAULT while connected. */
  len = 0x33333333;
  errno = 0;
  CHECK(getpeername(sv[1], NULL, &len) == -1);
  CHECK(errno == EFAULT && len == 0x33333333);
  errno = 0;
  CHECK(getpeername(sv[1], (struct sockaddr *)&got, NULL) == -1);
  CHECK(errno == EFAULT);

  /* After AF_UNSPEC the peer is gone: ENOTCONN again, buffer untouched, and
   * the previous peer is never reported. */
  CHECK(connect(sv[1], (struct sockaddr *)&unspec, sizeof(unspec)) == 0);
  memset(raw, 0x5A, sizeof(raw));
  len = 0x11111111;
  errno = 0;
  CHECK(getpeername(sv[1], (struct sockaddr *)raw, &len) == -1);
  CHECK(errno == ENOTCONN);
  CHECK(len == 0x11111111);
  CHECK(raw[0] == 0x5A && raw[sizeof(raw) - 1] == 0x5A);

  /* A reconnect reports the new peer again. */
  CHECK(connect(sv[1], (struct sockaddr *)&first, sizeof(first)) == 0);
  len = sizeof(got);
  CHECK(getpeername(sv[1], (struct sockaddr *)&got, &len) == 0);
  CHECK(memcmp(&got, &first, sizeof(got)) == 0);

  CHECK(close(sv[1]) == 0);
  CHECK(real_close(sv[0]) == 0);
}

static void test_name_length_conventions(void) {
  int sv[2];
  struct pxy_socket *obj;
  struct sockaddr_in bound, peer;
  unsigned char raw[sizeof(struct sockaddr_storage)];
  socklen_t len;

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  obj = install_covered_endpoint(sv[1]);
  make_addr(&bound, "127.0.0.1", 5353);
  obj->state = PXY_SOCKET_BOUND;
  obj->shadow_local = bound;
  make_addr(&peer, "192.0.2.9", 1234);
  CHECK(connect(sv[1], (struct sockaddr *)&peer, sizeof(peer)) == 0);

  /* Exact capacity: the full sockaddr_in with *addrlen set to 16. */
  len = sizeof(struct sockaddr_in);
  memset(raw, 0xAA, sizeof(raw));
  CHECK(getsockname(sv[1], (struct sockaddr *)raw, &len) == 0);
  CHECK(len == sizeof(struct sockaddr_in));
  CHECK(memcmp(raw, &bound, sizeof(bound)) == 0);
  CHECK(raw[sizeof(bound)] == 0xAA);

  /* A larger buffer still receives only the 16-byte structure. */
  len = sizeof(raw);
  memset(raw, 0xAA, sizeof(raw));
  CHECK(getsockname(sv[1], (struct sockaddr *)raw, &len) == 0);
  CHECK(len == sizeof(struct sockaddr_in));
  CHECK(memcmp(raw, &bound, sizeof(bound)) == 0);
  CHECK(raw[sizeof(bound)] == 0xAA && raw[sizeof(raw) - 1] == 0xAA);

  /* A short buffer copies only its leading bytes (family first) while
   * *addrlen still reports the full 16-byte size. */
  len = 4;
  memset(raw, 0xAA, sizeof(raw));
  CHECK(getsockname(sv[1], (struct sockaddr *)raw, &len) == 0);
  CHECK(len == sizeof(struct sockaddr_in));
  CHECK(memcmp(raw, &bound, 4) == 0);
  CHECK(raw[4] == 0xAA && raw[sizeof(raw) - 1] == 0xAA);

  len = sizeof(sa_family_t);
  memset(raw, 0xAA, sizeof(raw));
  CHECK(getsockname(sv[1], (struct sockaddr *)raw, &len) == 0);
  CHECK(len == sizeof(struct sockaddr_in));
  CHECK(memcmp(raw, &bound, sizeof(sa_family_t)) == 0);
  CHECK(raw[2] == 0xAA);

  /* Zero capacity copies nothing and still reports 16. */
  len = 0;
  memset(raw, 0xAA, sizeof(raw));
  CHECK(getsockname(sv[1], (struct sockaddr *)raw, &len) == 0);
  CHECK(len == sizeof(struct sockaddr_in));
  CHECK(raw[0] == 0xAA);

  /* Null addr leaves *addrlen untouched; null addrlen is EFAULT. */
  len = 0x33333333;
  errno = 0;
  CHECK(getsockname(sv[1], NULL, &len) == -1);
  CHECK(errno == EFAULT && len == 0x33333333);
  errno = 0;
  CHECK(getsockname(sv[1], (struct sockaddr *)raw, NULL) == -1);
  CHECK(errno == EFAULT);

  /* getpeername follows the same length conventions while connected. */
  len = 4;
  memset(raw, 0xAA, sizeof(raw));
  CHECK(getpeername(sv[1], (struct sockaddr *)raw, &len) == 0);
  CHECK(len == sizeof(struct sockaddr_in));
  CHECK(memcmp(raw, &peer, 4) == 0);
  CHECK(raw[4] == 0xAA);

  len = sizeof(raw);
  CHECK(getpeername(sv[1], (struct sockaddr *)raw, &len) == 0);
  CHECK(len == sizeof(struct sockaddr_in));
  CHECK(memcmp(raw, &peer, sizeof(peer)) == 0);
  CHECK(raw[sizeof(peer)] == 0xAA);

  CHECK(close(sv[1]) == 0);
  CHECK(real_close(sv[0]) == 0);
}

static void test_name_dispatch_and_bad_fds(void) {
  int sv[2], plain[2];
  struct sockaddr_storage got;
  socklen_t len;

  /* Non-covered descriptors keep the libc path: an uninstalled socketpair
   * end reports its real AF_UNIX name from both calls. */
  CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, plain) == 0);
  len = sizeof(struct sockaddr_un);
  memset(&got, 0, sizeof(got));
  CHECK(getsockname(plain[0], (struct sockaddr *)&got, &len) == 0);
  CHECK(got.ss_family == AF_UNIX);
  len = sizeof(struct sockaddr_un);
  CHECK(getpeername(plain[0], (struct sockaddr *)&got, &len) == 0);
  CHECK(got.ss_family == AF_UNIX);

  /* A covered descriptor never reports the Unix endpoint's own name:
   * getsockname is AF_INET and getpeername has no peer. */
  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  CHECK(install_covered_endpoint(sv[1]) != NULL);
  len = sizeof(got);
  CHECK(getsockname(sv[1], (struct sockaddr *)&got, &len) == 0);
  CHECK(len == sizeof(struct sockaddr_in) && got.ss_family == AF_INET);
  errno = 0;
  len = sizeof(got);
  CHECK(getpeername(sv[1], (struct sockaddr *)&got, &len) == -1);
  CHECK(errno == ENOTCONN);

  /* A negative fd is not covered and fails EBADF on the libc path. */
  errno = 0;
  len = sizeof(got);
  CHECK(getsockname(-1, (struct sockaddr *)&got, &len) == -1);
  CHECK(errno == EBADF);
  errno = 0;
  CHECK(getpeername(-1, (struct sockaddr *)&got, &len) == -1);
  CHECK(errno == EBADF);

  /* A closed covered fd fails EBADF without returning Unix-socket data. */
  CHECK(close(sv[1]) == 0);
  errno = 0;
  len = sizeof(got);
  CHECK(getsockname(sv[1], (struct sockaddr *)&got, &len) == -1);
  CHECK(errno == EBADF);
  errno = 0;
  CHECK(getpeername(sv[1], (struct sockaddr *)&got, &len) == -1);
  CHECK(errno == EBADF);

  CHECK(real_close(sv[0]) == 0);
  CHECK(close(plain[0]) == 0 && close(plain[1]) == 0);
}

/* Stage 2.8/12.2: SO_TYPE, SO_DOMAIN and SO_PROTOCOL are answered from shim
 * logical state. The covered descriptor below is an AF_UNIX SOCK_SEQPACKET
 * endpoint, so any kernel answer (SOCK_SEQPACKET, AF_UNIX, protocol 0) would
 * fail these checks. */
static void test_sockopts_identity(void) {
  int sv[2], value;
  unsigned char wide[8], one;
  socklen_t len;

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  CHECK(install_covered_endpoint(sv[1]) != NULL);

  len = sizeof(value);
  memset(&value, 0, sizeof(value));
  CHECK(getsockopt(sv[1], SOL_SOCKET, SO_TYPE, &value, &len) == 0);
  CHECK(len == sizeof(value) && value == SOCK_DGRAM);

  len = sizeof(value);
  memset(&value, 0, sizeof(value));
  CHECK(getsockopt(sv[1], SOL_SOCKET, SO_DOMAIN, &value, &len) == 0);
  CHECK(len == sizeof(value) && value == AF_INET);

  len = sizeof(value);
  memset(&value, 0, sizeof(value));
  CHECK(getsockopt(sv[1], SOL_SOCKET, SO_PROTOCOL, &value, &len) == 0);
  CHECK(len == sizeof(value) && value == IPPROTO_UDP);

  /* Native length conventions: a larger buffer receives only the 4-byte
   * value with *optlen set to 4, a one-byte buffer its leading byte, and a
   * zero length copies nothing while still succeeding. */
  memset(wide, 0xAA, sizeof(wide));
  len = sizeof(wide);
  CHECK(getsockopt(sv[1], SOL_SOCKET, SO_TYPE, wide, &len) == 0);
  CHECK(len == sizeof(int));
  CHECK(memcmp(wide, &(int){SOCK_DGRAM}, sizeof(int)) == 0);
  CHECK(wide[sizeof(int)] == 0xAA);

  one = 0;
  len = 1;
  CHECK(getsockopt(sv[1], SOL_SOCKET, SO_TYPE, &one, &len) == 0);
  CHECK(len == 1 && one == (unsigned char)SOCK_DGRAM);

  value = 0x5A5A5A5A;
  len = 0;
  errno = 0;
  CHECK(getsockopt(sv[1], SOL_SOCKET, SO_TYPE, &value, &len) == 0);
  CHECK(len == 0 && value == 0x5A5A5A5A);

  /* Malformed arguments fail with the native errors. */
  value = 0;
  len = (socklen_t)-1;
  errno = 0;
  CHECK(getsockopt(sv[1], SOL_SOCKET, SO_TYPE, &value, &len) == -1);
  CHECK(errno == EINVAL);
  len = sizeof(value);
  errno = 0;
  CHECK(getsockopt(sv[1], SOL_SOCKET, SO_TYPE, NULL, &len) == -1);
  CHECK(errno == EFAULT);
  errno = 0;
  CHECK(getsockopt(sv[1], SOL_SOCKET, SO_TYPE, &value, NULL) == -1);
  CHECK(errno == EFAULT);

  CHECK(close(sv[1]) == 0);
  CHECK(real_close(sv[0]) == 0);
}

/* Stage 2.8/12.2: SO_ERROR returns and clears the shim-recorded pending
 * error, 0 when none, and never reads the endpoint's own error state. A
 * Stage 5 error-mapping hook records the mapped association error (here
 * ECONNRESET for a dead association) directly in the socket object. */
static void test_sockopts_so_error(void) {
  int sv[2], value;
  struct pxy_socket *obj;
  socklen_t len;

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  obj = install_covered_endpoint(sv[1]);

  len = sizeof(value);
  value = 0x5A5A5A5A;
  errno = 0;
  CHECK(getsockopt(sv[1], SOL_SOCKET, SO_ERROR, &value, &len) == 0);
  CHECK(len == sizeof(value) && value == 0);

  pthread_mutex_lock(&obj->lock);
  obj->options.pending_error = ECONNRESET;
  pthread_mutex_unlock(&obj->lock);
  len = sizeof(value);
  CHECK(getsockopt(sv[1], SOL_SOCKET, SO_ERROR, &value, &len) == 0);
  CHECK(len == sizeof(value) && value == ECONNRESET);

  /* Cleared by the read: the next call reports 0 again. */
  len = sizeof(value);
  CHECK(getsockopt(sv[1], SOL_SOCKET, SO_ERROR, &value, &len) == 0);
  CHECK(value == 0);
  pthread_mutex_lock(&obj->lock);
  CHECK(obj->options.pending_error == 0);
  pthread_mutex_unlock(&obj->lock);

  CHECK(close(sv[1]) == 0);
  CHECK(real_close(sv[0]) == 0);
}

/* Stage 2.8/12.2: SO_RCVTIMEO/SO_SNDTIMEO are applied to the application
 * endpoint and their applied value is reported by getsockopt. Timeout values
 * are chosen as whole jiffies so the kernel round-trip is exact. */
static void test_sockopts_timeouts(void) {
  int sv[2];
  struct timeval tv, zero = {0, 0};
  char buf[4];
  socklen_t len;

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  CHECK(install_covered_endpoint(sv[1]) != NULL);

  /* No configured timeout reports {0,0}. */
  len = sizeof(tv);
  memset(&tv, 0xAA, sizeof(tv));
  CHECK(getsockopt(sv[1], SOL_SOCKET, SO_RCVTIMEO, &tv, &len) == 0);
  CHECK(len == sizeof(tv) && tv.tv_sec == 0 && tv.tv_usec == 0);

  tv.tv_sec = 0;
  tv.tv_usec = 40000;
  CHECK(setsockopt(sv[1], SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) == 0);
  len = sizeof(tv);
  memset(&tv, 0xAA, sizeof(tv));
  CHECK(getsockopt(sv[1], SOL_SOCKET, SO_RCVTIMEO, &tv, &len) == 0);
  CHECK(len == sizeof(tv) && tv.tv_sec == 0 && tv.tv_usec == 40000);

  /* The timeout bounds a blocking receive on the covered socket with
   * EAGAIN instead of an unlimited wait (Stage 2.8). */
  errno = 0;
  CHECK(recv(sv[1], buf, sizeof(buf), 0) == -1);
  CHECK(errno == EAGAIN || errno == EWOULDBLOCK);

  tv.tv_sec = 1;
  tv.tv_usec = 0;
  CHECK(setsockopt(sv[1], SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) == 0);
  len = sizeof(tv);
  CHECK(getsockopt(sv[1], SOL_SOCKET, SO_SNDTIMEO, &tv, &len) == 0);
  CHECK(len == sizeof(tv) && tv.tv_sec == 1 && tv.tv_usec == 0);
  /* The receive timeout is stored independently. */
  len = sizeof(tv);
  CHECK(getsockopt(sv[1], SOL_SOCKET, SO_RCVTIMEO, &tv, &len) == 0);
  CHECK(tv.tv_sec == 0 && tv.tv_usec == 40000);

  /* Malformed sets keep the native errors and change no stored value. */
  tv.tv_sec = 9;
  tv.tv_usec = 0;
  errno = 0;
  CHECK(setsockopt(sv[1], SOL_SOCKET, SO_RCVTIMEO, &tv, 4) == -1);
  CHECK(errno == EINVAL);
  errno = 0;
  CHECK(setsockopt(sv[1], SOL_SOCKET, SO_RCVTIMEO, NULL, sizeof(tv)) == -1);
  CHECK(errno == EFAULT);
  tv.tv_sec = 0;
  tv.tv_usec = -1;
  errno = 0;
  CHECK(setsockopt(sv[1], SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) == -1);
  CHECK(errno == EDOM);
  len = sizeof(tv);
  CHECK(getsockopt(sv[1], SOL_SOCKET, SO_RCVTIMEO, &tv, &len) == 0);
  CHECK(tv.tv_sec == 0 && tv.tv_usec == 40000);

  /* Zero disables the timeout again. */
  CHECK(setsockopt(sv[1], SOL_SOCKET, SO_RCVTIMEO, &zero, sizeof(zero)) == 0);
  len = sizeof(tv);
  CHECK(getsockopt(sv[1], SOL_SOCKET, SO_RCVTIMEO, &tv, &len) == 0);
  CHECK(tv.tv_sec == 0 && tv.tv_usec == 0);

  CHECK(close(sv[1]) == 0);
  CHECK(real_close(sv[0]) == 0);
}

/* Stage 2.8/12.3: SO_REUSEADDR/SO_REUSEPORT/SO_BROADCAST are shadowed bind
 * options. setsockopt records only strict 0/1 int values in shim state and
 * never configures the Unix endpoint; getsockopt reports the stored value,
 * which the 2.4 bind path must apply to the hidden reservation socket when
 * it creates one. SO_BROADCAST is also enforced by the send path
 * (test_broadcast_send_requires_sockopt). */
static void test_sockopts_shadowed_bind_options(void) {
  int sv[2], value, on = 1, off = 0, bad = 42;
  unsigned char one;
  struct pxy_socket *obj;
  socklen_t len;

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  obj = install_covered_endpoint(sv[1]);

  /* Unset shadow options report 0. */
  len = sizeof(value);
  memset(&value, 0xAA, sizeof(value));
  CHECK(getsockopt(sv[1], SOL_SOCKET, SO_REUSEADDR, &value, &len) == 0);
  CHECK(len == sizeof(value) && value == 0);
  len = sizeof(value);
  CHECK(getsockopt(sv[1], SOL_SOCKET, SO_REUSEPORT, &value, &len) == 0);
  CHECK(value == 0);
  len = sizeof(value);
  CHECK(getsockopt(sv[1], SOL_SOCKET, SO_BROADCAST, &value, &len) == 0);
  CHECK(value == 0);

  /* Setting round-trips through the shadow state, not the endpoint. */
  CHECK(setsockopt(sv[1], SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) == 0);
  CHECK(setsockopt(sv[1], SOL_SOCKET, SO_REUSEPORT, &on, sizeof(on)) == 0);
  CHECK(setsockopt(sv[1], SOL_SOCKET, SO_BROADCAST, &on, sizeof(on)) == 0);
  len = sizeof(value);
  CHECK(getsockopt(sv[1], SOL_SOCKET, SO_REUSEADDR, &value, &len) == 0);
  CHECK(len == sizeof(value) && value == 1);
  len = sizeof(value);
  CHECK(getsockopt(sv[1], SOL_SOCKET, SO_REUSEPORT, &value, &len) == 0);
  CHECK(value == 1);
  len = sizeof(value);
  CHECK(getsockopt(sv[1], SOL_SOCKET, SO_BROADCAST, &value, &len) == 0);
  CHECK(value == 1);

  /* The Unix endpoint kernel socket itself was never configured: its real
   * SO_BROADCAST is still off, proving only the shadow was written. */
  value = 0x5A5A5A5A;
  len = sizeof(value);
  CHECK(real_getsockopt(sv[1], SOL_SOCKET, SO_BROADCAST, &value, &len) == 0);
  CHECK(value == 0);

  /* The recorded fields are directly visible to the future 2.4
   * reservation-socket consumer. */
  pthread_mutex_lock(&obj->lock);
  CHECK(obj->options.reuseaddr == 1);
  CHECK(obj->options.reuseport == 1);
  CHECK(obj->options.broadcast == 1);
  pthread_mutex_unlock(&obj->lock);

  /* Clearing stores 0 again. */
  CHECK(setsockopt(sv[1], SOL_SOCKET, SO_REUSEADDR, &off, sizeof(off)) == 0);
  len = sizeof(value);
  CHECK(getsockopt(sv[1], SOL_SOCKET, SO_REUSEADDR, &value, &len) == 0);
  CHECK(value == 0);

  /* Non-boolean int values fail EINVAL and change no stored state. */
  errno = 0;
  CHECK(setsockopt(sv[1], SOL_SOCKET, SO_REUSEADDR, &bad, sizeof(bad)) == -1);
  CHECK(errno == EINVAL);
  errno = 0;
  CHECK(setsockopt(sv[1], SOL_SOCKET, SO_REUSEPORT, &bad, sizeof(bad)) == -1);
  CHECK(errno == EINVAL);
  errno = 0;
  CHECK(setsockopt(sv[1], SOL_SOCKET, SO_BROADCAST, &bad, sizeof(bad)) == -1);
  CHECK(errno == EINVAL);
  len = sizeof(value);
  CHECK(getsockopt(sv[1], SOL_SOCKET, SO_BROADCAST, &value, &len) == 0);
  CHECK(value == 1);

  /* Malformed arguments fail with the native kernel errors. */
  errno = 0;
  CHECK(setsockopt(sv[1], SOL_SOCKET, SO_BROADCAST, &on, 2) == -1);
  CHECK(errno == EINVAL);
  errno = 0;
  CHECK(setsockopt(sv[1], SOL_SOCKET, SO_BROADCAST, &on, 0) == -1);
  CHECK(errno == EINVAL);
  errno = 0;
  CHECK(setsockopt(sv[1], SOL_SOCKET, SO_BROADCAST, NULL, sizeof(on)) == -1);
  CHECK(errno == EFAULT);

  /* getsockopt keeps the native length conventions for shadow values. */
  one = 0;
  len = 1;
  CHECK(getsockopt(sv[1], SOL_SOCKET, SO_BROADCAST, &one, &len) == 0);
  CHECK(len == 1 && one == 1);

  /* Clearing SO_BROADCAST stores 0 again for the send-path check. */
  CHECK(setsockopt(sv[1], SOL_SOCKET, SO_BROADCAST, &off, sizeof(off)) == 0);
  len = sizeof(value);
  CHECK(getsockopt(sv[1], SOL_SOCKET, SO_BROADCAST, &value, &len) == 0);
  CHECK(value == 0);

  CHECK(close(sv[1]) == 0);
  CHECK(real_close(sv[0]) == 0);
}

/* Stage 2.8/12.2: options outside the supported set fail explicitly with
 * ENOPROTOOPT on both calls instead of reporting or silently accepting
 * endpoint values, and failed calls change no state. */
static void test_sockopts_unsupported_explicit_errors(void) {
  int sv[2], value;
  struct timeval tv;
  socklen_t len;

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  CHECK(install_covered_endpoint(sv[1]) != NULL);

  errno = 0;
  value = 1;
  len = sizeof(value);
  CHECK(getsockopt(sv[1], SOL_SOCKET, SO_KEEPALIVE, &value, &len) == -1);
  CHECK(errno == ENOPROTOOPT && value == 1);
  errno = 0;
  CHECK(setsockopt(sv[1], SOL_SOCKET, SO_KEEPALIVE, &value, sizeof(value)) ==
        -1);
  CHECK(errno == ENOPROTOOPT);

  /* IP and multicast options are ENOPROTOOPT (2.8). */
  errno = 0;
  CHECK(getsockopt(sv[1], IPPROTO_IP, IP_TTL, &value, &len) == -1);
  CHECK(errno == ENOPROTOOPT);
  errno = 0;
  CHECK(setsockopt(sv[1], IPPROTO_IP, IP_TTL, &value, sizeof(value)) == -1);
  CHECK(errno == ENOPROTOOPT);
  errno = 0;
  CHECK(getsockopt(sv[1], IPPROTO_IP, IP_ADD_MEMBERSHIP, &value, &len) == -1);
  CHECK(errno == ENOPROTOOPT);
  errno = 0;
  CHECK(setsockopt(sv[1], IPPROTO_IP, IP_ADD_MEMBERSHIP, &value,
                   sizeof(value)) == -1);
  CHECK(errno == ENOPROTOOPT);

  /* Any other level is unsupported too; the kernel would answer an
   * IPPROTO_UDP lookup natively, so this proves the interception. */
  errno = 0;
  CHECK(getsockopt(sv[1], IPPROTO_UDP, 1, &value, &len) == -1);
  CHECK(errno == ENOPROTOOPT);

  /* SO_SNDBUF/SO_RCVBUF are delegated to the endpoint kernel socket (2.8)
   * and keep working. */
  len = sizeof(value);
  CHECK(getsockopt(sv[1], SOL_SOCKET, SO_SNDBUF, &value, &len) == 0);
  CHECK(len == sizeof(value) && value > 0);
  value = 8192;
  CHECK(setsockopt(sv[1], SOL_SOCKET, SO_SNDBUF, &value, sizeof(value)) == 0);

  /* The rejected calls changed no state. */
  len = sizeof(value);
  CHECK(getsockopt(sv[1], SOL_SOCKET, SO_ERROR, &value, &len) == 0);
  CHECK(value == 0);
  len = sizeof(tv);
  CHECK(getsockopt(sv[1], SOL_SOCKET, SO_RCVTIMEO, &tv, &len) == 0);
  CHECK(tv.tv_sec == 0 && tv.tv_usec == 0);

  CHECK(close(sv[1]) == 0);
  CHECK(real_close(sv[0]) == 0);
}

static void test_sockopts_dispatch_and_bad_fds(void) {
  int sv[2], plain[2], value;
  socklen_t len;

  /* Non-covered descriptors keep the libc path: a plain socketpair still
   * reports its real AF_UNIX domain and SOCK_STREAM type. */
  CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, plain) == 0);
  len = sizeof(value);
  CHECK(getsockopt(plain[0], SOL_SOCKET, SO_DOMAIN, &value, &len) == 0);
  CHECK(value == AF_UNIX);
  len = sizeof(value);
  CHECK(getsockopt(plain[0], SOL_SOCKET, SO_TYPE, &value, &len) == 0);
  CHECK(value == SOCK_STREAM);

  /* A covered descriptor reports the logical IPv4 UDP identity instead of
   * the endpoint's Unix values. */
  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  CHECK(install_covered_endpoint(sv[1]) != NULL);
  len = sizeof(value);
  CHECK(getsockopt(sv[1], SOL_SOCKET, SO_DOMAIN, &value, &len) == 0);
  CHECK(value == AF_INET);
  len = sizeof(value);
  CHECK(getsockopt(sv[1], SOL_SOCKET, SO_TYPE, &value, &len) == 0);
  CHECK(value == SOCK_DGRAM);

  /* A negative fd is not covered and fails EBADF on the libc path. */
  errno = 0;
  len = sizeof(value);
  CHECK(getsockopt(-1, SOL_SOCKET, SO_TYPE, &value, &len) == -1);
  CHECK(errno == EBADF);
  errno = 0;
  CHECK(setsockopt(-1, SOL_SOCKET, SO_TYPE, &value, sizeof(value)) == -1);
  CHECK(errno == EBADF);

  /* A closed covered fd fails EBADF without returning Unix-socket data. */
  CHECK(close(sv[1]) == 0);
  errno = 0;
  len = sizeof(value);
  CHECK(getsockopt(sv[1], SOL_SOCKET, SO_TYPE, &value, &len) == -1);
  CHECK(errno == EBADF);

  CHECK(real_close(sv[0]) == 0);
  CHECK(close(plain[0]) == 0 && close(plain[1]) == 0);
}

/* Stage 12.4 helpers: table-level counters and slot snapshots for the dup
 * tests. Every field read here is table-lock protected like the hooks. */
static int count_covered_slots(void) {
  int count = 0;
  pthread_mutex_lock(&table.lock);
  for (size_t fd = 0; fd < table.nfds; fd++)
    if (table.fds[fd].state == PXY_SLOT_COVERED)
      count++;
  pthread_mutex_unlock(&table.lock);
  return count;
}

static size_t count_objects(void) {
  size_t objects;
  pthread_mutex_lock(&table.lock);
  objects = table.nobjects;
  pthread_mutex_unlock(&table.lock);
  return objects;
}

static struct pxy_fd_entry slot_snapshot(int fd) {
  struct pxy_fd_entry slot;
  pthread_mutex_lock(&table.lock);
  slot = table.fds[fd];
  pthread_mutex_unlock(&table.lock);
  return slot;
}

/* Stage 12.4: dup/dup3/fcntl(F_DUPFD*) on a covered descriptor produce a new
 * per-fd entry pointing at the same shared socket object. Shared logical
 * state is visible through every duplicate (an option set through one fd
 * reads back through another), while fd number, entry generation and
 * FD_CLOEXEC stay per descriptor: dup/F_DUPFD clear, dup3 sets only with
 * O_CLOEXEC, F_DUPFD_CLOEXEC sets. Closing one copy keeps the object alive
 * for the remaining ones and the last close frees it. */
static void test_dup_shares_object(void) {
  int sv[2], busy, on = 1, value = 0x5A5A5A5A;
  int dupfd, dupfdfd, dupfdclexec;
  struct pxy_socket *obj;
  struct pxy_fd_entry src_slot, new_slot;
  struct sockaddr_in peer, got;
  socklen_t len;
  size_t objects_base;

  objects_base = count_objects();
  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  obj = install_covered_endpoint(sv[1]);
  src_slot = slot_snapshot(sv[1]);
  CHECK(src_slot.state == PXY_SLOT_COVERED && src_slot.obj == obj);
  CHECK(fcntl(sv[1], F_GETFD) & FD_CLOEXEC);

  /* dup(): same object, fresh generation, FD_CLOEXEC cleared on the copy. */
  dupfd = dup(sv[1]);
  CHECK(dupfd >= 0 && dupfd != sv[1]);
  new_slot = slot_snapshot(dupfd);
  CHECK(new_slot.state == PXY_SLOT_COVERED && new_slot.fd == dupfd);
  CHECK(new_slot.obj == src_slot.obj);
  CHECK(new_slot.generation != src_slot.generation);
  CHECK(new_slot.cloexec == 0);
  CHECK((fcntl(dupfd, F_GETFD) & FD_CLOEXEC) == 0);

  /* The shared logical state is observable from both descriptors: an option
   * recorded through the duplicate reads back through the original, the
   * emulated identity is the same, and the committed peer is reported to
   * both. A kernel-value answer (AF_UNIX/SOCK_SEQPACKET) would fail. */
  CHECK(setsockopt(dupfd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) == 0);
  len = sizeof(value);
  CHECK(getsockopt(sv[1], SOL_SOCKET, SO_REUSEADDR, &value, &len) == 0);
  CHECK(len == sizeof(value) && value == 1);
  len = sizeof(value);
  CHECK(getsockopt(dupfd, SOL_SOCKET, SO_TYPE, &value, &len) == 0);
  CHECK(len == sizeof(value) && value == SOCK_DGRAM);
  make_addr(&peer, "192.0.2.7", 4311);
  CHECK(connect(sv[1], (struct sockaddr *)&peer, sizeof(peer)) == 0);
  len = sizeof(got);
  CHECK(getpeername(dupfd, (struct sockaddr *)&got, &len) == 0);
  CHECK(len == sizeof(got) && memcmp(&got, &peer, sizeof(got)) == 0);

  /* dup3(O_CLOEXEC) onto an occupied non-covered number overwrites it,
   * serves the same object with a fresh generation and records FD_CLOEXEC
   * independently of the other entries. */
  busy = open("/dev/null", O_RDONLY);
  CHECK(busy >= 0);
  CHECK(dup3(sv[1], busy, O_CLOEXEC) == busy);
  new_slot = slot_snapshot(busy);
  CHECK(new_slot.obj == src_slot.obj);
  CHECK(new_slot.generation != src_slot.generation);
  CHECK(new_slot.cloexec == 1);
  CHECK(fcntl(busy, F_GETFD) & FD_CLOEXEC);
  CHECK(close(busy) == 0);

  /* fcntl(F_DUPFD) clears FD_CLOEXEC and F_DUPFD_CLOEXEC sets it; both
   * create their own entry on the shared object and honor the requested
   * minimum number. */
  dupfdfd = fcntl(sv[1], F_DUPFD, 100);
  CHECK(dupfdfd >= 100);
  new_slot = slot_snapshot(dupfdfd);
  CHECK(new_slot.obj == src_slot.obj && new_slot.cloexec == 0);
  CHECK(new_slot.generation != src_slot.generation);
  CHECK((fcntl(dupfdfd, F_GETFD) & FD_CLOEXEC) == 0);
  dupfdclexec = fcntl(sv[1], F_DUPFD_CLOEXEC, 200);
  CHECK(dupfdclexec >= 200);
  new_slot = slot_snapshot(dupfdclexec);
  CHECK(new_slot.obj == src_slot.obj && new_slot.cloexec == 1);
  CHECK(fcntl(dupfdclexec, F_GETFD) & FD_CLOEXEC);
  CHECK(slot_snapshot(sv[1]).cloexec == 0);
  CHECK(slot_snapshot(dupfd).cloexec == 0);

  /* Closing the original keeps the object alive: the option value and the
   * logical name still come from the shared state, not from a dead entry. */
  CHECK(close(sv[1]) == 0);
  len = sizeof(value);
  CHECK(getsockopt(dupfd, SOL_SOCKET, SO_REUSEADDR, &value, &len) == 0);
  CHECK(len == sizeof(value) && value == 1);
  len = sizeof(got);
  CHECK(getpeername(dupfd, (struct sockaddr *)&got, &len) == 0);
  CHECK(memcmp(&got, &peer, sizeof(got)) == 0);
  len = sizeof(got);
  CHECK(getsockname(dupfd, (struct sockaddr *)&got, &len) == 0);
  /* The connect() above was the socket's first IPv4 connect, so it recorded
   * the automatic bind (2.5): 0.0.0.0 with the reservation's ephemeral port,
   * shared by every duplicate and stable across close of the original. */
  CHECK(got.sin_family == AF_INET && got.sin_port != 0 &&
        got.sin_addr.s_addr == htonl(INADDR_ANY));

  /* The last duplicate frees the object. */
  CHECK(close(dupfd) == 0);
  CHECK(close(dupfdfd) == 0);
  CHECK(close(dupfdclexec) == 0);
  CHECK(count_objects() == objects_base);
}

/* Stage 12.4: dup2/dup3 overwriting an occupied descriptor releases the
 * target entry first (its object survives on the remaining duplicates), then
 * the number serves the source object with a fresh generation and the POSIX
 * FD_CLOEXEC rule. dup2(fd, fd) is a no-op, dup3 with equal fds fails
 * EINVAL, and every failing call preserves errno without table changes. */
static void test_dup2_dup3_semantics(void) {
  int sv[2], tv[2], busy, busy2, keep, on = 1, value;
  struct pxy_socket *src_obj, *old_obj;
  struct pxy_fd_entry before, after;
  struct rlimit rl;
  struct stat st;
  socklen_t len;
  int slots_base;
  size_t objects_base;

  slots_base = count_covered_slots();
  objects_base = count_objects();
  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  src_obj = install_covered_endpoint(sv[1]);
  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, tv) == 0);
  old_obj = install_covered_endpoint(tv[1]);
  keep = dup(tv[1]);
  CHECK(keep >= 0);
  CHECK(count_covered_slots() == slots_base + 3);
  CHECK(count_objects() == objects_base + 2);

  /* dup2 onto an occupied covered fd releases the target's old reference
   * and re-points the number at the source object with a fresh generation;
   * dup2 always clears FD_CLOEXEC on the target. */
  before = slot_snapshot(tv[1]);
  CHECK(dup2(sv[1], tv[1]) == tv[1]);
  after = slot_snapshot(tv[1]);
  CHECK(after.state == PXY_SLOT_COVERED && after.fd == tv[1]);
  CHECK(after.obj == src_obj);
  CHECK(after.generation != before.generation);
  CHECK(after.cloexec == 0);
  CHECK((fcntl(tv[1], F_GETFD) & FD_CLOEXEC) == 0);
  /* The old object keeps exactly its remaining duplicate and the two
   * numbers now serve different objects. */
  pthread_mutex_lock(&table.lock);
  CHECK(old_obj->refs == 1 && src_obj->refs == 2);
  pthread_mutex_unlock(&table.lock);
  CHECK(setsockopt(keep, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) == 0);
  len = sizeof(value);
  CHECK(getsockopt(tv[1], SOL_SOCKET, SO_REUSEADDR, &value, &len) == 0);
  CHECK(value == 0); /* tv[1] reads the source object, not the old one */

  /* dup2(fd, fd) succeeds without changing object, generation or the
   * kernel FD_CLOEXEC. */
  before = slot_snapshot(sv[1]);
  CHECK(dup2(sv[1], sv[1]) == sv[1]);
  after = slot_snapshot(sv[1]);
  CHECK(after.generation == before.generation && after.obj == before.obj &&
        after.cloexec == before.cloexec);
  CHECK(fcntl(sv[1], F_GETFD) & FD_CLOEXEC);

  /* Overwriting a non-covered busy file covers the number with the source
   * object and the kernel file at that number is gone. */
  busy = open("/dev/null", O_RDONLY);
  CHECK(busy >= 0);
  CHECK(dup2(sv[1], busy) == busy);
  len = sizeof(value);
  CHECK(getsockopt(busy, SOL_SOCKET, SO_DOMAIN, &value, &len) == 0);
  CHECK(value == AF_INET);
  CHECK(close(busy) == 0);

  /* dup3 records FD_CLOEXEC only with O_CLOEXEC. */
  busy2 = open("/dev/null", O_RDONLY);
  CHECK(busy2 >= 0);
  CHECK(dup3(sv[1], busy2, 0) == busy2);
  after = slot_snapshot(busy2);
  CHECK(after.obj == src_obj && after.cloexec == 0);
  CHECK((fcntl(busy2, F_GETFD) & FD_CLOEXEC) == 0);
  CHECK(dup3(sv[1], busy2, O_CLOEXEC) == busy2);
  after = slot_snapshot(busy2);
  CHECK(after.obj == src_obj && after.cloexec == 1);
  CHECK(fcntl(busy2, F_GETFD) & FD_CLOEXEC);
  CHECK(close(busy2) == 0);

  /* Failure cases: errno preserved, source slot and target untouched. */
  before = slot_snapshot(sv[1]);
  errno = 0;
  CHECK(dup2(-1, 200) == -1 && errno == EBADF);
  errno = 0;
  CHECK(dup3(-1, 200, O_CLOEXEC) == -1 && errno == EBADF);
  errno = 0;
  CHECK(dup3(sv[1], sv[1], 0) == -1 && errno == EINVAL);
  errno = 0;
  CHECK(dup3(sv[1], sv[1], O_CLOEXEC) == -1 && errno == EINVAL);
  busy2 = open("/dev/null", O_RDONLY);
  CHECK(busy2 >= 0);
  errno = 0;
  CHECK(dup3(sv[1], busy2, O_CLOEXEC | O_NONBLOCK) == -1 && errno == EINVAL);
  CHECK(fstat(busy2, &st) == 0 && S_ISCHR(st.st_mode));
  CHECK(slot_snapshot(busy2).state == PXY_SLOT_EMPTY);
  /* An out-of-range target fails per the kernel (EMFILE on Linux). */
  if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY &&
      rl.rlim_cur <= 65536) {
    int beyond = (int)rl.rlim_cur;
    errno = 0;
    CHECK(dup2(sv[1], beyond) == -1 && errno == EMFILE);
    errno = 0;
    CHECK(dup3(sv[1], beyond, O_CLOEXEC) == -1 && errno == EMFILE);
    errno = 0;
    CHECK(fcntl(sv[1], F_DUPFD, beyond) == -1 && errno == EMFILE);
  }
  after = slot_snapshot(sv[1]);
  CHECK(after.generation == before.generation && after.obj == before.obj);
  CHECK(close(busy2) == 0);

  /* Closed and unknown numbers keep the plain libc EBADF. The overwritten
   * tv[1] released src_obj's reference when its number was closed. */
  CHECK(close(tv[1]) == 0);
  errno = 0;
  CHECK(dup2(tv[1], 200) == -1 && errno == EBADF);
  errno = 0;
  CHECK(dup3(tv[1], 200, 0) == -1 && errno == EBADF);
  errno = 0;
  CHECK(fcntl(tv[1], F_DUPFD, 0) == -1 && errno == EBADF);

  /* Every reference was released by the closes above. */
  CHECK(close(keep) == 0);
  CHECK(close(sv[1]) == 0);
  CHECK(count_covered_slots() == slots_base);
  CHECK(count_objects() == objects_base);
}

/* Stage 12.4: concurrent dup/dup2/dup3/F_DUPFD and close on one covered
 * source. The table lock serializes each libc call with its slot update, so
 * every thread observes complete slots, allocated numbers are never shared
 * between threads, and the object survives until its last reference closes. */
struct dup_stress_arg {
  int shared;
  int target;
  int iterations;
};

static void *dup_stress_dup_worker(void *arg) {
  const struct dup_stress_arg *work = arg;
  for (int i = 0; i < work->iterations; i++) {
    int fd = dup(work->shared), value;
    socklen_t len = sizeof(value);
    CHECK(fd >= 0);
    CHECK(getsockopt(fd, SOL_SOCKET, SO_TYPE, &value, &len) == 0);
    CHECK(len == sizeof(value) && value == SOCK_DGRAM);
    CHECK(close(fd) == 0);
  }
  return NULL;
}

static void *dup_stress_retarget_worker(void *arg) {
  const struct dup_stress_arg *work = arg;
  for (int i = 0; i < work->iterations; i++) {
    int fd, value;
    socklen_t len;
    CHECK(dup2(work->shared, work->target) == work->target);
    CHECK(dup3(work->shared, work->target, O_CLOEXEC) == work->target);
    CHECK(fcntl(work->target, F_GETFD) & FD_CLOEXEC);
    fd = fcntl(work->shared, F_DUPFD, 0);
    CHECK(fd >= 0);
    len = sizeof(value);
    CHECK(getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &value, &len) == 0);
    CHECK(len == sizeof(value) && value == AF_INET);
    CHECK(close(fd) == 0);
  }
  return NULL;
}

static void test_dup_concurrency(void) {
  int sv[2], target, value, slots_base;
  size_t objects_base;
  socklen_t len = sizeof(value);
  struct dup_stress_arg work;
  pthread_t duper, retargeter;

  slots_base = count_covered_slots();
  objects_base = count_objects();
  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  CHECK(install_covered_endpoint(sv[1]) != NULL);
  target = open("/dev/null", O_RDONLY);
  CHECK(target >= 0);
  work.shared = sv[1];
  work.target = target;
  work.iterations = 240;

  CHECK(pthread_create(&duper, NULL, dup_stress_dup_worker, &work) == 0);
  CHECK(pthread_create(&retargeter, NULL, dup_stress_retarget_worker, &work) ==
        0);
  CHECK(pthread_join(duper, NULL) == 0);
  CHECK(pthread_join(retargeter, NULL) == 0);

  /* The repeatedly overwritten target still serves the shared object and
   * every worker reference was released. */
  CHECK(getsockopt(target, SOL_SOCKET, SO_DOMAIN, &value, &len) == 0);
  CHECK(len == sizeof(value) && value == AF_INET);
  CHECK(close(target) == 0);
  CHECK(close(sv[1]) == 0);
  CHECK(count_covered_slots() == slots_base);
  CHECK(count_objects() == objects_base);
}

/* Stage 12.5: close() releases exactly one object reference per descriptor.
 * Closing the original of several duplicates removes only its own slot and
 * kernel descriptor: the object, its shadow state and the shared Unix
 * endpoint stay alive for the remaining duplicates, and the last close frees
 * the object (counters back to baseline). Double close fails EBADF, a raw
 * bypassed close leaves no stale state behind, and a number reused by a
 * fresh covered socket gets a fresh generation whose close never touches the
 * old object's bookkeeping. */
static void test_close_shared_object_lifecycle(void) {
  int sv[2], tv[2], keep, dupfd, dupfd2, value;
  struct pxy_socket *obj, *other;
  struct pxy_fd_entry reused;
  struct sockaddr_in peer, got;
  socklen_t len;
  uint32_t first_gen;
  ssize_t n;
  unsigned char frame[UDP_FRAME_HEADER_SIZE + 4];
  unsigned char gotbuf[UDP_FRAME_HEADER_SIZE + 4];
  size_t frame_len = 0;
  int slots_base;
  size_t objects_base;
  const unsigned char payload[4] = {'l', 'i', 'v', 'e'};

  slots_base = count_covered_slots();
  objects_base = count_objects();
  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  obj = install_covered_endpoint(sv[1]);
  CHECK(obj->reservation_fd == -1); /* nothing to release before bind exists */
  keep = dup(sv[1]);
  CHECK(keep >= 0);
  dupfd = fcntl(sv[1], F_DUPFD, 0);
  CHECK(dupfd >= 0);
  dupfd2 = dup(sv[1]);
  CHECK(dupfd2 >= 0);
  CHECK(count_covered_slots() == slots_base + 4);
  CHECK(count_objects() == objects_base + 1);
  pthread_mutex_lock(&table.lock);
  CHECK(obj->refs == 4);
  pthread_mutex_unlock(&table.lock);

  /* Closing the original drops only its own slot and reference. */
  CHECK(close(sv[1]) == 0);
  CHECK(slot_snapshot(sv[1]).state == PXY_SLOT_EMPTY);
  pthread_mutex_lock(&table.lock);
  CHECK(obj->refs == 3);
  pthread_mutex_unlock(&table.lock);
  CHECK(count_objects() == objects_base + 1);

  /* The shared logical state still answers through every remaining
   * duplicate, and a duplicate's kernel endpoint is still connected to
   * sv[0]: a frame sent through one duplicate arrives on the peer intact
   * (the broker-visible endpoint of the survivor is untouched). */
  make_addr(&peer, "192.0.2.9", 4310);
  CHECK(connect(dupfd, (struct sockaddr *)&peer, sizeof(peer)) == 0);
  CHECK(pxy_udp_build_frame(frame, sizeof(frame),
                            (const struct sockaddr *)&peer, sizeof(peer),
                            payload, sizeof(payload), &frame_len) == 0);
  CHECK(send(keep, payload, sizeof(payload), 0) == 4);
  n = real_recv(sv[0], gotbuf, sizeof(gotbuf), MSG_DONTWAIT);
  CHECK(n == (ssize_t)frame_len);
  CHECK(memcmp(gotbuf, frame, frame_len) == 0);
  len = sizeof(got);
  CHECK(getpeername(dupfd2, (struct sockaddr *)&got, &len) == 0);
  CHECK(len == sizeof(got) && memcmp(&got, &peer, sizeof(got)) == 0);
  len = sizeof(value);
  CHECK(getsockopt(dupfd, SOL_SOCKET, SO_TYPE, &value, &len) == 0);
  CHECK(len == sizeof(value) && value == SOCK_DGRAM);

  /* The object frees exactly at the last close, in any order. */
  CHECK(close(dupfd2) == 0);
  pthread_mutex_lock(&table.lock);
  CHECK(obj->refs == 2);
  pthread_mutex_unlock(&table.lock);
  CHECK(count_objects() == objects_base + 1);
  CHECK(close(dupfd) == 0);
  pthread_mutex_lock(&table.lock);
  CHECK(obj->refs == 1);
  pthread_mutex_unlock(&table.lock);
  CHECK(count_objects() == objects_base + 1);
  len = sizeof(got);
  CHECK(getsockname(keep, (struct sockaddr *)&got, &len) == 0);
  /* The connect() on dupfd was the object's first IPv4 connect and recorded
   * the automatic bind (2.5): 0.0.0.0:ephemeral from the hidden reservation,
   * still reported through the surviving duplicate. */
  CHECK(got.sin_family == AF_INET && got.sin_port != 0 &&
        got.sin_addr.s_addr == htonl(INADDR_ANY));
  CHECK(close(keep) == 0);
  CHECK(count_covered_slots() == slots_base);
  CHECK(count_objects() == objects_base);
  CHECK(close(sv[0]) == 0);

  /* Double close of a released non-reused number: plain libc EBADF. */
  errno = 0;
  CHECK(close(sv[1]) == -1 && errno == EBADF);

  /* A raw close that bypasses the shim leaves the slot stale; the next
   * close() reaps it, keeps the kernel EBADF and leaks nothing. */
  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  obj = install_covered_endpoint(sv[1]);
  CHECK(real_close(sv[1]) == 0);
  errno = 0;
  CHECK(close(sv[1]) == -1 && errno == EBADF);
  CHECK(count_covered_slots() == slots_base);
  CHECK(count_objects() == objects_base);
  CHECK(close(sv[0]) == 0);

  /* A number reused by a fresh covered socket serves the new object with a
   * fresh generation, and closing it never touches the old object, whose
   * bookkeeping is already gone (Stage 2.9). The tv pair is created before
   * the number is freed, so dup2 onto the freed number cannot collide. */
  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  obj = install_covered_endpoint(sv[1]);
  first_gen = slot_snapshot(sv[1]).generation;
  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, tv) == 0);
  other = install_covered_endpoint(tv[1]);
  CHECK(close(sv[1]) == 0);
  CHECK(count_objects() == objects_base + 1); /* tv[1] keeps its object */
  errno = 0;
  CHECK(close(sv[1]) == -1 && errno == EBADF);
  CHECK(dup2(tv[1], sv[1]) == sv[1]); /* the number is reused */
  reused = slot_snapshot(sv[1]);
  CHECK(reused.state == PXY_SLOT_COVERED && reused.obj == other);
  CHECK(reused.generation != first_gen);
  CHECK(close(sv[1]) == 0);
  pthread_mutex_lock(&table.lock);
  CHECK(other->refs == 1); /* the reused number served only the new object */
  pthread_mutex_unlock(&table.lock);
  CHECK(close(tv[1]) == 0);
  CHECK(count_covered_slots() == slots_base);
  CHECK(count_objects() == objects_base);
  CHECK(close(tv[0]) == 0);
  CHECK(close(sv[0]) == 0);
}

/* Stage 12.5: close() racing covered send/recv on duplicates of one object,
 * and close racing dup2 over the same target number. Pinned references keep
 * the object alive under in-flight calls, and table.lock held across close
 * serializes the kernel close and slot removal with every other hook, so each
 * worker observes only completed operations or clean errnos (EBADF, EAGAIN) —
 * never a crash or a double free. */
struct close_io_arg {
  int fd;
  int shared;
  int iterations;
};

static void *close_io_send_worker(void *arg) {
  const struct close_io_arg *work = arg;
  for (int i = 0; i < work->iterations; i++) {
    ssize_t n = send(work->fd, "ping", 4, MSG_DONTWAIT);
    if (n < 0)
      CHECK(errno == EBADF || IS_EAGAIN);
    else
      CHECK(n == 4);
  }
  return NULL;
}

static void *close_io_recv_worker(void *arg) {
  const struct close_io_arg *work = arg;
  char buf[8];
  for (int i = 0; i < work->iterations; i++) {
    ssize_t n = recv(work->fd, buf, sizeof(buf), MSG_DONTWAIT);
    if (n < 0)
      CHECK(errno == EBADF || IS_EAGAIN);
  }
  return NULL;
}

static void *close_io_close_worker(void *arg) {
  const struct close_io_arg *work = arg;
  for (int i = 0; i < work->iterations; i++) {
    if (close(work->fd) != 0)
      CHECK(errno == EBADF);
  }
  return NULL;
}

static void *close_io_dup2_worker(void *arg) {
  const struct close_io_arg *work = arg;
  for (int i = 0; i < work->iterations; i++) {
    if (dup2(work->shared, work->fd) != work->fd)
      CHECK(errno == EBADF); /* the closer claimed the number first */
  }
  return NULL;
}

static void drain_endpoint(int fd) {
  unsigned char raw[64];
  while (real_recv(fd, raw, sizeof(raw), MSG_DONTWAIT) > 0)
    ;
}

static void test_close_concurrent_io(void) {
  struct close_io_arg send_work, recv_work, close_work, dup2_work;
  struct timespec pause = {0, 300000}; /* let workers enter their calls */
  pthread_t sender, receiver, closer, retargeter;
  int slots_base;
  size_t objects_base;
  enum { ROUNDS = 48, PUMP = 64, WORK = 4000 };

  slots_base = count_covered_slots();
  objects_base = count_objects();

  for (int round = 0; round < ROUNDS; round++) {
    int sv[2], dupfd, target, value;
    struct pxy_socket *obj;
    struct sockaddr_in peer;
    unsigned char pump[UDP_FRAME_HEADER_SIZE + 4];
    socklen_t vlen = sizeof(value);

    /* Close a sibling duplicate while send/recv run on other duplicates:
     * the pinned object must survive and keep answering. */
    CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
    obj = install_covered_endpoint(sv[1]);
    make_addr(&peer, "192.0.2.31", 3131);
    connect_test_socket(obj, &peer);
    /* Real receive traffic: committed-peer frames the recv filter admits. */
    for (int i = 0; i < PUMP; i++) {
      size_t plen = make_response_frame(pump, &peer, "pump", 4, 0, 0);
      send_test_record(sv[0], pump, plen);
    }
    dupfd = dup(sv[1]);
    CHECK(dupfd >= 0);
    send_work.fd = sv[1];
    send_work.iterations = WORK;
    recv_work.fd = dupfd;
    recv_work.iterations = WORK;
    close_work.fd = dupfd;
    close_work.iterations = 1;
    CHECK(pthread_create(&sender, NULL, close_io_send_worker, &send_work) ==
          0);
    CHECK(pthread_create(&receiver, NULL, close_io_recv_worker,
                         &recv_work) == 0);
    nanosleep(&pause, NULL);
    CHECK(pthread_create(&closer, NULL, close_io_close_worker,
                         &close_work) == 0);
    CHECK(pthread_join(sender, NULL) == 0);
    CHECK(pthread_join(receiver, NULL) == 0);
    CHECK(pthread_join(closer, NULL) == 0);
    drain_endpoint(sv[0]);
    CHECK(getsockopt(sv[1], SOL_SOCKET, SO_TYPE, &value, &vlen) == 0);
    CHECK(vlen == sizeof(value) && value == SOCK_DGRAM);
    CHECK(close(sv[1]) == 0);
    if (close(dupfd) != 0)
      CHECK(errno == EBADF);
    CHECK(close(sv[0]) == 0);
    CHECK(count_covered_slots() == slots_base);
    CHECK(count_objects() == objects_base);

    /* Close the descriptor under an active receiver on the same number
     * while a sender keeps the object alive through its own duplicate. */
    CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
    obj = install_covered_endpoint(sv[1]);
    connect_test_socket(obj, &peer);
    for (int i = 0; i < PUMP; i++) {
      size_t plen = make_response_frame(pump, &peer, "pump", 4, 0, 0);
      send_test_record(sv[0], pump, plen);
    }
    dupfd = dup(sv[1]);
    CHECK(dupfd >= 0);
    send_work.fd = dupfd;
    send_work.iterations = WORK;
    recv_work.fd = sv[1];
    recv_work.iterations = WORK;
    close_work.fd = sv[1];
    close_work.iterations = 1;
    CHECK(pthread_create(&sender, NULL, close_io_send_worker, &send_work) ==
          0);
    CHECK(pthread_create(&receiver, NULL, close_io_recv_worker,
                         &recv_work) == 0);
    nanosleep(&pause, NULL);
    CHECK(pthread_create(&closer, NULL, close_io_close_worker,
                         &close_work) == 0);
    CHECK(pthread_join(sender, NULL) == 0);
    CHECK(pthread_join(receiver, NULL) == 0);
    CHECK(pthread_join(closer, NULL) == 0);
    drain_endpoint(sv[0]);
    CHECK(getsockopt(dupfd, SOL_SOCKET, SO_DOMAIN, &value, &vlen) == 0);
    CHECK(value == AF_INET);
    CHECK(close(dupfd) == 0);
    if (close(sv[1]) != 0)
      CHECK(errno == EBADF);
    CHECK(close(sv[0]) == 0);
    CHECK(count_covered_slots() == slots_base);
    CHECK(count_objects() == objects_base);

    /* close() racing dup2 over the same target number: each call succeeds
     * or reports the post-close EBADF, and the counters still balance. */
    CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
    CHECK(install_covered_endpoint(sv[1]) != NULL);
    target = open("/dev/null", O_RDONLY);
    CHECK(target >= 0);
    dup2_work.shared = sv[1];
    dup2_work.fd = target;
    dup2_work.iterations = WORK;
    close_work.fd = target;
    close_work.iterations = WORK;
    CHECK(pthread_create(&retargeter, NULL, close_io_dup2_worker,
                         &dup2_work) == 0);
    CHECK(pthread_create(&closer, NULL, close_io_close_worker,
                         &close_work) == 0);
    CHECK(pthread_join(retargeter, NULL) == 0);
    CHECK(pthread_join(closer, NULL) == 0);
    if (close(target) != 0)
      CHECK(errno == EBADF);
    CHECK(close(sv[1]) == 0);
    CHECK(close(sv[0]) == 0);
    CHECK(count_covered_slots() == slots_base);
    CHECK(count_objects() == objects_base);
  }
}

/* Stage 12.5 regression: close() holds table.lock across real_close() and
 * slot removal, so every concurrent hook on that fd blocks on table.lock and
 * then reports the post-close EBADF. Letting a hook treat the slot as
 * uncovered would fall through to the Unix SOCK_SEQPACKET endpoint during the
 * close window: getsockname() reports AF_UNIX, getsockopt(SO_TYPE) reports
 * SOCK_SEQPACKET, shutdown() succeeds, send() writes an unframed record and
 * recv() returns unframed bytes. The gate blocks real_close() while the
 * closer still owns table.lock to hold that window deterministically. */
static pthread_mutex_t closing_gate_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t closing_gate_cond = PTHREAD_COND_INITIALIZER;
static int closing_gate_fd = -1;
static int closing_gate_entered;
static int closing_gate_release;
static int (*closing_gate_saved_close)(int);

static int closing_gate_close(int fd) {
  if (fd == closing_gate_fd) {
    pthread_mutex_lock(&closing_gate_lock);
    closing_gate_entered = 1;
    pthread_cond_broadcast(&closing_gate_cond);
    while (!closing_gate_release)
      pthread_cond_wait(&closing_gate_cond, &closing_gate_lock);
    pthread_mutex_unlock(&closing_gate_lock);
  }
  return closing_gate_saved_close(fd);
}

struct closing_gate_arg {
  int fd;
  int result;
  int error;
};

static void *closing_gate_closer(void *arg) {
  struct closing_gate_arg *work = arg;
  work->result = close(work->fd);
  work->error = errno;
  return NULL;
}

struct closing_hook_arg {
  int fd;
  int on;
  struct sockaddr_in peer;
  atomic_int started;
  atomic_int finished;
};

static void *closing_hook_worker(void *arg) {
  struct closing_hook_arg *work = arg;
  struct sockaddr_in name;
  socklen_t len;
  int value;
  unsigned char buf[16];

  atomic_store(&work->started, 1);
  errno = 0;
  CHECK(send(work->fd, "ping", 4, MSG_DONTWAIT) == -1 && errno == EBADF);
  errno = 0;
  CHECK(sendto(work->fd, "ping", 4, MSG_DONTWAIT,
               (const struct sockaddr *)&work->peer, sizeof(work->peer)) ==
            -1 &&
        errno == EBADF);
  errno = 0;
  CHECK(recv(work->fd, buf, sizeof(buf), MSG_DONTWAIT) == -1 &&
        errno == EBADF);
  memset(&name, 0, sizeof(name));
  len = sizeof(name);
  errno = 0;
  CHECK(recvfrom(work->fd, buf, sizeof(buf), MSG_DONTWAIT,
                 (struct sockaddr *)&name, &len) == -1 &&
        errno == EBADF);
  len = sizeof(name);
  memset(&name, 0, sizeof(name));
  errno = 0;
  CHECK(getsockname(work->fd, (struct sockaddr *)&name, &len) == -1 &&
        errno == EBADF);
  len = sizeof(name);
  memset(&name, 0, sizeof(name));
  errno = 0;
  CHECK(getpeername(work->fd, (struct sockaddr *)&name, &len) == -1 &&
        errno == EBADF);
  len = sizeof(value);
  value = 0;
  errno = 0;
  CHECK(getsockopt(work->fd, SOL_SOCKET, SO_TYPE, &value, &len) == -1 &&
        errno == EBADF);
  len = sizeof(value);
  value = 0;
  errno = 0;
  CHECK(getsockopt(work->fd, SOL_SOCKET, SO_DOMAIN, &value, &len) == -1 &&
        errno == EBADF);
  errno = 0;
  CHECK(setsockopt(work->fd, SOL_SOCKET, SO_REUSEADDR, &work->on,
                   sizeof(work->on)) == -1 &&
        errno == EBADF);
  errno = 0;
  CHECK(shutdown(work->fd, SHUT_RDWR) == -1 && errno == EBADF);
  atomic_store(&work->finished, 1);
  return NULL;
}

static void test_close_serializes_hooks(void) {
  int sv[2], slots_base;
  size_t objects_base;
  struct pxy_socket *obj;
  struct sockaddr_in peer;
  struct closing_gate_arg work;
  struct closing_hook_arg hooks;
  pthread_t closer, hooker;
  struct timespec pause = {0, 1000000L};
  unsigned char raw[16];
  ssize_t n;

  slots_base = count_covered_slots();
  objects_base = count_objects();
  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  obj = install_covered_endpoint(sv[1]);
  make_addr(&peer, "192.0.2.60", 6060);
  connect_test_socket(obj, &peer);

  /* An unframed record queued at the endpoint: a raw recv() during the
   * close window would hand these bytes to the application. */
  CHECK(real_send(sv[0], "raw", 3, 0) == 3);

  closing_gate_fd = sv[1];
  closing_gate_entered = 0;
  closing_gate_release = 0;
  closing_gate_saved_close = real_close;
  real_close = closing_gate_close;
  work.fd = sv[1];
  work.result = -1;
  work.error = 0;
  CHECK(pthread_create(&closer, NULL, closing_gate_closer, &work) == 0);
  pthread_mutex_lock(&closing_gate_lock);
  while (!closing_gate_entered)
    pthread_cond_wait(&closing_gate_cond, &closing_gate_lock);
  pthread_mutex_unlock(&closing_gate_lock);

  /* close() is now blocked in real_close() while still holding table.lock,
   * and the covered slot is still live in the table. */
  CHECK(pthread_mutex_trylock(&table.lock) == EBUSY);

  hooks.fd = sv[1];
  hooks.on = 1;
  hooks.peer = peer;
  atomic_store(&hooks.started, 0);
  atomic_store(&hooks.finished, 0);
  CHECK(pthread_create(&hooker, NULL, closing_hook_worker, &hooks) == 0);
  while (!atomic_load(&hooks.started))
    nanosleep(&pause, &pause);
  nanosleep(&pause, &pause);
  /* Every hook serializes on table.lock and cannot complete before close(). */
  CHECK(atomic_load(&hooks.finished) == 0);

  /* No hook reached the endpoint: the peer received no unframed send and
   * the queued raw record is still untouched. */
  errno = 0;
  n = real_recv(sv[0], raw, sizeof(raw), MSG_DONTWAIT);
  CHECK(n == -1 && IS_EAGAIN);
  n = real_recv(sv[1], raw, sizeof(raw), MSG_PEEK | MSG_DONTWAIT);
  CHECK(n == 3 && memcmp(raw, "raw", 3) == 0);

  pthread_mutex_lock(&closing_gate_lock);
  closing_gate_release = 1;
  pthread_cond_broadcast(&closing_gate_cond);
  pthread_mutex_unlock(&closing_gate_lock);
  CHECK(pthread_join(closer, NULL) == 0);
  CHECK(pthread_join(hooker, NULL) == 0);
  real_close = closing_gate_saved_close;
  closing_gate_fd = -1;
  CHECK(work.result == 0);
  CHECK(work.error == 0);
  CHECK(slot_snapshot(sv[1]).state == PXY_SLOT_EMPTY);
  CHECK(close(sv[0]) == 0);
  CHECK(count_covered_slots() == slots_base);
  CHECK(count_objects() == objects_base);
}

/* ---- Stage 12.8: fd number reuse, foreign closes, close/send races ----
 *
 * The design contract (docs/udp-design.md "Data ownership" table and Stage
 * 3.5) requires that a reused fd number never matches a stale entry: every
 * slot install takes a fresh generation and records the endpoint's kernel
 * identity (st_dev/st_ino), every hook pins the slot through an
 * identity-checked lookup, and table.lock held across close serializes close
 * against dup/double close and fork prepare. These tests adversarially verify that a number left
 * stale by a raw close, or freed and reused by a regular file, pipe,
 * socketpair or epoll descriptor, is never served with the old covered
 * socket's state, and that closing a number another thread is pinned on
 * keeps the in-flight call on the old object while the new object at that
 * number stays completely independent. */

/* Open an unlinked regular file and place it at `number` with a raw dup2;
 * the caller decides whether a stale covered slot must remain at the
 * number (raw close) or was already dropped (libc close). */
static void place_regular_file_at(int number) {
  static const char *dirs[] = {"/tmp/opencode", "/tmp"};
  char path[64];
  int fd = -1;
  for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]) && fd < 0; i++) {
    snprintf(path, sizeof(path), "%s/pxy-udp-reuse-XXXXXX", dirs[i]);
    fd = mkstemp(path);
  }
  CHECK(fd >= 0);
  CHECK(unlink(path) == 0);
  /* mkstemp may itself have taken the freed number; dup2(fd, fd) would be a
   * no-op followed by a close of the new file. */
  if (fd != number)
    CHECK(real_dup2(fd, number) == number);
  if (fd != number)
    CHECK(real_close(fd) == 0);
}

/* A number serving a regular file must fail every covered-socket call with
 * the kernel's own non-socket answer (never emulated SOCK_DGRAM state) and
 * must still work as a file. */
static void check_file_is_not_covered(int number, int peer) {
  struct stat st;
  int value;
  socklen_t len = sizeof(value);
  CHECK(fstat(number, &st) == 0);
  CHECK(S_ISREG(st.st_mode));
  errno = 0;
  CHECK(getsockopt(number, SOL_SOCKET, SO_TYPE, &value, &len) == -1);
  CHECK(errno == ENOTSOCK);
  errno = 0;
  CHECK(getsockopt(number, SOL_SOCKET, SO_DOMAIN, &value, &len) == -1);
  CHECK(errno == ENOTSOCK);
  errno = 0;
  CHECK(send(number, "x", 1, MSG_DONTWAIT) == -1);
  CHECK(errno == ENOTSOCK);
  errno = 0;
  CHECK(recv(number, &value, sizeof(value), MSG_DONTWAIT) == -1);
  CHECK(errno == ENOTSOCK);
  /* The peer endpoint stays empty: no IPC frame was built or written. */
  if (peer >= 0)
    expect_endpoint_empty(peer);
}

/* Stage 12.8: a closed covered number reused by a regular file serves the
 * file, never the old socket's state. A covered descriptor that later takes
 * the number starts completely fresh (new generation, 0.0.0.0:0, cleared
 * shadow options) and carries frames through its own endpoint again, while
 * dup3/F_DUPFD_CLOEXEC on the reused number follow the fresh-entry rules. */
static void test_reuse_after_covered_close(void) {
  int sv[2], tv[2], value, on = 1, busy, dupfd;
  struct pxy_socket *fresh;
  struct pxy_fd_entry reused;
  struct sockaddr_in dest, got;
  socklen_t len;
  uint32_t first_gen;
  ssize_t n;
  char buf[16];
  unsigned char frame[UDP_FRAME_HEADER_SIZE + 4];
  size_t frame_len = 0;
  int slots_base = count_covered_slots();
  size_t objects_base = count_objects();
  int number;

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  CHECK(install_covered_endpoint(sv[1]) != NULL);
  number = sv[1];
  first_gen = slot_snapshot(number).generation;
  /* Distinctive shadow state on the old object: a fresh entry at this
   * number must never answer with it. */
  CHECK(setsockopt(number, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) == 0);
  /* The replacement pair is created while the number is still taken, so the
   * kernel cannot hand the number to one of its endpoints. */
  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, tv) == 0);
  CHECK(close(number) == 0);
  CHECK(slot_snapshot(number).state == PXY_SLOT_EMPTY);

  /* A regular file takes the number: file I/O works and the covered hooks
   * delegate to the kernel instead of answering from the dead object. */
  place_regular_file_at(number);
  CHECK(write(number, "file", 4) == 4);
  CHECK(lseek(number, 0, SEEK_SET) == 0);
  n = read(number, buf, sizeof(buf));
  CHECK(n == 4 && memcmp(buf, "file", 4) == 0);
  check_file_is_not_covered(number, -1);
  make_addr(&dest, "192.0.2.77", 4077);
  errno = 0;
  CHECK(sendto(number, "x", 1, 0, (struct sockaddr *)&dest, sizeof(dest)) ==
        -1);
  CHECK(errno == ENOTSOCK);

  /* Closing the file through the hook and double-closing the number behave
   * like a plain file descriptor. */
  CHECK(close(number) == 0);
  errno = 0;
  CHECK(close(number) == -1 && errno == EBADF);

  /* A covered descriptor at the reused number starts fresh: a new
   * generation serving a new object, with no leaked shadow option, bind or
   * peer state from the old one. */
  fresh = install_covered_endpoint(tv[1]);
  CHECK(dup2(tv[1], number) == number);
  reused = slot_snapshot(number);
  CHECK(reused.state == PXY_SLOT_COVERED && reused.obj == fresh);
  CHECK(reused.generation != first_gen);
  len = sizeof(value);
  CHECK(getsockopt(number, SOL_SOCKET, SO_REUSEADDR, &value, &len) == 0);
  CHECK(len == sizeof(value) && value == 0);
  len = sizeof(got);
  CHECK(getsockname(number, (struct sockaddr *)&got, &len) == 0);
  CHECK(len == sizeof(got) && got.sin_family == AF_INET &&
        got.sin_port == 0 && got.sin_addr.s_addr == htonl(INADDR_ANY));
  errno = 0;
  CHECK(getpeername(number, (struct sockaddr *)&got, &len) == -1);
  CHECK(errno == ENOTCONN);
  /* The reused number carries frames again, through its own endpoint, and
   * the old peer never saw anything. */
  CHECK(sendto(number, "new", 3, 0, (struct sockaddr *)&dest, sizeof(dest)) ==
        3);
  CHECK(pxy_udp_build_frame(frame, sizeof(frame),
                            (const struct sockaddr *)&dest, sizeof(dest),
                            "new", 3, &frame_len) == 0);
  n = real_recv(tv[0], buf, sizeof(buf), MSG_DONTWAIT);
  CHECK(n == (ssize_t)frame_len);
  CHECK(memcmp(buf, frame, frame_len) == 0);
  CHECK(connect(number, (struct sockaddr *)&dest, sizeof(dest)) == 0);
  len = sizeof(got);
  CHECK(getpeername(number, (struct sockaddr *)&got, &len) == 0);
  CHECK(memcmp(&got, &dest, sizeof(got)) == 0);

  /* dup3 and F_DUPFD_CLOEXEC entries on the reused number share only the
   * fresh object (12.4). */
  busy = open("/dev/null", O_RDONLY);
  CHECK(busy >= 0);
  CHECK(dup3(tv[1], busy, O_CLOEXEC) == busy);
  CHECK(slot_snapshot(busy).obj == fresh);
  CHECK(fcntl(busy, F_GETFD) & FD_CLOEXEC);
  dupfd = fcntl(number, F_DUPFD_CLOEXEC, 0);
  CHECK(dupfd >= 0);
  CHECK(slot_snapshot(dupfd).obj == fresh);
  CHECK(fcntl(dupfd, F_GETFD) & FD_CLOEXEC);
  CHECK(close(busy) == 0);
  CHECK(close(dupfd) == 0);

  /* Every reference releases and the counters return to baseline. */
  CHECK(close(number) == 0);
  CHECK(close(tv[1]) == 0);
  CHECK(close(tv[0]) == 0);
  CHECK(close(sv[0]) == 0);
  CHECK(count_covered_slots() == slots_base);
  CHECK(count_objects() == objects_base);
}

/* Stage 12.8: a number whose stale slot survived a raw close must be
 * reclassified on first use when the kernel reuses it for a pipe, an AF_UNIX
 * socket or an epoll descriptor: the identity check drops the stale entry
 * and the kernel answer reaches the caller untouched (real types, real
 * names, no emulated UDP identity). */
static void test_reuse_across_types(void) {
  int sv[2], value;
  socklen_t len;
  int slots_base = count_covered_slots();
  size_t objects_base = count_objects();

  for (int kind = 0; kind < 3; kind++) {
    int number, keep, src, peerfd;
    CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
    CHECK(install_covered_endpoint(sv[1]) != NULL);
    number = sv[1];
    keep = dup(number);
    CHECK(keep >= 0);
    /* The replacement descriptor is created while the number is still
     * taken, so the kernel cannot allocate the number for it directly. */
    if (kind == 0) {
      int p[2];
      CHECK(pipe(p) == 0);
      src = p[1];
      peerfd = p[0];
    } else if (kind == 1) {
      int u[2];
      CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, u) == 0);
      src = u[0];
      peerfd = u[1];
    } else {
      src = epoll_create1(0);
      CHECK(src >= 0);
      peerfd = -1;
    }
    /* Raw close behind the shim leaves the slot stale. */
    CHECK(real_close(number) == 0);
    CHECK(slot_snapshot(number).state == PXY_SLOT_COVERED);
    CHECK(real_dup2(src, number) == number);
    CHECK(real_close(src) == 0);

    if (kind == 0) {
      /* Pipe: reads and writes pass through, getsockopt says not-a-socket. */
      char byte;
      CHECK(write(number, "p", 1) == 1);
      CHECK(real_read(peerfd, &byte, 1) == 1 && byte == 'p');
      len = sizeof(value);
      errno = 0;
      CHECK(getsockopt(number, SOL_SOCKET, SO_TYPE, &value, &len) == -1);
      CHECK(errno == ENOTSOCK);
      errno = 0;
      CHECK(recv(number, &byte, 1, MSG_DONTWAIT) == -1);
      CHECK(errno == ENOTSOCK);
      expect_endpoint_empty(sv[0]);
    } else if (kind == 1) {
      /* AF_UNIX socket: the kernel's own identity is reported, not the
       * emulated AF_INET/SOCK_DGRAM answer, and getsockname is the real
       * AF_UNIX name rather than a fabricated IPv4 one. */
      struct sockaddr_un name;
      len = sizeof(value);
      CHECK(getsockopt(number, SOL_SOCKET, SO_TYPE, &value, &len) == 0);
      CHECK(len == sizeof(value) && value == SOCK_STREAM);
      len = sizeof(value);
      CHECK(getsockopt(number, SOL_SOCKET, SO_DOMAIN, &value, &len) == 0);
      CHECK(len == sizeof(value) && value == AF_UNIX);
      len = sizeof(name);
      CHECK(getsockname(number, (struct sockaddr *)&name, &len) == 0);
      CHECK(name.sun_family == AF_UNIX);
      CHECK(send(number, "u", 1, 0) == 1);
      char byte;
      CHECK(real_recv(peerfd, &byte, 1, MSG_DONTWAIT) == 1 && byte == 'u');
      expect_endpoint_empty(sv[0]);
    } else {
      /* Epoll descriptor: kernel epoll operations work on the number and no
       * socket identity is emulated. */
      struct epoll_event event = {.events = EPOLLIN};
      CHECK(epoll_ctl(number, EPOLL_CTL_ADD, sv[0], &event) == 0);
      len = sizeof(value);
      errno = 0;
      CHECK(getsockopt(number, SOL_SOCKET, SO_TYPE, &value, &len) == -1);
      CHECK(errno == ENOTSOCK);
      expect_endpoint_empty(sv[0]);
    }
    /* The first pinned hook use ran the identity check and reclassified the
     * number: the stale slot is gone before the close. */
    CHECK(slot_snapshot(number).state == PXY_SLOT_EMPTY);
    CHECK(close(number) == 0);
    if (peerfd >= 0)
      CHECK(real_close(peerfd) == 0);

    /* The counters balance: the stale slot was reaped, not reused. */
    CHECK(close(keep) == 0);
    CHECK(close(sv[0]) == 0);
    CHECK(count_covered_slots() == slots_base);
    CHECK(count_objects() == objects_base);
  }
}

/* Stage 12.8: closing a covered number while another thread is pinned inside
 * a blocking receive. The kernel close does not wake the in-flight call: it
 * keeps running against the old open file description and completes on the
 * old object even after a regular file has taken the fd number, while the
 * file itself is untouched and every later call at the number sees only the
 * file. */
struct foreign_close_arg {
  int fd;
  ssize_t n;
  int saved_errno;
  char payload[8];
};

static void *foreign_close_recv_worker(void *arg) {
  struct foreign_close_arg *work = arg;
  errno = 0;
  work->n = recv(work->fd, work->payload, sizeof(work->payload), 0);
  work->saved_errno = errno;
  return NULL;
}

static void test_close_foreign_and_reuse(void) {
  struct sockaddr_in peer;
  unsigned char frame[UDP_FRAME_HEADER_SIZE + 8];
  int slots_base = count_covered_slots();
  size_t objects_base = count_objects();
  enum { ROUNDS = 20 };

  alarm(30);
  for (int round = 0; round < ROUNDS; round++) {
    int sv[2], number, keeper, scratch, value;
    struct pxy_socket *obj;
    struct foreign_close_arg work = {.fd = -1, .n = -2};
    struct stat st;
    pthread_t reader;
    size_t frame_len;
    socklen_t len;
    char back[8];

    CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
    obj = install_covered_endpoint(sv[1]);
    number = sv[1];
    make_addr(&peer, "192.0.2.88", 4088);
    connect_test_socket(obj, &peer);
    /* The keeper keeps the old object (and the peer's EOF away) alive for
     * the whole round, so the endpoint-empty checks below are meaningful. */
    keeper = dup(number);
    CHECK(keeper >= 0);

    /* Thread B pins the object inside a blocking recv with nothing queued. */
    work.fd = number;
    CHECK(pthread_create(&reader, NULL, foreign_close_recv_worker, &work) ==
          0);
    struct timespec pause = {0, 100 * 1000 * 1000};
    nanosleep(&pause, NULL);

    /* Thread A closes the number out from under the pinned receive and a
     * regular file takes the fd number. */
    CHECK(close(number) == 0);
    place_regular_file_at(number);
    CHECK(fstat(number, &st) == 0 && S_ISREG(st.st_mode));

    /* The only event that can wake the blocked receive is a frame on the
     * old endpoint, delivered through the surviving peer. */
    frame_len = make_response_frame(frame, &peer, "late", 4, 0, 0);
    send_test_record(sv[0], frame, frame_len);
    CHECK(pthread_join(reader, NULL) == 0);
    /* The in-flight call completed on the old object: the datagram written
     * for the old socket arrived at the pinned old receive, not at the
     * file, and the new file was never read as UDP state. A scheduling
     * miss (the worker entered recv only after the close) is reported as
     * ENOTSOCK by the plain file receive and skips only this assertion. */
    if (work.n >= 0)
      CHECK(work.n == 4 && memcmp(work.payload, "late", 4) == 0);
    else
      CHECK(work.saved_errno == ENOTSOCK || work.saved_errno == EBADF);

    /* The file is untouched by the pinned receive and now answers every
     * call at the number as a file. */
    CHECK(fstat(number, &st) == 0 && S_ISREG(st.st_mode) && st.st_size == 0);
    check_file_is_not_covered(number, sv[0]);
    CHECK(write(number, "held", 4) == 4);
    CHECK(pread(number, back, sizeof(back), 0) == 4 &&
          memcmp(back, "held", 4) == 0);

    /* Double close in combination with reuse: the number behaves like the
     * plain file descriptor it now is. */
    scratch = open("/dev/null", O_RDONLY);
    CHECK(scratch >= 0);
    CHECK(real_dup2(scratch, number) == number);
    CHECK(real_close(scratch) == 0);
    CHECK(close(number) == 0);
    errno = 0;
    CHECK(close(number) == -1 && errno == EBADF);

    drain_endpoint(sv[0]);
    expect_endpoint_empty(sv[0]);
    len = sizeof(value);
    CHECK(getsockopt(keeper, SOL_SOCKET, SO_TYPE, &value, &len) == 0);
    CHECK(len == sizeof(value) && value == SOCK_DGRAM);
    CHECK(close(keeper) == 0);
    CHECK(close(sv[0]) == 0);
    CHECK(count_covered_slots() == slots_base);
    CHECK(count_objects() == objects_base);
  }
  alarm(0);
}

/* Stage 12.8: one thread churns the fd number through raw closes, plain
 * files and fresh covered entries while another hammers send/recv/getsockopt
 * on it. Every result must be a complete answer from whichever object
 * legitimately owned the number at pin time — never a crash, never a mixed
 * identity — and afterwards the number must serve the expected object with
 * balanced counters. */
struct reuse_hammer_arg {
  int number;
  int keeper;
  int devnull;
  int iterations;
};

static void *reuse_hammer_churn(void *arg) {
  const struct reuse_hammer_arg *work = arg;
  for (int i = 0; i < work->iterations; i++) {
    /* Raw close of whatever occupies the number: a covered endpoint here
     * leaves a stale slot behind, a plain file leaves none. */
    CHECK(real_close(work->number) == 0);
    if (i % 3 == 0)
      CHECK(real_dup2(work->devnull, work->number) == work->number);
    /* The number serves the covered object again with a fresh entry. */
    CHECK(dup2(work->keeper, work->number) == work->number);
  }
  return NULL;
}

static void *reuse_hammer_io(void *arg) {
  const struct reuse_hammer_arg *work = arg;
  char buf[8];
  for (int i = 0; i < work->iterations; i++) {
    ssize_t n = send(work->number, "ping", 4, MSG_DONTWAIT);
    if (n < 0)
      CHECK(errno == EBADF || IS_EAGAIN || errno == ENOTSOCK);
    else
      CHECK(n == 4);
    n = recv(work->number, buf, sizeof(buf), MSG_DONTWAIT);
    if (n < 0)
      CHECK(errno == EBADF || IS_EAGAIN || errno == ENOTSOCK);
    socklen_t len = sizeof(int);
    int value = 0;
    int rc = getsockopt(work->number, SOL_SOCKET, SO_TYPE, &value, &len);
    if (rc == 0) {
      /* SOCK_DGRAM is the emulated covered answer. SOCK_SEQPACKET is the
       * raced raw answer of the same object's endpoint: the pin correctly
       * classified the number as momentarily not covered (closed or file),
       * but the kernel fd table changed before the raw syscall ran and the
       * churn thread's dup2 had re-targeted the number at the same object's
       * endpoint. That is the POSIX close/use race on the number itself,
       * which interposition cannot freeze; the pinned object was still the
       * one the call legally targeted. Any other value is a mixed answer. */
      CHECK(value == SOCK_DGRAM || value == SOCK_SEQPACKET);
    } else {
      CHECK(errno == EBADF || errno == ENOTSOCK);
    }
  }
  return NULL;
}

static void test_concurrent_close_send_reuse(void) {
  struct sockaddr_in peer;
  int slots_base = count_covered_slots();
  size_t objects_base = count_objects();
  enum { ROUNDS = 30, IO_ITERATIONS = 800, CHURN_ITERATIONS = 200 };

  alarm(30);
  for (int round = 0; round < ROUNDS; round++) {
    int sv[2], number, keeper, devnull, value, on = 1;
    struct pxy_socket *obj;
    struct reuse_hammer_arg work;
    pthread_t iow, churn;
    socklen_t len = sizeof(value);

    CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
    obj = install_covered_endpoint(sv[1]);
    number = sv[1];
    make_addr(&peer, "192.0.2.89", 4089);
    /* A real connect() through the shim (not the state shortcut below the
     * other tests use) records the automatic bind (2.5) and creates the
     * hidden reservation socket here, before the churn starts. The first
     * send of a never-bound socket allocates that reservation on the io
     * thread; concurrent with the raw fd churn below it would steal the
     * momentarily free number and its close would race the churn's dup2
     * (the POSIX dup2/EBUSY close race, which interposition cannot freeze —
     * same class as the SO_TYPE race tolerated in reuse_hammer_io). */
    CHECK(connect(number, (struct sockaddr *)&peer, sizeof(peer)) == 0);
    CHECK(setsockopt(number, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) == 0);
    keeper = dup(number);
    CHECK(keeper >= 0);
    devnull = open("/dev/null", O_RDONLY);
    CHECK(devnull >= 0);

    work.number = number;
    work.keeper = keeper;
    work.devnull = devnull;
    work.iterations = CHURN_ITERATIONS;
    struct reuse_hammer_arg io_work = work;
    io_work.iterations = IO_ITERATIONS;
    CHECK(pthread_create(&churn, NULL, reuse_hammer_churn, &work) == 0);
    CHECK(pthread_create(&iow, NULL, reuse_hammer_io, &io_work) == 0);
    CHECK(pthread_join(churn, NULL) == 0);
    CHECK(pthread_join(iow, NULL) == 0);

    /* The number ends covered by the expected object: the emulated answer
     * is that object's shadow state (REUSEADDR=1), the refcount is exactly
     * the two live entries, and nothing leaked. */
    CHECK(getsockopt(number, SOL_SOCKET, SO_TYPE, &value, &len) == 0);
    CHECK(len == sizeof(value) && value == SOCK_DGRAM);
    CHECK(getsockopt(number, SOL_SOCKET, SO_REUSEADDR, &value, &len) == 0);
    CHECK(len == sizeof(value) && value == 1);
    pthread_mutex_lock(&table.lock);
    CHECK(obj->refs == 2);
    pthread_mutex_unlock(&table.lock);
    CHECK(close(number) == 0);
    CHECK(close(keeper) == 0);
    CHECK(close(devnull) == 0);
    CHECK(close(sv[0]) == 0);
    CHECK(count_covered_slots() == slots_base);
    CHECK(count_objects() == objects_base);
  }
  alarm(0);
}

/* ---- Stage 12.6: fork() from a multithreaded application ----
 *
 * pthread_atfork handlers (pxy_fork_prepare/pxy_fork_parent/pxy_fork_child,
 * Stage 2.9/3.5) lock the table and every object lock around fork and
 * reinitialize all shim mutexes in the child, so the child never inherits a
 * locked mutex from a thread that held one at the fork instant. Because
 * glibc's atfork handler order is an implementation detail, every
 * intercepted hook enters through pxy_enter(), which compares owner_pid with
 * getpid() and lazily runs the idempotent pxy_after_fork() rebuild before
 * touching any lock: a third-party child handler or a raw fork bypassing
 * pthread_atfork therefore recovers the child state on its first hook, while
 * pxy_fork_child remains the eager fast path. These tests fork while other
 * threads contend the shim locks, run covered-socket calls in the child
 * (which must not deadlock), and verify that the child's table and object
 * copies are independent: state changes in one process are invisible to the
 * other, while the inherited kernel descriptors keep sharing one open file
 * description (a close in the child leaves the parent's endpoint and its
 * association copy alive). alarm() bounds every fork so a deadlock fails the
 * test instead of hanging it. */

static void fail_child(const char *what) {
  fprintf(stderr, "FAIL(child): %s (errno=%d: %s)\n", what, errno,
          strerror(errno));
  _exit(97);
}

#define CHECK_CHILD(cond)                                                     \
  do {                                                                        \
    if (!(cond))                                                              \
      fail_child(#cond);                                                      \
  } while (0)

/* One fork with a single-threaded parent: the child queries and mutates its
 * own copy of the state, closes its own duplicate, and its changes never
 * reach the parent. The parent endpoint still carries frames after the child
 * closed all of its copies, because the kernel open file description lives
 * on while the parent holds its own endpoint references. */
static void test_fork_child_state_and_independence(void) {
  int sv[2], dupfd, value;
  socklen_t len;
  struct sockaddr_in parent_peer, child_peer, got;
  struct pxy_socket *obj;
  int slots_base = count_covered_slots();
  size_t objects_base = count_objects();

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  obj = install_covered_endpoint(sv[1]);
  make_addr(&parent_peer, "192.0.2.5", 5001);
  make_addr(&child_peer, "198.51.100.5", 6001);
  CHECK(connect(sv[1], (struct sockaddr *)&parent_peer,
                sizeof(parent_peer)) == 0);
  dupfd = dup(sv[1]);
  CHECK(dupfd >= 0);
  pthread_mutex_lock(&table.lock);
  CHECK(obj->refs == 2);
  pthread_mutex_unlock(&table.lock);

  alarm(60);
  pid_t pid = fork();
  CHECK(pid >= 0);
  if (pid == 0) {
    alarm(30); /* a deadlocked child fails instead of hanging the suite */
    /* Covered calls run on the reinitialized locks immediately. */
    len = sizeof(value);
    CHECK_CHILD(getsockopt(sv[1], SOL_SOCKET, SO_TYPE, &value, &len) == 0);
    len = sizeof(value);
    CHECK_CHILD(getsockopt(sv[1], SOL_SOCKET, SO_DOMAIN, &value, &len) == 0);
    CHECK_CHILD(value == AF_INET);
    len = sizeof(got);
    CHECK_CHILD(getsockname(sv[1], (struct sockaddr *)&got, &len) == 0);
    CHECK_CHILD(got.sin_family == AF_INET);
    CHECK_CHILD(count_covered_slots() == 2);
    CHECK_CHILD(count_objects() == 1);
    /* A child-side connect commits only in the child's object copy. */
    CHECK_CHILD(connect(sv[1], (struct sockaddr *)&child_peer,
                        sizeof(child_peer)) == 0);
    len = sizeof(got);
    CHECK_CHILD(getpeername(sv[1], (struct sockaddr *)&got, &len) == 0);
    CHECK_CHILD(memcmp(&got, &child_peer, sizeof(got)) == 0);
    /* Closing its own duplicate removes only the child's slot; the
     * inherited original keeps answering from the child's state. */
    CHECK_CHILD(close(dupfd) == 0);
    errno = 0;
    len = sizeof(value);
    CHECK_CHILD(getsockopt(dupfd, SOL_SOCKET, SO_TYPE, &value, &len) == -1);
    CHECK_CHILD(errno == EBADF);
    len = sizeof(value);
    CHECK_CHILD(getsockopt(sv[1], SOL_SOCKET, SO_TYPE, &value, &len) == 0);
    /* New covered sockets need the child's own broker connection: rpc()
     * opens a fresh control connection per call, so without PXY_SOCKET the
     * request fails closed (ECONNREFUSED) instead of deadlocking or
     * falling back to direct networking. */
    CHECK_CHILD(unsetenv("PXY_SOCKET") == 0);
    errno = 0;
    CHECK_CHILD(socket(AF_INET, SOCK_DGRAM, 0) == -1 &&
                errno == ECONNREFUSED);
    _exit(42);
  }
  int status;
  CHECK(waitpid(pid, &status, 0) == pid);
  CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 42);
  alarm(0);

  /* The child's connect and close are invisible to the parent's copy. */
  len = sizeof(got);
  CHECK(getpeername(sv[1], (struct sockaddr *)&got, &len) == 0);
  CHECK(memcmp(&got, &parent_peer, sizeof(got)) == 0);
  len = sizeof(value);
  CHECK(getsockopt(dupfd, SOL_SOCKET, SO_TYPE, &value, &len) == 0);
  CHECK(value == SOCK_DGRAM);
  pthread_mutex_lock(&table.lock);
  CHECK(obj->refs == 2); /* child refcount changes are COW-private */
  pthread_mutex_unlock(&table.lock);

  /* The inherited kernel descriptors still share one open file description:
   * after the child closed its copies, the parent endpoint still delivers
   * whole frames (the broker association analogously lives while the parent
   * holds endpoint references). */
  unsigned char frame[UDP_FRAME_HEADER_SIZE + 4];
  unsigned char gotbuf[UDP_FRAME_HEADER_SIZE + 4];
  size_t frame_len = 0;
  const unsigned char payload[4] = {'p', 'o', 's', 't'};
  CHECK(pxy_udp_build_frame(frame, sizeof(frame),
                            (const struct sockaddr *)&parent_peer,
                            sizeof(parent_peer), payload, sizeof(payload),
                            &frame_len) == 0);
  CHECK(send(sv[1], payload, sizeof(payload), MSG_DONTWAIT) == 4);
  ssize_t n = real_recv(sv[0], gotbuf, sizeof(gotbuf), MSG_DONTWAIT);
  CHECK(n == (ssize_t)frame_len);
  CHECK(memcmp(gotbuf, frame, frame_len) == 0);

  CHECK(close(dupfd) == 0);
  CHECK(close(sv[1]) == 0);
  CHECK(close(sv[0]) == 0);
  CHECK(count_covered_slots() == slots_base);
  CHECK(count_objects() == objects_base);
}

/* A transient parent pin (refs incremented by an in-flight hook) must not be
 * copied into the child's refcount: the child recomputes counts from its
 * inherited fd slots, frees objects with no inherited descriptor, and releases
 * their hidden reservation fds. Closing all inherited covered fds then
 * returns the child's counters to baseline instead of leaking the object and
 * reservation. The parent's pinned counts stay COW-private until it unpins. */
static void test_fork_recomputes_pinned_refs(void) {
  int sv_pin[2], sv_live[2], res_pin, res_live;
  struct sockaddr_in sin;
  struct pxy_socket *obj_pin, *obj_live;
  struct pxy_fd_ref ref_pin, ref_live;
  int slots_base = count_covered_slots();
  size_t objects_base = count_objects();

  /* Object 1 is kept alive only by a parent pin after its slot is closed;
   * it sorts before object 2 in the registry, so reclaiming it in the child
   * must compact the surviving object without corrupting iteration. */
  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv_pin) == 0);
  obj_pin = install_covered_endpoint(sv_pin[1]);
  make_addr(&sin, "127.0.0.1", 0);
  CHECK(bind(sv_pin[1], (struct sockaddr *)&sin, sizeof(sin)) == 0);
  res_pin = obj_pin->reservation_fd;
  CHECK(res_pin >= 0);
  CHECK(pxy_table_pin(sv_pin[1], &ref_pin) == 1 && ref_pin.obj == obj_pin);
  CHECK(close(sv_pin[1]) == 0);
  pthread_mutex_lock(&table.lock);
  CHECK(obj_pin->refs == 1);
  pthread_mutex_unlock(&table.lock);

  /* Object 2 has a live inherited slot plus a parent pin: the child's refs
   * must drop to the one inherited descriptor. */
  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv_live) == 0);
  obj_live = install_covered_endpoint(sv_live[1]);
  make_addr(&sin, "127.0.0.1", 0);
  CHECK(bind(sv_live[1], (struct sockaddr *)&sin, sizeof(sin)) == 0);
  res_live = obj_live->reservation_fd;
  CHECK(res_live >= 0);
  CHECK(pxy_table_pin(sv_live[1], &ref_live) == 1 && ref_live.obj == obj_live);
  pthread_mutex_lock(&table.lock);
  CHECK(obj_live->refs == 2);
  pthread_mutex_unlock(&table.lock);
  CHECK(count_covered_slots() == slots_base + 1);
  CHECK(count_objects() == objects_base + 2);

  alarm(60);
  pid_t pid = fork();
  CHECK(pid >= 0);
  if (pid == 0) {
    alarm(30);
    /* Only the live object survives, with refs equal to its one slot. */
    CHECK_CHILD(count_covered_slots() == slots_base + 1);
    CHECK_CHILD(count_objects() == objects_base + 1);
    pthread_mutex_lock(&table.lock);
    CHECK_CHILD(obj_live->refs == 1);
    pthread_mutex_unlock(&table.lock);
    /* The pin-only object's inherited reservation fd was closed by its free. */
    errno = 0;
    CHECK_CHILD(real_fcntl(res_pin, F_GETFD) == -1 && errno == EBADF);
    /* The live object still owns its inherited reservation fd. */
    CHECK_CHILD(real_fcntl(res_live, F_GETFD) >= 0);
    /* Closing the last child slot frees the object and its reservation. */
    CHECK_CHILD(close(sv_live[1]) == 0);
    CHECK_CHILD(count_covered_slots() == slots_base);
    CHECK_CHILD(count_objects() == objects_base);
    errno = 0;
    CHECK_CHILD(real_fcntl(res_live, F_GETFD) == -1 && errno == EBADF);
    _exit(42);
  }
  int status;
  CHECK(waitpid(pid, &status, 0) == pid);
  CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 42);
  alarm(0);

  /* Parent pin references, slots, objects and reservation fds are unchanged. */
  CHECK(count_covered_slots() == slots_base + 1);
  CHECK(count_objects() == objects_base + 2);
  pthread_mutex_lock(&table.lock);
  CHECK(obj_pin->refs == 1 && obj_live->refs == 2);
  pthread_mutex_unlock(&table.lock);
  CHECK(real_fcntl(res_pin, F_GETFD) >= 0);
  CHECK(real_fcntl(res_live, F_GETFD) >= 0);

  /* Unpinning and closing in the parent releases both objects normally. */
  pxy_fd_ref_unpin(&ref_pin);
  CHECK(count_covered_slots() == slots_base + 1);
  CHECK(count_objects() == objects_base + 1);
  errno = 0;
  CHECK(real_fcntl(res_pin, F_GETFD) == -1 && errno == EBADF);
  pxy_fd_ref_unpin(&ref_live);
  pthread_mutex_lock(&table.lock);
  CHECK(obj_live->refs == 1);
  pthread_mutex_unlock(&table.lock);
  CHECK(close(sv_live[1]) == 0);
  CHECK(count_covered_slots() == slots_base);
  CHECK(count_objects() == objects_base);
  errno = 0;
  CHECK(real_fcntl(res_live, F_GETFD) == -1 && errno == EBADF);
  CHECK(close(sv_pin[0]) == 0);
  CHECK(close(sv_live[0]) == 0);
}

/* Lock contention while fork() runs: two parent threads keep table.lock and
 * the object locks busy at the fork instant. The atfork prepare handler must
 * serialize with them, the parent handler must release everything, and the
 * child must reinitialize every mutex so covered calls work immediately. A
 * missing or broken handler would leave the child deadlocked on an inherited
 * locked mutex and the alarm would kill it. */
static atomic_int fork_lock_stop;

static void *fork_table_lock_worker(void *arg) {
  (void)arg;
  while (!atomic_load_explicit(&fork_lock_stop, memory_order_relaxed)) {
    pthread_mutex_lock(&table.lock);
    pthread_mutex_unlock(&table.lock);
  }
  return NULL;
}

static void *fork_io_worker(void *arg) {
  const int *fd = arg;
  while (!atomic_load_explicit(&fork_lock_stop, memory_order_relaxed)) {
    int value;
    socklen_t len = sizeof(value);
    CHECK(getsockopt(*fd, SOL_SOCKET, SO_TYPE, &value, &len) == 0);
    CHECK(value == SOCK_DGRAM);
  }
  return NULL;
}

static void fork_child_contended_work(int fd, int dupfd,
                                      const struct sockaddr_in *child_peer) {
  alarm(30);
  int value;
  socklen_t len = sizeof(value);
  CHECK_CHILD(count_covered_slots() == 2);
  CHECK_CHILD(getsockopt(fd, SOL_SOCKET, SO_TYPE, &value, &len) == 0);
  CHECK_CHILD(value == SOCK_DGRAM);
  CHECK_CHILD(connect(fd, (const struct sockaddr *)child_peer,
                      sizeof(*child_peer)) == 0);
  CHECK_CHILD(close(dupfd) == 0);
  errno = 0;
  len = sizeof(value);
  CHECK_CHILD(getsockopt(dupfd, SOL_SOCKET, SO_TYPE, &value, &len) == -1);
  CHECK_CHILD(errno == EBADF);
  _exit(42);
}

static void test_fork_multithreaded_no_deadlock(void) {
  enum { ROUNDS = 40 };
  int slots_base = count_covered_slots();
  size_t objects_base = count_objects();

  for (int round = 0; round < ROUNDS; round++) {
    int sv[2], dupfd;
    struct sockaddr_in parent_peer, child_peer, got;
    struct pxy_socket *obj;
    socklen_t len;

    CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
    obj = install_covered_endpoint(sv[1]);
    make_addr(&parent_peer, "192.0.2.6", (uint16_t)(7000 + round));
    make_addr(&child_peer, "198.51.100.6", (uint16_t)(8000 + round));
    CHECK(connect(sv[1], (struct sockaddr *)&parent_peer,
                  sizeof(parent_peer)) == 0);
    dupfd = dup(sv[1]);
    CHECK(dupfd >= 0);

    atomic_store_explicit(&fork_lock_stop, 0, memory_order_relaxed);
    pthread_t locker, ioer;
    CHECK(pthread_create(&locker, NULL, fork_table_lock_worker, NULL) == 0);
    CHECK(pthread_create(&ioer, NULL, fork_io_worker, &sv[1]) == 0);
    usleep(200); /* let the workers enter the contended calls */

    alarm(60);
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
      fork_child_contended_work(sv[1], dupfd, &child_peer);
      _exit(43); /* unreachable */
    }
    int status;
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 42);
    alarm(0);

    atomic_store_explicit(&fork_lock_stop, 1, memory_order_relaxed);
    CHECK(pthread_join(locker, NULL) == 0);
    CHECK(pthread_join(ioer, NULL) == 0);

    /* The parent's copy is intact after the contended fork and the child's
     * connect/close: its committed peer still answers and both slots are
     * alive on the parent's own object copy. */
    len = sizeof(got);
    CHECK(getpeername(sv[1], (struct sockaddr *)&got, &len) == 0);
    CHECK(memcmp(&got, &parent_peer, sizeof(got)) == 0);
    len = sizeof(int);
    int value;
    CHECK(getsockopt(dupfd, SOL_SOCKET, SO_TYPE, &value, &len) == 0);
    CHECK(value == SOCK_DGRAM);
    pthread_mutex_lock(&table.lock);
    CHECK(obj->refs == 2);
    pthread_mutex_unlock(&table.lock);

    CHECK(close(dupfd) == 0);
    CHECK(close(sv[1]) == 0);
    CHECK(close(sv[0]) == 0);
    CHECK(count_covered_slots() == slots_base);
    CHECK(count_objects() == objects_base);
  }
}

/* fork() racing an in-flight covered close: close() holds table.lock across
 * real_close() and slot removal, so the atfork prepare handler must wait on
 * table.lock for that close to finish and the child never inherits a slot
 * whose kernel descriptor is still being closed. The close is paused inside
 * the kernel close via a gated real_close while fork() runs; the delayed
 * releaser lets fork() enter prepare with the close provably active (bounded
 * by alarm). */
static int (*test_gated_libc_close)(int);
static atomic_int test_gated_close_entered;
static atomic_int test_gated_close_release;
static atomic_int test_gated_close_active;

static int test_gated_close(int fd) {
  if (atomic_load(&test_gated_close_active)) {
    struct timespec pause = {0, 1000000L};
    atomic_store(&test_gated_close_entered, 1);
    while (!atomic_load(&test_gated_close_release)) {
      if (nanosleep(&pause, &pause) != 0 && errno != EINTR)
        break;
    }
  }
  return test_gated_libc_close(fd);
}

struct gated_close_arg {
  int fd;
  int result;
};

static void *gated_close_worker(void *arg) {
  struct gated_close_arg *work = arg;
  work->result = close(work->fd);
  return NULL;
}

static void *gated_close_releaser(void *arg) {
  (void)arg;
  struct timespec delay = {0, 150000000L};
  while (nanosleep(&delay, &delay) != 0 && errno == EINTR)
    ;
  atomic_store(&test_gated_close_release, 1);
  return NULL;
}

static void test_fork_race_in_flight_close(void) {
  int sv[2], dupfd, reservation;
  struct sockaddr_in local;
  struct pxy_socket *obj;
  struct gated_close_arg work = {-1, -1};
  pthread_t closer, releaser;
  int status;
  struct stat st;
  int slots_base = count_covered_slots();
  size_t objects_base = count_objects();

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  obj = install_covered_endpoint(sv[1]);
  /* Give the shared object a hidden reservation fd so the child's inherited
   * close must release both the object and its reservation socket. */
  make_addr(&local, "127.0.0.1", 0);
  CHECK(bind(sv[1], (struct sockaddr *)&local, sizeof(local)) == 0);
  reservation = obj->reservation_fd;
  CHECK(reservation >= 0);
  dupfd = dup(sv[1]);
  CHECK(dupfd >= 0);
  CHECK(count_covered_slots() == slots_base + 2);

  test_gated_libc_close = real_close;
  atomic_store(&test_gated_close_entered, 0);
  atomic_store(&test_gated_close_release, 0);
  atomic_store(&test_gated_close_active, 1);
  real_close = test_gated_close;

  work.fd = dupfd;
  CHECK(pthread_create(&closer, NULL, gated_close_worker, &work) == 0);
  struct timespec pause = {0, 1000000L};
  while (!atomic_load(&test_gated_close_entered))
    if (nanosleep(&pause, &pause) != 0 && errno != EINTR)
      break;

  /* close() owns table.lock while paused inside real_close(); fork()'s
   * prepare handler will block on this lock until the close finishes. */
  CHECK(pthread_mutex_trylock(&table.lock) == EBUSY);

  CHECK(pthread_create(&releaser, NULL, gated_close_releaser, NULL) == 0);
  alarm(60);
  pid_t pid = fork();
  CHECK(pid >= 0);
  if (pid == 0) {
    alarm(30);
    /* In the child the releaser thread does not exist: unblock the gated
     * wrapper before any covered close goes through it. */
    atomic_store(&test_gated_close_release, 1);
    atomic_store(&test_gated_close_active, 0);
    /* fork() waited on table.lock for the in-flight close, so the slot is
     * EMPTY and the kernel descriptor is already closed, never inherited
     * mid-close. */
    CHECK_CHILD(count_covered_slots() == 1);
    CHECK_CHILD(count_objects() == 1);
    CHECK_CHILD(slot_snapshot(dupfd).state == PXY_SLOT_EMPTY);
    errno = 0;
    CHECK_CHILD(fstat(dupfd, &st) == -1 && errno == EBADF);
    /* The inherited covered fd closes normally with no reservation or
     * slot/object state leaked. */
    CHECK_CHILD(fstat(reservation, &st) == 0);
    CHECK_CHILD(close(sv[1]) == 0);
    CHECK_CHILD(slot_snapshot(sv[1]).state == PXY_SLOT_EMPTY);
    CHECK_CHILD(count_covered_slots() == 0);
    CHECK_CHILD(count_objects() == 0);
    errno = 0;
    CHECK_CHILD(fstat(reservation, &st) == -1 && errno == EBADF);
    CHECK_CHILD(real_close(sv[0]) == 0);
    _exit(42);
  }
  CHECK(waitpid(pid, &status, 0) == pid);
  CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 42);
  alarm(0);

  CHECK(pthread_join(closer, NULL) == 0);
  CHECK(pthread_join(releaser, NULL) == 0);
  CHECK(work.result == 0);
  real_close = test_gated_libc_close;
  atomic_store(&test_gated_close_active, 0);

  /* Parent copy: the in-flight close completed on dupfd only; the inherited
   * original still holds the object and reservation until closed normally. */
  CHECK(slot_snapshot(dupfd).state == PXY_SLOT_EMPTY);
  CHECK(count_covered_slots() == slots_base + 1);
  CHECK(count_objects() == objects_base + 1);
  CHECK(close(sv[1]) == 0);
  CHECK(slot_snapshot(sv[1]).state == PXY_SLOT_EMPTY);
  errno = 0;
  CHECK(fstat(reservation, &st) == -1 && errno == EBADF);
  CHECK(count_covered_slots() == slots_base);
  CHECK(count_objects() == objects_base);
  CHECK(real_close(sv[0]) == 0);
}


/* Register a third-party atfork child handler before initialize() registers
 * pxy's handlers (main() does this before its initialize() call). glibc runs
 * child handlers in registration order, so this handler runs before
 * pxy_fork_child while pxy_fork_prepare still holds table.lock from the
 * parent: its intercepted write() would deadlock the old code. The active
 * flag keeps the handler inert for every other fork in the suite. */
static atomic_int fork_order_handler_active;
static atomic_int fork_order_handler_ran;
static int fork_order_pipe[2] = {-1, -1};

static void fork_order_third_party_child(void) {
  if (!atomic_load_explicit(&fork_order_handler_active, memory_order_relaxed))
    return;
  char token = 'X';
  ssize_t n = write(fork_order_pipe[1], &token, 1);
  if (n == 1)
    atomic_store_explicit(&fork_order_handler_ran, 1, memory_order_relaxed);
}

static void test_fork_atfork_child_hook_order(void) {
  int sv[2], value, status;
  socklen_t len;
  char token = 0;
  struct pxy_socket *obj;
  int slots_base = count_covered_slots();
  size_t objects_base = count_objects();

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  obj = install_covered_endpoint(sv[1]);
  CHECK(pipe(fork_order_pipe) == 0);
  atomic_store_explicit(&fork_order_handler_active, 1, memory_order_relaxed);
  atomic_store_explicit(&fork_order_handler_ran, 0, memory_order_relaxed);

  alarm(60);
  pid_t pid = fork();
  CHECK(pid >= 0);
  if (pid == 0) {
    alarm(30);
    /* The handler ran before pxy_fork_child and its write() succeeded
     * through the lazy pxy_enter() recovery path. */
    CHECK_CHILD(atomic_load_explicit(&fork_order_handler_ran,
                                     memory_order_relaxed) == 1);
    CHECK_CHILD(atomic_load_explicit(&owner_pid, memory_order_acquire) ==
                getpid());
    len = sizeof(value);
    CHECK_CHILD(getsockopt(sv[1], SOL_SOCKET, SO_TYPE, &value, &len) == 0);
    CHECK_CHILD(value == SOCK_DGRAM);
    CHECK_CHILD(close(sv[1]) == 0);
    _exit(42);
  }
  CHECK(waitpid(pid, &status, 0) == pid);
  CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 42);
  alarm(0);
  atomic_store_explicit(&fork_order_handler_active, 0, memory_order_relaxed);

  ssize_t n = real_read(fork_order_pipe[0], &token, 1);
  CHECK(n == 1 && token == 'X');
  CHECK(real_close(fork_order_pipe[0]) == 0);
  CHECK(real_close(fork_order_pipe[1]) == 0);
  fork_order_pipe[0] = fork_order_pipe[1] = -1;

  /* Parent copy is intact and still owned by the parent. */
  CHECK(atomic_load_explicit(&owner_pid, memory_order_acquire) == getpid());
  len = sizeof(value);
  CHECK(getsockopt(sv[1], SOL_SOCKET, SO_TYPE, &value, &len) == 0);
  CHECK(value == SOCK_DGRAM);
  pthread_mutex_lock(&table.lock);
  CHECK(obj->refs == 1);
  pthread_mutex_unlock(&table.lock);
  CHECK(close(sv[1]) == 0);
  CHECK(real_close(sv[0]) == 0);
  CHECK(count_covered_slots() == slots_base);
  CHECK(count_objects() == objects_base);
}

/* Lazy recovery without pxy's atfork child handler: syscall(SYS_fork)
 * bypasses pthread_atfork entirely, so prepare/parent/child never run. The
 * parent deliberately holds table.lock and object locks across the fork,
 * while objects carry transient pins from an in-flight hook. The child's
 * first intercepted call must reinitialize the mutexes, recount refs from
 * inherited slots, free pin-only objects (and their reservation fds), reset
 * the recursion depth, and update owner_pid. Repeated recovery and subsequent
 * hooks must be idempotent. */
static void test_fork_lazy_recovery_raw_syscall(void) {
  int sv_pin[2], sv_live[2], dupfd, res_pin, res_live, status;
  struct sockaddr_in sin;
  struct pxy_socket *obj_pin, *obj_live;
  struct pxy_fd_ref ref_pin, ref_live;
  int slots_base = count_covered_slots();
  size_t objects_base = count_objects();

  /* Object 1 is kept alive only by a parent pin after its slot was closed. */
  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv_pin) == 0);
  obj_pin = install_covered_endpoint(sv_pin[1]);
  make_addr(&sin, "127.0.0.1", 0);
  CHECK(bind(sv_pin[1], (struct sockaddr *)&sin, sizeof(sin)) == 0);
  res_pin = obj_pin->reservation_fd;
  CHECK(res_pin >= 0);
  CHECK(pxy_table_pin(sv_pin[1], &ref_pin) == 1 && ref_pin.obj == obj_pin);
  CHECK(close(sv_pin[1]) == 0);
  pthread_mutex_lock(&table.lock);
  CHECK(obj_pin->refs == 1);
  pthread_mutex_unlock(&table.lock);

  /* Object 2 has two inherited slots plus a parent pin. */
  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv_live) == 0);
  obj_live = install_covered_endpoint(sv_live[1]);
  make_addr(&sin, "127.0.0.1", 0);
  CHECK(bind(sv_live[1], (struct sockaddr *)&sin, sizeof(sin)) == 0);
  res_live = obj_live->reservation_fd;
  CHECK(res_live >= 0);
  dupfd = dup(sv_live[1]);
  CHECK(dupfd >= 0);
  CHECK(pxy_table_pin(sv_live[1], &ref_live) == 1 &&
        ref_live.obj == obj_live);
  pthread_mutex_lock(&table.lock);
  CHECK(obj_live->refs == 3);
  pthread_mutex_unlock(&table.lock);
  CHECK(count_covered_slots() == slots_base + 2);
  CHECK(count_objects() == objects_base + 2);

  /* Hold the shim locks in the parent across the raw fork so the child
   * inherits them locked; only lazy recovery can unlock its copy. */
  pthread_mutex_lock(&table.lock);
  pthread_mutex_lock(&obj_live->lock);
  pthread_mutex_lock(&obj_pin->lock);
  alarm(60);
  pid_t pid = (pid_t)syscall(SYS_fork);
  if (pid == 0) {
    int value;
    socklen_t len = sizeof(value);
    /* First action in the child: an intercepted hook. */
    CHECK_CHILD(getsockopt(sv_live[1], SOL_SOCKET, SO_TYPE, &value, &len) ==
                0);
    CHECK_CHILD(value == SOCK_DGRAM);
    CHECK_CHILD(atomic_load_explicit(&owner_pid, memory_order_acquire) ==
                getpid());
    /* All inherited mutexes were reinitialized. */
    pthread_mutex_lock(&table.lock);
    pthread_mutex_unlock(&table.lock);
    pthread_mutex_lock(&obj_live->lock);
    pthread_mutex_unlock(&obj_live->lock);
    /* refs count only the two inherited slots (parent pin dropped), and
     * the pin-only object was freed with its reservation fd. */
    pthread_mutex_lock(&table.lock);
    CHECK_CHILD(table.fds[dupfd].state == PXY_SLOT_COVERED);
    CHECK_CHILD(obj_live->refs == 2);
    pthread_mutex_unlock(&table.lock);
    CHECK_CHILD(count_covered_slots() == slots_base + 2);
    CHECK_CHILD(count_objects() == objects_base + 1);
    errno = 0;
    CHECK_CHILD(real_fcntl(res_pin, F_GETFD) == -1 && errno == EBADF);
    CHECK_CHILD(real_fcntl(res_live, F_GETFD) >= 0);
    /* Repeated pxy_after_fork() is a no-op: errno, owner_pid, slots and
     * refs are untouched (no double free or recount). */
    errno = EAGAIN;
    pxy_after_fork();
    CHECK_CHILD(errno == EAGAIN);
    pxy_after_fork();
    CHECK_CHILD(errno == EAGAIN);
    CHECK_CHILD(atomic_load_explicit(&owner_pid, memory_order_acquire) ==
                getpid());
    CHECK_CHILD(count_covered_slots() == slots_base + 2);
    CHECK_CHILD(count_objects() == objects_base + 1);
    pthread_mutex_lock(&table.lock);
    CHECK_CHILD(obj_live->refs == 2);
    pthread_mutex_unlock(&table.lock);
    /* Several consecutive hooks still work and release the object once. */
    len = sizeof(value);
    CHECK_CHILD(getsockopt(dupfd, SOL_SOCKET, SO_TYPE, &value, &len) == 0);
    CHECK_CHILD(close(dupfd) == 0);
    CHECK_CHILD(close(sv_live[1]) == 0);
    CHECK_CHILD(count_covered_slots() == slots_base);
    CHECK_CHILD(count_objects() == objects_base);
    errno = 0;
    CHECK_CHILD(real_fcntl(res_live, F_GETFD) == -1 && errno == EBADF);
    _exit(42);
  }
  CHECK(pid > 0);
  /* Parent's copy was never touched: release the locks it still holds. */
  pthread_mutex_unlock(&obj_pin->lock);
  pthread_mutex_unlock(&obj_live->lock);
  pthread_mutex_unlock(&table.lock);
  CHECK(waitpid(pid, &status, 0) == pid);
  CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 42);
  alarm(0);

  CHECK(atomic_load_explicit(&owner_pid, memory_order_acquire) == getpid());
  pthread_mutex_lock(&table.lock);
  CHECK(table.fds[dupfd].state == PXY_SLOT_COVERED);
  CHECK(table.fds[dupfd].obj == obj_live);
  CHECK(obj_live->refs == 3);
  CHECK(obj_pin->refs == 1);
  pthread_mutex_unlock(&table.lock);

  pxy_fd_ref_unpin(&ref_live);
  CHECK(obj_live->refs == 2);
  CHECK(close(dupfd) == 0);
  CHECK(close(sv_live[1]) == 0);
  CHECK(count_objects() == objects_base + 1);
  errno = 0;
  CHECK(real_fcntl(res_live, F_GETFD) == -1 && errno == EBADF);
  pxy_fd_ref_unpin(&ref_pin);
  CHECK(count_objects() == objects_base);
  errno = 0;
  CHECK(real_fcntl(res_pin, F_GETFD) == -1 && errno == EBADF);
  CHECK(real_close(sv_live[0]) == 0);
  CHECK(real_close(sv_pin[0]) == 0);
  CHECK(count_covered_slots() == slots_base);
}

/* Prepare has already locked table.lock and every object lock for a foreign
 * child handler (or raw fork) that enters a hook before pxy_fork_child runs.
 * The child's intercepted hook must lazily recover the locks, while the
 * parent still releases its copy through pxy_fork_parent(). */
static void test_fork_prepare_without_child_handler(void) {
  int sv[2], value, status;
  socklen_t len;
  struct sockaddr_in peer, got;
  struct pxy_socket *obj;
  int slots_base = count_covered_slots();
  size_t objects_base = count_objects();

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  obj = install_covered_endpoint(sv[1]);
  make_addr(&peer, "192.0.2.80", 8800);
  CHECK(connect(sv[1], (struct sockaddr *)&peer, sizeof(peer)) == 0);

  alarm(60);
  pxy_fork_prepare();
  pid_t pid = (pid_t)syscall(SYS_fork);
  if (pid == 0) {
    /* No pthread_atfork child handler ran: locks are still held from the
     * parent's prepare until this first hook lazily rebuilds them. */
    CHECK_CHILD(atomic_load_explicit(&owner_pid, memory_order_acquire) !=
                getpid());
    len = sizeof(value);
    CHECK_CHILD(getsockopt(sv[1], SOL_SOCKET, SO_TYPE, &value, &len) == 0);
    CHECK_CHILD(value == SOCK_DGRAM);
    CHECK_CHILD(atomic_load_explicit(&owner_pid, memory_order_acquire) ==
                getpid());
    CHECK_CHILD(obj->shared_filter == 1 && obj->kernel_filter == 0);
    len = sizeof(got);
    CHECK_CHILD(getpeername(sv[1], (struct sockaddr *)&got, &len) == 0);
    CHECK_CHILD(memcmp(&got, &peer, sizeof(got)) == 0);
    pxy_after_fork();
    CHECK_CHILD(close(sv[1]) == 0);
    CHECK_CHILD(count_objects() == objects_base);
    _exit(42);
  }
  CHECK(pid > 0);
  pxy_fork_parent();
  CHECK(waitpid(pid, &status, 0) == pid);
  CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 42);
  alarm(0);

  CHECK(obj->shared_filter == 1 && obj->kernel_filter == 0);
  len = sizeof(got);
  CHECK(getpeername(sv[1], (struct sockaddr *)&got, &len) == 0);
  CHECK(memcmp(&got, &peer, sizeof(got)) == 0);
  CHECK(close(sv[1]) == 0);
  CHECK(real_close(sv[0]) == 0);
  CHECK(count_covered_slots() == slots_base);
  CHECK(count_objects() == objects_base);
}

/* ---- Stage 12.7: exec() with and without FD_CLOEXEC ----
 *
 * execve discards all shim state: the new program image re-runs the shim
 * constructor from scratch with an empty table (2.9). Only descriptors
 * without FD_CLOEXEC survive exec, and they survive as bare kernel fds
 * without their shim state: the fresh shim must not treat them as covered
 * sockets. The child image here is this same binary re-executed through
 * /proc/self/exe with a mode argument, so the exec'd main() runs a fresh
 * constructor (initialize()) exactly like a fresh LD_PRELOAD load. The
 * documented limitation (2.9/16.6): the inherited covered fd is the Unix
 * SOCK_SEQPACKET endpoint of the old association — identity queries report
 * AF_UNIX/SOCK_SEQPACKET (no emulated IPv4 UDP answers), reads return raw
 * header-bearing IPC frames, and UDP-style calls act on the Unix endpoint
 * (fail closed or pass through verbatim, no crash, no fake success, no
 * silent translation). alarm() bounds every exec chain like the fork tests. */

/* Child image of test_exec_keeps_uncovered_fd: the inherited fd must NOT be
 * resurrected as a covered socket (negative test for Stage 12.7/16.6). */
static void exec_child_uncovered(int fd) {
  alarm(30);
  /* The descriptor survived exec as a plain kernel fd. */
  CHECK_CHILD(fcntl(fd, F_GETFD) >= 0);
  /* All shim state was discarded: the fresh image's table is empty even
   * though the parent had a covered slot and a connected peer for this fd. */
  CHECK_CHILD(count_covered_slots() == 0);
  CHECK_CHILD(count_objects() == 0);
  /* Identity queries go to libc and see the Unix endpoint, never the
   * emulated IPv4 UDP socket (SOCK_DGRAM/AF_INET/IPPROTO_UDP). */
  int value;
  socklen_t len = sizeof(value);
  CHECK_CHILD(getsockopt(fd, SOL_SOCKET, SO_TYPE, &value, &len) == 0);
  CHECK_CHILD(value == SOCK_SEQPACKET);
  len = sizeof(value);
  errno = 0;
  if (getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &value, &len) == 0)
    CHECK_CHILD(value == AF_UNIX);
  else
    CHECK_CHILD(errno == ENOPROTOOPT);
  len = sizeof(value);
  CHECK_CHILD(getsockopt(fd, SOL_SOCKET, SO_PROTOCOL, &value, &len) == 0);
  CHECK_CHILD(value != IPPROTO_UDP);
  struct sockaddr_storage ss;
  len = sizeof(ss);
  CHECK_CHILD(getsockname(fd, (struct sockaddr *)&ss, &len) == 0);
  CHECK_CHILD(ss.ss_family == AF_UNIX);
  len = sizeof(ss);
  CHECK_CHILD(getpeername(fd, (struct sockaddr *)&ss, &len) == 0);
  CHECK_CHILD(ss.ss_family == AF_UNIX);
  /* A UDP-style connect fails closed on the AF_UNIX endpoint (observed
   * EINVAL) without an RPC or any state change. */
  struct sockaddr_in sin;
  make_addr(&sin, "192.0.2.10", 1234);
  errno = 0;
  CHECK_CHILD(connect(fd, (struct sockaddr *)&sin, sizeof(sin)) == -1);
  /* Raw read: the frame queued by the broker side before the exec arrives
   * verbatim including the 8-byte IPC header ("header-bearing raw read"). */
  unsigned char frame[UDP_FRAME_HEADER_SIZE + 4];
  size_t frame_len = 0;
  struct sockaddr_in dest;
  const unsigned char payload[4] = {'h', 'd', 'r', '!'};
  make_addr(&dest, "192.0.2.7", 7001);
  CHECK_CHILD(pxy_udp_build_frame(frame, sizeof(frame),
                                  (const struct sockaddr *)&dest, sizeof(dest),
                                  payload, sizeof(payload),
                                  &frame_len) == 0);
  frame[0] = 0; /* broker -> app frame: flags/reserved are zero */
  unsigned char buf[UDP_FRAME_HEADER_SIZE + 4];
  ssize_t n = recv(fd, buf, sizeof(buf), MSG_DONTWAIT);
  CHECK_CHILD(n == (ssize_t)frame_len);
  CHECK_CHILD(memcmp(buf, frame, frame_len) == 0);
  /* Raw send: the application bytes leave as one IPC record with no shim
   * framing or translation; the parent reads them back verbatim. */
  const unsigned char app[9] = {'R', 'A', 'W', 'A', 'P', 'P', 'D', 'A', 'T'};
  CHECK_CHILD(send(fd, app, sizeof(app), MSG_DONTWAIT) == (ssize_t)sizeof(app));
  _exit(42);
}

static void test_exec_keeps_uncovered_fd(void) {
  int sv[2];
  int slots_base = count_covered_slots();
  size_t objects_base = count_objects();

  /* sv[1] stands for the covered endpoint and must survive exec: create the
   * pair without SOCK_CLOEXEC and clear FD_CLOEXEC on the endpoint copy. */
  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sv) == 0);
  CHECK(fcntl(sv[0], F_SETFD, FD_CLOEXEC) == 0);
  CHECK(fcntl(sv[1], F_SETFD, 0) == 0);
  CHECK(install_covered_endpoint(sv[1]) != NULL);
  /* Committed state that must be lost across exec: a default peer. */
  struct sockaddr_in peer;
  make_addr(&peer, "192.0.2.7", 7001);
  CHECK(connect(sv[1], (struct sockaddr *)&peer, sizeof(peer)) == 0);

  /* Queue one broker-format frame from the committed peer before the exec. */
  unsigned char frame[UDP_FRAME_HEADER_SIZE + 4];
  size_t frame_len = 0;
  struct sockaddr_in dest = peer;
  const unsigned char payload[4] = {'h', 'd', 'r', '!'};
  CHECK(pxy_udp_build_frame(frame, sizeof(frame),
                            (const struct sockaddr *)&dest, sizeof(dest),
                            payload, sizeof(payload), &frame_len) == 0);
  frame[0] = 0; /* broker -> app frame: flags/reserved are zero */
  CHECK(real_send(sv[0], frame, frame_len, MSG_DONTWAIT) ==
        (ssize_t)frame_len);

  alarm(60);
  pid_t pid = fork();
  CHECK(pid >= 0);
  if (pid == 0) {
    char fdstr[16];
    snprintf(fdstr, sizeof(fdstr), "%d", sv[1]);
    execl("/proc/self/exe", "udp-frame-test", "udp-exec-uncovered", fdstr,
          (char *)NULL);
    _exit(98); /* exec failed */
  }
  int status;
  CHECK(waitpid(pid, &status, 0) == pid);
  CHECK(WIFEXITED(status));
  if (WEXITSTATUS(status) == 98)
    fail("exec /proc/self/exe failed");
  CHECK(WEXITSTATUS(status) == 42);
  alarm(0);

  /* The child's raw send reached the broker side as one verbatim record:
   * exactly the 9 application bytes, no shim framing added or consumed. */
  const unsigned char app[9] = {'R', 'A', 'W', 'A', 'P', 'P', 'D', 'A', 'T'};
  unsigned char got[16];
  ssize_t n = real_recv(sv[0], got, sizeof(got), MSG_DONTWAIT);
  CHECK(n == (ssize_t)sizeof(app));
  CHECK(memcmp(got, app, sizeof(app)) == 0);

  /* The parent's own copy is untouched by the child's exec. */
  CHECK(close(sv[1]) == 0);
  CHECK(close(sv[0]) == 0);
  CHECK(count_covered_slots() == slots_base);
  CHECK(count_objects() == objects_base);
}

/* Child image of test_exec_closes_cloexec_fd: execve closed the descriptor
 * before the new program started. */
static void exec_child_cloexec(int fd) {
  alarm(30);
  errno = 0;
  CHECK_CHILD(fcntl(fd, F_GETFD) == -1 && errno == EBADF);
  errno = 0;
  int value;
  socklen_t len = sizeof(value);
  CHECK_CHILD(getsockopt(fd, SOL_SOCKET, SO_TYPE, &value, &len) == -1);
  CHECK_CHILD(errno == EBADF);
  /* The fresh image has no shim state regardless of the kernel fd. */
  CHECK_CHILD(count_covered_slots() == 0);
  CHECK_CHILD(count_objects() == 0);
  _exit(42);
}

static void test_exec_closes_cloexec_fd(void) {
  int sv[2];
  int slots_base = count_covered_slots();
  size_t objects_base = count_objects();

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  CHECK(fcntl(sv[1], F_GETFD) & FD_CLOEXEC);
  CHECK(install_covered_endpoint(sv[1]) != NULL);
  struct sockaddr_in peer;
  make_addr(&peer, "192.0.2.8", 7002);
  CHECK(connect(sv[1], (struct sockaddr *)&peer, sizeof(peer)) == 0);

  alarm(60);
  pid_t pid = fork();
  CHECK(pid >= 0);
  if (pid == 0) {
    char fdstr[16];
    snprintf(fdstr, sizeof(fdstr), "%d", sv[1]);
    execl("/proc/self/exe", "udp-frame-test", "udp-exec-cloexec", fdstr,
          (char *)NULL);
    _exit(98); /* exec failed */
  }
  int status;
  CHECK(waitpid(pid, &status, 0) == pid);
  CHECK(WIFEXITED(status));
  if (WEXITSTATUS(status) == 98)
    fail("exec /proc/self/exe failed");
  CHECK(WEXITSTATUS(status) == 42);
  alarm(0);

  /* The parent's association analog remains fully usable after the exec
   * closed the child's copy: the emulated identity still answers from the
   * parent's shim state and covered frames still flow on the endpoint. */
  int value;
  socklen_t len = sizeof(value);
  CHECK(getsockopt(sv[1], SOL_SOCKET, SO_TYPE, &value, &len) == 0);
  CHECK(value == SOCK_DGRAM);
  len = sizeof(value);
  CHECK(getsockopt(sv[1], SOL_SOCKET, SO_DOMAIN, &value, &len) == 0);
  CHECK(value == AF_INET);
  unsigned char frame[UDP_FRAME_HEADER_SIZE + 3];
  unsigned char got[UDP_FRAME_HEADER_SIZE + 3];
  size_t frame_len = 0;
  const unsigned char payload[3] = {'e', 'x', 'e'};
  /* The covered send frames the committed default peer. */
  CHECK(pxy_udp_build_frame(frame, sizeof(frame),
                            (const struct sockaddr *)&peer, sizeof(peer),
                            payload, sizeof(payload), &frame_len) == 0);
  CHECK(send(sv[1], payload, sizeof(payload), MSG_DONTWAIT) == 3);
  CHECK(real_recv(sv[0], got, sizeof(got), MSG_DONTWAIT) ==
        (ssize_t)frame_len);
  CHECK(memcmp(got, frame, frame_len) == 0);

  CHECK(close(sv[1]) == 0);
  CHECK(close(sv[0]) == 0);
  CHECK(count_covered_slots() == slots_base);
  CHECK(count_objects() == objects_base);
}

/* ---- Stage 2.4/2.5: bind(), the hidden reservation socket and the
 * automatic bind on first connect/send ----
 *
 * bind() on a covered UDP socket is a purely local transition: argument
 * validation, a hidden AF_INET/SOCK_DGRAM reservation socket carrying the
 * shadow bind options, a kernel bind (producing the real EADDRINUSE/
 * EADDRNOTAVAIL and the kernel-chosen ephemeral port) and the recorded
 * shadow bind for getsockname(). No broker RPC, no relay, no association
 * change. The tests pin the argument contract, the recorded-bind lifetime,
 * the kernel errors and rollback, the option transfer, the automatic bind
 * on connect/send with rollback on failure, and the teardown that releases
 * the reserved port. */

/* Bind a native (uncovered) UDP socket to 127.0.0.1:0 and hand back the
 * kernel-chosen port. The caller owns the returned descriptor and closes it
 * with real_close (or plain close: the fd is not covered). */
static int bind_native_probe(uint16_t *port) {
  struct sockaddr_in sin;
  socklen_t len = sizeof(sin);
  int fd = real_socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  CHECK(fd >= 0);
  make_addr(&sin, "127.0.0.1", 0);
  CHECK(real_bind(fd, (struct sockaddr *)&sin, sizeof(sin)) == 0);
  CHECK(real_getsockname(fd, (struct sockaddr *)&sin, &len) == 0);
  CHECK(len == sizeof(sin) && sin.sin_family == AF_INET);
  CHECK(sin.sin_port != 0);
  *port = ntohs(sin.sin_port);
  return fd;
}

/* Argument checks run in order (EFAULT, EINVAL, EAFNOSUPPORT) before any
 * state change, a bind across the full sockaddr_storage length is accepted,
 * every failure leaves the socket unbound and bindable, and non-covered
 * descriptors keep the libc path. */
static void test_bind_arguments_and_uncovered(void) {
  struct sockaddr_in sin, got;
  struct sockaddr_in6 six = {0};
  struct sockaddr_storage padded, unspec = {0};
  int sv_one[2], sv_two[2], value, native;
  socklen_t len;
  struct pxy_socket *obj;
  int slots_base = count_covered_slots();
  size_t objects_base = count_objects();

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv_one) == 0);
  obj = install_covered_endpoint(sv_one[1]);
  make_addr(&sin, "127.0.0.1", 0);
  six.sin6_family = AF_INET6;
  unspec.ss_family = AF_UNSPEC;

  errno = 0;
  CHECK(bind(sv_one[1], NULL, sizeof(sin)) == -1 && errno == EFAULT);
  errno = 0;
  CHECK(bind(sv_one[1], (struct sockaddr *)&sin, sizeof(sin) - 1) == -1 &&
        errno == EINVAL);
  errno = 0;
  CHECK(bind(sv_one[1], (struct sockaddr *)&sin,
             sizeof(struct sockaddr_storage) + 1) == -1 &&
        errno == EINVAL);
  errno = 0;
  CHECK(bind(sv_one[1], (struct sockaddr *)&unspec, sizeof(unspec)) == -1 &&
        errno == EAFNOSUPPORT);
  errno = 0;
  CHECK(bind(sv_one[1], (struct sockaddr *)&six, sizeof(six)) == -1 &&
        errno == EAFNOSUPPORT);

  /* No partial record: the socket still reports 0.0.0.0:0 and a later bind
   * succeeds (a failed bind does not mark the socket bound). */
  len = sizeof(got);
  CHECK(getsockname(sv_one[1], (struct sockaddr *)&got, &len) == 0);
  CHECK(got.sin_family == AF_INET && got.sin_port == 0 &&
        got.sin_addr.s_addr == htonl(INADDR_ANY));
  CHECK(obj->reservation_fd == -1 && obj->reservation_bound == 0);
  CHECK(obj->state == PXY_SOCKET_CREATED);
  CHECK(bind(sv_one[1], (struct sockaddr *)&sin, sizeof(sin)) == 0);
  CHECK(obj->state == PXY_SOCKET_BOUND);

  /* The full sockaddr_storage length is accepted; trailing bytes are
   * ignored and the recorded name carries zero padding. */
  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv_two) == 0);
  obj = install_covered_endpoint(sv_two[1]);
  memset(&padded, 0x5A, sizeof(padded));
  memcpy(&padded, &sin, sizeof(sin));
  CHECK(bind(sv_two[1], (struct sockaddr *)&padded, sizeof(padded)) == 0);
  memset(&got, 0x5A, sizeof(got));
  len = sizeof(got);
  CHECK(getsockname(sv_two[1], (struct sockaddr *)&got, &len) == 0);
  CHECK(len == sizeof(got) && got.sin_family == AF_INET &&
        got.sin_port != 0 && got.sin_addr.s_addr == sin.sin_addr.s_addr);
  {
    size_t i;
    for (i = 0; i < sizeof(got.sin_zero); i++)
      CHECK(got.sin_zero[i] == 0);
  }

  /* An uncovered native socket keeps the libc bind path unchanged. */
  native = real_socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  CHECK(native >= 0);
  make_addr(&sin, "127.0.0.1", 0);
  CHECK(bind(native, (struct sockaddr *)&sin, sizeof(sin)) == 0);
  len = sizeof(got);
  CHECK(getsockname(native, (struct sockaddr *)&got, &len) == 0);
  CHECK(got.sin_family == AF_INET && got.sin_port != 0);
  value = 0;
  len = sizeof(value);
  CHECK(getsockopt(native, SOL_SOCKET, SO_REUSEADDR, &value, &len) == 0);
  CHECK(value == 0);
  CHECK(real_close(native) == 0);

  CHECK(close(sv_one[1]) == 0);
  CHECK(close(sv_two[1]) == 0);
  CHECK(count_covered_slots() == slots_base);
  CHECK(count_objects() == objects_base);
}

/* A recorded bind (explicit or automatic) answers getsockname() and makes
 * every later bind fail EINVAL without touching the original reservation —
 * across connect() and connect(AF_UNSPEC) (2.3/2.4). */
static void test_bind_recorded_lifetime(void) {
  struct sockaddr_in sin, wild, peer, got;
  struct { sa_family_t family; } unspec = {AF_UNSPEC};
  int sv[2], port;
  socklen_t len;
  struct pxy_socket *obj;
  int slots_base = count_covered_slots();
  size_t objects_base = count_objects();

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  obj = install_covered_endpoint(sv[1]);
  make_addr(&sin, "127.0.0.1", 0);
  make_addr(&wild, "0.0.0.0", 0);
  make_addr(&peer, "192.0.2.41", 4041);

  CHECK(bind(sv[1], (struct sockaddr *)&sin, sizeof(sin)) == 0);
  len = sizeof(got);
  CHECK(getsockname(sv[1], (struct sockaddr *)&got, &len) == 0);
  CHECK(got.sin_family == AF_INET && got.sin_port != 0 &&
        got.sin_addr.s_addr == sin.sin_addr.s_addr);
  port = ntohs(got.sin_port);
  CHECK(obj->state == PXY_SOCKET_BOUND);
  CHECK(obj->reservation_fd >= 0 && obj->reservation_bound == 1);
  errno = 0;
  len = sizeof(got);
  CHECK(getpeername(sv[1], (struct sockaddr *)&got, &len) == -1 &&
        errno == ENOTCONN);

  /* Repeat binds fail EINVAL with the same address and with a different
   * one, and leave the original bind and reservation untouched. */
  errno = 0;
  CHECK(bind(sv[1], (struct sockaddr *)&sin, sizeof(sin)) == -1 &&
        errno == EINVAL);
  errno = 0;
  CHECK(bind(sv[1], (struct sockaddr *)&wild, sizeof(wild)) == -1 &&
        errno == EINVAL);
  len = sizeof(got);
  CHECK(getsockname(sv[1], (struct sockaddr *)&got, &len) == 0);
  CHECK(got.sin_port == htons(port) &&
        got.sin_addr.s_addr == htonl(INADDR_LOOPBACK));

  /* The bind is preserved across connect() and reported afterwards; a bind
   * after the connect fails EINVAL as well. */
  CHECK(connect(sv[1], (struct sockaddr *)&peer, sizeof(peer)) == 0);
  len = sizeof(got);
  CHECK(getpeername(sv[1], (struct sockaddr *)&got, &len) == 0);
  CHECK(memcmp(&got, &peer, sizeof(got)) == 0);
  len = sizeof(got);
  CHECK(getsockname(sv[1], (struct sockaddr *)&got, &len) == 0);
  CHECK(got.sin_port == htons(port) &&
        got.sin_addr.s_addr == sin.sin_addr.s_addr);
  errno = 0;
  CHECK(bind(sv[1], (struct sockaddr *)&sin, sizeof(sin)) == -1 &&
        errno == EINVAL);

  /* And across the disconnect: the recorded bind is not cleared (2.5), the
   * local name stays AF_INET with the same port. */
  CHECK(connect(sv[1], (struct sockaddr *)&unspec, sizeof(unspec)) == 0);
  errno = 0;
  len = sizeof(got);
  CHECK(getpeername(sv[1], (struct sockaddr *)&got, &len) == -1 &&
        errno == ENOTCONN);
  len = sizeof(got);
  CHECK(getsockname(sv[1], (struct sockaddr *)&got, &len) == 0);
  CHECK(got.sin_family == AF_INET && got.sin_port == htons(port));
  errno = 0;
  CHECK(bind(sv[1], (struct sockaddr *)&sin, sizeof(sin)) == -1 &&
        errno == EINVAL);
  CHECK(obj->reservation_fd >= 0);

  CHECK(close(sv[1]) == 0);
  CHECK(count_covered_slots() == slots_base);
  CHECK(count_objects() == objects_base);
}

/* Kernel errors are produced by the kernel bind on the reservation socket
 * and rolled back cleanly: EADDRNOTAVAIL for an unassigned address and
 * EADDRINUSE for a port held by another socket, each leaving the socket
 * unbound and bindable. */
static void test_bind_kernel_errors_rollback(void) {
  struct sockaddr_in sin, got;
  int sv[2], holder;
  uint16_t holder_port;
  struct pxy_socket *obj;
  socklen_t len;
  int slots_base = count_covered_slots();
  size_t objects_base = count_objects();

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  obj = install_covered_endpoint(sv[1]);

  /* An address assigned to no local interface fails EADDRNOTAVAIL. */
  make_addr(&sin, "203.0.113.9", 0);
  errno = 0;
  CHECK(bind(sv[1], (struct sockaddr *)&sin, sizeof(sin)) == -1 &&
        errno == EADDRNOTAVAIL);
  len = sizeof(got);
  CHECK(getsockname(sv[1], (struct sockaddr *)&got, &len) == 0);
  CHECK(got.sin_family == AF_INET && got.sin_port == 0 &&
        got.sin_addr.s_addr == htonl(INADDR_ANY));
  CHECK(obj->reservation_fd == -1 && obj->reservation_bound == 0);
  CHECK(obj->state == PXY_SOCKET_CREATED);
  /* A failed bind does not mark the socket bound: a later bind succeeds. */
  make_addr(&sin, "127.0.0.1", 0);
  CHECK(bind(sv[1], (struct sockaddr *)&sin, sizeof(sin)) == 0);
  CHECK(close(sv[1]) == 0);

  /* A port held by a native socket fails EADDRINUSE, including against the
   * hidden reservation of another socket. */
  holder = bind_native_probe(&holder_port);
  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  obj = install_covered_endpoint(sv[1]);
  make_addr(&sin, "127.0.0.1", (uint16_t)holder_port);
  errno = 0;
  CHECK(bind(sv[1], (struct sockaddr *)&sin, sizeof(sin)) == -1 &&
        errno == EADDRINUSE);
  len = sizeof(got);
  CHECK(getsockname(sv[1], (struct sockaddr *)&got, &len) == 0);
  CHECK(got.sin_port == 0 && got.sin_addr.s_addr == htonl(INADDR_ANY));
  CHECK(obj->reservation_fd == -1 && obj->reservation_bound == 0);
  make_addr(&sin, "127.0.0.1", 0);
  CHECK(bind(sv[1], (struct sockaddr *)&sin, sizeof(sin)) == 0);
  CHECK(close(sv[1]) == 0);
  CHECK(real_close(holder) == 0);
  CHECK(count_covered_slots() == slots_base);
  CHECK(count_objects() == objects_base);
}

/* The shadow bind options are consumed by the reservation socket: a
 * SO_REUSEPORT pair binds the same exact address/port, a socket without the
 * options is refused, and the reservation carries the kernel options. */
static void test_bind_options_on_reservation(void) {
  struct sockaddr_in sin, got;
  int sv_a[2], sv_b[2], sv_c[2], probe, on = 1;
  uint16_t port;
  socklen_t len;
  struct pxy_socket *a, *b, *c;

  probe = bind_native_probe(&port);
  CHECK(real_close(probe) == 0);
  make_addr(&sin, "127.0.0.1", port);

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv_a) == 0);
  a = install_covered_endpoint(sv_a[1]);
  CHECK(setsockopt(sv_a[1], SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) == 0);
  CHECK(setsockopt(sv_a[1], SOL_SOCKET, SO_REUSEPORT, &on, sizeof(on)) == 0);
  CHECK(bind(sv_a[1], (struct sockaddr *)&sin, sizeof(sin)) == 0);
  len = sizeof(got);
  CHECK(getsockname(sv_a[1], (struct sockaddr *)&got, &len) == 0);
  CHECK(got.sin_port == sin.sin_port &&
        got.sin_addr.s_addr == sin.sin_addr.s_addr);

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv_b) == 0);
  b = install_covered_endpoint(sv_b[1]);
  CHECK(setsockopt(sv_b[1], SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) == 0);
  CHECK(setsockopt(sv_b[1], SOL_SOCKET, SO_REUSEPORT, &on, sizeof(on)) == 0);
  CHECK(bind(sv_b[1], (struct sockaddr *)&sin, sizeof(sin)) == 0);
  CHECK(b->reservation_fd >= 0 && b->reservation_bound == 1);

  /* The reservation socket of A carries the shadow options. */
  len = sizeof(on);
  CHECK(getsockopt(a->reservation_fd, SOL_SOCKET, SO_REUSEADDR, &on,
                   &len) == 0 && on == 1);
  on = 0;
  len = sizeof(on);
  CHECK(getsockopt(a->reservation_fd, SOL_SOCKET, SO_REUSEPORT, &on,
                   &len) == 0 && on == 1);

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv_c) == 0);
  c = install_covered_endpoint(sv_c[1]);
  errno = 0;
  CHECK(bind(sv_c[1], (struct sockaddr *)&sin, sizeof(sin)) == -1 &&
        errno == EADDRINUSE);
  CHECK(c->reservation_fd == -1);

  CHECK(close(sv_a[1]) == 0);
  CHECK(close(sv_b[1]) == 0);
  CHECK(close(sv_c[1]) == 0);
  CHECK(close(sv_a[0]) == 0);
  CHECK(close(sv_b[0]) == 0);
  CHECK(close(sv_c[0]) == 0);
}

/* The reservation socket is hidden: it is a real kernel AF_INET/SOCK_DGRAM
 * descriptor, FD_CLOEXEC from creation, owned by the object and never a
 * table entry, so it is not application-visible through dup or calls. */
static void test_bind_reservation_socket_hidden(void) {
  struct sockaddr_in sin;
  struct stat st;
  int sv[2], type = 0, domain = 0;
  socklen_t len;
  struct pxy_socket *obj;

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  obj = install_covered_endpoint(sv[1]);
  make_addr(&sin, "127.0.0.1", 0);
  CHECK(bind(sv[1], (struct sockaddr *)&sin, sizeof(sin)) == 0);
  CHECK(obj->reservation_fd >= 0);

  CHECK(fcntl(obj->reservation_fd, F_GETFD) & FD_CLOEXEC);
  CHECK(fstat(obj->reservation_fd, &st) == 0 && S_ISSOCK(st.st_mode));
  len = sizeof(type);
  CHECK(getsockopt(obj->reservation_fd, SOL_SOCKET, SO_TYPE, &type,
                   &len) == 0 && type == SOCK_DGRAM);
  len = sizeof(domain);
  CHECK(getsockopt(obj->reservation_fd, SOL_SOCKET, SO_DOMAIN, &domain,
                   &len) == 0 && domain == AF_INET);
  CHECK(slot_snapshot(obj->reservation_fd).state == PXY_SLOT_EMPTY);

  CHECK(close(sv[1]) == 0);
}

/* The first successful IPv4 connect() records the automatic 0.0.0.0:0 bind
 * (2.5); it survives connect(AF_UNSPEC) and makes later binds EINVAL. */
static void test_autobind_on_connect(void) {
  struct sockaddr_in peer, got;
  struct { sa_family_t family; } unspec = {AF_UNSPEC};
  int sv[2];
  socklen_t len;
  struct pxy_socket *obj;
  int slots_base = count_covered_slots();
  size_t objects_base = count_objects();

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  obj = install_covered_endpoint(sv[1]);
  make_addr(&peer, "192.0.2.51", 4051);
  len = sizeof(got);
  CHECK(getsockname(sv[1], (struct sockaddr *)&got, &len) == 0);
  CHECK(got.sin_port == 0 && got.sin_addr.s_addr == htonl(INADDR_ANY));

  CHECK(connect(sv[1], (struct sockaddr *)&peer, sizeof(peer)) == 0);
  CHECK(obj->state == PXY_SOCKET_CONNECTED);
  CHECK(obj->reservation_fd >= 0 && obj->reservation_bound == 1);
  len = sizeof(got);
  CHECK(getsockname(sv[1], (struct sockaddr *)&got, &len) == 0);
  CHECK(got.sin_family == AF_INET && got.sin_port != 0 &&
        got.sin_addr.s_addr == htonl(INADDR_ANY));

  /* The automatic bind is preserved across the disconnect and keeps the
   * reservation; a later bind is a repeat bind (EINVAL). */
  CHECK(connect(sv[1], (struct sockaddr *)&unspec, sizeof(unspec)) == 0);
  CHECK(obj->state == PXY_SOCKET_DISCONNECTED);
  CHECK(obj->reservation_fd >= 0);
  len = sizeof(got);
  CHECK(getsockname(sv[1], (struct sockaddr *)&got, &len) == 0);
  CHECK(got.sin_family == AF_INET && got.sin_port != 0);
  errno = 0;
  make_addr(&peer, "127.0.0.1", 0);
  CHECK(bind(sv[1], (struct sockaddr *)&peer, sizeof(peer)) == -1 &&
        errno == EINVAL);
  CHECK(close(sv[1]) == 0);
  CHECK(count_covered_slots() == slots_base);
  CHECK(count_objects() == objects_base);
}

/* The first send with a destination records the automatic bind once the
 * frame is queued; argument-class failures precede it and a failed frame
 * send rolls the new reservation back, leaving 0.0.0.0:0 and no reservation.
 * recv* and getsockname never trigger it. */
static void test_autobind_on_send_and_rollback(void) {
  static unsigned char big[UDP_MAX_FRAME - UDP_FRAME_HEADER_SIZE + 1];
  struct sockaddr_in dest, got;
  unsigned char buf[8];
  int sv[2], sv_dead[2], sv_plain[2], sv_arg[2];
  socklen_t len;
  struct pxy_socket *obj;
  int slots_base = count_covered_slots();
  size_t objects_base = count_objects();

  make_addr(&dest, "192.0.2.52", 4052);

  /* A successful unconnected sendto commits 0.0.0.0:ephemeral. */
  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  obj = install_covered_endpoint(sv[1]);
  CHECK(sendto(sv[1], "ab", 2, 0, (struct sockaddr *)&dest,
               sizeof(dest)) == 2);
  CHECK(obj->reservation_fd >= 0 && obj->reservation_bound == 1);
  len = sizeof(got);
  CHECK(getsockname(sv[1], (struct sockaddr *)&got, &len) == 0);
  CHECK(got.sin_family == AF_INET && got.sin_port != 0 &&
        got.sin_addr.s_addr == htonl(INADDR_ANY));
  drain_endpoint(sv[0]);
  CHECK(close(sv[1]) == 0);
  CHECK(close(sv[0]) == 0);

  /* A dead endpoint peer turns the frame send into EPIPE (MSG_NOSIGNAL):
   * the pending reservation is discarded and the socket stays unbound. */
  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv_dead) == 0);
  obj = install_covered_endpoint(sv_dead[1]);
  CHECK(close(sv_dead[0]) == 0);
  errno = 0;
  CHECK(sendto(sv_dead[1], "cd", 2, 0, (struct sockaddr *)&dest,
               sizeof(dest)) == -1 && errno == EPIPE);
  CHECK(obj->reservation_fd == -1 && obj->reservation_bound == 0);
  len = sizeof(got);
  CHECK(getsockname(sv_dead[1], (struct sockaddr *)&got, &len) == 0);
  CHECK(got.sin_port == 0 && got.sin_addr.s_addr == htonl(INADDR_ANY));
  CHECK(close(sv_dead[1]) == 0);

  /* EDESTADDRREQ (no destination, unconnected) precedes the auto-bind. */
  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv_plain) == 0);
  obj = install_covered_endpoint(sv_plain[1]);
  errno = 0;
  CHECK(send(sv_plain[1], "ef", 2, 0) == -1 && errno == EDESTADDRREQ);
  CHECK(obj->reservation_fd == -1);
  len = sizeof(got);
  CHECK(getsockname(sv_plain[1], (struct sockaddr *)&got, &len) == 0);
  CHECK(got.sin_port == 0);

  /* EMSGSIZE (oversized payload) precedes the auto-bind too. */
  memset(big, 0x2C, sizeof(big));
  errno = 0;
  CHECK(sendto(sv_plain[1], big, sizeof(big), 0, (struct sockaddr *)&dest,
               sizeof(dest)) == -1 && errno == EMSGSIZE);
  CHECK(obj->reservation_fd == -1);
  len = sizeof(got);
  CHECK(getsockname(sv_plain[1], (struct sockaddr *)&got, &len) == 0);
  CHECK(got.sin_port == 0);
  CHECK(close(sv_plain[1]) == 0);
  CHECK(close(sv_plain[0]) == 0);

  /* recv and getsockname never record a bind. */
  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv_arg) == 0);
  obj = install_covered_endpoint(sv_arg[1]);
  errno = 0;
  CHECK(recv(sv_arg[1], buf, sizeof(buf), MSG_DONTWAIT) == -1 && IS_EAGAIN);
  len = sizeof(got);
  CHECK(getsockname(sv_arg[1], (struct sockaddr *)&got, &len) == 0);
  CHECK(got.sin_port == 0);
  CHECK(obj->reservation_fd == -1 && obj->reservation_bound == 0);
  CHECK(close(sv_arg[1]) == 0);
  CHECK(close(sv_arg[0]) == 0);

  CHECK(count_covered_slots() == slots_base);
  CHECK(count_objects() == objects_base);
}

/* Directed-broadcast detection: the pure interface helper recognizes /25 and
 * /30 broadcasts (not just addresses ending in .255), skips /31 and /32 where
 * there is no broadcast, and rejects unicast addresses that merely end in .255.
 * The public detector keeps limited broadcast unconditional, preserves errno,
 * and its getifaddrs branch matches an actual local interface broadcast. */
static void test_broadcast_detection(void) {
  struct sockaddr_in sin;
  struct ifaddrs *ifs, *ifa;
  const uint32_t addr25 = inet_addr("192.168.1.1");
  const uint32_t mask25 = inet_addr("255.255.255.128");
  const uint32_t mask30 = inet_addr("255.255.255.252");
  const uint32_t mask31 = inet_addr("255.255.255.254");
  const uint32_t mask32 = inet_addr("255.255.255.255");

  CHECK(pxy_udp_ipv4_is_directed_broadcast(addr25, mask25,
                                           inet_addr("192.168.1.127")));
  CHECK(!pxy_udp_ipv4_is_directed_broadcast(addr25, mask25,
                                            inet_addr("192.168.1.128")));
  CHECK(!pxy_udp_ipv4_is_directed_broadcast(addr25, mask25,
                                            inet_addr("192.168.1.255")));
  CHECK(pxy_udp_ipv4_is_directed_broadcast(
      inet_addr("10.0.0.1"), mask30, inet_addr("10.0.0.3")));
  CHECK(!pxy_udp_ipv4_is_directed_broadcast(
      inet_addr("10.0.0.0"), mask31, inet_addr("10.0.0.1")));
  CHECK(!pxy_udp_ipv4_is_directed_broadcast(
      inet_addr("10.0.0.1"), mask31, inet_addr("10.0.0.1")));
  CHECK(!pxy_udp_ipv4_is_directed_broadcast(
      inet_addr("10.0.0.1"), mask32, inet_addr("10.0.0.1")));

  make_addr(&sin, "255.255.255.255", 1234);
  errno = ENOENT;
  CHECK(pxy_udp_destination_is_broadcast(&sin));
  CHECK(errno == ENOENT);
  make_addr(&sin, "192.0.2.44", 1234);
  CHECK(!pxy_udp_destination_is_broadcast(&sin));

  /* Dynamic interface discovery avoids hard-coding a host interface while
   * still exercising the real getifaddrs directed-broadcast branch. */
  CHECK(getifaddrs(&ifs) == 0);
  for (ifa = ifs; ifa; ifa = ifa->ifa_next) {
    const struct sockaddr_in *ifaddr, *ifmask;
    uint32_t hostmask, bcast;
    if (!ifa->ifa_addr || !ifa->ifa_netmask ||
        ifa->ifa_addr->sa_family != AF_INET ||
        ifa->ifa_netmask->sa_family != AF_INET)
      continue;
    ifaddr = (const struct sockaddr_in *)ifa->ifa_addr;
    ifmask = (const struct sockaddr_in *)ifa->ifa_netmask;
    hostmask = ~ifmask->sin_addr.s_addr;
    if ((hostmask & (hostmask - 1u)) == 0)
      continue;
    bcast = ifaddr->sin_addr.s_addr | hostmask;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = htons(1234);
    sin.sin_addr.s_addr = bcast;
    errno = ENOENT;
    CHECK(pxy_udp_destination_is_broadcast(&sin));
    CHECK(errno == ENOENT);
    break;
  }
  freeifaddrs(ifs);
}

/* SO_BROADCAST is required on the covered send path (2.8/16.3): a broadcast
 * destination without the shadow option fails EACCES before auto-bind or
 * queueing, flags and argument validation still precede it, and with the
 * option the same send queues one frame and returns the payload length.
 * Clearing the option rejects broadcast again without disturbing the
 * committed reservation, while ordinary destinations still send. */
static void test_broadcast_send_requires_sockopt(void) {
  struct sockaddr_in bcast, dest, got;
  unsigned char raw[64];
  const unsigned char want_ip[4] = {255, 255, 255, 255};
  int sv[2], on = 1, off = 0;
  socklen_t len;
  struct pxy_socket *obj;
  int slots_base = count_covered_slots();
  size_t objects_base = count_objects();

  make_addr(&bcast, "255.255.255.255", 0x270F);
  make_addr(&dest, "192.0.2.60", 4060);
  CHECK(pxy_udp_destination_is_broadcast(&bcast));
  CHECK(!pxy_udp_destination_is_broadcast(&dest));

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  obj = install_covered_endpoint(sv[1]);

  /* Unset SO_BROADCAST: EACCES, no frame, no auto-bind or reservation. */
  errno = 0;
  CHECK(sendto(sv[1], "bc", 2, 0, (struct sockaddr *)&bcast,
               sizeof(bcast)) == -1);
  CHECK(errno == EACCES);
  CHECK(obj->reservation_fd == -1 && obj->reservation_bound == 0);
  len = sizeof(got);
  CHECK(getsockname(sv[1], (struct sockaddr *)&got, &len) == 0);
  CHECK(got.sin_family == AF_INET && got.sin_port == 0 &&
        got.sin_addr.s_addr == htonl(INADDR_ANY));
  expect_endpoint_empty(sv[0]);

  /* Unsupported flags and malformed arguments still precede the check. */
  errno = 0;
  CHECK(sendto(sv[1], "bc", 2, MSG_OOB, (struct sockaddr *)&bcast,
               sizeof(bcast)) == -1);
  CHECK(errno == EOPNOTSUPP);
  errno = 0;
  CHECK(sendto(sv[1], "bc", 2, 0, (struct sockaddr *)&bcast, 2) == -1);
  CHECK(errno == EINVAL);
  CHECK(obj->reservation_fd == -1);
  expect_endpoint_empty(sv[0]);

  /* With SO_BROADCAST set the same send succeeds and queues one frame. */
  CHECK(setsockopt(sv[1], SOL_SOCKET, SO_BROADCAST, &on, sizeof(on)) == 0);
  CHECK(sendto(sv[1], "bc", 2, 0, (struct sockaddr *)&bcast,
               sizeof(bcast)) == 2);
  CHECK(obj->reservation_fd >= 0 && obj->reservation_bound == 1);
  ssize_t n = real_recv(sv[0], raw, sizeof(raw), 0);
  CHECK(n == (ssize_t)UDP_FRAME_HEADER_SIZE + 2);
  CHECK(raw[0] == UDP_FLAG_DEST && raw[1] == 0);
  CHECK(raw[2] == 0x27 && raw[3] == 0x0F);
  check_frame_bytes(raw + 4, want_ip, sizeof(want_ip), "broadcast IPv4");
  CHECK(memcmp(raw + UDP_FRAME_HEADER_SIZE, "bc", 2) == 0);

  /* Clearing the option rejects broadcast again without touching the
   * committed reservation, while an ordinary destination still sends. */
  CHECK(setsockopt(sv[1], SOL_SOCKET, SO_BROADCAST, &off, sizeof(off)) == 0);
  errno = 0;
  CHECK(sendto(sv[1], "no", 2, 0, (struct sockaddr *)&bcast,
               sizeof(bcast)) == -1);
  CHECK(errno == EACCES);
  CHECK(obj->reservation_fd >= 0 && obj->reservation_bound == 1);
  expect_endpoint_empty(sv[0]);
  CHECK(sendto(sv[1], "ok", 2, 0, (struct sockaddr *)&dest,
               sizeof(dest)) == 2);
  n = real_recv(sv[0], raw, sizeof(raw), 0);
  CHECK(n == (ssize_t)UDP_FRAME_HEADER_SIZE + 2);
  CHECK(memcmp(raw + UDP_FRAME_HEADER_SIZE, "ok", 2) == 0);

  CHECK(close(sv[1]) == 0);
  CHECK(real_close(sv[0]) == 0);
  CHECK(count_covered_slots() == slots_base);
  CHECK(count_objects() == objects_base);
}

/* connecting to a broadcast destination requires the shadow SO_BROADCAST
 * option just like sending (Linux connect returns EACCES without it). The
 * failure precedes auto-bind and filter commit, leaves state/peer/filter and
 * reservation untouched, and a failed reconnect keeps the previous peer and
 * kernel filter authoritative; setting the option lets connect succeed. */
static void test_broadcast_connect_requires_sockopt(void) {
  struct sockaddr_in bcast, unicast, got;
  int sv[2], on = 1, off = 0;
  struct pxy_socket *obj;
  struct pollfd pfd;
  unsigned char frame[64], buf[32];
  size_t flen;
  socklen_t len;
  int slots_base = count_covered_slots();
  size_t objects_base = count_objects();

  make_addr(&bcast, "255.255.255.255", 4040);
  make_addr(&unicast, "192.0.2.44", 4040);
  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  obj = install_covered_endpoint(sv[1]);

  /* Unset SO_BROADCAST: EACCES before auto-bind, kernel filter or peer commit. */
  errno = 0;
  CHECK(connect(sv[1], (struct sockaddr *)&bcast, sizeof(bcast)) == -1);
  CHECK(errno == EACCES);
  CHECK(obj->state == PXY_SOCKET_CREATED && obj->connected == 0 &&
        obj->kernel_filter == 0 && obj->reservation_fd == -1 &&
        obj->reservation_bound == 0 && obj->shadow_local.sin_port == 0);
  CHECK(obj->peer.sin_port == 0 && obj->peer.sin_addr.s_addr == 0);
  len = sizeof(got);
  errno = 0;
  CHECK(getpeername(sv[1], (struct sockaddr *)&got, &len) == -1 &&
        errno == ENOTCONN);
  expect_endpoint_empty(sv[0]);

  /* With SO_BROADCAST set, connect succeeds and commits the broadcast peer,
   * kernel filter and automatic bind without queueing a frame. */
  CHECK(setsockopt(sv[1], SOL_SOCKET, SO_BROADCAST, &on, sizeof(on)) == 0);
  CHECK(connect(sv[1], (struct sockaddr *)&bcast, sizeof(bcast)) == 0);
  CHECK(obj->state == PXY_SOCKET_CONNECTED && obj->connected == 1 &&
        obj->kernel_filter == 1 && obj->reservation_fd >= 0 &&
        obj->reservation_bound == 1);
  CHECK(memcmp(&obj->peer, &bcast, sizeof(bcast)) == 0);
  len = sizeof(got);
  CHECK(getpeername(sv[1], (struct sockaddr *)&got, &len) == 0);
  CHECK(len == sizeof(got) && memcmp(&got, &bcast, sizeof(got)) == 0);
  expect_endpoint_empty(sv[0]);

  /* Clear SO_BROADCAST: ordinary connect still works, then a broadcast
   * reconnect fails EACCES and preserves the old unicast peer/filter. */
  CHECK(setsockopt(sv[1], SOL_SOCKET, SO_BROADCAST, &off, sizeof(off)) == 0);
  CHECK(connect(sv[1], (struct sockaddr *)&unicast, sizeof(unicast)) == 0);
  CHECK(obj->connected == 1 && obj->kernel_filter == 1 &&
        memcmp(&obj->peer, &unicast, sizeof(unicast)) == 0);
  int res_fd = obj->reservation_fd;
  uint16_t res_port = obj->shadow_local.sin_port;
  errno = 0;
  CHECK(connect(sv[1], (struct sockaddr *)&bcast, sizeof(bcast)) == -1);
  CHECK(errno == EACCES);
  CHECK(obj->state == PXY_SOCKET_CONNECTED && obj->connected == 1 &&
        obj->kernel_filter == 1 && obj->reservation_fd == res_fd &&
        obj->shadow_local.sin_port == res_port &&
        memcmp(&obj->peer, &unicast, sizeof(unicast)) == 0);
  len = sizeof(got);
  CHECK(getpeername(sv[1], (struct sockaddr *)&got, &len) == 0 &&
        memcmp(&got, &unicast, sizeof(got)) == 0);
  flen = make_response_frame(frame, &bcast, "drop", 4, 0, 0);
  send_test_record(sv[0], frame, flen);
  pfd.fd = sv[1];
  pfd.events = POLLIN;
  pfd.revents = 0;
  CHECK(poll(&pfd, 1, 0) == 0 && pfd.revents == 0);
  flen = make_response_frame(frame, &unicast, "keep", 4, 0, 0);
  send_test_record(sv[0], frame, flen);
  CHECK(recv(sv[1], buf, sizeof(buf), 0) == 4 &&
        memcmp(buf, "keep", 4) == 0);

  CHECK(close(sv[1]) == 0);
  CHECK(real_close(sv[0]) == 0);
  CHECK(count_covered_slots() == slots_base);
  CHECK(count_objects() == objects_base);
}

/* Closing the last reference closes the reservation socket and releases the
 * reserved port: while A holds it, B is refused with EADDRINUSE; after A is
 * closed, C binds the same exact address/port. */
static void test_bind_teardown_releases_port(void) {
  struct sockaddr_in sin;
  int sv_a[2], sv_b[2], sv_c[2], probe;
  uint16_t port;
  struct pxy_socket *a, *b, *c;

  probe = bind_native_probe(&port);
  CHECK(real_close(probe) == 0);
  make_addr(&sin, "127.0.0.1", port);

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv_a) == 0);
  a = install_covered_endpoint(sv_a[1]);
  CHECK(bind(sv_a[1], (struct sockaddr *)&sin, sizeof(sin)) == 0);
  CHECK(a->reservation_fd >= 0);

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv_b) == 0);
  b = install_covered_endpoint(sv_b[1]);
  errno = 0;
  CHECK(bind(sv_b[1], (struct sockaddr *)&sin, sizeof(sin)) == -1 &&
        errno == EADDRINUSE);
  CHECK(b->reservation_fd == -1);

  CHECK(close(sv_a[1]) == 0);
  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv_c) == 0);
  c = install_covered_endpoint(sv_c[1]);
  CHECK(bind(sv_c[1], (struct sockaddr *)&sin, sizeof(sin)) == 0);
  CHECK(c->reservation_fd >= 0);
  CHECK(close(sv_b[1]) == 0);
  CHECK(close(sv_c[1]) == 0);
  CHECK(close(sv_b[0]) == 0);
  CHECK(close(sv_c[0]) == 0);
}

/* Stage 2.7 synthetic-DNS connected filter: the library-load snapshot of the
 * launcher's internal ProxyDNS/subnet selectors marks a peer inside the
 * synthetic subnet. A proxied reply whose IPv4 differs is accepted when the
 * port matches, a different port is still filtered, and literal peers keep
 * exact IP+port matching across AF_UNSPEC and reconnect. */
static void test_synthetic_dns_connected_filter(void) {
  int sv[2];
  struct sockaddr_in synth, real, wrong_port, literal, wrong_ip, got, src;
  struct { sa_family_t family; } unspec = {AF_UNSPEC};
  struct pxy_socket *obj;
  unsigned char frame[64];
  unsigned char buf[32];
  socklen_t len, srclen;
  size_t flen;

  CHECK(setenv("PXY_INTERNAL_PROXY_DNS", "1", 1) == 0);
  CHECK(setenv("PXY_INTERNAL_REMOTE_SUBNET", "198.18.0.0/15", 1) == 0);
  pxy_udp_synthetic_dns_refresh();
  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  obj = install_covered_endpoint(sv[1]);
  make_addr(&synth, "198.19.1.2", 4000);
  make_addr(&real, "127.0.0.1", 4000);
  make_addr(&wrong_port, "127.0.0.1", 4001);
  CHECK(connect(sv[1], (struct sockaddr *)&synth, sizeof(synth)) == 0);
  CHECK(obj->peer_synthetic == 1);

  /* Same port from a different IPv4 is accepted; the source reported by
   * recvfrom stays the real IPv4 and getpeername stays the synthetic peer. */
  flen = make_response_frame(frame, &real, "synthetic", 9, 0, 0);
  send_test_record(sv[0], frame, flen);
  memset(&src, 0xAA, sizeof(src));
  srclen = sizeof(src);
  CHECK(recvfrom(sv[1], buf, sizeof(buf), 0, (struct sockaddr *)&src,
                 &srclen) == 9);
  CHECK(memcmp(buf, "synthetic", 9) == 0);
  CHECK(srclen == sizeof(struct sockaddr_in));
  CHECK(src.sin_family == AF_INET);
  CHECK(src.sin_port == real.sin_port);
  CHECK(src.sin_addr.s_addr == real.sin_addr.s_addr);
  len = sizeof(got);
  CHECK(getpeername(sv[1], (struct sockaddr *)&got, &len) == 0);
  CHECK(memcmp(&got, &synth, sizeof(got)) == 0);

  /* Non-matching port is filtered before a matching-port frame. */
  flen = make_response_frame(frame, &wrong_port, "drop-port", 9, 0, 0);
  send_test_record(sv[0], frame, flen);
  flen = make_response_frame(frame, &real, "keep", 4, 0, 0);
  send_test_record(sv[0], frame, flen);
  CHECK(recv(sv[1], buf, sizeof(buf), 0) == 4);
  CHECK(memcmp(buf, "keep", 4) == 0);

  /* AF_UNSPEC clears the flag; reconnecting to a literal IPv4 restores exact
   * IP+port filtering. */
  CHECK(connect(sv[1], (struct sockaddr *)&unspec, sizeof(unspec)) == 0);
  CHECK(obj->peer_synthetic == 0);
  make_addr(&literal, "192.0.2.10", 5000);
  make_addr(&wrong_ip, "192.0.2.11", 5000);
  CHECK(connect(sv[1], (struct sockaddr *)&literal, sizeof(literal)) == 0);
  CHECK(obj->peer_synthetic == 0);
  flen = make_response_frame(frame, &wrong_ip, "drop-ip", 7, 0, 0);
  send_test_record(sv[0], frame, flen);
  flen = make_response_frame(frame, &literal, "literal", 7, 0, 0);
  send_test_record(sv[0], frame, flen);
  CHECK(recv(sv[1], buf, sizeof(buf), 0) == 7);
  CHECK(memcmp(buf, "literal", 7) == 0);

  /* Reconnecting to a synthetic subnet peer restores synthetic matching. */
  CHECK(connect(sv[1], (struct sockaddr *)&synth, sizeof(synth)) == 0);
  CHECK(obj->peer_synthetic == 1);
  flen = make_response_frame(frame, &real, "again", 5, 0, 0);
  send_test_record(sv[0], frame, flen);
  CHECK(recv(sv[1], buf, sizeof(buf), 0) == 5);
  CHECK(memcmp(buf, "again", 5) == 0);

  /* With ProxyDNS disabled the synthetic-subnet peer is filtered literally. */
  CHECK(setenv("PXY_INTERNAL_PROXY_DNS", "0", 1) == 0);
  pxy_udp_synthetic_dns_refresh();
  CHECK(connect(sv[1], (struct sockaddr *)&synth, sizeof(synth)) == 0);
  CHECK(obj->peer_synthetic == 0);

  /* Unsetting both selectors disables synthetic matching too. */
  CHECK(unsetenv("PXY_INTERNAL_PROXY_DNS") == 0);
  CHECK(unsetenv("PXY_INTERNAL_REMOTE_SUBNET") == 0);
  pxy_udp_synthetic_dns_refresh();
  CHECK(connect(sv[1], (struct sockaddr *)&synth, sizeof(synth)) == 0);
  CHECK(obj->peer_synthetic == 0);

  CHECK(close(sv[1]) == 0);
  CHECK(real_close(sv[0]) == 0);
}

/* The library-load snapshot must survive the application removing or clearing
 * its environment before connect(): set the selectors, refresh, unset/clear
 * them, then connect to a synthetic peer and accept a port-only reply. */
static void test_synthetic_dns_snapshot_survives_unset(void) {
  int sv[2];
  struct sockaddr_in synth, real;
  struct pxy_socket *obj;
  unsigned char frame[64], buf[32];
  size_t flen;

  CHECK(setenv("PXY_INTERNAL_PROXY_DNS", "1", 1) == 0);
  CHECK(setenv("PXY_INTERNAL_REMOTE_SUBNET", "198.18.0.0/15", 1) == 0);
  pxy_udp_synthetic_dns_refresh();
  CHECK(unsetenv("PXY_INTERNAL_PROXY_DNS") == 0);
  CHECK(unsetenv("PXY_INTERNAL_REMOTE_SUBNET") == 0);
  CHECK(clearenv() == 0);

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  obj = install_covered_endpoint(sv[1]);
  make_addr(&synth, "198.18.4.5", 4100);
  make_addr(&real, "127.0.0.1", 4100);
  CHECK(connect(sv[1], (struct sockaddr *)&synth, sizeof(synth)) == 0);
  CHECK(obj->peer_synthetic == 1);

  flen = make_response_frame(frame, &real, "snap", 4, 0, 0);
  send_test_record(sv[0], frame, flen);
  CHECK(recv(sv[1], buf, sizeof(buf), 0) == 4);
  CHECK(memcmp(buf, "snap", 4) == 0);

  CHECK(close(sv[1]) == 0);
  CHECK(real_close(sv[0]) == 0);
  pxy_udp_synthetic_dns_refresh();
}

/* A non-default CIDR selector is honored: a peer inside 203.0.113.0/24 is
 * synthetic and accepts a port-only reply, while a peer in the adjacent /24
 * stays a literal peer. */
static void test_synthetic_dns_nondefault_subnet(void) {
  int sv[2];
  struct sockaddr_in synth, other_subnet, real;
  struct pxy_socket *obj;
  unsigned char frame[64], buf[32];
  size_t flen;

  CHECK(setenv("PXY_INTERNAL_PROXY_DNS", "1", 1) == 0);
  CHECK(setenv("PXY_INTERNAL_REMOTE_SUBNET", "203.0.113.0/24", 1) == 0);
  pxy_udp_synthetic_dns_refresh();
  CHECK(unsetenv("PXY_INTERNAL_PROXY_DNS") == 0);
  CHECK(unsetenv("PXY_INTERNAL_REMOTE_SUBNET") == 0);

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  obj = install_covered_endpoint(sv[1]);
  make_addr(&synth, "203.0.113.42", 4200);
  make_addr(&other_subnet, "203.0.114.42", 4200);
  make_addr(&real, "127.0.0.1", 4200);

  CHECK(connect(sv[1], (struct sockaddr *)&synth, sizeof(synth)) == 0);
  CHECK(obj->peer_synthetic == 1);
  flen = make_response_frame(frame, &real, "cidr", 4, 0, 0);
  send_test_record(sv[0], frame, flen);
  CHECK(recv(sv[1], buf, sizeof(buf), 0) == 4);
  CHECK(memcmp(buf, "cidr", 4) == 0);

  CHECK(connect(sv[1], (struct sockaddr *)&other_subnet,
                sizeof(other_subnet)) == 0);
  CHECK(obj->peer_synthetic == 0);
  flen = make_response_frame(frame, &real, "drop-wrong-ip", 13, 0, 0);
  send_test_record(sv[0], frame, flen);
  flen = make_response_frame(frame, &other_subnet, "exact", 5, 0, 0);
  send_test_record(sv[0], frame, flen);
  CHECK(recv(sv[1], buf, sizeof(buf), 0) == 5);
  CHECK(memcmp(buf, "exact", 5) == 0);

  CHECK(close(sv[1]) == 0);
  CHECK(real_close(sv[0]) == 0);
  pxy_udp_synthetic_dns_refresh();
}

/* A legacy single-octet selector is still accepted as N.0.0.0/8. */
static void test_synthetic_dns_legacy_octet_selector(void) {
  int sv[2];
  struct sockaddr_in synth, outside, real;
  struct pxy_socket *obj;
  unsigned char frame[64], buf[32];
  size_t flen;

  CHECK(setenv("PXY_INTERNAL_PROXY_DNS", "1", 1) == 0);
  CHECK(setenv("PXY_INTERNAL_REMOTE_SUBNET", "225", 1) == 0);
  pxy_udp_synthetic_dns_refresh();
  CHECK(unsetenv("PXY_INTERNAL_PROXY_DNS") == 0);
  CHECK(unsetenv("PXY_INTERNAL_REMOTE_SUBNET") == 0);

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  obj = install_covered_endpoint(sv[1]);
  make_addr(&synth, "225.1.2.3", 4300);
  make_addr(&outside, "198.18.1.2", 4300);
  make_addr(&real, "127.0.0.1", 4300);

  CHECK(connect(sv[1], (struct sockaddr *)&synth, sizeof(synth)) == 0);
  CHECK(obj->peer_synthetic == 1);
  flen = make_response_frame(frame, &real, "legacy", 6, 0, 0);
  send_test_record(sv[0], frame, flen);
  CHECK(recv(sv[1], buf, sizeof(buf), 0) == 6);
  CHECK(memcmp(buf, "legacy", 6) == 0);

  CHECK(connect(sv[1], (struct sockaddr *)&outside, sizeof(outside)) == 0);
  CHECK(obj->peer_synthetic == 0);

  CHECK(close(sv[1]) == 0);
  CHECK(real_close(sv[0]) == 0);
  pxy_udp_synthetic_dns_refresh();
}

/* Kernel connected-peer BPF admission filtering: non-matching datagrams never
 * enter the endpoint queue (no poll/select readiness, immediate EAGAIN),
 * short/malformed frames are rejected at admission, and frames already queued
 * before connect/reconnect/AF_UNSPEC remain deliverable with their captured
 * source. */
static void test_kernel_connected_filter_admission_and_queue(void) {
  int sv[2];
  struct sockaddr_in a, b, wrong_ip, wrong_port, src;
  struct { sa_family_t family; } unspec = {AF_UNSPEC};
  struct pxy_socket *obj;
  struct pollfd pfd;
  unsigned char frame[64], buf[32];
  socklen_t srclen;
  size_t flen;

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  obj = install_covered_endpoint(sv[1]);
  make_addr(&a, "192.0.2.10", 5000);
  make_addr(&b, "192.0.2.11", 5001);
  make_addr(&wrong_ip, "192.0.2.11", 5000);
  make_addr(&wrong_port, "192.0.2.10", 5001);

  /* A frame queued while unconnected was already admitted before the filter
   * change, so the initial connect keeps it with its captured source. */
  flen = make_response_frame(frame, &b, "pre-connect", 11, 0, 0);
  send_test_record(sv[0], frame, flen);
  CHECK(connect(sv[1], (struct sockaddr *)&a, sizeof(a)) == 0);
  CHECK(obj->kernel_filter == 1 && obj->connected == 1 &&
        obj->state == PXY_SOCKET_CONNECTED);
  pfd.fd = sv[1];
  pfd.events = POLLIN;
  pfd.revents = 0;
  CHECK(poll(&pfd, 1, 0) == 1 && pfd.revents == POLLIN);
  memset(&src, 0, sizeof(src));
  srclen = sizeof(src);
  CHECK(recvfrom(sv[1], buf, sizeof(buf), 0, (struct sockaddr *)&src,
                 &srclen) == 11);
  CHECK(memcmp(buf, "pre-connect", 11) == 0);
  CHECK(srclen == sizeof(struct sockaddr_in) && src.sin_port == b.sin_port &&
        src.sin_addr.s_addr == b.sin_addr.s_addr);

  /* Non-matching port and IP are discarded at admission: no POLLIN and
   * MSG_DONTWAIT fails EAGAIN as if nothing arrived. */
  flen = make_response_frame(frame, &wrong_port, "drop-port", 9, 0, 0);
  send_test_record(sv[0], frame, flen);
  flen = make_response_frame(frame, &wrong_ip, "drop-ip", 7, 0, 0);
  send_test_record(sv[0], frame, flen);
  pfd.events = POLLIN;
  pfd.revents = 0;
  CHECK(poll(&pfd, 1, 0) == 0 && pfd.revents == 0);
  errno = 0;
  CHECK(recv(sv[1], buf, sizeof(buf), MSG_DONTWAIT) == -1 && IS_EAGAIN);

  /* Short and malformed frames are also rejected before readiness; a valid
   * peer frame raises POLLIN and is delivered with its source. */
  memset(frame, 0, 7);
  send_test_record(sv[0], frame, 7);
  flen = make_response_frame(frame, &a, "bad-flags", 9, 1, 0);
  send_test_record(sv[0], frame, flen);
  flen = make_response_frame(frame, &a, "bad-res", 7, 0, 1);
  send_test_record(sv[0], frame, flen);
  pfd.revents = 0;
  CHECK(poll(&pfd, 1, 0) == 0 && pfd.revents == 0);
  flen = make_response_frame(frame, &a, "peer", 4, 0, 0);
  send_test_record(sv[0], frame, flen);
  pfd.revents = 0;
  CHECK(poll(&pfd, 1, 0) == 1 && pfd.revents == POLLIN);
  memset(&src, 0, sizeof(src));
  srclen = sizeof(src);
  CHECK(recvfrom(sv[1], buf, sizeof(buf), 0, (struct sockaddr *)&src,
                 &srclen) == 4);
  CHECK(memcmp(buf, "peer", 4) == 0 && src.sin_port == a.sin_port &&
        src.sin_addr.s_addr == a.sin_addr.s_addr);

  /* A frame already queued from A survives reconnect to B and keeps A as its
   * source even though the new filter is for B. */
  flen = make_response_frame(frame, &a, "queued-old", 10, 0, 0);
  send_test_record(sv[0], frame, flen);
  CHECK(connect(sv[1], (struct sockaddr *)&b, sizeof(b)) == 0);
  CHECK(obj->kernel_filter == 1 && obj->peer.sin_port == b.sin_port &&
        obj->peer.sin_addr.s_addr == b.sin_addr.s_addr);
  pfd.revents = 0;
  CHECK(poll(&pfd, 1, 0) == 1 && pfd.revents == POLLIN);
  memset(&src, 0, sizeof(src));
  srclen = sizeof(src);
  CHECK(recvfrom(sv[1], buf, sizeof(buf), 0, (struct sockaddr *)&src,
                 &srclen) == 10);
  CHECK(memcmp(buf, "queued-old", 10) == 0 && src.sin_port == a.sin_port &&
        src.sin_addr.s_addr == a.sin_addr.s_addr);

  /* New A frames are now filtered out; B frames are admitted. */
  flen = make_response_frame(frame, &a, "new-a", 5, 0, 0);
  send_test_record(sv[0], frame, flen);
  pfd.revents = 0;
  CHECK(poll(&pfd, 1, 0) == 0 && pfd.revents == 0);
  flen = make_response_frame(frame, &b, "fresh-b", 7, 0, 0);
  send_test_record(sv[0], frame, flen);
  srclen = sizeof(src);
  CHECK(recvfrom(sv[1], buf, sizeof(buf), 0, (struct sockaddr *)&src,
                 &srclen) == 7);
  CHECK(memcmp(buf, "fresh-b", 7) == 0 && src.sin_port == b.sin_port);

  /* A queued B frame survives AF_UNSPEC detach; after disconnect any source
   * is admitted again. */
  flen = make_response_frame(frame, &b, "queued-b", 8, 0, 0);
  send_test_record(sv[0], frame, flen);
  CHECK(connect(sv[1], (struct sockaddr *)&unspec, sizeof(unspec)) == 0);
  CHECK(obj->kernel_filter == 0 && obj->connected == 0);
  pfd.revents = 0;
  CHECK(poll(&pfd, 1, 0) == 1 && pfd.revents == POLLIN);
  memset(&src, 0, sizeof(src));
  srclen = sizeof(src);
  CHECK(recvfrom(sv[1], buf, sizeof(buf), 0, (struct sockaddr *)&src,
                 &srclen) == 8);
  CHECK(memcmp(buf, "queued-b", 8) == 0 && src.sin_port == b.sin_port);
  flen = make_response_frame(frame, &a, "after-unspec", 12, 0, 0);
  send_test_record(sv[0], frame, flen);
  srclen = sizeof(src);
  CHECK(recvfrom(sv[1], buf, sizeof(buf), 0, (struct sockaddr *)&src,
                 &srclen) == 12);
  CHECK(memcmp(buf, "after-unspec", 12) == 0 && src.sin_port == a.sin_port);

  CHECK(close(sv[1]) == 0);
  CHECK(real_close(sv[0]) == 0);
}

/* Synthetic-DNS kernel filter matches the committed port only, so a reply
 * from the real IPv4 with the same port is admitted and reported verbatim. */
static void test_kernel_synthetic_port_only_filter(void) {
  int sv[2];
  struct sockaddr_in synth, real, wrong_port, src;
  struct pxy_socket *obj;
  struct pollfd pfd;
  unsigned char frame[64], buf[32];
  socklen_t srclen;
  size_t flen;

  CHECK(setenv("PXY_INTERNAL_PROXY_DNS", "1", 1) == 0);
  CHECK(setenv("PXY_INTERNAL_REMOTE_SUBNET", "198.18.0.0/15", 1) == 0);
  pxy_udp_synthetic_dns_refresh();
  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  obj = install_covered_endpoint(sv[1]);
  make_addr(&synth, "198.19.1.2", 4000);
  make_addr(&real, "127.0.0.1", 4000);
  make_addr(&wrong_port, "127.0.0.1", 4001);
  CHECK(connect(sv[1], (struct sockaddr *)&synth, sizeof(synth)) == 0);
  CHECK(obj->peer_synthetic == 1 && obj->kernel_filter == 1);

  flen = make_response_frame(frame, &wrong_port, "drop", 4, 0, 0);
  send_test_record(sv[0], frame, flen);
  pfd.fd = sv[1];
  pfd.events = POLLIN;
  pfd.revents = 0;
  CHECK(poll(&pfd, 1, 0) == 0 && pfd.revents == 0);

  flen = make_response_frame(frame, &real, "port", 4, 0, 0);
  send_test_record(sv[0], frame, flen);
  pfd.revents = 0;
  CHECK(poll(&pfd, 1, 0) == 1 && pfd.revents == POLLIN);
  memset(&src, 0, sizeof(src));
  srclen = sizeof(src);
  CHECK(recvfrom(sv[1], buf, sizeof(buf), 0, (struct sockaddr *)&src,
                 &srclen) == 4);
  CHECK(memcmp(buf, "port", 4) == 0 && src.sin_port == real.sin_port &&
        src.sin_addr.s_addr == real.sin_addr.s_addr);

  CHECK(close(sv[1]) == 0);
  CHECK(real_close(sv[0]) == 0);
  CHECK(unsetenv("PXY_INTERNAL_PROXY_DNS") == 0);
  CHECK(unsetenv("PXY_INTERNAL_REMOTE_SUBNET") == 0);
  pxy_udp_synthetic_dns_refresh();
}

static int (*test_saved_setsockopt)(int, int, int, const void *, socklen_t);
static int test_fail_setsockopt_opt;

static int test_fail_setsockopt(int fd, int level, int optname,
                                const void *optval, socklen_t optlen) {
  if (level == SOL_SOCKET && optname == test_fail_setsockopt_opt) {
    errno = EPERM;
    return -1;
  }
  return test_saved_setsockopt(fd, level, optname, optval, optlen);
}

/* setsockopt failure rollback: attach failure rolls back the automatic bind
 * reservation and leaves the previous peer/filter intact; detach failure
 * leaves the connected state and filter intact. */
static void test_kernel_filter_failure_rollback(void) {
  int sv[2];
  struct sockaddr_in a, b, src, got;
  struct { sa_family_t family; } unspec = {AF_UNSPEC};
  struct pxy_socket *obj;
  struct pollfd pfd;
  unsigned char frame[64], buf[32];
  socklen_t len, srclen;
  size_t flen;

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  obj = install_covered_endpoint(sv[1]);
  make_addr(&a, "192.0.2.20", 6000);
  make_addr(&b, "192.0.2.21", 6001);
  test_saved_setsockopt = real_setsockopt;
  test_fail_setsockopt_opt = SO_ATTACH_FILTER;
  real_setsockopt = test_fail_setsockopt;

  errno = 0;
  CHECK(connect(sv[1], (struct sockaddr *)&a, sizeof(a)) == -1);
  CHECK(errno == EPERM);
  CHECK(obj->state == PXY_SOCKET_CREATED && obj->connected == 0 &&
        obj->kernel_filter == 0 && obj->reservation_fd == -1 &&
        obj->shadow_local.sin_port == 0);
  len = sizeof(got);
  errno = 0;
  CHECK(getpeername(sv[1], (struct sockaddr *)&got, &len) == -1 &&
        errno == ENOTCONN);
  flen = make_response_frame(frame, &b, "plain", 5, 0, 0);
  send_test_record(sv[0], frame, flen);
  pfd.fd = sv[1];
  pfd.events = POLLIN;
  pfd.revents = 0;
  CHECK(poll(&pfd, 1, 0) == 1 && pfd.revents == POLLIN);
  CHECK(recv(sv[1], buf, sizeof(buf), 0) == 5 &&
        memcmp(buf, "plain", 5) == 0);

  /* A failed reconnect keeps the old A peer and filter authoritative. */
  real_setsockopt = test_saved_setsockopt;
  CHECK(connect(sv[1], (struct sockaddr *)&a, sizeof(a)) == 0);
  CHECK(obj->kernel_filter == 1 && obj->connected == 1);
  real_setsockopt = test_fail_setsockopt;
  errno = 0;
  CHECK(connect(sv[1], (struct sockaddr *)&b, sizeof(b)) == -1);
  CHECK(errno == EPERM);
  CHECK(obj->connected == 1 && obj->kernel_filter == 1 &&
        obj->peer.sin_port == a.sin_port);
  len = sizeof(got);
  CHECK(getpeername(sv[1], (struct sockaddr *)&got, &len) == 0 &&
        got.sin_port == a.sin_port);
  flen = make_response_frame(frame, &b, "drop", 4, 0, 0);
  send_test_record(sv[0], frame, flen);
  pfd.revents = 0;
  CHECK(poll(&pfd, 1, 0) == 0 && pfd.revents == 0);
  flen = make_response_frame(frame, &a, "keep-a", 6, 0, 0);
  send_test_record(sv[0], frame, flen);
  pfd.revents = 0;
  CHECK(poll(&pfd, 1, 0) == 1 && pfd.revents == POLLIN);
  CHECK(recv(sv[1], buf, sizeof(buf), 0) == 6 &&
        memcmp(buf, "keep-a", 6) == 0);

  /* A failed detach on AF_UNSPEC leaves the connected state and filter. */
  test_fail_setsockopt_opt = SO_DETACH_FILTER;
  errno = 0;
  CHECK(connect(sv[1], (struct sockaddr *)&unspec, sizeof(unspec)) == -1);
  CHECK(errno == EPERM);
  CHECK(obj->connected == 1 && obj->kernel_filter == 1 &&
        obj->peer.sin_port == a.sin_port);
  flen = make_response_frame(frame, &b, "drop2", 5, 0, 0);
  send_test_record(sv[0], frame, flen);
  pfd.revents = 0;
  CHECK(poll(&pfd, 1, 0) == 0 && pfd.revents == 0);
  flen = make_response_frame(frame, &a, "keep2", 5, 0, 0);
  send_test_record(sv[0], frame, flen);
  pfd.revents = 0;
  CHECK(poll(&pfd, 1, 0) == 1 && pfd.revents == POLLIN);
  srclen = sizeof(src);
  CHECK(recvfrom(sv[1], buf, sizeof(buf), 0, (struct sockaddr *)&src,
                 &srclen) == 5);
  CHECK(memcmp(buf, "keep2", 5) == 0);

  real_setsockopt = test_saved_setsockopt;
  CHECK(connect(sv[1], (struct sockaddr *)&b, sizeof(b)) == 0);
  CHECK(obj->peer.sin_port == b.sin_port && obj->kernel_filter == 1);
  CHECK(connect(sv[1], (struct sockaddr *)&unspec, sizeof(unspec)) == 0);
  CHECK(obj->kernel_filter == 0 && obj->connected == 0);

  CHECK(close(sv[1]) == 0);
  CHECK(real_close(sv[0]) == 0);
}

/* Direct logical connected filtering still works when no kernel filter is
 * attached (tests that set obj.connected manually). */
static void test_logical_connected_filter_fallback(void) {
  int sv[2];
  struct pxy_socket obj;
  struct sockaddr_in src, other, got;
  socklen_t gotlen;
  unsigned char frame[64], buf[32];
  size_t flen;

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  init_test_socket(&obj);
  make_addr(&src, "192.0.2.30", 7000);
  make_addr(&other, "192.0.2.31", 7001);
  obj.state = PXY_SOCKET_CONNECTED;
  obj.connected = 1;
  obj.peer = src;
  obj.kernel_filter = 0;
  flen = make_response_frame(frame, &other, "drop", 4, 0, 0);
  send_test_record(sv[0], frame, flen);
  flen = make_response_frame(frame, &src, "keep", 4, 0, 0);
  send_test_record(sv[0], frame, flen);
  memset(&got, 0, sizeof(got));
  gotlen = sizeof(got);
  CHECK(pxy_udp_recv_message(sv[1], &obj, buf, sizeof(buf), 0,
                             (struct sockaddr *)&got, &gotlen) == 4);
  CHECK(memcmp(buf, "keep", 4) == 0 && got.sin_port == src.sin_port &&
        got.sin_addr.s_addr == src.sin_addr.s_addr);
  errno = 0;
  CHECK(pxy_udp_recv_message(sv[1], &obj, buf, sizeof(buf), MSG_DONTWAIT,
                             NULL, NULL) == -1 &&
        IS_EAGAIN);
  destroy_test_socket(&obj);
  CHECK(real_close(sv[0]) == 0 && real_close(sv[1]) == 0);
}

/* The endpoint is shared across fork while shim peer state is copy-on-write:
 * the shared BPF filter is detached once at fork and both processes use
 * software filtering, so a child reconnect must keep the parent's committed
 * peer admissible in the parent, and the child's new peer admissible until it
 * exits. */
static void test_kernel_filter_fork_shared_endpoint(void) {
  int sv[2];
  struct sockaddr_in a, b, src;
  struct pxy_socket *obj;
  struct pollfd pfd;
  unsigned char frame[64], buf[32];
  socklen_t srclen;
  size_t flen;

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  obj = install_covered_endpoint(sv[1]);
  make_addr(&a, "192.0.2.40", 8000);
  make_addr(&b, "192.0.2.41", 8001);
  CHECK(connect(sv[1], (struct sockaddr *)&a, sizeof(a)) == 0);
  CHECK(obj->kernel_filter == 1);

  alarm(60);
  pid_t pid = fork();
  CHECK(pid >= 0);
  if (pid == 0) {
    CHECK_CHILD(obj->shared_filter == 1 && obj->kernel_filter == 0);
    CHECK_CHILD(connect(sv[1], (struct sockaddr *)&b, sizeof(b)) == 0);
    CHECK_CHILD(obj->shared_filter == 1 && obj->kernel_filter == 0);
    flen = make_response_frame(frame, &b, "child-b", 7, 0, 0);
    send_test_record(sv[0], frame, flen);
    srclen = sizeof(src);
    CHECK_CHILD(recvfrom(sv[1], buf, sizeof(buf), 0, (struct sockaddr *)&src,
                         &srclen) == 7);
    CHECK_CHILD(memcmp(buf, "child-b", 7) == 0);
    CHECK_CHILD(src.sin_port == b.sin_port);
    _exit(42);
  }
  int status;
  CHECK(waitpid(pid, &status, 0) == pid);
  CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 42);
  alarm(0);

  CHECK(obj->shared_filter == 1 && obj->kernel_filter == 0 &&
        obj->peer.sin_port == a.sin_port);
  flen = make_response_frame(frame, &a, "parent-a", 8, 0, 0);
  send_test_record(sv[0], frame, flen);
  pfd.fd = sv[1];
  pfd.events = POLLIN;
  pfd.revents = 0;
  CHECK(poll(&pfd, 1, 0) == 1 && pfd.revents == POLLIN);
  srclen = sizeof(src);
  CHECK(recvfrom(sv[1], buf, sizeof(buf), 0, (struct sockaddr *)&src,
                 &srclen) == 8);
  CHECK(memcmp(buf, "parent-a", 8) == 0 && src.sin_port == a.sin_port);

  CHECK(close(sv[1]) == 0);
  CHECK(real_close(sv[0]) == 0);
}

/* Deterministic parent/child byte handshakes over ordinary pipes; the shared
 * endpoint queue is only touched by the process currently testing it. */
static void fork_parent_send_byte(int fd, char value) {
  ssize_t n;
  do {
    n = real_write(fd, &value, 1);
  } while (n < 0 && errno == EINTR);
  CHECK(n == 1);
}

static void fork_parent_wait_byte(int fd, char want) {
  char got = 0;
  ssize_t n;
  do {
    n = real_read(fd, &got, 1);
  } while (n < 0 && errno == EINTR);
  CHECK(n == 1 && got == want);
}

static void fork_child_send_byte(int fd, char value) {
  ssize_t n;
  do {
    n = real_write(fd, &value, 1);
  } while (n < 0 && errno == EINTR);
  CHECK_CHILD(n == 1);
}

static void fork_child_wait_byte(int fd, char want) {
  char got = 0;
  ssize_t n;
  do {
    n = real_read(fd, &got, 1);
  } while (n < 0 && errno == EINTR);
  CHECK_CHILD(n == 1 && got == want);
}

/* (a) After fork each process enforces its own copied peer: the parent must
 * discard frames from the child's new peer and the child must discard frames
 * from the parent's peer, including MSG_PEEK skipping of non-matching and
 * malformed shared-endpoint frames. */
static void test_kernel_filter_fork_peer_isolation(void) {
  int sv[2], p2c[2], c2p[2];
  struct sockaddr_in a, b, src;
  struct pxy_socket *obj;
  unsigned char frame[64], buf[32];
  socklen_t srclen;
  size_t flen;
  int status;

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  obj = install_covered_endpoint(sv[1]);
  make_addr(&a, "192.0.2.50", 8500);
  make_addr(&b, "192.0.2.51", 8501);
  CHECK(connect(sv[1], (struct sockaddr *)&a, sizeof(a)) == 0);

  CHECK(pipe(p2c) == 0 && pipe(c2p) == 0);
  alarm(60);
  pid_t pid = fork();
  CHECK(pid >= 0);
  if (pid == 0) {
    alarm(30);
    CHECK_CHILD(real_close(p2c[1]) == 0 && real_close(c2p[0]) == 0);
    CHECK_CHILD(obj->shared_filter == 1 && obj->kernel_filter == 0);
    CHECK_CHILD(connect(sv[1], (struct sockaddr *)&b, sizeof(b)) == 0);
    CHECK_CHILD(obj->shared_filter == 1 && obj->kernel_filter == 0 &&
                obj->peer.sin_port == b.sin_port);
    fork_child_send_byte(c2p[1], 'R');
    /* The parent sends an A frame: the child's B peer must reject it. */
    fork_child_wait_byte(p2c[0], 'A');
    errno = 0;
    CHECK_CHILD(recv(sv[1], buf, sizeof(buf), MSG_DONTWAIT) == -1);
    CHECK_CHILD(IS_EAGAIN);
    fork_child_send_byte(c2p[1], 'a');
    /* Now the child sends a B frame for the parent to reject. */
    flen = make_response_frame(frame, &b, "child-b", 7, 0, 0);
    send_test_record(sv[0], frame, flen);
    fork_child_wait_byte(p2c[0], 'p');
    /* Its own B frame is still accepted and delivered. */
    flen = make_response_frame(frame, &b, "child-ok", 8, 0, 0);
    send_test_record(sv[0], frame, flen);
    CHECK_CHILD(recv(sv[1], buf, sizeof(buf), 0) == 8);
    CHECK_CHILD(memcmp(buf, "child-ok", 8) == 0);
    fork_child_send_byte(c2p[1], 'D');
    _exit(42);
  }
  CHECK(real_close(p2c[0]) == 0 && real_close(c2p[1]) == 0);
  fork_parent_wait_byte(c2p[0], 'R');
  CHECK(obj->shared_filter == 1 && obj->kernel_filter == 0 &&
        obj->connected == 1 && obj->peer.sin_port == a.sin_port);
  flen = make_response_frame(frame, &a, "parent-a", 8, 0, 0);
  send_test_record(sv[0], frame, flen);
  fork_parent_send_byte(p2c[1], 'A');
  fork_parent_wait_byte(c2p[0], 'a');
  /* The child has queued a B frame: the parent's A peer must reject it. */
  errno = 0;
  CHECK(recv(sv[1], buf, sizeof(buf), MSG_DONTWAIT) == -1);
  CHECK(IS_EAGAIN);
  fork_parent_send_byte(p2c[1], 'p');
  fork_parent_wait_byte(c2p[0], 'D');
  CHECK(waitpid(pid, &status, 0) == pid);
  CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 42);
  alarm(0);

  /* Shared software filtering with MSG_PEEK skips a non-matching source and
   * a malformed record, leaving the valid peer frame queued. */
  flen = make_response_frame(frame, &b, "drop-b", 6, 0, 0);
  send_test_record(sv[0], frame, flen);
  memset(frame, 0, 7);
  frame[6] = '?';
  send_test_record(sv[0], frame, 7);
  flen = make_response_frame(frame, &a, "peek-a", 6, 0, 0);
  send_test_record(sv[0], frame, flen);
  CHECK(recv(sv[1], buf, sizeof(buf), MSG_PEEK) == 6);
  CHECK(memcmp(buf, "peek-a", 6) == 0);
  srclen = sizeof(src);
  CHECK(recvfrom(sv[1], buf, sizeof(buf), 0, (struct sockaddr *)&src,
                 &srclen) == 6);
  CHECK(memcmp(buf, "peek-a", 6) == 0 && src.sin_port == a.sin_port);
  errno = 0;
  CHECK(recv(sv[1], buf, sizeof(buf), MSG_DONTWAIT) == -1);
  CHECK(IS_EAGAIN);

  CHECK(real_close(p2c[1]) == 0 && real_close(c2p[0]) == 0);
  CHECK(close(sv[1]) == 0);
  CHECK(real_close(sv[0]) == 0);
}

/* (b) connect(AF_UNSPEC) in the child clears only its own peer: the parent
 * stays connected to A and must still reject arbitrary sources even though
 * the shared filter was detached and the child now accepts any source. */
static void test_kernel_filter_fork_child_disconnect(void) {
  int sv[2], p2c[2], c2p[2];
  struct sockaddr_in a, arbitrary, src;
  struct { sa_family_t family; } unspec = {AF_UNSPEC};
  struct pxy_socket *obj;
  unsigned char frame[64], buf[32];
  socklen_t srclen;
  size_t flen;
  int status;

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  obj = install_covered_endpoint(sv[1]);
  make_addr(&a, "192.0.2.60", 8600);
  make_addr(&arbitrary, "198.51.100.60", 9600);
  CHECK(connect(sv[1], (struct sockaddr *)&a, sizeof(a)) == 0);

  CHECK(pipe(p2c) == 0 && pipe(c2p) == 0);
  alarm(60);
  pid_t pid = fork();
  CHECK(pid >= 0);
  if (pid == 0) {
    alarm(30);
    CHECK_CHILD(real_close(p2c[1]) == 0 && real_close(c2p[0]) == 0);
    CHECK_CHILD(obj->shared_filter == 1 && obj->kernel_filter == 0);
    CHECK_CHILD(connect(sv[1], (struct sockaddr *)&unspec,
                        sizeof(unspec)) == 0);
    CHECK_CHILD(obj->shared_filter == 1 && obj->kernel_filter == 0 &&
                obj->connected == 0 &&
                obj->state == PXY_SOCKET_DISCONNECTED);
    fork_child_send_byte(c2p[1], 'R');
    fork_child_wait_byte(p2c[0], 'p');
    /* Disconnected in the child: any source is accepted there. */
    flen = make_response_frame(frame, &arbitrary, "child-any", 9, 0, 0);
    send_test_record(sv[0], frame, flen);
    CHECK_CHILD(recv(sv[1], buf, sizeof(buf), 0) == 9);
    CHECK_CHILD(memcmp(buf, "child-any", 9) == 0);
    fork_child_send_byte(c2p[1], 'D');
    _exit(42);
  }
  CHECK(real_close(p2c[0]) == 0 && real_close(c2p[1]) == 0);
  fork_parent_wait_byte(c2p[0], 'R');
  CHECK(obj->shared_filter == 1 && obj->kernel_filter == 0 &&
        obj->connected == 1 && obj->peer.sin_port == a.sin_port);
  /* The child's detach must not make the parent accept arbitrary sources. */
  flen = make_response_frame(frame, &arbitrary, "parent-arb", 10, 0, 0);
  send_test_record(sv[0], frame, flen);
  errno = 0;
  CHECK(recv(sv[1], buf, sizeof(buf), MSG_DONTWAIT) == -1);
  CHECK(IS_EAGAIN);
  fork_parent_send_byte(p2c[1], 'p');
  fork_parent_wait_byte(c2p[0], 'D');
  CHECK(waitpid(pid, &status, 0) == pid);
  CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 42);
  alarm(0);

  /* The parent's own peer frame is still delivered. */
  flen = make_response_frame(frame, &a, "parent-a", 8, 0, 0);
  send_test_record(sv[0], frame, flen);
  srclen = sizeof(src);
  CHECK(recvfrom(sv[1], buf, sizeof(buf), 0, (struct sockaddr *)&src,
                 &srclen) == 8);
  CHECK(memcmp(buf, "parent-a", 8) == 0 && src.sin_port == a.sin_port);

  CHECK(real_close(p2c[1]) == 0 && real_close(c2p[0]) == 0);
  CHECK(close(sv[1]) == 0);
  CHECK(real_close(sv[0]) == 0);
}

/* (c) A parent reconnect must not replace the shared kernel filter with one
 * that drops the child's own peer frames; each process software-filters its
 * own reconnect while the other keeps receiving from its peer. */
static void test_kernel_filter_fork_parent_reconnect(void) {
  int sv[2], p2c[2], c2p[2];
  struct sockaddr_in a, b, c, src;
  struct pxy_socket *obj;
  struct pollfd pfd;
  unsigned char frame[64], buf[32];
  socklen_t srclen;
  size_t flen;
  int status;

  CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
  obj = install_covered_endpoint(sv[1]);
  make_addr(&a, "192.0.2.70", 8700);
  make_addr(&b, "192.0.2.71", 8701);
  make_addr(&c, "192.0.2.72", 8702);
  CHECK(connect(sv[1], (struct sockaddr *)&a, sizeof(a)) == 0);

  CHECK(pipe(p2c) == 0 && pipe(c2p) == 0);
  alarm(60);
  pid_t pid = fork();
  CHECK(pid >= 0);
  if (pid == 0) {
    alarm(30);
    CHECK_CHILD(real_close(p2c[1]) == 0 && real_close(c2p[0]) == 0);
    CHECK_CHILD(connect(sv[1], (struct sockaddr *)&b, sizeof(b)) == 0);
    CHECK_CHILD(obj->shared_filter == 1 && obj->kernel_filter == 0 &&
                obj->peer.sin_port == b.sin_port);
    fork_child_send_byte(c2p[1], 'R');
    fork_child_wait_byte(p2c[0], 'F');
    /* The parent reconnected to C and queued a frame from the child's peer B:
     * the child must still receive it with readable readiness. */
    pfd.fd = sv[1];
    pfd.events = POLLIN;
    pfd.revents = 0;
    CHECK_CHILD(poll(&pfd, 1, 2000) == 1);
    CHECK_CHILD((pfd.revents & POLLIN) != 0);
    CHECK_CHILD(recv(sv[1], buf, sizeof(buf), 0) == 9);
    CHECK_CHILD(memcmp(buf, "child-own", 9) == 0);
    fork_child_send_byte(c2p[1], 'D');
    _exit(42);
  }
  CHECK(real_close(p2c[0]) == 0 && real_close(c2p[1]) == 0);
  fork_parent_wait_byte(c2p[0], 'R');
  CHECK(connect(sv[1], (struct sockaddr *)&c, sizeof(c)) == 0);
  CHECK(obj->shared_filter == 1 && obj->kernel_filter == 0 &&
        obj->connected == 1 && obj->peer.sin_port == c.sin_port);
  flen = make_response_frame(frame, &b, "child-own", 9, 0, 0);
  send_test_record(sv[0], frame, flen);
  fork_parent_send_byte(p2c[1], 'F');
  fork_parent_wait_byte(c2p[0], 'D');
  CHECK(waitpid(pid, &status, 0) == pid);
  CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 42);
  alarm(0);

  flen = make_response_frame(frame, &c, "parent-c", 8, 0, 0);
  send_test_record(sv[0], frame, flen);
  srclen = sizeof(src);
  CHECK(recvfrom(sv[1], buf, sizeof(buf), 0, (struct sockaddr *)&src,
                 &srclen) == 8);
  CHECK(memcmp(buf, "parent-c", 8) == 0 && src.sin_port == c.sin_port);

  CHECK(real_close(p2c[1]) == 0 && real_close(c2p[0]) == 0);
  CHECK(close(sv[1]) == 0);
  CHECK(real_close(sv[0]) == 0);
}

/* Minimal fake control broker for the TCP connect() flag tests. It reads one
 * 264-byte request per connection and replies OK with a Unix stream endpoint
 * attached through SCM_RIGHTS, matching the real broker's wire layout. */
struct fake_tcp_broker {
  char path[sizeof(((struct sockaddr_un *)0)->sun_path)];
  int listen_fd;
  int endpoint_fd;
  int connections;
  int failed;
  pthread_t thread;
};

static void *fake_tcp_broker_main(void *arg) {
  struct fake_tcp_broker *b = arg;
  for (int i = 0; i < b->connections; i++) {
    int conn = accept(b->listen_fd, NULL, NULL);
    if (conn < 0) {
      b->failed = 1;
      return NULL;
    }
    unsigned char req[MESSAGE_SIZE], reply[MESSAGE_SIZE] = {0};
    size_t done = 0;
    while (done < sizeof(req)) {
      ssize_t n = recv(conn, req + done, sizeof(req) - done, 0);
      if (n < 0 && errno == EINTR)
        continue;
      if (n <= 0) {
        b->failed = 1;
        close(conn);
        return NULL;
      }
      done += (size_t)n;
    }
    struct iovec iov = {reply, sizeof(reply)};
    char control[CMSG_SPACE(sizeof(int))];
    struct msghdr msg = {0};
    memset(control, 0, sizeof(control));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control;
    msg.msg_controllen = sizeof(control);
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cmsg), &b->endpoint_fd, sizeof(int));
    ssize_t sent = sendmsg(conn, &msg, 0);
    close(conn);
    if (sent != (ssize_t)sizeof(reply)) {
      b->failed = 1;
      return NULL;
    }
  }
  return NULL;
}

static void fake_tcp_broker_start(struct fake_tcp_broker *b, int connections) {
  static int sequence;
  struct sockaddr_un addr = {0};
  memset(b, 0, sizeof(*b));
  b->connections = connections;
  b->listen_fd = real_socket(AF_UNIX, SOCK_STREAM, 0);
  CHECK(b->listen_fd >= 0);
  b->endpoint_fd = real_socket(AF_UNIX, SOCK_STREAM, 0);
  CHECK(b->endpoint_fd >= 0);
  snprintf(b->path, sizeof(b->path), "/tmp/pxy-fake-broker-%d-%d.sock",
           (int)getpid(), sequence++);
  CHECK(unlink(b->path) == 0 || errno == ENOENT);
  addr.sun_family = AF_UNIX;
  strncpy(addr.sun_path, b->path, sizeof(addr.sun_path) - 1);
  CHECK(bind(b->listen_fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
  CHECK(listen(b->listen_fd, connections) == 0);
  CHECK(setenv("PXY_SOCKET", b->path, 1) == 0);
  CHECK(pthread_create(&b->thread, NULL, fake_tcp_broker_main, b) == 0);
}

static void fake_tcp_broker_stop(struct fake_tcp_broker *b) {
  CHECK(pthread_join(b->thread, NULL) == 0);
  CHECK(!b->failed);
  CHECK(unsetenv("PXY_SOCKET") == 0);
  CHECK(close(b->listen_fd) == 0);
  CHECK(close(b->endpoint_fd) == 0);
  CHECK(unlink(b->path) == 0);
}

static int (*saved_fcntl_impl)(int, int, ...);
static int fail_fcntl_setfl;
static int fail_fcntl_errno;

static int failing_fcntl(int fd, int cmd, ...) {
  va_list ap;
  va_start(ap, cmd);
  unsigned long arg = va_arg(ap, unsigned long);
  va_end(ap);
  if (fail_fcntl_setfl && cmd == F_SETFL) {
    errno = fail_fcntl_errno;
    return -1;
  }
  return saved_fcntl_impl(fd, cmd, arg);
}

/* Replacing fd must preserve O_NONBLOCK and FD_CLOEXEC for every combination,
 * including clearing FD_CLOEXEC after the broker's SCM_RIGHTS handoff set it. */
static void test_tcp_connect_flags(void) {
  struct fake_tcp_broker broker;
  struct sockaddr_in target;
  make_addr(&target, "192.0.2.1", 443);
  fake_tcp_broker_start(&broker, 4);
  for (int nonblock = 0; nonblock <= 1; nonblock++) {
    for (int cloexec = 0; cloexec <= 1; cloexec++) {
      int fd = socket(AF_INET, SOCK_STREAM, 0);
      CHECK(fd >= 0);
      int flags = fcntl(fd, F_GETFL);
      CHECK(flags >= 0);
      CHECK(fcntl(fd, F_SETFL, nonblock ? (flags | O_NONBLOCK)
                                        : (flags & ~O_NONBLOCK)) == 0);
      int fdflags = fcntl(fd, F_GETFD);
      CHECK(fdflags >= 0);
      CHECK(fcntl(fd, F_SETFD, cloexec ? (fdflags | FD_CLOEXEC)
                                       : (fdflags & ~FD_CLOEXEC)) == 0);
      CHECK(connect(fd, (struct sockaddr *)&target, sizeof(target)) == 0);
      CHECK((fcntl(fd, F_GETFL) & O_NONBLOCK) ==
            (nonblock ? O_NONBLOCK : 0));
      CHECK((fcntl(fd, F_GETFD) & FD_CLOEXEC) ==
            (cloexec ? FD_CLOEXEC : 0));
      CHECK(close(fd) == 0);
    }
  }
  fake_tcp_broker_stop(&broker);
}

/* A failure applying flags must leave the application's descriptor intact,
 * not replaced with the broker endpoint, and preserve the fcntl errno. */
static void test_tcp_connect_fcntl_failure_preserves_fd(void) {
  struct fake_tcp_broker broker;
  struct sockaddr_in target;
  struct stat before, after;
  make_addr(&target, "192.0.2.2", 443);
  fake_tcp_broker_start(&broker, 1);
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  CHECK(fd >= 0);
  int flags = fcntl(fd, F_GETFL);
  CHECK(flags >= 0);
  CHECK(fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0);
  CHECK(fcntl(fd, F_SETFD, FD_CLOEXEC) == 0);
  CHECK(fstat(fd, &before) == 0);

  int (*original)(int, int, ...) = real_fcntl;
  saved_fcntl_impl = original;
  real_fcntl = failing_fcntl;
  fail_fcntl_setfl = 1;
  fail_fcntl_errno = EINVAL;
  errno = 0;
  int result = connect(fd, (struct sockaddr *)&target, sizeof(target));
  int error = errno;
  fail_fcntl_setfl = 0;
  real_fcntl = original;
  CHECK(result == -1 && error == EINVAL);

  CHECK(fstat(fd, &after) == 0);
  CHECK(before.st_dev == after.st_dev && before.st_ino == after.st_ino);
  CHECK(fcntl(fd, F_GETFL) & O_NONBLOCK);
  CHECK(fcntl(fd, F_GETFD) & FD_CLOEXEC);
  CHECK(close(fd) == 0);
  fake_tcp_broker_stop(&broker);
}

/* Stage 3.5/12.8: a hook pins (fd, generation, object_id, obj), releases the
 * table lock, and must revalidate before using the pinned identity for I/O or
 * applying/committing state. The fake real_* seams below retarget the covered
 * fd to a different covered socket object at deterministic points inside the
 * hooked calls: during send autobind (between pin and frame write), after the
 * kernel timeout probe (between pin and shadow commit), and at receive entry
 * (before the endpoint read). Before revalidation these deliver an old-object
 * frame to the new object's endpoint or commit old-object state after dup2. */
struct retarget_hook_state {
  int target;
  int source;
  int armed;
  int triggered;
};

static struct retarget_hook_state test_retarget_hook;
static int (*test_saved_real_bind)(int, const struct sockaddr *, socklen_t);
static int (*test_saved_real_getsockopt)(int, int, int, void *, socklen_t *);
static ssize_t (*test_saved_real_recvfrom)(int, void *, size_t, int,
                                           struct sockaddr *, socklen_t *);

static void test_retarget_now(void) {
  int saved = errno;
  if (test_retarget_hook.armed) {
    test_retarget_hook.armed = 0;
    test_retarget_hook.triggered = 1;
    CHECK(dup2(test_retarget_hook.source, test_retarget_hook.target) ==
          test_retarget_hook.target);
  }
  errno = saved;
}

static int test_retarget_bind_seam(int fd, const struct sockaddr *addr,
                                   socklen_t len) {
  if (fd != test_retarget_hook.target)
    test_retarget_now();
  return test_saved_real_bind(fd, addr, len);
}

static int test_retarget_getsockopt_seam(int fd, int level, int optname,
                                         void *optval, socklen_t *optlen) {
  int result = test_saved_real_getsockopt(fd, level, optname, optval, optlen);
  int saved = errno;
  test_retarget_now();
  errno = saved;
  return result;
}

static ssize_t test_retarget_recvfrom_seam(int fd, void *buf, size_t len,
                                           int flags, struct sockaddr *addr,
                                           socklen_t *addrlen) {
  if (fd == test_retarget_hook.target)
    test_retarget_now();
  return test_saved_real_recvfrom(fd, buf, len, flags, addr, addrlen);
}

static void test_pinned_ref_revalidation_retarget(void) {
  int slots_base = count_covered_slots();
  size_t objects_base = count_objects();

  /* Direct identity check: the pinned tuple stops being valid as soon as the
   * fd number is retargeted to another covered object, even though the old
   * object stays alive through its pin and any duplicate. */
  {
    int sv[2], tv[2];
    struct pxy_fd_ref ref;
    struct pxy_socket *obj_a, *obj_b;
    CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
    CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, tv) == 0);
    obj_a = install_covered_endpoint(sv[1]);
    obj_b = install_covered_endpoint(tv[1]);
    CHECK(pxy_table_pin(tv[1], &ref) == 1);
    CHECK(ref.obj == obj_b && pxy_fd_ref_valid(&ref));
    CHECK(dup2(sv[1], tv[1]) == tv[1]);
    CHECK(!pxy_fd_ref_valid(&ref));
    pxy_fd_ref_unpin(&ref);
    CHECK(slot_snapshot(tv[1]).obj == obj_a);
    CHECK(close(tv[1]) == 0 && close(sv[1]) == 0);
    CHECK(real_close(sv[0]) == 0 && real_close(tv[0]) == 0);
  }

  /* Send: retarget during the automatic-bind reservation path, after the pin
   * and before the frame write. The send must fail EBADF and the frame built
   * from the old object's peer must not enter the new object's endpoint, nor
   * may the old object commit a reservation it never queued for. */
  {
    int sa[2], sb[2], keep_a;
    struct pxy_socket *obj_a, *obj_b;
    struct sockaddr_in peer_a, peer_b, got;
    socklen_t len;
    CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sa) == 0);
    CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sb) == 0);
    obj_a = install_covered_endpoint(sa[1]);
    obj_b = install_covered_endpoint(sb[1]);
    make_addr(&peer_a, "192.0.2.11", 1111);
    make_addr(&peer_b, "192.0.2.22", 2222);
    connect_test_socket(obj_a, &peer_a);
    connect_test_socket(obj_b, &peer_b);
    keep_a = dup(sa[1]);
    CHECK(keep_a >= 0);

    test_retarget_hook = (struct retarget_hook_state){
        .target = sa[1], .source = sb[1], .armed = 1};
    test_saved_real_bind = real_bind;
    real_bind = test_retarget_bind_seam;
    errno = 0;
    CHECK(send(sa[1], "old", 3, 0) == -1 && errno == EBADF);
    real_bind = test_saved_real_bind;
    CHECK(test_retarget_hook.triggered && !test_retarget_hook.armed);
    expect_endpoint_empty(sa[0]);
    expect_endpoint_empty(sb[0]);

    memset(&got, 0, sizeof(got));
    len = sizeof(got);
    CHECK(getsockname(keep_a, (struct sockaddr *)&got, &len) == 0);
    CHECK(got.sin_family == AF_INET && got.sin_port == 0 &&
          got.sin_addr.s_addr == htonl(INADDR_ANY));
    len = sizeof(got);
    CHECK(getpeername(keep_a, (struct sockaddr *)&got, &len) == 0);
    CHECK(memcmp(&got, &peer_a, sizeof(got)) == 0);
    len = sizeof(got);
    CHECK(getpeername(sa[1], (struct sockaddr *)&got, &len) == 0);
    CHECK(memcmp(&got, &peer_b, sizeof(got)) == 0);

    CHECK(close(keep_a) == 0 && close(sa[1]) == 0 && close(sb[1]) == 0);
    CHECK(real_close(sa[0]) == 0 && real_close(sb[0]) == 0);
  }

  /* setsockopt(SO_RCVTIMEO): retarget after the kernel probe and before the
   * shadow commit. The call must fail EBADF without recording the applied
   * timeout on either the old or the new object. */
  {
    int ta[2], tb[2], keep_a, value;
    struct timeval tv = {0, 123000}, got;
    socklen_t len;
    CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, ta) == 0);
    CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, tb) == 0);
    CHECK(install_covered_endpoint(ta[1]) != NULL);
    CHECK(install_covered_endpoint(tb[1]) != NULL);
    keep_a = dup(ta[1]);
    CHECK(keep_a >= 0);

    test_retarget_hook = (struct retarget_hook_state){
        .target = ta[1], .source = tb[1], .armed = 1};
    test_saved_real_getsockopt = real_getsockopt;
    real_getsockopt = test_retarget_getsockopt_seam;
    errno = 0;
    CHECK(setsockopt(ta[1], SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) == -1 &&
          errno == EBADF);
    real_getsockopt = test_saved_real_getsockopt;
    CHECK(test_retarget_hook.triggered && !test_retarget_hook.armed);

    len = sizeof(got);
    CHECK(getsockopt(keep_a, SOL_SOCKET, SO_RCVTIMEO, &got, &len) == 0);
    CHECK(len == sizeof(got) && got.tv_sec == 0 && got.tv_usec == 0);
    len = sizeof(got);
    CHECK(getsockopt(ta[1], SOL_SOCKET, SO_RCVTIMEO, &got, &len) == 0);
    CHECK(len == sizeof(got) && got.tv_sec == 0 && got.tv_usec == 0);
    /* The new object at ta[1] still reports its own logical identity. */
    len = sizeof(value);
    CHECK(getsockopt(ta[1], SOL_SOCKET, SO_TYPE, &value, &len) == 0);
    CHECK(len == sizeof(value) && value == SOCK_DGRAM);

    CHECK(close(keep_a) == 0 && close(ta[1]) == 0 && close(tb[1]) == 0);
    CHECK(real_close(ta[0]) == 0 && real_close(tb[0]) == 0);
  }

  /* Receive: retarget at receive entry, before the endpoint read. The frame
   * queued on the new object's endpoint must not be reported through the old
   * object's state; MSG_PEEK leaves it queued for the new descriptor. */
  {
    int ra[2], rb[2];
    struct pxy_socket *obj_a, *obj_b;
    struct sockaddr_in src_b, got;
    socklen_t gotlen;
    unsigned char frame[64], buf[32];
    size_t flen;
    CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, ra) == 0);
    CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, rb) == 0);
    obj_a = install_covered_endpoint(ra[1]);
    obj_b = install_covered_endpoint(rb[1]);
    (void)obj_a;
    (void)obj_b;
    make_addr(&src_b, "192.0.2.99", 9999);
    flen = make_response_frame(frame, &src_b, "from-b", 6, 0, 0);
    send_test_record(rb[0], frame, flen);

    test_retarget_hook = (struct retarget_hook_state){
        .target = ra[1], .source = rb[1], .armed = 1};
    test_saved_real_recvfrom = real_recvfrom;
    real_recvfrom = test_retarget_recvfrom_seam;
    memset(buf, 0xCC, sizeof(buf));
    memset(&got, 0xAA, sizeof(got));
    gotlen = sizeof(got);
    errno = 0;
    CHECK(recvfrom(ra[1], buf, sizeof(buf), MSG_PEEK, (struct sockaddr *)&got,
                   &gotlen) == -1 &&
          errno == EBADF);
    real_recvfrom = test_saved_real_recvfrom;
    CHECK(test_retarget_hook.triggered && !test_retarget_hook.armed);
    CHECK(buf[0] == 0xCC && buf[1] == 0xCC);
    CHECK(gotlen == sizeof(got));
    for (size_t i = 0; i < sizeof(got); i++)
      CHECK(((unsigned char *)&got)[i] == 0xAA);
    CHECK(gotlen == sizeof(got));

    memset(buf, 0, sizeof(buf));
    memset(&got, 0, sizeof(got));
    gotlen = sizeof(got);
    CHECK(recvfrom(ra[1], buf, sizeof(buf), 0, (struct sockaddr *)&got,
                   &gotlen) == 6);
    CHECK(memcmp(buf, "from-b", 6) == 0);
    CHECK(gotlen == sizeof(got) && got.sin_family == AF_INET &&
          got.sin_port == src_b.sin_port &&
          got.sin_addr.s_addr == src_b.sin_addr.s_addr);

    CHECK(close(ra[1]) == 0 && close(rb[1]) == 0);
    CHECK(real_close(ra[0]) == 0 && real_close(rb[0]) == 0);
  }

  CHECK(count_covered_slots() == slots_base);
  CHECK(count_objects() == objects_base);
}

int main(int argc, char **argv) {
  /* Register the third-party child handler before initialize() registers
   * pxy's atfork handlers so it runs first in fork children. */
  atomic_store_explicit(&fork_order_handler_active, 0, memory_order_relaxed);
  atomic_store_explicit(&fork_order_handler_ran, 0, memory_order_relaxed);
  CHECK(pthread_atfork(NULL, NULL, fork_order_third_party_child) == 0);
  initialize();
  CHECK(real_sendmsg != NULL);
  /* Stage 13.1 watchdog: an unexpected blocking regression must kill the
   * run (SIGALRM default action) instead of stalling the suite forever. */
  alarm(180);
  /* Re-exec'd child images for the Stage 12.7 exec tests: a fresh program
   * image with a fresh shim constructor and empty table. */
  if (argc >= 3 && !strcmp(argv[1], "udp-exec-uncovered"))
    exec_child_uncovered(atoi(argv[2]));
  if (argc >= 3 && !strcmp(argv[1], "udp-exec-cloexec"))
    exec_child_cloexec(atoi(argv[2]));
  test_build_valid();
  test_build_errors();
  test_send_roundtrip();
  test_send_eintr_and_short_record();
  test_send_errors_and_flags();
  test_recv_message_address_and_payload();
  test_recv_message_flags_and_short_buffers();
  test_recv_message_malformed_filter_and_eof();
  test_recv_eintr_retry();
  test_signal_interrupts_recv();
  test_signal_interrupts_send();
  test_oversized_records_skipped();
  test_peek_keeps_datagram_and_source();
  test_trunc_reports_full_length();
  test_dontwait_independent_of_nonblock();
  test_nonblock_contract();
  test_poll_select_readiness();
  test_epoll_readiness();
  test_zero_length_datagrams();
  test_short_buffer_keeps_next_datagram();
  test_unsupported_flags_rejected_before_io();
  test_mmsg_covered_reject_and_native_passthrough();
  test_uncovered_calls_no_bypass();
  test_send_never_raises_sigpipe();
  test_sendmsg_refuses_ancillary_data();
  test_recvmsg_reports_no_ancillary_data();
  test_getsockname_bind_states();
  test_getpeername_peer_states();
  test_name_length_conventions();
  test_name_dispatch_and_bad_fds();
  test_sockopts_identity();
  test_sockopts_so_error();
  test_sockopts_timeouts();
  test_sockopts_shadowed_bind_options();
  test_sockopts_unsupported_explicit_errors();
  test_sockopts_dispatch_and_bad_fds();
  test_bind_arguments_and_uncovered();
  test_bind_recorded_lifetime();
  test_bind_kernel_errors_rollback();
  test_bind_options_on_reservation();
  test_bind_reservation_socket_hidden();
  test_autobind_on_connect();
  test_autobind_on_send_and_rollback();
  test_broadcast_detection();
  test_broadcast_send_requires_sockopt();
  test_broadcast_connect_requires_sockopt();
  test_bind_teardown_releases_port();
  test_dup_shares_object();
  test_dup2_dup3_semantics();
  test_dup_concurrency();
  test_close_shared_object_lifecycle();
  test_close_concurrent_io();
  test_close_serializes_hooks();
  test_reuse_after_covered_close();
  test_reuse_across_types();
  test_close_foreign_and_reuse();
  test_concurrent_close_send_reuse();
  test_fork_child_state_and_independence();
  test_fork_recomputes_pinned_refs();
  test_fork_multithreaded_no_deadlock();
  test_fork_race_in_flight_close();
  test_fork_atfork_child_hook_order();
  test_fork_lazy_recovery_raw_syscall();
  test_fork_prepare_without_child_handler();
  test_exec_keeps_uncovered_fd();
  test_exec_closes_cloexec_fd();
  test_synthetic_dns_connected_filter();
  test_synthetic_dns_snapshot_survives_unset();
  test_synthetic_dns_nondefault_subnet();
  test_synthetic_dns_legacy_octet_selector();
  test_kernel_connected_filter_admission_and_queue();
  test_kernel_synthetic_port_only_filter();
  test_kernel_filter_failure_rollback();
  test_logical_connected_filter_fallback();
  test_kernel_filter_fork_shared_endpoint();
  test_kernel_filter_fork_peer_isolation();
  test_kernel_filter_fork_child_disconnect();
  test_kernel_filter_fork_parent_reconnect();
  test_tcp_connect_flags();
  test_tcp_connect_fcntl_failure_preserves_fd();
  test_pinned_ref_revalidation_retarget();
  printf("udp frame helper tests: ok\n");
  return 0;
}
