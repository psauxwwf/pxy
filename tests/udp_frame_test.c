/* Offline checks for the Stage 11.1 outbound UDP IPC frame helpers.
 * Includes the shim source directly to reach its internal static helpers. */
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

  /* Endpoint EOF is ECONNRESET, not a zero-length datagram. */
  CHECK(real_close(sv[0]) == 0);
  errno = 0;
  CHECK(pxy_udp_recv_message(sv[1], &obj, out, sizeof(out), 0, NULL, NULL) ==
        -1);
  CHECK(errno == ECONNRESET);

  destroy_test_socket(&obj);
  CHECK(real_close(sv[1]) == 0);
}

int main(void) {
  initialize();
  CHECK(real_sendmsg != NULL);
  test_build_valid();
  test_build_errors();
  test_send_roundtrip();
  test_send_eintr_and_short_record();
  test_send_errors_and_flags();
  test_recv_message_address_and_payload();
  test_recv_message_flags_and_short_buffers();
  test_recv_message_malformed_filter_and_eof();
  printf("udp frame helper tests: ok\n");
  return 0;
}
