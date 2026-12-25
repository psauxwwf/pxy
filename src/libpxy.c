/*
 * Minimal libc interposition and Unix descriptor handoff.
 * Proxy selection, DNS state, config parsing and protocols live in Go.
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <unistd.h>

/* Protocol v1: fixed 264-byte messages, network byte order for fixed fields.
 * ConnectUDP request: [version, opcode, port BE, IPv4, unused/zero 256 bytes];
 * zero port/IP means no initial default destination. */
enum {
  PROTOCOL_VERSION = 1,
  MESSAGE_SIZE = 264,
  OP_CONNECT = 1,
  OP_RESOLVE = 2,
  OP_REVERSE = 3,
  OP_CONNECT_UDP = 4,
  OP_LIFETIME = 5
};
enum { STATUS_OK = 0, STATUS_DIRECT = 1, STATUS_FAILED = 2 };

/* UDP association frame header on the Unix SOCK_SEQPACKET endpoint: 8 bytes
 * followed by payload (which may be empty):
 *   [flags:1, reserved:1, port:2 big-endian, IPv4:4]
 * App -> broker: flags is UDP_FLAG_DEST, port/IPv4 are the datagram
 * destination. Broker -> app: flags and reserved are 0, port/IPv4 are the
 * datagram source. Ports are 16-bit network byte order in both directions. */
enum {
  UDP_FRAME_HEADER_SIZE = 8,
  UDP_FLAG_DEST = 1,
  UDP_MAX_PAYLOAD = 65507,
  UDP_MAX_FRAME = 65515,
  UDP_MAX_DATAGRAM = 65536
};
#ifndef IOV_MAX
#define IOV_MAX 1024
#endif

/* Compact per-process table of activated DNS-UDP descriptors. Only fd ->
 * peer/connected state is kept; no refcounting, dup or fork emulation. */
struct pxy_udp_state {
  int active;
  int connected;
  struct sockaddr_in peer;
};

struct pxy_table {
  pthread_mutex_t lock;
  struct pxy_udp_state *fds;
  size_t nfds;
};

static struct pxy_table table = {.lock = PTHREAD_MUTEX_INITIALIZER};
/* PID owning the current table lock. Zero until initialize() runs; fork
 * children rebuild lazily (or eagerly via the atfork child handler). */
static _Atomic pid_t owner_pid;

static pthread_once_t once = PTHREAD_ONCE_INIT;
static int (*real_connect)(int, const struct sockaddr *, socklen_t);
static int (*real_getaddrinfo)(const char *, const char *,
                               const struct addrinfo *, struct addrinfo **);
static void (*real_freeaddrinfo)(struct addrinfo *);
static struct hostent *(*real_gethostbyname)(const char *);
static struct hostent *(*real_gethostbyaddr)(const void *, socklen_t, int);
static int (*real_getnameinfo)(const struct sockaddr *, socklen_t, char *,
                               socklen_t, char *, socklen_t, int);
static int (*real_socket)(int, int, int);
static int (*real_close)(int);
static int (*real_dup3)(int, int, int);
static int (*real_fcntl)(int, int, ...);
static ssize_t (*real_sendto)(int, const void *, size_t, int,
                              const struct sockaddr *, socklen_t);
static ssize_t (*real_recvfrom)(int, void *, size_t, int, struct sockaddr *,
                                socklen_t *);
static ssize_t (*real_sendmsg)(int, const struct msghdr *, int);
static ssize_t (*real_recvmsg)(int, struct msghdr *, int);
static ssize_t (*real_send)(int, const void *, size_t, int);
static ssize_t (*real_recv)(int, void *, size_t, int);
static int (*real_getpeername)(int, struct sockaddr *, socklen_t *);
static int (*real_getsockopt)(int, int, int, void *, socklen_t *);

static void *symbol(const char *name) {
  void *p = dlsym(RTLD_NEXT, name);
  if (!p) {
    const char message[] = "[pxy] cannot load libc symbols\n";
    (void)!syscall(SYS_write, STDERR_FILENO, message, sizeof(message) - 1);
    _exit(127);
  }
  return p;
}

static void pxy_state_init(void);

static void initialize(void) {
  real_connect = symbol("connect");
  real_getaddrinfo = symbol("getaddrinfo");
  real_freeaddrinfo = symbol("freeaddrinfo");
  real_gethostbyname = symbol("gethostbyname");
  real_gethostbyaddr = symbol("gethostbyaddr");
  real_getnameinfo = symbol("getnameinfo");
  real_socket = symbol("socket");
  real_close = symbol("close");
  real_dup3 = symbol("dup3");
  real_fcntl = symbol("fcntl");
  real_sendto = symbol("sendto");
  real_recvfrom = symbol("recvfrom");
  real_sendmsg = symbol("sendmsg");
  real_recvmsg = symbol("recvmsg");
  real_send = symbol("send");
  real_recv = symbol("recv");
  real_getpeername = symbol("getpeername");
  real_getsockopt = symbol("getsockopt");
  /* pthread_once() re-runs initialize() in a fork child; keep the inherited
   * nonzero owner_pid so pxy_enter() still recovers the child state. */
  if (atomic_load_explicit(&owner_pid, memory_order_relaxed) == 0)
    atomic_store_explicit(&owner_pid, getpid(), memory_order_release);
  pxy_state_init();
}

/* ---- Compact DNS-UDP descriptor table ---- */

static int pxy_table_reserve_locked(size_t needed) {
  size_t target;
  struct pxy_udp_state *grown;
  if (needed <= table.nfds)
    return 0;
  if (needed > SIZE_MAX / sizeof(*grown)) {
    errno = ENOMEM;
    return -1;
  }
  target = table.nfds ? table.nfds : 32;
  while (target < needed) {
    if (target > SIZE_MAX / 2) {
      target = needed;
      break;
    }
    target *= 2;
  }
  if (target > SIZE_MAX / sizeof(*grown)) {
    errno = ENOMEM;
    return -1;
  }
  grown = realloc(table.fds, target * sizeof(*grown));
  if (!grown) {
    errno = ENOMEM;
    return -1;
  }
  memset(grown + table.nfds, 0, (target - table.nfds) * sizeof(*grown));
  table.fds = grown;
  table.nfds = target;
  return 0;
}

static int pxy_table_lookup(int fd, struct pxy_udp_state *out) {
  int found = 0;
  int saved = errno;
  if (fd < 0) {
    errno = saved;
    return 0;
  }
  pthread_mutex_lock(&table.lock);
  if ((size_t)fd < table.nfds && table.fds[fd].active) {
    if (out)
      *out = table.fds[fd];
    found = 1;
  }
  pthread_mutex_unlock(&table.lock);
  errno = saved;
  return found;
}

static void pxy_table_drop(int fd) {
  int saved = errno;
  if (fd < 0)
    return;
  pthread_mutex_lock(&table.lock);
  if ((size_t)fd < table.nfds && table.fds[fd].active) {
    memset(&table.fds[fd], 0, sizeof(table.fds[fd]));
  }
  pthread_mutex_unlock(&table.lock);
  errno = saved;
}

/* ---- RPC and shim lifetime registration ---- */

static char pxy_lifetime_path[sizeof(((struct sockaddr_un *)0)->sun_path)];
static int pxy_lifetime_enabled;
static int pxy_lifetime_fd = -1;

static int pxy_lifetime_open(void) {
  struct sockaddr_un addr;
  unsigned char req[MESSAGE_SIZE];
  uint32_t pid;
  size_t done = 0;
  int saved = errno;
  int fd = (int)syscall(SYS_socket, AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    errno = saved;
    return -1;
  }
  memset(&addr, 0, sizeof(addr));
  addr.sun_family = AF_UNIX;
  memcpy(addr.sun_path, pxy_lifetime_path, strlen(pxy_lifetime_path) + 1);
  if (syscall(SYS_connect, fd, (struct sockaddr *)&addr,
              (socklen_t)sizeof(addr)) < 0) {
    (void)syscall(SYS_close, fd);
    errno = saved;
    return -1;
  }
  memset(req, 0, sizeof(req));
  req[0] = PROTOCOL_VERSION;
  req[1] = OP_LIFETIME;
  pid = (uint32_t)getpid();
  req[4] = (unsigned char)(pid >> 24);
  req[5] = (unsigned char)(pid >> 16);
  req[6] = (unsigned char)(pid >> 8);
  req[7] = (unsigned char)pid;
  while (done < sizeof(req)) {
    long n = syscall(SYS_sendto, fd, req + done, sizeof(req) - done,
                     MSG_NOSIGNAL, NULL, (socklen_t)0);
    if (n < 0 && errno == EINTR)
      continue;
    if (n <= 0) {
      (void)syscall(SYS_close, fd);
      errno = saved;
      return -1;
    }
    done += (size_t)n;
  }
  errno = saved;
  return fd;
}

static void pxy_lifetime_init(void) {
  const char *path = getenv("PXY_SOCKET");
  size_t len;
  if (!path || path[0] == '\0')
    return;
  len = strlen(path);
  if (len >= sizeof(pxy_lifetime_path))
    return;
  memcpy(pxy_lifetime_path, path, len + 1);
  pxy_lifetime_enabled = 1;
  pxy_lifetime_fd = pxy_lifetime_open();
}

/* Register the fork child's own PID before it can close inherited descriptors
 * or exec. On success replace the inherited parent connection in the child;
 * the parent still owns its copy. */
static void pxy_lifetime_after_fork(void) {
  int old, fd;
  if (!pxy_lifetime_enabled)
    return;
  old = pxy_lifetime_fd;
  fd = pxy_lifetime_open();
  if (fd >= 0) {
    pxy_lifetime_fd = fd;
    if (old >= 0 && old != fd)
      (void)syscall(SYS_close, old);
  }
}

static void pxy_after_fork(void) {
  int saved = errno;
  pid_t self = getpid();
  if (atomic_load_explicit(&owner_pid, memory_order_relaxed) == self) {
    errno = saved;
    return;
  }
  (void)pthread_mutex_init(&table.lock, NULL);
  atomic_store_explicit(&owner_pid, self, memory_order_release);
  pxy_lifetime_after_fork();
  errno = saved;
}

static void pxy_fork_child(void) { pxy_after_fork(); }

static void pxy_state_init(void) {
  static int registered;
  if (registered)
    return;
  registered = 1;
  (void)pthread_atfork(NULL, NULL, pxy_fork_child);
}

static void pxy_enter(void) {
  pthread_once(&once, initialize);
  if (atomic_load_explicit(&owner_pid, memory_order_acquire) != getpid())
    pxy_after_fork();
}

static void request(unsigned char *req, int op, const void *ip,
                    unsigned short port) {
  memset(req, 0, MESSAGE_SIZE);
  req[0] = PROTOCOL_VERSION;
  req[1] = (unsigned char)op;
  memcpy(req + 2, &port, 2);
  if (ip)
    memcpy(req + 4, ip, 4);
}

/* One control connection per call. Uses the real libc pointers so the RPC
 * socket never re-enters the remaining send/recvmsg/close hooks. */
static int rpc(const unsigned char *req, unsigned char *reply, int *received) {
  const char *path = getenv("PXY_SOCKET");
  struct sockaddr_un addr = {0};
  int fd = -1, result = -1, saved;
  size_t done = 0;
  *received = -1;
  if (!path || strlen(path) >= sizeof(addr.sun_path)) {
    errno = ECONNREFUSED;
    goto out;
  }
  fd = real_socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd < 0)
    goto out;
  if (real_fcntl(fd, F_SETFD, FD_CLOEXEC) < 0)
    goto out;
  addr.sun_family = AF_UNIX;
  memcpy(addr.sun_path, path, strlen(path) + 1);
  if (real_connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0)
    goto out;
  while (done < MESSAGE_SIZE) {
    ssize_t n = real_send(fd, req + done, MESSAGE_SIZE - done, MSG_NOSIGNAL);
    if (n < 0 && errno == EINTR)
      continue;
    if (n <= 0)
      goto out;
    done += (size_t)n;
  }
  done = 0;
  while (done < MESSAGE_SIZE) {
    union {
      struct cmsghdr align;
      unsigned char bytes[CMSG_SPACE(sizeof(int) * 8)];
    } control;
    struct iovec iov = {reply + done, MESSAGE_SIZE - done};
    struct msghdr msg = {0};
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.bytes;
    msg.msg_controllen = sizeof(control.bytes);
    ssize_t n = real_recvmsg(fd, &msg, MSG_CMSG_CLOEXEC);
    if (n < 0 && errno == EINTR)
      continue;
    if (n <= 0) {
      if (n == 0)
        errno = ECONNRESET;
      goto out;
    }
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
      if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS &&
          c->cmsg_len >= CMSG_LEN(0)) {
        size_t count = (c->cmsg_len - CMSG_LEN(0)) / sizeof(int);
        for (size_t i = 0; i < count; i++) {
          int got;
          memcpy(&got, CMSG_DATA(c) + i * sizeof(int), sizeof(got));
          if (*received == -1)
            *received = got;
          else
            real_close(got);
        }
      }
    }
    if (msg.msg_flags & (MSG_CTRUNC | MSG_TRUNC)) {
      errno = EPROTO;
      goto out;
    }
    done += (size_t)n;
  }
  reply[MESSAGE_SIZE - 1] = 0;
  if (*received >= 0 && real_fcntl(*received, F_SETFD, FD_CLOEXEC) < 0)
    goto out;
  result = 0;
out:
  saved = errno;
  if (result < 0 && *received >= 0) {
    real_close(*received);
    *received = -1;
  }
  if (fd >= 0)
    real_close(fd);
  errno = saved;
  return result;
}

static int status(const unsigned char *reply) {
  uint32_t value;
  memcpy(&value, reply, sizeof(value));
  return (int)ntohl(value);
}

static int udp_connect_request(unsigned char *reply, int *received) {
  unsigned char req[MESSAGE_SIZE];
  request(req, OP_CONNECT_UDP, NULL, 0);
  return rpc(req, reply, received);
}

/* ---- Minimal DNS-UDP activation and frame I/O ---- */

static int pxy_fd_is_native_udp(int fd) {
  int domain = 0, type = 0, protocol = 0;
  socklen_t len = sizeof(domain);
  if (fd < 0 || !real_getsockopt)
    return 0;
  if (real_getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &domain, &len) < 0)
    return 0;
  len = sizeof(type);
  if (real_getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &len) < 0)
    return 0;
  len = sizeof(protocol);
  if (real_getsockopt(fd, SOL_SOCKET, SO_PROTOCOL, &protocol, &len) < 0)
    return 0;
  return domain == AF_INET && type == SOCK_DGRAM &&
         (protocol == 0 || protocol == IPPROTO_UDP);
}

/* Activate one native AF_INET UDP socket through ConnectUDP (zero default
 * destination), replace fd with the broker SOCK_SEQPACKET endpoint preserving
 * F_GETFL and FD_CLOEXEC, and install the compact table entry. The table lock
 * serializes concurrent activation of the same descriptor. Returns 1 when
 * activated now, 0 if already active, -1 on error. */
static int pxy_udp_activate(int fd, const struct sockaddr_in *peer,
                            int connected) {
  unsigned char reply[MESSAGE_SIZE];
  int received = -1;
  int flags, fdflags, result, saved;
  if (fd < 0) {
    errno = EBADF;
    return -1;
  }
  pthread_mutex_lock(&table.lock);
  if ((size_t)fd < table.nfds && table.fds[fd].active) {
    pthread_mutex_unlock(&table.lock);
    return 0;
  }
  if (pxy_table_reserve_locked((size_t)fd + 1) < 0) {
    saved = errno;
    pthread_mutex_unlock(&table.lock);
    errno = saved;
    return -1;
  }
  flags = real_fcntl(fd, F_GETFL);
  fdflags = real_fcntl(fd, F_GETFD);
  if (flags < 0 || fdflags < 0) {
    saved = errno;
    pthread_mutex_unlock(&table.lock);
    errno = saved;
    return -1;
  }
  if (udp_connect_request(reply, &received) < 0) {
    saved = errno;
    pthread_mutex_unlock(&table.lock);
    errno = saved;
    return -1;
  }
  if (status(reply) != STATUS_OK || received < 0) {
    if (received >= 0)
      real_close(received);
    pthread_mutex_unlock(&table.lock);
    errno = ECONNREFUSED;
    return -1;
  }
  if (real_fcntl(received, F_SETFL, flags) < 0) {
    saved = errno;
    real_close(received);
    pthread_mutex_unlock(&table.lock);
    errno = saved;
    return -1;
  }
  if (received != fd) {
    result = real_dup3(received, fd,
                       (fdflags & FD_CLOEXEC) ? O_CLOEXEC : 0);
    saved = errno;
    real_close(received);
    if (result < 0) {
      pthread_mutex_unlock(&table.lock);
      errno = saved;
      return -1;
    }
  }
  memset(&table.fds[fd], 0, sizeof(table.fds[fd]));
  table.fds[fd].active = 1;
  table.fds[fd].connected = connected ? 1 : 0;
  if (peer && connected) {
    table.fds[fd].peer = *peer;
    table.fds[fd].peer.sin_family = AF_INET;
  }
  pthread_mutex_unlock(&table.lock);
  return 1;
}

static int pxy_udp_build_frame(unsigned char *frame, size_t frame_cap,
                               const struct sockaddr *addr, socklen_t addrlen,
                               const void *payload, size_t payload_len,
                               size_t *frame_len) {
  struct sockaddr_in sin;
  size_t total;
  if (!frame || !frame_len || !addr ||
      addrlen < (socklen_t)sizeof(struct sockaddr_in)) {
    errno = EINVAL;
    return -1;
  }
  if (addr->sa_family != AF_INET) {
    errno = EINVAL;
    return -1;
  }
  memcpy(&sin, addr, sizeof(sin));
  if (sin.sin_port == 0) {
    errno = EINVAL;
    return -1;
  }
  if (payload_len > 0 && !payload) {
    errno = EINVAL;
    return -1;
  }
  if (payload_len > UDP_MAX_PAYLOAD) {
    errno = EMSGSIZE;
    return -1;
  }
  total = UDP_FRAME_HEADER_SIZE + payload_len;
  if (frame_cap < total) {
    errno = EMSGSIZE;
    return -1;
  }
  frame[0] = UDP_FLAG_DEST;
  frame[1] = 0;
  memcpy(frame + 2, &sin.sin_port, sizeof(sin.sin_port));
  memcpy(frame + 4, &sin.sin_addr.s_addr, sizeof(sin.sin_addr.s_addr));
  if (payload_len > 0)
    memcpy(frame + UDP_FRAME_HEADER_SIZE, payload, payload_len);
  *frame_len = total;
  return 0;
}

/* Write one complete IPC frame as a single SOCK_SEQPACKET record. MSG_NOSIGNAL
 * is always added; EINTR is retried before any bytes are queued; a positive
 * short record result is reported as EIO. */
static int pxy_udp_send_frame(int fd, const unsigned char *frame,
                              size_t frame_len, int flags) {
  struct iovec iov;
  struct msghdr msg;
  if (fd < 0) {
    errno = EBADF;
    return -1;
  }
  if (!frame || frame_len < UDP_FRAME_HEADER_SIZE) {
    errno = EINVAL;
    return -1;
  }
  if (frame_len > UDP_MAX_FRAME) {
    errno = EMSGSIZE;
    return -1;
  }
  if (!real_sendmsg) {
    errno = ENOSYS;
    return -1;
  }
  iov.iov_base = (void *)frame;
  iov.iov_len = frame_len;
  memset(&msg, 0, sizeof(msg));
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  for (;;) {
    ssize_t n = real_sendmsg(fd, &msg, flags | MSG_NOSIGNAL);
    if (n < 0) {
      if (errno == EINTR)
        continue;
      return -1;
    }
    if ((size_t)n != frame_len) {
      errno = EIO;
      return -1;
    }
    return 0;
  }
}

/* Send one payload on an activated DNS-UDP descriptor. An explicit addr is a
 * per-datagram destination; otherwise the saved connected peer is used. The
 * app -> broker frame always sets UDP_FLAG_DEST with the destination. */
static ssize_t pxy_udp_send_message(int fd, const void *payload,
                                    size_t payload_len, int flags,
                                    const struct sockaddr *addr,
                                    socklen_t addrlen) {
  struct sockaddr_in peer;
  const struct sockaddr *dest = addr;
  socklen_t dest_len = addrlen;
  unsigned char frame[UDP_MAX_FRAME];
  size_t frame_len = 0;
  if (!dest || dest_len == 0) {
    struct pxy_udp_state st;
    if (!pxy_table_lookup(fd, &st) || !st.connected) {
      errno = EDESTADDRREQ;
      return -1;
    }
    peer = st.peer;
    dest = (const struct sockaddr *)&peer;
    dest_len = (socklen_t)sizeof(peer);
  }
  if (pxy_udp_build_frame(frame, sizeof(frame), dest, dest_len, payload,
                          payload_len, &frame_len) < 0)
    return -1;
  if (pxy_udp_send_frame(fd, frame, frame_len, flags & MSG_DONTWAIT) < 0)
    return -1;
  return (ssize_t)payload_len;
}

/* Read one broker -> app frame. Malformed records (short header, non-zero
 * flags/reserved, oversized) are skipped; MSG_PEEK leaves the valid frame
 * queued while already consuming skipped malformed records. */
static int pxy_udp_recv_frame(int fd, unsigned char *frame, size_t frame_cap,
                              int flags, struct sockaddr_in *source,
                              size_t *payload_len) {
  for (;;) {
    ssize_t n;
    int malformed;
    int read_flags = (flags & (MSG_DONTWAIT | MSG_PEEK)) | MSG_TRUNC;
    do {
      n = real_recvfrom(fd, frame, frame_cap, read_flags, NULL, NULL);
    } while (n < 0 && errno == EINTR);
    if (n < 0)
      return -1;
    if (n == 0) {
      errno = ECONNRESET;
      return -1;
    }
    malformed = (size_t)n < UDP_FRAME_HEADER_SIZE ||
                (size_t)n > UDP_MAX_FRAME || (size_t)n > frame_cap ||
                frame[0] != 0 || frame[1] != 0;
    if (malformed) {
      if (read_flags & MSG_PEEK) {
        ssize_t discard;
        do {
          discard = real_recvfrom(fd, frame, frame_cap, MSG_DONTWAIT, NULL,
                                  NULL);
        } while (discard < 0 && errno == EINTR);
      }
      continue;
    }
    memset(source, 0, sizeof(*source));
    source->sin_family = AF_INET;
    memcpy(&source->sin_port, frame + 2, sizeof(source->sin_port));
    memcpy(&source->sin_addr.s_addr, frame + 4,
           sizeof(source->sin_addr.s_addr));
    *payload_len = (size_t)n - UDP_FRAME_HEADER_SIZE;
    return 0;
  }
}

static ssize_t pxy_udp_recv_message(int fd, void *buf, size_t len, int flags,
                                    struct sockaddr *addr,
                                    socklen_t *addrlen) {
  unsigned char frame[UDP_FRAME_HEADER_SIZE + UDP_MAX_DATAGRAM];
  struct sockaddr_in source;
  size_t payload_len = 0, copied;
  socklen_t capacity = 0;
  if (!buf && len > 0) {
    errno = EFAULT;
    return -1;
  }
  if (addr) {
    if (!addrlen) {
      errno = EFAULT;
      return -1;
    }
    capacity = *addrlen;
  }
  if (pxy_udp_recv_frame(fd, frame, sizeof(frame), flags, &source,
                         &payload_len) < 0)
    return -1;
  copied = payload_len < len ? payload_len : len;
  if (copied > 0)
    memcpy(buf, frame + UDP_FRAME_HEADER_SIZE, copied);
  if (addr) {
    size_t ncopy = capacity;
    if (ncopy > sizeof(source))
      ncopy = sizeof(source);
    if (ncopy > 0)
      memcpy(addr, &source, ncopy);
    *addrlen = (socklen_t)sizeof(source);
  }
  if (flags & MSG_TRUNC)
    return (ssize_t)payload_len;
  return (ssize_t)copied;
}

static ssize_t pxy_udp_sendmsg_message(int fd, const struct msghdr *msg,
                                       int flags) {
  unsigned char payload[UDP_MAX_PAYLOAD];
  size_t total = 0, offset = 0;
  if (!msg) {
    errno = EFAULT;
    return -1;
  }
  if (msg->msg_iovlen > (size_t)IOV_MAX) {
    errno = EMSGSIZE;
    return -1;
  }
  if (msg->msg_iovlen > 0 && !msg->msg_iov) {
    errno = EFAULT;
    return -1;
  }
  for (size_t i = 0; i < msg->msg_iovlen; i++) {
    size_t len = msg->msg_iov[i].iov_len;
    if (len > UDP_MAX_PAYLOAD - total) {
      errno = EMSGSIZE;
      return -1;
    }
    total += len;
  }
  for (size_t i = 0; i < msg->msg_iovlen; i++) {
    size_t len = msg->msg_iov[i].iov_len;
    if (len == 0)
      continue;
    if (!msg->msg_iov[i].iov_base) {
      errno = EFAULT;
      return -1;
    }
    memcpy(payload + offset, msg->msg_iov[i].iov_base, len);
    offset += len;
  }
  return pxy_udp_send_message(
      fd, payload, total, flags,
      (const struct sockaddr *)msg->msg_name, msg->msg_namelen);
}

static ssize_t pxy_udp_recvmsg_message(int fd, struct msghdr *msg, int flags) {
  unsigned char frame[UDP_FRAME_HEADER_SIZE + UDP_MAX_DATAGRAM];
  struct sockaddr_in source;
  size_t payload_len = 0, capacity = 0, copied, offset = 0;
  int truncated;
  if (!msg) {
    errno = EFAULT;
    return -1;
  }
  if (msg->msg_iovlen > (size_t)IOV_MAX) {
    errno = EMSGSIZE;
    return -1;
  }
  if (msg->msg_iovlen > 0 && !msg->msg_iov) {
    errno = EFAULT;
    return -1;
  }
  for (size_t i = 0; i < msg->msg_iovlen; i++) {
    size_t len = msg->msg_iov[i].iov_len;
    if (len > UDP_MAX_DATAGRAM - capacity)
      capacity = UDP_MAX_DATAGRAM;
    else
      capacity += len;
  }
  if (pxy_udp_recv_frame(fd, frame, sizeof(frame), flags, &source,
                         &payload_len) < 0)
    return -1;
  copied = payload_len < capacity ? payload_len : capacity;
  for (size_t i = 0; i < msg->msg_iovlen && copied > 0; i++) {
    size_t len = msg->msg_iov[i].iov_len;
    size_t chunk = len < copied ? len : copied;
    if (chunk == 0)
      continue;
    if (!msg->msg_iov[i].iov_base) {
      errno = EFAULT;
      return -1;
    }
    memcpy(msg->msg_iov[i].iov_base, frame + UDP_FRAME_HEADER_SIZE + offset,
           chunk);
    offset += chunk;
    copied -= chunk;
  }
  truncated = payload_len > capacity;
  if (msg->msg_name) {
    size_t ncopy = msg->msg_namelen;
    if (ncopy > sizeof(source))
      ncopy = sizeof(source);
    if (ncopy > 0)
      memcpy(msg->msg_name, &source, ncopy);
    msg->msg_namelen = (socklen_t)sizeof(source);
  }
  msg->msg_flags = truncated ? MSG_TRUNC : 0;
  msg->msg_controllen = 0;
  if (flags & MSG_TRUNC)
    return (ssize_t)payload_len;
  return (ssize_t)(truncated ? capacity : payload_len);
}

/* Covered UDP connect state update. No broker RPC is needed: outgoing frames
 * always carry their destination explicitly. */
static int pxy_udp_connect_state(int fd, const struct sockaddr *addr,
                                 socklen_t len) {
  struct sockaddr_in peer;
  int saved;
  if (!addr) {
    errno = EFAULT;
    return -1;
  }
  if (len < (socklen_t)sizeof(sa_family_t)) {
    errno = EINVAL;
    return -1;
  }
  if (addr->sa_family == AF_UNSPEC) {
    saved = errno;
    pthread_mutex_lock(&table.lock);
    if ((size_t)fd < table.nfds && table.fds[fd].active) {
      table.fds[fd].connected = 0;
      memset(&table.fds[fd].peer, 0, sizeof(table.fds[fd].peer));
    }
    pthread_mutex_unlock(&table.lock);
    errno = saved;
    return 0;
  }
  if (addr->sa_family != AF_INET) {
    errno = EAFNOSUPPORT;
    return -1;
  }
  if (len < (socklen_t)sizeof(struct sockaddr_in)) {
    errno = EINVAL;
    return -1;
  }
  memcpy(&peer, addr, sizeof(peer));
  if (peer.sin_port == 0) {
    errno = EINVAL;
    return -1;
  }
  peer.sin_family = AF_INET;
  pthread_mutex_lock(&table.lock);
  if ((size_t)fd < table.nfds && table.fds[fd].active) {
    table.fds[fd].connected = 1;
    table.fds[fd].peer = peer;
  }
  pthread_mutex_unlock(&table.lock);
  return 0;
}

/* ---- Exported hooks: 13 total ---- */

int connect(int fd, const struct sockaddr *addr, socklen_t len) {
  pxy_enter();
  if (pxy_table_lookup(fd, NULL))
    return pxy_udp_connect_state(fd, addr, len);
  if (addr && len >= (socklen_t)sizeof(sa_family_t) &&
      addr->sa_family == AF_INET && len >= (socklen_t)sizeof(struct sockaddr_in)) {
    struct sockaddr_in peer;
    memcpy(&peer, addr, sizeof(peer));
    if (peer.sin_port != 0 && ntohs(peer.sin_port) == 53 &&
        pxy_fd_is_native_udp(fd)) {
      if (pxy_udp_activate(fd, &peer, 1) < 0)
        return -1;
      return 0;
    }
  }
  int type, flags, fdflags, received, result, saved;
  socklen_t size = sizeof(type);
  if (!addr || len < (socklen_t)sizeof(struct sockaddr_in) ||
      addr->sa_family != AF_INET ||
      real_getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &size) < 0 ||
      type != SOCK_STREAM)
    return real_connect(fd, addr, len);
  flags = real_fcntl(fd, F_GETFL);
  fdflags = real_fcntl(fd, F_GETFD);
  if (flags < 0 || fdflags < 0)
    return -1;
  struct sockaddr_in target = *(const struct sockaddr_in *)addr;
  unsigned char req[MESSAGE_SIZE], reply[MESSAGE_SIZE];
  request(req, OP_CONNECT, &target.sin_addr, target.sin_port);
  if (rpc(req, reply, &received) < 0)
    return -1;
  if (status(reply) == STATUS_DIRECT) {
    if (received >= 0)
      real_close(received);
    memcpy(&target.sin_addr, reply + 4, 4);
    memcpy(&target.sin_port, reply + 8, 2);
    return real_connect(fd, (struct sockaddr *)&target, sizeof(target));
  }
  if (status(reply) != STATUS_OK || received < 0) {
    if (received >= 0)
      real_close(received);
    errno = ECONNREFUSED;
    return -1;
  }
  if (real_fcntl(received, F_SETFL, flags) < 0 ||
      real_fcntl(received, F_SETFD, fdflags) < 0) {
    saved = errno;
    real_close(received);
    errno = saved;
    return -1;
  }
  result = real_dup3(received, fd, (fdflags & FD_CLOEXEC) ? O_CLOEXEC : 0);
  saved = errno;
  real_close(received);
  if (result < 0) {
    errno = saved;
    return -1;
  }
  return 0;
}

int close(int fd) {
  pxy_enter();
  pxy_table_drop(fd);
  return real_close(fd);
}

ssize_t sendto(int fd, const void *buf, size_t len, int flags,
               const struct sockaddr *addr, socklen_t addrlen) {
  pxy_enter();
  if (pxy_table_lookup(fd, NULL))
    return pxy_udp_send_message(fd, buf, len, flags, addr, addrlen);
  if (pxy_fd_is_native_udp(fd) && addr &&
      addrlen >= (socklen_t)sizeof(struct sockaddr_in) &&
      addr->sa_family == AF_INET &&
      ((const struct sockaddr_in *)addr)->sin_port != 0 &&
      ntohs(((const struct sockaddr_in *)addr)->sin_port) == 53) {
    if (pxy_udp_activate(fd, NULL, 0) < 0)
      return -1;
    return pxy_udp_send_message(fd, buf, len, flags, addr, addrlen);
  }
  return real_sendto(fd, buf, len, flags, addr, addrlen);
}

ssize_t send(int fd, const void *buf, size_t len, int flags) {
  pxy_enter();
  if (pxy_table_lookup(fd, NULL))
    return pxy_udp_send_message(fd, buf, len, flags, NULL, 0);
  if (pxy_fd_is_native_udp(fd)) {
    struct sockaddr_in peer;
    socklen_t plen = sizeof(peer);
    if (real_getpeername(fd, (struct sockaddr *)&peer, &plen) == 0 &&
        peer.sin_family == AF_INET && ntohs(peer.sin_port) == 53) {
      if (pxy_udp_activate(fd, &peer, 1) < 0)
        return -1;
      return pxy_udp_send_message(fd, buf, len, flags, NULL, 0);
    }
  }
  return real_send(fd, buf, len, flags);
}

ssize_t sendmsg(int fd, const struct msghdr *msg, int flags) {
  pxy_enter();
  if (pxy_table_lookup(fd, NULL))
    return pxy_udp_sendmsg_message(fd, msg, flags);
  if (pxy_fd_is_native_udp(fd)) {
    const struct sockaddr *addr =
        msg ? (const struct sockaddr *)msg->msg_name : NULL;
    socklen_t addrlen = msg ? msg->msg_namelen : 0;
    if (addr && addrlen >= (socklen_t)sizeof(struct sockaddr_in) &&
        addr->sa_family == AF_INET &&
        ((const struct sockaddr_in *)addr)->sin_port != 0 &&
        ntohs(((const struct sockaddr_in *)addr)->sin_port) == 53) {
      if (pxy_udp_activate(fd, NULL, 0) < 0)
        return -1;
      return pxy_udp_sendmsg_message(fd, msg, flags);
    }
    if (!addr || addrlen == 0) {
      struct sockaddr_in peer;
      socklen_t plen = sizeof(peer);
      if (real_getpeername(fd, (struct sockaddr *)&peer, &plen) == 0 &&
          peer.sin_family == AF_INET && ntohs(peer.sin_port) == 53) {
        if (pxy_udp_activate(fd, &peer, 1) < 0)
          return -1;
        return pxy_udp_sendmsg_message(fd, msg, flags);
      }
    }
  }
  return real_sendmsg(fd, msg, flags);
}

ssize_t recvfrom(int fd, void *buf, size_t len, int flags,
                 struct sockaddr *addr, socklen_t *addrlen) {
  pxy_enter();
  if (pxy_table_lookup(fd, NULL))
    return pxy_udp_recv_message(fd, buf, len, flags, addr, addrlen);
  return real_recvfrom(fd, buf, len, flags, addr, addrlen);
}

ssize_t recv(int fd, void *buf, size_t len, int flags) {
  pxy_enter();
  if (pxy_table_lookup(fd, NULL))
    return pxy_udp_recv_message(fd, buf, len, flags, NULL, NULL);
  return real_recv(fd, buf, len, flags);
}

ssize_t recvmsg(int fd, struct msghdr *msg, int flags) {
  pxy_enter();
  if (pxy_table_lookup(fd, NULL))
    return pxy_udp_recvmsg_message(fd, msg, flags);
  return real_recvmsg(fd, msg, flags);
}

/* ---- DNS hooks (unchanged behavior) ---- */

static int resolve(const char *name, struct in_addr *ip) {
  unsigned char req[MESSAGE_SIZE], reply[MESSAGE_SIZE];
  int received;
  if (strlen(name) > 253)
    return STATUS_FAILED;
  request(req, OP_RESOLVE, NULL, 0);
  memcpy(req + 8, name, strlen(name) + 1);
  if (rpc(req, reply, &received) < 0)
    return STATUS_FAILED;
  if (received >= 0)
    real_close(received);
  memcpy(ip, reply + 4, 4);
  return status(reply);
}

int getaddrinfo(const char *node, const char *service,
                const struct addrinfo *hints, struct addrinfo **res) {
  pxy_enter();
  struct in_addr ip;
  struct in6_addr ip6;
  if (!node || (hints && (hints->ai_flags & AI_NUMERICHOST)) ||
      inet_aton(node, &ip) || inet_pton(AF_INET6, node, &ip6) == 1)
    return real_getaddrinfo(node, service, hints, res);
  int mode = resolve(node, &ip);
  if (mode == STATUS_DIRECT)
    return real_getaddrinfo(node, service, hints, res);
  if (mode != STATUS_OK)
    return EAI_AGAIN;
  if (hints && hints->ai_family != AF_UNSPEC && hints->ai_family != AF_INET)
    return EAI_NONAME;
  struct addrinfo numeric = {0};
  if (hints)
    numeric = *hints;
  numeric.ai_family = AF_INET;
  numeric.ai_flags |= AI_NUMERICHOST;
  char address[INET_ADDRSTRLEN];
  inet_ntop(AF_INET, &ip, address, sizeof(address));
  int ret = real_getaddrinfo(address, service, &numeric, res);
  if (ret == 0 && (numeric.ai_flags & AI_CANONNAME)) {
    char *name = strdup(node);
    if (!name) {
      real_freeaddrinfo(*res);
      *res = NULL;
      return EAI_MEMORY;
    }
    free((*res)->ai_canonname);
    (*res)->ai_canonname = name;
  }
  return ret;
}

void freeaddrinfo(struct addrinfo *res) {
  pxy_enter();
  real_freeaddrinfo(res);
}

static _Thread_local struct {
  struct hostent entry;
  struct in_addr ip;
  char name[256];
  char *addresses[2], *aliases[1];
} hostbuf;

static struct hostent *hostent_result(const char *name, struct in_addr ip) {
  hostbuf.ip = ip;
  snprintf(hostbuf.name, sizeof(hostbuf.name), "%s", name);
  hostbuf.addresses[0] = (char *)&hostbuf.ip;
  hostbuf.addresses[1] = NULL;
  hostbuf.aliases[0] = NULL;
  hostbuf.entry = (struct hostent){hostbuf.name, hostbuf.aliases, AF_INET, 4,
                                   hostbuf.addresses};
  return &hostbuf.entry;
}

struct hostent *gethostbyname(const char *name) {
  pxy_enter();
  struct in_addr ip;
  if (!name) {
    h_errno = HOST_NOT_FOUND;
    return NULL;
  }
  if (inet_aton(name, &ip))
    return real_gethostbyname(name);
  int mode = resolve(name, &ip);
  if (mode == STATUS_DIRECT)
    return real_gethostbyname(name);
  if (mode != STATUS_OK) {
    h_errno = TRY_AGAIN;
    return NULL;
  }
  return hostent_result(name, ip);
}

static int reverse(const void *ip, char *name) {
  unsigned char req[MESSAGE_SIZE], reply[MESSAGE_SIZE];
  int received;
  request(req, OP_REVERSE, ip, 0);
  if (rpc(req, reply, &received) < 0)
    return STATUS_FAILED;
  if (received >= 0)
    real_close(received);
  memcpy(name, reply + 8, 256);
  name[255] = 0;
  return status(reply);
}

int getnameinfo(const struct sockaddr *addr, socklen_t len, char *host,
                socklen_t hostlen, char *serv, socklen_t servlen, int flags) {
  pxy_enter();
  if (!addr || addr->sa_family != AF_INET || len < sizeof(struct sockaddr_in) ||
      !host || !hostlen || (flags & NI_NUMERICHOST))
    return real_getnameinfo(addr, len, host, hostlen, serv, servlen, flags);
  char name[256];
  int mode = reverse(&((const struct sockaddr_in *)addr)->sin_addr, name);
  if (mode == STATUS_DIRECT)
    return real_getnameinfo(addr, len, host, hostlen, serv, servlen, flags);
  if (mode != STATUS_OK)
    return EAI_AGAIN;
  int ret = real_getnameinfo(addr, len, NULL, 0, serv, servlen,
                             flags | NI_NUMERICHOST);
  if (ret != 0)
    return ret;
  if (strlen(name) >= hostlen)
    return EAI_OVERFLOW;
  memcpy(host, name, strlen(name) + 1);
  return 0;
}

struct hostent *gethostbyaddr(const void *addr, socklen_t len, int type) {
  pxy_enter();
  if (type != AF_INET || len != 4)
    return real_gethostbyaddr(addr, len, type);
  char name[256];
  int mode = reverse(addr, name);
  if (mode == STATUS_DIRECT)
    return real_gethostbyaddr(addr, len, type);
  if (mode != STATUS_OK) {
    h_errno = TRY_AGAIN;
    return NULL;
  }
  struct in_addr ip;
  memcpy(&ip, addr, 4);
  return hostent_result(name, ip);
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((constructor)) static void pxy_lifetime_constructor(void) {
  pxy_lifetime_init();
}
#endif
