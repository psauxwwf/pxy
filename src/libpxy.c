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
 * Connect request: [version, opcode, port BE, IPv4, unused/zero bytes]. */
enum {
  PROTOCOL_VERSION = 1,
  MESSAGE_SIZE = 264,
  OP_CONNECT = 1,
  OP_RESOLVE = 2,
  OP_REVERSE = 3,
  OP_LIFETIME = 5
};
enum { STATUS_OK = 0, STATUS_DIRECT = 1, STATUS_FAILED = 2 };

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
static ssize_t (*real_recvmsg)(int, struct msghdr *, int);
static ssize_t (*real_send)(int, const void *, size_t, int);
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
  real_recvmsg = symbol("recvmsg");
  real_send = symbol("send");
  real_getsockopt = symbol("getsockopt");
}

/* ---- RPC and shim lifetime registration ---- */

static int pxy_lifetime_open(const char *path) {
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
  memcpy(addr.sun_path, path, strlen(path) + 1);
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
  if (!path || path[0] == '\0' ||
      strlen(path) >= sizeof(((struct sockaddr_un *)0)->sun_path))
    return;
  (void)pxy_lifetime_open(path);
}

static void pxy_enter(void) { pthread_once(&once, initialize); }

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
 * socket never re-enters the remaining hooks. */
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

/* ---- Exported hooks: 6 total ---- */

int connect(int fd, const struct sockaddr *addr, socklen_t len) {
  pxy_enter();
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
