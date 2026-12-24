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
#include <ifaddrs.h>
#include <limits.h>
#include <linux/filter.h>
#include <netdb.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

/* Protocol v1: fixed 264-byte messages, network byte order for fixed fields.
 * ConnectUDP request: [version, opcode, port BE, IPv4, unused/zero 256 bytes];
 * zero port/IP means no initial default destination (early socket() activation). */
enum {
  PROTOCOL_VERSION = 1,
  MESSAGE_SIZE = 264,
  OP_CONNECT = 1,
  OP_RESOLVE = 2,
  OP_REVERSE = 3,
  OP_CONNECT_UDP = 4
};
enum { STATUS_OK = 0, STATUS_DIRECT = 1, STATUS_FAILED = 2 };
/* UDP association frame header on the Unix SOCK_SEQPACKET socketpair: 8 bytes
 * followed by payload (which may be empty):
 *   [flags:1, reserved:1, port:2 big-endian, IPv4:4]
 * App -> broker: flags is 0 or UDP_FLAG_DEST. With UDP_FLAG_DEST, port must be
 * non-zero and port/IPv4 are the datagram destination; with flags 0 both header
 * fields are ignored and the broker uses the association default destination
 * (a frame with no default is dropped). reserved must be 0 and unknown flag
 * bits make the frame malformed, so the broker drops it. An explicit
 * destination with port 0 is also dropped.
 * Broker -> app: flags and reserved are 0; port and IPv4 are always present and
 * mean the datagram source address/port reported by the relay or direct UDP
 * socket (no association-default fallback). Ports are unsigned 16-bit network
 * byte order in both directions; IPv4 is 4 address bytes in network order.
 * Protocol v1 is asynchronous: there is no per-send reply or error frame;
 * broker -> app frames are data/source only. Bit 1 (UDP_FLAG_ERROR = 2) is
 * reserved for a possible future broker -> app error frame, not accepted in
 * v1: its layout would be flags = 2, reserved = 0, port/IPv4 = failed
 * datagram destination (both zero for association-level error), payload =
 * [errno:4 big-endian]; see docs/udp-design.md Stage 4.6. Do not change the
 * frame format without changing both shim and broker together.
 * Frames shorter than 8 bytes are dropped; an 8-byte frame is a valid empty
 * payload. The largest valid payload is UDP_MAX_PAYLOAD = 65507 (direct IPv4,
 * frame UDP_MAX_FRAME = 65515); proxied routes are smaller (65497 for SOCKS5
 * IPv4, 65500-nameLen for a domain), and oversized sends fail with EMSGSIZE
 * rather than truncate. The receiver reads into a buffer of at least
 * UDP_FRAME_HEADER_SIZE + UDP_MAX_DATAGRAM = 65544 bytes, covering the max
 * frame with headroom; UDP_MAX_DATAGRAM = 65536 is a read/allocation ceiling,
 * not a promised payload limit. Request version != 1 gets a Failed reply with
 * no fd; malformed control replies fail the RPC without direct fallback (see
 * docs/udp-design.md Stage 4.3/4.5). ConnectUDP (opcode 4) is additive in
 * protocol v1: old shims using only Connect/Resolve/Reverse work with a new
 * broker, while an old broker replies Failed with no fd to ConnectUDP, which
 * the shim must treat as an activation failure (never direct fallback). New
 * brokers log an unsupported version or unknown opcode unless quiet; do not
 * change PROTOCOL_VERSION/MESSAGE_SIZE without the Stage 4.7 compatibility
 * window. ConnectUDP and the UDP send/recv hooks (send, sendto, recv,
 * recvfrom, sendmsg, recvmsg, sendmmsg, recvmmsg, read, write, readv,
 * writev) use these. */
#ifndef IOV_MAX
#define IOV_MAX 1024
#endif

enum {
  UDP_FRAME_HEADER_SIZE = 8,
  UDP_FLAG_DEST = 1,
  UDP_FLAG_ERROR = 2, /* reserved future error frame; unused in protocol v1 */
  UDP_MAX_PAYLOAD = 65507,
  UDP_MAX_FRAME = 65515,
  UDP_MAX_DATAGRAM = 65536
};

/* Internal UDP socket state (docs/udp-design.md Stage 2, 2.9 and 3.5).
 *
 * A per-process table maps fd numbers to per-fd slots. Every covered slot
 * points at a reference-counted pxy_socket object shared by dup and fork copies
 * in this process. Shared fields live in pxy_socket under obj->lock; only the
 * fd number, slot generation and descriptor flags (FD_CLOEXEC) are per-fd.
 * exec drops all shim state with the old address space; fork snapshots the
 * table and objects through pxy_state_init()'s pthread_atfork handlers.
 *
 * Lock order is fixed: table.lock -> object locks in ascending id order
 * (table.objects is kept sorted by id). Never take table.lock while holding
 * an object lock; drop object locks before blocking on broker RPC or I/O.
 */
enum pxy_slot_state {
  PXY_SLOT_EMPTY = 0, /* not a covered UDP descriptor */
  PXY_SLOT_COVERED,   /* live fd entry pointing at obj */
  PXY_SLOT_CLOSING    /* close() detached it; object ref drops at finish */
};

enum pxy_socket_state {
  PXY_SOCKET_CREATED = 0,
  PXY_SOCKET_BOUND,
  PXY_SOCKET_CONNECTED,
  PXY_SOCKET_DISCONNECTED
};

enum pxy_transport_state {
  PXY_TRANSPORT_NATIVE = 0, /* inside socket() before broker fd swap */
  PXY_TRANSPORT_ACTIVATED,  /* app fd is broker's Unix SOCK_SEQPACKET end */
  PXY_TRANSPORT_CLOSED      /* terminal; object is being freed */
};

struct pxy_socket_options {
  /* Bind options are shadowed by setsockopt (2.8/12.3): they are never
   * applied to the Unix endpoint and are consumed when the 2.4 bind/
   * automatic-bind path creates the hidden AF_INET reservation socket. */
  int reuseaddr;     /* shadow SO_REUSEADDR for the reservation socket */
  int reuseport;     /* shadow SO_REUSEPORT for the reservation socket */
  int broadcast;     /* shadow SO_BROADCAST; the send path must require it
                      * to reach broadcast destinations (2.8/16.3) */
  int nonblock;      /* shadow O_NONBLOCK for the socket() swap */
  int pending_error; /* emulated SO_ERROR */
  struct timeval rcvtimeo;
  struct timeval sndtimeo;
};

struct pxy_socket {
  pthread_mutex_t lock;
  unsigned int refs;               /* fd slots + transient pins in this process */
  unsigned long long id;           /* process-local nonzero object identity */
  uint32_t endpoint_generation;    /* bumped if the endpoint fd is replaced */
  enum pxy_socket_state state;     /* logical endpoint lifecycle */
  enum pxy_transport_state transport;
  int activation_in_progress;      /* serializes activation/connect commit */
  unsigned long long association_id; /* broker association identity, if known */
  int reservation_fd;              /* -1 until bind/automatic bind; CLOEXEC */
  int reservation_bound;           /* shadow bind recorded (2.4/2.5); kept in
                                    * lockstep with shadow_local.sin_port */
  struct sockaddr_in shadow_local; /* logical bind for getsockname() */
  struct sockaddr_in peer;         /* default destination while connected */
  int peer_synthetic;              /* connected peer is a synthetic DNS answer;
                                    * proxied replies match by port only */
  int connected;                   /* invariant: state == PXY_SOCKET_CONNECTED */
  int kernel_filter;               /* connected-peer BPF attached to the Unix
                                    * endpoint; authoritative at admission,
                                    * so recv skips shim re-filtering */
  int shared_filter;               /* endpoint/filter open file description is
                                    * shared across fork: the BPF filter is
                                    * detached at fork, per-process installs
                                    * are skipped and recv software-filters */
  struct pxy_socket_options options;
};

struct pxy_fd_entry {
  enum pxy_slot_state state;
  int fd;              /* descriptor number this slot describes */
  uint32_t generation; /* nonzero; fresh on every install */
  int cloexec;         /* per-fd FD_CLOEXEC shadow; kernel is authoritative */
  dev_t dev;           /* endpoint identity captured on install; guards */
  ino_t ino;           /* against fd-number reuse after a bypassed close */
  struct pxy_socket *obj; /* valid for COVERED and CLOSING */
};

struct pxy_fd_ref {
  struct pxy_socket *obj; /* pinned object */
  int fd;
  uint32_t generation;    /* slot generation captured with the pin */
  unsigned long long object_id;
};

struct pxy_table {
  pthread_mutex_t lock;
  pthread_cond_t close_cond;   /* broadcast when active_closes reaches 0 */
  unsigned int active_closes;  /* covered close calls between begin and finish */
  struct pxy_fd_entry *fds;
  size_t nfds;
  struct pxy_socket **objects; /* registry sorted by object id for atfork */
  size_t nobjects;
  size_t cap_objects;
  uint32_t next_generation;
  unsigned long long next_object_id;
};

#if defined(__GNUC__) || defined(__clang__)
#define PXY_INTERNAL_UNUSED __attribute__((unused))
#else
#define PXY_INTERNAL_UNUSED
#endif

static struct pxy_table table = {
    .lock = PTHREAD_MUTEX_INITIALIZER,
    .close_cond = PTHREAD_COND_INITIALIZER};
static _Thread_local unsigned int pxy_internal_depth;

static void pxy_state_init(void);
static void pxy_fork_prepare(void);
static void pxy_fork_parent(void);
static void pxy_fork_child(void);
static struct pxy_socket *pxy_socket_create(void) PXY_INTERNAL_UNUSED;
static void pxy_socket_destroy(struct pxy_socket *obj) PXY_INTERNAL_UNUSED;
static int pxy_table_install_locked(int fd, struct pxy_socket *obj, int cloexec,
                                    uint32_t *generation);
static int pxy_table_install(int fd, struct pxy_socket *obj, int cloexec,
                             uint32_t *generation) PXY_INTERNAL_UNUSED;
static int pxy_slot_is_covered_locked(int fd);
static int pxy_slot_closing_locked(int fd);
static void pxy_slot_drop_locked(int fd);
static int pxy_socket_begin_activation(struct pxy_socket *obj);
static void pxy_socket_finish_activation(struct pxy_socket *obj, int success);
static int pxy_table_pin(int fd, struct pxy_fd_ref *ref) PXY_INTERNAL_UNUSED;
static int pxy_fd_ref_valid(const struct pxy_fd_ref *ref)
    PXY_INTERNAL_UNUSED;
static int pxy_fd_ref_check(const struct pxy_fd_ref *ref)
    PXY_INTERNAL_UNUSED;
static void pxy_fd_ref_unpin(struct pxy_fd_ref *ref) PXY_INTERNAL_UNUSED;
static int pxy_fd_ref_reject(struct pxy_fd_ref *ref, int error)
    PXY_INTERNAL_UNUSED;
/* Begin/finish-close serialization (Stage 3.5/10.7/12.5): begin marks a
 * covered slot CLOSING under table.lock and counts the in-flight close
 * (1 = claimed, 0 = nothing live to close, -1 = a close is already in flight
 * and the caller must fail EBADF), the kernel close runs without the table
 * lock, and finish drops the slot, releases the object reference exactly once
 * and decrements the active close count (waking fork's atfork prepare, which
 * waits for no CLOSING slot to be inherited). */
static int pxy_table_begin_close(int fd, uint32_t expected_generation,
                                 uint32_t *generation) PXY_INTERNAL_UNUSED;
static int pxy_table_finish_close(int fd, uint32_t generation)
    PXY_INTERNAL_UNUSED;
/* Hidden reservation socket and automatic bind (2.4/2.5); defined with the
 * bind/connect transitions, needed earlier by the send path. */
static int pxy_udp_autobind_begin(struct pxy_socket *obj, int *reservation,
                                  struct sockaddr_in *recorded)
    PXY_INTERNAL_UNUSED;
static void pxy_udp_autobind_commit(struct pxy_socket *obj, int reservation,
                                    const struct sockaddr_in *recorded)
    PXY_INTERNAL_UNUSED;
static void pxy_udp_autobind_discard(int reservation) PXY_INTERNAL_UNUSED;
static int pxy_udp_detach_kernel_filter(int fd) PXY_INTERNAL_UNUSED;
/* Non-revalidating test helpers layered over the pinned *_ref variants. */
static ssize_t pxy_udp_send_message(int fd, struct pxy_socket *obj,
                                    const void *payload, size_t payload_len,
                                    int flags, const struct sockaddr *addr,
                                    socklen_t addrlen) PXY_INTERNAL_UNUSED;
static ssize_t pxy_udp_recv_message(int fd, struct pxy_socket *obj, void *buf,
                                    size_t len, int flags,
                                    struct sockaddr *addr,
                                    socklen_t *addrlen) PXY_INTERNAL_UNUSED;
static ssize_t pxy_udp_sendmsg_message(int fd, struct pxy_socket *obj,
                                       const struct msghdr *msg, int flags)
    PXY_INTERNAL_UNUSED;
static ssize_t pxy_udp_recvmsg_message(int fd, struct pxy_socket *obj,
                                       struct msghdr *msg, int flags)
    PXY_INTERNAL_UNUSED;
static ssize_t pxy_udp_read_message(int fd, struct pxy_socket *obj, void *buf,
                                    size_t len) PXY_INTERNAL_UNUSED;
static ssize_t pxy_udp_write_message(int fd, struct pxy_socket *obj,
                                     const void *buf, size_t len)
    PXY_INTERNAL_UNUSED;
static ssize_t pxy_udp_readv_message(int fd, struct pxy_socket *obj,
                                     const struct iovec *iov, int iovcnt)
    PXY_INTERNAL_UNUSED;
static ssize_t pxy_udp_writev_message(int fd, struct pxy_socket *obj,
                                      const struct iovec *iov, int iovcnt)
    PXY_INTERNAL_UNUSED;

/* A covered socket is an IPv4 datagram socket with protocol 0 or UDP.
 * SOCK_NONBLOCK/SOCK_CLOEXEC are flags in the socket() type argument, not part
 * of the base type. The original domain/type/protocol must be classified from
 * the socket() arguments before any descriptor replacement: after activation
 * the application fd is a Unix SOCK_SEQPACKET endpoint. */
#define PXY_SOCKET_TYPE_FLAGS (SOCK_NONBLOCK | SOCK_CLOEXEC)
static int pxy_is_covered_udp(int domain, int type, int protocol) {
  int base_type = type & ~PXY_SOCKET_TYPE_FLAGS;
  return domain == AF_INET && base_type == SOCK_DGRAM &&
         (protocol == 0 || protocol == IPPROTO_UDP);
}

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
static int (*real_bind)(int, const struct sockaddr *, socklen_t);
static int (*real_close)(int);
static int (*real_dup)(int);
static int (*real_dup2)(int, int);
static int (*real_dup3)(int, int, int);
static int (*real_fcntl)(int, int, ...);
static int (*real_fstat)(int, struct stat *);
static ssize_t (*real_sendto)(int, const void *, size_t, int,
                              const struct sockaddr *, socklen_t);
static ssize_t (*real_recvfrom)(int, void *, size_t, int, struct sockaddr *,
                                socklen_t *);
static ssize_t (*real_sendmsg)(int, const struct msghdr *, int);
static ssize_t (*real_recvmsg)(int, struct msghdr *, int);
static ssize_t (*real_send)(int, const void *, size_t, int);
static ssize_t (*real_recv)(int, void *, size_t, int);
static ssize_t (*real_read)(int, void *, size_t);
static ssize_t (*real_write)(int, const void *, size_t);
static ssize_t (*real_readv)(int, const struct iovec *, int);
static ssize_t (*real_writev)(int, const struct iovec *, int);
static int (*real_getsockname)(int, struct sockaddr *, socklen_t *);
static int (*real_getpeername)(int, struct sockaddr *, socklen_t *);
static int (*real_getsockopt)(int, int, int, void *, socklen_t *);
static int (*real_setsockopt)(int, int, int, const void *, socklen_t);
static int (*real_sendmmsg)(int, struct mmsghdr *, unsigned int, int);
static int (*real_recvmmsg)(int, struct mmsghdr *, unsigned int, int,
                            struct timespec *);
static int (*real_shutdown)(int, int);
static ssize_t (*real_splice)(int, off64_t *, int, off64_t *, size_t,
                              unsigned int);
static ssize_t (*real_sendfile)(int, int, off_t *, size_t);
static ssize_t (*real_sendfile64)(int, int, off64_t *, size_t);

/* Probe a descriptor that has not been replaced yet (for example an inherited
 * native socket). Uses the real libc pointer so it is safe from within hooks
 * and never reports an activated Unix endpoint as IPv4 UDP. */
static int pxy_fd_is_native_udp(int fd) PXY_INTERNAL_UNUSED;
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
  real_bind = symbol("bind");
  real_close = symbol("close");
  real_dup = symbol("dup");
  real_dup2 = symbol("dup2");
  real_dup3 = symbol("dup3");
  real_fcntl = symbol("fcntl");
  real_fstat = symbol("fstat");
  real_sendto = symbol("sendto");
  real_recvfrom = symbol("recvfrom");
  real_sendmsg = symbol("sendmsg");
  real_recvmsg = symbol("recvmsg");
  real_send = symbol("send");
  real_recv = symbol("recv");
  real_read = symbol("read");
  real_write = symbol("write");
  real_readv = symbol("readv");
  real_writev = symbol("writev");
  real_getsockname = symbol("getsockname");
  real_getpeername = symbol("getpeername");
  real_getsockopt = symbol("getsockopt");
  real_setsockopt = symbol("setsockopt");
  real_sendmmsg = symbol("sendmmsg");
  real_recvmmsg = symbol("recvmmsg");
  real_shutdown = symbol("shutdown");
  real_splice = symbol("splice");
  real_sendfile = symbol("sendfile");
  real_sendfile64 = symbol("sendfile64");
  pxy_state_init();
}

static uint32_t pxy_next_generation_locked(void) {
  table.next_generation++;
  if (table.next_generation == 0)
    table.next_generation = 1;
  return table.next_generation;
}

static int pxy_table_reserve_locked(size_t needed) {
  size_t target;
  struct pxy_fd_entry *grown;
  if (needed <= table.nfds)
    return 0;
  if (needed > SIZE_MAX / sizeof(*grown)) {
    errno = ENOMEM;
    return -1;
  }
  target = table.nfds ? table.nfds : 64;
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

static void pxy_socket_free(struct pxy_socket *obj) {
  int saved;
  if (!obj)
    return;
  saved = errno;
  if (obj->reservation_fd >= 0) {
    int reservation = obj->reservation_fd;
    obj->reservation_fd = -1;
    if (real_close)
      real_close(reservation);
    else
      close(reservation);
  }
  pthread_mutex_destroy(&obj->lock);
  free(obj);
  errno = saved;
}

static int pxy_unregister_object_locked(struct pxy_socket *obj) {
  for (size_t i = 0; i < table.nobjects; i++) {
    if (table.objects[i] == obj) {
      if (i + 1 < table.nobjects)
        memmove(&table.objects[i], &table.objects[i + 1],
                (table.nobjects - i - 1) * sizeof(table.objects[0]));
      table.nobjects--;
      return 1;
    }
  }
  return 0;
}

static int pxy_object_unref_locked(struct pxy_socket *obj) {
  if (!obj || obj->refs == 0)
    return 0;
  obj->refs--;
  if (obj->refs != 0)
    return 0;
  obj->transport = PXY_TRANSPORT_CLOSED;
  pxy_unregister_object_locked(obj);
  return 1;
}

static struct pxy_socket *pxy_socket_create(void) {
  struct pxy_socket *obj = calloc(1, sizeof(*obj));
  int err;
  if (!obj) {
    errno = ENOMEM;
    return NULL;
  }
  err = pthread_mutex_init(&obj->lock, NULL);
  if (err != 0) {
    free(obj);
    errno = err;
    return NULL;
  }
  obj->refs = 0;
  obj->endpoint_generation = 1;
  obj->state = PXY_SOCKET_CREATED;
  obj->transport = PXY_TRANSPORT_NATIVE;
  obj->reservation_fd = -1;
  obj->shadow_local.sin_family = AF_INET;
  obj->peer.sin_family = AF_INET;

  pthread_mutex_lock(&table.lock);
  if (table.nobjects == table.cap_objects) {
    size_t cap = table.cap_objects ? table.cap_objects * 2 : 16;
    if (cap < table.cap_objects ||
        cap > SIZE_MAX / sizeof(table.objects[0])) {
      pthread_mutex_unlock(&table.lock);
      pthread_mutex_destroy(&obj->lock);
      free(obj);
      errno = ENOMEM;
      return NULL;
    }
    struct pxy_socket **objects =
        realloc(table.objects, cap * sizeof(*objects));
    if (!objects) {
      pthread_mutex_unlock(&table.lock);
      pthread_mutex_destroy(&obj->lock);
      free(obj);
      errno = ENOMEM;
      return NULL;
    }
    table.objects = objects;
    table.cap_objects = cap;
  }
  if (table.next_object_id == ULLONG_MAX) {
    pthread_mutex_unlock(&table.lock);
    pthread_mutex_destroy(&obj->lock);
    free(obj);
    errno = EOVERFLOW;
    return NULL;
  }
  obj->id = ++table.next_object_id;
  table.objects[table.nobjects++] = obj;
  pthread_mutex_unlock(&table.lock);
  return obj;
}

static void pxy_socket_destroy(struct pxy_socket *obj) {
  int free_obj = 0;
  if (!obj)
    return;
  pthread_mutex_lock(&table.lock);
  if (obj->refs == 0) {
    pxy_unregister_object_locked(obj);
    obj->transport = PXY_TRANSPORT_CLOSED;
    free_obj = 1;
  }
  pthread_mutex_unlock(&table.lock);
  if (free_obj)
    pxy_socket_free(obj);
}

/* Drop the slot at fd without trusting its fd number: the caller either
 * validated identity or knows the kernel replaced that descriptor. */
static void pxy_slot_drop_locked(int fd) {
  struct pxy_fd_entry *slot;
  struct pxy_socket *obj;
  if (fd < 0 || (size_t)fd >= table.nfds)
    return;
  slot = &table.fds[fd];
  if (slot->state == PXY_SLOT_EMPTY)
    return;
  obj = slot->obj;
  slot->state = PXY_SLOT_EMPTY;
  slot->fd = -1;
  slot->cloexec = 0;
  slot->dev = 0;
  slot->ino = 0;
  slot->obj = NULL;
  /* Keep the old nonzero generation; the next install gets a fresh one. */
  if (obj && pxy_object_unref_locked(obj))
    pxy_socket_free(obj);
}

/* True only if fd still refers to the endpoint that was installed in the
 * slot. A raw close/dup2 bypassing the shim leaves the slot behind; after the
 * kernel reuses the number for another file or socket its st_dev/st_ino no
 * longer match, so drop the stale slot and treat the fd as not covered. */
static int pxy_slot_is_covered_locked(int fd) {
  struct pxy_fd_entry *slot;
  struct stat st;
  int saved = errno;
  if (fd < 0 || (size_t)fd >= table.nfds) {
    errno = saved;
    return 0;
  }
  slot = &table.fds[fd];
  if (slot->state != PXY_SLOT_COVERED || slot->fd != fd || !slot->obj) {
    errno = saved;
    return 0;
  }
  for (;;) {
    if (real_fstat(fd, &st) == 0) {
      if (slot->dev == st.st_dev && slot->ino == st.st_ino) {
        errno = saved;
        return 1;
      }
      break;
    }
    if (errno != EINTR)
      break;
  }
  pxy_slot_drop_locked(fd);
  errno = saved;
  return 0;
}

static int pxy_table_install_locked(int fd, struct pxy_socket *obj, int cloexec,
                                    uint32_t *generation) {
  struct pxy_fd_entry *slot;
  struct stat st;
  uint32_t gen;
  if (!obj || fd < 0) {
    errno = EINVAL;
    return -1;
  }
  if (pxy_table_reserve_locked((size_t)fd + 1) < 0)
    return -1;
  if (obj->refs == UINT_MAX) {
    errno = EOVERFLOW;
    return -1;
  }
  for (;;) {
    if (real_fstat(fd, &st) == 0)
      break;
    if (errno != EINTR)
      return -1;
  }
  slot = &table.fds[fd];
  if (slot->state != PXY_SLOT_EMPTY)
    pxy_slot_drop_locked(fd);
  gen = pxy_next_generation_locked();
  slot->state = PXY_SLOT_COVERED;
  slot->fd = fd;
  slot->generation = gen;
  slot->cloexec = cloexec ? 1 : 0;
  slot->dev = st.st_dev;
  slot->ino = st.st_ino;
  slot->obj = obj;
  obj->refs++;
  if (generation)
    *generation = gen;
  return 0;
}

static int pxy_table_install(int fd, struct pxy_socket *obj, int cloexec,
                             uint32_t *generation) {
  int result, saved;
  pthread_mutex_lock(&table.lock);
  result = pxy_table_install_locked(fd, obj, cloexec, generation);
  saved = errno;
  pthread_mutex_unlock(&table.lock);
  errno = saved;
  return result;
}

/* Claim the single native -> activated transition of an object. The flag is
 * protected by obj->lock so future lazy/connect paths sharing duplicates see
 * the same serialized activation and cannot issue two parallel activations. */
static int pxy_socket_begin_activation(struct pxy_socket *obj) {
  int ok;
  pthread_mutex_lock(&obj->lock);
  ok = obj->transport == PXY_TRANSPORT_NATIVE &&
       !obj->activation_in_progress;
  if (ok)
    obj->activation_in_progress = 1;
  pthread_mutex_unlock(&obj->lock);
  return ok ? 0 : -1;
}

static void pxy_socket_finish_activation(struct pxy_socket *obj, int success) {
  pthread_mutex_lock(&obj->lock);
  obj->transport = success ? PXY_TRANSPORT_ACTIVATED : PXY_TRANSPORT_NATIVE;
  obj->activation_in_progress = 0;
  pthread_mutex_unlock(&obj->lock);
}

static int pxy_table_pin(int fd, struct pxy_fd_ref *ref) {
  struct pxy_fd_entry *slot;
  if (!ref) {
    errno = EINVAL;
    return -1;
  }
  memset(ref, 0, sizeof(*ref));
  ref->fd = fd;
  if (fd < 0)
    return 0;
  pthread_mutex_lock(&table.lock);
  if (pxy_slot_closing_locked(fd)) {
    /* close() claimed this covered descriptor and its kernel close is still
     * in flight: report the post-close state (EBADF) instead of falling
     * through to the Unix SOCK_SEQPACKET endpoint or a reused number. */
    pthread_mutex_unlock(&table.lock);
    errno = EBADF;
    return -1;
  }
  if (!pxy_slot_is_covered_locked(fd)) {
    pthread_mutex_unlock(&table.lock);
    return 0;
  }
  slot = &table.fds[fd];
  if (slot->obj->refs == UINT_MAX) {
    pthread_mutex_unlock(&table.lock);
    errno = EOVERFLOW;
    return -1;
  }
  slot->obj->refs++;
  ref->obj = slot->obj;
  ref->generation = slot->generation;
  ref->object_id = slot->obj->id;
  pthread_mutex_unlock(&table.lock);
  return 1;
}

static int pxy_fd_ref_valid(const struct pxy_fd_ref *ref) {
  const struct pxy_fd_entry *slot;
  int valid = 0;
  if (!ref || !ref->obj || ref->fd < 0)
    return 0;
  pthread_mutex_lock(&table.lock);
  if (pxy_slot_is_covered_locked(ref->fd)) {
    slot = &table.fds[ref->fd];
    valid = slot->generation == ref->generation && slot->obj == ref->obj &&
            ref->obj->id == ref->object_id;
  }
  pthread_mutex_unlock(&table.lock);
  return valid;
}

/* Revalidate an optional pinned reference before using its fd/object identity
 * to read state, perform I/O or apply a result. Internal callers that operate
 * on a test-local object pass NULL and skip the table check. On success the
 * caller's errno is preserved; a stale or retargeted slot fails with EBADF. */
static int pxy_fd_ref_check(const struct pxy_fd_ref *ref) {
  int saved;
  if (!ref)
    return 0;
  saved = errno;
  if (pxy_fd_ref_valid(ref)) {
    errno = saved;
    return 0;
  }
  errno = EBADF;
  return -1;
}

static void pxy_fd_ref_unpin(struct pxy_fd_ref *ref) {
  struct pxy_socket *obj;
  int free_obj = 0;
  int saved;
  if (!ref || !ref->obj)
    return;
  saved = errno;
  obj = ref->obj;
  ref->obj = NULL;
  ref->generation = 0;
  ref->object_id = 0;
  pthread_mutex_lock(&table.lock);
  free_obj = pxy_object_unref_locked(obj);
  pthread_mutex_unlock(&table.lock);
  if (free_obj)
    pxy_socket_free(obj);
  errno = saved;
}

/* Unpin after an explicit rejection (ENOSYS/EOPNOTSUPP): a retargeted slot
 * reports EBADF instead of attributing the rejection to the new object. */
static int pxy_fd_ref_reject(struct pxy_fd_ref *ref, int error) {
  int valid = pxy_fd_ref_valid(ref);
  pxy_fd_ref_unpin(ref);
  errno = valid ? error : EBADF;
  return -1;
}

/* True while a close() has claimed fd and its kernel close is still running
 * (Stage 3.5/12.5): the CLOSING slot belongs to the pending close, so other
 * hooks must neither use nor replace that descriptor number. */
static int pxy_slot_closing_locked(int fd) {
  return fd >= 0 && (size_t)fd < table.nfds &&
         table.fds[fd].state == PXY_SLOT_CLOSING;
}

static int pxy_table_begin_close(int fd, uint32_t expected_generation,
                                 uint32_t *generation) {
  struct pxy_fd_entry *slot;
  if (fd < 0)
    return 0;
  pthread_mutex_lock(&table.lock);
  if (pxy_slot_closing_locked(fd)) {
    /* Another close claimed this number and its kernel close is in flight:
     * report the post-close state instead of issuing a second close, which
     * could hit a descriptor created at the reused number (Stage 12.5). */
    pthread_mutex_unlock(&table.lock);
    return -1;
  }
  if (!pxy_slot_is_covered_locked(fd)) {
    pthread_mutex_unlock(&table.lock);
    return 0;
  }
  slot = &table.fds[fd];
  if (expected_generation != 0 &&
      slot->generation != expected_generation) {
    pthread_mutex_unlock(&table.lock);
    return 0;
  }
  slot->state = PXY_SLOT_CLOSING;
  table.active_closes++;
  if (generation)
    *generation = slot->generation;
  pthread_mutex_unlock(&table.lock);
  return 1;
}

/* Complete one close claim and wake a fork waiting for the slot to settle.
 * Called under table.lock on every path after a successful begin_close. */
static void pxy_table_end_close_locked(void) {
  if (table.active_closes == 0)
    return;
  table.active_closes--;
  if (table.active_closes == 0)
    pthread_cond_broadcast(&table.close_cond);
}

static int pxy_table_finish_close(int fd, uint32_t generation) {
  struct pxy_fd_entry *slot;
  struct pxy_socket *obj = NULL;
  int free_obj = 0;
  int saved = errno;
  if (fd < 0 || generation == 0)
    return 0;
  pthread_mutex_lock(&table.lock);
  if ((size_t)fd >= table.nfds) {
    pxy_table_end_close_locked();
    pthread_mutex_unlock(&table.lock);
    errno = saved;
    return 0;
  }
  slot = &table.fds[fd];
  if (slot->state != PXY_SLOT_CLOSING || slot->fd != fd ||
      slot->generation != generation) {
    pxy_table_end_close_locked();
    pthread_mutex_unlock(&table.lock);
    errno = saved;
    return 0;
  }
  obj = slot->obj;
  slot->state = PXY_SLOT_EMPTY;
  slot->fd = -1;
  slot->cloexec = 0;
  slot->dev = 0;
  slot->ino = 0;
  slot->obj = NULL;
  /* Keep the old nonzero generation; the next install gets a fresh one. */
  if (obj)
    free_obj = pxy_object_unref_locked(obj);
  pxy_table_end_close_locked();
  pthread_mutex_unlock(&table.lock);
  if (free_obj)
    pxy_socket_free(obj);
  errno = saved;
  return 1;
}

static int pxy_socket_find_fd_locked(const struct pxy_socket *obj) {
  for (size_t i = 0; i < table.nfds; i++) {
    const struct pxy_fd_entry *slot = &table.fds[i];
    if (slot->state == PXY_SLOT_COVERED && slot->fd == (int)i &&
        slot->obj == obj)
      return (int)i;
  }
  return -1;
}

/* Prepare marks every inherited socket as sharing its endpoint open file
 * description across the fork. A BPF connected-peer filter lives on that
 * shared open file description and cannot represent two independent COW peer
 * states, so detach it once here, before either process can run, and let both
 * copies fall back to per-process software filtering. Doing this in prepare
 * (rather than only in the child) lets the parent observe the same detached
 * state before fork() returns. If detach fails, shared_filter still forces
 * software filtering and the next connect retries the detach. errno is
 * preserved for the caller of fork(). */
static void pxy_fork_prepare(void) {
  int saved = errno;
  pthread_mutex_lock(&table.lock);
  /* A fork must never snapshot a CLOSING slot: the kernel close and slot
   * cleanup happen without the table lock, so wait for every in-flight
   * covered close to finish before taking the object locks. The cond wait
   * drops table.lock while waiting, so closing threads can complete. */
  while (table.active_closes > 0)
    pthread_cond_wait(&table.close_cond, &table.lock);
  for (size_t i = 0; i < table.nobjects; i++)
    pthread_mutex_lock(&table.objects[i]->lock);
  for (size_t i = 0; i < table.nobjects; i++) {
    struct pxy_socket *obj = table.objects[i];
    obj->shared_filter = 1;
    if (obj->kernel_filter) {
      int fd = pxy_socket_find_fd_locked(obj);
      if (fd < 0 || pxy_udp_detach_kernel_filter(fd) == 0 ||
          errno == ENODATA)
        obj->kernel_filter = 0;
    }
  }
  errno = saved;
}

static void pxy_fork_parent(void) {
  for (size_t i = table.nobjects; i > 0; i--)
    pthread_mutex_unlock(&table.objects[i - 1]->lock);
  pthread_mutex_unlock(&table.lock);
}

static void pxy_fork_child(void) {
  size_t keep = 0;
  /* The child inherits only the descriptors in its own copy of the table.
   * Parent threads may have held transient pins (refs > descriptors) while
   * blocked in I/O at the fork instant; those pins do not exist in the child,
   * so rebuild every refcount from the inherited slots instead of trusting
   * the copied counts. Reinitialize each object lock before any object can be
   * destroyed, while no other threads exist in the child. */
  for (size_t i = 0; i < table.nobjects; i++) {
    struct pxy_socket *obj = table.objects[i];
    (void)pthread_mutex_init(&obj->lock, NULL);
    obj->refs = 0;
  }
  for (size_t fd = 0; fd < table.nfds; fd++) {
    struct pxy_fd_entry *slot = &table.fds[fd];
    if (slot->state == PXY_SLOT_EMPTY || !slot->obj)
      continue;
    /* A close in flight in the parent has no thread to finish it in the
     * child; let the slot count as an inherited descriptor again so the
     * child owns releasing it (a stale kernel fd is reaped on next use). */
    if (slot->state == PXY_SLOT_CLOSING)
      slot->state = PXY_SLOT_COVERED;
    slot->obj->refs++;
  }
  (void)pthread_mutex_init(&table.lock, NULL);
  (void)pthread_cond_init(&table.close_cond, NULL);
  table.active_closes = 0;
  pxy_internal_depth = 0;
  /* Compact the registry in place, freeing objects with no inherited
   * descriptor (for example ones kept alive only by a parent pin). */
  for (size_t i = 0; i < table.nobjects; i++) {
    struct pxy_socket *obj = table.objects[i];
    if (obj->refs == 0) {
      obj->transport = PXY_TRANSPORT_CLOSED;
      pxy_socket_free(obj);
      continue;
    }
    table.objects[keep++] = obj;
  }
  table.nobjects = keep;
  pxy_internal_depth = 0;
}

/* Registration must be idempotent: pthread_once() re-runs initialize() in
 * every fork() child (its recorded fork generation goes stale across fork),
 * and direct callers such as the test harness bypass the once-control
 * entirely. Registering twice makes the second prepare handler run while
 * the first still holds the locks it acquired, deadlocking the fork in the
 * same thread (Stage 2.9/3.5 assume exactly one handler triple). */
static void pxy_state_init(void) {
  static int registered;
  if (registered)
    return;
  registered = 1;
  (void)pthread_atfork(pxy_fork_prepare, pxy_fork_parent, pxy_fork_child);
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

/* One control connection per call: no locks or inherited connection state after
 * fork. A missing/dead broker is an error, never a direct-network fallback. */
static int rpc(const unsigned char *req, unsigned char *reply, int *received) {
  const char *path = getenv("PXY_SOCKET");
  struct sockaddr_un addr = {0};
  int fd = -1, result = -1, saved;
  size_t done = 0;
  unsigned int saved_depth = pxy_internal_depth;
  *received = -1;
  pxy_internal_depth = saved_depth + 1;
  if (!path || strlen(path) >= sizeof(addr.sun_path)) {
    errno = ECONNREFUSED;
    goto out;
  }
  /* Own RPC is a Unix stream socket and must never enter the UDP path. Call
   * real_socket directly and keep the internal depth guard around the whole
   * exchange so future hooks bypass shim handling for these descriptors. */
  fd = real_socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd < 0)
    goto out;
  if (fcntl(fd, F_SETFD, FD_CLOEXEC) < 0)
    goto out;
  addr.sun_family = AF_UNIX;
  memcpy(addr.sun_path, path, strlen(path) + 1);
  if (real_connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0)
    goto out;
  while (done < MESSAGE_SIZE) {
    ssize_t n = send(fd, req + done, MESSAGE_SIZE - done, MSG_NOSIGNAL);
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
    ssize_t n = recvmsg(fd, &msg, MSG_CMSG_CLOEXEC);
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
            close(got);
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
  if (*received >= 0 && fcntl(*received, F_SETFD, FD_CLOEXEC) < 0)
    goto out;
  result = 0;
out:
  saved = errno;
  if (result < 0 && *received >= 0) {
    close(*received);
    *received = -1;
  }
  if (fd >= 0)
    close(fd);
  pxy_internal_depth = saved_depth;
  errno = saved;
  return result;
}

/* Build the early-activation ConnectUDP request (zero IPv4/port: no initial
 * default destination) and send it through the existing rpc(). Stage 10.5
 * checks the reply status and received endpoint fd in socket(). */
static int udp_connect_request(unsigned char *reply, int *received) {
  unsigned char req[MESSAGE_SIZE];
  request(req, OP_CONNECT_UDP, NULL, 0);
  return rpc(req, reply, received);
}

/* Build one application -> broker data frame (Stage 4.4/4.5/11.1):
 *   [flags:1, reserved:1, port:2 BE, IPv4:4] + payload
 * Early-activated associations have no default destination, so the caller
 * always supplies an explicit IPv4 destination: flags = UDP_FLAG_DEST, reserved
 * = 0, port and address copied from sockaddr_in in network byte order. Validate
 * all arguments, address length/family, zero port, payload pointer/size and
 * frame capacity before touching frame or *frame_len, so an error never leaves
 * a partially written frame. Returns 0 or -1 with errno (EINVAL for arguments,
 * family or port 0; EMSGSIZE for payload or frame size). */
static int pxy_udp_build_frame(unsigned char *frame, size_t frame_cap,
                               const struct sockaddr *addr, socklen_t addrlen,
                               const void *payload, size_t payload_len,
                               size_t *frame_len) PXY_INTERNAL_UNUSED;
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

/* Write one complete IPC frame as a single SOCK_SEQPACKET record (Stage
 * 11.1/11.3/11.9). The caller's send flags (for example MSG_DONTWAIT) are
 * preserved and MSG_NOSIGNAL is always added so a dead broker produces EPIPE or
 * ECONNRESET rather than SIGPIPE. EINTR is retried before any bytes are queued;
 * because SEQPACKET records are atomic, a signal cannot leave a partial frame.
 * A positive short result is reported as EIO and the remainder is not sent as a
 * second record. EAGAIN/EWOULDBLOCK (full nonblocking queue), EPIPE/ECONNRESET
 * (closed broker endpoint) and other local errors are returned unchanged, and
 * nothing is queued on error. Returns 0 or -1 with errno. */
static int pxy_udp_send_frame(int fd, const unsigned char *frame,
                              size_t frame_len, int flags)
    PXY_INTERNAL_UNUSED;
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

/* Supported flag sets from the Stage 2.8 matrix (Stage 11.8). Send accepts
 * MSG_DONTWAIT (passed to the endpoint write), MSG_NOSIGNAL (always added by
 * the frame writer) and MSG_TRUNC (ignored on send as on Linux). Receive
 * accepts MSG_DONTWAIT, MSG_PEEK and MSG_TRUNC, plus MSG_WAITALL (ignored:
 * one call returns one datagram) and MSG_CMSG_CLOEXEC (ignored: no cmsgs are
 * ever produced). Each set applies to its own direction only, so a
 * receive-only flag on a send call or the reverse is unsupported as well.
 * Every other flag, including undefined and vendor bits, fails with
 * EOPNOTSUPP before any other argument is examined, before a frame is queued
 * or consumed and before any socket state changes: a flag the shim cannot
 * honour is never stripped silently. read/readv/write/writev take no flags. */
#define PXY_UDP_SEND_FLAGS (MSG_DONTWAIT | MSG_NOSIGNAL | MSG_TRUNC)
#define PXY_UDP_RECV_FLAGS                                                   \
  (MSG_DONTWAIT | MSG_PEEK | MSG_TRUNC | MSG_WAITALL | MSG_CMSG_CLOEXEC)

/* Pure directed-broadcast test for one local AF_INET interface, in network byte
 * order: dest must equal (address | ~netmask). A /32 has no host bits, and a
 * /31 (RFC3021 point-to-point) has no broadcast address, so only masks with at
 * least two host bits can produce a directed broadcast. This also avoids false
 * positives on unicast addresses that merely end in .255. */
static int pxy_udp_ipv4_is_directed_broadcast(uint32_t addr, uint32_t mask,
                                               uint32_t dest)
    PXY_INTERNAL_UNUSED;
static int pxy_udp_ipv4_is_directed_broadcast(uint32_t addr, uint32_t mask,
                                               uint32_t dest) {
  uint32_t hostmask = ~mask;
  if ((hostmask & (hostmask - 1u)) == 0)
    return 0;
  return dest == (addr | hostmask);
}

/* Interface snapshot for directed-broadcast detection. getifaddrs() opens a
 * netlink socket and receives on it, which is both too costly for every
 * send/connect and races with concurrent close()/dup2() fd-number churn; the
 * immutable snapshot is loaded once and published atomically so readers need
 * no locks (fork-safe). */
struct pxy_broadcast_iface {
  uint32_t addr;
  uint32_t mask;
};

struct pxy_broadcast_snapshot {
  size_t count;
  struct pxy_broadcast_iface entries[];
};

static _Atomic(const struct pxy_broadcast_snapshot *) pxy_broadcast_ifaces;

static struct pxy_broadcast_snapshot *pxy_udp_load_broadcast_snapshot(void) {
  struct ifaddrs *ifs, *ifa;
  struct pxy_broadcast_snapshot *snap;
  size_t count = 0, i = 0;
  int saved = errno;
  unsigned int saved_depth = pxy_internal_depth;
  pxy_internal_depth = saved_depth + 1;
  if (getifaddrs(&ifs) != 0) {
    pxy_internal_depth = saved_depth;
    errno = saved;
    return NULL;
  }
  for (ifa = ifs; ifa; ifa = ifa->ifa_next) {
    if (ifa->ifa_addr && ifa->ifa_netmask &&
        ifa->ifa_addr->sa_family == AF_INET &&
        ifa->ifa_netmask->sa_family == AF_INET)
      count++;
  }
  snap = malloc(sizeof(*snap) + count * sizeof(snap->entries[0]));
  if (snap) {
    snap->count = count;
    for (ifa = ifs; ifa; ifa = ifa->ifa_next) {
      const struct sockaddr_in *addr, *mask;
      if (!ifa->ifa_addr || !ifa->ifa_netmask ||
          ifa->ifa_addr->sa_family != AF_INET ||
          ifa->ifa_netmask->sa_family != AF_INET)
        continue;
      addr = (const struct sockaddr_in *)ifa->ifa_addr;
      mask = (const struct sockaddr_in *)ifa->ifa_netmask;
      snap->entries[i].addr = addr->sin_addr.s_addr;
      snap->entries[i].mask = mask->sin_addr.s_addr;
      i++;
    }
  }
  freeifaddrs(ifs);
  pxy_internal_depth = saved_depth;
  errno = saved;
  return snap;
}

/* Linux requires SO_BROADCAST for a datagram addressed to a broadcast IPv4
 * destination (udp_sendmsg and connect both return EACCES otherwise). The shim
 * has no route lookup, so it recognizes limited broadcast (255.255.255.255)
 * unconditionally and a directed broadcast when dest equals
 * (local address | ~netmask) for some local AF_INET interface. The netmask
 * comparison covers /25-/30 and shorter prefixes and prevents false positives
 * on unicast addresses routed through another network. If getifaddrs() fails
 * only limited broadcast is recognized. errno is preserved so probing does not
 * change the result of callers that succeed. */
static int pxy_udp_destination_is_broadcast(const struct sockaddr_in *sin)
    PXY_INTERNAL_UNUSED;
static int pxy_udp_destination_is_broadcast(const struct sockaddr_in *sin) {
  uint32_t dest = sin->sin_addr.s_addr;
  const struct pxy_broadcast_snapshot *snap;
  int found = 0;
  int saved = errno;
  if (dest == htonl(INADDR_BROADCAST))
    return 1;
  snap = atomic_load_explicit(&pxy_broadcast_ifaces, memory_order_acquire);
  if (!snap) {
    struct pxy_broadcast_snapshot *loaded =
        pxy_udp_load_broadcast_snapshot();
    if (loaded) {
      const struct pxy_broadcast_snapshot *expected = NULL;
      if (atomic_compare_exchange_strong_explicit(
              &pxy_broadcast_ifaces, &expected, loaded,
              memory_order_acq_rel, memory_order_acquire)) {
        snap = loaded;
      } else {
        free(loaded);
        snap = expected;
      }
    }
  }
  if (!snap) {
    errno = saved;
    return 0;
  }
  for (size_t i = 0; i < snap->count; i++) {
    if (pxy_udp_ipv4_is_directed_broadcast(snap->entries[i].addr,
                                           snap->entries[i].mask, dest)) {
      found = 1;
      break;
    }
  }
  errno = saved;
  return found;
}

/* Validate and send one covered UDP datagram (Stage 11.3). The supported
 * send-side flag set is fixed by the Stage 2.8 matrix: MSG_DONTWAIT is passed
 * to the local socketpair write, MSG_NOSIGNAL is always added by the frame
 * writer, and MSG_TRUNC is accepted and ignored on send as on Linux. Any other
 * flag returns EOPNOTSUPP instead of being silently dropped. With no explicit
 * destination (NULL address or zero length, and always for send()), the
 * committed connected peer is snapshotted under obj->lock; a socket without a
 * peer fails with EDESTADDRREQ. The frame always carries an explicit
 * UDP_FLAG_DEST destination because early-activated associations have no
 * broker-side default, and pxy_udp_build_frame validates family/length/port and
 * payload size before touching payload memory. A broadcast destination also
 * requires the shadow SO_BROADCAST option and otherwise fails with EACCES
 * before auto-bind or queueing, matching Linux. Success returns the user
 * payload length, never the IPC frame length (zero for an empty datagram);
 * local write errors such as EAGAIN/EMSGSIZE/EPIPE are returned unchanged. */
static ssize_t pxy_udp_send_message_ref(const struct pxy_fd_ref *ref, int fd,
                                        struct pxy_socket *obj,
                                        const void *payload, size_t payload_len,
                                        int flags, const struct sockaddr *addr,
                                        socklen_t addrlen) {
  const int supported = PXY_UDP_SEND_FLAGS;
  struct sockaddr_in peer;
  struct sockaddr_in autobind_name;
  const struct sockaddr *dest = addr;
  socklen_t dest_len = addrlen;
  unsigned char frame[UDP_MAX_FRAME];
  size_t frame_len = 0;
  int connected;
  int autobind_fd = -1;
  int saved;
  if (pxy_fd_ref_check(ref) < 0)
    return -1;
  if (!obj) {
    errno = EBADF;
    return -1;
  }
  if ((flags & ~supported) != 0) {
    errno = EOPNOTSUPP;
    return -1;
  }
  if (!dest || dest_len == 0) {
    if (pxy_fd_ref_check(ref) < 0)
      return -1;
    pthread_mutex_lock(&obj->lock);
    connected = obj->state == PXY_SOCKET_CONNECTED && obj->connected;
    if (connected)
      peer = obj->peer;
    pthread_mutex_unlock(&obj->lock);
    if (!connected) {
      errno = EDESTADDRREQ;
      return -1;
    }
    dest = (const struct sockaddr *)&peer;
    dest_len = (socklen_t)sizeof(peer);
  }
  if (pxy_udp_build_frame(frame, sizeof(frame), dest, dest_len, payload,
                          payload_len, &frame_len) < 0)
    return -1;
  if (pxy_udp_destination_is_broadcast(
          (const struct sockaddr_in *)dest)) {
    int broadcast;
    if (pxy_fd_ref_check(ref) < 0)
      return -1;
    pthread_mutex_lock(&obj->lock);
    broadcast = obj->options.broadcast;
    pthread_mutex_unlock(&obj->lock);
    if (!broadcast) {
      errno = EACCES;
      return -1;
    }
  }
  /* 2.5: the first send with a destination automatically binds 0.0.0.0:0 on
   * the hidden reservation socket when no bind is recorded. Every argument
   * error above precedes it; a reservation failure is reported as the send
   * error (2.4), and the record is committed below only when the frame was
   * actually queued, so a failed send closes the reservation and leaves
   * 0.0.0.0:0 without a reservation (2.5 rollback). */
  if (pxy_fd_ref_check(ref) < 0)
    return -1;
  if (pxy_udp_autobind_begin(obj, &autobind_fd, &autobind_name) < 0)
    return -1;
  /* The reservation/autobind path releases obj->lock and may race with a
   * dup2/dup3 retarget: revalidate before writing the frame so a frame built
   * from this object's peer never enters another object's Unix endpoint. */
  if (pxy_fd_ref_check(ref) < 0) {
    pxy_udp_autobind_discard(autobind_fd);
    return -1;
  }
  if (pxy_udp_send_frame(fd, frame, frame_len, flags & MSG_DONTWAIT) < 0) {
    saved = errno;
    if (pxy_fd_ref_check(ref) < 0) {
      pxy_udp_autobind_discard(autobind_fd);
      return -1;
    }
    pxy_udp_autobind_discard(autobind_fd);
    errno = saved;
    return -1;
  }
  if (pxy_fd_ref_check(ref) < 0) {
    pxy_udp_autobind_discard(autobind_fd);
    return -1;
  }
  if (autobind_fd >= 0)
    pxy_udp_autobind_commit(obj, autobind_fd, &autobind_name);
  return (ssize_t)payload_len;
}

static ssize_t pxy_udp_send_message(int fd, struct pxy_socket *obj,
                                    const void *payload, size_t payload_len,
                                    int flags, const struct sockaddr *addr,
                                    socklen_t addrlen) {
  return pxy_udp_send_message_ref(NULL, fd, obj, payload, payload_len, flags,
                                  addr, addrlen);
}

/* Read one complete broker -> application frame (Stage 4.4/4.5/11.4/11.9)
 * into a caller-owned buffer of at least UDP_FRAME_HEADER_SIZE +
 * UDP_MAX_DATAGRAM bytes. The caller's receive flags may include MSG_DONTWAIT
 * and MSG_PEEK. Malformed frames are consumed and skipped without exposing
 * their header or payload to the application: a record shorter than the
 * 8-byte header, non-zero flags/reserved bytes, a payload above UDP_MAX_PAYLOAD
 * (frame above UDP_MAX_FRAME), or an oversized record beyond the read buffer.
 * The internal MSG_TRUNC makes the endpoint return the true record length so
 * an oversized record is detected instead of being silently truncated. A
 * connected socket whose Unix endpoint has no connected-peer BPF filter (direct
 * unit tests that set obj->connected manually) skips frames whose source port
 * does not match the committed peer; it also requires the source IPv4 to match
 * unless the peer is a synthetic-DNS answer (Stage 2.7). With a kernel filter
 * attached, admission filtering is authoritative and the shim does not
 * re-filter: frames already queued before a reconnect/AF_UNSPEC keep their
 * captured source and remain deliverable. With MSG_PEEK the returned valid
 * frame stays queued, but skipped malformed/filtered records are already
 * consumed so they cannot permanently hide the next valid datagram. EINTR is
 * retried (on both
 * the read and peek-discard syscalls) so a signal never loses or duplicates a
 * frame; EAGAIN/EWOULDBLOCK and other local errors are returned unchanged. A
 * raw seqpacket EOF (0, also an unexpected zero-length record) is mapped to
 * ECONNRESET (Stage 5.3) and repeated calls stay at EOF/ECONNRESET; empty
 * datagrams are 8-byte frames and return payload length 0. Returns 0 with
 * source and payload length on success, or -1 with errno. */
struct pxy_udp_datagram {
  struct sockaddr_in source;
  size_t payload_len;
};

static int pxy_udp_recv_frame(int fd, struct pxy_socket *obj,
                              unsigned char *frame, size_t frame_cap,
                              int flags, struct pxy_udp_datagram *out)
    PXY_INTERNAL_UNUSED;
static int pxy_udp_recv_frame_ref(const struct pxy_fd_ref *ref, int fd,
                                  struct pxy_socket *obj, unsigned char *frame,
                                  size_t frame_cap, int flags,
                                  struct pxy_udp_datagram *out)
    PXY_INTERNAL_UNUSED;
static int pxy_udp_recv_frame_ref(const struct pxy_fd_ref *ref, int fd,
                                  struct pxy_socket *obj, unsigned char *frame,
                                  size_t frame_cap, int flags,
                                  struct pxy_udp_datagram *out) {
  struct sockaddr_in peer = {0};
  int peer_synthetic = 0;
  int connected = 0;
  int kernel_filter = 0;
  if (pxy_fd_ref_check(ref) < 0)
    return -1;
  if (!frame || frame_cap < UDP_FRAME_HEADER_SIZE || !out) {
    errno = EINVAL;
    return -1;
  }
  if (obj) {
    if (pxy_fd_ref_check(ref) < 0)
      return -1;
    pthread_mutex_lock(&obj->lock);
    connected = obj->state == PXY_SOCKET_CONNECTED && obj->connected;
    if (connected) {
      peer = obj->peer;
      peer_synthetic = obj->peer_synthetic;
      /* Forked endpoints use per-process software filtering because the
       * kernel filter was attached to the now-shared open file description. */
      kernel_filter = obj->kernel_filter && !obj->shared_filter;
    }
    pthread_mutex_unlock(&obj->lock);
  }
  for (;;) {
    /* MSG_TRUNC is internal to this read: it reports the full record length
     * so records larger than frame_cap are rejected as malformed rather than
     * truncated into a valid-looking payload. The caller's MSG_TRUNC return
     * convention is implemented later from out->payload_len. */
    int read_flags = (flags & (MSG_DONTWAIT | MSG_PEEK)) | MSG_TRUNC;
    ssize_t n;
    int n_errno;
    struct sockaddr_in source;
    int malformed, filtered = 0;
    if (pxy_fd_ref_check(ref) < 0)
      return -1;
    for (;;) {
      n = real_recvfrom(fd, frame, frame_cap, read_flags, NULL, NULL);
      if (n < 0 && errno == EINTR) {
        if (pxy_fd_ref_check(ref) < 0)
          return -1;
        continue;
      }
      break;
    }
    if (n < 0) {
      n_errno = errno;
      if (pxy_fd_ref_check(ref) < 0)
        return -1;
      errno = n_errno;
      return -1;
    }
    /* A blocking read may have been retargeted while waiting: revalidate
     * before parsing or returning the frame under the pinned object's filter
     * and source state. */
    if (pxy_fd_ref_check(ref) < 0)
      return -1;
    if (n == 0) {
      errno = ECONNRESET;
      return -1;
    }
    malformed = (size_t)n < UDP_FRAME_HEADER_SIZE ||
                (size_t)n > UDP_MAX_FRAME || (size_t)n > frame_cap ||
                frame[0] != 0 || frame[1] != 0;
    if (!malformed) {
      memset(&source, 0, sizeof(source));
      source.sin_family = AF_INET;
      memcpy(&source.sin_port, frame + 2, sizeof(source.sin_port));
      memcpy(&source.sin_addr.s_addr, frame + 4,
             sizeof(source.sin_addr.s_addr));
      if (connected && !kernel_filter &&
          (source.sin_port != peer.sin_port ||
           (!peer_synthetic &&
            source.sin_addr.s_addr != peer.sin_addr.s_addr)))
        filtered = 1;
    }
    if (malformed || filtered) {
      if (read_flags & MSG_PEEK) {
        /* Discard the peeked bad/filtered record so the next iteration can
         * advance to the following frame. The discard is always nonblocking:
         * the record was just seen in the queue, so waiting here could only
         * stall when another reader consumed it first, and a blocking wait
         * would then swallow the next (possibly valid) frame. The caller's
         * MSG_DONTWAIT still decides whether the following peek waits. */
        if (pxy_fd_ref_check(ref) < 0)
          return -1;
        for (;;) {
          ssize_t discard =
              real_recvfrom(fd, frame, frame_cap, MSG_DONTWAIT, NULL, NULL);
          if (discard < 0 && errno == EINTR) {
            if (pxy_fd_ref_check(ref) < 0)
              return -1;
            continue;
          }
          break;
        }
        if (pxy_fd_ref_check(ref) < 0)
          return -1;
      }
      continue;
    }
    if (pxy_fd_ref_check(ref) < 0)
      return -1;
    out->source = source;
    out->payload_len = (size_t)n - UDP_FRAME_HEADER_SIZE;
    return 0;
  }
}

static int pxy_udp_recv_frame(int fd, struct pxy_socket *obj,
                              unsigned char *frame, size_t frame_cap,
                              int flags, struct pxy_udp_datagram *out) {
  return pxy_udp_recv_frame_ref(NULL, fd, obj, frame, frame_cap, flags, out);
}

/* Receive one covered UDP datagram (Stage 11.4) and copy its payload to the
 * application buffer. The supported receive flag set is fixed by the Stage 2.8
 * matrix: MSG_PEEK leaves a valid frame queued, MSG_TRUNC returns the full
 * payload length even when the buffer is short (otherwise the copied prefix
 * length is returned), MSG_DONTWAIT is passed to the endpoint read, and
 * MSG_WAITALL/MSG_CMSG_CLOEXEC are accepted and ignored (datagram framing, no
 * cmsgs). Any other flag fails with EOPNOTSUPP before consuming a frame.
 * Source reporting follows recvfrom/Linux rules: when addr is NULL it is
 * ignored (and *addrlen is left untouched even if non-NULL); when addr is
 * non-NULL addrlen is required (NULL -> EFAULT), at most the caller's input
 * capacity is copied, and *addrlen is set to sizeof(struct sockaddr_in).
 * NULL buf with zero len is valid; NULL buf with non-zero len fails EFAULT
 * before reading. Success returns the user payload length (0 for an empty
 * datagram), never the 8-byte IPC header. */
static ssize_t pxy_udp_recv_message_ref(const struct pxy_fd_ref *ref, int fd,
                                        struct pxy_socket *obj, void *buf,
                                        size_t len, int flags,
                                        struct sockaddr *addr,
                                        socklen_t *addrlen)
    PXY_INTERNAL_UNUSED;
static ssize_t pxy_udp_recv_message_ref(const struct pxy_fd_ref *ref, int fd,
                                        struct pxy_socket *obj, void *buf,
                                        size_t len, int flags,
                                        struct sockaddr *addr,
                                        socklen_t *addrlen) {
  const int supported = PXY_UDP_RECV_FLAGS;
  unsigned char frame[UDP_FRAME_HEADER_SIZE + UDP_MAX_DATAGRAM];
  struct pxy_udp_datagram datagram;
  size_t copied;
  socklen_t capacity = 0;
  if (pxy_fd_ref_check(ref) < 0)
    return -1;
  if (!obj) {
    errno = EBADF;
    return -1;
  }
  if ((flags & ~supported) != 0) {
    errno = EOPNOTSUPP;
    return -1;
  }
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
  if (pxy_udp_recv_frame_ref(ref, fd, obj, frame, sizeof(frame), flags,
                             &datagram) < 0)
    return -1;
  /* Do not expose the received payload/source if the fd was retargeted while
   * the frame was being read or skipped. */
  if (pxy_fd_ref_check(ref) < 0)
    return -1;
  copied = datagram.payload_len < len ? datagram.payload_len : len;
  if (copied > 0)
    memcpy(buf, frame + UDP_FRAME_HEADER_SIZE, copied);
  if (addr) {
    size_t ncopy = capacity;
    if (ncopy > sizeof(datagram.source))
      ncopy = sizeof(datagram.source);
    if (ncopy > 0)
      memcpy(addr, &datagram.source, ncopy);
    *addrlen = (socklen_t)sizeof(datagram.source);
  }
  if (flags & MSG_TRUNC)
    return (ssize_t)datagram.payload_len;
  return (ssize_t)copied;
}

static ssize_t pxy_udp_recv_message(int fd, struct pxy_socket *obj, void *buf,
                                    size_t len, int flags,
                                    struct sockaddr *addr,
                                    socklen_t *addrlen) {
  return pxy_udp_recv_message_ref(NULL, fd, obj, buf, len, flags, addr,
                                  addrlen);
}

/* Covered UDP sendmsg/recvmsg (Stage 11.5) layered over the send/recv helpers.
 * msg_iov gather/scatter supports multiple vectors, empty elements, zero-length
 * datagrams and a total capacity shorter than the datagram. msg_iovlen above
 * IOV_MAX fails with EMSGSIZE and a NULL msg_iov with a non-zero count with
 * EFAULT, matching Linux. On send, any msg_controllen > 0 is unsupported
 * (Stage 2.8/11.8): a non-NULL msg_control fails with EOPNOTSUPP and a NULL
 * one with EFAULT as on Linux. The shim does not parse cmsg headers, so a
 * malformed, unknown, honoured-on-Linux (IP_PKTINFO, IP_TTL, ...) or
 * ignored-on-Linux cmsg is all rejected the same way rather than dropped or
 * half-applied, and the check precedes the iovec, destination and payload
 * checks. msg_controllen 0 is accepted whatever msg_control points to.
 * msg_name/msg_namelen follow sendto (NULL or zero length selects the default
 * peer, an explicit IPv4 destination is a temporary per-datagram override, and
 * no peer gives EDESTADDRREQ). On receive, msg_control is ignored, the control
 * buffer is never written and msg_controllen is set to 0 on success, so no
 * cmsg is ever reported (IP_PKTINFO, timestamps, credentials and the like are
 * unsupported); msg_name NULL leaves msg_namelen untouched, while a non-NULL
 * short name buffer copies only its capacity and still reports
 * sizeof(struct sockaddr_in). msg_flags is replaced with 0 plus MSG_TRUNC
 * when the datagram was truncated; MSG_CTRUNC is never reported. With input
 * MSG_TRUNC the full datagram length is returned, otherwise the copied length. */
static ssize_t pxy_udp_sendmsg_message_ref(const struct pxy_fd_ref *ref,
                                           int fd, struct pxy_socket *obj,
                                           const struct msghdr *msg,
                                           int flags) {
  unsigned char payload[UDP_MAX_PAYLOAD];
  size_t total = 0, offset = 0;
  if (pxy_fd_ref_check(ref) < 0)
    return -1;
  if (!obj) {
    errno = EBADF;
    return -1;
  }
  if (!msg) {
    errno = EFAULT;
    return -1;
  }
  if ((flags & ~PXY_UDP_SEND_FLAGS) != 0) {
    errno = EOPNOTSUPP;
    return -1;
  }
  if (msg->msg_controllen > 0) {
    errno = msg->msg_control ? EOPNOTSUPP : EFAULT;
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
  return pxy_udp_send_message_ref(ref, fd, obj, payload, total, flags,
                                  (const struct sockaddr *)msg->msg_name,
                                  msg->msg_namelen);
}

static ssize_t pxy_udp_sendmsg_message(int fd, struct pxy_socket *obj,
                                       const struct msghdr *msg, int flags) {
  return pxy_udp_sendmsg_message_ref(NULL, fd, obj, msg, flags);
}

static ssize_t pxy_udp_recvmsg_message_ref(const struct pxy_fd_ref *ref,
                                           int fd, struct pxy_socket *obj,
                                           struct msghdr *msg, int flags) {
  unsigned char payload[UDP_MAX_DATAGRAM];
  size_t capacity = 0, copied, offset = 0;
  ssize_t full;
  if (pxy_fd_ref_check(ref) < 0)
    return -1;
  if (!obj) {
    errno = EBADF;
    return -1;
  }
  if (!msg) {
    errno = EFAULT;
    return -1;
  }
  if ((flags & ~PXY_UDP_RECV_FLAGS) != 0) {
    errno = EOPNOTSUPP;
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
  full = pxy_udp_recv_message_ref(
      ref, fd, obj, payload, capacity, flags | MSG_TRUNC,
      msg->msg_name ? (struct sockaddr *)msg->msg_name : NULL,
      msg->msg_name ? &msg->msg_namelen : NULL);
  if (full < 0)
    return -1;
  if (pxy_fd_ref_check(ref) < 0)
    return -1;
  copied = (size_t)full < capacity ? (size_t)full : capacity;
  if (copied > 0) {
    for (size_t i = 0; i < msg->msg_iovlen && copied > 0; i++) {
      size_t len = msg->msg_iov[i].iov_len;
      size_t chunk = len < copied ? len : copied;
      if (chunk == 0)
        continue;
      if (!msg->msg_iov[i].iov_base) {
        errno = EFAULT;
        return -1;
      }
      memcpy(msg->msg_iov[i].iov_base, payload + offset, chunk);
      offset += chunk;
      copied -= chunk;
    }
  }
  msg->msg_flags = (size_t)full > capacity ? MSG_TRUNC : 0;
  msg->msg_controllen = 0;
  return (flags & MSG_TRUNC) ? full
                             : (ssize_t)((size_t)full < capacity
                                             ? (size_t)full
                                             : capacity);
}

static ssize_t pxy_udp_recvmsg_message(int fd, struct pxy_socket *obj,
                                       struct msghdr *msg, int flags) {
  return pxy_udp_recvmsg_message_ref(NULL, fd, obj, msg, flags);
}

/* Covered UDP read/write and readv/writev (Stage 11.6) layered over the
 * datagram send/recv helpers. read/write behave as recv/send without addresses:
 * connected sockets use the committed default peer and connected filter, while
 * unconnected reads accept any source and a no-peer write fails with
 * EDESTADDRREQ. Linux zero-length rules are preserved: write(fd, buf, 0) sends
 * one empty datagram (and still requires a peer), whereas writev() with zero
 * total iovec length (including iovcnt 0) returns 0 without sending or checking
 * the peer; read(fd, buf, 0) and readv() with zero total capacity return 0
 * without consuming a queued datagram. readv/writev reject negative or
 * > IOV_MAX counts with EINVAL and a NULL iov with a non-zero count with
 * EFAULT, skip empty iovec elements, and gather/scatter multiple iovecs while
 * preserving one user datagram per call. */
static ssize_t pxy_udp_read_message_ref(const struct pxy_fd_ref *ref, int fd,
                                        struct pxy_socket *obj, void *buf,
                                        size_t len) {
  if (pxy_fd_ref_check(ref) < 0)
    return -1;
  if (!obj) {
    errno = EBADF;
    return -1;
  }
  if (len == 0)
    return 0;
  return pxy_udp_recv_message_ref(ref, fd, obj, buf, len, 0, NULL, NULL);
}

static ssize_t pxy_udp_read_message(int fd, struct pxy_socket *obj, void *buf,
                                    size_t len) {
  return pxy_udp_read_message_ref(NULL, fd, obj, buf, len);
}

static ssize_t pxy_udp_write_message_ref(const struct pxy_fd_ref *ref, int fd,
                                         struct pxy_socket *obj,
                                         const void *buf, size_t len) {
  if (pxy_fd_ref_check(ref) < 0)
    return -1;
  if (!obj) {
    errno = EBADF;
    return -1;
  }
  return pxy_udp_send_message_ref(ref, fd, obj, buf, len, 0, NULL, 0);
}

static ssize_t pxy_udp_write_message(int fd, struct pxy_socket *obj,
                                     const void *buf, size_t len) {
  return pxy_udp_write_message_ref(NULL, fd, obj, buf, len);
}

static ssize_t pxy_udp_readv_message_ref(const struct pxy_fd_ref *ref, int fd,
                                         struct pxy_socket *obj,
                                         const struct iovec *iov, int iovcnt) {
  unsigned char payload[UDP_MAX_DATAGRAM];
  size_t capacity = 0, copied, offset = 0;
  ssize_t full;
  if (pxy_fd_ref_check(ref) < 0)
    return -1;
  if (!obj) {
    errno = EBADF;
    return -1;
  }
  if (iovcnt < 0 || iovcnt > IOV_MAX) {
    errno = EINVAL;
    return -1;
  }
  if (iovcnt > 0 && !iov) {
    errno = EFAULT;
    return -1;
  }
  for (int i = 0; i < iovcnt; i++) {
    size_t len = iov[i].iov_len;
    if (len > UDP_MAX_DATAGRAM - capacity)
      capacity = UDP_MAX_DATAGRAM;
    else
      capacity += len;
  }
  if (capacity == 0)
    return 0;
  full = pxy_udp_recv_message_ref(ref, fd, obj, payload, capacity, 0, NULL,
                                  NULL);
  if (full < 0)
    return -1;
  if (pxy_fd_ref_check(ref) < 0)
    return -1;
  copied = (size_t)full;
  for (int i = 0; i < iovcnt && copied > 0; i++) {
    size_t len = iov[i].iov_len;
    size_t chunk = len < copied ? len : copied;
    if (chunk == 0)
      continue;
    if (!iov[i].iov_base) {
      errno = EFAULT;
      return -1;
    }
    memcpy(iov[i].iov_base, payload + offset, chunk);
    offset += chunk;
    copied -= chunk;
  }
  return full;
}

static ssize_t pxy_udp_readv_message(int fd, struct pxy_socket *obj,
                                     const struct iovec *iov, int iovcnt) {
  return pxy_udp_readv_message_ref(NULL, fd, obj, iov, iovcnt);
}

static ssize_t pxy_udp_writev_message_ref(const struct pxy_fd_ref *ref, int fd,
                                          struct pxy_socket *obj,
                                          const struct iovec *iov,
                                          int iovcnt) {
  unsigned char payload[UDP_MAX_PAYLOAD];
  size_t total = 0, offset = 0;
  if (pxy_fd_ref_check(ref) < 0)
    return -1;
  if (!obj) {
    errno = EBADF;
    return -1;
  }
  if (iovcnt < 0 || iovcnt > IOV_MAX) {
    errno = EINVAL;
    return -1;
  }
  if (iovcnt > 0 && !iov) {
    errno = EFAULT;
    return -1;
  }
  for (int i = 0; i < iovcnt; i++) {
    size_t len = iov[i].iov_len;
    if (len > UDP_MAX_PAYLOAD - total) {
      errno = EMSGSIZE;
      return -1;
    }
    total += len;
  }
  if (total == 0)
    return 0;
  for (int i = 0; i < iovcnt; i++) {
    size_t len = iov[i].iov_len;
    if (len == 0)
      continue;
    if (!iov[i].iov_base) {
      errno = EFAULT;
      return -1;
    }
    memcpy(payload + offset, iov[i].iov_base, len);
    offset += len;
  }
  return pxy_udp_send_message_ref(ref, fd, obj, payload, total, 0, NULL, 0);
}

static ssize_t pxy_udp_writev_message(int fd, struct pxy_socket *obj,
                                      const struct iovec *iov, int iovcnt) {
  return pxy_udp_writev_message_ref(NULL, fd, obj, iov, iovcnt);
}

/* Copy a logical IPv4 name to the caller with the Linux getsockname/
 * getpeername length conventions (Stage 2.5/12.1). addrlen is value-result:
 * at most the caller's input capacity is copied, always from the start of the
 * sockaddr_in (family first), and *addrlen reports sizeof(struct sockaddr_in)
 * even when the buffer was shorter; a larger buffer still receives only the
 * 16-byte structure. Null addr or null addrlen fails with EFAULT without
 * writing anything. */
static int pxy_udp_copy_name(const struct sockaddr_in *src,
                             struct sockaddr *addr, socklen_t *addrlen) {
  socklen_t capacity, ncopy;
  if (!addr || !addrlen) {
    errno = EFAULT;
    return -1;
  }
  capacity = *addrlen;
  ncopy = capacity < sizeof(*src) ? capacity : (socklen_t)sizeof(*src);
  if (ncopy > 0)
    memcpy(addr, src, ncopy);
  *addrlen = (socklen_t)sizeof(*src);
  return 0;
}

/* Local name of a covered UDP socket (Stage 2.5/12.1), answered from the
 * shadow bind state and never from the replaced Unix SOCK_SEQPACKET fd. With
 * no explicit or automatic bind the zeroed shadow reports 0.0.0.0:0; an
 * explicit or automatic bind records its address in shadow_local, including
 * the kernel-chosen port for a zero bind port, so the recorded value is
 * reported exactly. The shadow bind survives connect() and
 * connect(AF_UNSPEC), so the name is stable across them (an INADDR_ANY bind
 * keeps reporting 0.0.0.0 even while connected). The shim never invents an
 * address or port here. */
static int pxy_udp_getsockname(const struct pxy_fd_ref *ref,
                               struct pxy_socket *obj, struct sockaddr *addr,
                               socklen_t *addrlen) {
  struct sockaddr_in local;
  if (pxy_fd_ref_check(ref) < 0)
    return -1;
  if (!obj) {
    errno = EBADF;
    return -1;
  }
  pthread_mutex_lock(&obj->lock);
  local = obj->shadow_local;
  pthread_mutex_unlock(&obj->lock);
  if (pxy_fd_ref_check(ref) < 0)
    return -1;
  return pxy_udp_copy_name(&local, addr, addrlen);
}

/* Committed default peer of a covered UDP socket (Stage 2.3/2.7/12.1),
 * answered from shim state and never read from the Unix endpoint. A socket
 * that was never connected, or whose peer was cleared by
 * connect(AF_UNSPEC), has no peer: getpeername fails with ENOTCONN and
 * leaves the caller's address buffer and length unchanged, matching Linux
 * (the ENOTCONN check precedes the argument checks, as in the kernel).
 * While connected the committed sockaddr_in is reported; a later reconnect
 * atomically replaces it. */
static int pxy_udp_getpeername(const struct pxy_fd_ref *ref,
                               struct pxy_socket *obj, struct sockaddr *addr,
                               socklen_t *addrlen) {
  struct sockaddr_in peer;
  int connected;
  if (pxy_fd_ref_check(ref) < 0)
    return -1;
  if (!obj) {
    errno = EBADF;
    return -1;
  }
  pthread_mutex_lock(&obj->lock);
  connected = obj->state == PXY_SOCKET_CONNECTED && obj->connected;
  if (connected)
    peer = obj->peer;
  pthread_mutex_unlock(&obj->lock);
  if (pxy_fd_ref_check(ref) < 0)
    return -1;
  if (!connected) {
    errno = ENOTCONN;
    return -1;
  }
  return pxy_udp_copy_name(&peer, addr, addrlen);
}

/* Copy one getsockopt value with the native Linux length conventions
 * (Stage 2.8/12.2): optlen is value-result, at most min(*optlen, value size)
 * bytes are copied from the start of the value and *optlen reports the copied
 * size; a negative input length is EINVAL and a null optval with a positive
 * length is EFAULT. A zero length copies nothing and still succeeds. */
static int pxy_udp_copy_option(const void *value, size_t valuesize,
                               void *optval, socklen_t *optlen) {
  socklen_t len, copied;
  if (!optlen) {
    errno = EFAULT;
    return -1;
  }
  len = *optlen;
  if ((int)len < 0) {
    errno = EINVAL;
    return -1;
  }
  copied = len < valuesize ? len : (socklen_t)valuesize;
  if (copied > 0) {
    if (!optval) {
      errno = EFAULT;
      return -1;
    }
    memcpy(optval, value, copied);
  }
  *optlen = copied;
  return 0;
}

/* Covered UDP getsockopt (2.8 matrix / 12.2/12.3). The application fd is a
 * Unix SOCK_SEQPACKET endpoint whose kernel answers would leak the transport
 * identity, so the identity options are emulated from shim logical state:
 * SO_TYPE reports SOCK_DGRAM, SO_DOMAIN AF_INET and SO_PROTOCOL IPPROTO_UDP
 * before and after activation, never AF_UNIX/SOCK_SEQPACKET/0. SO_ERROR
 * returns and clears the shim-recorded pending error (0 when none) without
 * consulting the endpoint. SO_RCVTIMEO/SO_SNDTIMEO report the shadow values
 * recorded by setsockopt. SO_REUSEADDR/SO_REUSEPORT/SO_BROADCAST report the
 * shadowed bind options recorded by setsockopt (12.3), which the 2.4 bind
 * path will apply to the hidden reservation socket. SO_SNDBUF/SO_RCVBUF are
 * delegated to the endpoint kernel socket, whose queues are the local
 * datagram buffers (2.8). Unlisted SOL_SOCKET option names and every other
 * level, including all IPPROTO_IP and multicast options, fail explicitly
 * with ENOPROTOOPT instead of returning or silently accepting Unix-endpoint
 * values. */
static int pxy_udp_getsockopt(const struct pxy_fd_ref *ref,
                              struct pxy_socket *obj, int fd, int level,
                              int optname, void *optval, socklen_t *optlen) {
  int value;
  struct timeval timeout;
  int saved;
  if (pxy_fd_ref_check(ref) < 0)
    return -1;
  if (!obj) {
    errno = EBADF;
    return -1;
  }
  if (level == SOL_SOCKET) {
    switch (optname) {
    case SO_TYPE:
      value = SOCK_DGRAM;
      if (pxy_fd_ref_check(ref) < 0)
        return -1;
      return pxy_udp_copy_option(&value, sizeof(value), optval, optlen);
    case SO_DOMAIN:
      value = AF_INET;
      if (pxy_fd_ref_check(ref) < 0)
        return -1;
      return pxy_udp_copy_option(&value, sizeof(value), optval, optlen);
    case SO_PROTOCOL:
      value = IPPROTO_UDP;
      if (pxy_fd_ref_check(ref) < 0)
        return -1;
      return pxy_udp_copy_option(&value, sizeof(value), optval, optlen);
    case SO_ERROR:
      pthread_mutex_lock(&obj->lock);
      value = obj->options.pending_error;
      obj->options.pending_error = 0;
      pthread_mutex_unlock(&obj->lock);
      if (pxy_fd_ref_check(ref) < 0)
        return -1;
      return pxy_udp_copy_option(&value, sizeof(value), optval, optlen);
    case SO_REUSEADDR:
    case SO_REUSEPORT:
    case SO_BROADCAST:
      /* 2.8/12.3: shadowed bind options, reported until the 2.4 bind path
       * applies them to the hidden reservation socket. */
      pthread_mutex_lock(&obj->lock);
      if (optname == SO_REUSEADDR)
        value = obj->options.reuseaddr;
      else if (optname == SO_REUSEPORT)
        value = obj->options.reuseport;
      else
        value = obj->options.broadcast;
      pthread_mutex_unlock(&obj->lock);
      if (pxy_fd_ref_check(ref) < 0)
        return -1;
      return pxy_udp_copy_option(&value, sizeof(value), optval, optlen);
    case SO_RCVTIMEO:
    case SO_SNDTIMEO:
      pthread_mutex_lock(&obj->lock);
      timeout = optname == SO_RCVTIMEO ? obj->options.rcvtimeo
                                       : obj->options.sndtimeo;
      pthread_mutex_unlock(&obj->lock);
      if (pxy_fd_ref_check(ref) < 0)
        return -1;
      return pxy_udp_copy_option(&timeout, sizeof(timeout), optval, optlen);
    case SO_SNDBUF:
    case SO_RCVBUF:
      /* 2.8: delegated to the current application endpoint kernel socket;
       * the endpoint queue is the local datagram buffer. */
      if (!real_getsockopt) {
        errno = ENOSYS;
        return -1;
      }
      if (pxy_fd_ref_check(ref) < 0)
        return -1;
      if (real_getsockopt(fd, level, optname, optval, optlen) < 0) {
        saved = errno;
        if (pxy_fd_ref_check(ref) < 0)
          return -1;
        errno = saved;
        return -1;
      }
      if (pxy_fd_ref_check(ref) < 0)
        return -1;
      return 0;
    }
  }
  errno = ENOPROTOOPT;
  return -1;
}

/* Covered UDP setsockopt (Stage 2.8 matrix / 12.2/12.3). A timeout is first
 * applied to the endpoint, so it bounds the local frame send/receive waits
 * with the kernel's own validation (EFAULT/EINVAL/EDOM), and the shadow then
 * records the applied value read back from the endpoint so getsockopt reports
 * what the kernel enforces; a rejected set changes no state. SO_SNDBUF and
 * SO_RCVBUF are delegated to the endpoint. SO_REUSEADDR, SO_REUSEPORT and
 * SO_BROADCAST are shadowed bind options (12.3): they are meaningless on the
 * Unix endpoint, so only the strict 0/1 int value is recorded (malformed
 * arguments and other values fail with the kernel argument errors and
 * EINVAL) and the 2.4 bind/automatic-bind path applies the recorded options
 * when it creates the hidden reservation socket. Everything else, including
 * all IPPROTO_IP and multicast options, fails with ENOPROTOOPT without
 * state change: no silent no-op and no fake success (2.8). */
static int pxy_udp_bool_option(const void *optval, socklen_t optlen,
                               int *stored) {
  int value;
  if (optlen < sizeof(value)) {
    errno = EINVAL;
    return -1;
  }
  if (!optval) {
    errno = EFAULT;
    return -1;
  }
  memcpy(&value, optval, sizeof(value));
  if (value != 0 && value != 1) {
    errno = EINVAL;
    return -1;
  }
  *stored = value;
  return 0;
}

static int pxy_udp_setsockopt(const struct pxy_fd_ref *ref,
                              struct pxy_socket *obj, int fd, int level,
                              int optname, const void *optval,
                              socklen_t optlen) {
  struct timeval applied;
  socklen_t applied_len = sizeof(applied);
  int value;
  int saved;
  if (pxy_fd_ref_check(ref) < 0)
    return -1;
  if (!obj) {
    errno = EBADF;
    return -1;
  }
  if (level == SOL_SOCKET) {
    switch (optname) {
    case SO_RCVTIMEO:
    case SO_SNDTIMEO:
      if (!real_setsockopt || !real_getsockopt) {
        errno = ENOSYS;
        return -1;
      }
      if (pxy_fd_ref_check(ref) < 0)
        return -1;
      if (real_setsockopt(fd, level, optname, optval, optlen) < 0) {
        saved = errno;
        if (pxy_fd_ref_check(ref) < 0)
          return -1;
        errno = saved;
        return -1;
      }
      if (pxy_fd_ref_check(ref) < 0)
        return -1;
      if (real_getsockopt(fd, level, optname, &applied, &applied_len) < 0) {
        saved = errno;
        if (pxy_fd_ref_check(ref) < 0)
          return -1;
        errno = saved;
        return -1;
      }
      /* The endpoint calls may have raced a dup2/dup3 retarget: only record
       * the applied timeout on the pinned object if the slot still names it. */
      if (pxy_fd_ref_check(ref) < 0)
        return -1;
      pthread_mutex_lock(&obj->lock);
      if (optname == SO_RCVTIMEO)
        obj->options.rcvtimeo = applied;
      else
        obj->options.sndtimeo = applied;
      pthread_mutex_unlock(&obj->lock);
      return 0;
    case SO_SNDBUF:
    case SO_RCVBUF:
      if (!real_setsockopt) {
        errno = ENOSYS;
        return -1;
      }
      if (pxy_fd_ref_check(ref) < 0)
        return -1;
      if (real_setsockopt(fd, level, optname, optval, optlen) < 0) {
        saved = errno;
        if (pxy_fd_ref_check(ref) < 0)
          return -1;
        errno = saved;
        return -1;
      }
      if (pxy_fd_ref_check(ref) < 0)
        return -1;
      return 0;
    case SO_REUSEADDR:
    case SO_REUSEPORT:
    case SO_BROADCAST:
      /* 2.4/12.3: shadowed bind options. Never applied to the Unix
       * endpoint; the 2.4 bind/automatic-bind path must apply these
       * recorded fields to the hidden reservation socket it creates. */
      if (pxy_udp_bool_option(optval, optlen, &value) < 0)
        return -1;
      if (pxy_fd_ref_check(ref) < 0)
        return -1;
      pthread_mutex_lock(&obj->lock);
      if (optname == SO_REUSEADDR)
        obj->options.reuseaddr = value;
      else if (optname == SO_REUSEPORT)
        obj->options.reuseport = value;
      else
        obj->options.broadcast = value;
      pthread_mutex_unlock(&obj->lock);
      return 0;
    }
  }
  errno = ENOPROTOOPT;
  return -1;
}

static int status(const unsigned char *reply) {
  uint32_t value;
  memcpy(&value, reply, sizeof(value));
  return (int)ntohl(value);
}

int socket(int domain, int type, int protocol) {
  int fd, covered;
  pthread_once(&once, initialize);
  /* Determine coverage from the caller's original arguments, before any
   * descriptor replacement can turn a socket into a Unix endpoint. Internal
   * RPC calls (Unix stream sockets) and ordinary TCP/Unix/IPv6 sockets stay on
   * the native path. Early ConnectUDP activation is fail-closed: after a
   * successful reply the not-yet-visible native fd is replaced by the broker's
   * Unix SOCK_SEQPACKET endpoint, preserving O_NONBLOCK/FD_CLOEXEC, and the
   * shim state is installed. Any failure closes the native and received fds,
   * installs no shim state and returns -1 with the Stage 5.3 errno. */
  covered = pxy_internal_depth == 0 &&
            pxy_is_covered_udp(domain, type, protocol);
  fd = real_socket(domain, type, protocol);
  if (!covered || fd < 0)
    return fd;
  unsigned char reply[MESSAGE_SIZE];
  struct pxy_socket *obj = NULL;
  int received = -1, saved = errno;
  int error = 0, status_flags, fd_flags;

  /* Read the native descriptor flags before replacement. Include the socket()
   * type flags explicitly so both SOCK_NONBLOCK/SOCK_CLOEXEC and any fcntl
   * state on the native fd are restored on the Unix endpoint. */
  status_flags = real_fcntl(fd, F_GETFL);
  if (status_flags < 0) {
    error = errno;
    goto rollback;
  }
  fd_flags = real_fcntl(fd, F_GETFD);
  if (fd_flags < 0) {
    error = errno;
    goto rollback;
  }
  if (type & SOCK_NONBLOCK)
    status_flags |= O_NONBLOCK;
  if (type & SOCK_CLOEXEC)
    fd_flags |= FD_CLOEXEC;

  if (udp_connect_request(reply, &received) < 0) {
    error = errno;
    goto rollback;
  }
  if (status(reply) != STATUS_OK || received < 0) {
    error = ECONNREFUSED;
    goto rollback;
  }

  obj = pxy_socket_create();
  if (!obj) {
    error = errno;
    goto rollback;
  }
  if (pxy_socket_begin_activation(obj) < 0) {
    error = EALREADY;
    pxy_socket_destroy(obj);
    obj = NULL;
    goto rollback;
  }

  /* The descriptor number exists process-wide before socket() returns. Hold
   * table.lock across the swap, flag restoration and slot install so
   * concurrent close()/dup2() bookkeeping observes either the completed
   * covered slot or none, never a half-activated descriptor. Lock order is
   * fixed table.lock -> obj->lock. */
  pthread_mutex_lock(&table.lock);
  if (received != fd) {
    int swap_flags = (fd_flags & FD_CLOEXEC) ? O_CLOEXEC : 0;
    if (real_dup3(received, fd, swap_flags) < 0) {
      error = errno;
      pthread_mutex_unlock(&table.lock);
      goto rollback_obj;
    }
  }
  if (real_fcntl(fd, F_SETFL, status_flags) < 0 ||
      real_fcntl(fd, F_SETFD, fd_flags) < 0) {
    error = errno;
    pthread_mutex_unlock(&table.lock);
    goto rollback_obj;
  }
  pxy_socket_finish_activation(obj, 1);
  obj->state = PXY_SOCKET_CREATED;
  obj->options.nonblock = (status_flags & O_NONBLOCK) ? 1 : 0;
  if (pxy_table_install_locked(fd, obj, (fd_flags & FD_CLOEXEC) ? 1 : 0,
                               NULL) < 0) {
    error = errno;
    pxy_socket_finish_activation(obj, 0);
    pthread_mutex_unlock(&table.lock);
    goto rollback_obj;
  }
  pthread_mutex_unlock(&table.lock);
  if (received >= 0 && received != fd)
    real_close(received);
  errno = saved;
  return fd;

rollback_obj:
  pxy_socket_destroy(obj);
  obj = NULL;
rollback:
  if (received >= 0 && received != fd)
    real_close(received);
  real_close(fd);
  errno = error;
  return -1;
}

/* Stage 12.5 close bookkeeping for covered UDP descriptors (Stage 3.5/2.9):
 * under table.lock the covered slot is marked CLOSING (fresh generation on
 * the next install), the kernel endpoint descriptor is closed without the
 * table lock held, and finish drops the slot and releases exactly one object
 * reference. The shared socket object, its shadow state and its reservation
 * fd survive while any duplicate or in-flight pinned reference remains; the
 * last release frees the object, and the broker association ends by itself
 * when the kernel closes the last endpoint copy (broker EOF, Stage 7.7) —
 * the shim never manages association teardown here and never closes the
 * descriptor twice. All dup variants and F_DUPFD* share the socket object
 * with per-fd fd number, generation and FD_CLOEXEC flag (2.9/12.4), and
 * fork/exec remain Stage 12.6/12.7. */
int close(int fd) {
  int result, saved, begun;
  uint32_t generation = 0;
  pthread_once(&once, initialize);
  if (pxy_internal_depth > 0 || fd < 0)
    return real_close(fd);
  begun = pxy_table_begin_close(fd, 0, &generation);
  if (begun < 0) {
    /* A concurrent close already claimed the number: its slot is CLOSING and
     * the descriptor is logically closed, so POSIX double close fails EBADF
     * without a second kernel close (which could hit a reused number). */
    errno = EBADF;
    return -1;
  }
  if (begun == 0)
    return real_close(fd);
  result = real_close(fd);
  saved = errno;
  /* Drop the CLOSING slot and release the object reference; on a close
   * error (e.g. EIO) the slot stays removed, closed fds are not restored. */
  (void)pxy_table_finish_close(fd, generation);
  if (result < 0)
    errno = saved;
  return result;
}

int dup(int oldfd) {
  struct pxy_socket *src;
  int newfd, saved;
  pthread_once(&once, initialize);
  if (pxy_internal_depth > 0 || oldfd < 0)
    return real_dup(oldfd);
  pthread_mutex_lock(&table.lock);
  if (!pxy_slot_is_covered_locked(oldfd)) {
    if (pxy_slot_closing_locked(oldfd)) {
      /* A close is in flight on this number (Stage 12.5): serializing with
       * it reports the post-close state, EBADF, instead of duplicating a
       * descriptor whose object is being released. */
      pthread_mutex_unlock(&table.lock);
      errno = EBADF;
      return -1;
    }
    newfd = real_dup(oldfd);
    saved = errno;
    pthread_mutex_unlock(&table.lock);
    errno = saved;
    return newfd;
  }
  src = table.fds[oldfd].obj;
  if (src->refs == UINT_MAX) {
    pthread_mutex_unlock(&table.lock);
    errno = EOVERFLOW;
    return -1;
  }
  newfd = real_dup(oldfd);
  if (newfd < 0) {
    saved = errno;
    pthread_mutex_unlock(&table.lock);
    errno = saved;
    return -1;
  }
  if (pxy_table_install_locked(newfd, src, 0, NULL) < 0) {
    saved = errno;
    real_close(newfd);
    pthread_mutex_unlock(&table.lock);
    errno = saved;
    return -1;
  }
  pthread_mutex_unlock(&table.lock);
  return newfd;
}

int dup2(int oldfd, int newfd) {
  struct pxy_socket *src;
  struct pxy_fd_entry *slot;
  dev_t src_dev;
  ino_t src_ino;
  int result, saved = 0;
  pthread_once(&once, initialize);
  if (pxy_internal_depth > 0 || oldfd < 0 || newfd < 0)
    return real_dup2(oldfd, newfd);
  pthread_mutex_lock(&table.lock);
  if (!pxy_slot_is_covered_locked(oldfd)) {
    if (pxy_slot_closing_locked(oldfd)) {
      /* Source is being closed (Stage 12.5): report the post-close EBADF
       * instead of duplicating a descriptor that is being released. */
      pthread_mutex_unlock(&table.lock);
      errno = EBADF;
      return -1;
    }
    if (oldfd != newfd && pxy_slot_closing_locked(newfd)) {
      /* The kernel dup2 would close and replace a number whose covered
       * close is still in flight; the pending close would then destroy the
       * fresh duplicate. Serialize to the post-close EBADF (Stage 12.5). */
      pthread_mutex_unlock(&table.lock);
      errno = EBADF;
      return -1;
    }
    result = real_dup2(oldfd, newfd);
    saved = errno;
    if (result >= 0 && oldfd != newfd)
      pxy_slot_drop_locked(newfd);
    pthread_mutex_unlock(&table.lock);
    if (result < 0)
      errno = saved;
    return result;
  }
  slot = &table.fds[oldfd];
  src = slot->obj;
  src_dev = slot->dev;
  src_ino = slot->ino;
  if (oldfd != newfd) {
    if (src->refs == UINT_MAX) {
      pthread_mutex_unlock(&table.lock);
      errno = EOVERFLOW;
      return -1;
    }
    if (pxy_slot_closing_locked(newfd)) {
      /* Target's covered close is in flight (Stage 12.5): the kernel dup2
       * would be undone by the pending close, so report the post-close
       * EBADF and change no state. */
      pthread_mutex_unlock(&table.lock);
      errno = EBADF;
      return -1;
    }
    if (pxy_table_reserve_locked((size_t)newfd + 1) < 0) {
      saved = errno;
      pthread_mutex_unlock(&table.lock);
      errno = saved;
      return -1;
    }
  }
  result = real_dup2(oldfd, newfd);
  if (result < 0) {
    saved = errno;
    pthread_mutex_unlock(&table.lock);
    errno = saved;
    return -1;
  }
  if (oldfd != newfd) {
    /* The kernel already moved newfd to oldfd's open file description;
     * drop any old or stale target slot before installing a fresh one. */
    pxy_slot_drop_locked(newfd);
    slot = &table.fds[newfd];
    slot->state = PXY_SLOT_COVERED;
    slot->fd = newfd;
    slot->generation = pxy_next_generation_locked();
    slot->cloexec = 0; /* dup2 clears FD_CLOEXEC on the target */
    slot->dev = src_dev;
    slot->ino = src_ino;
    slot->obj = src;
    src->refs++;
  }
  pthread_mutex_unlock(&table.lock);
  return result;
}

/* Stage 12.4: dup3 on a covered descriptor follows dup2, plus the O_CLOEXEC
 * flag rule: the fresh target entry records FD_CLOEXEC only when O_CLOEXEC
 * was passed, matching the kernel. dup3 with equal fds fails EINVAL without
 * touching state (the kernel answer is passed through), and the kernel checks
 * invalid flags before any descriptor work, so a rejected call leaves the
 * table unchanged. */
int dup3(int oldfd, int newfd, int flags) {
  struct pxy_socket *src;
  struct pxy_fd_entry *slot;
  dev_t src_dev;
  ino_t src_ino;
  int result, saved = 0;
  pthread_once(&once, initialize);
  if (pxy_internal_depth > 0 || oldfd < 0 || newfd < 0)
    return real_dup3(oldfd, newfd, flags);
  pthread_mutex_lock(&table.lock);
  if (!pxy_slot_is_covered_locked(oldfd)) {
    if (pxy_slot_closing_locked(oldfd)) {
      /* Source is being closed (Stage 12.5): post-close EBADF. */
      pthread_mutex_unlock(&table.lock);
      errno = EBADF;
      return -1;
    }
    if (oldfd != newfd && pxy_slot_closing_locked(newfd)) {
      /* Target's covered close is in flight (Stage 12.5): post-close EBADF
       * instead of a duplicate the pending close would destroy. */
      pthread_mutex_unlock(&table.lock);
      errno = EBADF;
      return -1;
    }
    result = real_dup3(oldfd, newfd, flags);
    saved = errno;
    if (result >= 0 && oldfd != newfd)
      pxy_slot_drop_locked(newfd);
    pthread_mutex_unlock(&table.lock);
    if (result < 0)
      errno = saved;
    return result;
  }
  slot = &table.fds[oldfd];
  src = slot->obj;
  src_dev = slot->dev;
  src_ino = slot->ino;
  if (oldfd != newfd) {
    if (src->refs == UINT_MAX) {
      pthread_mutex_unlock(&table.lock);
      errno = EOVERFLOW;
      return -1;
    }
    if (pxy_slot_closing_locked(newfd)) {
      /* Target's covered close is in flight (Stage 12.5): post-close EBADF
       * and no state change. */
      pthread_mutex_unlock(&table.lock);
      errno = EBADF;
      return -1;
    }
    if (pxy_table_reserve_locked((size_t)newfd + 1) < 0) {
      saved = errno;
      pthread_mutex_unlock(&table.lock);
      errno = saved;
      return -1;
    }
  }
  result = real_dup3(oldfd, newfd, flags);
  if (result < 0) {
    saved = errno;
    pthread_mutex_unlock(&table.lock);
    errno = saved;
    return -1;
  }
  if (oldfd != newfd) {
    /* The kernel already moved newfd to oldfd's open file description and
     * applied the FD_CLOEXEC rule above; drop any old or stale target slot
     * before installing a fresh one. */
    pxy_slot_drop_locked(newfd);
    slot = &table.fds[newfd];
    slot->state = PXY_SLOT_COVERED;
    slot->fd = newfd;
    slot->generation = pxy_next_generation_locked();
    slot->cloexec = (flags & O_CLOEXEC) ? 1 : 0;
    slot->dev = src_dev;
    slot->ino = src_ino;
    slot->obj = src;
    src->refs++;
  }
  pthread_mutex_unlock(&table.lock);
  return result;
}

/* Stage 12.4: fcntl(F_DUPFD) and fcntl(F_DUPFD_CLOEXEC) on a covered
 * descriptor allocate the new fd by the kernel's own lowest-free rules and
 * register a fresh per-fd entry (own fd number, generation and FD_CLOEXEC
 * shadow: cleared for F_DUPFD, set for F_DUPFD_CLOEXEC) pointing at the
 * shared socket object, whose reference count grows by one. The libc call
 * runs under table.lock so a concurrent close cannot observe or reclaim the
 * freshly allocated number before its slot exists, and a failed call (EBADF,
 * EINVAL, EMFILE, EINTR) changes no state. Every other command is forwarded
 * to the endpoint fd unchanged: FD_CLOEXEC and O_NONBLOCK live on the kernel
 * descriptor shared by all duplicates, so F_GETFD/F_SETFD/F_GETFL/F_SETFL and
 * the lock commands need no bookkeeping. Non-covered descriptors keep the
 * libc path entirely. */
int fcntl(int fd, int cmd, ...) {
  va_list ap;
  unsigned long arg;
  struct pxy_socket *src;
  int result, saved = 0;
  pthread_once(&once, initialize);
  /* The third fcntl argument is absent for F_GETFD/F_GETFL-style commands.
   * Reading one pointer-sized variadic word regardless is the standard
   * interposition practice: the register/stack slot exists on the supported
   * ABIs and libc and the kernel ignore the value for commands without it. */
  va_start(ap, cmd);
  arg = va_arg(ap, unsigned long);
  va_end(ap);
  if (pxy_internal_depth > 0 || (cmd != F_DUPFD && cmd != F_DUPFD_CLOEXEC))
    return real_fcntl(fd, cmd, arg);
  pthread_mutex_lock(&table.lock);
  if (!pxy_slot_is_covered_locked(fd)) {
    if (pxy_slot_closing_locked(fd)) {
      /* A close is in flight on this number (Stage 12.5): report the
       * post-close EBADF instead of duplicating a released descriptor. */
      pthread_mutex_unlock(&table.lock);
      errno = EBADF;
      return -1;
    }
    result = real_fcntl(fd, cmd, arg);
    saved = errno;
    pthread_mutex_unlock(&table.lock);
    if (result < 0)
      errno = saved;
    return result;
  }
  src = table.fds[fd].obj;
  if (src->refs == UINT_MAX) {
    pthread_mutex_unlock(&table.lock);
    errno = EOVERFLOW;
    return -1;
  }
  result = real_fcntl(fd, cmd, arg);
  if (result < 0) {
    saved = errno;
    pthread_mutex_unlock(&table.lock);
    errno = saved;
    return -1;
  }
  if (pxy_table_install_locked(result, src, cmd == F_DUPFD_CLOEXEC, NULL) <
      0) {
    saved = errno;
    real_close(result);
    pthread_mutex_unlock(&table.lock);
    errno = saved;
    return -1;
  }
  pthread_mutex_unlock(&table.lock);
  return result;
}

/* ---- Local bind and the hidden reservation socket (2.4/2.5) ---- */

/* Whether a local bind is recorded on the object (2.4/2.5). The recorded bind
 * lives in the shadow state, and every recorded bind carries the kernel-chosen
 * non-zero port (2.4: the shim never invents a port), so a zero shadow port is
 * exactly the "no explicit or automatic bind yet" state that reports
 * 0.0.0.0:0 from getsockname(). Caller holds obj->lock. */
static int pxy_udp_bind_recorded_locked(const struct pxy_socket *obj) {
  return obj->shadow_local.sin_port != 0;
}

/* Apply the shadowed bind options (2.8/12.3) to a freshly created hidden
 * reservation socket before binding it (2.4): the recorded 0/1 values become
 * the kernel options of the AF_INET socket that holds the local port, so
 * SO_REUSEADDR/SO_REUSEPORT reuse semantics follow the shadow state and
 * SO_BROADCAST is carried for the 2.8 matrix. Only recorded 1 values are
 * set; the reservation fd is closed by the caller on failure. */
static int pxy_udp_apply_bind_options(int fd,
                                      const struct pxy_socket_options *options) {
  int on = 1;
  if (options->reuseaddr &&
      real_setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) < 0)
    return -1;
  if (options->reuseport &&
      real_setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &on, sizeof(on)) < 0)
    return -1;
  if (options->broadcast &&
      real_setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &on, sizeof(on)) < 0)
    return -1;
  return 0;
}

/* Create the hidden AF_INET/SOCK_DGRAM reservation socket (2.4/2.5), apply the
 * shadow bind options and bind it to *requested. A zero requested port lets
 * the kernel choose the ephemeral port; the shim then reads the assigned port
 * back with getsockname on the bound reservation socket and never invents or
 * guesses one. The recorded name is the requested address unchanged (wildcard
 * binds keep 0.0.0.0, specific addresses stay exact) with the possibly
 * kernel-chosen port. The descriptor is FD_CLOEXEC from creation, shim-owned
 * and never application-visible; on any failure it is closed and the kernel
 * errno is returned. */
static int pxy_udp_create_reservation(const struct sockaddr_in *requested,
                                      const struct pxy_socket_options *options,
                                      struct sockaddr_in *recorded) {
  struct sockaddr_in actual;
  socklen_t len = sizeof(actual);
  int fd = real_socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (fd < 0)
    return -1;
  if (pxy_udp_apply_bind_options(fd, options) < 0)
    goto fail;
  /* Bytes beyond struct sockaddr_in were already accepted/ignored by the
   * argument validation, so the kernel bind always passes the 16-byte form. */
  if (real_bind(fd, (const struct sockaddr *)requested, sizeof(*requested)) < 0)
    goto fail;
  *recorded = *requested;
  /* getsockname() reports zero padding (2.5); the kernel bind ignores the
   * caller's sin_zero bytes, so the recorded bind never carries them. */
  memset(recorded->sin_zero, 0, sizeof(recorded->sin_zero));
  if (recorded->sin_port == 0) {
    if (real_getsockname(fd, (struct sockaddr *)&actual, &len) < 0)
      goto fail;
    recorded->sin_port = actual.sin_port;
  }
  return fd;
fail:
  {
    int saved = errno;
    real_close(fd);
    errno = saved;
  }
  return -1;
}

/* Local bind() state transition for a covered UDP socket (docs/udp-design.md
 * 2.4): argument checks in order, then a single local reservation recording.
 * bind() never sends a broker RPC, never creates a relay or a UDP ASSOCIATE
 * and succeeds regardless of broker reachability; the association created by
 * socket() is untouched. A recorded bind (explicit or automatic, including
 * after connect/disconnect) makes any later bind fail EINVAL without touching
 * the original shadow bind and reservation. Argument and kernel failures
 * leave the previous state unchanged, close any new reservation socket and
 * never record a partial bind. */
static int pxy_udp_bind(const struct pxy_fd_ref *ref, struct pxy_socket *obj,
                        const struct sockaddr *addr, socklen_t len) {
  struct sockaddr_in requested, recorded;
  struct pxy_socket_options options;
  int fd, saved;
  if (pxy_fd_ref_check(ref) < 0)
    return -1;
  if (!addr) {
    errno = EFAULT;
    return -1;
  }
  if (len < (socklen_t)sizeof(requested) ||
      len > (socklen_t)sizeof(struct sockaddr_storage)) {
    errno = EINVAL;
    return -1;
  }
  /* AF_UNSPEC is not a valid bind family, unlike connect(AF_UNSPEC). */
  if (addr->sa_family != AF_INET) {
    errno = EAFNOSUPPORT;
    return -1;
  }
  memcpy(&requested, addr, sizeof(requested));
  if (pxy_fd_ref_check(ref) < 0)
    return -1;
  pthread_mutex_lock(&obj->lock);
  if (pxy_udp_bind_recorded_locked(obj)) {
    pthread_mutex_unlock(&obj->lock);
    errno = EINVAL;
    return -1;
  }
  options = obj->options;
  fd = pxy_udp_create_reservation(&requested, &options, &recorded);
  if (fd < 0) {
    saved = errno;
    pthread_mutex_unlock(&obj->lock);
    errno = saved;
    return -1;
  }
  obj->shadow_local = recorded;
  obj->reservation_fd = fd;
  obj->reservation_bound = 1;
  if (obj->state == PXY_SOCKET_CREATED)
    obj->state = PXY_SOCKET_BOUND;
  pthread_mutex_unlock(&obj->lock);
  if (pxy_fd_ref_check(ref) < 0)
    return -1;
  return 0;
}

/* Begin an automatic bind (2.5) for the first successful IPv4 connect() or
 * the first send with a destination: when no bind is recorded, create the
 * hidden reservation socket bound to 0.0.0.0:0 with the shadow options and
 * read the kernel-chosen ephemeral port. The bind is recorded only later by
 * pxy_udp_autobind_commit(), when the triggering operation has succeeded, so
 * a failed connect/send closes the reservation through
 * pxy_udp_autobind_discard() and leaves 0.0.0.0:0 with no reservation behind.
 * Automatic bind is local only: no broker RPC, no association change, and it
 * is never triggered by recv*, getsockname() or connect(AF_UNSPEC). Returns 0
 * with *reservation >= 0 when a new reservation awaits the commit and 0 with
 * *reservation < 0 when a bind is already recorded (nothing to do); any
 * reservation failure returns -1 with the kernel errno and is reported as
 * the connect/bind error of the triggering operation (2.4). */
static int pxy_udp_autobind_begin(struct pxy_socket *obj, int *reservation,
                                  struct sockaddr_in *recorded) {
  struct sockaddr_in wildcard;
  struct pxy_socket_options options;
  *reservation = -1;
  pthread_mutex_lock(&obj->lock);
  if (pxy_udp_bind_recorded_locked(obj)) {
    pthread_mutex_unlock(&obj->lock);
    return 0;
  }
  options = obj->options;
  pthread_mutex_unlock(&obj->lock);
  memset(&wildcard, 0, sizeof(wildcard));
  wildcard.sin_family = AF_INET;
  wildcard.sin_addr.s_addr = htonl(INADDR_ANY);
  wildcard.sin_port = 0;
  *reservation = pxy_udp_create_reservation(&wildcard, &options, recorded);
  return *reservation >= 0 ? 0 : -1;
}

/* Commit a pending automatic bind (2.5) after the triggering connect/send
 * succeeded: record 0.0.0.0:ephemeral and keep the reservation fd on the
 * object. Takes ownership of the reservation fd: when a bind was recorded in
 * the meantime (an explicit bind or a concurrent sender's automatic bind won
 * the race), the pending reservation is a duplicate and is closed instead. */
static void pxy_udp_autobind_commit(struct pxy_socket *obj, int reservation,
                                    const struct sockaddr_in *recorded) {
  int duplicate;
  pthread_mutex_lock(&obj->lock);
  duplicate = pxy_udp_bind_recorded_locked(obj);
  if (!duplicate) {
    obj->shadow_local = *recorded;
    obj->reservation_fd = reservation;
    obj->reservation_bound = 1;
  }
  pthread_mutex_unlock(&obj->lock);
  if (duplicate)
    real_close(reservation);
}

/* Roll a pending automatic bind back after the triggering operation failed
 * (2.5): the new reservation is closed and no shadow bind is recorded. */
static void pxy_udp_autobind_discard(int reservation) {
  int saved = errno;
  if (reservation >= 0)
    real_close(reservation);
  errno = saved;
}

/* Connected-peer admission filtering on the Unix SOCK_SEQPACKET endpoint
 * (Stage 2.7/readiness). A classic BPF socket filter runs when the broker frame
 * is enqueued, so non-matching datagrams never enter the queue and never signal
 * POLLIN/select/epoll readiness. Frames already queued before attach or filter
 * replacement stay queued and keep their captured source. Match the 8-byte
 * frame header exactly like the shim: valid length, zero flags/reserved, peer
 * port (numeric big-endian), and for literal peers the IPv4 address
 * (network-order bytes as a big-endian u32); synthetic-DNS peers match the port
 * only. The filter is installed/replaced by connect(IPv4) and detached by
 * connect(AF_UNSPEC). */
static int pxy_udp_install_kernel_filter(int fd,
                                         const struct sockaddr_in *peer,
                                         int peer_synthetic) {
  struct sock_filter insns[20];
  struct sock_fprog prog;
  const struct sockaddr_in *peers[2] = {peer, NULL};
  int synthetic[2] = {peer_synthetic, 0};
  unsigned int peers_count = 1;
  unsigned int peer_start[2], accept_jumps[4], fail_jumps[2][2];
  unsigned int accept_count = 0, fail_count[2] = {0, 0};
  unsigned int n = 0, accept, drop, p, i;
  if (!real_setsockopt) {
    errno = ENOSYS;
    return -1;
  }
  insns[n++] =
      (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_LEN, 0);
  insns[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K,
                                             UDP_FRAME_HEADER_SIZE, 0, 0);
  insns[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JGT | BPF_K,
                                             UDP_MAX_FRAME, 0, 0);
  insns[n++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 0);
  insns[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0,
                                             0);
  insns[n++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 1);
  insns[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0,
                                             0);
  for (p = 0; p < peers_count; p++) {
    uint32_t port = (uint32_t)ntohs(peers[p]->sin_port);
    peer_start[p] = n;
    insns[n++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 2);
    if (synthetic[p]) {
      accept_jumps[accept_count++] = n;
      fail_jumps[p][fail_count[p]++] = n;
      insns[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K,
                                                port, 0, 0);
    } else {
      fail_jumps[p][fail_count[p]++] = n;
      insns[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K,
                                                port, 0, 0);
      insns[n++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 4);
      accept_jumps[accept_count++] = n;
      fail_jumps[p][fail_count[p]++] = n;
      insns[n++] = (struct sock_filter)BPF_JUMP(
          BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)ntohl(peers[p]->sin_addr.s_addr),
          0, 0);
    }
  }
  accept = n;
  insns[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, 0xffffffffu);
  drop = n;
  insns[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, 0);
  /* Header checks: valid length/zero flags/zero reserved continue, else drop. */
  insns[1].jf = (uint8_t)(drop - 2);
  insns[2].jt = (uint8_t)(drop - 3);
  insns[4].jf = (uint8_t)(drop - 5);
  insns[6].jf = (uint8_t)(drop - 7);
  for (p = 0; p < peers_count; p++) {
    unsigned int fail_target = p + 1 < peers_count ? peer_start[p + 1] : drop;
    for (i = 0; i < fail_count[p]; i++) {
      unsigned int idx = fail_jumps[p][i];
      insns[idx].jt = 0;
      insns[idx].jf = (uint8_t)(fail_target - (idx + 1));
    }
  }
  for (i = 0; i < accept_count; i++) {
    unsigned int idx = accept_jumps[i];
    insns[idx].jt = (uint8_t)(accept - (idx + 1));
  }
  prog.len = (unsigned short)n;
  prog.filter = insns;
  if (real_setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &prog,
                      (socklen_t)sizeof(prog)) < 0)
    return -1;
  return 0;
}

static int pxy_udp_detach_kernel_filter(int fd) {
  int dummy = 0;
  if (!real_setsockopt) {
    errno = ENOSYS;
    return -1;
  }
  return real_setsockopt(fd, SOL_SOCKET, SO_DETACH_FILTER, &dummy,
                         (socklen_t)sizeof(dummy));
}

/* Stage 2.7 synthetic-DNS connected filter. The launcher passes dns.proxy and
 * remote_subnet through internal environment selectors once for the target
 * process (before exec), so the shim snapshots and parses both when the shared
 * library loads rather than on every connect(). Applications may clear or
 * unset their environment before connecting, so re-reading getenv() later
 * would lose the classification. Missing or invalid selectors keep the exact
 * IPv4+port filter. The parsed state is a single atomic 64-bit value:
 * UINT64_MAX until the constructor (or lazy fallback) runs, 0 when
 * disabled/invalid, otherwise a valid bit, the masked network address and the
 * IPv4 prefix length. Storing one value keeps reads lock-free, thread-safe and
 * fork-safe. */
#define PXY_SYNTHETIC_DNS_UNINITIALIZED UINT64_MAX
#define PXY_SYNTHETIC_DNS_VALID (UINT64_C(1) << 63)
static _Atomic uint64_t pxy_synthetic_dns_state =
    ATOMIC_VAR_INIT(PXY_SYNTHETIC_DNS_UNINITIALIZED);

static uint32_t pxy_udp_ipv4_mask(unsigned int bits) {
  if (bits == 0)
    return 0;
  if (bits >= 32)
    return 0xffffffffu;
  return (uint32_t)(0xffffffffu << (32u - bits));
}

static uint64_t pxy_udp_synthetic_dns_encode(uint32_t network,
                                             unsigned int bits) {
  return PXY_SYNTHETIC_DNS_VALID |
         ((uint64_t)(network & pxy_udp_ipv4_mask(bits)) << 8) | (uint64_t)bits;
}

static int pxy_udp_parse_ipv4(const char *s, size_t len, uint32_t *out) {
  uint32_t value = 0;
  size_t pos = 0;
  for (int octet = 0; octet < 4; octet++) {
    if (octet > 0) {
      if (pos >= len || s[pos] != '.')
        return 0;
      pos++;
    }
    unsigned int part = 0;
    int digits = 0;
    while (pos < len && s[pos] >= '0' && s[pos] <= '9') {
      if (++digits > 3)
        return 0;
      part = part * 10u + (unsigned int)(s[pos] - '0');
      if (part > 255u)
        return 0;
      pos++;
    }
    if (digits == 0)
      return 0;
    value = (value << 8) | part;
  }
  if (pos != len)
    return 0;
  *out = value;
  return 1;
}

static uint64_t pxy_udp_parse_synthetic_dns(void) {
  const char *proxy = getenv("PXY_INTERNAL_PROXY_DNS");
  const char *subnet = getenv("PXY_INTERNAL_REMOTE_SUBNET");
  uint32_t network = (198u << 24) | (18u << 16);
  unsigned int bits = 15;
  if (!proxy || proxy[0] != '1' || proxy[1] != '\0')
    return 0;
  if (subnet && subnet[0] != '\0') {
    const char *slash = strchr(subnet, '/');
    if (slash) {
      size_t addr_len = (size_t)(slash - subnet);
      uint32_t parsed = 0;
      const char *p = slash + 1;
      unsigned int prefix = 0;
      int digits = 0;
      if (!pxy_udp_parse_ipv4(subnet, addr_len, &parsed))
        return 0;
      while (*p) {
        if (*p < '0' || *p > '9' || ++digits > 2)
          return 0;
        prefix = prefix * 10u + (unsigned int)(*p - '0');
        if (prefix > 32u)
          return 0;
        p++;
      }
      if (digits == 0)
        return 0;
      network = parsed;
      bits = prefix;
    } else {
      unsigned int value = 0;
      int digits = 0;
      for (const char *p = subnet; *p; p++) {
        if (*p < '0' || *p > '9' || ++digits > 3)
          return 0;
        value = value * 10u + (unsigned int)(*p - '0');
        if (value > 255u)
          return 0;
      }
      if (digits == 0)
        return 0;
      network = value << 24;
      bits = 8;
    }
  }
  return pxy_udp_synthetic_dns_encode(network, bits);
}

/* Refresh the snapshot from the internal environment selectors. The library
 * constructor calls this at load; the internal C frame tests call it directly
 * after changing the environment. */
static void pxy_udp_synthetic_dns_refresh(void) {
  atomic_store_explicit(&pxy_synthetic_dns_state,
                        pxy_udp_parse_synthetic_dns(), memory_order_release);
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((constructor)) static void pxy_udp_synthetic_dns_init(void) {
  pxy_udp_synthetic_dns_refresh();
  /* Register atfork handlers at load time, before other libraries (libuv,
   * V8, ...) register their own. glibc runs child handlers in registration
   * order: if another library's child handler runs before pxy_fork_child, any
   * intercepted call it makes (e.g. libuv writing its signal pipe) tries to
   * lock table.lock while it is still held from pxy_fork_prepare and
   * deadlocks the child. */
  pxy_state_init();
}
#endif

static int pxy_udp_peer_is_synthetic_dns(const struct sockaddr_in *peer) {
  uint64_t state =
      atomic_load_explicit(&pxy_synthetic_dns_state, memory_order_acquire);
  if (state == PXY_SYNTHETIC_DNS_UNINITIALIZED) {
    /* Fallback when no constructor ran (e.g. unusual loader environments). */
    pxy_udp_synthetic_dns_refresh();
    state = atomic_load_explicit(&pxy_synthetic_dns_state, memory_order_acquire);
  }
  if ((state & PXY_SYNTHETIC_DNS_VALID) == 0)
    return 0;
  uint32_t network = (uint32_t)((state >> 8) & 0xffffffffu);
  unsigned int bits = (unsigned int)(state & 0xffu);
  uint32_t mask = pxy_udp_ipv4_mask(bits);
  uint32_t addr = ntohl(peer->sin_addr.s_addr);
  return (addr & mask) == (network & mask);
}

/* Local connect() state transition for an early-activated covered UDP socket
 * (docs/udp-design.md Stage 2.2/2.3/2.7). The current scaffold has no separate
 * connect-update control RPC (Stage 5.4), so IPv4 connect only validates the
 * arguments and atomically commits the default peer in shim state; it never
 * sends a broker RPC and does not promise synchronous proxy/config validation.
 * Outgoing frames always carry their destination explicitly. AF_UNSPEC clears
 * the peer/filter (detaching the kernel connected-peer BPF) and never touches
 * the association or queued datagrams. All failures, including a failed
 * setsockopt attach/detach or bind reservation, leave the previous logical
 * state, peer and kernel filter unchanged. The first successful IPv4 connect
 * also records the automatic 0.0.0.0:ephemeral bind (2.5); its failure fails
 * the connect with the bind error and commits no peer (2.4/2.5 rollback). */
static int pxy_udp_connect(const struct pxy_fd_ref *ref,
                           struct pxy_socket *obj, int fd,
                           const struct sockaddr *addr, socklen_t len) {
  struct sockaddr_in peer;
  struct sockaddr_in autobind_name;
  int autobind_fd = -1;
  int peer_synthetic;
  int saved;
  if (pxy_fd_ref_check(ref) < 0)
    return -1;
  if (!addr) {
    errno = EFAULT;
    return -1;
  }
  /* Read the family only when the caller supplied its two bytes. */
  if (len < (socklen_t)sizeof(sa_family_t)) {
    errno = EINVAL;
    return -1;
  }
  if (addr->sa_family == AF_UNSPEC) {
    saved = errno;
    if (pxy_fd_ref_check(ref) < 0)
      return -1;
    pthread_mutex_lock(&obj->lock);
    if (obj->kernel_filter) {
      if (pxy_udp_detach_kernel_filter(fd) < 0 &&
          !(obj->shared_filter && errno == ENODATA)) {
        saved = errno;
        pthread_mutex_unlock(&obj->lock);
        if (pxy_fd_ref_check(ref) < 0)
          return -1;
        errno = saved;
        return -1;
      }
    }
    if (obj->state == PXY_SOCKET_CONNECTED) {
      obj->state = PXY_SOCKET_DISCONNECTED;
      obj->connected = 0;
      memset(&obj->peer, 0, sizeof(obj->peer));
    }
    obj->peer_synthetic = 0;
    obj->kernel_filter = 0;
    pthread_mutex_unlock(&obj->lock);
    if (pxy_fd_ref_check(ref) < 0)
      return -1;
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
  /* Like the send path, connecting to a broadcast destination requires the
   * shadow SO_BROADCAST option; Linux connect() returns EACCES without it.
   * Validate before the automatic bind and kernel-filter attach so a failure
   * leaves state, peer, filter and reservation untouched. */
  if (pxy_udp_destination_is_broadcast(&peer)) {
    int broadcast;
    if (pxy_fd_ref_check(ref) < 0)
      return -1;
    pthread_mutex_lock(&obj->lock);
    broadcast = obj->options.broadcast;
    pthread_mutex_unlock(&obj->lock);
    if (!broadcast) {
      errno = EACCES;
      return -1;
    }
  }
  peer_synthetic = pxy_udp_peer_is_synthetic_dns(&peer);
  /* 2.5: the first successful IPv4 connect automatically binds 0.0.0.0:0 on
   * the hidden reservation socket when no bind is recorded. The reservation
   * is created before the peer is committed; a failure fails the whole
   * connect with the bind error and leaves the previous state and peer
   * unchanged (2.4/2.5 rollback), while the record itself is committed only
   * once the peer commit below has succeeded. */
  if (pxy_fd_ref_check(ref) < 0)
    return -1;
  if (pxy_udp_autobind_begin(obj, &autobind_fd, &autobind_name) < 0)
    return -1;
  if (pxy_fd_ref_check(ref) < 0) {
    pxy_udp_autobind_discard(autobind_fd);
    return -1;
  }
  pthread_mutex_lock(&obj->lock);
  if (obj->shared_filter) {
    /* The shared endpoint cannot hold a per-process BPF filter. Detach a
     * filter left by a failed fork-time detach (ENODATA means another
     * process already detached it) and otherwise install nothing. */
    if (obj->kernel_filter) {
      if (pxy_udp_detach_kernel_filter(fd) < 0 && errno != ENODATA) {
        saved = errno;
        pthread_mutex_unlock(&obj->lock);
        pxy_udp_autobind_discard(autobind_fd);
        errno = saved;
        return -1;
      }
      obj->kernel_filter = 0;
    }
  } else if (pxy_udp_install_kernel_filter(fd, &peer, peer_synthetic) < 0) {
    saved = errno;
    pthread_mutex_unlock(&obj->lock);
    pxy_udp_autobind_discard(autobind_fd);
    if (pxy_fd_ref_check(ref) < 0)
      return -1;
    errno = saved;
    return -1;
  }
  obj->peer = peer;
  obj->peer_synthetic = peer_synthetic;
  obj->state = PXY_SOCKET_CONNECTED;
  obj->connected = 1;
  obj->kernel_filter = obj->shared_filter ? 0 : 1;
  pthread_mutex_unlock(&obj->lock);
  if (pxy_fd_ref_check(ref) < 0) {
    pxy_udp_autobind_discard(autobind_fd);
    return -1;
  }
  if (autobind_fd >= 0)
    pxy_udp_autobind_commit(obj, autobind_fd, &autobind_name);
  return 0;
}

int connect(int fd, const struct sockaddr *addr, socklen_t len) {
  pthread_once(&once, initialize);
  struct pxy_fd_ref ref;
  int pinned;
  /* Identify a covered UDP descriptor from the shim table before the TCP
   * branch: that branch's SO_TYPE check classifies native TCP sockets, while
   * a covered socket reports the emulated SOCK_DGRAM and must take the UDP
   * connect path above. */
  if (pxy_internal_depth == 0) {
    pinned = pxy_table_pin(fd, &ref);
    if (pinned < 0)
      return -1;
    if (pinned > 0) {
      int udp_result = pxy_udp_connect(&ref, ref.obj, fd, addr, len);
      int udp_saved = errno;
      pxy_fd_ref_unpin(&ref);
      errno = udp_saved;
      return udp_result;
    }
  }
  int type, flags, fdflags, received, result, saved;
  socklen_t size = sizeof(type);
  if (!addr || len < sizeof(struct sockaddr_in) || addr->sa_family != AF_INET ||
      getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &size) < 0 ||
      type != SOCK_STREAM)
    return real_connect(fd, addr, len);
  flags = fcntl(fd, F_GETFL);
  fdflags = fcntl(fd, F_GETFD);
  if (flags < 0 || fdflags < 0)
    return -1;
  struct sockaddr_in target = *(const struct sockaddr_in *)addr;
  unsigned char req[MESSAGE_SIZE], reply[MESSAGE_SIZE];
  request(req, OP_CONNECT, &target.sin_addr, target.sin_port);
  if (rpc(req, reply, &received) < 0)
    return -1;
  if (status(reply) == STATUS_DIRECT) {
    if (received >= 0)
      close(received);
    memcpy(&target.sin_addr, reply + 4, 4);
    memcpy(&target.sin_port, reply + 8, 2);
    return real_connect(fd, (struct sockaddr *)&target, sizeof(target));
  }
  if (status(reply) != STATUS_OK || received < 0) {
    if (received >= 0)
      close(received);
    errno = ECONNREFUSED;
    return -1;
  }
  /* Replace the application's descriptor only after a complete handshake.
   * Apply the saved flags to the received endpoint before it replaces fd, so
   * an fcntl failure leaves the application's descriptor untouched. dup3
   * installs FD_CLOEXEC atomically because dup2 clears it, avoiding any
   * post-replacement fcntl. */
  if (fcntl(received, F_SETFL, flags) < 0 ||
      fcntl(received, F_SETFD, fdflags) < 0) {
    saved = errno;
    close(received);
    errno = saved;
    return -1;
  }
  result = dup3(received, fd, (fdflags & FD_CLOEXEC) ? O_CLOEXEC : 0);
  saved = errno;
  close(received);
  if (result < 0) {
    errno = saved;
    return -1;
  }
  return 0;
}

/* Covered UDP bind (Stage 2.4/16.6): a purely local operation on a pinned
 * covered descriptor. Non-covered fds, TCP and other families keep the libc
 * path unchanged, so an unknown fd still fails with the native EBADF and a
 * native socket still binds through the kernel. The covered path validates
 * the arguments, creates the hidden reservation socket and records the shadow
 * bind (pxy_udp_bind); it never touches the broker association. */
int bind(int fd, const struct sockaddr *addr, socklen_t len) {
  struct pxy_fd_ref ref;
  int pinned, result, saved;
  pthread_once(&once, initialize);
  if (pxy_internal_depth == 0) {
    pinned = pxy_table_pin(fd, &ref);
    if (pinned < 0)
      return -1;
    if (pinned > 0) {
      result = pxy_udp_bind(&ref, ref.obj, addr, len);
      saved = errno;
      pxy_fd_ref_unpin(&ref);
      errno = saved;
      return result;
    }
  }
  return real_bind(fd, addr, len);
}

ssize_t sendto(int fd, const void *buf, size_t len, int flags,
               const struct sockaddr *addr, socklen_t addrlen) {
  pthread_once(&once, initialize);
  if (pxy_internal_depth == 0) {
    struct pxy_fd_ref ref;
    int pinned = pxy_table_pin(fd, &ref);
    if (pinned < 0)
      return -1;
    if (pinned > 0) {
      ssize_t result = pxy_udp_send_message_ref(&ref, fd, ref.obj, buf, len,
                                                flags, addr, addrlen);
      int saved = errno;
      pxy_fd_ref_unpin(&ref);
      errno = saved;
      return result;
    }
  }
  return real_sendto(fd, buf, len, flags, addr, addrlen);
}

ssize_t send(int fd, const void *buf, size_t len, int flags) {
  pthread_once(&once, initialize);
  if (pxy_internal_depth == 0) {
    struct pxy_fd_ref ref;
    int pinned = pxy_table_pin(fd, &ref);
    if (pinned < 0)
      return -1;
    if (pinned > 0) {
      ssize_t result =
          pxy_udp_send_message_ref(&ref, fd, ref.obj, buf, len, flags, NULL, 0);
      int saved = errno;
      pxy_fd_ref_unpin(&ref);
      errno = saved;
      return result;
    }
  }
  return real_send(fd, buf, len, flags);
}

ssize_t recvfrom(int fd, void *buf, size_t len, int flags,
                 struct sockaddr *addr, socklen_t *addrlen) {
  pthread_once(&once, initialize);
  if (pxy_internal_depth == 0) {
    struct pxy_fd_ref ref;
    int pinned = pxy_table_pin(fd, &ref);
    if (pinned < 0)
      return -1;
    if (pinned > 0) {
      ssize_t result = pxy_udp_recv_message_ref(
          &ref, fd, ref.obj, buf, len, flags, addr, addrlen);
      int saved = errno;
      pxy_fd_ref_unpin(&ref);
      errno = saved;
      return result;
    }
  }
  return real_recvfrom(fd, buf, len, flags, addr, addrlen);
}

ssize_t recv(int fd, void *buf, size_t len, int flags) {
  pthread_once(&once, initialize);
  if (pxy_internal_depth == 0) {
    struct pxy_fd_ref ref;
    int pinned = pxy_table_pin(fd, &ref);
    if (pinned < 0)
      return -1;
    if (pinned > 0) {
      ssize_t result = pxy_udp_recv_message_ref(
          &ref, fd, ref.obj, buf, len, flags, NULL, NULL);
      int saved = errno;
      pxy_fd_ref_unpin(&ref);
      errno = saved;
      return result;
    }
  }
  return real_recv(fd, buf, len, flags);
}

ssize_t sendmsg(int fd, const struct msghdr *msg, int flags) {
  pthread_once(&once, initialize);
  if (pxy_internal_depth == 0) {
    struct pxy_fd_ref ref;
    int pinned = pxy_table_pin(fd, &ref);
    if (pinned < 0)
      return -1;
    if (pinned > 0) {
      ssize_t result =
          pxy_udp_sendmsg_message_ref(&ref, fd, ref.obj, msg, flags);
      int saved = errno;
      pxy_fd_ref_unpin(&ref);
      errno = saved;
      return result;
    }
  }
  return real_sendmsg(fd, msg, flags);
}

ssize_t recvmsg(int fd, struct msghdr *msg, int flags) {
  pthread_once(&once, initialize);
  if (pxy_internal_depth == 0) {
    struct pxy_fd_ref ref;
    int pinned = pxy_table_pin(fd, &ref);
    if (pinned < 0)
      return -1;
    if (pinned > 0) {
      ssize_t result =
          pxy_udp_recvmsg_message_ref(&ref, fd, ref.obj, msg, flags);
      int saved = errno;
      pxy_fd_ref_unpin(&ref);
      errno = saved;
      return result;
    }
  }
  return real_recvmsg(fd, msg, flags);
}

/* Stage 13.5: batched datagram I/O is outside the MVP (API matrix 2.8). On a
 * covered UDP fd both calls are intercepted and fail explicitly with ENOSYS,
 * never falling through to the application fd: there sendmmsg would write raw
 * frames the broker cannot parse, and on any native UDP fd it would be a
 * silent direct send bypassing the association. Every vector length is
 * rejected, including vlen == 0, so the rejection is unconditional. Other
 * descriptors keep the native libc batching path. */
int sendmmsg(int fd, struct mmsghdr *msgvec, unsigned int vlen, int flags) {
  pthread_once(&once, initialize);
  if (pxy_internal_depth == 0) {
    struct pxy_fd_ref ref;
    int pinned = pxy_table_pin(fd, &ref);
    if (pinned < 0)
      return -1;
    if (pinned > 0) {
      return pxy_fd_ref_reject(&ref, ENOSYS);
    }
  }
  return real_sendmmsg(fd, msgvec, vlen, flags);
}

int recvmmsg(int fd, struct mmsghdr *msgvec, unsigned int vlen, int flags,
             struct timespec *timeout) {
  pthread_once(&once, initialize);
  if (pxy_internal_depth == 0) {
    struct pxy_fd_ref ref;
    int pinned = pxy_table_pin(fd, &ref);
    if (pinned < 0)
      return -1;
    if (pinned > 0) {
      return pxy_fd_ref_reject(&ref, ENOSYS);
    }
  }
  return real_recvmmsg(fd, msgvec, vlen, flags, timeout);
}

/* Stage 13.6: remaining calls that could touch a covered UDP fd but are
 * outside the API matrix (2.8) fail explicitly instead of reaching the Unix
 * endpoint. shutdown() is never forwarded: SHUT_WR/SHUT_RDWR would deliver
 * EOF to the broker, silently tearing the association down, and SHUT_RD
 * fakes EOF for later reads, so every how value is rejected with EOPNOTSUPP
 * (API matrix 2.8) and peer/filter/association state stays unchanged.
 * splice() and sendfile()/sendfile64() are rejected with ENOSYS on the
 * Stage 13.5 convention: through the seqpacket endpoint a splice from a pipe
 * would inject raw unframed bytes into the association, a splice to a pipe
 * can block forever, and sendfile reports a success that transfers nothing.
 * Both descriptor arguments are checked, so neither end of the operation may
 * be a covered fd, whatever the other end, length or flags. Other
 * descriptors keep the native libc calls. */
int shutdown(int fd, int how) {
  pthread_once(&once, initialize);
  if (pxy_internal_depth == 0) {
    struct pxy_fd_ref ref;
    int pinned = pxy_table_pin(fd, &ref);
    if (pinned < 0)
      return -1;
    if (pinned > 0) {
      return pxy_fd_ref_reject(&ref, EOPNOTSUPP);
    }
  }
  return real_shutdown(fd, how);
}

ssize_t splice(int fd_in, off64_t *off_in, int fd_out, off64_t *off_out,
               size_t len, unsigned int flags) {
  pthread_once(&once, initialize);
  if (pxy_internal_depth == 0) {
    struct pxy_fd_ref ref;
    int pinned = pxy_table_pin(fd_in, &ref);
    if (pinned < 0)
      return -1;
    if (pinned > 0) {
      return pxy_fd_ref_reject(&ref, ENOSYS);
    }
    pinned = pxy_table_pin(fd_out, &ref);
    if (pinned < 0)
      return -1;
    if (pinned > 0) {
      return pxy_fd_ref_reject(&ref, ENOSYS);
    }
  }
  return real_splice(fd_in, off_in, fd_out, off_out, len, flags);
}

ssize_t sendfile(int out_fd, int in_fd, off_t *offset, size_t count) {
  pthread_once(&once, initialize);
  if (pxy_internal_depth == 0) {
    struct pxy_fd_ref ref;
    int pinned = pxy_table_pin(out_fd, &ref);
    if (pinned < 0)
      return -1;
    if (pinned > 0) {
      return pxy_fd_ref_reject(&ref, ENOSYS);
    }
    pinned = pxy_table_pin(in_fd, &ref);
    if (pinned < 0)
      return -1;
    if (pinned > 0) {
      return pxy_fd_ref_reject(&ref, ENOSYS);
    }
  }
  return real_sendfile(out_fd, in_fd, offset, count);
}

ssize_t sendfile64(int out_fd, int in_fd, off64_t *offset, size_t count) {
  pthread_once(&once, initialize);
  if (pxy_internal_depth == 0) {
    struct pxy_fd_ref ref;
    int pinned = pxy_table_pin(out_fd, &ref);
    if (pinned < 0)
      return -1;
    if (pinned > 0) {
      return pxy_fd_ref_reject(&ref, ENOSYS);
    }
    pinned = pxy_table_pin(in_fd, &ref);
    if (pinned < 0)
      return -1;
    if (pinned > 0) {
      return pxy_fd_ref_reject(&ref, ENOSYS);
    }
  }
  return real_sendfile64(out_fd, in_fd, offset, count);
}

ssize_t read(int fd, void *buf, size_t len) {
  pthread_once(&once, initialize);
  if (pxy_internal_depth == 0) {
    struct pxy_fd_ref ref;
    int pinned = pxy_table_pin(fd, &ref);
    if (pinned < 0)
      return -1;
    if (pinned > 0) {
      ssize_t result = pxy_udp_read_message_ref(&ref, fd, ref.obj, buf, len);
      int saved = errno;
      pxy_fd_ref_unpin(&ref);
      errno = saved;
      return result;
    }
  }
  return real_read(fd, buf, len);
}

ssize_t write(int fd, const void *buf, size_t len) {
  pthread_once(&once, initialize);
  if (pxy_internal_depth == 0) {
    struct pxy_fd_ref ref;
    int pinned = pxy_table_pin(fd, &ref);
    if (pinned < 0)
      return -1;
    if (pinned > 0) {
      ssize_t result = pxy_udp_write_message_ref(&ref, fd, ref.obj, buf, len);
      int saved = errno;
      pxy_fd_ref_unpin(&ref);
      errno = saved;
      return result;
    }
  }
  return real_write(fd, buf, len);
}

ssize_t readv(int fd, const struct iovec *iov, int iovcnt) {
  pthread_once(&once, initialize);
  if (pxy_internal_depth == 0) {
    struct pxy_fd_ref ref;
    int pinned = pxy_table_pin(fd, &ref);
    if (pinned < 0)
      return -1;
    if (pinned > 0) {
      ssize_t result =
          pxy_udp_readv_message_ref(&ref, fd, ref.obj, iov, iovcnt);
      int saved = errno;
      pxy_fd_ref_unpin(&ref);
      errno = saved;
      return result;
    }
  }
  return real_readv(fd, iov, iovcnt);
}

ssize_t writev(int fd, const struct iovec *iov, int iovcnt) {
  pthread_once(&once, initialize);
  if (pxy_internal_depth == 0) {
    struct pxy_fd_ref ref;
    int pinned = pxy_table_pin(fd, &ref);
    if (pinned < 0)
      return -1;
    if (pinned > 0) {
      ssize_t result =
          pxy_udp_writev_message_ref(&ref, fd, ref.obj, iov, iovcnt);
      int saved = errno;
      pxy_fd_ref_unpin(&ref);
      errno = saved;
      return result;
    }
  }
  return real_writev(fd, iov, iovcnt);
}

/* Covered UDP getsockname/getpeername (Stage 12.1). Both are answered from
 * shim logical state (2.5/2.3) because the application fd is a Unix
 * SOCK_SEQPACKET endpoint whose kernel name is AF_UNIX and would otherwise
 * leak. Only pinned covered descriptors take this path: non-covered fds,
 * TCP and other families keep the libc path unchanged, so a closed or
 * unknown fd still fails with EBADF and a native socket still reports its
 * real kernel name. */
int getsockname(int fd, struct sockaddr *addr, socklen_t *addrlen) {
  struct pxy_fd_ref ref;
  int pinned, result, saved;
  pthread_once(&once, initialize);
  if (pxy_internal_depth == 0) {
    pinned = pxy_table_pin(fd, &ref);
    if (pinned < 0)
      return -1;
    if (pinned > 0) {
      result = pxy_udp_getsockname(&ref, ref.obj, addr, addrlen);
      saved = errno;
      pxy_fd_ref_unpin(&ref);
      errno = saved;
      return result;
    }
  }
  return real_getsockname(fd, addr, addrlen);
}

int getpeername(int fd, struct sockaddr *addr, socklen_t *addrlen) {
  struct pxy_fd_ref ref;
  int pinned, result, saved;
  pthread_once(&once, initialize);
  if (pxy_internal_depth == 0) {
    pinned = pxy_table_pin(fd, &ref);
    if (pinned < 0)
      return -1;
    if (pinned > 0) {
      result = pxy_udp_getpeername(&ref, ref.obj, addr, addrlen);
      saved = errno;
      pxy_fd_ref_unpin(&ref);
      errno = saved;
      return result;
    }
  }
  return real_getpeername(fd, addr, addrlen);
}

/* Covered UDP getsockopt/setsockopt (2.8/12.2/12.3). Both dispatch through
 * the helpers above so a covered descriptor never reports the Unix
 * SOCK_SEQPACKET endpoint's own option values; non-covered fds, TCP and
 * other families keep the libc path unchanged, so unknown fds still fail
 * with EBADF and native sockets keep their real kernel options. */
int getsockopt(int fd, int level, int optname, void *optval,
               socklen_t *optlen) {
  struct pxy_fd_ref ref;
  int pinned, result, saved;
  pthread_once(&once, initialize);
  if (pxy_internal_depth == 0) {
    pinned = pxy_table_pin(fd, &ref);
    if (pinned < 0)
      return -1;
    if (pinned > 0) {
      result = pxy_udp_getsockopt(&ref, ref.obj, fd, level, optname, optval,
                                  optlen);
      saved = errno;
      pxy_fd_ref_unpin(&ref);
      errno = saved;
      return result;
    }
  }
  return real_getsockopt(fd, level, optname, optval, optlen);
}

int setsockopt(int fd, int level, int optname, const void *optval,
               socklen_t optlen) {
  struct pxy_fd_ref ref;
  int pinned, result, saved;
  pthread_once(&once, initialize);
  if (pxy_internal_depth == 0) {
    pinned = pxy_table_pin(fd, &ref);
    if (pinned < 0)
      return -1;
    if (pinned > 0) {
      result =
          pxy_udp_setsockopt(&ref, ref.obj, fd, level, optname, optval, optlen);
      saved = errno;
      pxy_fd_ref_unpin(&ref);
      errno = saved;
      return result;
    }
  }
  return real_setsockopt(fd, level, optname, optval, optlen);
}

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
    close(received);
  memcpy(ip, reply + 4, 4);
  return status(reply);
}

int getaddrinfo(const char *node, const char *service,
                const struct addrinfo *hints, struct addrinfo **res) {
  pthread_once(&once, initialize);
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
  pthread_once(&once, initialize);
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
  pthread_once(&once, initialize);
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
    close(received);
  memcpy(name, reply + 8, 256);
  name[255] = 0;
  return status(reply);
}

int getnameinfo(const struct sockaddr *addr, socklen_t len, char *host,
                socklen_t hostlen, char *serv, socklen_t servlen, int flags) {
  pthread_once(&once, initialize);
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
  pthread_once(&once, initialize);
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
