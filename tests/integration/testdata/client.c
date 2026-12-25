#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netdb.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/epoll.h>
#include <sys/select.h>
#include <sys/sendfile.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "line %d: %s: %s\n", __LINE__, #x, strerror(errno)); exit(2); } } while (0)

static struct sockaddr_in address(const char *host, const char *port) {
	struct addrinfo hints = {0}, *res;
	hints.ai_family = AF_INET;
	hints.ai_socktype = SOCK_STREAM;
	hints.ai_flags = AI_CANONNAME;
	int ret = getaddrinfo(host, port, &hints, &res);
	if (ret) { fprintf(stderr, "getaddrinfo: %s\n", gai_strerror(ret)); exit(2); }
	CHECK(res && res->ai_family == AF_INET && res->ai_socktype == SOCK_STREAM);
	struct sockaddr_in addr = *(struct sockaddr_in *)res->ai_addr;
	freeaddrinfo(res);
	return addr;
}

static void exchange(struct sockaddr_in addr) {
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	CHECK(fd >= 0);
	CHECK(fcntl(fd, F_SETFD, FD_CLOEXEC) == 0);
	CHECK(fcntl(fd, F_SETFL, O_NONBLOCK) == 0);
	int ret = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
	if (ret < 0 && errno == EINPROGRESS) {
		fd_set writes;
		FD_ZERO(&writes);
		FD_SET(fd, &writes);
		struct timeval timeout = {5, 0};
		CHECK(select(fd + 1, NULL, &writes, NULL, &timeout) == 1);
		int error = 0;
		socklen_t size = sizeof(error);
		CHECK(getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size) == 0 && error == 0);
	} else {
		CHECK(ret == 0);
	}
	CHECK(fcntl(fd, F_GETFL) & O_NONBLOCK);
	CHECK(fcntl(fd, F_GETFD) & FD_CLOEXEC);
	CHECK(fcntl(fd, F_SETFL, 0) == 0);
	CHECK(send(fd, "ping", 4, 0) == 4);
	char reply[4];
	CHECK(recv(fd, reply, sizeof(reply), MSG_WAITALL) == 4);
	CHECK(memcmp(reply, "ping", 4) == 0);
	close(fd);
}

static int count_fds(void) {
	DIR *dir = opendir("/proc/self/fd");
	CHECK(dir != NULL);
	int count = 0;
	struct dirent *entry;
	while ((entry = readdir(dir)) != NULL) {
		if (entry->d_name[0] != '.')
			count++;
	}
	CHECK(closedir(dir) == 0);
	return count;
}

static void check_flags(int fd, int nonblock, int cloexec) {
	int flags = fcntl(fd, F_GETFL);
	CHECK(flags >= 0);
	CHECK(((flags & O_NONBLOCK) != 0) == nonblock);
	int fdflags = fcntl(fd, F_GETFD);
	CHECK(fdflags >= 0);
	CHECK(((fdflags & FD_CLOEXEC) != 0) == cloexec);
}

static void check_udp_endpoint(int fd) {
	/* Identity options are emulated from shim state (Stage 2.8/12.2): the
	 * fd is a Unix SOCK_SEQPACKET endpoint in the kernel, but SO_TYPE,
	 * SO_DOMAIN and SO_PROTOCOL report the logical IPv4 UDP socket. */
	int domain = 0, socktype = 0, protocol = 0;
	socklen_t size = sizeof(domain);
	CHECK(getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &domain, &size) == 0);
	CHECK(domain == AF_INET);
	size = sizeof(socktype);
	CHECK(getsockopt(fd, SOL_SOCKET, SO_TYPE, &socktype, &size) == 0);
	CHECK(socktype == SOCK_DGRAM);
	size = sizeof(protocol);
	CHECK(getsockopt(fd, SOL_SOCKET, SO_PROTOCOL, &protocol, &size) == 0);
	CHECK(protocol == IPPROTO_UDP);
}

static void udp_sockets(void) {
	int types[] = {
		SOCK_DGRAM,
		SOCK_DGRAM | SOCK_NONBLOCK,
		SOCK_DGRAM | SOCK_CLOEXEC,
		SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC,
	};
	int nonblock[] = {0, 1, 0, 1};
	int cloexec[] = {0, 0, 1, 1};
	int fds[4];
	for (size_t i = 0; i < sizeof(fds) / sizeof(fds[0]); i++) {
		fds[i] = socket(AF_INET, types[i], 0);
		CHECK(fds[i] >= 0);
		check_flags(fds[i], nonblock[i], cloexec[i]);
		check_udp_endpoint(fds[i]);
	}
	for (size_t i = 0; i < sizeof(fds) / sizeof(fds[0]); i++)
		CHECK(close(fds[i]) == 0);
}

static void udp_fail(int want_errno) {
	int before = count_fds();
	for (int i = 0; i < 16; i++) {
		errno = 0;
		CHECK(socket(AF_INET, SOCK_DGRAM, 0) == -1);
		CHECK(errno == want_errno);
	}
	CHECK(count_fds() == before);
}

static void check_same_description(int a, int b) {
	struct stat sa, sb;
	CHECK(fstat(a, &sa) == 0);
	CHECK(fstat(b, &sb) == 0);
	CHECK(sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino);
}

static struct sockaddr_in udp_addr(const char *host, unsigned short port) {
	struct sockaddr_in addr = {0};
	addr.sin_family = AF_INET;
	addr.sin_port = htons(port);
	CHECK(inet_pton(AF_INET, host, &addr.sin_addr) == 1);
	return addr;
}

static struct sockaddr_in udp_hostport(const char *spec) {
	const char *colon = strrchr(spec, ':');
	CHECK(colon != NULL && colon != spec);
	char host[32];
	size_t len = (size_t)(colon - spec);
	CHECK(len < sizeof(host));
	memcpy(host, spec, len);
	host[len] = 0;
	return udp_addr(host, (unsigned short)strtoul(colon + 1, NULL, 10));
}

/* Waits until the endpoint has a datagram queued; used where a nonblocking
 * socket must not race the echo reply. */
static void udp_wait_readable(int fd) {
	struct pollfd pfd = {fd, POLLIN, 0};
	int ready;
	do {
		ready = poll(&pfd, 1, 5000);
	} while (ready < 0 && errno == EINTR);
	CHECK(ready == 1 && (pfd.revents & POLLIN));
}

/* Stage 16.6: one echo round trip through a covered socket: the datagram is
 * sent (explicit destination when unconnected, committed peer when
 * connected) and the identical payload must come back before the caller
 * proceeds, so integration tests observe every relayed datagram in a
 * deterministic order. The echo target comes from PXY_TEST_UDP_ECHO
 * (host:port), the convention of PXY_TEST_UDP_ALT. */
static void udp_echo_round(int fd, const struct sockaddr_in *peer,
                           const char *payload, size_t len, int connected) {
	char buf[64];
	if (connected) {
		CHECK(send(fd, payload, len, 0) == (ssize_t)len);
	} else {
		CHECK(sendto(fd, payload, len, 0, (struct sockaddr *)peer,
		             sizeof(*peer)) == (ssize_t)len);
	}
	udp_wait_readable(fd);
	ssize_t n;
	if (connected) {
		n = recv(fd, buf, sizeof(buf), 0);
	} else {
		n = recvfrom(fd, buf, sizeof(buf), 0, NULL, NULL);
	}
	CHECK(n == (ssize_t)len && memcmp(buf, payload, len) == 0);
}

struct udp_churn_arg {
	int target;
	int iterations;
};

static void *udp_churn_worker(void *arg) {
	struct udp_churn_arg *work = arg;
	for (int i = 0; i < work->iterations; i++) {
		int type = SOCK_DGRAM;
		if (i % 2)
			type |= SOCK_NONBLOCK;
		int fd = socket(AF_INET, type, 0);
		CHECK(fd >= 0);
		check_udp_endpoint(fd);
		CHECK(dup2(fd, work->target) == work->target);
		check_same_description(fd, work->target);
		CHECK((fcntl(work->target, F_GETFD) & FD_CLOEXEC) == 0);
		CHECK(close(fd) == 0);
		/* The duplicate keeps the shared socket object alive. */
		check_udp_endpoint(work->target);
	}
	return NULL;
}

struct udp_dup_race_arg {
	int shared;
	int target;
	int iterations;
};

static void *udp_dup_race_worker(void *arg) {
	struct udp_dup_race_arg *work = arg;
	for (int i = 0; i < work->iterations; i++) {
		/* A concurrent close may claim the target number while its kernel
		 * close is in flight (Stage 12.5): the post-close EBADF is the
		 * expected serialized outcome, any success must re-point the
		 * number at the shared object. */
		if (dup2(work->shared, work->target) != work->target)
			CHECK(errno == EBADF);
		struct stat shared_stat, target_stat;
		CHECK(fstat(work->shared, &shared_stat) == 0);
		if (fstat(work->target, &target_stat) == 0) {
			CHECK(shared_stat.st_dev == target_stat.st_dev &&
			      shared_stat.st_ino == target_stat.st_ino);
		} else {
			CHECK(errno == EBADF || errno == ENOENT);
		}
	}
	return NULL;
}

static void *udp_close_race_worker(void *arg) {
	struct udp_dup_race_arg *work = arg;
	for (int i = 0; i < work->iterations; i++) {
		if (close(work->target) != 0)
			CHECK(errno == EBADF);
	}
	return NULL;
}

struct udp_echo_arg {
	int fd;
	struct sockaddr_in peer;
	int id;
	int each;
};

/* Stage 16.6: one concurrent echo worker: it sends its share of uniquely
 * named datagrams on the shared covered socket, then consumes the same
 * number of replies from the shared endpoint queue. Replies interleave
 * across workers (every send is echoed to the one shared association), so
 * only membership in the expected payload set is checked per read. */
static void *udp_echo_worker(void *arg) {
	struct udp_echo_arg *work = arg;
	char payload[16], buf[16];
	for (int i = 0; i < work->each; i++) {
		int len = snprintf(payload, sizeof(payload), "thr%d-%d",
		                   work->id, i);
		CHECK(len == 6);
		CHECK(sendto(work->fd, payload, len, 0,
		             (struct sockaddr *)&work->peer,
		             sizeof(work->peer)) == len);
	}
	for (int i = 0; i < work->each; i++) {
		udp_wait_readable(work->fd);
		CHECK(recvfrom(work->fd, buf, sizeof(buf), 0, NULL, NULL) == 6);
		CHECK(strncmp(buf, "thr0-", 5) == 0 ||
		      strncmp(buf, "thr1-", 5) == 0);
	}
	return NULL;
}

static void udp_threads(void) {
	int baseline = count_fds();
	enum { WORKERS = 6, ITERATIONS = 24, RACE_ITERATIONS = 300 };

	int targets[WORKERS];
	for (int i = 0; i < WORKERS; i++) {
		targets[i] = open("/dev/null", O_RDONLY);
		CHECK(targets[i] >= 0);
	}
	pthread_t workers[WORKERS];
	struct udp_churn_arg arg[WORKERS];
	for (int i = 0; i < WORKERS; i++) {
		arg[i].target = targets[i];
		arg[i].iterations = ITERATIONS;
		CHECK(pthread_create(&workers[i], NULL, udp_churn_worker, &arg[i]) == 0);
	}
	for (int i = 0; i < WORKERS; i++)
		CHECK(pthread_join(workers[i], NULL) == 0);
	for (int i = 0; i < WORKERS; i++)
		CHECK(close(targets[i]) == 0);

	int shared = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(shared >= 0);
	check_udp_endpoint(shared);
	int race_target = open("/dev/null", O_RDONLY);
	CHECK(race_target >= 0);
	struct udp_dup_race_arg race = {shared, race_target, RACE_ITERATIONS};
	pthread_t duper, closer;
	CHECK(pthread_create(&duper, NULL, udp_dup_race_worker, &race) == 0);
	CHECK(pthread_create(&closer, NULL, udp_close_race_worker, &race) == 0);
	CHECK(pthread_join(duper, NULL) == 0);
	CHECK(pthread_join(closer, NULL) == 0);
	if (close(race_target) != 0)
		CHECK(errno == EBADF);
	CHECK(close(shared) == 0);

	/* Stage 16.6: with an echo configured (PXY_TEST_UDP_ECHO=host:port)
	 * two threads concurrently exchange datagrams on the SAME covered
	 * socket through one association: sends interleave as whole frames
	 * and the shared queue delivers exactly one reply per datagram to
	 * whichever thread consumes it. */
	const char *echo_spec = getenv("PXY_TEST_UDP_ECHO");
	if (echo_spec != NULL) {
		enum { ECHO_WORKERS = 2, ECHO_EACH = 3 };
		struct sockaddr_in peer = udp_hostport(echo_spec);
		int shared = socket(AF_INET, SOCK_DGRAM, 0);
		CHECK(shared >= 0);
		check_udp_endpoint(shared);
		struct udp_echo_arg echo_arg[ECHO_WORKERS];
		pthread_t echo_threads[ECHO_WORKERS];
		for (int i = 0; i < ECHO_WORKERS; i++) {
			echo_arg[i].fd = shared;
			echo_arg[i].peer = peer;
			echo_arg[i].id = i;
			echo_arg[i].each = ECHO_EACH;
			CHECK(pthread_create(&echo_threads[i], NULL,
			                     udp_echo_worker,
			                     &echo_arg[i]) == 0);
		}
		for (int i = 0; i < ECHO_WORKERS; i++)
			CHECK(pthread_join(echo_threads[i], NULL) == 0);
		CHECK(close(shared) == 0);
	}
	CHECK(count_fds() == baseline);
}

static void check_devnull(int fd) {
	struct stat st;
	CHECK(fstat(fd, &st) == 0);
	CHECK(S_ISCHR(st.st_mode));
}

static void udp_reuse(void) {
	int baseline = count_fds();

	/* Ordinary close followed by reuse of the same fd number. */
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd >= 0);
	check_udp_endpoint(fd);
	int number = fd;
	CHECK(close(fd) == 0);
	fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd == number);
	check_udp_endpoint(fd);
	CHECK(close(fd) == 0);

	/* Bypass close via raw syscall, then reuse by another covered socket. */
	fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd >= 0);
	check_udp_endpoint(fd);
	number = fd;
	CHECK(syscall(SYS_close, fd) == 0);
	fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd == number);
	check_udp_endpoint(fd);
	CHECK(close(fd) == 0);

	/* Bypass close, then reuse by a non-socket file; stale UDP state must not
	 * make libc close/dup treat the new file as covered. */
	fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd >= 0);
	check_udp_endpoint(fd);
	number = fd;
	CHECK(syscall(SYS_close, fd) == 0);
	int file = open("/dev/null", O_RDONLY);
	CHECK(file == number);
	check_devnull(file);
	int copy = dup(file);
	CHECK(copy >= 0);
	check_devnull(copy);
	CHECK(close(file) == 0);
	check_devnull(copy);
	CHECK(close(copy) == 0);
	fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd == number);
	check_udp_endpoint(fd);
	CHECK(close(fd) == 0);

	/* Raw dup2 over a covered socket leaves a stale slot at the target.
	 * Reusing the number later must not fail or inherit the old object. */
	fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd >= 0);
	check_udp_endpoint(fd);
	number = fd;
	int devnull = open("/dev/null", O_RDONLY);
	CHECK(devnull >= 0);
	CHECK(syscall(SYS_dup2, devnull, fd) == fd);
	check_devnull(fd);
	copy = dup(fd);
	CHECK(copy >= 0);
	check_devnull(copy);
	CHECK(close(fd) == 0);
	int reused = open("/dev/null", O_RDONLY);
	CHECK(reused == number);
	check_devnull(reused);
	CHECK(syscall(SYS_close, copy) == 0);
	fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd == copy);
	check_udp_endpoint(fd);
	CHECK(close(fd) == 0);
	CHECK(close(reused) == 0);
	CHECK(close(devnull) == 0);

	/* libc dup2 over a covered socket with a non-covered file clears the
	 * slot so the number can be reused by a new covered socket. */
	fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd >= 0);
	check_udp_endpoint(fd);
	number = fd;
	devnull = open("/dev/null", O_RDONLY);
	CHECK(devnull >= 0);
	CHECK(dup2(devnull, fd) == fd);
	check_devnull(fd);
	CHECK(close(fd) == 0);
	fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd == number);
	check_udp_endpoint(fd);
	CHECK(close(fd) == 0);
	CHECK(close(devnull) == 0);

	CHECK(count_fds() == baseline);
}

/* Stage 12.4: dup, dup2, dup3 and fcntl(F_DUPFD*) on broker-activated
 * sockets share one socket object: identity and shadow options are the same
 * through every copy, FD_CLOEXEC follows the POSIX per-call rule, and an
 * occupied target number is overwritten with the old object surviving on
 * its remaining duplicates. */
static void udp_dup(void) {
	int baseline = count_fds();

	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd >= 0);
	check_udp_endpoint(fd);
	int copy = dup(fd);
	CHECK(copy >= 0);
	check_udp_endpoint(copy);
	check_same_description(fd, copy);
	int on = 1, got = 0;
	socklen_t size = sizeof(got);
	CHECK(setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) == 0);
	CHECK(getsockopt(copy, SOL_SOCKET, SO_REUSEADDR, &got, &size) == 0);
	CHECK(size == sizeof(got) && got == 1);
	check_flags(copy, 0, 0);

	/* Stage 16.6: with an echo configured (PXY_TEST_UDP_ECHO=host:port)
	 * every duplicate sends through ONE broker association and reads ONE
	 * shared endpoint queue: the replies arrive in send order whichever
	 * duplicate consumes them. */
	const char *echo_spec = getenv("PXY_TEST_UDP_ECHO");
	struct sockaddr_in echo_peer;
	if (echo_spec != NULL) {
		echo_peer = udp_hostport(echo_spec);
		CHECK(sendto(fd, "dup-original", 12, 0,
		             (struct sockaddr *)&echo_peer,
		             sizeof(echo_peer)) == 12);
		CHECK(sendto(copy, "dup-duplicate", 13, 0,
		             (struct sockaddr *)&echo_peer,
		             sizeof(echo_peer)) == 13);
		udp_wait_readable(fd);
		char buf[16];
		CHECK(recvfrom(fd, buf, sizeof(buf), 0, NULL, NULL) == 12 &&
		      memcmp(buf, "dup-original", 12) == 0);
		udp_wait_readable(copy);
		CHECK(recvfrom(copy, buf, sizeof(buf), 0, NULL, NULL) == 13 &&
		      memcmp(buf, "dup-duplicate", 13) == 0);
	}

	/* dup2(fd, fd) is a no-op; dup2 onto an occupied number clears
	 * FD_CLOEXEC; dup3 sets it only with O_CLOEXEC. */
	CHECK(dup2(fd, fd) == fd);
	check_flags(fd, 0, 0);
	int busy = open("/dev/null", O_RDONLY);
	CHECK(busy >= 0);
	CHECK(dup2(fd, busy) == busy);
	check_udp_endpoint(busy);
	check_same_description(fd, busy);
	check_flags(busy, 0, 0);
	CHECK(dup3(fd, busy, O_CLOEXEC) == busy);
	check_flags(busy, 0, 1);
	CHECK(close(busy) == 0);

	/* fcntl(F_DUPFD) clears FD_CLOEXEC and F_DUPFD_CLOEXEC sets it. */
	int dupfd = fcntl(fd, F_DUPFD, 0);
	CHECK(dupfd >= 0);
	check_udp_endpoint(dupfd);
	check_flags(dupfd, 0, 0);
	int dupfd_cloexec = fcntl(fd, F_DUPFD_CLOEXEC, 0);
	CHECK(dupfd_cloexec >= 0);
	check_udp_endpoint(dupfd_cloexec);
	check_flags(dupfd_cloexec, 0, 1);

	/* The object outlives the original descriptor and every duplicate is
	 * a usable covered socket on its own. */
	CHECK(close(fd) == 0);
	check_udp_endpoint(copy);
	check_udp_endpoint(dupfd);
	check_udp_endpoint(dupfd_cloexec);
	/* Stage 16.6: the association survives intermediate closes; the last
	 * remaining copy still exchanges datagrams over the same relay, and
	 * only its close tears the association down (the relay test observes
	 * the teardown with waitRelays(0)). */
	if (echo_spec != NULL)
		udp_echo_round(copy, &echo_peer, "dup-survivor", 12, 0);
	CHECK(close(copy) == 0);
	CHECK(close(dupfd) == 0);
	if (echo_spec != NULL)
		udp_echo_round(dupfd_cloexec, &echo_peer, "dup-last-copy", 13, 0);
	CHECK(close(dupfd_cloexec) == 0);

	CHECK(count_fds() == baseline);
}

/* Stage 12.5: close() on covered sockets releases exactly one object
 * reference per descriptor. The shared object and its shadow state survive
 * on remaining duplicates in any close order, a double close and a close
 * after a raw bypassed close fail EBADF without leaking the endpoint, and a
 * duplicate closed while a sender loops on another duplicate lets every
 * in-flight send complete or fail with a clean errno. */
struct udp_close_io_arg {
	int fd;
	int iterations;
};

static void *udp_close_send_worker(void *arg) {
	struct udp_close_io_arg *work = arg;
	for (int i = 0; i < work->iterations; i++) {
		if (send(work->fd, "ping", 4, MSG_DONTWAIT) < 0) {
			/* A concurrent close of a sibling duplicate must never
			 * crash or corrupt the pinned object: the sender sees its
			 * own send results only, and EBADF once its own number is
			 * closed. Broker-side association errors surface as
			 * EPIPE/ECONNRESET on the endpoint. */
			CHECK(errno == EBADF || errno == EAGAIN ||
			      errno == EWOULDBLOCK || errno == EDESTADDRREQ ||
			      errno == EPIPE || errno == ECONNRESET);
		}
	}
	return NULL;
}

static void udp_close(const char *host, const char *port) {
	int baseline = count_fds();

	/* Closing the original keeps the object alive on the duplicates: the
	 * shared shadow option and identity still answer through the copy,
	 * and the number can be re-pointed at the survivor. */
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd >= 0);
	check_udp_endpoint(fd);
	int copy = dup(fd);
	CHECK(copy >= 0);
	check_udp_endpoint(copy);
	check_same_description(fd, copy);
	int on = 1, got = 0;
	socklen_t size = sizeof(got);
	CHECK(setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) == 0);
	CHECK(close(fd) == 0);
	size = sizeof(got);
	CHECK(getsockopt(copy, SOL_SOCKET, SO_REUSEADDR, &got, &size) == 0);
	CHECK(size == sizeof(got) && got == 1);
	check_udp_endpoint(copy);
	CHECK(dup2(copy, fd) == fd);
	check_same_description(copy, fd);
	CHECK(close(fd) == 0);
	CHECK(close(copy) == 0);
	CHECK(count_fds() == baseline);

	/* Double close of a released number fails EBADF and the number is
	 * immediately reusable by a fresh covered socket (Stage 2.9). */
	fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd >= 0);
	check_udp_endpoint(fd);
	CHECK(close(fd) == 0);
	errno = 0;
	CHECK(close(fd) == -1 && errno == EBADF);
	int number = fd;
	fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd == number);
	check_udp_endpoint(fd);
	CHECK(close(fd) == 0);

	/* A close that bypasses the shim leaves stale state; the next close
	 * of the number reaps it, keeps the kernel EBADF and leaks nothing. */
	fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd == number);
	check_udp_endpoint(fd);
	CHECK(syscall(SYS_close, fd) == 0);
	errno = 0;
	CHECK(close(fd) == -1 && errno == EBADF);
	fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd == number);
	check_udp_endpoint(fd);
	CHECK(close(fd) == 0);
	CHECK(count_fds() == baseline);

	/* Close a duplicate while a sender loops on another duplicate of the
	 * same object: every pinned send completes or fails cleanly, the
	 * survivor keeps answering, and the last close balances the counts. */
	fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd >= 0);
	check_udp_endpoint(fd);
	copy = dup(fd);
	CHECK(copy >= 0);
	struct sockaddr_in peer = udp_addr(host, atoi(port));
	CHECK(connect(copy, (struct sockaddr *)&peer, sizeof(peer)) == 0);
	struct udp_close_io_arg work = {copy, 5000};
	pthread_t sender;
	CHECK(pthread_create(&sender, NULL, udp_close_send_worker, &work) == 0);
	usleep(1000);
	CHECK(close(fd) == 0);
	CHECK(pthread_join(sender, NULL) == 0);
	check_udp_endpoint(copy);
	CHECK(close(copy) == 0);
	CHECK(count_fds() == baseline);
}

/* Stage 12.6: fork() from a multithreaded-capable application. The child
 * inherits the endpoint copies and the table snapshot: its covered calls run
 * on the reinitialized locks, its connect commits only in its own object
 * copy, and a new covered socket needs its own fresh broker control
 * connection (rpc() opens one per call, so creation succeeds in the child
 * with no inherited connection state). The parent's association copy and
 * committed peer are unaffected by everything the child does. */
static void udp_fork(const char *host, const char *port) {
	int baseline = count_fds();

	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd >= 0);
	check_udp_endpoint(fd);
	int copy = dup(fd);
	CHECK(copy >= 0);
	check_udp_endpoint(copy);
	struct sockaddr_in peer =
	    udp_addr(host, (unsigned short)strtoul(port, NULL, 10));
	struct sockaddr_in child_peer = udp_addr("203.0.113.9", 9053);
	CHECK(connect(copy, (struct sockaddr *)&peer, sizeof(peer)) == 0);

	/* Stage 16.6: with an echo configured (PXY_TEST_UDP_ECHO=host:port)
	 * the association carries a datagram before the fork so the relay is
	 * already established when both processes inherit it. */
	const char *echo_spec = getenv("PXY_TEST_UDP_ECHO");
	struct sockaddr_in echo_peer;
	if (echo_spec != NULL) {
		echo_peer = udp_hostport(echo_spec);
		udp_echo_round(copy, &echo_peer, "fork-before", 11, 1);
	}

	pid_t child = fork();
	CHECK(child >= 0);
	if (child == 0) {
		check_udp_endpoint(fd);
		check_udp_endpoint(copy);
		/* Stage 16.6: the child's sends use the SAME inherited
		 * association and shared endpoint queue (Stage 12.6); the
		 * parent is blocked in waitpid, so the queue carries only
		 * this exchange. */
		if (echo_spec != NULL)
			udp_echo_round(copy, &echo_peer, "fork-child", 10, 1);
		/* The child's connect commits only in its own object copy. */
		CHECK(connect(fd, (struct sockaddr *)&child_peer,
		              sizeof(child_peer)) == 0);
		struct sockaddr_in got;
		socklen_t size = sizeof(got);
		CHECK(getpeername(fd, (struct sockaddr *)&got, &size) == 0);
		CHECK(memcmp(&got, &child_peer, sizeof(got)) == 0);
		CHECK(close(copy) == 0);
		/* A fresh covered socket needs a fresh broker control connection:
		 * none is inherited after fork (Stage 3.5). */
		int fresh = socket(AF_INET, SOCK_DGRAM, 0);
		CHECK(fresh >= 0);
		check_udp_endpoint(fresh);
		CHECK(close(fresh) == 0);
		_exit(42);
	}
	int status;
	CHECK(waitpid(child, &status, 0) == child);
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 42);

	/* The child's connect and close are invisible to the parent's copy. */
	struct sockaddr_in got;
	socklen_t size = sizeof(got);
	CHECK(getpeername(copy, (struct sockaddr *)&got, &size) == 0);
	CHECK(memcmp(&got, &peer, sizeof(got)) == 0);
	check_udp_endpoint(copy);
	check_udp_endpoint(fd);
	/* Stage 16.6: the association outlives the child; the parent keeps
	 * exchanging datagrams on its copy over the same relay. */
	if (echo_spec != NULL)
		udp_echo_round(copy, &echo_peer, "fork-after", 10, 1);
	CHECK(close(copy) == 0);
	CHECK(close(fd) == 0);
	CHECK(count_fds() == baseline);
}

/* Stage 12.7: exec() keeps only descriptors without FD_CLOEXEC, without
 * their shim state: the exec'd image re-runs the shim constructor with an
 * empty table, and the inherited covered descriptor is the bare Unix
 * SOCK_SEQPACKET endpoint of the old association. This is the documented
 * explicit limitation (2.9): the fd is not resurrected as a covered socket
 * — identity queries report the Unix endpoint instead of the emulated
 * IPv4 UDP socket, and UDP-style calls act on the raw endpoint, failing
 * closed or passing through verbatim (no crash, no fake success). */
static void udp_exec_check_uncovered(int fd) {
	CHECK(fcntl(fd, F_GETFD) >= 0);
	int domain = 0, socktype = 0, protocol = 0;
	socklen_t size = sizeof(domain);
	errno = 0;
	if (getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &domain, &size) == 0) {
		CHECK(domain == AF_UNIX);
	} else {
		CHECK(errno == ENOPROTOOPT);
	}
	size = sizeof(socktype);
	CHECK(getsockopt(fd, SOL_SOCKET, SO_TYPE, &socktype, &size) == 0);
	CHECK(socktype == SOCK_SEQPACKET);
	size = sizeof(protocol);
	CHECK(getsockopt(fd, SOL_SOCKET, SO_PROTOCOL, &protocol, &size) == 0);
	CHECK(protocol != IPPROTO_UDP);
	struct sockaddr_storage ss;
	size = sizeof(ss);
	CHECK(getsockname(fd, (struct sockaddr *)&ss, &size) == 0);
	CHECK(ss.ss_family == AF_UNIX);
	size = sizeof(ss);
	CHECK(getpeername(fd, (struct sockaddr *)&ss, &size) == 0);
	CHECK(ss.ss_family == AF_UNIX);
	/* A UDP-style connect fails closed on the AF_UNIX endpoint (EINVAL);
	 * it reaches no broker RPC and changes no state. */
	struct sockaddr_in sin = udp_addr("192.0.2.10", 1234);
	errno = 0;
	CHECK(connect(fd, (struct sockaddr *)&sin, sizeof(sin)) == -1);
	CHECK(errno == EINVAL || errno == EAFNOSUPPORT);
}

/* Exec'd child image of the FD_CLOEXEC companion: execve already closed
 * the descriptor, so even the kernel fd is gone (EBADF), let alone any
 * shim state. */
static void udp_exec_cloexec_child(const char *fdstr) {
	int fd = atoi(fdstr);
	CHECK(getenv("LD_PRELOAD") != NULL); /* shim active in this image */
	errno = 0;
	CHECK(fcntl(fd, F_GETFD) == -1 && errno == EBADF);
	errno = 0;
	int type = 0;
	socklen_t size = sizeof(type);
	CHECK(getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &size) == -1);
	CHECK(errno == EBADF);
}

/* Exec'd child image without LD_PRELOAD: the inherited descriptor is a
 * plain Unix endpoint for raw libc calls. Raw garbage written with send()
 * reaches the broker as one malformed IPC record and must be dropped
 * there without crashing or hanging it; the parent proves the broker
 * still serves new activations afterwards. */
static void udp_exec_noshim_child(const char *fdstr) {
	int fd = atoi(fdstr);
	CHECK(getenv("LD_PRELOAD") == NULL); /* raw libc image, as intended */
	udp_exec_check_uncovered(fd);
	static const unsigned char garbage[10] = {0x7f, 0x7f, 1, 2, 3, 4, 5, 6, 7, 8};
	CHECK(send(fd, garbage, sizeof(garbage), MSG_DONTWAIT) ==
	      (ssize_t)sizeof(garbage));
	char buf[16];
	errno = 0;
	CHECK(recv(fd, buf, sizeof(buf), MSG_DONTWAIT) == -1);
	CHECK(errno == EAGAIN || errno == EWOULDBLOCK);
}

/* Final exec'd child image, LD_PRELOAD still active: the fresh shim has no
 * state for the inherited fd (negative test), and a new covered socket in
 * the same image activates normally over a fresh broker RPC. */
static void udp_exec_shim_child(const char *fdstr) {
	int fd = atoi(fdstr);
	CHECK(getenv("LD_PRELOAD") != NULL); /* shim active in this image */
	udp_exec_check_uncovered(fd);
	/* Raw send on the inherited fd: one verbatim record for the broker to
	 * drop; this process staying alive is part of the no-crash contract. */
	static const unsigned char garbage[10] = {0x7f, 0x7f, 1, 2, 3, 4, 5, 6, 7, 8};
	CHECK(send(fd, garbage, sizeof(garbage), MSG_DONTWAIT) ==
	      (ssize_t)sizeof(garbage));
	/* Stage 16.6: with an echo configured (PXY_TEST_UDP_ECHO=host:port) a
	 * well-formed raw frame on the inherited endpoint (explicit
	 * destination, Stage 4.4 header: flags 1, reserved 0, port, IPv4) is
	 * forwarded by the broker through the association exec kept alive, and
	 * the echo reply arrives as one header-bearing raw record whose source
	 * is the echo address (Stage 2.9 raw-frame behavior in the exec'd
	 * image). */
	const char *echo_spec = getenv("PXY_TEST_UDP_ECHO");
	if (echo_spec != NULL) {
		struct sockaddr_in peer = udp_hostport(echo_spec);
		unsigned char frame[8 + 8];
		frame[0] = 1; /* UDP_FLAG_DEST */
		frame[1] = 0;
		memcpy(frame + 2, &peer.sin_port, sizeof(peer.sin_port));
		memcpy(frame + 4, &peer.sin_addr.s_addr,
		       sizeof(peer.sin_addr.s_addr));
		memcpy(frame + 8, "exec-raw", 8);
		CHECK(send(fd, frame, sizeof(frame), 0) ==
		      (ssize_t)sizeof(frame));
		unsigned char reply[64];
		udp_wait_readable(fd);
		ssize_t n = recv(fd, reply, sizeof(reply), 0);
		CHECK(n == (ssize_t)sizeof(frame));
		CHECK(reply[0] == 0 && reply[1] == 0); /* data/source header */
		CHECK(memcmp(reply + 2, &peer.sin_port, sizeof(peer.sin_port)) ==
		      0);
		CHECK(memcmp(reply + 4, &peer.sin_addr.s_addr,
		             sizeof(peer.sin_addr.s_addr)) == 0);
		CHECK(memcmp(reply + 8, "exec-raw", 8) == 0);
	}
	/* Prove the fresh shim is really active: without PXY_SOCKET a covered
	 * socket() fails closed instead of falling back to a native socket
	 * (Stage 2.9; same pattern as the fork test). */
	const char *saved = getenv("PXY_SOCKET");
	CHECK(saved != NULL);
	CHECK(unsetenv("PXY_SOCKET") == 0);
	errno = 0;
	CHECK(socket(AF_INET, SOCK_DGRAM, 0) == -1 && errno == ECONNREFUSED);
	CHECK(setenv("PXY_SOCKET", saved, 1) == 0);
	/* A new covered socket in the exec'd image activates normally over a
	 * fresh broker RPC (fresh constructor, fresh table). */
	int fresh = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fresh >= 0);
	check_udp_endpoint(fresh);
	/* Stage 16.6: the fresh socket exchanges datagrams through its own
	 * NEW association over the relay. */
	if (echo_spec != NULL) {
		struct sockaddr_in peer = udp_hostport(echo_spec);
		udp_echo_round(fresh, &peer, "exec-fresh", 10, 0);
	}
	CHECK(close(fresh) == 0);
}

static void udp_exec(const char *self) {
	int baseline = count_fds();

	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd >= 0);
	check_udp_endpoint(fd);
	CHECK(fcntl(fd, F_GETFD) == 0); /* no FD_CLOEXEC: kept across exec */
	char fdstr[16];
	snprintf(fdstr, sizeof(fdstr), "%d", fd);

	/* FD_CLOEXEC companion: the descriptor is closed by execve (the exec'd
	 * image sees EBADF) while this process's association copy stays
	 * fully usable. */
	pid_t child = fork();
	CHECK(child >= 0);
	if (child == 0) {
		CHECK(fcntl(fd, F_SETFD, FD_CLOEXEC) == 0);
		execl(self, self, "udp-exec-cloexec-child", fdstr, (char *)NULL);
		CHECK(0);
	}
	int status;
	CHECK(waitpid(child, &status, 0) == child && status == 0);
	check_udp_endpoint(fd);

	/* Non-CLOEXEC inherited descriptor in an exec'd image WITHOUT the
	 * shim: defined raw Unix-endpoint behavior, and the broker survives
	 * the malformed record. */
	child = fork();
	CHECK(child >= 0);
	if (child == 0) {
		CHECK(unsetenv("LD_PRELOAD") == 0);
		execl(self, self, "udp-exec-noshim", fdstr, (char *)NULL);
		CHECK(0);
	}
	CHECK(waitpid(child, &status, 0) == child && status == 0);
	/* The broker is alive after the garbage record: a fresh covered socket
	 * still activates over a new control connection. */
	int fresh = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fresh >= 0);
	check_udp_endpoint(fresh);
	CHECK(close(fresh) == 0);
	CHECK(count_fds() == baseline + 1);

	/* Stage 16.6: with an echo configured (PXY_TEST_UDP_ECHO=host:port)
	 * the association carries a datagram before the final exec so the
	 * exec'd image inherits an open relay; the exec'd child proves the
	 * association still forwards from the new image (udp-exec-child). */
	const char *echo_spec = getenv("PXY_TEST_UDP_ECHO");
	struct sockaddr_in echo_peer;
	if (echo_spec != NULL) {
		echo_peer = udp_hostport(echo_spec);
		udp_echo_round(fd, &echo_peer, "exec-before", 11, 0);
	}

	/* Final exec keeps the descriptor (no FD_CLOEXEC) with LD_PRELOAD
	 * active and replaces this image: it never returns. */
	execl(self, self, "udp-exec-child", fdstr, (char *)NULL);
	CHECK(0);
}

static void udp_connect_state(void) {
	int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	CHECK(fd >= 0);
	check_udp_endpoint(fd);
	check_flags(fd, 1, 1);
	struct stat before;
	CHECK(fstat(fd, &before) == 0);

	struct sockaddr_in peer = udp_addr("127.0.0.1", 5353);
	struct sockaddr_in other = udp_addr("203.0.113.7", 53);
	struct { sa_family_t family; } unspec = {AF_UNSPEC};
	struct sockaddr_in6 ipv6 = {0};
	ipv6.sin6_family = AF_INET6;

	/* AF_UNSPEC from created is an idempotent local success. */
	CHECK(connect(fd, (struct sockaddr *)&unspec, sizeof(unspec)) == 0);

	/* IPv4 connect, same-peer repeat, and peer replacement. */
	CHECK(connect(fd, (struct sockaddr *)&peer, sizeof(peer)) == 0);
	CHECK(connect(fd, (struct sockaddr *)&peer, sizeof(peer)) == 0);
	CHECK(connect(fd, (struct sockaddr *)&other, sizeof(other)) == 0);

	/* Trailing bytes beyond sockaddr_in are accepted and ignored. */
	struct sockaddr_storage padded = {0};
	memcpy(&padded, &peer, sizeof(peer));
	CHECK(connect(fd, (struct sockaddr *)&padded, sizeof(padded)) == 0);

	/* Argument errors leave the previous state and peer unchanged. */
	errno = 0;
	CHECK(connect(fd, NULL, sizeof(peer)) == -1 && errno == EFAULT);
	errno = 0;
	CHECK(connect(fd, (struct sockaddr *)&peer, 1) == -1 && errno == EINVAL);
	errno = 0;
	CHECK(connect(fd, (struct sockaddr *)&peer, sizeof(peer) - 1) == -1 &&
	      errno == EINVAL);
	errno = 0;
	CHECK(connect(fd, (struct sockaddr *)&ipv6, sizeof(ipv6)) == -1 &&
	      errno == EAFNOSUPPORT);
	struct sockaddr_in zero = peer;
	zero.sin_port = 0;
	errno = 0;
	CHECK(connect(fd, (struct sockaddr *)&zero, sizeof(zero)) == -1 &&
	      errno == EINVAL);
	/* The valid peer remains usable after all rejected calls. */
	CHECK(connect(fd, (struct sockaddr *)&peer, sizeof(peer)) == 0);

	/* AF_UNSPEC validates only family/length and disconnects locally. */
	errno = 0;
	CHECK(connect(fd, NULL, sizeof(unspec)) == -1 && errno == EFAULT);
	errno = 0;
	CHECK(connect(fd, (struct sockaddr *)&unspec, 1) == -1 && errno == EINVAL);
	CHECK(connect(fd, (struct sockaddr *)&unspec, sizeof(unspec)) == 0);
	CHECK(connect(fd, (struct sockaddr *)&unspec, sizeof(unspec)) == 0);
	struct sockaddr_storage storage_unspec = {0};
	storage_unspec.ss_family = AF_UNSPEC;
	CHECK(connect(fd, (struct sockaddr *)&storage_unspec,
	              sizeof(storage_unspec)) == 0);
	/* Reconnect after disconnect succeeds on the same endpoint. */
	CHECK(connect(fd, (struct sockaddr *)&peer, sizeof(peer)) == 0);

	/* Disconnect from a never-connected socket is idempotent. */
	int fresh = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fresh >= 0);
	CHECK(connect(fresh, (struct sockaddr *)&unspec, sizeof(unspec)) == 0);
	CHECK(connect(fresh, (struct sockaddr *)&unspec, sizeof(unspec)) == 0);
	CHECK(close(fresh) == 0);

	/* connect() does not replace the endpoint or change its flags. */
	struct stat after;
	CHECK(fstat(fd, &after) == 0);
	CHECK(after.st_dev == before.st_dev && after.st_ino == before.st_ino);
	check_udp_endpoint(fd);
	check_flags(fd, 1, 1);
	CHECK(close(fd) == 0);
}

static void udp_names(void) {
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd >= 0);
	check_udp_endpoint(fd);
	struct sockaddr_in got, peer = udp_addr("127.0.0.1", 5353);
	struct sockaddr_in other = udp_addr("203.0.113.7", 53);
	struct { sa_family_t family; } unspec = {AF_UNSPEC};
	socklen_t len;
	unsigned char raw[16];

	/* Before any bind getsockname reports 0.0.0.0:0 from shim state,
	 * never the AF_UNIX name of the replaced endpoint. */
	len = sizeof(got);
	memset(&got, 0xAA, sizeof(got));
	CHECK(getsockname(fd, (struct sockaddr *)&got, &len) == 0);
	CHECK(len == sizeof(got));
	CHECK(got.sin_family == AF_INET && got.sin_port == 0);
	CHECK(got.sin_addr.s_addr == htonl(INADDR_ANY));

	/* A socket that was never connected fails ENOTCONN with the buffer
	 * and length unchanged (the endpoint's socketpair peer would answer). */
	memset(raw, 0xAA, sizeof(raw));
	len = 12345;
	errno = 0;
	CHECK(getpeername(fd, (struct sockaddr *)raw, &len) == -1 &&
	      errno == ENOTCONN);
	CHECK(len == 12345);
	for (size_t i = 0; i < sizeof(raw); i++)
		CHECK(raw[i] == 0xAA);

	/* While connected the committed peer is reported with addrlen 16. */
	CHECK(connect(fd, (struct sockaddr *)&peer, sizeof(peer)) == 0);
	len = sizeof(got);
	CHECK(getpeername(fd, (struct sockaddr *)&got, &len) == 0);
	CHECK(len == sizeof(got));
	CHECK(got.sin_family == AF_INET && got.sin_port == peer.sin_port &&
	      got.sin_addr.s_addr == peer.sin_addr.s_addr);

	/* Short buffer: only the leading bytes are copied, *addrlen is 16. */
	len = 8;
	memset(raw, 0xAA, sizeof(raw));
	CHECK(getpeername(fd, (struct sockaddr *)raw, &len) == 0);
	CHECK(len == sizeof(got));
	CHECK(memcmp(raw, &peer, 8) == 0 && raw[8] == 0xAA);

	/* Null addr and null addrlen fail EFAULT while connected. */
	len = sizeof(got);
	errno = 0;
	CHECK(getpeername(fd, NULL, &len) == -1 && errno == EFAULT);
	errno = 0;
	CHECK(getsockname(fd, (struct sockaddr *)&got, NULL) == -1 &&
	      errno == EFAULT);

	/* A reconnect replaces the reported peer. */
	CHECK(connect(fd, (struct sockaddr *)&other, sizeof(other)) == 0);
	len = sizeof(got);
	CHECK(getpeername(fd, (struct sockaddr *)&got, &len) == 0);
	CHECK(got.sin_port == other.sin_port &&
	      got.sin_addr.s_addr == other.sin_addr.s_addr);

	/* After disconnect getpeername is ENOTCONN again and getsockname
	 * still reports the local IPv4 name, not AF_UNSPEC. The first IPv4
	 * connect above recorded the automatic bind (2.5): its 0.0.0.0
	 * ephemeral endpoint is preserved across the disconnect instead of
	 * resetting to port 0 (2.5 deviation from Linux). */
	CHECK(connect(fd, (struct sockaddr *)&unspec, sizeof(unspec)) == 0);
	errno = 0;
	len = sizeof(got);
	CHECK(getpeername(fd, (struct sockaddr *)&got, &len) == -1 &&
	      errno == ENOTCONN);
	len = sizeof(got);
	CHECK(getsockname(fd, (struct sockaddr *)&got, &len) == 0);
	CHECK(len == sizeof(got) && got.sin_family == AF_INET &&
	      got.sin_port != 0 && got.sin_addr.s_addr == htonl(INADDR_ANY));

	/* Non-covered descriptors keep the libc path. */
	int unixpair[2];
	CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, unixpair) == 0);
	struct sockaddr_storage un;
	memset(&un, 0, sizeof(un));
	len = sizeof(un);
	CHECK(getsockname(unixpair[0], (struct sockaddr *)&un, &len) == 0);
	CHECK(un.ss_family == AF_UNIX);
	CHECK(close(unixpair[0]) == 0 && close(unixpair[1]) == 0);

	/* A closed covered fd fails EBADF for both calls. */
	CHECK(close(fd) == 0);
	errno = 0;
	len = sizeof(got);
	CHECK(getsockname(fd, (struct sockaddr *)&got, &len) == -1 &&
	      errno == EBADF);
	errno = 0;
	CHECK(getpeername(fd, (struct sockaddr *)&got, &len) == -1 &&
	      errno == EBADF);
}

/* Stage 2.4 covered bind(): an explicit loopback bind with a kernel-chosen
 * port is recorded locally, repeat binds fail EINVAL across connect and
 * disconnect, and a bound socket still round-trips through the full UDP
 * ASSOCIATE relay (the local bind is not the network source). */
static void udp_bind_ops(const char *host, const char *port) {
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd >= 0);
	check_udp_endpoint(fd);
	struct sockaddr_in local = udp_addr("127.0.0.1", 0);
	struct sockaddr_in echo =
	    udp_addr(host, (unsigned short)strtoul(port, NULL, 10));
	struct sockaddr_in got;
	struct { sa_family_t family; } unspec = {AF_UNSPEC};
	socklen_t len = sizeof(got);
	uint16_t bound;
	char buf[16];

	/* The explicit bind records the kernel-chosen port with the requested
	 * address; getsockname reports it with zero padding. */
	CHECK(bind(fd, (struct sockaddr *)&local, sizeof(local)) == 0);
	memset(&got, 0xAA, sizeof(got));
	len = sizeof(got);
	CHECK(getsockname(fd, (struct sockaddr *)&got, &len) == 0);
	CHECK(len == sizeof(got));
	CHECK(got.sin_family == AF_INET && got.sin_port != 0);
	CHECK(got.sin_addr.s_addr == local.sin_addr.s_addr);
	for (size_t i = 0; i < sizeof(got.sin_zero); i++)
		CHECK(got.sin_zero[i] == 0);
	bound = ntohs(got.sin_port);

	/* A repeat bind fails EINVAL and leaves the recorded bind untouched. */
	errno = 0;
	CHECK(bind(fd, (struct sockaddr *)&local, sizeof(local)) == -1 &&
	      errno == EINVAL);
	len = sizeof(got);
	CHECK(getsockname(fd, (struct sockaddr *)&got, &len) == 0);
	CHECK(got.sin_port == htons(bound));

	/* The bind is preserved across connect; the relay round-trip works. */
	CHECK(connect(fd, (struct sockaddr *)&echo, sizeof(echo)) == 0);
	len = sizeof(got);
	CHECK(getpeername(fd, (struct sockaddr *)&got, &len) == 0);
	CHECK(got.sin_family == AF_INET && got.sin_port == echo.sin_port &&
	      got.sin_addr.s_addr == echo.sin_addr.s_addr);
	len = sizeof(got);
	CHECK(getsockname(fd, (struct sockaddr *)&got, &len) == 0);
	CHECK(got.sin_port == htons(bound) &&
	      got.sin_addr.s_addr == local.sin_addr.s_addr);
	CHECK(send(fd, "bind-send", 9, 0) == 9);
	memset(&got, 0xAA, sizeof(got));
	len = sizeof(got);
	CHECK(recvfrom(fd, buf, sizeof(buf), 0, (struct sockaddr *)&got,
	               &len) == 9);
	CHECK(memcmp(buf, "bind-send", 9) == 0);
	CHECK(len == sizeof(got) && got.sin_family == AF_INET &&
	      got.sin_port == echo.sin_port &&
	      got.sin_addr.s_addr == inet_addr("127.0.0.1"));

	/* Bind after the connect is a repeat bind (EINVAL). */
	errno = 0;
	CHECK(bind(fd, (struct sockaddr *)&local, sizeof(local)) == -1 &&
	      errno == EINVAL);

	/* The recorded bind survives the disconnect and still refuses binds. */
	CHECK(connect(fd, (struct sockaddr *)&unspec, sizeof(unspec)) == 0);
	errno = 0;
	len = sizeof(got);
	CHECK(getpeername(fd, (struct sockaddr *)&got, &len) == -1 &&
	      errno == ENOTCONN);
	len = sizeof(got);
	CHECK(getsockname(fd, (struct sockaddr *)&got, &len) == 0);
	CHECK(got.sin_family == AF_INET && got.sin_port == htons(bound) &&
	      got.sin_addr.s_addr == local.sin_addr.s_addr);
	errno = 0;
	CHECK(bind(fd, (struct sockaddr *)&local, sizeof(local)) == -1 &&
	      errno == EINVAL);
	CHECK(close(fd) == 0);
}

/* A wildcard bind keeps 0.0.0.0 in the recorded name and the socket still
 * round-trips through the relay. */
static void udp_bind_wildcard(const char *host, const char *port) {
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd >= 0);
	check_udp_endpoint(fd);
	struct sockaddr_in local = udp_addr("0.0.0.0", 0);
	struct sockaddr_in echo =
	    udp_addr(host, (unsigned short)strtoul(port, NULL, 10));
	struct sockaddr_in got;
	socklen_t len = sizeof(got);
	char buf[16];

	CHECK(bind(fd, (struct sockaddr *)&local, sizeof(local)) == 0);
	memset(&got, 0xAA, sizeof(got));
	len = sizeof(got);
	CHECK(getsockname(fd, (struct sockaddr *)&got, &len) == 0);
	CHECK(got.sin_family == AF_INET && got.sin_port != 0);
	CHECK(got.sin_addr.s_addr == htonl(INADDR_ANY));

	CHECK(connect(fd, (struct sockaddr *)&echo, sizeof(echo)) == 0);
	CHECK(send(fd, "wildcard-send", 13, 0) == 13);
	len = sizeof(got);
	CHECK(recvfrom(fd, buf, sizeof(buf), 0, (struct sockaddr *)&got,
	               &len) == 13);
	CHECK(memcmp(buf, "wildcard-send", 13) == 0);
	len = sizeof(got);
	CHECK(getsockname(fd, (struct sockaddr *)&got, &len) == 0);
	CHECK(got.sin_port != 0 && got.sin_addr.s_addr == htonl(INADDR_ANY));
	CHECK(close(fd) == 0);
}

/* A port already held by a real kernel UDP socket (the test's own echo
 * server) fails EADDRINUSE on the reservation bind and records nothing. */
static void udp_bind_eaddrinuse(const char *host, const char *port) {
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd >= 0);
	check_udp_endpoint(fd);
	struct sockaddr_in held =
	    udp_addr(host, (unsigned short)strtoul(port, NULL, 10));
	struct sockaddr_in got;
	socklen_t len = sizeof(got);

	errno = 0;
	CHECK(bind(fd, (struct sockaddr *)&held, sizeof(held)) == -1 &&
	      errno == EADDRINUSE);
	len = sizeof(got);
	CHECK(getsockname(fd, (struct sockaddr *)&got, &len) == 0);
	CHECK(got.sin_port == 0 && got.sin_addr.s_addr == htonl(INADDR_ANY));
	CHECK(close(fd) == 0);
}

/* An address assigned to no local interface fails EADDRNOTAVAIL; the failed
 * bind does not mark the socket bound, so a later bind succeeds. */
static void udp_bind_eaddrnotavail(void) {
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd >= 0);
	check_udp_endpoint(fd);
	struct sockaddr_in unassigned = udp_addr("203.0.113.9", 0);
	struct sockaddr_in local = udp_addr("127.0.0.1", 0);
	struct sockaddr_in got;
	socklen_t len = sizeof(got);

	errno = 0;
	CHECK(bind(fd, (struct sockaddr *)&unassigned,
	           sizeof(unassigned)) == -1 && errno == EADDRNOTAVAIL);
	len = sizeof(got);
	CHECK(getsockname(fd, (struct sockaddr *)&got, &len) == 0);
	CHECK(got.sin_port == 0 && got.sin_addr.s_addr == htonl(INADDR_ANY));

	CHECK(bind(fd, (struct sockaddr *)&local, sizeof(local)) == 0);
	len = sizeof(got);
	CHECK(getsockname(fd, (struct sockaddr *)&got, &len) == 0);
	CHECK(got.sin_port != 0 &&
	      got.sin_addr.s_addr == local.sin_addr.s_addr);
	CHECK(close(fd) == 0);
}

/* Argument checks (EFAULT, EINVAL, EAFNOSUPPORT) precede any state change,
 * and a bind after an automatic bind — explicitly or across a disconnect —
 * is the 2.4 repeat-bind EINVAL. */
static void udp_bind_errors(const char *host, const char *port) {
	struct sockaddr_in6 six = {0};
	struct sockaddr_storage unspec = {0};
	struct sockaddr_in got, echo =
	    udp_addr(host, (unsigned short)strtoul(port, NULL, 10));
	struct { sa_family_t family; } disconnect = {AF_UNSPEC};
	socklen_t len = sizeof(got);

	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd >= 0);
	check_udp_endpoint(fd);
	six.sin6_family = AF_INET6;
	unspec.ss_family = AF_UNSPEC;

	errno = 0;
	CHECK(bind(fd, NULL, sizeof(struct sockaddr_in)) == -1 &&
	      errno == EFAULT);
	errno = 0;
	CHECK(bind(fd, (struct sockaddr *)&echo,
	           sizeof(echo) - 1) == -1 && errno == EINVAL);
	errno = 0;
	CHECK(bind(fd, (struct sockaddr *)&six, sizeof(six)) == -1 &&
	      errno == EAFNOSUPPORT);
	errno = 0;
	CHECK(bind(fd, (struct sockaddr *)&unspec, sizeof(unspec)) == -1 &&
	      errno == EAFNOSUPPORT);
	len = sizeof(got);
	CHECK(getsockname(fd, (struct sockaddr *)&got, &len) == 0);
	CHECK(got.sin_port == 0 && got.sin_addr.s_addr == htonl(INADDR_ANY));
	CHECK(close(fd) == 0);

	/* The first connect records the automatic bind; every later bind is a
	 * repeat bind (EINVAL), including across the disconnect. */
	fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd >= 0);
	check_udp_endpoint(fd);
	CHECK(connect(fd, (struct sockaddr *)&echo, sizeof(echo)) == 0);
	len = sizeof(got);
	CHECK(getsockname(fd, (struct sockaddr *)&got, &len) == 0);
	CHECK(got.sin_family == AF_INET && got.sin_port != 0);
	errno = 0;
	CHECK(bind(fd, (struct sockaddr *)&echo, sizeof(echo)) == -1 &&
	      errno == EINVAL);
	CHECK(connect(fd, (struct sockaddr *)&disconnect,
	              sizeof(disconnect)) == 0);
	errno = 0;
	CHECK(bind(fd, (struct sockaddr *)&echo, sizeof(echo)) == -1 &&
	      errno == EINVAL);
	CHECK(close(fd) == 0);
}

/* Stage 2.5 automatic bind: the first successful connect records
 * 0.0.0.0:ephemeral without any explicit bind, the socket still round-trips
 * through the relay, and the recorded bind survives the disconnect. */
static void udp_bind_auto(const char *host, const char *port) {
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd >= 0);
	check_udp_endpoint(fd);
	struct sockaddr_in echo =
	    udp_addr(host, (unsigned short)strtoul(port, NULL, 10));
	struct sockaddr_in got;
	struct { sa_family_t family; } unspec = {AF_UNSPEC};
	socklen_t len = sizeof(got);
	char buf[16];

	len = sizeof(got);
	memset(&got, 0xAA, sizeof(got));
	CHECK(getsockname(fd, (struct sockaddr *)&got, &len) == 0);
	CHECK(got.sin_family == AF_INET && got.sin_port == 0);
	CHECK(got.sin_addr.s_addr == htonl(INADDR_ANY));

	CHECK(connect(fd, (struct sockaddr *)&echo, sizeof(echo)) == 0);
	len = sizeof(got);
	CHECK(getsockname(fd, (struct sockaddr *)&got, &len) == 0);
	CHECK(got.sin_family == AF_INET && got.sin_port != 0);
	CHECK(got.sin_addr.s_addr == htonl(INADDR_ANY));

	CHECK(send(fd, "auto-bind-send", 14, 0) == 14);
	len = sizeof(got);
	CHECK(recvfrom(fd, buf, sizeof(buf), 0, (struct sockaddr *)&got,
	               &len) == 14);
	CHECK(memcmp(buf, "auto-bind-send", 14) == 0);

	CHECK(connect(fd, (struct sockaddr *)&unspec, sizeof(unspec)) == 0);
	len = sizeof(got);
	CHECK(getsockname(fd, (struct sockaddr *)&got, &len) == 0);
	CHECK(got.sin_family == AF_INET && got.sin_port != 0);
	CHECK(close(fd) == 0);
}

/* A bind-only socket (2.6): the local reservation succeeds but no relay or
 * UDP ASSOCIATE exists. A raw-syscall peer (not intercepted, like any direct
 * syscall) sends a datagram toward the bound endpoint — the design 2.6
 * required negative shape — and the kernel hands it to the hidden
 * reservation socket, never to the Unix endpoint or a relay: the bounded
 * receive still times out and the Go test observes zero SOCKS5 requests. */
static void udp_bind_only(void) {
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd >= 0);
	check_udp_endpoint(fd);
	struct sockaddr_in local = udp_addr("127.0.0.1", 0);
	struct sockaddr_in got;
	socklen_t len = sizeof(got);
	struct timeval tv = {0, 300000};
	char buf[8];

	CHECK(bind(fd, (struct sockaddr *)&local, sizeof(local)) == 0);
	len = sizeof(got);
	CHECK(getsockname(fd, (struct sockaddr *)&got, &len) == 0);
	CHECK(got.sin_family == AF_INET && got.sin_port != 0 &&
	      got.sin_addr.s_addr == local.sin_addr.s_addr);

	/* Same-host peer toward the bound endpoint via raw syscalls: the
	 * datagram demonstrably reaches the kernel-delivered bound port,
	 * where only the hidden reservation socket can receive it. The recv
	 * below must still time out and the Go test must observe zero SOCKS5
	 * requests; a covered peer socket would create its own association,
	 * so this one bypasses the shim like an external sender would. */
	int peer = (int)syscall(SYS_socket, AF_INET, SOCK_DGRAM, 0);
	CHECK(peer >= 0);
	CHECK(syscall(SYS_sendto, peer, "bind-only-probe", 15, 0,
		      (struct sockaddr *)&got, sizeof(got)) == 15);
	CHECK(syscall(SYS_close, peer) == 0);

	CHECK(setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) == 0);
	errno = 0;
	CHECK(recv(fd, buf, sizeof(buf), 0) == -1 &&
	      (errno == EAGAIN || errno == EWOULDBLOCK));
	CHECK(close(fd) == 0);
}

/* Stage 2.8/12.2 socket options on a broker-activated covered socket:
 * identity options and SO_ERROR are answered from shim state, timeouts are
 * stored and applied to the endpoint, and everything unlisted fails with
 * ENOPROTOOPT instead of reporting the Unix endpoint's values. */
static void udp_sockopts(void) {
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd >= 0);
	int value = 0;
	socklen_t len = sizeof(value);

	/* SO_TYPE/SO_DOMAIN/SO_PROTOCOL report the logical IPv4 UDP socket,
	 * never the replaced Unix SOCK_SEQPACKET endpoint's values. */
	CHECK(getsockopt(fd, SOL_SOCKET, SO_TYPE, &value, &len) == 0);
	CHECK(len == sizeof(value) && value == SOCK_DGRAM);
	len = sizeof(value);
	CHECK(getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &value, &len) == 0);
	CHECK(len == sizeof(value) && value == AF_INET);
	len = sizeof(value);
	CHECK(getsockopt(fd, SOL_SOCKET, SO_PROTOCOL, &value, &len) == 0);
	CHECK(len == sizeof(value) && value == IPPROTO_UDP);

	/* A healthy activated socket has no pending error. */
	len = sizeof(value);
	CHECK(getsockopt(fd, SOL_SOCKET, SO_ERROR, &value, &len) == 0);
	CHECK(value == 0);

	/* The receive timeout round-trips and bounds a blocking receive. */
	struct timeval tv = {0, 40000};
	CHECK(setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) == 0);
	len = sizeof(tv);
	CHECK(getsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, &len) == 0);
	CHECK(tv.tv_sec == 0 && tv.tv_usec == 40000);
	char buf[4];
	errno = 0;
	CHECK(recv(fd, buf, sizeof(buf), 0) == -1);
	CHECK(errno == EAGAIN || errno == EWOULDBLOCK);

	/* The send timeout round-trips independently. */
	tv.tv_sec = 1;
	tv.tv_usec = 0;
	CHECK(setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) == 0);
	len = sizeof(tv);
	CHECK(getsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, &len) == 0);
	CHECK(tv.tv_sec == 1 && tv.tv_usec == 0);

	/* Bind options are shadowed in shim state (12.3): only strict 0/1
	 * int values are recorded, the Unix endpoint is never configured,
	 * and getsockopt reports the stored value until bind applies it to
	 * the reservation socket. */
	int on = 1, off = 0, bad = 42;
	CHECK(setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) == 0);
	CHECK(setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &on, sizeof(on)) == 0);
	CHECK(setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &on, sizeof(on)) == 0);
	len = sizeof(value);
	CHECK(getsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &value, &len) == 0);
	CHECK(len == sizeof(value) && value == 1);
	len = sizeof(value);
	CHECK(getsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &value, &len) == 0);
	CHECK(value == 1);
	len = sizeof(value);
	CHECK(getsockopt(fd, SOL_SOCKET, SO_BROADCAST, &value, &len) == 0);
	CHECK(value == 1);
	errno = 0;
	CHECK(setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &bad, sizeof(bad)) == -1);
	CHECK(errno == EINVAL);
	errno = 0;
	CHECK(setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &on, 2) == -1);
	CHECK(errno == EINVAL);
	errno = 0;
	CHECK(setsockopt(fd, SOL_SOCKET, SO_BROADCAST, NULL, sizeof(on)) == -1);
	CHECK(errno == EFAULT);
	CHECK(setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &off, sizeof(off)) == 0);
	len = sizeof(value);
	CHECK(getsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &value, &len) == 0);
	CHECK(value == 0);

	/* Unlisted options fail explicitly on both calls. */
	errno = 0;
	len = sizeof(value);
	CHECK(getsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &value, &len) == -1);
	CHECK(errno == ENOPROTOOPT);
	errno = 0;
	CHECK(setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &value, sizeof(value)) ==
	      -1);
	CHECK(errno == ENOPROTOOPT);
	errno = 0;
	CHECK(setsockopt(fd, IPPROTO_IP, IP_TTL, &value, sizeof(value)) == -1);
	CHECK(errno == ENOPROTOOPT);

	/* SO_SNDBUF is delegated to the endpoint kernel socket. */
	value = 8192;
	CHECK(setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &value, sizeof(value)) == 0);
	len = sizeof(value);
	CHECK(getsockopt(fd, SOL_SOCKET, SO_SNDBUF, &value, &len) == 0);
	CHECK(value >= 8192);

	/* Non-covered descriptors keep the libc path. */
	int unixpair[2];
	CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, unixpair) == 0);
	len = sizeof(value);
	CHECK(getsockopt(unixpair[0], SOL_SOCKET, SO_DOMAIN, &value, &len) == 0);
	CHECK(value == AF_UNIX);
	len = sizeof(value);
	CHECK(getsockopt(unixpair[0], SOL_SOCKET, SO_TYPE, &value, &len) == 0);
	CHECK(value == SOCK_STREAM);
	CHECK(close(unixpair[0]) == 0 && close(unixpair[1]) == 0);

	/* Unknown and closed fds fail EBADF. */
	errno = 0;
	len = sizeof(value);
	CHECK(getsockopt(-1, SOL_SOCKET, SO_TYPE, &value, &len) == -1);
	CHECK(errno == EBADF);
	CHECK(close(fd) == 0);
	errno = 0;
	len = sizeof(value);
	CHECK(getsockopt(fd, SOL_SOCKET, SO_TYPE, &value, &len) == -1);
	CHECK(errno == EBADF);
}

static void udp_send_ops(const char *host, const char *port) {
	struct sockaddr_in primary =
	    udp_addr(host, (unsigned short)strtoul(port, NULL, 10));
	const char *alt_spec = getenv("PXY_TEST_UDP_ALT");
	CHECK(alt_spec != NULL);
	struct sockaddr_in alt = udp_hostport(alt_spec);
	struct sockaddr_in6 ipv6 = {0};
	ipv6.sin6_family = AF_INET6;
	struct sockaddr_in zero = primary;
	zero.sin_port = 0;
	const void *bad_ptr = (const void *)(uintptr_t)1;

	/* Unconnected: explicit sendto builds an explicit-destination frame. */
	int unconn = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(unconn >= 0);
	check_udp_endpoint(unconn);
	CHECK(sendto(unconn, "unconn-sendto", 13, 0,
	             (struct sockaddr *)&primary, sizeof(primary)) == 13);
	CHECK(sendto(unconn, "unconn-flags", 12,
	             MSG_DONTWAIT | MSG_NOSIGNAL | MSG_TRUNC,
	             (struct sockaddr *)&primary, sizeof(primary)) == 12);
	/* Empty payload is a valid zero-length datagram. */
	CHECK(sendto(unconn, NULL, 0, 0, (struct sockaddr *)&primary,
	             sizeof(primary)) == 0);

	/* No peer: send and null-destination sendto fail with EDESTADDRREQ. */
	errno = 0;
	CHECK(send(unconn, "x", 1, 0) == -1 && errno == EDESTADDRREQ);
	errno = 0;
	CHECK(sendto(unconn, "x", 1, 0, NULL, 0) == -1 &&
	      errno == EDESTADDRREQ);

	/* Unsupported flags fail explicitly; nothing is silently dropped. */
	errno = 0;
	CHECK(sendto(unconn, "bad-flag", 8, MSG_OOB, (struct sockaddr *)&primary,
	             sizeof(primary)) == -1 && errno == EOPNOTSUPP);
	errno = 0;
	CHECK(sendto(unconn, "bad-flag", 8, MSG_DONTROUTE,
	             (struct sockaddr *)&primary, sizeof(primary)) == -1 &&
	      errno == EOPNOTSUPP);

	/* Address, length, port and size checks happen before payload memory. */
	errno = 0;
	CHECK(sendto(unconn, "x", 1, 0, (struct sockaddr *)&ipv6,
	             sizeof(ipv6)) == -1 && errno == EINVAL);
	errno = 0;
	CHECK(sendto(unconn, "x", 1, 0, (struct sockaddr *)&primary,
	             sizeof(primary) - 1) == -1 && errno == EINVAL);
	errno = 0;
	CHECK(sendto(unconn, "x", 1, 0, (struct sockaddr *)&zero,
	             sizeof(zero)) == -1 && errno == EINVAL);
	errno = 0;
	CHECK(sendto(unconn, NULL, 1, 0, (struct sockaddr *)&primary,
	             sizeof(primary)) == -1 && errno == EINVAL);
	errno = 0;
	CHECK(sendto(unconn, bad_ptr, 65508, 0, (struct sockaddr *)&primary,
	             sizeof(primary)) == -1 && errno == EMSGSIZE);

	/* Connected: send and null-destination sendto use the default peer;
	 * explicit sendto is a temporary per-datagram override. */
	int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
	CHECK(fd >= 0);
	check_udp_endpoint(fd);
	CHECK(connect(fd, (struct sockaddr *)&primary, sizeof(primary)) == 0);
	CHECK(fcntl(fd, F_GETFL) & O_NONBLOCK);
	CHECK(send(fd, "connected-send", 14, 0) == 14);
	CHECK(send(fd, "connected-flags", 15,
	           MSG_DONTWAIT | MSG_NOSIGNAL | MSG_TRUNC) == 15);
	CHECK(fcntl(fd, F_GETFL) & O_NONBLOCK);
	CHECK(sendto(fd, "null-peer", 9, 0, NULL, 0) == 9);
	CHECK(sendto(fd, "zero-len-addr", 13, 0,
	             (struct sockaddr *)&alt, 0) == 13);
	CHECK(sendto(fd, "explicit-override", 17, 0,
	             (struct sockaddr *)&alt, sizeof(alt)) == 17);
	CHECK(send(fd, "after-override", 14, 0) == 14);

	errno = 0;
	CHECK(send(fd, "bad-flag", 8, MSG_OOB) == -1 && errno == EOPNOTSUPP);
	errno = 0;
	CHECK(send(fd, bad_ptr, 65508, 0) == -1 && errno == EMSGSIZE);
	errno = 0;
	CHECK(sendto(fd, bad_ptr, 65508, 0, (struct sockaddr *)&alt,
	             sizeof(alt)) == -1 && errno == EMSGSIZE);
	errno = 0;
	CHECK(sendto(fd, "x", 1, 0, (struct sockaddr *)&zero,
	             sizeof(zero)) == -1 && errno == EINVAL);
	CHECK(send(fd, "still-primary", 13, 0) == 13);
	CHECK(fcntl(fd, F_GETFL) & O_NONBLOCK);

	/* Disconnected socket has no peer for send or null-destination sendto. */
	int disc = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(disc >= 0);
	CHECK(connect(disc, (struct sockaddr *)&primary, sizeof(primary)) == 0);
	struct { sa_family_t family; } unspec = {AF_UNSPEC};
	CHECK(connect(disc, (struct sockaddr *)&unspec, sizeof(unspec)) == 0);
	errno = 0;
	CHECK(send(disc, "x", 1, 0) == -1 && errno == EDESTADDRREQ);
	errno = 0;
	CHECK(sendto(disc, "x", 1, 0, NULL, 0) == -1 && errno == EDESTADDRREQ);
	CHECK(close(disc) == 0);

	/* Keep both sockets and the broker alive until the test has observed the
	 * datagrams at the local UDP servers; closing earlier could reset the
	 * socketpair while queued frames or unread echoes remain. */
	char byte;
	while (read(STDIN_FILENO, &byte, 1) < 0 && errno == EINTR)
		;
	CHECK(close(fd) == 0);
	CHECK(close(unconn) == 0);
}

static void udp_recv_ops(const char *host, const char *port) {
	struct sockaddr_in echo =
	    udp_addr(host, (unsigned short)strtoul(port, NULL, 10));
	char buf[128];
	char small[4];
	struct sockaddr_in src;
	socklen_t srclen;
	ssize_t n;

	int unconn = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(unconn >= 0);
	check_udp_endpoint(unconn);

	/* recvfrom reports the source address/port and copies the payload. */
	CHECK(sendto(unconn, "full-addr", 9, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 9);
	memset(&src, 0xAA, sizeof(src));
	srclen = sizeof(src);
	n = recvfrom(unconn, buf, sizeof(buf), 0, (struct sockaddr *)&src,
	             &srclen);
	CHECK(n == 9 && memcmp(buf, "full-addr", 9) == 0);
	CHECK(srclen == sizeof(struct sockaddr_in));
	CHECK(src.sin_family == AF_INET);
	CHECK(src.sin_port == echo.sin_port);
	CHECK(src.sin_addr.s_addr == echo.sin_addr.s_addr);

	/* NULL addr and NULL addrlen are accepted without reporting source. */
	CHECK(sendto(unconn, "null-both", 9, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 9);
	n = recvfrom(unconn, buf, sizeof(buf), 0, NULL, NULL);
	CHECK(n == 9 && memcmp(buf, "null-both", 9) == 0);

	/* NULL addr with non-NULL addrlen leaves *addrlen untouched. */
	CHECK(sendto(unconn, "null-addr", 9, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 9);
	srclen = 12345;
	n = recvfrom(unconn, buf, sizeof(buf), 0, NULL, &srclen);
	CHECK(n == 9 && memcmp(buf, "null-addr", 9) == 0);
	CHECK(srclen == 12345);

	/* Non-NULL addr with NULL addrlen fails EFAULT and keeps the datagram. */
	CHECK(sendto(unconn, "null-len", 8, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 8);
	errno = 0;
	n = recvfrom(unconn, buf, sizeof(buf), 0, (struct sockaddr *)&src, NULL);
	CHECK(n == -1 && errno == EFAULT);
	srclen = sizeof(src);
	n = recvfrom(unconn, buf, sizeof(buf), 0, (struct sockaddr *)&src,
	             &srclen);
	CHECK(n == 8 && memcmp(buf, "null-len", 8) == 0);

	/* A short buffer copies the prefix, discards the rest, and returns the
	 * copied length; MSG_TRUNC returns the full datagram length. */
	CHECK(sendto(unconn, "short-buffer", 12, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 12);
	memset(buf, 0xCC, sizeof(buf));
	n = recvfrom(unconn, buf, 5, 0, NULL, NULL);
	CHECK(n == 5 && memcmp(buf, "short", 5) == 0 && buf[5] == (char)0xCC);
	errno = 0;
	CHECK(recvfrom(unconn, buf, sizeof(buf), MSG_DONTWAIT, NULL, NULL) == -1);
	CHECK(errno == EAGAIN || errno == EWOULDBLOCK);

	CHECK(sendto(unconn, "abcdefghij", 10, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 10);
	memset(small, 0xCC, sizeof(small));
	n = recvfrom(unconn, small, sizeof(small), MSG_TRUNC, NULL, NULL);
	CHECK(n == 10 && memcmp(small, "abcd", 4) == 0);
	errno = 0;
	CHECK(recvfrom(unconn, buf, sizeof(buf), MSG_DONTWAIT, NULL, NULL) == -1);
	CHECK(errno == EAGAIN || errno == EWOULDBLOCK);

	/* An empty datagram returns 0 with a valid source, not EOF/EAGAIN. */
	CHECK(sendto(unconn, NULL, 0, 0, (struct sockaddr *)&echo, sizeof(echo)) ==
	      0);
	srclen = sizeof(src);
	memset(&src, 0, sizeof(src));
	n = recvfrom(unconn, buf, sizeof(buf), 0, (struct sockaddr *)&src,
	             &srclen);
	CHECK(n == 0);
	CHECK(srclen == sizeof(struct sockaddr_in));
	CHECK(src.sin_port == echo.sin_port);
	CHECK(src.sin_addr.s_addr == echo.sin_addr.s_addr);

	/* MSG_PEEK leaves the datagram queued; unsupported flags fail explicitly. */
	CHECK(sendto(unconn, "peekme", 6, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 6);
	n = recvfrom(unconn, buf, sizeof(buf), MSG_PEEK, NULL, NULL);
	CHECK(n == 6 && memcmp(buf, "peekme", 6) == 0);
	n = recvfrom(unconn, buf, sizeof(buf), 0, NULL, NULL);
	CHECK(n == 6 && memcmp(buf, "peekme", 6) == 0);
	errno = 0;
	CHECK(recvfrom(unconn, buf, sizeof(buf), MSG_OOB, NULL, NULL) == -1 &&
	      errno == EOPNOTSUPP);
	errno = 0;
	CHECK(recv(unconn, buf, sizeof(buf), MSG_DONTWAIT) == -1);
	CHECK(errno == EAGAIN || errno == EWOULDBLOCK);

	/* recv works on an unconnected socket and ignores the source. */
	CHECK(sendto(unconn, "unconn-recv", 11, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 11);
	n = recv(unconn, buf, sizeof(buf), 0);
	CHECK(n == 11 && memcmp(buf, "unconn-recv", 11) == 0);

	/* Connected socket: recv and recvfrom use the committed peer. */
	int conn = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(conn >= 0);
	check_udp_endpoint(conn);
	CHECK(connect(conn, (struct sockaddr *)&echo, sizeof(echo)) == 0);
	CHECK(send(conn, "connected-recv", 14, 0) == 14);
	n = recv(conn, buf, sizeof(buf), 0);
	CHECK(n == 14 && memcmp(buf, "connected-recv", 14) == 0);
	CHECK(send(conn, "connected-from", 14, 0) == 14);
	srclen = sizeof(src);
	n = recvfrom(conn, buf, sizeof(buf), 0, (struct sockaddr *)&src, &srclen);
	CHECK(n == 14 && memcmp(buf, "connected-from", 14) == 0);
	CHECK(srclen == sizeof(struct sockaddr_in));
	CHECK(src.sin_port == echo.sin_port);
	CHECK(src.sin_addr.s_addr == echo.sin_addr.s_addr);
	CHECK(send(conn, NULL, 0, 0) == 0);
	n = recv(conn, buf, sizeof(buf), 0);
	CHECK(n == 0);

	CHECK(close(conn) == 0);
	CHECK(close(unconn) == 0);
}

static void udp_rw_ops(const char *host, const char *port) {
	struct sockaddr_in echo =
	    udp_addr(host, (unsigned short)strtoul(port, NULL, 10));
	char buf[128];
	char small[4];
	ssize_t n;

	/* Connected socket: read/write/readv/writev use the default peer. */
	int conn = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(conn >= 0);
	check_udp_endpoint(conn);
	CHECK(connect(conn, (struct sockaddr *)&echo, sizeof(echo)) == 0);

	/* write and read on connected socket. */
	CHECK(write(conn, "conn-write", 10) == 10);
	memset(buf, 0, sizeof(buf));
	n = read(conn, buf, sizeof(buf));
	CHECK(n == 10 && memcmp(buf, "conn-write", 10) == 0);

	/* writev with multiple iovecs including empty elements. */
	struct iovec wv1[3] = {{"conn-", 5}, {NULL, 0}, {"writev", 6}};
	CHECK(writev(conn, wv1, 3) == 11);
	memset(buf, 0, sizeof(buf));
	n = read(conn, buf, sizeof(buf));
	CHECK(n == 11 && memcmp(buf, "conn-writev", 11) == 0);

	/* readv scatter into multiple iovecs. */
	CHECK(write(conn, "conn-readv", 10) == 10);
	memset(buf, 0, sizeof(buf));
	memset(small, 0, sizeof(small));
	struct iovec rv1[4] = {{buf, 3}, {NULL, 0}, {small, 4}, {buf + 3, 3}};
	n = readv(conn, rv1, 4);
	CHECK(n == 10);
	CHECK(memcmp(buf, "con", 3) == 0);
	CHECK(memcmp(small, "n-re", 4) == 0);
	CHECK(memcmp(buf + 3, "adv", 3) == 0);

	/* Empty writev returns 0 without sending a datagram. */
	struct iovec empty_wv[2] = {{NULL, 0}, {"", 0}};
	CHECK(writev(conn, empty_wv, 2) == 0);

	/* Set nonblocking and verify no datagram was sent by empty writev. */
	int flags = fcntl(conn, F_GETFL);
	CHECK(flags >= 0);
	CHECK(fcntl(conn, F_SETFL, flags | O_NONBLOCK) == 0);
	errno = 0;
	CHECK(readv(conn, rv1, 4) == -1 && (errno == EAGAIN || errno == EWOULDBLOCK));
	CHECK(fcntl(conn, F_SETFL, flags) == 0);

	/* Zero-length read returns 0 without consuming a queued datagram. */
	CHECK(write(conn, "zero-read", 9) == 9);
	CHECK(read(conn, buf, 0) == 0);
	n = read(conn, buf, sizeof(buf));
	CHECK(n == 9 && memcmp(buf, "zero-read", 9) == 0);

	/* Zero-length readv returns 0 without consuming a queued datagram. */
	CHECK(write(conn, "zero-read", 9) == 9);
	struct iovec zero_rv[2] = {{NULL, 0}, {buf, 0}};
	CHECK(readv(conn, zero_rv, 2) == 0);
	n = read(conn, buf, sizeof(buf));
	CHECK(n == 9 && memcmp(buf, "zero-read", 9) == 0);

	/* Unconnected socket: write/writev fail with EDESTADDRREQ. */
	int unconn = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(unconn >= 0);
	check_udp_endpoint(unconn);
	errno = 0;
	CHECK(write(unconn, "x", 1) == -1 && errno == EDESTADDRREQ);
	errno = 0;
	CHECK(writev(unconn, wv1, 3) == -1 && errno == EDESTADDRREQ);

	/* read/readv on unconnected: receive from the echo server. */
	CHECK(sendto(unconn, "unconn-read", 11, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 11);
	n = read(unconn, buf, sizeof(buf));
	CHECK(n == 11 && memcmp(buf, "unconn-read", 11) == 0);
	CHECK(sendto(unconn, "unconn-readv", 12, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 12);
	memset(buf, 0, sizeof(buf));
	memset(small, 0, sizeof(small));
	struct iovec urv[4] = {{buf, 4}, {NULL, 0}, {small, 4}, {buf + 4, 4}};
	n = readv(unconn, urv, 4);
	CHECK(n == 12 && memcmp(buf, "unco", 4) == 0 && memcmp(small, "nn-r", 4) == 0 && memcmp(buf + 4, "eadv", 4) == 0);

	/* read with short buffer discards the rest. */
	CHECK(sendto(unconn, "abcdefghij", 10, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 10);
	memset(buf, 0xCC, sizeof(buf));
	n = read(unconn, buf, 5);
	CHECK(n == 5 && memcmp(buf, "abcde", 5) == 0 && buf[5] == (char)0xCC);

	/* Set nonblocking and verify no more data (short read discarded rest). */
	int flags2 = fcntl(unconn, F_GETFL);
	CHECK(flags2 >= 0);
	CHECK(fcntl(unconn, F_SETFL, flags2 | O_NONBLOCK) == 0);
	errno = 0;
	CHECK(read(unconn, buf, sizeof(buf)) == -1 && (errno == EAGAIN || errno == EWOULDBLOCK));
	CHECK(fcntl(unconn, F_SETFL, flags2) == 0);

	/* Ordinary files and pipes go through real_read/real_write. */
	int pipefd[2];
	CHECK(pipe(pipefd) == 0);
	CHECK(write(pipefd[1], "pipe-test", 9) == 9);
	memset(buf, 0, sizeof(buf));
	n = read(pipefd[0], buf, sizeof(buf));
	CHECK(n == 9 && memcmp(buf, "pipe-test", 9) == 0);
	CHECK(close(pipefd[0]) == 0);
	CHECK(close(pipefd[1]) == 0);

	CHECK(close(conn) == 0);
	CHECK(close(unconn) == 0);
}

static void udp_files_rpc(void) {
	char buf[128];
	ssize_t n;

	/* Regular file: read should work through real_read. */
	int fd = open("/etc/passwd", O_RDONLY);
	CHECK(fd >= 0);
	n = read(fd, buf, sizeof(buf));
	CHECK(n > 0);
	CHECK(memcmp(buf, "root:", 5) == 0);
	CHECK(close(fd) == 0);

	/* Pipe: write/read should work through real_write/real_read. */
	int pipefd[2];
	CHECK(pipe(pipefd) == 0);
	CHECK(write(pipefd[1], "pipe-data", 9) == 9);
	memset(buf, 0, sizeof(buf));
	n = read(pipefd[0], buf, sizeof(buf));
	CHECK(n == 9 && memcmp(buf, "pipe-data", 9) == 0);
	CHECK(close(pipefd[0]) == 0);
	CHECK(close(pipefd[1]) == 0);

	/* Unix domain socket (stream): write/read should work through
	 * real_* functions. This simulates the internal RPC path. */
	int sv[2];
	CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
	CHECK(write(sv[0], "unix-rpc", 8) == 8);
	memset(buf, 0, sizeof(buf));
	n = read(sv[1], buf, sizeof(buf));
	CHECK(n == 8 && memcmp(buf, "unix-rpc", 8) == 0);
	CHECK(close(sv[0]) == 0);
	CHECK(close(sv[1]) == 0);

	/* Unix domain socket (datagram): sendto/recvfrom should work. */
	CHECK(socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) == 0);
	CHECK(sendto(sv[0], "unix-dgram", 10, 0, NULL, 0) == 10);
	memset(buf, 0, sizeof(buf));
	n = recvfrom(sv[1], buf, sizeof(buf), 0, NULL, NULL);
	CHECK(n == 10 && memcmp(buf, "unix-dgram", 10) == 0);
	CHECK(close(sv[0]) == 0);
	CHECK(close(sv[1]) == 0);

	/* Verify covered UDP sockets still work after file/pipe/RPC operations. */
	int udp = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(udp >= 0);
	/* The fd is covered and not treated as a regular file/pipe; identity
	 * options report the logical IPv4 UDP socket (Stage 2.8/12.2). */
	check_udp_endpoint(udp);
	CHECK(close(udp) == 0);
}

static void udp_msg_ops(const char *host, const char *port) {
	struct sockaddr_in echo =
	    udp_addr(host, (unsigned short)strtoul(port, NULL, 10));
	const char *alt_spec = getenv("PXY_TEST_UDP_ALT");
	CHECK(alt_spec != NULL);
	struct sockaddr_in alt = udp_hostport(alt_spec);
	char buf[128];
	char ctrl[16];
	struct sockaddr_in src;
	ssize_t n;

	int unconn = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(unconn >= 0);
	check_udp_endpoint(unconn);

	/* No-peer sendmsg without msg_name fails EDESTADDRREQ; a non-NULL
	 * msg_name with zero length also means no destination. */
	struct iovec one = {"x", 1};
	struct msghdr m = {0};
	m.msg_iov = &one;
	m.msg_iovlen = 1;
	errno = 0;
	CHECK(sendmsg(unconn, &m, 0) == -1 && errno == EDESTADDRREQ);
	m.msg_name = &echo;
	m.msg_namelen = 0;
	errno = 0;
	CHECK(sendmsg(unconn, &m, 0) == -1 && errno == EDESTADDRREQ);

	/* msg_name length and iov validation happen before sending. */
	m.msg_namelen = sizeof(echo) - 1;
	errno = 0;
	CHECK(sendmsg(unconn, &m, 0) == -1 && errno == EINVAL);
	m.msg_namelen = sizeof(echo);
	m.msg_iov = NULL;
	m.msg_iovlen = 1;
	errno = 0;
	CHECK(sendmsg(unconn, &m, 0) == -1 && errno == EFAULT);
	m.msg_iov = &one;
	m.msg_iovlen = (size_t)IOV_MAX + 1;
	errno = 0;
	CHECK(sendmsg(unconn, &m, 0) == -1 && errno == EMSGSIZE);
	m.msg_iovlen = 1;
	struct iovec oversized = {(void *)(uintptr_t)1, 65508};
	m.msg_iov = &oversized;
	errno = 0;
	CHECK(sendmsg(unconn, &m, 0) == -1 && errno == EMSGSIZE);
	m.msg_iov = &one;

	/* Non-empty control is rejected explicitly; empty control and
	 * unsupported flags follow the Stage 2.8 matrix. */
	memset(ctrl, 0, sizeof(ctrl));
	m.msg_control = ctrl;
	m.msg_controllen = sizeof(ctrl);
	errno = 0;
	CHECK(sendmsg(unconn, &m, 0) == -1 && errno == EOPNOTSUPP);
	m.msg_controllen = 0;
	errno = 0;
	CHECK(sendmsg(unconn, &m, MSG_OOB) == -1 && errno == EOPNOTSUPP);
	m.msg_control = NULL;
	errno = 0;
	CHECK(recvmsg(unconn, &m, MSG_OOB) == -1 && errno == EOPNOTSUPP);

	/* Gather multiple iovecs with empty elements; scatter the echoed reply
	 * across multiple iovecs and report the source. */
	struct iovec gio[4] = {
	    {"gather", 6}, {NULL, 0}, {"-msg", 4}, {"", 0},
	};
	memset(&m, 0, sizeof(m));
	m.msg_name = &echo;
	m.msg_namelen = sizeof(echo);
	m.msg_iov = gio;
	m.msg_iovlen = 4;
	CHECK(sendmsg(unconn, &m, 0) == 10);

	char r1[4] = {0}, r2[8] = {0};
	struct iovec rio[4] = {
	    {r1, 3}, {NULL, 0}, {buf, 0}, {r2, 7},
	};
	memset(&src, 0, sizeof(src));
	memset(ctrl, 0x5A, sizeof(ctrl));
	struct msghdr rm = {0};
	rm.msg_name = &src;
	rm.msg_namelen = sizeof(src);
	rm.msg_iov = rio;
	rm.msg_iovlen = 4;
	rm.msg_control = ctrl;
	rm.msg_controllen = sizeof(ctrl);
	rm.msg_flags = 0x1234;
	n = recvmsg(unconn, &rm, 0);
	CHECK(n == 10);
	CHECK(memcmp(r1, "gat", 3) == 0);
	CHECK(memcmp(r2, "her-msg", 7) == 0);
	CHECK(rm.msg_namelen == sizeof(struct sockaddr_in));
	CHECK(src.sin_family == AF_INET);
	CHECK(src.sin_port == echo.sin_port);
	CHECK(src.sin_addr.s_addr == echo.sin_addr.s_addr);
	CHECK(rm.msg_flags == 0);
	CHECK(rm.msg_controllen == 0);

	/* Short scatter buffer returns the copied prefix and sets MSG_TRUNC;
	 * input MSG_TRUNC returns the full datagram length. */
	struct iovec short_iov = {"abcdefghij", 10};
	memset(&m, 0, sizeof(m));
	m.msg_name = &echo;
	m.msg_namelen = sizeof(echo);
	m.msg_iov = &short_iov;
	m.msg_iovlen = 1;
	CHECK(sendmsg(unconn, &m, 0) == 10);
	char s1[2] = {0}, s2[2] = {0};
	struct iovec sio[4] = {
	    {s1, 2}, {NULL, 0}, {s2, 2}, {buf, 0},
	};
	memset(&rm, 0, sizeof(rm));
	rm.msg_name = &src;
	rm.msg_namelen = sizeof(src);
	rm.msg_iov = sio;
	rm.msg_iovlen = 4;
	rm.msg_flags = 0x1234;
	n = recvmsg(unconn, &rm, 0);
	CHECK(n == 4);
	CHECK(memcmp(s1, "ab", 2) == 0 && memcmp(s2, "cd", 2) == 0);
	CHECK(rm.msg_flags == MSG_TRUNC);
	CHECK(rm.msg_namelen == sizeof(struct sockaddr_in));
	char drain[4];
	struct iovec diov = {drain, sizeof(drain)};
	struct msghdr dm = {0};
	dm.msg_iov = &diov;
	dm.msg_iovlen = 1;
	errno = 0;
	CHECK(recvmsg(unconn, &dm, MSG_DONTWAIT) == -1);
	CHECK(errno == EAGAIN || errno == EWOULDBLOCK);

	memset(&m, 0, sizeof(m));
	m.msg_name = &echo;
	m.msg_namelen = sizeof(echo);
	m.msg_iov = &short_iov;
	m.msg_iovlen = 1;
	CHECK(sendmsg(unconn, &m, 0) == 10);
	memset(&rm, 0, sizeof(rm));
	rm.msg_name = &src;
	rm.msg_namelen = sizeof(src);
	rm.msg_iov = sio;
	rm.msg_iovlen = 4;
	n = recvmsg(unconn, &rm, MSG_TRUNC);
	CHECK(n == 10);
	CHECK(memcmp(s1, "ab", 2) == 0 && memcmp(s2, "cd", 2) == 0);
	CHECK(rm.msg_flags == MSG_TRUNC);

	/* Empty datagrams via all-empty iovecs and via zero iovecs. */
	struct iovec eio[2] = {{NULL, 0}, {"", 0}};
	memset(&m, 0, sizeof(m));
	m.msg_name = &echo;
	m.msg_namelen = sizeof(echo);
	m.msg_iov = eio;
	m.msg_iovlen = 2;
	CHECK(sendmsg(unconn, &m, 0) == 0);
	struct iovec rio1 = {buf, sizeof(buf)};
	memset(buf, 0xCC, sizeof(buf));
	memset(&rm, 0, sizeof(rm));
	rm.msg_name = &src;
	rm.msg_namelen = sizeof(src);
	rm.msg_iov = &rio1;
	rm.msg_iovlen = 1;
	rm.msg_flags = 0x1234;
	n = recvmsg(unconn, &rm, 0);
	CHECK(n == 0);
	CHECK(buf[0] == (char)0xCC);
	CHECK(rm.msg_namelen == sizeof(struct sockaddr_in));
	CHECK(src.sin_port == echo.sin_port);
	CHECK(rm.msg_flags == 0);

	memset(&m, 0, sizeof(m));
	m.msg_name = &echo;
	m.msg_namelen = sizeof(echo);
	CHECK(sendmsg(unconn, &m, 0) == 0);
	memset(&rm, 0, sizeof(rm));
	rm.msg_name = &src;
	rm.msg_namelen = sizeof(src);
	rm.msg_flags = 0x1234;
	n = recvmsg(unconn, &rm, 0);
	CHECK(n == 0);
	CHECK(rm.msg_namelen == sizeof(struct sockaddr_in));
	CHECK(rm.msg_flags == 0);

	/* MSG_PEEK via recvmsg returns the datagram and its source without
	 * consuming it; the next receive returns the same data (11.7). */
	struct iovec peek_iov = {"peek-msg", 8};
	memset(&m, 0, sizeof(m));
	m.msg_name = &echo;
	m.msg_namelen = sizeof(echo);
	m.msg_iov = &peek_iov;
	m.msg_iovlen = 1;
	CHECK(sendmsg(unconn, &m, 0) == 8);
	memset(buf, 0, sizeof(buf));
	memset(&rm, 0, sizeof(rm));
	rm.msg_name = &src;
	rm.msg_namelen = sizeof(src);
	rm.msg_iov = &rio1;
	rm.msg_iovlen = 1;
	rm.msg_flags = 0x1234;
	n = recvmsg(unconn, &rm, MSG_PEEK);
	CHECK(n == 8 && memcmp(buf, "peek-msg", 8) == 0);
	CHECK(rm.msg_flags == 0);
	CHECK(rm.msg_namelen == sizeof(struct sockaddr_in));
	CHECK(src.sin_port == echo.sin_port);
	memset(buf, 0, sizeof(buf));
	memset(&rm, 0, sizeof(rm));
	rm.msg_name = &src;
	rm.msg_namelen = sizeof(src);
	rm.msg_iov = &rio1;
	rm.msg_iovlen = 1;
	n = recvmsg(unconn, &rm, 0);
	CHECK(n == 8 && memcmp(buf, "peek-msg", 8) == 0);
	CHECK(src.sin_port == echo.sin_port);

	/* msg_name NULL leaves msg_namelen untouched; a short name buffer
	 * copies only its capacity and still reports sizeof(struct sockaddr_in). */
	struct iovec noname_iov = {"noname", 6};
	memset(&m, 0, sizeof(m));
	m.msg_name = &echo;
	m.msg_namelen = sizeof(echo);
	m.msg_iov = &noname_iov;
	m.msg_iovlen = 1;
	CHECK(sendmsg(unconn, &m, 0) == 6);
	memset(buf, 0, sizeof(buf));
	memset(&rm, 0, sizeof(rm));
	rm.msg_name = NULL;
	rm.msg_namelen = 12345;
	rm.msg_iov = &rio1;
	rm.msg_iovlen = 1;
	rm.msg_flags = 0x1234;
	n = recvmsg(unconn, &rm, 0);
	CHECK(n == 6 && memcmp(buf, "noname", 6) == 0);
	CHECK(rm.msg_namelen == 12345);
	CHECK(rm.msg_flags == 0);

	struct iovec shortname_iov = {"shortname", 9};
	memset(&m, 0, sizeof(m));
	m.msg_name = &echo;
	m.msg_namelen = sizeof(echo);
	m.msg_iov = &shortname_iov;
	m.msg_iovlen = 1;
	CHECK(sendmsg(unconn, &m, 0) == 9);
	memset(&src, 0xAA, sizeof(src));
	memset(buf, 0, sizeof(buf));
	memset(&rm, 0, sizeof(rm));
	rm.msg_name = &src;
	rm.msg_namelen = 8;
	rm.msg_iov = &rio1;
	rm.msg_iovlen = 1;
	n = recvmsg(unconn, &rm, 0);
	CHECK(n == 9 && memcmp(buf, "shortname", 9) == 0);
	CHECK(rm.msg_namelen == sizeof(struct sockaddr_in));
	CHECK(src.sin_family == AF_INET);
	CHECK(src.sin_port == echo.sin_port);
	CHECK(src.sin_addr.s_addr == echo.sin_addr.s_addr);
	CHECK(((unsigned char *)&src)[8] == 0xAA);
	CHECK(((unsigned char *)&src)[15] == 0xAA);

	/* Connected sendmsg without msg_name uses the committed peer; an
	 * explicit msg_name is a temporary override (2.7) and leaves the
	 * default peer/filter intact. */
	int conn = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(conn >= 0);
	check_udp_endpoint(conn);
	CHECK(connect(conn, (struct sockaddr *)&echo, sizeof(echo)) == 0);
	struct iovec conn_iov[2] = {{"conn-default", 12}, {NULL, 0}};
	memset(&m, 0, sizeof(m));
	m.msg_iov = conn_iov;
	m.msg_iovlen = 2;
	CHECK(sendmsg(conn, &m, 0) == 12);
	memset(buf, 0, sizeof(buf));
	memset(&rm, 0, sizeof(rm));
	rm.msg_iov = &rio1;
	rm.msg_iovlen = 1;
	n = recvmsg(conn, &rm, 0);
	CHECK(n == 12 && memcmp(buf, "conn-default", 12) == 0);

	struct iovec alt_iov = {"sendmsg-override", 16};
	memset(&m, 0, sizeof(m));
	m.msg_name = &alt;
	m.msg_namelen = sizeof(alt);
	m.msg_iov = &alt_iov;
	m.msg_iovlen = 1;
	CHECK(sendmsg(conn, &m, 0) == 16);

	struct iovec still_iov = {"still-primary", 13};
	memset(&m, 0, sizeof(m));
	m.msg_iov = &still_iov;
	m.msg_iovlen = 1;
	CHECK(sendmsg(conn, &m, 0) == 13);
	memset(buf, 0, sizeof(buf));
	memset(&rm, 0, sizeof(rm));
	rm.msg_iov = &rio1;
	rm.msg_iovlen = 1;
	n = recvmsg(conn, &rm, 0);
	CHECK(n == 13 && memcmp(buf, "still-primary", 13) == 0);

	CHECK(close(conn) == 0);
	CHECK(close(unconn) == 0);
}

/* ---- Stage 11.7: MSG_PEEK, MSG_TRUNC, MSG_DONTWAIT, zero-length datagrams
 * and short receive buffers, each in its own mode over the localnet direct
 * UDP echo route. ---- */

static long udp_elapsed_ms(const struct timespec *start) {
	struct timespec now;
	CHECK(clock_gettime(CLOCK_MONOTONIC, &now) == 0);
	return (now.tv_sec - start->tv_sec) * 1000L +
	       (now.tv_nsec - start->tv_nsec) / 1000000L;
}

struct udp_delayed_send {
	int fd;
	struct sockaddr_in dest;
	const char *payload;
	size_t len;
	long delay_ms;
};

/* Sends one datagram after a delay so a blocking receive can be shown to
 * wait for it rather than return early. */
static void *udp_delayed_sender(void *arg) {
	struct udp_delayed_send *job = arg;
	struct timespec ts = {job->delay_ms / 1000,
	                      (job->delay_ms % 1000) * 1000000L};
	while (nanosleep(&ts, &ts) != 0 && errno == EINTR)
		;
	CHECK(sendto(job->fd, job->payload, job->len, 0,
	             (struct sockaddr *)&job->dest, sizeof(job->dest)) ==
	      (ssize_t)job->len);
	return NULL;
}

#define UDP_EAGAIN (errno == EAGAIN || errno == EWOULDBLOCK)

/* Stage 12.8 with the real broker: a covered socket is closed, a regular
 * file takes the fd number and must behave like a file (no emulated socket
 * identity, no UDP frames), and a fresh covered socket at the same number
 * starts with empty logical state and exchanges datagrams with a local UDP
 * echo through the broker again. */
static void udp_reuse2(const char *host, const char *port) {
	struct sockaddr_in echo =
	    udp_addr(host, (unsigned short)strtoul(port, NULL, 10));
	int baseline = count_fds();
	char path[64];
	char buf[64];
	struct stat st;
	int value = 0;
	socklen_t size = sizeof(value);
	int number, scratch, fresh;
	ssize_t n;

	snprintf(path, sizeof(path), "/tmp/pxy-udp-reuse2-%ld-XXXXXX",
	         (long)getpid());
	scratch = mkstemp(path);
	CHECK(scratch >= 0);
	CHECK(unlink(path) == 0);

	/* A covered socket with distinctive shadow state exchanges a datagram
	 * through the real broker (direct route to the local echo). */
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd >= 0);
	check_udp_endpoint(fd);
	number = fd;
	int on = 1;
	CHECK(setsockopt(number, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) == 0);
	CHECK(sendto(number, "reuse-before", 12, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 12);
	udp_wait_readable(number);
	CHECK(recv(number, buf, sizeof(buf), 0) == 12 &&
	      memcmp(buf, "reuse-before", 12) == 0);
	CHECK(close(number) == 0);

	/* A regular file takes the number: plain file semantics, no emulated
	 * identity and no UDP path. */
	CHECK(dup2(scratch, number) == number);
	CHECK(close(scratch) == 0);
	CHECK(fstat(number, &st) == 0 && S_ISREG(st.st_mode));
	errno = 0;
	CHECK(getsockopt(number, SOL_SOCKET, SO_TYPE, &value, &size) == -1);
	CHECK(errno == ENOTSOCK);
	errno = 0;
	CHECK(send(number, "x", 1, 0) == -1 && errno == ENOTSOCK);
	errno = 0;
	CHECK(sendto(number, "x", 1, 0, (struct sockaddr *)&echo, sizeof(echo)) ==
	      -1);
	CHECK(errno == ENOTSOCK);
	CHECK(write(number, "held", 4) == 4);
	n = pread(number, buf, sizeof(buf), 0);
	CHECK(n == 4 && memcmp(buf, "held", 4) == 0);
	CHECK(close(number) == 0);

	/* A fresh covered socket at the reused number works through the real
	 * broker with completely empty state: no peer and none of the closed
	 * socket's shadow options. */
	fresh = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fresh >= 0);
	CHECK(dup2(fresh, number) == number);
	CHECK(close(fresh) == 0);
	check_udp_endpoint(number);
	size = sizeof(value);
	CHECK(getsockopt(number, SOL_SOCKET, SO_REUSEADDR, &value, &size) == 0);
	CHECK(size == sizeof(value) && value == 0);
	CHECK(sendto(number, "reuse-after", 11, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 11);
	udp_wait_readable(number);
	CHECK(recv(number, buf, sizeof(buf), 0) == 11 &&
	      memcmp(buf, "reuse-after", 11) == 0);
	CHECK(close(number) == 0);

	CHECK(count_fds() == baseline);
}

/* MSG_DONTWAIT (11.7): per-call nonblocking receive and send that works with
 * and without O_NONBLOCK, never changes the descriptor flags, and leaves a
 * queued datagram untouched. Without the flag a blocking socket waits. */
static void udp_dontwait_ops(const char *host, const char *port) {
	struct sockaddr_in echo =
	    udp_addr(host, (unsigned short)strtoul(port, NULL, 10));
	char buf[64];
	struct sockaddr_in src;
	struct iovec iov = {buf, sizeof(buf)};
	struct msghdr m = {0};
	struct timespec start;
	ssize_t n;

	/* Fresh blocking socket: every receive API fails with EAGAIN/EWOULDBLOCK
	 * on the empty queue instead of blocking, the msghdr stays untouched and
	 * O_NONBLOCK stays clear. */
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd >= 0);
	check_udp_endpoint(fd);
	check_flags(fd, 0, 0);
	errno = 0;
	CHECK(recv(fd, buf, sizeof(buf), MSG_DONTWAIT) == -1);
	CHECK(UDP_EAGAIN);
	errno = 0;
	CHECK(recvfrom(fd, buf, sizeof(buf), MSG_DONTWAIT, NULL, NULL) == -1);
	CHECK(UDP_EAGAIN);
	m.msg_name = &src;
	m.msg_namelen = 12345;
	m.msg_iov = &iov;
	m.msg_iovlen = 1;
	m.msg_flags = 0x1234;
	errno = 0;
	CHECK(recvmsg(fd, &m, MSG_DONTWAIT) == -1);
	CHECK(UDP_EAGAIN);
	CHECK(m.msg_namelen == 12345 && m.msg_flags == 0x1234);
	check_flags(fd, 0, 0);

	/* Without the flag the same blocking socket waits for the datagram that
	 * a helper thread sends 300 ms later. */
	pthread_t thread;
	struct udp_delayed_send job = {fd, echo, "delayed", 7, 300};
	CHECK(pthread_create(&thread, NULL, udp_delayed_sender, &job) == 0);
	CHECK(clock_gettime(CLOCK_MONOTONIC, &start) == 0);
	n = recv(fd, buf, sizeof(buf), 0);
	CHECK(n == 7 && memcmp(buf, "delayed", 7) == 0);
	CHECK(udp_elapsed_ms(&start) >= 200);
	CHECK(pthread_join(thread, NULL) == 0);

	/* With a datagram queued, MSG_DONTWAIT returns it immediately. */
	CHECK(sendto(fd, "queued", 6, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 6);
	udp_wait_readable(fd);
	n = recv(fd, buf, sizeof(buf), MSG_DONTWAIT);
	CHECK(n == 6 && memcmp(buf, "queued", 6) == 0);
	check_flags(fd, 0, 0);

	/* Nonblocking socket: plain calls fail with EAGAIN/EWOULDBLOCK without
	 * MSG_DONTWAIT, for recv/recvmsg and read/readv alike. */
	int nb = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
	CHECK(nb >= 0);
	check_udp_endpoint(nb);
	check_flags(nb, 1, 0);
	errno = 0;
	CHECK(recv(nb, buf, sizeof(buf), 0) == -1);
	CHECK(UDP_EAGAIN);
	errno = 0;
	CHECK(recvmsg(nb, &m, 0) == -1);
	CHECK(UDP_EAGAIN);
	errno = 0;
	CHECK(read(nb, buf, sizeof(buf)) == -1);
	CHECK(UDP_EAGAIN);
	struct iovec riov[2] = {{buf, 8}, {buf + 8, sizeof(buf) - 8}};
	errno = 0;
	CHECK(readv(nb, riov, 2) == -1);
	CHECK(UDP_EAGAIN);
	check_flags(nb, 1, 0);

	/* Queued datagrams are delivered at once on the nonblocking socket,
	 * with and without the flag. */
	CHECK(sendto(nb, "nonblock", 8, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 8);
	udp_wait_readable(nb);
	n = recv(nb, buf, sizeof(buf), 0);
	CHECK(n == 8 && memcmp(buf, "nonblock", 8) == 0);
	CHECK(sendto(nb, "readv-nonblock", 14, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 14);
	udp_wait_readable(nb);
	n = readv(nb, riov, 2);
	CHECK(n == 14 && memcmp(buf, "readv-nonblock", 14) == 0);
	errno = 0;
	CHECK(recv(nb, buf, sizeof(buf), MSG_DONTWAIT) == -1);
	CHECK(UDP_EAGAIN);

	/* Clearing O_NONBLOCK makes the plain call block again while
	 * MSG_DONTWAIT stays nonblocking on the same descriptor. */
	int flags = fcntl(nb, F_GETFL);
	CHECK(flags >= 0);
	CHECK(fcntl(nb, F_SETFL, flags & ~O_NONBLOCK) == 0);
	errno = 0;
	CHECK(recv(nb, buf, sizeof(buf), MSG_DONTWAIT) == -1);
	CHECK(UDP_EAGAIN);
	CHECK(sendto(nb, "toggle", 6, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 6);
	n = recv(nb, buf, sizeof(buf), 0);
	CHECK(n == 6 && memcmp(buf, "toggle", 6) == 0);
	check_flags(nb, 0, 0);

	/* Send side: MSG_DONTWAIT is accepted on blocking and nonblocking
	 * sockets, returns the payload length and does not alter the flags. */
	CHECK(sendto(fd, "send-blocking", 13, MSG_DONTWAIT,
	             (struct sockaddr *)&echo, sizeof(echo)) == 13);
	n = recv(fd, buf, sizeof(buf), 0);
	CHECK(n == 13 && memcmp(buf, "send-blocking", 13) == 0);
	check_flags(fd, 0, 0);
	CHECK(sendto(nb, "send-nonblock", 13, MSG_DONTWAIT,
	             (struct sockaddr *)&echo, sizeof(echo)) == 13);
	udp_wait_readable(nb);
	n = recv(nb, buf, sizeof(buf), MSG_DONTWAIT);
	CHECK(n == 13 && memcmp(buf, "send-nonblock", 13) == 0);
	check_flags(nb, 0, 0);

	CHECK(close(nb) == 0);
	CHECK(close(fd) == 0);
}

/* Stage 13.1 with the real broker: O_NONBLOCK raised after activation with
 * fcntl(F_SETFL) (12.4) on a socket created blocking reaches the endpoint.
 * Before any datagram every receive form returns EAGAIN immediately, with
 * and without MSG_DONTWAIT; a nonblocking datagram exchange with the echo
 * works; clearing O_NONBLOCK restores blocking behavior. */
static void udp_nonblock_ops(const char *host, const char *port) {
	struct sockaddr_in echo =
	    udp_addr(host, (unsigned short)strtoul(port, NULL, 10));
	char buf[64];
	struct timespec start;
	int flags;
	ssize_t n;

	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd >= 0);
	check_udp_endpoint(fd);
	check_flags(fd, 0, 0);

	/* MSG_DONTWAIT on the blocking socket: immediate EAGAIN, not a wait. */
	CHECK(clock_gettime(CLOCK_MONOTONIC, &start) == 0);
	errno = 0;
	CHECK(recv(fd, buf, sizeof(buf), MSG_DONTWAIT) == -1);
	CHECK(UDP_EAGAIN);
	CHECK(udp_elapsed_ms(&start) < 100);

	/* Raise O_NONBLOCK after activation through the fcntl hook. */
	flags = fcntl(fd, F_GETFL);
	CHECK(flags >= 0);
	CHECK(fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0);
	check_flags(fd, 1, 0);

	/* Empty queue: plain and MSG_DONTWAIT receives are identical EAGAIN. */
	errno = 0;
	CHECK(recv(fd, buf, sizeof(buf), 0) == -1);
	CHECK(UDP_EAGAIN);
	CHECK(clock_gettime(CLOCK_MONOTONIC, &start) == 0);
	errno = 0;
	CHECK(recv(fd, buf, sizeof(buf), MSG_DONTWAIT) == -1);
	CHECK(UDP_EAGAIN);
	CHECK(udp_elapsed_ms(&start) < 100);
	check_flags(fd, 1, 0);

	/* A nonblocking datagram exchange with the echo still works. */
	CHECK(sendto(fd, "nb-fsetfl", 9, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 9);
	udp_wait_readable(fd);
	n = recv(fd, buf, sizeof(buf), 0);
	CHECK(n == 9 && memcmp(buf, "nb-fsetfl", 9) == 0);
	errno = 0;
	CHECK(recv(fd, buf, sizeof(buf), MSG_DONTWAIT) == -1);
	CHECK(UDP_EAGAIN);

	/* Clearing O_NONBLOCK through the hook restores blocking behavior and
	 * the exchange still works. */
	flags = fcntl(fd, F_GETFL);
	CHECK(flags >= 0);
	CHECK(fcntl(fd, F_SETFL, flags & ~O_NONBLOCK) == 0);
	check_flags(fd, 0, 0);
	CHECK(sendto(fd, "nb-restored", 11, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 11);
	n = recv(fd, buf, sizeof(buf), 0);
	CHECK(n == 11 && memcmp(buf, "nb-restored", 11) == 0);

	CHECK(close(fd) == 0);
}

/* Stage 13.5 with the real broker: sendmmsg and recvmmsg are intercepted on
 * covered sockets and fail explicitly with ENOSYS, so no raw frame can reach
 * the broker or a batch a datagram straight to the destination; afterwards a
 * plain sendto on the same socket still works and is echoed, proving the
 * rejection did not disturb the association, while a native AF_UNIX datagram
 * socketpair keeps kernel batching. */
static void udp_mmsg_ops(const char *host, const char *port) {
	struct sockaddr_in echo =
	    udp_addr(host, (unsigned short)strtoul(port, NULL, 10));
	struct mmsghdr out[2], in[2];
	struct iovec siov[2] = {{"batch", 5}, {"", 0}};
	struct iovec niov[2] = {{NULL, 0}, {"native", 6}};
	char buf[2][64];
	int pair[2];

	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd >= 0);
	check_udp_endpoint(fd);

	memset(out, 0, sizeof(out));
	out[0].msg_hdr.msg_name = &echo;
	out[0].msg_hdr.msg_namelen = sizeof(echo);
	out[0].msg_hdr.msg_iov = &siov[0];
	out[0].msg_hdr.msg_iovlen = 1;
	out[1].msg_hdr.msg_name = &echo;
	out[1].msg_hdr.msg_namelen = sizeof(echo);
	out[1].msg_hdr.msg_iov = &siov[1];
	out[1].msg_hdr.msg_iovlen = 1;
	errno = 0;
	CHECK(sendmmsg(fd, out, 2, 0) == -1 && errno == ENOSYS);
	memset(in, 0, sizeof(in));
	errno = 0;
	CHECK(recvmmsg(fd, in, 2, MSG_DONTWAIT, NULL) == -1 && errno == ENOSYS);

	/* The association survived the rejected calls untouched. */
	CHECK(sendto(fd, "mmsg-echo", 9, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 9);
	memset(buf, 0, sizeof(buf));
	CHECK(recv(fd, buf, sizeof(buf), 0) == 9);
	CHECK(memcmp(buf, "mmsg-echo", 9) == 0);
	CHECK(close(fd) == 0);

	/* Non-covered descriptors keep the native libc batching path. */
	CHECK(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, pair) == 0);
	memset(out, 0, sizeof(out));
	out[0].msg_hdr.msg_iov = &niov[0];
	out[0].msg_hdr.msg_iovlen = 1;
	out[1].msg_hdr.msg_iov = &niov[1];
	out[1].msg_hdr.msg_iovlen = 1;
	CHECK(sendmmsg(pair[0], out, 2, 0) == 2);
	CHECK(out[0].msg_len == 0 && out[1].msg_len == 6);
	memset(in, 0, sizeof(in));
	struct iovec riov[2] = {{buf[0], sizeof(buf[0])},
	                        {buf[1], sizeof(buf[1])}};
	in[0].msg_hdr.msg_iov = &riov[0];
	in[0].msg_hdr.msg_iovlen = 1;
	in[1].msg_hdr.msg_iov = &riov[1];
	in[1].msg_hdr.msg_iovlen = 1;
	CHECK(recvmmsg(pair[1], in, 2, MSG_DONTWAIT, NULL) == 2);
	CHECK(in[0].msg_len == 0 && in[1].msg_len == 6);
	CHECK(memcmp(buf[1], "native", 6) == 0);
	CHECK(close(pair[0]) == 0 && close(pair[1]) == 0);
}

/* Stage 16.7: the Stage 13.5/13.6 API-matrix limitations pinned on a live
 * association, run through the UDP ASSOCIATE relay by the Go test. The
 * outside-the-matrix calls are rejected with the exact pinned errnos on the
 * associated socket — sendmmsg and recvmmsg with ENOSYS, shutdown with
 * EOPNOTSUPP for every how value, splice and sendfile/sendfile64 with ENOSYS
 * whichever descriptor argument is covered — and an echo round before, between
 * and after the rejected groups proves each rejection left the association
 * working: nothing reached the broker and no EOF or raw byte was injected. */
static void udp_limit_ops(const char *host, const char *port) {
	struct sockaddr_in echo =
	    udp_addr(host, (unsigned short)strtoul(port, NULL, 10));
	struct mmsghdr out[1], in[1];
	struct iovec iov = {"batch", 5};
	char buf[64];
	int pair[2];

	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd >= 0);
	check_udp_endpoint(fd);

	/* The association works before any rejected call. */
	CHECK(sendto(fd, "limit-before", 12, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 12);
	CHECK(recv(fd, buf, sizeof(buf), 0) == 12);
	CHECK(memcmp(buf, "limit-before", 12) == 0);

	/* Batched datagram I/O: unconditional ENOSYS on the covered fd. */
	memset(out, 0, sizeof(out));
	out[0].msg_hdr.msg_name = &echo;
	out[0].msg_hdr.msg_namelen = sizeof(echo);
	out[0].msg_hdr.msg_iov = &iov;
	out[0].msg_hdr.msg_iovlen = 1;
	errno = 0;
	CHECK(sendmmsg(fd, out, 1, 0) == -1 && errno == ENOSYS);
	memset(in, 0, sizeof(in));
	errno = 0;
	CHECK(recvmmsg(fd, in, 1, MSG_DONTWAIT, NULL) == -1 && errno == ENOSYS);

	/* The association survived the rejected batching calls. */
	CHECK(sendto(fd, "limit-mmsg", 10, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 10);
	CHECK(recv(fd, buf, sizeof(buf), 0) == 10);
	CHECK(memcmp(buf, "limit-mmsg", 10) == 0);

	/* shutdown is never forwarded: every how value fails EOPNOTSUPP instead
	 * of delivering an EOF that would tear the association down. */
	errno = 0;
	CHECK(shutdown(fd, SHUT_RD) == -1 && errno == EOPNOTSUPP);
	errno = 0;
	CHECK(shutdown(fd, SHUT_WR) == -1 && errno == EOPNOTSUPP);
	errno = 0;
	CHECK(shutdown(fd, SHUT_RDWR) == -1 && errno == EOPNOTSUPP);

	/* The association is intact: the echo still replies. */
	CHECK(sendto(fd, "limit-shutdown", 14, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 14);
	CHECK(recv(fd, buf, sizeof(buf), 0) == 14);
	CHECK(memcmp(buf, "limit-shutdown", 14) == 0);

	/* splice and sendfile: ENOSYS whichever descriptor argument is covered,
	 * so no raw unframed bytes can enter or leave the endpoint. */
	CHECK(pipe(pair) == 0);
	CHECK(write(pair[1], "RAWPIPE", 7) == 7);
	errno = 0;
	CHECK(splice(pair[0], NULL, fd, NULL, 7, 0) == -1 && errno == ENOSYS);
	errno = 0;
	CHECK(splice(fd, NULL, pair[1], NULL, 64, 0) == -1 && errno == ENOSYS);
	char path[] = "/tmp/pxy-udp-limit-XXXXXX";
	int sfd = mkstemp(path);
	CHECK(sfd >= 0);
	CHECK(unlink(path) == 0);
	CHECK(write(sfd, "FILEDATA", 8) == 8);
	errno = 0;
	CHECK(sendfile(fd, sfd, NULL, 8) == -1 && errno == ENOSYS);
	CHECK(lseek(sfd, 0, SEEK_SET) == 0);
	off64_t off = 0;
	errno = 0;
	CHECK(sendfile64(fd, sfd, &off, 8) == -1 && errno == ENOSYS);
	CHECK(lseek(sfd, 0, SEEK_SET) == 0);
	errno = 0;
	CHECK(sendfile(sfd, fd, NULL, 8) == -1 && errno == ENOSYS);
	CHECK(close(sfd) == 0);
	CHECK(close(pair[0]) == 0);
	CHECK(close(pair[1]) == 0);

	/* The association still exchanges datagrams after every rejection. */
	CHECK(sendto(fd, "limit-after", 11, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 11);
	CHECK(recv(fd, buf, sizeof(buf), 0) == 11);
	CHECK(memcmp(buf, "limit-after", 11) == 0);

	CHECK(close(fd) == 0);
}

/* Stage 13.2 with the real broker: poll and select are not intercepted, so
 * readiness on the covered socket is the kernel readiness of the endpoint.
 * Before any datagram POLLIN is absent and POLLOUT is set and a bounded wait
 * times out silent; the echo reply wakes a blocking poll and select for the
 * receive; a mixed fd set with an unrelated pipe reports each fd's own
 * events. */
static void udp_poll_ops(const char *host, const char *port) {
	struct sockaddr_in echo =
	    udp_addr(host, (unsigned short)strtoul(port, NULL, 10));
	struct pollfd fds[2];
	fd_set readfds;
	struct timeval tv;
	char buf[64];
	struct timespec start;
	long waited;
	int nfds_max, rc;
	ssize_t n;

	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd >= 0);
	check_udp_endpoint(fd);

	/* Before any datagram: no readability, POLLOUT ready, and a bounded
	 * wait on the empty socket really waits and returns no events. */
	fds[0].fd = fd;
	fds[0].events = POLLIN;
	fds[0].revents = 0;
	CHECK(poll(fds, 1, 0) == 0);
	CHECK(fds[0].revents == 0);
	fds[0].events = POLLOUT;
	CHECK(poll(fds, 1, 0) == 1);
	CHECK(fds[0].revents == POLLOUT);
	CHECK(clock_gettime(CLOCK_MONOTONIC, &start) == 0);
	fds[0].events = POLLIN;
	CHECK(poll(fds, 1, 150) == 0);
	CHECK(fds[0].revents == 0);
	waited = udp_elapsed_ms(&start);
	CHECK(waited >= 100 && waited < 1000);

	/* The echo reply wakes a blocking poll for the receive. */
	CHECK(sendto(fd, "poll-echo", 9, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 9);
	CHECK(clock_gettime(CLOCK_MONOTONIC, &start) == 0);
	fds[0].events = POLLIN;
	do {
		rc = poll(fds, 1, 5000);
	} while (rc < 0 && errno == EINTR);
	CHECK(rc == 1 && (fds[0].revents & POLLIN));
	waited = udp_elapsed_ms(&start);
	CHECK(waited < 3000);
	n = recv(fd, buf, sizeof(buf), 0);
	CHECK(n == 9 && memcmp(buf, "poll-echo", 9) == 0);

	/* select sees the next reply as readable. */
	CHECK(sendto(fd, "poll-select", 11, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 11);
	FD_ZERO(&readfds);
	FD_SET(fd, &readfds);
	tv.tv_sec = 5;
	tv.tv_usec = 0;
	do {
		rc = select(fd + 1, &readfds, NULL, NULL, &tv);
	} while (rc < 0 && errno == EINTR);
	CHECK(rc == 1 && FD_ISSET(fd, &readfds));
	n = recv(fd, buf, sizeof(buf), 0);
	CHECK(n == 11 && memcmp(buf, "poll-select", 11) == 0);

	/* Mixed set: the drained covered socket stays silent while the pipe is
	 * readable, in one poll and one select. */
	int pp[2];
	CHECK(pipe(pp) == 0);
	CHECK(write(pp[1], "p", 1) == 1);
	fds[0].fd = fd;
	fds[0].events = POLLIN;
	fds[1].fd = pp[0];
	fds[1].events = POLLIN;
	CHECK(poll(fds, 2, 0) == 1);
	CHECK(fds[0].revents == 0);
	CHECK(fds[1].revents == POLLIN);
	FD_ZERO(&readfds);
	FD_SET(fd, &readfds);
	FD_SET(pp[0], &readfds);
	tv.tv_sec = 0;
	tv.tv_usec = 0;
	nfds_max = fd > pp[0] ? fd : pp[0];
	CHECK(select(nfds_max + 1, &readfds, NULL, NULL, &tv) == 1);
	CHECK(!FD_ISSET(fd, &readfds));
	CHECK(FD_ISSET(pp[0], &readfds));
	CHECK(read(pp[0], buf, sizeof(buf)) == 1);
	CHECK(close(pp[0]) == 0);
	CHECK(close(pp[1]) == 0);

	CHECK(close(fd) == 0);
}

/* Stage 13.3 with the real broker: epoll is not intercepted either, and
 * under early activation the fd is the final Unix endpoint from the moment
 * socket() returns, so a registration made immediately after socket() is
 * never stale and needs no re-add. The empty socket reports EPOLLOUT only
 * and a bounded wait times out silent; the echo reply wakes a blocking
 * epoll_wait; a dup'd fd is a separate registration key that receives the
 * same events; an EPOLLET registration wakes once per arrival, re-arms
 * after the frame is consumed, and feeds the standard drain-until-EAGAIN
 * loop (13.4). */
static void udp_epoll_ops(const char *host, const char *port) {
	struct sockaddr_in echo =
	    udp_addr(host, (unsigned short)strtoul(port, NULL, 10));
	struct epoll_event ev[4];
	char buf[64];
	int fd, ep, d, nfds, rc;
	ssize_t n;

	fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd >= 0);
	check_udp_endpoint(fd);
	CHECK((ep = epoll_create1(EPOLL_CLOEXEC)) >= 0);

	/* Registration at the earliest possible point: the empty endpoint
	 * reports EPOLLOUT only, and an EPOLLIN-only wait stays silent. */
	ev[0].events = EPOLLIN | EPOLLOUT;
	ev[0].data.fd = fd;
	CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev[0]) == 0);
	CHECK(epoll_wait(ep, ev, 4, 0) == 1);
	CHECK(ev[0].data.fd == fd && ev[0].events == EPOLLOUT);
	ev[0].events = EPOLLIN;
	CHECK(epoll_ctl(ep, EPOLL_CTL_MOD, fd, &ev[0]) == 0);
	CHECK(epoll_wait(ep, ev, 4, 150) == 0);

	/* The echo reply wakes a blocking wait for the receive. */
	CHECK(sendto(fd, "epoll-echo", 10, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 10);
	do {
		rc = epoll_wait(ep, ev, 4, 5000);
	} while (rc < 0 && errno == EINTR);
	CHECK(rc == 1 && ev[0].data.fd == fd && (ev[0].events & EPOLLIN));
	n = recv(fd, buf, sizeof(buf), 0);
	CHECK(n == 10 && memcmp(buf, "epoll-echo", 10) == 0);

	/* A dup'd fd registered separately receives the same events beside the
	 * original number; removing the duplicate leaves the original working.
	 * Both interests are EPOLLIN only, so nothing is pending at ADD time
	 * and the wake is the reply's arrival, not write readiness. */
	CHECK((d = dup(fd)) >= 0);
	ev[0].events = EPOLLIN;
	ev[0].data.fd = d;
	CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, d, &ev[0]) == 0);
	errno = 0;
	CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev[0]) == -1 && errno == EEXIST);
	CHECK(sendto(fd, "epoll-dup", 9, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 9);
	do {
		nfds = epoll_wait(ep, ev, 4, 5000);
	} while (nfds < 0 && errno == EINTR);
	CHECK(nfds == 2);
	CHECK((ev[0].data.fd == fd && ev[1].data.fd == d) ||
	      (ev[0].data.fd == d && ev[1].data.fd == fd));
	CHECK(ev[0].events == EPOLLIN && ev[1].events == EPOLLIN);
	n = recv(fd, buf, sizeof(buf), 0);
	CHECK(n == 9 && memcmp(buf, "epoll-dup", 9) == 0);
	CHECK(epoll_ctl(ep, EPOLL_CTL_DEL, d, NULL) == 0);
	CHECK(close(d) == 0);

	/* EPOLLET (13.3): the registration wakes once per arrival and the
	 * consumed edge does not re-fire while the reply waits unread. */
	ev[0].events = EPOLLIN | EPOLLET;
	ev[0].data.fd = fd;
	CHECK(epoll_ctl(ep, EPOLL_CTL_MOD, fd, &ev[0]) == 0);
	CHECK(sendto(fd, "epoll-et", 8, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 8);
	do {
		rc = epoll_wait(ep, ev, 4, 5000);
	} while (rc < 0 && errno == EINTR);
	CHECK(rc == 1 && ev[0].data.fd == fd && ev[0].events == EPOLLIN);
	CHECK(epoll_wait(ep, ev, 4, 150) == 0);
	n = recv(fd, buf, sizeof(buf), 0);
	CHECK(n == 8 && memcmp(buf, "epoll-et", 8) == 0);

	/* Stage 13.4, edge-triggered through the real broker: epoll stays
	 * un-intercepted, so EPOLLET is the kernel's own edge semantics on the
	 * endpoint — the design pins "one notification per readiness
	 * transition" (EPOLLEXCLUSIVE and other advanced epoll features are
	 * outside the MVP, 2.8). Consuming the frame re-arms the edge, so the
	 * next reply wakes again, and because one frame is one SEQPACKET record
	 * the standard drain-until-EAGAIN loop never splits a reply. */
	CHECK(sendto(fd, "epoll-et2", 9, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 9);
	do {
		rc = epoll_wait(ep, ev, 4, 5000);
	} while (rc < 0 && errno == EINTR);
	CHECK(rc == 1 && ev[0].data.fd == fd && ev[0].events == EPOLLIN);
	n = recv(fd, buf, sizeof(buf), 0);
	CHECK(n == 9 && memcmp(buf, "epoll-et2", 9) == 0);

	/* The drain loop: after every edge, read until EAGAIN, consuming all
	 * replies queued so far; replies may trickle in one at a time or queue
	 * up, so each wakeup drains what is there and the next arrival wakes
	 * again. All three replies are delivered exactly once. */
	{
		const char *tags[3] = {"et-drain-1", "et-drain-2", "et-drain-3"};
		int seen[3] = {0, 0, 0};
		int total = 0;
		for (int i = 0; i < 3; i++)
			CHECK(sendto(fd, tags[i], 10, 0, (struct sockaddr *)&echo,
			             sizeof(echo)) == 10);
		while (total < 3) {
			do {
				rc = epoll_wait(ep, ev, 4, 5000);
			} while (rc < 0 && errno == EINTR);
			CHECK(rc == 1 && ev[0].data.fd == fd &&
			      ev[0].events == EPOLLIN);
			for (;;) {
				int matched = 0;
				n = recv(fd, buf, sizeof(buf), MSG_DONTWAIT);
				if (n < 0) {
					CHECK(errno == EAGAIN);
					break;
				}
				for (int i = 0; i < 3; i++) {
					if (n == 10 && memcmp(buf, tags[i], 10) == 0) {
						CHECK(!seen[i]);
						seen[i] = 1;
						matched = 1;
					}
				}
				CHECK(matched);
				total++;
			}
		}
		CHECK(total == 3);
		errno = 0;
		CHECK(recv(fd, buf, sizeof(buf), MSG_DONTWAIT) == -1);
		CHECK(errno == EAGAIN);
	}

	CHECK(close(fd) == 0);
	CHECK(close(ep) == 0);
}

/* MSG_PEEK (11.7): the next datagram is returned with its source without
 * being consumed, so repeated peeks and the following receive all see the
 * same data. Short buffers, MSG_TRUNC and zero-length datagrams follow the
 * Linux rules, and the connected filter still applies to peeks. */
static void udp_peek_ops(const char *host, const char *port) {
	struct sockaddr_in echo =
	    udp_addr(host, (unsigned short)strtoul(port, NULL, 10));
	const char *alt_spec = getenv("PXY_TEST_UDP_ALT");
	CHECK(alt_spec != NULL);
	struct sockaddr_in alt = udp_hostport(alt_spec);
	char buf[64];
	char shortbuf[5];
	char a[2] = {0}, b[2] = {0};
	struct sockaddr_in src;
	socklen_t srclen;
	struct iovec iov = {buf, sizeof(buf)};
	struct msghdr m = {0};
	struct iovec siov[2] = {{a, 2}, {b, 2}};
	struct msghdr sm = {0};
	struct timespec start;
	ssize_t n;

	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd >= 0);
	check_udp_endpoint(fd);

	/* Two datagrams in flight: every peek returns the first one with the
	 * echo server as its source. */
	CHECK(sendto(fd, "peek-first", 10, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 10);
	CHECK(sendto(fd, "peek-second", 11, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 11);
	for (int i = 0; i < 3; i++) {
		memset(&src, 0, sizeof(src));
		srclen = sizeof(src);
		memset(buf, 0xCC, sizeof(buf));
		n = recvfrom(fd, buf, sizeof(buf), MSG_PEEK,
		             (struct sockaddr *)&src, &srclen);
		CHECK(n == 10 && memcmp(buf, "peek-first\xCC", 11) == 0);
		CHECK(srclen == sizeof(struct sockaddr_in));
		CHECK(src.sin_family == AF_INET && src.sin_port == echo.sin_port);
		CHECK(src.sin_addr.s_addr == echo.sin_addr.s_addr);
	}
	m.msg_name = &src;
	m.msg_namelen = sizeof(src);
	m.msg_iov = &iov;
	m.msg_iovlen = 1;
	m.msg_flags = 0x1234;
	n = recvmsg(fd, &m, MSG_PEEK);
	CHECK(n == 10 && memcmp(buf, "peek-first", 10) == 0);
	CHECK(m.msg_flags == 0 && m.msg_namelen == sizeof(src));
	CHECK(src.sin_port == echo.sin_port);

	/* The consuming receive returns the same data and source, and the next
	 * peek shows the second datagram. */
	srclen = sizeof(src);
	n = recvfrom(fd, buf, sizeof(buf), 0, (struct sockaddr *)&src, &srclen);
	CHECK(n == 10 && memcmp(buf, "peek-first", 10) == 0);
	CHECK(srclen == sizeof(struct sockaddr_in) && src.sin_port == echo.sin_port);
	n = recv(fd, buf, sizeof(buf), MSG_PEEK);
	CHECK(n == 11 && memcmp(buf, "peek-second", 11) == 0);
	n = recv(fd, buf, sizeof(buf), 0);
	CHECK(n == 11 && memcmp(buf, "peek-second", 11) == 0);

	/* Short buffer: the peek copies a prefix and keeps the whole datagram;
	 * MSG_PEEK|MSG_TRUNC reports the full length and still keeps it. */
	CHECK(sendto(fd, "0123456789", 10, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 10);
	memset(shortbuf, 0xCC, sizeof(shortbuf));
	n = recv(fd, shortbuf, 4, MSG_PEEK);
	CHECK(n == 4 && memcmp(shortbuf, "0123\xCC", 5) == 0);
	memset(shortbuf, 0xCC, sizeof(shortbuf));
	n = recv(fd, shortbuf, 4, MSG_PEEK | MSG_TRUNC);
	CHECK(n == 10 && memcmp(shortbuf, "0123\xCC", 5) == 0);
	n = recv(fd, buf, sizeof(buf), 0);
	CHECK(n == 10 && memcmp(buf, "0123456789", 10) == 0);

	/* recvmsg peek with a short buffer reports MSG_TRUNC; the datagram is
	 * only consumed by the final receive. */
	CHECK(sendto(fd, "klmnopqrst", 10, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 10);
	sm.msg_name = &src;
	sm.msg_namelen = sizeof(src);
	sm.msg_iov = siov;
	sm.msg_iovlen = 2;
	sm.msg_flags = 0x1234;
	n = recvmsg(fd, &sm, MSG_PEEK);
	CHECK(n == 4 && memcmp(a, "kl", 2) == 0 && memcmp(b, "mn", 2) == 0);
	CHECK(sm.msg_flags == MSG_TRUNC && src.sin_port == echo.sin_port);
	n = recvmsg(fd, &sm, MSG_PEEK | MSG_TRUNC);
	CHECK(n == 10 && sm.msg_flags == MSG_TRUNC);
	struct iovec fiov = {buf, sizeof(buf)};
	sm.msg_iov = &fiov;
	sm.msg_iovlen = 1;
	sm.msg_flags = 0x1234;
	n = recvmsg(fd, &sm, 0);
	CHECK(n == 10 && memcmp(buf, "klmnopqrst", 10) == 0);
	CHECK(sm.msg_flags == 0);

	/* A zero-length datagram peeks as 0 with its source and is not consumed
	 * by the peek; the datagram behind it is still next in order. */
	CHECK(sendto(fd, NULL, 0, 0, (struct sockaddr *)&echo, sizeof(echo)) == 0);
	CHECK(sendto(fd, "after-empty", 11, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 11);
	memset(&src, 0, sizeof(src));
	srclen = sizeof(src);
	n = recvfrom(fd, buf, sizeof(buf), MSG_PEEK, (struct sockaddr *)&src,
	             &srclen);
	CHECK(n == 0);
	CHECK(srclen == sizeof(struct sockaddr_in) && src.sin_port == echo.sin_port);
	n = recv(fd, buf, sizeof(buf), MSG_PEEK);
	CHECK(n == 0);
	n = recv(fd, buf, sizeof(buf), 0);
	CHECK(n == 0);
	n = recv(fd, buf, sizeof(buf), 0);
	CHECK(n == 11 && memcmp(buf, "after-empty", 11) == 0);

	/* Empty queue: MSG_PEEK|MSG_DONTWAIT reports EAGAIN; a blocking peek
	 * waits for a datagram sent later and still leaves it queued. */
	errno = 0;
	CHECK(recv(fd, buf, sizeof(buf), MSG_PEEK | MSG_DONTWAIT) == -1);
	CHECK(UDP_EAGAIN);
	pthread_t thread;
	struct udp_delayed_send job = {fd, echo, "peek-late", 9, 300};
	CHECK(pthread_create(&thread, NULL, udp_delayed_sender, &job) == 0);
	CHECK(clock_gettime(CLOCK_MONOTONIC, &start) == 0);
	n = recv(fd, buf, sizeof(buf), MSG_PEEK);
	CHECK(n == 9 && memcmp(buf, "peek-late", 9) == 0);
	CHECK(udp_elapsed_ms(&start) >= 200);
	CHECK(pthread_join(thread, NULL) == 0);
	n = recv(fd, buf, sizeof(buf), MSG_DONTWAIT);
	CHECK(n == 9 && memcmp(buf, "peek-late", 9) == 0);
	errno = 0;
	CHECK(recv(fd, buf, sizeof(buf), MSG_DONTWAIT) == -1);
	CHECK(UDP_EAGAIN);
	CHECK(close(fd) == 0);

	/* Connected socket: the committed peer's datagram is peeked with its
	 * source. The reply from the other echo server is filtered out and
	 * never delivered, whether it is ahead of or behind the peer's reply. */
	int conn = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(conn >= 0);
	CHECK(connect(conn, (struct sockaddr *)&echo, sizeof(echo)) == 0);
	CHECK(sendto(conn, "from-alt", 8, 0, (struct sockaddr *)&alt,
	             sizeof(alt)) == 8);
	CHECK(send(conn, "from-peer", 9, 0) == 9);
	memset(&src, 0, sizeof(src));
	srclen = sizeof(src);
	n = recvfrom(conn, buf, sizeof(buf), MSG_PEEK, (struct sockaddr *)&src,
	             &srclen);
	CHECK(n == 9 && memcmp(buf, "from-peer", 9) == 0);
	CHECK(srclen == sizeof(struct sockaddr_in) && src.sin_port == echo.sin_port);
	n = recv(conn, buf, sizeof(buf), 0);
	CHECK(n == 9 && memcmp(buf, "from-peer", 9) == 0);
	errno = 0;
	CHECK(recv(conn, buf, sizeof(buf), MSG_DONTWAIT) == -1);
	CHECK(UDP_EAGAIN);
	CHECK(close(conn) == 0);
}

/* MSG_TRUNC (11.7): a short buffer returns the full datagram length while
 * copying the prefix, the remainder is discarded, and recvmsg records
 * MSG_TRUNC in msg_flags whenever the datagram did not fit. */
static void udp_trunc_ops(const char *host, const char *port) {
	struct sockaddr_in echo =
	    udp_addr(host, (unsigned short)strtoul(port, NULL, 10));
	char buf[64];
	char shortbuf[6];
	char a[2] = {0}, b[2] = {0};
	struct sockaddr_in src;
	socklen_t srclen;
	struct iovec siov[3] = {{a, 2}, {NULL, 0}, {b, 2}};
	struct msghdr m = {0};
	struct iovec fiov = {buf, sizeof(buf)};
	ssize_t n;

	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd >= 0);
	check_udp_endpoint(fd);

	/* recvfrom: full length, prefix copied, source reported, consumed. */
	CHECK(sendto(fd, "trunc-recvfrom", 14, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 14);
	memset(shortbuf, 0xCC, sizeof(shortbuf));
	memset(&src, 0, sizeof(src));
	srclen = sizeof(src);
	n = recvfrom(fd, shortbuf, 5, MSG_TRUNC, (struct sockaddr *)&src,
	             &srclen);
	CHECK(n == 14 && memcmp(shortbuf, "trunc\xCC", 6) == 0);
	CHECK(srclen == sizeof(struct sockaddr_in) && src.sin_port == echo.sin_port);
	CHECK(src.sin_addr.s_addr == echo.sin_addr.s_addr);
	errno = 0;
	CHECK(recv(fd, buf, sizeof(buf), MSG_DONTWAIT) == -1);
	CHECK(UDP_EAGAIN);

	/* recv: the prefix is copied; a zero-length buffer still returns the
	 * full length. Both consume the datagram. */
	CHECK(sendto(fd, "trunc-recv", 10, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 10);
	memset(shortbuf, 0xCC, sizeof(shortbuf));
	n = recv(fd, shortbuf, 4, MSG_TRUNC);
	CHECK(n == 10 && memcmp(shortbuf, "trun\xCC", 5) == 0);
	CHECK(sendto(fd, "zero-buffer", 11, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 11);
	n = recv(fd, NULL, 0, MSG_TRUNC);
	CHECK(n == 11);
	errno = 0;
	CHECK(recv(fd, buf, sizeof(buf), MSG_DONTWAIT) == -1);
	CHECK(UDP_EAGAIN);

	/* A buffer that fits returns the ordinary length; a zero-length
	 * datagram is not truncated and returns 0 rather than an error. */
	CHECK(sendto(fd, "fits-buffer", 11, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 11);
	memset(buf, 0, sizeof(buf));
	n = recv(fd, buf, sizeof(buf), MSG_TRUNC);
	CHECK(n == 11 && memcmp(buf, "fits-buffer", 11) == 0);
	CHECK(sendto(fd, NULL, 0, 0, (struct sockaddr *)&echo, sizeof(echo)) == 0);
	errno = 0;
	n = recv(fd, buf, sizeof(buf), MSG_TRUNC);
	CHECK(n == 0 && errno == 0);

	/* recvmsg: a scattered prefix is copied in iovec order and msg_flags
	 * carries MSG_TRUNC with and without the flag in the call. */
	m.msg_name = &src;
	m.msg_namelen = sizeof(src);
	m.msg_iov = siov;
	m.msg_iovlen = 3;
	CHECK(sendto(fd, "0123456789", 10, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 10);
	m.msg_flags = 0x1234;
	n = recvmsg(fd, &m, 0);
	CHECK(n == 4 && memcmp(a, "01", 2) == 0 && memcmp(b, "23", 2) == 0);
	CHECK(m.msg_flags == MSG_TRUNC);
	CHECK(m.msg_namelen == sizeof(struct sockaddr_in));
	CHECK(src.sin_port == echo.sin_port);
	CHECK(sendto(fd, "0123456789", 10, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 10);
	m.msg_flags = 0;
	n = recvmsg(fd, &m, MSG_TRUNC);
	CHECK(n == 10 && memcmp(a, "01", 2) == 0 && memcmp(b, "23", 2) == 0);
	CHECK(m.msg_flags == MSG_TRUNC);
	errno = 0;
	CHECK(recvmsg(fd, &m, MSG_DONTWAIT) == -1);
	CHECK(UDP_EAGAIN);

	/* A fitting buffer leaves msg_flags clear even with MSG_TRUNC passed. */
	m.msg_iov = &fiov;
	m.msg_iovlen = 1;
	CHECK(sendto(fd, "fits-buffer", 11, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 11);
	m.msg_flags = 0x1234;
	n = recvmsg(fd, &m, 0);
	CHECK(n == 11 && memcmp(buf, "fits-buffer", 11) == 0 && m.msg_flags == 0);
	CHECK(sendto(fd, "fits-buffer", 11, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 11);
	m.msg_flags = 0x1234;
	n = recvmsg(fd, &m, MSG_TRUNC);
	CHECK(n == 11 && m.msg_flags == 0);

	/* No iovec at all: returns 0 with MSG_TRUNC for data and consumes it;
	 * an empty datagram leaves the flag clear. */
	struct msghdr empty = {0};
	CHECK(sendto(fd, "0123456789", 10, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 10);
	empty.msg_flags = 0;
	n = recvmsg(fd, &empty, 0);
	CHECK(n == 0 && empty.msg_flags == MSG_TRUNC);
	errno = 0;
	CHECK(recvmsg(fd, &empty, MSG_DONTWAIT) == -1);
	CHECK(UDP_EAGAIN);
	CHECK(sendto(fd, NULL, 0, 0, (struct sockaddr *)&echo, sizeof(echo)) == 0);
	empty.msg_flags = 0x1234;
	n = recvmsg(fd, &empty, 0);
	CHECK(n == 0 && empty.msg_flags == 0);

	/* Send side: MSG_TRUNC is accepted and ignored. */
	CHECK(sendto(fd, "send-trunc", 10, MSG_TRUNC, (struct sockaddr *)&echo,
	             sizeof(echo)) == 10);
	n = recv(fd, buf, sizeof(buf), 0);
	CHECK(n == 10 && memcmp(buf, "send-trunc", 10) == 0);
	CHECK(close(fd) == 0);
}

/* Zero-length datagrams (11.7): sendto(NULL, 0), send(NULL, 0), write(fd,
 * buf, 0) and sendmsg with no or empty iovecs each create an empty datagram
 * that the echo returns. Every receive API then returns 0 with a valid
 * source instead of EOF or EAGAIN, and queue order is preserved. */
static void udp_zero_ops(const char *host, const char *port) {
	struct sockaddr_in echo =
	    udp_addr(host, (unsigned short)strtoul(port, NULL, 10));
	char buf[64];
	struct sockaddr_in src;
	socklen_t srclen;
	struct iovec iov = {buf, sizeof(buf)};
	struct msghdr m = {0};
	ssize_t n;

	int unconn = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(unconn >= 0);
	check_udp_endpoint(unconn);

	/* A destination is still required for an empty datagram. */
	errno = 0;
	CHECK(send(unconn, NULL, 0, 0) == -1 && errno == EDESTADDRREQ);
	errno = 0;
	CHECK(sendto(unconn, "", 0, 0, NULL, 0) == -1 && errno == EDESTADDRREQ);
	errno = 0;
	CHECK(sendmsg(unconn, &m, 0) == -1 && errno == EDESTADDRREQ);

	/* sendto(NULL, 0) and sendto(buf, 0) create empty datagrams: recvfrom
	 * and recv return 0 with the echo server as source and the buffer
	 * untouched, then the queue is empty. */
	CHECK(sendto(unconn, NULL, 0, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 0);
	memset(buf, 0xCC, sizeof(buf));
	memset(&src, 0, sizeof(src));
	srclen = sizeof(src);
	errno = 0;
	n = recvfrom(unconn, buf, sizeof(buf), 0, (struct sockaddr *)&src,
	             &srclen);
	CHECK(n == 0 && errno == 0 && buf[0] == (char)0xCC);
	CHECK(srclen == sizeof(struct sockaddr_in) && src.sin_family == AF_INET);
	CHECK(src.sin_port == echo.sin_port);
	CHECK(src.sin_addr.s_addr == echo.sin_addr.s_addr);
	CHECK(sendto(unconn, "", 0, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 0);
	n = recv(unconn, buf, sizeof(buf), 0);
	CHECK(n == 0 && buf[0] == (char)0xCC);
	errno = 0;
	CHECK(recv(unconn, buf, sizeof(buf), MSG_DONTWAIT) == -1);
	CHECK(UDP_EAGAIN);

	/* sendmsg with no iovecs and with only empty iovecs creates two empty
	 * datagrams; recvmsg returns 0 for each with msg_flags clear. */
	struct iovec eio[2] = {{NULL, 0}, {"", 0}};
	memset(&m, 0, sizeof(m));
	m.msg_name = &echo;
	m.msg_namelen = sizeof(echo);
	CHECK(sendmsg(unconn, &m, 0) == 0);
	m.msg_iov = eio;
	m.msg_iovlen = 2;
	CHECK(sendmsg(unconn, &m, 0) == 0);
	memset(&m, 0, sizeof(m));
	m.msg_name = &src;
	m.msg_namelen = sizeof(src);
	m.msg_iov = &iov;
	m.msg_iovlen = 1;
	for (int i = 0; i < 2; i++) {
		memset(&src, 0, sizeof(src));
		m.msg_flags = 0x1234;
		n = recvmsg(unconn, &m, 0);
		CHECK(n == 0 && m.msg_flags == 0 && m.msg_controllen == 0);
		CHECK(m.msg_namelen == sizeof(struct sockaddr_in));
		CHECK(src.sin_port == echo.sin_port && buf[0] == (char)0xCC);
	}

	/* An empty datagram is a real queue entry: the datagrams around it
	 * keep their order, and MSG_TRUNC or a zero-length buffer report it as
	 * 0 rather than EAGAIN. */
	CHECK(sendto(unconn, NULL, 0, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 0);
	CHECK(sendto(unconn, "second", 6, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 6);
	n = recv(unconn, buf, sizeof(buf), 0);
	CHECK(n == 0);
	n = recv(unconn, buf, sizeof(buf), 0);
	CHECK(n == 6 && memcmp(buf, "second", 6) == 0);
	CHECK(sendto(unconn, "first", 5, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 5);
	CHECK(sendto(unconn, NULL, 0, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 0);
	n = recv(unconn, buf, sizeof(buf), 0);
	CHECK(n == 5 && memcmp(buf, "first", 5) == 0);
	n = recv(unconn, buf, sizeof(buf), 0);
	CHECK(n == 0);
	CHECK(sendto(unconn, NULL, 0, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 0);
	n = recv(unconn, buf, sizeof(buf), MSG_TRUNC);
	CHECK(n == 0);
	CHECK(sendto(unconn, NULL, 0, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 0);
	n = recv(unconn, NULL, 0, 0);
	CHECK(n == 0);
	errno = 0;
	CHECK(recv(unconn, buf, sizeof(buf), MSG_DONTWAIT) == -1);
	CHECK(UDP_EAGAIN);

	/* Connected socket: send(NULL, 0) and write(fd, buf, 0) send empty
	 * datagrams; read and readv return 0 for them and the socket stays
	 * usable afterwards, so 0 is not treated as EOF. */
	int conn = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(conn >= 0);
	CHECK(connect(conn, (struct sockaddr *)&echo, sizeof(echo)) == 0);
	CHECK(send(conn, NULL, 0, 0) == 0);
	CHECK(send(conn, "", 0, 0) == 0);
	CHECK(write(conn, "x", 0) == 0);
	for (int i = 0; i < 3; i++) {
		memset(buf, 0xCC, sizeof(buf));
		n = read(conn, buf, sizeof(buf));
		CHECK(n == 0 && buf[0] == (char)0xCC);
	}
	CHECK(write(conn, "x", 0) == 0);
	struct iovec riov[2] = {{buf, 4}, {buf + 4, 4}};
	memset(buf, 0xCC, sizeof(buf));
	n = readv(conn, riov, 2);
	CHECK(n == 0 && buf[0] == (char)0xCC);

	/* read(fd, buf, 0) and zero-capacity readv return 0 without consuming
	 * the queued datagram, unlike recv(fd, NULL, 0). */
	CHECK(write(conn, "kept", 4) == 4);
	CHECK(read(conn, buf, 0) == 0);
	struct iovec zero[2] = {{NULL, 0}, {buf, 0}};
	CHECK(readv(conn, zero, 2) == 0);
	n = read(conn, buf, sizeof(buf));
	CHECK(n == 4 && memcmp(buf, "kept", 4) == 0);
	CHECK(write(conn, "alive", 5) == 5);
	n = read(conn, buf, sizeof(buf));
	CHECK(n == 5 && memcmp(buf, "alive", 5) == 0);
	CHECK(close(conn) == 0);
	CHECK(close(unconn) == 0);
}

/* Short receive buffers (11.7): a buffer smaller than the datagram copies
 * the prefix and discards the rest for every receive API, so the following
 * datagram is received whole. The full IPC frame is consumed first, which
 * also holds for a datagram far larger than the buffer. */
static void udp_short_ops(const char *host, const char *port) {
	struct sockaddr_in echo =
	    udp_addr(host, (unsigned short)strtoul(port, NULL, 10));
	char buf[64];
	char a[3] = {0}, b[4] = {0};
	struct sockaddr_in src;
	socklen_t srclen;
	struct iovec siov[3] = {{a, 3}, {NULL, 0}, {b, 4}};
	struct msghdr m = {0};
	struct iovec fiov = {buf, sizeof(buf)};
	ssize_t n;

	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd >= 0);
	check_udp_endpoint(fd);

	/* recvfrom: the prefix is copied and the source reported; the next
	 * datagram arrives intact. */
	CHECK(sendto(fd, "short-recvfrom-A", 16, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 16);
	CHECK(sendto(fd, "short-recvfrom-B", 16, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 16);
	memset(buf, 0xCC, sizeof(buf));
	memset(&src, 0, sizeof(src));
	srclen = sizeof(src);
	n = recvfrom(fd, buf, 7, 0, (struct sockaddr *)&src, &srclen);
	CHECK(n == 7 && memcmp(buf, "short-r\xCC", 8) == 0);
	CHECK(srclen == sizeof(struct sockaddr_in) && src.sin_port == echo.sin_port);
	n = recvfrom(fd, buf, sizeof(buf), 0, NULL, NULL);
	CHECK(n == 16 && memcmp(buf, "short-recvfrom-B", 16) == 0);

	/* recv. */
	CHECK(sendto(fd, "short-recv-A", 12, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 12);
	CHECK(sendto(fd, "short-recv-B", 12, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 12);
	memset(buf, 0xCC, sizeof(buf));
	n = recv(fd, buf, 7, 0);
	CHECK(n == 7 && memcmp(buf, "short-r\xCC", 8) == 0);
	n = recv(fd, buf, sizeof(buf), 0);
	CHECK(n == 12 && memcmp(buf, "short-recv-B", 12) == 0);

	/* recvmsg: the prefix is scattered in iovec order with MSG_TRUNC set. */
	m.msg_iov = siov;
	m.msg_iovlen = 3;
	CHECK(sendto(fd, "short-recvmsg-A", 15, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 15);
	CHECK(sendto(fd, "short-recvmsg-B", 15, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 15);
	m.msg_flags = 0x1234;
	n = recvmsg(fd, &m, 0);
	CHECK(n == 7 && memcmp(a, "sho", 3) == 0 && memcmp(b, "rt-r", 4) == 0);
	CHECK(m.msg_flags == MSG_TRUNC);
	m.msg_iov = &fiov;
	m.msg_iovlen = 1;
	m.msg_flags = 0x1234;
	memset(buf, 0xCC, sizeof(buf));
	n = recvmsg(fd, &m, 0);
	CHECK(n == 15 && memcmp(buf, "short-recvmsg-B", 15) == 0);
	CHECK(buf[15] == (char)0xCC && m.msg_flags == 0);

	/* read/readv have no flags: the prefix is returned without any
	 * MSG_TRUNC indication and the rest is dropped. */
	CHECK(sendto(fd, "short-read-A", 12, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 12);
	CHECK(sendto(fd, "short-read-B", 12, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 12);
	memset(buf, 0xCC, sizeof(buf));
	n = read(fd, buf, 7);
	CHECK(n == 7 && memcmp(buf, "short-r\xCC", 8) == 0);
	n = read(fd, buf, sizeof(buf));
	CHECK(n == 12 && memcmp(buf, "short-read-B", 12) == 0);
	CHECK(sendto(fd, "short-readv-A", 13, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 13);
	CHECK(sendto(fd, "short-readv-B", 13, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 13);
	memset(a, 0, sizeof(a));
	memset(b, 0, sizeof(b));
	n = readv(fd, siov, 3);
	CHECK(n == 7 && memcmp(a, "sho", 3) == 0 && memcmp(b, "rt-r", 4) == 0);
	memset(buf, 0xCC, sizeof(buf));
	n = readv(fd, &fiov, 1);
	CHECK(n == 13 && memcmp(buf, "short-readv-B", 13) == 0);
	CHECK(buf[13] == (char)0xCC);

	/* One byte short: only the last byte is lost and nothing leaks into the
	 * next receive; MSG_TRUNC reports the real size. */
	CHECK(sendto(fd, "nine-byte", 9, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 9);
	memset(buf, 0xCC, sizeof(buf));
	n = recv(fd, buf, 8, 0);
	CHECK(n == 8 && memcmp(buf, "nine-byt\xCC", 9) == 0);
	errno = 0;
	CHECK(recv(fd, buf, sizeof(buf), MSG_DONTWAIT) == -1);
	CHECK(UDP_EAGAIN);
	CHECK(sendto(fd, "nine-byte", 9, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 9);
	n = recv(fd, buf, 8, MSG_TRUNC);
	CHECK(n == 9 && memcmp(buf, "nine-byt", 8) == 0);

	/* Zero-length buffers: recv() consumes the datagram and returns 0,
	 * while read() and zero-capacity readv() return 0 without consuming. */
	CHECK(sendto(fd, "consumed", 8, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 8);
	n = recv(fd, NULL, 0, 0);
	CHECK(n == 0);
	errno = 0;
	CHECK(recv(fd, buf, sizeof(buf), MSG_DONTWAIT) == -1);
	CHECK(UDP_EAGAIN);
	CHECK(sendto(fd, "kept", 4, 0, (struct sockaddr *)&echo, sizeof(echo)) ==
	      4);
	CHECK(read(fd, buf, 0) == 0);
	struct iovec zero[2] = {{NULL, 0}, {buf, 0}};
	CHECK(readv(fd, zero, 2) == 0);
	n = read(fd, buf, sizeof(buf));
	CHECK(n == 4 && memcmp(buf, "kept", 4) == 0);

	/* A datagram far larger than the buffer: the frame is consumed whole,
	 * the user gets its prefix and the next datagram is intact. */
	enum { BIG = 40000 };
	unsigned char *big = malloc(BIG);
	unsigned char *prefix = malloc(1000);
	CHECK(big != NULL && prefix != NULL);
	for (size_t i = 0; i < BIG; i++)
		big[i] = (unsigned char)(i * 31u + 7u);
	CHECK(sendto(fd, big, BIG, 0, (struct sockaddr *)&echo, sizeof(echo)) ==
	      BIG);
	CHECK(sendto(fd, "after-big", 9, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 9);
	memset(prefix, 0, 1000);
	n = recv(fd, prefix, 1000, 0);
	CHECK(n == 1000 && memcmp(prefix, big, 1000) == 0);
	n = recv(fd, buf, sizeof(buf), 0);
	CHECK(n == 9 && memcmp(buf, "after-big", 9) == 0);
	CHECK(sendto(fd, big, BIG, 0, (struct sockaddr *)&echo, sizeof(echo)) ==
	      BIG);
	n = recv(fd, prefix, 1000, MSG_TRUNC);
	CHECK(n == BIG && memcmp(prefix, big, 1000) == 0);
	errno = 0;
	CHECK(recv(fd, buf, sizeof(buf), MSG_DONTWAIT) == -1);
	CHECK(UDP_EAGAIN);
	free(big);
	free(prefix);
	CHECK(close(fd) == 0);
}

/* Stage 15.4 failure modes exercised through the covered UDP path. ---- */

/* One datagram toward an echo that must never answer: the mock completes the
 * SOCKS5 greeting, selects username/password authentication and rejects the
 * subnegotiation (or refuses UDP ASSOCIATE with REP 5), so the broker drops
 * the datagram and keeps the association alive (Stage 5: the send is accepted
 * locally, no synchronous error is promised, there is no direct fallback). A
 * bounded receive window may only ever see EAGAIN/EWOULDBLOCK: a datagram
 * would mean something delivered one anyway, ECONNRESET would mean the
 * association ended. */
static void udp_noecho_ops(const char *host, const char *port) {
	struct sockaddr_in echo =
	    udp_addr(host, (unsigned short)strtoul(port, NULL, 10));
	char buf[128];
	struct timespec start;
	ssize_t n;

	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd >= 0);
	check_udp_endpoint(fd);
	CHECK(sendto(fd, "dropped", 7, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 7);
	CHECK(clock_gettime(CLOCK_MONOTONIC, &start) == 0);
	while (udp_elapsed_ms(&start) < 2000) {
		errno = 0;
		n = recvfrom(fd, buf, sizeof(buf), MSG_DONTWAIT, NULL, NULL);
		CHECK(n == -1 && UDP_EAGAIN);
		struct timespec pause = {0, 20 * 1000 * 1000L};
		while (nanosleep(&pause, &pause) != 0 && errno == EINTR)
			;
	}
	CHECK(close(fd) == 0);
}

/* One datagram that the mock relay forwards before it drops the association's
 * TCP control connection mid-use (Stage 15.4, mockFailDrop): the association
 * must then end for good (Stage 6.8, no re-association, no direct fallback).
 * A bounded nonblocking receive poll observes the echo reply if it won the
 * race, otherwise EAGAIN, and finally the IPC EOF mapped to ECONNRESET
 * (Stage 5.3). Afterwards a repeated receive stays at ECONNRESET and the next
 * send fails with EPIPE or ECONNRESET instead of silently recovering. */
static void udp_drop_ops(const char *host, const char *port) {
	struct sockaddr_in echo =
	    udp_addr(host, (unsigned short)strtoul(port, NULL, 10));
	char buf[128];
	struct timespec start;
	ssize_t n;
	int reset = 0;

	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd >= 0);
	check_udp_endpoint(fd);
	CHECK(sendto(fd, "dropped", 7, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 7);
	CHECK(clock_gettime(CLOCK_MONOTONIC, &start) == 0);
	while (!reset) {
		CHECK(udp_elapsed_ms(&start) < 5000);
		errno = 0;
		n = recvfrom(fd, buf, sizeof(buf), MSG_DONTWAIT, NULL, NULL);
		if (n >= 0) {
			/* The echo reply may arrive before the teardown does. */
			CHECK(n == 7 && memcmp(buf, "dropped", 7) == 0);
			continue;
		}
		if (errno == ECONNRESET) {
			reset = 1;
		} else {
			CHECK(UDP_EAGAIN);
		}
		struct timespec pause = {0, 10 * 1000 * 1000L};
		while (nanosleep(&pause, &pause) != 0 && errno == EINTR)
			;
	}
	errno = 0;
	CHECK(recvfrom(fd, buf, sizeof(buf), MSG_DONTWAIT, NULL, NULL) == -1);
	CHECK(errno == ECONNRESET);
	errno = 0;
	n = sendto(fd, "after-drop", 10, 0, (struct sockaddr *)&echo,
	           sizeof(echo));
	CHECK(n == -1 && (errno == EPIPE || errno == ECONNRESET));
	CHECK(close(fd) == 0);
}

/* Stage 16.5: control-connection drop and the accepted recovery policy with
 * observation of the released old association's resources. Phase 1 repeats
 * the udp-drop pins: the association's first datagram triggers the mock's
 * abrupt control close (RST), the endpoint dies for good (ECONNRESET on
 * receive and repeat, EPIPE/ECONNRESET on the next send, Stage 6.8) and the
 * client closes it. It then prints "dropped" and blocks on one stdin byte so
 * the test can observe, while this client and its broker are still running,
 * that the old association's relay resources are released at the mock.
 * Released, phase 2 exercises Stage 6.8's only recovery path: a fresh
 * socket() sends a new ConnectUDP request, the broker (still alive) sets up a
 * new association and the datagram round-trips through the new relay. The
 * client prints "recovered" and blocks again, holding the new association's
 * relay open for the test's boundedness assertions, and closes it cleanly on
 * the second release byte. */
static void udp_recover_ops(const char *host, const char *port) {
	struct sockaddr_in echo =
	    udp_addr(host, (unsigned short)strtoul(port, NULL, 10));
	char buf[128];
	struct timespec start;
	ssize_t n;
	int reset = 0;

	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd >= 0);
	check_udp_endpoint(fd);
	CHECK(sendto(fd, "dropped", 7, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 7);
	CHECK(clock_gettime(CLOCK_MONOTONIC, &start) == 0);
	while (!reset) {
		CHECK(udp_elapsed_ms(&start) < 5000);
		errno = 0;
		n = recvfrom(fd, buf, sizeof(buf), MSG_DONTWAIT, NULL, NULL);
		if (n >= 0) {
			/* The echo reply may arrive before the teardown does. */
			CHECK(n == 7 && memcmp(buf, "dropped", 7) == 0);
			continue;
		}
		if (errno == ECONNRESET) {
			reset = 1;
		} else {
			CHECK(UDP_EAGAIN);
		}
		struct timespec pause = {0, 10 * 1000 * 1000L};
		while (nanosleep(&pause, &pause) != 0 && errno == EINTR)
			;
	}
	errno = 0;
	CHECK(recvfrom(fd, buf, sizeof(buf), MSG_DONTWAIT, NULL, NULL) == -1);
	CHECK(errno == ECONNRESET);
	errno = 0;
	n = sendto(fd, "after-drop", 10, 0, (struct sockaddr *)&echo,
	           sizeof(echo));
	CHECK(n == -1 && (errno == EPIPE || errno == ECONNRESET));
	CHECK(close(fd) == 0);

	/* The test now pins the released old association's resources while this
	 * client and its broker are still alive. */
	printf("dropped\n");
	fflush(stdout);
	char release;
	CHECK(read(STDIN_FILENO, &release, 1) == 1);

	/* Recovery per Stage 6.8: the application creates a new socket; the
	 * broker is alive, so the fresh covered socket activates a new
	 * association and round-trips through its new relay. */
	int fd2 = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd2 >= 0);
	check_udp_endpoint(fd2);
	CHECK(sendto(fd2, "recovered", 9, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == 9);
	CHECK(clock_gettime(CLOCK_MONOTONIC, &start) == 0);
	for (;;) {
		CHECK(udp_elapsed_ms(&start) < 5000);
		errno = 0;
		n = recvfrom(fd2, buf, sizeof(buf), MSG_DONTWAIT, NULL, NULL);
		if (n == 9 && memcmp(buf, "recovered", 9) == 0)
			break;
		CHECK(n == -1 && UDP_EAGAIN);
		struct timespec pause = {0, 10 * 1000 * 1000L};
		while (nanosleep(&pause, &pause) != 0 && errno == EINTR)
			;
	}
	/* Hold the new association open (relay allocated) until the test has
	 * pinned its resources, then leave through the normal close path. */
	printf("recovered\n");
	fflush(stdout);
	CHECK(read(STDIN_FILENO, &release, 1) == 1);
	CHECK(close(fd2) == 0);
}

/* The broker dies while the activated association is open (Stage 5.3 planned
 * verification, 16.4): the test kills the broker process while this client
 * waits on stdin, so the association has no datagram and no relay. The covered
 * receive must map the broker endpoint's EOF to ECONNRESET within a bounded
 * window (nothing was ever queued, so no datagram may arrive first), a
 * repeated receive stays at ECONNRESET, and the next send fails with EPIPE or
 * ECONNRESET instead of succeeding or falling back to a native socket. A fresh
 * covered socket() then fails closed with ECONNREFUSED: the dead broker's
 * listener path stays behind, connect() to the orphaned socket is refused and
 * no native UDP socket is ever returned. The client prints "activated" once
 * the association exists (the test kills the broker only then) and blocks on
 * one stdin byte until the test releases it after the kill. */
static void udp_broker_death(const char *host, const char *port) {
	struct sockaddr_in echo =
	    udp_addr(host, (unsigned short)strtoul(port, NULL, 10));
	char buf[128];
	struct timespec start;
	ssize_t n;
	int reset = 0;

	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd >= 0);
	check_udp_endpoint(fd);
	printf("activated\n");
	fflush(stdout);
	char release;
	CHECK(read(STDIN_FILENO, &release, 1) == 1);
	CHECK(clock_gettime(CLOCK_MONOTONIC, &start) == 0);
	while (!reset) {
		CHECK(udp_elapsed_ms(&start) < 5000);
		errno = 0;
		n = recvfrom(fd, buf, sizeof(buf), MSG_DONTWAIT, NULL, NULL);
		CHECK(n == -1);
		if (errno == ECONNRESET) {
			reset = 1;
		} else {
			CHECK(UDP_EAGAIN);
		}
		struct timespec pause = {0, 10 * 1000 * 1000L};
		while (nanosleep(&pause, &pause) != 0 && errno == EINTR)
			;
	}
	/* A repeated receive stays at ECONNRESET: the association is dead for
	 * good (Stage 6.8), no re-association and no direct fallback. */
	errno = 0;
	CHECK(recvfrom(fd, buf, sizeof(buf), MSG_DONTWAIT, NULL, NULL) == -1);
	CHECK(errno == ECONNRESET);
	/* The next send fails locally instead of succeeding or switching fds
	 * (Stage 5.3: EPIPE with MSG_NOSIGNAL, or ECONNRESET). */
	errno = 0;
	CHECK(sendto(fd, "after-death", 11, 0, (struct sockaddr *)&echo,
	             sizeof(echo)) == -1);
	CHECK(errno == EPIPE || errno == ECONNRESET);
	/* A fresh covered socket fails closed: the dead broker's stale listener
	 * path refuses the control connect (Stage 5.3 matrix), so no native UDP
	 * socket is handed out either. */
	errno = 0;
	CHECK(socket(AF_INET, SOCK_DGRAM, 0) == -1);
	CHECK(errno == ECONNREFUSED);
	CHECK(close(fd) == 0);
}

/* Stage 15.5: one connected covered socket across the full UDP ASSOCIATE
 * relay (config routes every destination through the SOCKS5 mock). connect()
 * commits the echo as the peer, getpeername reports the committed peer, a
 * receive on the still-empty socket is EAGAIN, and both the send/recv and
 * the write/read pair round-trip their payloads through the relay with the
 * committed peer as the inner destination (2.2/2.7, 11). */

static void udp_connected_ops(const char *host, const char *port) {
	struct sockaddr_in echo =
	    udp_addr(host, (unsigned short)strtoul(port, NULL, 10));
	char buf[64];
	struct sockaddr_in got;
	socklen_t len;
	ssize_t n;

	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd >= 0);
	check_udp_endpoint(fd);

	/* Before connect the socket has no peer. */
	errno = 0;
	len = sizeof(got);
	CHECK(getpeername(fd, (struct sockaddr *)&got, &len) == -1 &&
	      errno == ENOTCONN);

	/* connect commits the echo as the peer and getpeername reports it. */
	CHECK(connect(fd, (struct sockaddr *)&echo, sizeof(echo)) == 0);
	len = sizeof(got);
	memset(&got, 0xAA, sizeof(got));
	CHECK(getpeername(fd, (struct sockaddr *)&got, &len) == 0);
	CHECK(len == sizeof(got));
	CHECK(got.sin_family == AF_INET && got.sin_port == echo.sin_port &&
	      got.sin_addr.s_addr == echo.sin_addr.s_addr);

	/* No datagram has been sent yet: a nonblocking receive is EAGAIN. */
	errno = 0;
	CHECK(recv(fd, buf, sizeof(buf), MSG_DONTWAIT) == -1);
	CHECK(UDP_EAGAIN);

	/* send/recv round-trip through the relay to the committed peer. */
	CHECK(send(fd, "relay-send", 10, 0) == 10);
	n = recv(fd, buf, sizeof(buf), 0);
	CHECK(n == 10 && memcmp(buf, "relay-send", 10) == 0);

	/* write/read round-trip on the same connected socket. */
	CHECK(write(fd, "relay-write", 11) == 11);
	n = read(fd, buf, sizeof(buf));
	CHECK(n == 11 && memcmp(buf, "relay-write", 11) == 0);

	/* The committed peer survives both exchanges unchanged. */
	len = sizeof(got);
	CHECK(getpeername(fd, (struct sockaddr *)&got, &len) == 0);
	CHECK(got.sin_family == AF_INET && got.sin_port == echo.sin_port &&
	      got.sin_addr.s_addr == echo.sin_addr.s_addr);

	CHECK(close(fd) == 0);
}

/* Stage 15.6: one sendto/recvfrom round trip toward one explicit destination
 * on an unconnected socket. The reply must match the request payload byte for
 * byte, report the full struct sockaddr_in length and carry the requested
 * destination as the relay-mapped source (Stage 9.7); a zero-length request
 * returns 0 with its source intact. */
static void udp_unconnected_round(int fd, const struct sockaddr_in *dest,
                                  const char *payload) {
	char buf[64];
	struct sockaddr_in src;
	socklen_t srclen;
	size_t len = strlen(payload);
	ssize_t n;

	CHECK(sendto(fd, len ? payload : NULL, len, 0, (struct sockaddr *)dest,
	             sizeof(*dest)) == (ssize_t)len);
	memset(&src, 0xAA, sizeof(src));
	srclen = sizeof(src);
	n = recvfrom(fd, buf, sizeof(buf), 0, (struct sockaddr *)&src, &srclen);
	CHECK(n == (ssize_t)len);
	CHECK(len == 0 || memcmp(buf, payload, len) == 0);
	CHECK(srclen == sizeof(struct sockaddr_in));
	CHECK(src.sin_family == AF_INET);
	CHECK(src.sin_port == dest->sin_port);
	CHECK(src.sin_addr.s_addr == dest->sin_addr.s_addr);
}

/* Stage 15.6: one unconnected socket alternates sendto/recvfrom between two
 * proxied destinations (the second one in PXY_TEST_UDP_ALT). Every send
 * carries its explicit destination, every recvfrom reports that destination
 * as the mapped source, returning to the first destination proves the
 * alternation, and a zero-length datagram round-trips as a 0-byte receive
 * with its source. The socket never gains a peer. */
static void udp_unconnected_ops(const char *host, const char *port) {
	struct sockaddr_in first =
	    udp_addr(host, (unsigned short)strtoul(port, NULL, 10));
	const char *second_spec = getenv("PXY_TEST_UDP_ALT");
	CHECK(second_spec != NULL);
	struct sockaddr_in second = udp_hostport(second_spec);
	struct sockaddr_in got;
	socklen_t len;

	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd >= 0);
	check_udp_endpoint(fd);

	/* Without connect() the socket has no peer before and after the runs. */
	errno = 0;
	len = sizeof(got);
	CHECK(getpeername(fd, (struct sockaddr *)&got, &len) == -1 &&
	      errno == ENOTCONN);

	udp_unconnected_round(fd, &first, "unconn-two-a");
	udp_unconnected_round(fd, &second, "unconn-two-b");
	/* Alternation: a third send returns to the first destination and its
	 * reply still reports the first destination as the source. */
	udp_unconnected_round(fd, &first, "unconn-two-a2");
	udp_unconnected_round(fd, &second, "");

	len = sizeof(got);
	CHECK(getpeername(fd, (struct sockaddr *)&got, &len) == -1 &&
	      errno == ENOTCONN);
	CHECK(close(fd) == 0);
}

/* The default synthetic DNS range is 198.18.0.0/15. */
static int is_default_synthetic(const char *numeric) {
	return strncmp(numeric, "198.18.", 7) == 0 ||
	       strncmp(numeric, "198.19.", 7) == 0;
}

/* Check the resolved synthetic prefix. Tests using a non-default
 * dns.remote_subnet set the expected prefix in the environment; the default
 * remains the standard 198.18.0.0/15 synthetic subnet. */
static void check_synthetic_prefix(const char *numeric) {
	const char *prefix = getenv("PXY_TEST_SYNTHETIC_PREFIX");
	if (prefix == NULL) {
		CHECK(is_default_synthetic(numeric));
		return;
	}
	CHECK(strncmp(numeric, prefix, strlen(prefix)) == 0);
}

/* Stage 16.1: a UDP datagram addressed to a hostname. UDP sends carry IPv4
 * addresses only, so resolution must happen first: getaddrinfo is intercepted
 * and, with dns.proxy: true, the broker answers a synthetic IPv4 while
 * keeping the hostname on record. sendto targets that synthetic address, the
 * broker reverse-maps it and hands the relay a domain-ATYP datagram, and the
 * echoed reply reports the echo's real address (9.7) — never the synthetic
 * one. */
static void udp_hostname(const char *host, const char *port) {
	struct addrinfo hints = {0}, *res = NULL;
	struct sockaddr_in dest, src;
	char numeric[INET_ADDRSTRLEN];
	char buf[64];
	socklen_t srclen;
	ssize_t n;
	int fd;

	hints.ai_family = AF_INET;
	hints.ai_socktype = SOCK_DGRAM;
	CHECK(getaddrinfo(host, port, &hints, &res) == 0);
	CHECK(res != NULL && res->ai_addrlen == sizeof(dest));
	dest = *(struct sockaddr_in *)res->ai_addr;
	freeaddrinfo(res);
	CHECK(inet_ntop(AF_INET, &dest.sin_addr, numeric, sizeof(numeric)) != NULL);
	/* dns.proxy: true must answer the shim with a synthetic address from
	 * the configured default subnet, not a locally resolved one. */
	check_synthetic_prefix(numeric);
	CHECK(ntohs(dest.sin_port) == strtoul(port, NULL, 10));

	fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd >= 0);
	check_udp_endpoint(fd);
	CHECK(sendto(fd, "hostname-datagram", 17, 0, (struct sockaddr *)&dest,
	             sizeof(dest)) == 17);
	memset(&src, 0xAA, sizeof(src));
	srclen = sizeof(src);
	n = recvfrom(fd, buf, sizeof(buf), 0, (struct sockaddr *)&src, &srclen);
	CHECK(n == 17 && memcmp(buf, "hostname-datagram", 17) == 0);
	/* The reply source is the echo's real address (9.7): the same port the
	 * synthetic destination carried, but the real loopback IP. */
	CHECK(srclen == sizeof(struct sockaddr_in));
	CHECK(src.sin_family == AF_INET);
	CHECK(src.sin_port == dest.sin_port);
	CHECK(src.sin_addr.s_addr == inet_addr("127.0.0.1"));
	CHECK(close(fd) == 0);
}

/* DNS-over-TCP through an ordinary CONNECT chain: the application still uses
 * a UDP socket addressed to the synthetic IPv4 for a hostname on port 53, but
 * the broker tunnels one framed DNS message over TCP. With no relay-reported
 * source, the reply keeps the synthetic hostname address as its source while
 * preserving the destination port. */
static void udp_dns_tcp_hostname(const char *host, const char *port) {
	struct addrinfo hints = {0}, *res = NULL;
	struct sockaddr_in dest, src;
	char numeric[INET_ADDRSTRLEN];
	char buf[64];
	const char *payload = "dns-over-tcp-hostname";
	size_t len = strlen(payload);
	socklen_t srclen;
	ssize_t n;
	int fd;

	hints.ai_family = AF_INET;
	hints.ai_socktype = SOCK_DGRAM;
	CHECK(getaddrinfo(host, port, &hints, &res) == 0);
	CHECK(res != NULL && res->ai_addrlen == sizeof(dest));
	dest = *(struct sockaddr_in *)res->ai_addr;
	freeaddrinfo(res);
	CHECK(inet_ntop(AF_INET, &dest.sin_addr, numeric, sizeof(numeric)) != NULL);
	check_synthetic_prefix(numeric);
	CHECK(ntohs(dest.sin_port) == strtoul(port, NULL, 10));

	fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd >= 0);
	check_udp_endpoint(fd);
	CHECK(sendto(fd, payload, len, 0, (struct sockaddr *)&dest,
	             sizeof(dest)) == (ssize_t)len);
	memset(&src, 0xAA, sizeof(src));
	srclen = sizeof(src);
	n = recvfrom(fd, buf, sizeof(buf), 0, (struct sockaddr *)&src, &srclen);
	CHECK(n == (ssize_t)len && memcmp(buf, payload, len) == 0);
	CHECK(srclen == sizeof(struct sockaddr_in));
	CHECK(src.sin_family == AF_INET);
	CHECK(src.sin_port == dest.sin_port);
	CHECK(src.sin_addr.s_addr == dest.sin_addr.s_addr);
	CHECK(close(fd) == 0);
}

/* DNS-over-TCP to a literal IPv4 on port 53 after DNAT in the broker: the
 * reply must report the pre-DNAT literal destination as its source because
 * reverse DNAT maps the rewritten response source back before delivery. */
static void udp_dns_tcp_literal(const char *host, const char *port) {
	struct sockaddr_in dest, src;
	char buf[64];
	const char *payload = "dns-over-tcp-literal";
	size_t len = strlen(payload);
	socklen_t srclen;
	ssize_t n;
	int fd;

	dest = udp_addr(host, (unsigned short)strtoul(port, NULL, 10));
	fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd >= 0);
	check_udp_endpoint(fd);
	CHECK(sendto(fd, payload, len, 0, (struct sockaddr *)&dest,
	             sizeof(dest)) == (ssize_t)len);
	memset(&src, 0xAA, sizeof(src));
	srclen = sizeof(src);
	n = recvfrom(fd, buf, sizeof(buf), 0, (struct sockaddr *)&src, &srclen);
	CHECK(n == (ssize_t)len && memcmp(buf, payload, len) == 0);
	CHECK(srclen == sizeof(struct sockaddr_in));
	CHECK(src.sin_family == AF_INET);
	CHECK(src.sin_port == dest.sin_port);
	CHECK(src.sin_addr.s_addr == dest.sin_addr.s_addr);
	CHECK(close(fd) == 0);
}

/* Stage 2.7/16.1: a connected socket whose committed peer is the synthetic
 * DNS address for a hostname. connect() stores the synthetic peer, send/write
 * go out as the original hostname, and the relay reports the echo's real
 * loopback source; the synthetic-DNS connected filter must accept it by
 * matching port while recvfrom reports the real source and getpeername keeps
 * the synthetic peer. */
static void udp_connected_hostname(const char *host, const char *port) {
	struct addrinfo hints = {0}, *res = NULL;
	struct sockaddr_in dest, src, got;
	char numeric[INET_ADDRSTRLEN];
	char buf[64];
	socklen_t srclen, len;
	ssize_t n;
	int fd;

	hints.ai_family = AF_INET;
	hints.ai_socktype = SOCK_DGRAM;
	CHECK(getaddrinfo(host, port, &hints, &res) == 0);
	CHECK(res != NULL && res->ai_addrlen == sizeof(dest));
	dest = *(struct sockaddr_in *)res->ai_addr;
	freeaddrinfo(res);
	CHECK(inet_ntop(AF_INET, &dest.sin_addr, numeric, sizeof(numeric)) != NULL);
	check_synthetic_prefix(numeric);
	CHECK(ntohs(dest.sin_port) == strtoul(port, NULL, 10));

	fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd >= 0);
	check_udp_endpoint(fd);
	CHECK(connect(fd, (struct sockaddr *)&dest, sizeof(dest)) == 0);
	len = sizeof(got);
	CHECK(getpeername(fd, (struct sockaddr *)&got, &len) == 0);
	CHECK(len == sizeof(got));
	CHECK(got.sin_family == AF_INET && got.sin_port == dest.sin_port &&
	      got.sin_addr.s_addr == dest.sin_addr.s_addr);

	CHECK(send(fd, "connected-send", 14, 0) == 14);
	n = recv(fd, buf, sizeof(buf), 0);
	CHECK(n == 14 && memcmp(buf, "connected-send", 14) == 0);

	CHECK(write(fd, "connected-write", 15) == 15);
	n = read(fd, buf, sizeof(buf));
	CHECK(n == 15 && memcmp(buf, "connected-write", 15) == 0);

	/* A third round uses recvfrom on the connected socket to observe the real
	 * reply source (9.7): the real loopback IPv4, matching port, never the
	 * synthetic address. */
	CHECK(send(fd, "connected-source", 16, 0) == 16);
	memset(&src, 0xAA, sizeof(src));
	srclen = sizeof(src);
	n = recvfrom(fd, buf, sizeof(buf), 0, (struct sockaddr *)&src, &srclen);
	CHECK(n == 16 && memcmp(buf, "connected-source", 16) == 0);
	CHECK(srclen == sizeof(struct sockaddr_in));
	CHECK(src.sin_family == AF_INET);
	CHECK(src.sin_port == dest.sin_port);
	CHECK(src.sin_addr.s_addr == inet_addr("127.0.0.1"));

	/* The committed synthetic peer is unchanged after all exchanges. */
	len = sizeof(got);
	CHECK(getpeername(fd, (struct sockaddr *)&got, &len) == 0);
	CHECK(got.sin_family == AF_INET && got.sin_port == dest.sin_port &&
	      got.sin_addr.s_addr == dest.sin_addr.s_addr);
	CHECK(close(fd) == 0);
}

/* Stage 16.2: a hostname resolved locally — under dns.proxy: false, or as a
 * configured localname — must come back as the real IPv4 the system resolver
 * supplied, never a synthetic remote-DNS answer: the broker replies Direct
 * (or resolves the localname) and the shim falls through to the real
 * resolver. The datagram sent to that literal address routes by the broker's
 * rules; the integration test observes the relay and echo sides to pin
 * ATYP=1 or the direct path, so this mode only pins the resolution itself
 * plus the round trip. */
static void udp_localres(const char *host, const char *port) {
	struct addrinfo hints = {0}, *res = NULL;
	struct sockaddr_in dest, src;
	char numeric[INET_ADDRSTRLEN];
	char buf[64];
	socklen_t srclen;
	ssize_t n;
	int fd;

	hints.ai_family = AF_INET;
	hints.ai_socktype = SOCK_DGRAM;
	CHECK(getaddrinfo(host, port, &hints, &res) == 0);
	CHECK(res != NULL && res->ai_addrlen == sizeof(dest));
	dest = *(struct sockaddr_in *)res->ai_addr;
	freeaddrinfo(res);
	CHECK(inet_ntop(AF_INET, &dest.sin_addr, numeric, sizeof(numeric)) != NULL);
	/* Neither dns.proxy: false nor localname claims remote DNS: the answer
	 * is the real locally resolved loopback address, never a synthetic
	 * address from the default 198.18.0.0/15 subnet. */
	CHECK(!is_default_synthetic(numeric));
	CHECK(dest.sin_addr.s_addr == inet_addr("127.0.0.1"));
	CHECK(ntohs(dest.sin_port) == strtoul(port, NULL, 10));

	fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd >= 0);
	check_udp_endpoint(fd);
	CHECK(sendto(fd, "localres-datagram", 17, 0, (struct sockaddr *)&dest,
	             sizeof(dest)) == 17);
	memset(&src, 0xAA, sizeof(src));
	srclen = sizeof(src);
	n = recvfrom(fd, buf, sizeof(buf), 0, (struct sockaddr *)&src, &srclen);
	CHECK(n == 17 && memcmp(buf, "localres-datagram", 17) == 0);
	/* The reply reports the destination as its source, direct or relayed
	 * (9.7). */
	CHECK(srclen == sizeof(struct sockaddr_in));
	CHECK(src.sin_family == AF_INET);
	CHECK(src.sin_port == dest.sin_port);
	CHECK(src.sin_addr.s_addr == dest.sin_addr.s_addr);
	CHECK(close(fd) == 0);
}

/* Stage 16.2: a datagram to a synthetic-subnet address no lookup ever mapped.
 * The send is accepted, the broker drops it by routing policy without an
 * application error frame and keeps the association open (8.3): the next
 * datagram, addressed to a properly resolved destination, still crosses the
 * relay on the same association and its reply reports the echo's real
 * address. An error frame or association teardown would surface here as
 * ECONNRESET instead of the expected reply. */
static void udp_unknown_synthetic(const char *host, const char *port) {
	struct sockaddr_in unknown =
	    udp_addr("198.18.0.100", (unsigned short)strtoul(port, NULL, 10));
	struct addrinfo hints = {0}, *res = NULL;
	struct sockaddr_in dest, src;
	char numeric[INET_ADDRSTRLEN];
	char buf[64];
	socklen_t srclen;
	ssize_t n;
	int fd;

	fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd >= 0);
	check_udp_endpoint(fd);
	CHECK(sendto(fd, "unknown-synthetic", 17, 0, (struct sockaddr *)&unknown,
	             sizeof(unknown)) == 17);
	hints.ai_family = AF_INET;
	hints.ai_socktype = SOCK_DGRAM;
	CHECK(getaddrinfo(host, port, &hints, &res) == 0);
	CHECK(res != NULL && res->ai_addrlen == sizeof(dest));
	dest = *(struct sockaddr_in *)res->ai_addr;
	freeaddrinfo(res);
	CHECK(inet_ntop(AF_INET, &dest.sin_addr, numeric, sizeof(numeric)) != NULL);
	/* dns.proxy: true must answer the shim with a synthetic address. */
	check_synthetic_prefix(numeric);
	CHECK(sendto(fd, "after-synthetic", 15, 0, (struct sockaddr *)&dest,
	             sizeof(dest)) == 15);
	memset(&src, 0xAA, sizeof(src));
	srclen = sizeof(src);
	n = recvfrom(fd, buf, sizeof(buf), 0, (struct sockaddr *)&src, &srclen);
	CHECK(n == 15 && memcmp(buf, "after-synthetic", 15) == 0);
	CHECK(srclen == sizeof(struct sockaddr_in));
	CHECK(src.sin_family == AF_INET);
	CHECK(src.sin_port == dest.sin_port);
	CHECK(src.sin_addr.s_addr == inet_addr("127.0.0.1"));
	CHECK(close(fd) == 0);
}

static void *worker(void *arg) {
	char **args = arg;
	for (int i = 0; i < 5; i++) exchange(address(args[0], args[1]));
	return NULL;
}

int main(int argc, char **argv) {
	/* Stage 12.7 exec'd child images run with their own argument shape
	 * (mode and inherited fd number only). */
	if (argc == 3 && (!strcmp(argv[1], "udp-exec-cloexec-child") ||
	                  !strcmp(argv[1], "udp-exec-noshim") ||
	                  !strcmp(argv[1], "udp-exec-child"))) {
		if (!strcmp(argv[1], "udp-exec-cloexec-child"))
			udp_exec_cloexec_child(argv[2]);
		else if (!strcmp(argv[1], "udp-exec-noshim"))
			udp_exec_noshim_child(argv[2]);
		else
			udp_exec_shim_child(argv[2]);
		puts("OK");
		return 0;
	}
	CHECK(argc == 4);
	const char *mode = argv[1], *host = argv[2], *port = argv[3];
	const char *control_socket = getenv("PXY_SOCKET");
	printf("socket=%s\n", control_socket ? control_socket : "");
	fflush(stdout);
	if (!strcmp(mode, "detached")) {
		/* Detach like a daemon: fork, close every inherited extra
		 * descriptor (including pxy's lifetime pipe/connection), exec a
		 * fresh shim image, and let the launcher process exit first. */
		pid_t child = fork();
		CHECK(child >= 0);
		if (child == 0) {
			CHECK(setsid() >= 0 || errno == EPERM);
			CHECK(setenv("PXY_TEST_DETACHED_CHILD", "1", 1) == 0);
#ifdef SYS_close_range
			if (syscall(SYS_close_range, 3U, ~0U, 0U) < 0) {
				CHECK(errno == ENOSYS);
				long max = sysconf(_SC_OPEN_MAX);
				for (int fd = 3; fd < max; fd++)
					(void)syscall(SYS_close, fd);
			}
#else
			long max = sysconf(_SC_OPEN_MAX);
			for (int fd = 3; fd < max; fd++)
				(void)syscall(SYS_close, fd);
#endif
			execl(argv[0], argv[0], "connect", host, port, (char *)NULL);
			_exit(127);
		}
		_exit(0);
	} else if (!strcmp(mode, "connect") &&
	           getenv("PXY_TEST_DETACHED_CHILD") != NULL) {
		/* Give the parent and its broker lifetime pipe time to disappear
		 * before the fresh shim image uses the network. */
		usleep(200000);
		exchange(address(host, port));
	} else if (!strcmp(mode, "dns")) {
		struct sockaddr_in addr = address(host, port);
		char name[256], numeric[256];
		CHECK(getnameinfo((struct sockaddr *)&addr, sizeof(addr), name, sizeof(name), NULL, 0, 0) == 0);
		CHECK(strcmp(name, host) == 0);
		CHECK(getnameinfo((struct sockaddr *)&addr, sizeof(addr), numeric, sizeof(numeric), NULL, 0, NI_NUMERICHOST) == 0);
		CHECK(is_default_synthetic(numeric));
		struct hostent *he = gethostbyname(host);
		CHECK(he && he->h_length == 4 && memcmp(he->h_addr_list[0], &addr.sin_addr, 4) == 0);
		he = gethostbyaddr(&addr.sin_addr, 4, AF_INET);
		CHECK(he && strcmp(he->h_name, host) == 0);
		struct addrinfo hints = {0}, *res = NULL;
		hints.ai_family = AF_INET6;
		CHECK(getaddrinfo(host, port, &hints, &res) != 0);
		hints.ai_family = AF_INET;
		hints.ai_flags = AI_NUMERICHOST;
		CHECK(getaddrinfo(host, port, &hints, &res) != 0);
		hints.ai_flags = AI_PASSIVE;
		CHECK(getaddrinfo(NULL, port, &hints, &res) == 0);
		freeaddrinfo(res);
	} else if (!strcmp(mode, "fork")) {
		int pipefd[2];
		CHECK(pipe(pipefd) == 0);
		pid_t child = fork();
		CHECK(child >= 0);
		if (child == 0) {
			close(pipefd[0]);
			struct sockaddr_in addr = address(host, port);
			CHECK(write(pipefd[1], &addr, sizeof(addr)) == sizeof(addr));
			_exit(0);
		}
		close(pipefd[1]);
		struct sockaddr_in addr;
		CHECK(read(pipefd[0], &addr, sizeof(addr)) == sizeof(addr));
		close(pipefd[0]);
		int status;
		CHECK(waitpid(child, &status, 0) == child && status == 0);
		exchange(addr);
	} else if (!strcmp(mode, "threads")) {
		pthread_t threads[8];
		for (int i = 0; i < 8; i++) CHECK(pthread_create(&threads[i], NULL, worker, argv + 2) == 0);
		for (int i = 0; i < 8; i++) CHECK(pthread_join(threads[i], NULL) == 0);
	} else if (!strcmp(mode, "exec")) {
		struct sockaddr_in addr = address(host, port);
		char numeric[16];
		CHECK(inet_ntop(AF_INET, &addr.sin_addr, numeric, sizeof(numeric)));
		execl(argv[0], argv[0], "connect", numeric, port, (char *)NULL);
		CHECK(0);
	} else if (!strcmp(mode, "udp-socket")) {
		udp_sockets();
	} else if (!strcmp(mode, "udp-threads")) {
		udp_threads();
	} else if (!strcmp(mode, "udp-reuse")) {
		udp_reuse();
	} else if (!strcmp(mode, "udp-reuse2")) {
		udp_reuse2(host, port);
	} else if (!strcmp(mode, "udp-dup")) {
		udp_dup();
	} else if (!strcmp(mode, "udp-close")) {
		udp_close(host, port);
	} else if (!strcmp(mode, "udp-fork")) {
		udp_fork(host, port);
	} else if (!strcmp(mode, "udp-exec")) {
		udp_exec(argv[0]);
	} else if (!strcmp(mode, "udp-connect")) {
		udp_connect_state();
	} else if (!strcmp(mode, "udp-names")) {
		udp_names();
	} else if (!strcmp(mode, "udp-bind")) {
		udp_bind_ops(host, port);
	} else if (!strcmp(mode, "udp-bind-wildcard")) {
		udp_bind_wildcard(host, port);
	} else if (!strcmp(mode, "udp-bind-eaddrinuse")) {
		udp_bind_eaddrinuse(host, port);
	} else if (!strcmp(mode, "udp-bind-eaddrnotavail")) {
		udp_bind_eaddrnotavail();
	} else if (!strcmp(mode, "udp-bind-errors")) {
		udp_bind_errors(host, port);
	} else if (!strcmp(mode, "udp-bind-auto")) {
		udp_bind_auto(host, port);
	} else if (!strcmp(mode, "udp-bind-only")) {
		udp_bind_only();
	} else if (!strcmp(mode, "udp-sockopts")) {
		udp_sockopts();
	} else if (!strcmp(mode, "udp-send")) {
		udp_send_ops(host, port);
	} else if (!strcmp(mode, "udp-recv")) {
		udp_recv_ops(host, port);
	} else if (!strcmp(mode, "udp-msg")) {
		udp_msg_ops(host, port);
	} else if (!strcmp(mode, "udp-rw")) {
		udp_rw_ops(host, port);
	} else if (!strcmp(mode, "udp-files-rpc")) {
		udp_files_rpc();
	} else if (!strcmp(mode, "udp-peek")) {
		udp_peek_ops(host, port);
	} else if (!strcmp(mode, "udp-trunc")) {
		udp_trunc_ops(host, port);
	} else if (!strcmp(mode, "udp-dontwait")) {
		udp_dontwait_ops(host, port);
	} else if (!strcmp(mode, "udp-nonblock")) {
		udp_nonblock_ops(host, port);
	} else if (!strcmp(mode, "udp-poll")) {
		udp_poll_ops(host, port);
	} else if (!strcmp(mode, "udp-epoll")) {
		udp_epoll_ops(host, port);
	} else if (!strcmp(mode, "udp-mmsg")) {
		udp_mmsg_ops(host, port);
	} else if (!strcmp(mode, "udp-limit")) {
		udp_limit_ops(host, port);
	} else if (!strcmp(mode, "udp-zero")) {
		udp_zero_ops(host, port);
	} else if (!strcmp(mode, "udp-short")) {
		udp_short_ops(host, port);
	} else if (!strcmp(mode, "udp-noecho")) {
		udp_noecho_ops(host, port);
	} else if (!strcmp(mode, "udp-drop")) {
		udp_drop_ops(host, port);
	} else if (!strcmp(mode, "udp-recover")) {
		udp_recover_ops(host, port);
	} else if (!strcmp(mode, "udp-broker-death")) {
		udp_broker_death(host, port);
	} else if (!strcmp(mode, "udp-connected")) {
		udp_connected_ops(host, port);
	} else if (!strcmp(mode, "udp-unconnected")) {
		udp_unconnected_ops(host, port);
	} else if (!strcmp(mode, "udp-hostname")) {
		udp_hostname(host, port);
	} else if (!strcmp(mode, "udp-dns-tcp-hostname")) {
		udp_dns_tcp_hostname(host, port);
	} else if (!strcmp(mode, "udp-dns-tcp-literal")) {
		udp_dns_tcp_literal(host, port);
	} else if (!strcmp(mode, "udp-connected-hostname")) {
		udp_connected_hostname(host, port);
	} else if (!strcmp(mode, "udp-localres")) {
		udp_localres(host, port);
	} else if (!strcmp(mode, "udp-unknown-synthetic")) {
		udp_unknown_synthetic(host, port);
	} else if (!strcmp(mode, "udp-socket-fail")) {
		udp_fail(atoi(host));
	} else {
		exchange(address(host, port));
	}
	puts("OK");
	return 0;
}
