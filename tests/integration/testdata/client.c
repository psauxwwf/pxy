#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netdb.h>
#include <pthread.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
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
		int domain = 0, socktype = 0;
		socklen_t size = sizeof(domain);
		CHECK(getsockopt(fds[i], SOL_SOCKET, SO_DOMAIN, &domain, &size) == 0);
		CHECK(domain == AF_UNIX);
		size = sizeof(socktype);
		CHECK(getsockopt(fds[i], SOL_SOCKET, SO_TYPE, &socktype, &size) == 0);
		CHECK(socktype == SOCK_SEQPACKET);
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

static void check_udp_endpoint(int fd) {
	int domain = 0, socktype = 0;
	socklen_t size = sizeof(domain);
	CHECK(getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &domain, &size) == 0);
	CHECK(domain == AF_UNIX);
	size = sizeof(socktype);
	CHECK(getsockopt(fd, SOL_SOCKET, SO_TYPE, &socktype, &size) == 0);
	CHECK(socktype == SOCK_SEQPACKET);
}

static void check_same_description(int a, int b) {
	struct stat sa, sb;
	CHECK(fstat(a, &sa) == 0);
	CHECK(fstat(b, &sb) == 0);
	CHECK(sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino);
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
		CHECK(dup2(work->shared, work->target) == work->target);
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

static struct sockaddr_in udp_addr(const char *host, unsigned short port) {
	struct sockaddr_in addr = {0};
	addr.sin_family = AF_INET;
	addr.sin_port = htons(port);
	CHECK(inet_pton(AF_INET, host, &addr.sin_addr) == 1);
	return addr;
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

static void *worker(void *arg) {
	char **args = arg;
	for (int i = 0; i < 5; i++) exchange(address(args[0], args[1]));
	return NULL;
}

int main(int argc, char **argv) {
	CHECK(argc == 4);
	const char *mode = argv[1], *host = argv[2], *port = argv[3];
	const char *control_socket = getenv("PXY_SOCKET");
	printf("socket=%s\n", control_socket ? control_socket : "");
	fflush(stdout);
	if (!strcmp(mode, "dns")) {
		struct sockaddr_in addr = address(host, port);
		char name[256], numeric[256];
		CHECK(getnameinfo((struct sockaddr *)&addr, sizeof(addr), name, sizeof(name), NULL, 0, 0) == 0);
		CHECK(strcmp(name, host) == 0);
		CHECK(getnameinfo((struct sockaddr *)&addr, sizeof(addr), numeric, sizeof(numeric), NULL, 0, NI_NUMERICHOST) == 0);
		CHECK(strncmp(numeric, "224.", 4) == 0);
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
	} else if (!strcmp(mode, "udp-connect")) {
		udp_connect_state();
	} else if (!strcmp(mode, "udp-send")) {
		udp_send_ops(host, port);
	} else if (!strcmp(mode, "udp-recv")) {
		udp_recv_ops(host, port);
	} else if (!strcmp(mode, "udp-msg")) {
		udp_msg_ops(host, port);
	} else if (!strcmp(mode, "udp-rw")) {
		udp_rw_ops(host, port);
	} else if (!strcmp(mode, "udp-socket-fail")) {
		udp_fail(atoi(host));
	} else {
		exchange(address(host, port));
	}
	puts("OK");
	return 0;
}
