#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <sys/stat.h>
#include <sys/syscall.h>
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
	} else if (!strcmp(mode, "udp-socket-fail")) {
		udp_fail(atoi(host));
	} else {
		exchange(address(host, port));
	}
	puts("OK");
	return 0;
}
