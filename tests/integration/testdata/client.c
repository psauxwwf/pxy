#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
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

static struct sockaddr_in udp_addr(const char *host, unsigned short port) {
	struct sockaddr_in addr = {0};
	addr.sin_family = AF_INET;
	addr.sin_port = htons(port);
	CHECK(inet_pton(AF_INET, host, &addr.sin_addr) == 1);
	return addr;
}

static struct sockaddr_in resolve_udp_dest(const char *host, const char *port) {
	struct addrinfo hints = {0}, *res = NULL;
	struct sockaddr_in dest;

	hints.ai_family = AF_INET;
	hints.ai_socktype = SOCK_DGRAM;
	CHECK(getaddrinfo(host, port, &hints, &res) == 0);
	CHECK(res != NULL && res->ai_addrlen == sizeof(dest));
	dest = *(struct sockaddr_in *)res->ai_addr;
	freeaddrinfo(res);
	CHECK(ntohs(dest.sin_port) == strtoul(port, NULL, 10));
	return dest;
}

/* The default synthetic DNS range is 198.18.0.0/15. */
static int is_default_synthetic(const char *numeric) {
	return strncmp(numeric, "198.18.", 7) == 0 ||
	       strncmp(numeric, "198.19.", 7) == 0;
}

static void check_synthetic_prefix(const char *numeric) {
	const char *prefix = getenv("PXY_TEST_SYNTHETIC_PREFIX");
	if (prefix == NULL) {
		CHECK(is_default_synthetic(numeric));
		return;
	}
	CHECK(strncmp(numeric, prefix, strlen(prefix)) == 0);
}

static void check_source(const struct sockaddr_in *src, socklen_t srclen,
                         const struct sockaddr_in *dest) {
	CHECK(srclen == sizeof(struct sockaddr_in));
	CHECK(src->sin_family == AF_INET);
	CHECK(src->sin_port == dest->sin_port);
	CHECK(src->sin_addr.s_addr == dest->sin_addr.s_addr);
}

/* Creating a UDP socket must not require broker activation or proxy access. */
static void udp_sockets(void) {
	for (int i = 0; i < 8; i++) {
		int type = SOCK_DGRAM;
		if (i % 2)
			type |= SOCK_NONBLOCK;
		if (i % 4 >= 2)
			type |= SOCK_CLOEXEC;
		int fd = socket(AF_INET, type, 0);
		CHECK(fd >= 0);
		CHECK(close(fd) == 0);
	}
}

/* A port other than 53 stays a native libc UDP socket even before activation
 * and therefore works without any broker or proxy. */
static void udp_native_ops(const char *host, const char *port) {
	const char *payload = "native-non53";
	size_t len = strlen(payload);
	struct sockaddr_in dest = udp_addr(host, (unsigned short)strtoul(port, NULL, 10));
	struct sockaddr_in src = {0};
	char buf[64];
	socklen_t srclen = sizeof(src);
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd >= 0);
	CHECK(sendto(fd, payload, len, 0, (struct sockaddr *)&dest,
	             sizeof(dest)) == (ssize_t)len);
	ssize_t n = recvfrom(fd, buf, sizeof(buf), 0, (struct sockaddr *)&src, &srclen);
	CHECK(n == (ssize_t)len && memcmp(buf, payload, len) == 0);
	check_source(&src, srclen, &dest);
	CHECK(close(fd) == 0);
}

/* Connected port-53 UDP socket: connect() activates the association and
 * send()/recv() exchange one DNS-over-TCP framed datagram. */
static void udp_send_ops(const char *host, const char *port) {
	struct sockaddr_in dest = resolve_udp_dest(host, port);
	const char *payload = "dns-over-tcp-send";
	size_t len = strlen(payload);
	char buf[64];
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd >= 0);
	CHECK(connect(fd, (struct sockaddr *)&dest, sizeof(dest)) == 0);
	CHECK(send(fd, payload, len, 0) == (ssize_t)len);
	CHECK(recv(fd, buf, sizeof(buf), 0) == (ssize_t)len);
	CHECK(memcmp(buf, payload, len) == 0);
	CHECK(close(fd) == 0);
}

/* Unconnected port-53 UDP socket via sendto()/recvfrom(). */
static void udp_recv_ops(const char *host, const char *port) {
	struct sockaddr_in dest = resolve_udp_dest(host, port);
	const char *payload = "dns-over-tcp-recvfrom";
	size_t len = strlen(payload);
	struct sockaddr_in src = {0};
	char buf[64];
	socklen_t srclen = sizeof(src);
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd >= 0);
	CHECK(sendto(fd, payload, len, 0, (struct sockaddr *)&dest,
	             sizeof(dest)) == (ssize_t)len);
	CHECK(recvfrom(fd, buf, sizeof(buf), 0, (struct sockaddr *)&src,
	               &srclen) == (ssize_t)len);
	CHECK(memcmp(buf, payload, len) == 0);
	check_source(&src, srclen, &dest);
	CHECK(close(fd) == 0);
}

/* Unconnected port-53 UDP socket via sendmsg()/recvmsg() with gathered and
 * scattered iovecs. */
static void udp_msg_ops(const char *host, const char *port) {
	struct sockaddr_in dest = resolve_udp_dest(host, port);
	const char *first = "dns-over-";
	const char *second = "tcp-sendmsg";
	size_t first_len = strlen(first), second_len = strlen(second);
	size_t len = first_len + second_len;
	struct iovec out_iov[2] = {
		{(void *)first, first_len},
		{(void *)second, second_len},
	};
	struct msghdr out = {0};
	out.msg_name = &dest;
	out.msg_namelen = sizeof(dest);
	out.msg_iov = out_iov;
	out.msg_iovlen = 2;

	struct sockaddr_in src = {0};
	char buf[64];
	struct iovec in_iov = {buf, sizeof(buf)};
	struct msghdr in = {0};
	in.msg_name = &src;
	in.msg_namelen = sizeof(src);
	in.msg_iov = &in_iov;
	in.msg_iovlen = 1;

	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd >= 0);
	CHECK(sendmsg(fd, &out, 0) == (ssize_t)len);
	CHECK(recvmsg(fd, &in, 0) == (ssize_t)len);
	CHECK(memcmp(buf, first, first_len) == 0);
	CHECK(memcmp(buf + first_len, second, second_len) == 0);
	check_source(&src, in.msg_namelen, &dest);
	CHECK(close(fd) == 0);
}

/* DNS-over-TCP through an ordinary CONNECT chain: the application still uses
 * a UDP socket addressed to the synthetic IPv4 for a hostname on port 53, but
 * the broker tunnels one framed DNS message over TCP. With no relay-reported
 * source, the reply keeps the synthetic hostname address as its source while
 * preserving the destination port. */
static void udp_dns_tcp_hostname(const char *host, const char *port) {
	struct sockaddr_in dest = resolve_udp_dest(host, port);
	char numeric[INET_ADDRSTRLEN];
	const char *payload = "dns-over-tcp-hostname";
	size_t len = strlen(payload);
	struct sockaddr_in src = {0};
	char buf[64];
	socklen_t srclen = sizeof(src);
	int fd;

	CHECK(inet_ntop(AF_INET, &dest.sin_addr, numeric, sizeof(numeric)) != NULL);
	check_synthetic_prefix(numeric);

	fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd >= 0);
	CHECK(sendto(fd, payload, len, 0, (struct sockaddr *)&dest,
	             sizeof(dest)) == (ssize_t)len);
	CHECK(recvfrom(fd, buf, sizeof(buf), 0, (struct sockaddr *)&src,
	               &srclen) == (ssize_t)len);
	CHECK(memcmp(buf, payload, len) == 0);
	check_source(&src, srclen, &dest);
	CHECK(close(fd) == 0);
}

/* DNS-over-TCP to a literal IPv4 on port 53 after DNAT in the broker: the
 * reply must report the pre-DNAT literal destination as its source because
 * reverse DNAT maps the rewritten response source back before delivery. */
static void udp_dns_tcp_literal(const char *host, const char *port) {
	struct sockaddr_in dest = udp_addr(host, (unsigned short)strtoul(port, NULL, 10));
	const char *payload = "dns-over-tcp-literal";
	size_t len = strlen(payload);
	struct sockaddr_in src = {0};
	char buf[64];
	socklen_t srclen = sizeof(src);
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd >= 0);
	CHECK(sendto(fd, payload, len, 0, (struct sockaddr *)&dest,
	             sizeof(dest)) == (ssize_t)len);
	CHECK(recvfrom(fd, buf, sizeof(buf), 0, (struct sockaddr *)&src,
	               &srclen) == (ssize_t)len);
	CHECK(memcmp(buf, payload, len) == 0);
	check_source(&src, srclen, &dest);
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
	} else if (!strcmp(mode, "udp-native")) {
		udp_native_ops(host, port);
	} else if (!strcmp(mode, "udp-send")) {
		udp_send_ops(host, port);
	} else if (!strcmp(mode, "udp-recv")) {
		udp_recv_ops(host, port);
	} else if (!strcmp(mode, "udp-msg")) {
		udp_msg_ops(host, port);
	} else if (!strcmp(mode, "udp-dns-tcp-hostname")) {
		udp_dns_tcp_hostname(host, port);
	} else if (!strcmp(mode, "udp-dns-tcp-literal")) {
		udp_dns_tcp_literal(host, port);
	} else {
		exchange(address(host, port));
	}
	puts("OK");
	return 0;
}
