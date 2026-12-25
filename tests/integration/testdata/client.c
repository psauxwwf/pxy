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

/* The default synthetic DNS range is 198.18.0.0/15. */
static int is_default_synthetic(const char *numeric) {
	return strncmp(numeric, "198.18.", 7) == 0 ||
	       strncmp(numeric, "198.19.", 7) == 0;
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
	} else {
		exchange(address(host, port));
	}
	puts("OK");
	return 0;
}
