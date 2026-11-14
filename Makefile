# Compatibility entry points; Taskfile.yml is the build source of truth.
prefix ?= /usr/local
DESTDIR ?=

.PHONY: all check test install clean
all:
	task build PREFIX="$(prefix)"
check:
	task check
test:
	task test
install:
	task install PREFIX="$(prefix)" DESTDIR="$(DESTDIR)"
clean:
	rm -f bin/proxychains4 bin/proxychains bin/proxyresolv bin/libproxychains.so.4
