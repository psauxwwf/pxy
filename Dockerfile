FROM golang:1.27-bookworm

ENV CGO_ENABLED=0
WORKDIR /proxychains

# The Go executable is static; the small preload library must match the target
# application's libc. Build in Debian for glibc applications.
RUN go install github.com/go-task/task/v3/cmd/task@v3.54.0

COPY . .

CMD ["task", "package"]
