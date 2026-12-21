FROM golang:1.27-bookworm

ENV CGO_ENABLED=0 HOME=/tmp
WORKDIR /proxychains

# The Go executable is static; the small preload library must match the target
# application's libc. Build in Debian for glibc applications.
RUN apt-get update \
    && apt-get install -y --no-install-recommends binutils \
    && rm -rf /var/lib/apt/lists/* \
    && go install github.com/go-task/task/v3/cmd/task@v3.54.0

COPY go.mod go.sum ./
RUN go mod download
COPY Taskfile.yml ./
COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY tests/ ./tests/
COPY src/ ./src/
COPY proxychains.yaml ./

RUN chmod 0777 /proxychains
USER 65532:65532

CMD ["task", "package"]
