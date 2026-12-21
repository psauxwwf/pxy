FROM golang:1.27-bookworm

ENV CGO_ENABLED=0 HOME=/tmp GOCACHE=/tmp/go-build
WORKDIR /pxy

# The Go executable is static and embeds the Debian 10-14 preload shims built
# by `task libs`; this image only builds and packages the launcher.
RUN apt-get update \
    && apt-get install -y --no-install-recommends binutils \
    && rm -rf /var/lib/apt/lists/* \
    && go install github.com/go-task/task/v3/cmd/task@v3.54.0 \
    && chmod -R a+rwX /tmp/go-build

COPY go.mod go.sum ./
RUN go mod download
COPY Taskfile.yml ./
COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY tests/ ./tests/
COPY src/ ./src/
COPY pxy.yaml ./

RUN chmod 0777 /pxy
USER 65532:65532

CMD ["task", "package"]
