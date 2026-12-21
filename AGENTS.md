# AGENTS Instructions

Follow the Go repository conventions: thin `cmd`, private `internal`, packages
named by responsibility, constructors for dependencies, and `Taskfile.yml` as the
single entry point for build/check/test.

## Project-specific deviations

- **Linux only, native build:** the Go launcher is static, but the preload shim
  is a separate C shared library that must match the target libc and
  architecture. Do not cross-compile `GOOS`/`GOARCH` away from the host compiler.
- **CLI completion:** Fang's generated `completion` and `man` commands are
  disabled deliberately because those names can be real programs launched
  through the proxy. `_proxychains4` is generated separately from Cobra metadata.
- **Module name:** `proxychains` is the historical module path for the
  `proxychains4` binary.
- **Build tools:** `task build` requires binutils (`strip`, `objcopy`) and a C11
  compiler in addition to Go. Docker builds use the same tasks and run non-root.
- **Environment:** user configuration uses `PROXYCHAINS_*` and `PROXY_DNS_SERVER`;
  `.env.example` only lists example values and is not loaded by the binary.

## Workflow

- `task check` — `go vet`, `go fmt`, `go fix`, and C syntax check.
- `task test` — build, then tests and race tests.
- `task build` — static Go binary, C shim, and zsh completion in `bin/`.
- `task release VERSION=vX.Y.Z` — build/package and publish a GitHub release.
- Commit messages use Conventional Commits.
