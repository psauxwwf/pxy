# AGENTS Instructions

Follow the Go repository conventions: thin `cmd`, private `internal`, packages
named by responsibility, constructors for dependencies, and `Taskfile.yml` as the
single entry point for build/check/test.

## Project-specific deviations

- **Linux only, native build:** the Go launcher is static and embeds preload
  shims built separately in Debian 10-14 containers (`task libs`); `pxy setup`
  installs the matching shim for the host glibc. The preload shim is a separate
  C shared library that must match the target libc and architecture. Do not
  cross-compile `GOOS`/`GOARCH` away from the host compiler.
- **CLI completion:** Fang's generated `completion` and `man` commands are
  disabled deliberately because those names can be real programs launched
  through the proxy. `setup` and `check` are reserved subcommands; keep Cobra's
  default `help` command from shadowing a program named `help`. `_pxy` is
  generated separately from Cobra metadata, and check flags stay with Cobra.
  `check` tests each proxy separately against a public OVH 1 MiB endpoint unless
  `--url` overrides it, then comments failures in the source YAML. Endpoint
  failures can disable working proxies, and the result can be invalid if too few
  proxies remain. Do not run it against a user's configuration in tests.
- **Module name:** `pxy` matches the app, binary and repository name.
- **Build tools:** `task build` requires binutils (`strip`, `objcopy`) and a C11
  compiler in addition to Go; `task libs` requires Docker. Docker builds use the
  same tasks and run non-root.
- **Environment:** user configuration uses `PXY_*` and `PXY_DNS_SERVER`;
  `.env.example` only lists example values and is not loaded by the binary.

## Workflow

- `task check` — `go vet`, `go fmt`, `go fix`, and C syntax check.
- `task test` — build, then tests and race tests.
- `task build` — static Go binary, native host C shim, and zsh completion in `bin/`.
- `task libs` — rebuild embedded Debian 10–14 shims in `internal/shim/libs/`.
- `task release VERSION=vX.Y.Z` — rebuild shims, package, and publish a GitHub release.
- Commit messages use Conventional Commits.
