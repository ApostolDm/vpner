# Build vpner

[Home](../README.md) · [Install on Keenetic](keenetic.md) · [Русский](development.ru.md)

Run these commands on your computer from the repository root with Go 1.25.4 or newer. When pairing the CLI with a published package, use the source from the same release.

## vpnerctl

Choose `GOARCH` based on the output of `opkg print-architecture` on the router.

| Entware | GOARCH |
| --- | --- |
| `mipsel-3.4` | `mipsle` |
| `mips-3.4` | `mips` |
| `aarch64-3.10` or `aarch64-3.10_kn` | `arm64` |

For example, build for `mipsel-3.4` on Linux or macOS with this command.

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=mipsle go build -o vpnerctl ./cmd/vpnerctl
```

Copy the resulting `vpnerctl` to `/tmp/vpnerctl` on the router and continue [installation](keenetic.md#2-install-both-files-in-entware). To replace just the CLI, copy it to `/opt/bin/vpnerctl` and set permissions to `755`.

## Entware package

Set `ARCH_LIST` to the Go architecture followed by a colon and the Entware architecture. The script recreates `build/` and replaces compiled binaries in the repository root.

```sh
ARCH_LIST="arm64:aarch64-3.10_kn" bash ./make.sh </dev/null
```

The resulting `build/*.ipk` contains the service, [configuration template](../vpner.yaml) and Keenetic event hooks. Build `vpnerctl` separately.

## Checks

```sh
go build ./...
go test ./...
go vet ./...
```

Network tests require Docker. The [test-guard.sh](../scripts/test-guard.sh) script tests the kill switch and IP sets in an isolated container.

```sh
./scripts/test-guard.sh
```

Use the command below to benchmark rule matching and the DNS cache. For `ipset` measurements, run `VPNER_BENCH=1 ./scripts/test-guard.sh`.

```sh
go test -run '^$' -bench 'Benchmark(MatchDomain|AnswerCache)' -benchmem ./internal/firewall ./internal/resolver
```
