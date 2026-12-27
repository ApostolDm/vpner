# Build vpner

[Home](../README.md) · [Install on Keenetic](keenetic.md) · [Русский](development.ru.md)

Run these commands on your computer from the repository root with Go 1.25.4 or newer. When pairing the CLI with a published package, use the source from the same release.

## Entware packages

Install Go and [UPX](https://github.com/upx/upx/releases) to build the full set. Specify the Go architecture and the Entware name from `opkg print-architecture`. The script keeps other builds in `build/`. It replaces packages with matching filenames and the compiled service files in the repository root.

Local builds use the UPX installed on your computer. To match a release build, check `upx --version` against the [version pinned in GitHub Actions](../.github/actions/setup-upx/action.yml).

```sh
ARCH_LIST="arm64:aarch64-3.10_kn" ./make.sh
```

Find all four [IPK variants](keenetic.md#1-choose-one-package) in `build/`. Without UPX the script builds the two uncompressed variants. Set `IPK_VARIANTS` to select a subset. Explicitly requesting compression without UPX stops the build.

```sh
IPK_VARIANTS="plain cli" ARCH_LIST="mipsle:mipsel-3.4" ./make.sh
IPK_VARIANTS="cli-upx" UPX_ARGS=-3 ARCH_LIST="arm64:aarch64-3.10_kn" ./make.sh
```

All variants install the `vpnerd` package, [configuration template](../vpner.yaml) and Keenetic hooks. The `vpnerhookcli` command and bundled `vpnerctl` share the service executable. The selected variant is stored in `/opt/etc/vpner/ipk-variant`.

## vpnerctl

For `plain` and `upx`, install a separate CLI if you want to manage vpner on the router. Choose the file from the same [release](https://github.com/ApostolDm/vpner/releases).

| Entware | Standalone CLI | GOARCH |
| --- | --- | --- |
| `mipsel-3.4` | `vpnerctl-linux-mipsle` | `mipsle` |
| `mips-3.4` | `vpnerctl-linux-mips` | `mips` |
| `aarch64-3.10` or `aarch64-3.10_kn` | `vpnerctl-linux-arm64` | `arm64` |

To build the CLI yourself, for example for `mipsel-3.4`, run this command on your computer.

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=mipsle GOMIPS=softfloat go build -trimpath -tags grpcnotrace -ldflags="-s -w" -o vpnerctl ./cmd/vpnerctl
```

Copy the CLI to the router as `/tmp/vpnerctl`. Run the following in Entware only when using a service-only package.

```sh
cp /tmp/vpnerctl /opt/bin/vpnerctl.new
chmod 755 /opt/bin/vpnerctl.new
mv -f /opt/bin/vpnerctl.new /opt/bin/vpnerctl
vpnerctl --version
```

## Checks

```sh
go build ./...
go test -race ./...
go vet ./...
```

Network tests require Docker. The [test-guard.sh](../scripts/test-guard.sh) script tests the kill switch and IP sets in an isolated container. A second container starts the daemon, changes rules via the CLI and checks route recovery after a restart. Both containers run without external network access.

```sh
./scripts/test-guard.sh
```

The script also checks that a failed rules file write leaves the active route in place. To test VLESS traffic, supply a Linux Xray executable built for the Docker host's architecture. The script runs both ends of the connection and an echo service inside the container. It checks TCP traffic before and after a profile update and a daemon restart.

```sh
VPNER_TEST_XRAY=/path/to/linux/xray ./scripts/test-guard.sh
```

The command below benchmarks rule matching, IP set maintenance, DNS caching, interface loading, log processing and Xray duplicate detection. For `ipset` measurements, run `VPNER_BENCH=1 ./scripts/test-guard.sh`.

```sh
go test -run '^$' -bench 'Benchmark(MatchDomain|Maintenance|AnswerCache|ResolveTrackedInterfaces|StreamFragments|CheckDuplicate)' -benchmem \
  ./internal/firewall ./internal/resolver ./internal/netif ./internal/logx ./internal/proxy
```

## Regenerate gRPC bindings

To reproduce the checked-in files, make sure `protoc 29.3`, `protoc-gen-go 1.36.11` and `protoc-gen-go-grpc 1.5.1` are on your `PATH`. After changing a schema, run this command from the repository root.

```sh
go run ./tools/regenerate-proto
```

Include `option go_package` in new schemas. A failed generator leaves the existing files intact. After deleting a schema, check `internal/grpc/` and remove obsolete generated files manually.
