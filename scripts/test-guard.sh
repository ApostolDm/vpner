#!/bin/sh
# Run the packet test in a throwaway Linux network namespace only.
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
arch=$(docker info --format '{{.Architecture}}')
case "$arch" in
  aarch64|arm64) arch=arm64 ;;
  x86_64|amd64) arch=amd64 ;;
esac
GOOS=linux GOARCH="$arch" CGO_ENABLED=0 go test -buildvcs=false -c -o "$tmp/guard.test" ./internal/firewall
image=${VPNER_TEST_IMAGE:-vpner-net-test:local}
if [ -z "${VPNER_TEST_IMAGE:-}" ]; then
  docker build -t "$image" - <<'DOCKERFILE'
FROM alpine:3.23
RUN apk add --no-cache iptables ip6tables ipset iproute2
DOCKERFILE
fi
set -- -test.run '^Test(Guard|IPSet)Netns$' -test.v -test.timeout=90s
if [ "${VPNER_BENCH:-0}" = 1 ]; then
  set -- "$@" -test.bench '^BenchmarkKernelIPSet$' -test.benchmem
fi
docker run --rm --network none --cap-add NET_ADMIN \
  --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv4.conf.all.accept_local=1 \
  --sysctl net.ipv4.conf.all.rp_filter=0 --sysctl net.ipv4.conf.default.rp_filter=0 \
  -e VPNER_TEST_NETNS=1 -v "$tmp:/test:ro" "$image" \
  /test/guard.test "$@"
