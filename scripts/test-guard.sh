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

# Exercise the packaged entry points together in a fresh namespace. Only the
# container sees the synthetic router state and the test administration socket.
GOOS=linux GOARCH="$arch" CGO_ENABLED=0 go build -buildvcs=false -tags withcli,grpcnotrace -o "$tmp/vpnerd" ./cmd/vpnerd
if [ -n "${VPNER_TEST_XRAY:-}" ]; then
  cp "$VPNER_TEST_XRAY" "$tmp/xray"
  chmod 755 "$tmp/xray"
fi
docker run --rm -i --network none --cap-add NET_ADMIN \
  -v "$tmp:/test:ro" -v "$PWD/vpner.yaml:/config.yaml:ro" "$image" sh -eu <<'ROUTER'
mkdir -p /opt/etc/vpner
ln -s /test/vpnerd /tmp/vpnerctl
ln -s /test/vpnerd /tmp/vpnerhookcli
export PATH="/test:/tmp:$PATH"
ip link add br0 type dummy
ip link set br0 up
ip link add wg0 type dummy
ip link set wg0 up
cat > /opt/etc/vpner/vpn_interfaces.yaml <<'YAML'
interfaces:
  Wireguard0:
    type: Wireguard
    system_name: wg0
    status: up
YAML

start_daemon() {
  /test/vpnerd -c /config.yaml &
  daemon=$!
  for _ in $(seq 1 50); do
    kill -0 "$daemon"
    if [ -S /tmp/vpner.sock ] && vpnerctl dns status | grep -q RUNNING; then
      return 0
    fi
    sleep 0.1
  done
  echo "daemon failed to start" >&2
  exit 1
}
stop_daemon() {
  kill -TERM "$daemon"
  wait "$daemon"
  test ! -e /tmp/vpner.sock
}

# A non-empty directory rejects both rename and removal, even as root.
reject_write() {
  state="/opt/etc/vpner/$1"
  expected=$2
  shift 2
  mv "$state" "$state.saved"
  mkdir "$state"
  touch "$state/busy"
  if vpnerctl "$@" >/tmp/write.log 2>&1; then
    echo "ignored a failed write to $state" >&2
    exit 1
  fi
  grep -Fq "$expected" /tmp/write.log
  rm "$state/busy"
  rmdir "$state"
  mv "$state.saved" "$state"
}

start_daemon
if timeout 5 /test/vpnerd -c /config.yaml >/tmp/second.log 2>&1; then
  echo "second daemon took over an active socket" >&2
  exit 1
fi
grep -Fq 'already in use' /tmp/second.log
vpnerctl dns restart
vpnerctl unblock add --chain Wireguard0 203.0.113.1
vpnerctl unblock add --chain Wireguard0 '*.example.org'
ip rule show > /tmp/marks
grep -q fwmark /tmp/marks
reject_write vpner_unblock.yaml 'Failed to delete unblock chain' interface del Wireguard0
ip rule show | cmp /tmp/marks -
vpnerctl unblock list | grep -F '203.0.113.1'
vpnerctl route all Wireguard0
vpnerhookcli --family ipv4 --table mangle
vpnerctl route status | grep -F 'route: all via Wireguard0 (Wireguard), active'
if vpnerctl interface del Wireguard0 >/tmp/delete.log 2>&1; then
  echo "deleted the active default route" >&2
  exit 1
fi
grep -Fq 'is the default route' /tmp/delete.log
stop_daemon
start_daemon
reject_write vpner_default_route.yaml 'Failed to clear default route state' route split
vpnerctl route status | grep -F 'route: all via Wireguard0 (Wireguard), active'
vpnerctl unblock list | grep -F '*.example.org'
vpnerctl route split
vpnerctl unblock del '*.example.org'
vpnerctl interface del Wireguard0
vpnerctl status | grep -F 'unblock rules: 0'

# Optional, using a local Linux binary matching the Docker host architecture.
if [ -x /test/xray ]; then
  id=00000000-0000-4000-8000-000000000001
  cat >/tmp/server.json <<EOF
{
  "log":{"loglevel":"warning"},
  "inbounds":[{"listen":"127.0.0.1","port":24000,"protocol":"vless",
    "settings":{"clients":[{"id":"$id"}],"decryption":"none"}}],
  "outbounds":[{"protocol":"freedom","settings":{
    "redirect":"127.0.0.1:24001",
    "finalRules":[{"action":"allow","ip":["127.0.0.1"],"port":"24001"}]}}]
}
EOF
  xray run -config /tmp/server.json &
  xray_pid=$!
  nc -lk -s 127.0.0.1 -p 24001 -e /bin/cat &
  echo_pid=$!
  link="vless://$id@127.0.0.1:24000?security=none&type=tcp&encryption=none"
  vpnerctl --timeout 15s xray create "$link" --autorun
  kill -0 "$xray_pid" "$echo_pid"
  vpnerctl xray list | grep running
  vpnerctl xray test xray1 | grep -F 'config:  OK'
  vpnerctl unblock add --chain xray1 '*.vpn.example'
  reject_write vpner_unblock.yaml 'Failed to delete unblock chain' xray delete xray1
  vpnerctl xray status xray1
  vpnerctl route all xray1
  vpnerctl route status | grep 'all via xray1 (Xray), active'
  port=$(sed -n 's/.*"inbound_port": \([0-9]*\).*/\1/p' /opt/etc/vpner/xray/xray1.meta.json)
  test -n "$port"
  # Send a local TCP connection to the managed transparent inbound.
  # Only the VLESS server forwards the request to the loopback echo service.
  iptables -t nat -A OUTPUT -d 127.0.0.2 -p tcp --dport 24002 -j REDIRECT --to-ports "$port"
  check_tunnel() {
    result=$( (echo vpner-test; sleep 1) | timeout 6 nc -w 3 127.0.0.2 24002)
    test "$result" = vpner-test
  }
  check_tunnel
  vpnerctl --timeout 15s xray update xray1 "$link#updated"
  check_tunnel
  stop_daemon
  start_daemon
  vpnerctl route status | grep 'all via xray1 (Xray), active'
  vpnerctl unblock list | grep -F '*.vpn.example'
  check_tunnel
  vpnerctl xray stop xray1
  if vpnerctl route status >/tmp/inactive.log 2>&1; then
    echo "stopped Xray route is still active" >&2
    exit 1
  fi
  grep -Fq 'xray xray1 is stopped' /tmp/inactive.log
  vpnerctl route split
  vpnerctl xray delete xray1
  vpnerctl status | grep -F 'unblock rules: 0'
  kill "$echo_pid" "$xray_pid"
  echo "PASS Xray lifecycle and VLESS TCP echo"
fi
stop_daemon
echo "PASS daemon lifecycle and routing"
ROUTER
