#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR=$(cd "$(dirname "$0")" && pwd)
BUILD_DIR="$ROOT_DIR/build"
PKG_NAME=${PKG_NAME:-vpnerd}
PKG_VERSION=${PKG_VERSION:-$(git describe --tags --always --dirty 2>/dev/null || echo "0.0.0")}
GOOS=${GOOS:-linux}
ARCH_LIST=${ARCH_LIST:-arm64}
INSTALL_PREFIX=${INSTALL_PREFIX:-/opt}
OPKG_DEPENDS=${OPKG_DEPENDS:-"xray-core, ipset, iptables"}
INIT_NAME=${INIT_NAME:-S95vpnerd}
UPX_ARGS=${UPX_ARGS:--3}
IPK_VARIANTS=${IPK_VARIANTS:-}
DEFAULT_OPKG_ARCH=${DEFAULT_OPKG_ARCH:-}
UNIVERSAL_IPK=${UNIVERSAL_IPK:-}
UNIVERSAL_ARCH=${UNIVERSAL_ARCH:-all}
TAR_BIN=${TAR_BIN:-tar}
TAR_FORMAT=${TAR_FORMAT:-ustar}
DEFAULT_BIN_OUT=""
HOOK_SCRIPT_NAME=${HOOK_SCRIPT_NAME:-50-vpner}

log() { printf '==> %s\n' "$*"; }

if [[ -z $IPK_VARIANTS ]]; then
  IPK_VARIANTS="plain cli"
  if command -v upx >/dev/null 2>&1; then
    IPK_VARIANTS+=" upx cli-upx"
  else
    log "UPX is unavailable. Building uncompressed packages only."
  fi
fi
read -r -a variants <<< "$IPK_VARIANTS"
read -r -a upx_flags <<< "$UPX_ARGS"
for variant in "${variants[@]}"; do
  case $variant in
    plain|cli) ;;
    upx|cli-upx)
      command -v upx >/dev/null 2>&1 || { echo "UPX is required for $variant" >&2; exit 1; } ;;
    *) echo "Unknown IPK variant: $variant" >&2; exit 1 ;;
  esac
done

export COPYFILE_DISABLE=1
# Router MIPS CPUs and UPX loaders cannot assume hardware floating point.
export GOMIPS=${GOMIPS:-softfloat}
mkdir -p "$BUILD_DIR"
STAGE_DIR=$(mktemp -d "$BUILD_DIR/.vpner.XXXXXXXX")
trap 'rm -r "$STAGE_DIR"' EXIT

# mv treats a directory (including a link to one) as a container, which
# would silently leave a different file than the advertised build output.
publish_file() {
  if [[ -d $2 ]]; then
    echo "Build output is a directory: $2" >&2
    return 1
  fi
  mv -f "$1" "$2"
}

publish_commands() {
  local bin=$1 suffix=$2
  cp "$bin" "$STAGE_DIR/daemon"
  ln -s "$PKG_NAME$suffix" "$STAGE_DIR/hook"
  publish_file "$STAGE_DIR/daemon" "$ROOT_DIR/$PKG_NAME$suffix"
  publish_file "$STAGE_DIR/hook" "$ROOT_DIR/vpnerhookcli$suffix"
}

render_postinst() {
  cat <<'POSTINST'
#!/bin/sh
set -e
VP_ROOT="__INSTALL_PREFIX__/etc/vpner"
CONF="$VP_ROOT/vpner.yaml"
EXAMPLE="$VP_ROOT/vpner.yaml.example"
INIT="__INSTALL_PREFIX__/etc/init.d/__INIT_NAME__"

mkdir -p "$VP_ROOT" "__INSTALL_PREFIX__/var/run"
if [ ! -f "$CONF" ] && [ -f "$EXAMPLE" ]; then
  cp "$EXAMPLE" "$CONF"
  chmod 600 "$CONF"
fi

POSTINST
  if [[ ${1:-} == universal ]]; then
    cat <<'POSTINST'
# Prefer Entware's ABI. Some little-endian routers report just "mips".
arch=""
if command -v opkg >/dev/null 2>&1; then
  arch=$(opkg print-architecture | awk '($2!="all" && $2!="noarch" && $3>max){max=$3; arch=$2} END{print arch}')
fi
[ -n "$arch" ] || arch=$(uname -m)
case "$arch" in
  *aarch64*|*arm64*) goarch=arm64 ;;
  *arm*) goarch=arm ;;
  *mips64le*|*mips64el*) goarch=mips64le ;;
  *mips64*) goarch=mips64 ;;
  *mipsel*|*mipsle*) goarch=mipsle ;;
  *mips*) goarch=mips ;;
  *x86_64*|*amd64*) goarch=amd64 ;;
  *i386*|*i486*|*i586*|*i686*) goarch=386 ;;
  *) echo "Unsupported architecture: $arch" >&2; exit 1 ;;
esac
if [ ! -x "$VP_ROOT/bins/vpnerd-$goarch" ]; then
  echo "No vpnerd binary for $goarch in $VP_ROOT/bins" >&2
  exit 1
fi
ln -sf "bins/vpnerd-$goarch" "$VP_ROOT/vpnerd"
POSTINST
  fi
  cat <<'POSTINST'
if [ -x "$INIT" ]; then
  echo "Use $INIT {start|stop|restart|status} to control vpnerd"
fi
exit 0
POSTINST
}

render_prerm() {
  cat <<'PRERM'
#!/bin/sh
INIT="__INSTALL_PREFIX__/etc/init.d/__INIT_NAME__"
if [ -x "$INIT" ]; then
  "$INIT" stop 2>/dev/null || true
fi
exit 0
PRERM
}

render_postrm() {
  cat <<'POSTRM'
#!/bin/sh
rm -f "__INSTALL_PREFIX__/var/run/vpnerd.pid"
exit 0
POSTRM
}

render_init_script() {
  cat <<'INIT'
#!/bin/sh

CMD=__INSTALL_PREFIX__/etc/vpner/vpnerd
CFG=__INSTALL_PREFIX__/etc/vpner/vpner.yaml
PIDFILE=__INSTALL_PREFIX__/var/run/vpnerd.pid
CRASHLOG=__INSTALL_PREFIX__/var/log/vpnerd.crash.log
# vpnerd logs to syslog (the Keenetic system journal, tag [VPNER]).
# CRASHLOG only receives panics and errors emitted before logging comes up.
ARGS="--config $CFG"
PATH=__INSTALL_PREFIX__/sbin:__INSTALL_PREFIX__/bin:__INSTALL_PREFIX__/usr/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

is_running() {
  [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null
}

start() {
  if is_running; then
    echo "vpnerd already running"
    return 0
  fi
  mkdir -p __INSTALL_PREFIX__/var/run __INSTALL_PREFIX__/var/log
  "$CMD" $ARGS >>"$CRASHLOG" 2>&1 &
  echo $! > "$PIDFILE"
  echo "vpnerd started"
}

stop() {
  if is_running; then
    pid="$(cat "$PIDFILE")"
    kill -15 "$pid" 2>/dev/null || true
    i=0
    while kill -0 "$pid" 2>/dev/null; do
      i=$((i + 1))
      if [ "$i" -ge 10 ]; then
        echo "vpnerd did not stop gracefully; sending SIGKILL"
        kill -9 "$pid" 2>/dev/null || true
        break
      fi
      sleep 1
    done
  fi
  rm -f "$PIDFILE"
  echo "vpnerd stopped"
}

status() {
  if is_running; then
    echo "vpnerd is running"
    return 0
  fi
  echo "vpnerd is stopped"
  return 1
}

case "$1" in
  start)
    start
    ;;
  stop)
    stop
    ;;
  restart)
    stop
    sleep 1
    start
    ;;
  status)
    status
    exit $?
    ;;
  *)
    echo "Usage: $0 {start|stop|restart|status}" >&2
    exit 1
    ;;
esac
exit 0
INIT
}

apply_placeholders() {
  local file=$1
  local tmp="${file}.tmp"
  sed -e "s#__INSTALL_PREFIX__#$INSTALL_PREFIX#g" -e "s#__INIT_NAME__#$INIT_NAME#g" "$file" > "$tmp"
  mv "$tmp" "$file"
}

# Keep the original asset name for older updaters. All variants upgrade
# the same opkg package and share the same config and service paths.
package_tree() {
  local pkgarch=$1 variant=$2 goarch=$3 suffix="" universal=""
  [[ $variant == plain ]] || suffix="-$variant"
  local work="$STAGE_DIR/package" bins="$STAGE_DIR/bin/$variant"
  local data_dir="$work/opkg/data" control_dir="$work/opkg/CONTROL"
  local pkg_file="$BUILD_DIR/${PKG_NAME}${suffix}_${PKG_VERSION}_${pkgarch}.ipk"
  local conf_dir="$data_dir$INSTALL_PREFIX/etc/vpner"
  local init_dir="$data_dir$INSTALL_PREFIX/etc/init.d"
  mkdir -p "$control_dir" "$conf_dir" "$init_dir" "$data_dir$INSTALL_PREFIX/var/run"
  if [[ -z $goarch ]]; then
    universal=universal
    mkdir -p "$conf_dir/bins"
    cp "$bins"/vpnerd-* "$conf_dir/bins/"
  else
    install -m755 "$bins/vpnerd-$goarch" "$conf_dir/vpnerd"
  fi
  printf '%s\n' "$variant" > "$conf_dir/ipk-variant"
  ln -s vpnerd "$conf_dir/vpnerhookcli"
  if [[ $variant == cli* ]]; then
    mkdir -p "$data_dir$INSTALL_PREFIX/bin"
    ln -s ../etc/vpner/vpnerd "$data_dir$INSTALL_PREFIX/bin/vpnerctl"
  fi
  install -m644 "$ROOT_DIR/vpner.yaml" "$conf_dir/vpner.yaml.example"
  DESTDIR="$data_dir" PREFIX="$INSTALL_PREFIX" HOOK_NAME="$HOOK_SCRIPT_NAME" DEBUG=0 \
    sh "$ROOT_DIR/scripts/install-hooks.sh"

  render_init_script > "$init_dir/$INIT_NAME"
  local script
  render_postinst "$universal" > "$control_dir/postinst"
  render_prerm > "$control_dir/prerm"
  render_postrm > "$control_dir/postrm"
  for script in "$init_dir/$INIT_NAME" "$control_dir"/{postinst,prerm,postrm}; do
    apply_placeholders "$script"
    chmod 755 "$script"
  done

  cat <<CONTROL > "$control_dir/control"
Package: $PKG_NAME
Version: $PKG_VERSION
Architecture: $pkgarch
Maintainer: vpner
Section: net
Priority: optional
Depends: $OPKG_DEPENDS
Description: VPN orchestrator daemon with DNS + Xray controls ($variant)
CONTROL

  log "Creating opkg archive $pkg_file"
  ( cd "$work/opkg" && \
    "$TAR_BIN" --format="$TAR_FORMAT" -czf control.tar.gz -C "$control_dir" . && \
    "$TAR_BIN" --format="$TAR_FORMAT" -czf data.tar.gz -C "$data_dir" . && \
    printf '2.0\n' > debian-binary && \
    "$TAR_BIN" --format="$TAR_FORMAT" -czf "$work/package.ipk" control.tar.gz data.tar.gz debian-binary )

  # Publish only a complete archive, preserving the previous release on error.
  publish_file "$work/package.ipk" "$pkg_file"
  rm -r "$work"
  log "Package ready: $pkg_file"
}

# Compile at most twice per CPU. UPX always writes a separate copy.
build_binary() {
  local goarch=$1 variant=$2 base=plain tags=grpcnotrace
  if [[ $variant == cli* ]]; then
    base=cli
    tags+=,withcli
  fi
  local src="$STAGE_DIR/bin/$base/vpnerd-$goarch"
  local bin="$STAGE_DIR/bin/$variant/vpnerd-$goarch"
  if [[ ! -f $src ]]; then
    log "Building $PKG_NAME for $GOOS/$goarch ($base)"
    mkdir -p "$STAGE_DIR/bin/$base"
    (cd "$ROOT_DIR" && CGO_ENABLED=0 GOOS="$GOOS" GOARCH="$goarch" \
      go build -trimpath -tags "$tags" \
        -ldflags="-s -w -X github.com/ApostolDmitry/vpner/internal/buildinfo.Version=$PKG_VERSION" \
        -o "$src" ./cmd/vpnerd)
  fi
  if [[ ! -f $bin ]]; then
    log "Compressing $goarch ($variant)"
    mkdir -p "$STAGE_DIR/bin/$variant"
    upx "${upx_flags[@]}" -o "$bin" "$src" >/dev/null
    upx -t "$bin" >/dev/null
  fi
}

for spec in $ARCH_LIST; do
  goarch=${spec%%:*}
  pkgarch=${spec##*:}
  if [[ $spec != *:* ]]; then
    pkgarch=${DEFAULT_OPKG_ARCH:-$goarch}
  fi
  for variant in "${variants[@]}"; do
    build_binary "$goarch" "$variant"
    package_tree "$pkgarch" "$variant" "$goarch"
  done

  # Preserve the standalone daemon and hook outputs for existing build users.
  bin="$STAGE_DIR/bin/${variants[0]}/vpnerd-$goarch"
  publish_commands "$bin" "-$goarch"
  if [[ -z $DEFAULT_BIN_OUT ]]; then
    publish_commands "$bin" ""
    DEFAULT_BIN_OUT=1
  fi
done

if [[ -n $UNIVERSAL_IPK ]]; then
  for variant in "${variants[@]}"; do
    package_tree "$UNIVERSAL_ARCH" "$variant" ""
  done
fi
