#!/usr/bin/env bash
# Test native Linux packages or cross-compiled releases using qemu-user.
set -euo pipefail

arch=${1:?Entware architecture required}
version=${2:?package version required}
case "$arch" in
  aarch64-*) runner=qemu-aarch64 ;;
  mipsel-*) runner=qemu-mipsel ;;
  mips-*) runner=qemu-mips ;;
  *) runner= ;;
esac
run() {
  if [[ -n $runner ]]; then "$runner" "$@"; else "$@"; fi
}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

for variant in plain cli upx cli-upx; do
  prefix=vpnerd
  [[ $variant == plain ]] || prefix+="-$variant"
  file="build/${prefix}_${version}_${arch}.ipk"
  dest="$tmp/$variant"
  mkdir "$dest"
  tar -xzf "$file" -C "$dest"
  tar -xzf "$dest/control.tar.gz" -C "$dest"
  tar -xzf "$dest/data.tar.gz" -C "$dest"
  grep -Fxq "Package: vpnerd" "$dest/control"
  grep -Fxq "Version: $version" "$dest/control"
  grep -Fxq "Architecture: $arch" "$dest/control"
  root="$dest/opt/etc/vpner"
  cli="$dest/opt/bin/vpnerctl"
  test "$(cat "$root/ipk-variant")" = "$variant"
  test "$(readlink "$root/vpnerhookcli")" = vpnerd
  test "$(run "$root/vpnerd" --version)" = "vpnerd $version"
  test "$(run "$root/vpnerhookcli" --version)" = "vpnerhookcli $version"
  run "$root/vpnerd" --check-config -c "$root/vpner.yaml.example"
  if [[ $variant == cli* ]]; then
    test "$(run "$cli" --version)" = "vpnerctl version $version"
    [[ $(run "$cli" update --help) == *--variant* ]]
  else
    [[ ! -e $cli && ! -L $cli ]]
  fi
  if [[ $variant == *upx ]]; then
    upx -t "$root/vpnerd" >/dev/null
  elif upx -t "$root/vpnerd" >/dev/null 2>&1; then
    echo "Unexpected UPX compression in $file" >&2
    exit 1
  fi
  echo "OK $file"
done
