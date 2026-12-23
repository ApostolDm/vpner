# Install vpner on Keenetic

[First rule](../README.md) · [Settings and troubleshooting](guide.md) · [Русский](keenetic.ru.md)

You’ll need Entware and SSH access to the router. Set up and test your VPN in Keenetic first, or have an Xray link ready.

## 1. Choose two files

Connect over SSH and check the router architecture in the **Entware shell**.

```sh
opkg print-architecture
```

Open [vpner releases](https://github.com/ApostolDm/vpner/releases). Get the `vpnerd` service package and the separate `vpnerctl` command-line tool from the same release.

| opkg output | Package name ends in | Command-line tool |
| --- | --- | --- |
| `aarch64-3.10` | `_aarch64-3.10.ipk` | `vpnerctl-linux-arm64` |
| `aarch64-3.10_kn` | `_aarch64-3.10_kn.ipk` | `vpnerctl-linux-arm64` |
| `mipsel-3.4` | `_mipsel-3.4.ipk` | [Build for mipsle](development.md#vpnerctl) |
| `mips-3.4` | `_mips-3.4.ipk` | [Build for mips](development.md#vpnerctl) |

Copy the files to the router as `/tmp/vpnerd.ipk` and `/tmp/vpnerctl`.

## 2. Install both files in Entware

```sh
opkg update
opkg install /tmp/vpnerd.ipk
cp /tmp/vpnerctl /opt/bin/vpnerctl
chmod 755 /opt/bin/vpnerctl
vpnerctl --version
```

The package pulls in `xray-core`, `ipset` and `iptables`. Check that the `ip` command is available. On routers with IPv6 support, the kill switch also needs `ip6tables`, `ip6tables-save` and `ip6tables-restore`.

Settings live in `/opt/etc/vpner/vpner.yaml`. The [default file](../vpner.yaml) selects `br0`. If your devices use another network, add its interface to `network.lan-interfaces`.

## 3. Let Entware handle DNS

Open the **Keenetic command line** (Web CLI). If another DNS service in Entware uses port 53, free that port before continuing.

> The last command reboots your router. Internet access and SSH will be unavailable during the reboot.

```text
opkg dns-override
system configuration save
reboot
```

## 4. Check the service

After the reboot, reconnect over SSH to the **Entware shell**.

```sh
/opt/etc/init.d/S95vpnerd start
vpnerctl status
```

If you see `vpnerd already running`, the service started automatically. Look for `DNS: running :53`. Check that your devices use the router as their DNS server.

You can now [add your first site](../README.md) or [connect Xray](guide.md#xray). If the service fails to start, see [troubleshooting](guide.md#help).

<a name="update"></a>

## Update vpner

Check available releases with `vpnerctl update`. To install the update and replace the command-line tool, run these commands in Entware.

```sh
vpnerctl update --apply --cli
vpnerctl status
vpnerctl route status
```

The updater backs up your settings and restarts the service. If the release has no `vpnerctl` for your architecture, [update the tool manually](development.md#vpnerctl).

Updates keep your existing configuration. If it has no `network.kill-switch` setting, the [kill switch](guide.md#kill-switch) is off.
