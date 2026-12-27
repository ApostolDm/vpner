# Install vpner on Keenetic

[First rule](../README.md) · [Settings and troubleshooting](guide.md) · [Русский](keenetic.ru.md)

You’ll need Entware and SSH access to the router. Set up and test your VPN in Keenetic first, or have an Xray link ready.

## 1. Choose one package

Run `opkg print-architecture` in the router’s **Entware shell**. In [vpner releases](https://github.com/ApostolDm/vpner/releases), look for the matching architecture just before `.ipk`. If both `aarch64-3.10` and `aarch64-3.10_kn` appear, choose the one ending in `_kn`.

**For a first install, choose `vpnerd-cli`.** It includes the `vpnerctl` command used in this guide.

| Filename starts with | Contents | Best for |
| --- | --- | --- |
| `vpnerd-cli_` | Service and CLI | Most installations |
| `vpnerd-cli-upx_` | UPX-compressed service and CLI | Limited router storage |
| `vpnerd_` | Service only | Separate CLI already installed |
| `vpnerd-upx_` | UPX-compressed service only | Separate CLI and limited storage |

UPX saves space after installation. The IPK download can be slightly larger, and commands and event hooks take longer to start.

## 2. Install the package in Entware

Copy the selected package to the router as `/tmp/vpnerd.ipk` and run the following in Entware.

```sh
opkg update
opkg install /tmp/vpnerd.ipk
vpnerctl --version
```

The bundled `/opt/bin/vpnerctl` links to the service executable. Update it through the IPK. Copying another file over that link can overwrite the service. For service-only packages, install [vpnerctl separately](development.md#vpnerctl) before checking its version.

If you previously installed the client separately, run `command -v vpnerctl`. If it shows a path other than `/opt/bin/vpnerctl`, use the full path to run the bundled client, for example `/opt/bin/vpnerctl status`.

The package pulls in `xray-core`, `ipset` and `iptables`. It requires the `ip` command and kernel support for `ipset list:set` to prioritize domains. On routers with IPv6 support, the kill switch also needs `ip6tables`, `ip6tables-save` and `ip6tables-restore`.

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

`vpnerctl update --apply` keeps your package variant, backs up your settings and restarts the service. The backup includes YAML files in `/opt/etc/vpner` and Xray JSON and YAML profiles in the `xray` subdirectory. The bundled CLI updates with the service. Add `--cli` to update a separate CLI. To include prereleases such as release candidates, use `--prerelease`.

```sh
vpnerctl update --apply
vpnerctl status
vpnerctl route status
```

To switch packages, choose `--variant plain`, `--variant cli`, `--variant upx` or `--variant cli-upx`. For example, run `vpnerctl update --apply --variant cli-upx --force` to install the compressed bundle at the same release version. Switching to a service-only variant removes the bundled command.

If your current CLI lacks `--variant`, install the selected IPK manually as in step 2. To replace a package at the same version, run `opkg install --force-reinstall /tmp/vpnerd.ipk` followed by `/opt/etc/init.d/S95vpnerd start`.

Updates keep your existing configuration. If it has no `network.kill-switch` setting, the [kill switch](guide.md#kill-switch) is off.
