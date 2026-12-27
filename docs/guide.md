# Settings and troubleshooting

[First rule](../README.md) · [Installation and updates](keenetic.md) · [Русский](guide.ru.md)

[Exceptions](#exclude) · [Full tunnel](#route-all) · [Kill switch](#kill-switch) · [Xray](#xray) · [UDP](#udp) · [Site lists](#lists) · [SSH](#manage-vpner-over-ssh) · [Backup DNS](#backup-dns) · [Troubleshooting](#help)

Run commands in Entware. Replace `Wireguard0` or `xray1` with your connection name.

## When a domain and a subnet use different VPNs

**Domain rules take priority over individual IPs and subnets.** Suppose `203.0.113.0/24` uses `Wireguard1` and `*.example.org` uses `Wireguard2`. Once the router resolves `example.org` to `203.0.113.7`, new connections to that address use `Wireguard2`. Other addresses in the subnet keep their original route.

Use the router's DNS. When switching VPNs, move the domain rule to the intended tunnel, clear your device's DNS cache and reconnect. Existing connections may keep their previous route.

Priority lasts while the router retains the address for the domain. If several sites share that IP, the route affects all of them. Run `vpnerctl unblock list` to check your rules.

<a name="exclude"></a>

## Keep one subdomain on your regular connection

Suppose you already route `*.example.org` through your VPN. You want `panel.example.org` to use your regular connection while the other subdomains stay on the VPN.

1. Open `/opt/etc/vpner/vpner.yaml`.
2. In `network`, replace `exclude: []` with the line below. If you already have a list, append the new name. Match the indentation of the surrounding settings.

   ```yaml
     exclude: ["panel.example.org"]
   ```

3. Restart the service and check its status.

   ```sh
   /opt/etc/init.d/S95vpnerd restart
   vpnerctl route status
   ```

4. Clear the DNS cache on your device and reopen the site.

The exception applies to every device on the selected networks **even when the VPN is down**. To undo it, remove the name from the list and repeat steps 3 and 4.

The router filters by IP address. If several sites share an IP, the exception can affect all of them. When that same IP is also in a protected VPN set, the kill switch blocks direct connections to it.

<a name="route-all"></a>

## Route all internet traffic through the VPN

Changing modes can interrupt existing connections. The setting survives a reboot.

```sh
vpnerctl route all Wireguard0
vpnerctl route status
```

Look for `route: all via Wireguard0` with status `active`. Local destinations and [exceptions](#exclude) stay direct. Explicit rules for other VPN connections still take priority.

To switch back to routing by site, run `vpnerctl route split`. Your rules stay in place.

## Kill switch

Run `vpnerctl route status`. If you see `kill switch: off`, set `kill-switch: true` under `network` in `/opt/etc/vpner/vpner.yaml` and run `/opt/etc/init.d/S95vpnerd restart`.

| Mode | What the kill switch blocks when the VPN drops |
| --- | --- |
| `split` | Direct connections to IPs and subnets in your rules, plus addresses vpner learned through DNS that are still in its sets |
| `all` | Direct internet access from client devices, subject to local destinations and configured exceptions |

**IPv6.** With `enable-ipv6: false` and protection enabled, the first rule or `all` mode blocks external IPv6 for every network in `lan-interfaces`. This includes sites outside your rules.

**Limits.** The router’s own requests, including DNS over HTTPS, follow its own route. In `split` mode an app using its own DNS or a cached IP can bypass domain rules. Direct access may be possible during startup, while firewall rules are being rebuilt or when hardware acceleration bypasses filtering. Protection can also affect replies to forwarded ports.

**Before uninstalling vpner**, set `kill-switch: false` and restart the service if you want to restore direct access. Stopping the service leaves the block in place.

## Xray

Save a connection link or subscription URL to `/tmp/link.txt` on the router. Keep the file private.

```sh
vpnerctl xray create --file /tmp/link.txt --index 1 --autorun
vpnerctl xray list
```

This selects the first server in a subscription, starts the connection and enables automatic startup. Delete the temporary file after import. Find the row marked `running` and copy the name from the `Chain` column. Use it in place of `Wireguard0` when you [add a site](../README.md#2-add-a-site).

| Task | Command |
| --- | --- |
| Test the connection | `vpnerctl xray test xray1` |
| Change servers and keep your rules | `vpnerctl xray update xray1 --file /tmp/link.txt --index 1` |
| Start or stop the connection | `vpnerctl xray start xray1` or `vpnerctl xray stop xray1` |

Without `--index`, `xray create` imports every server in the subscription. To select a single server, pass its decimal number starting at 1. The client rejects zero and negative indexes.

Files, standard input and HTTP subscriptions have a 4 MiB limit. Oversized input stops the import before any chains are created. When importing multiple servers, the RPC timeout applies to each server separately.

## UDP

**WireGuard and OpenVPN** handle UDP without TPROXY.

For **Xray**, choose a server that supports UDP. Install **Kernel modules for Netfilter** in Keenetic’s component settings. Set `enable-tproxy: true` under `network`, restart the service and check `vpnerctl status`.

Look for `mode: TPROXY`. If you see `REDIRECT (tcp-only)`, only TCP goes through Xray. The kill switch blocks protected UDP traffic, including QUIC. Without protection that traffic can go directly to the internet.

<a name="lists"></a>

## Add a list of sites

Put one domain, pattern, IP or subnet per line in `/tmp/rules.txt`. Leave out quotes. Blank lines and lines starting with `#` are ignored.

```text
*.example.org
video.example.net
203.0.113.10
198.51.100.0/24
```

Import the list with `vpnerctl unblock import-file --chain Wireguard0 --file /tmp/rules.txt`. To remove the same rules, run `vpnerctl unblock delete-file --file /tmp/rules.txt`.

## Manage vpner over SSH

Run `vpnerctl` on your computer with `grpc.tcp.enabled: false` on the router. You need key-based SSH login, a verified router host key in `known_hosts`, and the Entware package `socat`. The router must have the local socket `/tmp/vpner.sock` enabled.

On your computer, replace `router` with your SSH host and test the connection.

```sh
vpnerctl --ssh router status
```

To make SSH the default, save these settings in `~/.vpner.cnf`. Remove the old `addr`, `unix` and `password` fields. You can keep `default-chain`.

```yaml
ssh: router
timeout: 12s
```

If you keep the router host key in a separate file, set `ssh-known-hosts` to its path. The client never falls back to TCP when SSH fails.

Keep a single YAML document in `~/.vpner.cnf`. Select one of `--ssh`, `--unix` or `--addr` with a nonempty value to override the connection method in your configuration file. The client uses a saved TCP password only for the address in the same file.

## Backup DNS

List two HTTPS endpoints in `doh.servers` in your preferred order and set `doh.failover-only: true`. The next server receives a query only after a connection failure, timeout, invalid response or `SERVFAIL`. Responses such as `NXDOMAIN` and `REFUSED` end the lookup.

When several `dnsServer.custom-resolve` rules match a domain, an exact name wins. Otherwise the mask with the most characters excluding `*` wins. A tie goes to the first DNS server address in lexicographic order.

Keep the configuration, tracked interfaces and rules in separate files with one YAML document per file. Before restarting, check the main configuration on the router. This command leaves the running service alone.

```sh
/opt/etc/vpner/vpnerd --check-config
```

<a name="help"></a>

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| A site bypasses the VPN | Find the rule in `vpnerctl unblock list`. Check the device’s DNS settings and your browser’s Secure DNS option. Clear the DNS cache and restart the browser. |
| You can’t tell which IP a site sees | Open an IP checker from a device on your home network. Add a rule for the checker’s domain, refresh DNS and compare the result with your VPN’s exit IP. Remove the test rule afterwards. |
| Sites stopped loading | Check `vpnerctl dns status` and `vpnerctl route status`. If you see `INACTIVE`, restore the VPN connection. |
| The service won’t start | Check `/opt/etc/init.d/S95vpnerd status`. Look for `[VPNER]` in the Keenetic system log. Early startup errors may appear in `/opt/var/log/vpnerd.crash.log`. |

See the [configuration template](../vpner.yaml) for more settings and `vpnerctl --help` for commands. Remove subscription links, passwords and server addresses before sharing logs.
