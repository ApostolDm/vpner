# vpner

[Русский](README.ru.md) · [Install on Keenetic](docs/keenetic.md) · [Settings and troubleshooting](docs/guide.md)

**vpner routes selected sites through a VPN on your router.** Other sites use your regular internet connection. One set of rules covers every device on the selected network. Your phone, TV and computer need no extra software.

Start by [installing vpner on Keenetic with Entware](docs/keenetic.md). For a first install, choose `vpnerd-cli` to get the `vpnerctl` command in the same package. Devices on your home network must use the router for DNS.

## Route one site through your VPN

For WireGuard or OpenVPN, run the commands below in your router’s Entware shell. For Xray, [add a connection from a link](docs/guide.md#xray) and skip to step 2.

### 1. Choose a connection

```sh
vpnerctl interface scan
```

Find your VPN in the `ID` column. Replace `Wireguard0` with that ID in every command below. If `Tracked` already says `yes`, skip the `add` command.

```sh
vpnerctl interface add Wireguard0
vpnerctl interface list
```

Check that the connection shows `UP`.

### 2. Add a site

> When enabled, the **kill switch** blocks direct connections to known addresses covered by your rules if the VPN drops. With the default settings, adding the first rule also blocks all external IPv6 traffic on the selected network. [How protection works](docs/guide.md#kill-switch)

Replace `example.org` with your domain. Leave out `https://` and the path. Keep the quotes.

```sh
vpnerctl unblock add --chain Wireguard0 '*.example.org'
```

This routes both `example.org` and its subdomains through the VPN. To route just one host, enter its name without `*.`, for example `video.example.org`.

### 3. Check the result

```sh
vpnerctl unblock list
vpnerctl route status
```

Look for your domain in the list and for `route: split` and `kill switch: enabled` in the status. Open the site from a device on your home network. [How to check your public IP](docs/guide.md#help)

To **remove the rule**, run `vpnerctl unblock del '*.example.org'` with the same pattern.

## More ways to use vpner

- [Keep one subdomain on your regular connection (`exclude`)](docs/guide.md#exclude)
- [Route all internet traffic through the VPN](docs/guide.md#route-all)
- [Enable UDP for Xray](docs/guide.md#udp)
- [Find out why a rule didn’t work](docs/guide.md#help)
- [Update vpner](docs/keenetic.md#update) · [Build from source](docs/development.md)
