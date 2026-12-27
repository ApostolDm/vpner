package firewall

import (
	"os/exec"
	"strconv"
	"strings"
)

func ManagedIpsetCounts() (v4, v6 int64) {
	if initCheck() != nil {
		return 0, 0
	}
	// -t omits members. Read every header in one invocation even on routers
	// with many tunnels and four sets per tunnel.
	out, err := exec.Command(ipsetPath, "-t", "list").Output()
	if err != nil {
		return 0, 0
	}
	return parseManagedCounts(string(out))
}

func parseManagedCounts(headers string) (v4, v6 int64) {
	var managed, ipv6 bool
	for line := range strings.Lines(headers) {
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		switch key {
		case "Name":
			managed = strings.HasPrefix(value, defaultTag+"-") || strings.HasPrefix(value, staticPrefix)
			ipv6 = strings.HasSuffix(value, ipv6Suffix)
		case "Header":
			// An IPv4 chain name can itself end in "-6".
			if family, rest, found := strings.Cut(value, " "); found && family == "family" {
				f, _, _ := strings.Cut(rest, " ")
				ipv6 = f == "inet6"
			}
		case "Number of entries":
			if !managed {
				continue
			}
			n, err := strconv.ParseInt(value, 10, 64)
			if err != nil || n < 0 {
				continue
			}
			if ipv6 {
				v6 += n
			} else {
				v4 += n
			}
		}
	}
	return v4, v6
}
