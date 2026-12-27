package vpnkind

type Kind string

const (
	Xray      Kind = "Xray"
	OpenVPN   Kind = "OpenVPN"
	WireGuard Kind = "Wireguard"
	IKE       Kind = "IKE"
	SSTP      Kind = "SSTP"
	PPPoE     Kind = "PPPOE"
	L2TP      Kind = "L2TP"
	PPTP      Kind = "PPTP"
)

func (k Kind) String() string { return string(k) }

func IsKnown(value string) bool {
	return Kind(value) == Xray || IsRouterManaged(value)
}

func IsRouterManaged(value string) bool {
	switch Kind(value) {
	case OpenVPN, WireGuard, IKE, SSTP, PPPoE, L2TP, PPTP:
		return true
	default:
		return false
	}
}
