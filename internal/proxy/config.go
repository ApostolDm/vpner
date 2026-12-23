package proxy

import (
	"encoding/json"
	"maps"

	"github.com/ApostolDmitry/vpner/internal/logx"
)

func (x *Manager) renderConfig(port int, outbounds ...jobj) ([]byte, error) {
	if x.legacySettings {
		for _, ob := range outbounds {
			nestSettings(ob)
		}
	}
	return json.Marshal(jobj{
		"log":       buildLog(),
		"inbounds":  []jobj{buildInbound(port, x.tproxyEnabled)},
		"outbounds": outbounds,
	})
}

// Old Xray versions require a single server and, for VLESS/VMess, a
// separate user record. Only transform the private map being serialized.
func nestSettings(ob jobj) {
	settings, _ := ob["settings"].(jobj)
	if settings["address"] == nil {
		return
	}
	switch ob["protocol"] {
	case "trojan", "shadowsocks":
		ob["settings"] = jobj{"servers": []jobj{settings}}
	case "vless", "vmess":
		server := jobj{"address": settings["address"], "port": settings["port"]}
		delete(settings, "address")
		delete(settings, "port")
		server["users"] = []jobj{settings}
		ob["settings"] = jobj{"vnext": []jobj{server}}
	}
}

// Profiles without an original link are loaded from disk. Leave multi-server
// or multi-user configurations intact.
func flattenSettings(ob jobj) {
	settings, _ := ob["settings"].(jobj)
	if len(settings) != 1 && settings["address"] == nil {
		return
	}
	switch ob["protocol"] {
	case "trojan", "shadowsocks":
		if server := singleObject(settings["servers"]); server != nil {
			ob["settings"] = server
		}
	case "vless", "vmess":
		if server := singleObject(settings["vnext"]); server != nil {
			user := singleObject(server["users"])
			if user == nil {
				return
			}
			delete(server, "users")
			maps.Copy(user, server)
			settings = user
			ob["settings"] = settings
		}
		if enc, _ := settings["encryption"].(string); ob["protocol"] == "vless" && enc == "" && settings["address"] != nil {
			settings["encryption"] = "none"
		}
	}
}

func singleObject(value any) jobj {
	items, _ := value.([]any)
	if len(items) != 1 {
		return nil
	}
	item, _ := items[0].(jobj)
	return item
}

func buildLog() jobj {
	level := "warning"
	if logx.DebugEnabled() {
		level = "debug"
	}
	return jobj{"loglevel": level}
}

func buildInbound(port int, tproxy bool) jobj {
	in := jobj{
		"port":     port,
		"protocol": "dokodemo-door",
		"settings": jobj{
			"network":        "tcp,udp",
			"followRedirect": true,
			"timeout":        0,
		},
		"sniffing": jobj{
			"enabled":      true,
			"destOverride": []string{"http", "tls"},
		},
	}
	if tproxy {
		in["listen"] = "0.0.0.0"
		in["streamSettings"] = jobj{
			"sockopt": jobj{"tproxy": "tproxy"},
		}
	}
	return in
}
