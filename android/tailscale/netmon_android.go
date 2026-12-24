package main

import (
	"encoding/json"
	"net"
	"strings"
	"sync"

	"tailscale.com/net/netmon"
	"tailscale.com/net/netns"
)

type androidIfaceJSON struct {
	Name  string   `json:"name"`
	Index int      `json:"index"`
	MTU   int      `json:"mtu"`
	Up    bool     `json:"up"`
	Loop  bool     `json:"loopback"`
	Addrs []string `json:"addrs"`
}

var (
	ifaceMu     sync.RWMutex
	ifaceList   []netmon.Interface
)

func init() {
	netns.SetEnabled(false)
	netmon.RegisterInterfaceGetter(getAndroidInterfaces)
}

func defaultLoopbackIface() netmon.Interface {
	_, ipNet, _ := net.ParseCIDR("127.0.0.1/8")
	return netmon.Interface{
		Interface: &net.Interface{
			Index: 1,
			MTU:   65536,
			Name:  "lo",
			Flags: net.FlagUp | net.FlagLoopback | net.FlagRunning,
		},
		AltAddrs: []net.Addr{ipNet},
	}
}

func getAndroidInterfaces() ([]netmon.Interface, error) {
	ifaceMu.RLock()
	defer ifaceMu.RUnlock()
	if len(ifaceList) == 0 {
		return []netmon.Interface{defaultLoopbackIface()}, nil
	}
	out := make([]netmon.Interface, len(ifaceList))
	copy(out, ifaceList)
	return out, nil
}

// UpdateInterfacesJSON replaces the cached Android network interface snapshot
// used by tailscale.com/net/netmon (bypassing netlink EACCES on Android 11+).
func UpdateInterfacesJSON(raw string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return
	}
	var parsed []androidIfaceJSON
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		return
	}
	var out []netmon.Interface
	for _, it := range parsed {
		if it.Name == "" || strings.HasPrefix(it.Name, "tun") {
			// Skip Android's own VPN tun interface so tsnet binds to real uplinks.
			continue
		}
		flags := net.Flags(0)
		if it.Up {
			flags |= net.FlagUp | net.FlagRunning
		}
		if it.Loop {
			flags |= net.FlagLoopback
		} else {
			flags |= net.FlagBroadcast | net.FlagMulticast
		}
		var addrs []net.Addr
		for _, a := range it.Addrs {
			if ip, ipNet, err := net.ParseCIDR(a); err == nil {
				addrs = append(addrs, &net.IPNet{IP: ip, Mask: ipNet.Mask})
			} else if ip := net.ParseIP(a); ip != nil {
				bits := 32
				if ip.To4() == nil {
					bits = 128
				}
				addrs = append(addrs, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
			}
		}
		idx := it.Index
		if idx <= 0 {
			idx = len(out) + 1
		}
		mtu := it.MTU
		if mtu <= 0 {
			mtu = 1500
		}
		out = append(out, netmon.Interface{
			Interface: &net.Interface{
				Index: idx,
				MTU:   mtu,
				Name:  it.Name,
				Flags: flags,
			},
			AltAddrs: addrs,
		})
	}
	if len(out) == 0 {
		out = []netmon.Interface{defaultLoopbackIface()}
	}
	ifaceMu.Lock()
	ifaceList = out
	ifaceMu.Unlock()
}
