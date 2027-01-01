package main

import (
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"

	"tailscale.com/net/netmon"
)

type androidIfaceJSON struct {
	Name    string   `json:"name"`
	Index   int      `json:"index"`
	MTU     int      `json:"mtu"`
	Up      bool     `json:"up"`
	Loop    bool     `json:"loopback"`
	Default bool     `json:"default,omitempty"`
	Addrs   []string `json:"addrs"`
}

var (
	ifaceMu          sync.RWMutex
	ifaceList        []netmon.Interface
	defaultIfaceName string
	lastSnapshotFP   string
	activeMon        *netmon.Monitor
	activeRebind     func()
)

func defaultLoopbackIface() netmon.Interface {
	_, ipNet4, _ := net.ParseCIDR("127.0.0.1/8")
	_, ipNet6, _ := net.ParseCIDR("::1/128")
	return netmon.Interface{
		Interface: &net.Interface{
			Index: 1,
			MTU:   65536,
			Name:  "lo",
			Flags: net.FlagUp | net.FlagLoopback | net.FlagRunning,
		},
		AltAddrs: []net.Addr{ipNet4, ipNet6},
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

func registerActiveNetMon(mon *netmon.Monitor, rebind func()) {
	ifaceMu.Lock()
	activeMon = mon
	activeRebind = rebind
	ifaceMu.Unlock()
}

func unregisterActiveNetMon(mon *netmon.Monitor) {
	ifaceMu.Lock()
	if activeMon == mon {
		activeMon = nil
		activeRebind = nil
	}
	ifaceMu.Unlock()
}

func notifyActiveNetMon(triggerRebind bool) {
	ifaceMu.RLock()
	mon := activeMon
	rebind := activeRebind
	ifaceMu.RUnlock()
	if mon != nil {
		mon.InjectEvent()
	}
	if triggerRebind && rebind != nil {
		go rebind()
	}
}

func hasNonLinkLocalUnicast(addrs []net.Addr) bool {
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok || ipNet.IP == nil {
			continue
		}
		if ipNet.IP.IsGlobalUnicast() {
			return true
		}
	}
	return false
}

// UpdateInterfacesJSON replaces the cached Android network interface snapshot
// used by tailscale.com/net/netmon (bypassing netlink EACCES on Android 11+).
func UpdateInterfacesJSON(raw string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		tsLogLevel("WARN", "netmon: ignoring invalid interfaces json: empty input")
		return
	}
	var parsed []androidIfaceJSON
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		tsLogLevel("WARN", "netmon: ignoring invalid interfaces json: %v", err)
		return
	}

	var out []netmon.Interface
	hasLoopback := false
	explicitDefault := ""
	fallbackDefault := ""
	fpParts := make([]string, 0, len(parsed)+1)

	for _, it := range parsed {
		name := strings.TrimSpace(it.Name)
		if name == "" || strings.HasPrefix(name, "tun") {
			// Skip Android's own VPN tun interface so tsnet binds to real uplinks.
			continue
		}
		flags := net.Flags(0)
		if it.Up {
			flags |= net.FlagUp | net.FlagRunning
		}
		if it.Loop {
			flags |= net.FlagLoopback
			hasLoopback = true
		} else {
			flags |= net.FlagBroadcast | net.FlagMulticast
		}
		var addrs []net.Addr
		addrStrs := make([]string, 0, len(it.Addrs))
		for _, a := range it.Addrs {
			trimmed := strings.TrimSpace(a)
			if trimmed == "" {
				continue
			}
			// Strip IPv6 zone suffixes if present (e.g. fe80::1%wlan0/64).
			if idx := strings.IndexByte(trimmed, '%'); idx != -1 {
				if slash := strings.IndexByte(trimmed[idx:], '/'); slash != -1 {
					trimmed = trimmed[:idx] + trimmed[idx+slash:]
				} else {
					trimmed = trimmed[:idx]
				}
			}
			if ip, ipNet, err := net.ParseCIDR(trimmed); err == nil {
				addrs = append(addrs, &net.IPNet{IP: ip, Mask: ipNet.Mask})
				addrStrs = append(addrStrs, (&net.IPNet{IP: ip, Mask: ipNet.Mask}).String())
			} else if ip := net.ParseIP(trimmed); ip != nil {
				bits := 32
				if ip.To4() == nil {
					bits = 128
				}
				ipNet := &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)}
				addrs = append(addrs, ipNet)
				addrStrs = append(addrStrs, ipNet.String())
			}
		}
		sort.Strings(addrStrs)
		idx := it.Index
		if idx <= 0 {
			idx = len(out) + 1
		}
		mtu := it.MTU
		if mtu <= 0 {
			mtu = 1500
		}
		iface := netmon.Interface{
			Interface: &net.Interface{
				Index: idx,
				MTU:   mtu,
				Name:  name,
				Flags: flags,
			},
			AltAddrs: addrs,
		}
		out = append(out, iface)
		fpParts = append(fpParts, fmt.Sprintf("%s|up=%v|addrs=%s", name, it.Up, strings.Join(addrStrs, ",")))

		if !it.Loop && it.Up && hasNonLinkLocalUnicast(addrs) {
			if it.Default && explicitDefault == "" {
				explicitDefault = name
			}
			if fallbackDefault == "" {
				fallbackDefault = name
			}
		}
	}

	if !hasLoopback {
		lo := defaultLoopbackIface()
		out = append(out, lo)
		fpParts = append(fpParts, "lo|up=true|addrs=127.0.0.1/8,::1/128")
	}

	defaultIface := explicitDefault
	if defaultIface == "" {
		defaultIface = fallbackDefault
	}

	sort.Strings(fpParts)
	fp := fmt.Sprintf("default=%s;%s", defaultIface, strings.Join(fpParts, ";"))

	ifaceMu.Lock()
	prevDefault := defaultIfaceName
	prevFP := lastSnapshotFP
	ifaceList = out
	defaultIfaceName = defaultIface
	lastSnapshotFP = fp
	ifaceMu.Unlock()

	setPlatformDefaultRoute(defaultIface)

	defaultChanged := prevDefault != defaultIface
	fpChanged := prevFP != fp
	if fpChanged || defaultChanged {
		names := make([]string, 0, len(out))
		for _, it := range out {
			names = append(names, fmt.Sprintf("%s(%d)", it.Name, len(it.AltAddrs)))
		}
		tsLogf("netmon: interfaces updated default=%q (prev=%q) ifaces=[%s]", defaultIface, prevDefault, strings.Join(names, ", "))
		notifyActiveNetMon(defaultChanged)
	}
}

func resetNetmonForTest() {
	ifaceMu.Lock()
	ifaceList = nil
	defaultIfaceName = ""
	lastSnapshotFP = ""
	activeMon = nil
	activeRebind = nil
	ifaceMu.Unlock()
	setPlatformDefaultRoute("")
}
