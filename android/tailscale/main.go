package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"

	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
)

type startResp struct {
	Ok          bool   `json:"ok"`
	SocksPort   int    `json:"socksPort"`
	UdpPort     int    `json:"udpPort"`
	DnsPort     int    `json:"dnsPort"`
	BridgeToken string `json:"bridgeToken"`
	Error       string `json:"error,omitempty"`
}

type peerDTO struct {
	ID       string   `json:"id"`
	HostName string   `json:"hostName"`
	DNSName  string   `json:"dnsName"`
	IPs      []string `json:"ips"`
	Online   bool     `json:"online"`
	OS       string   `json:"os"`
	Subnets  []string `json:"subnets"`
	RxBytes  int64    `json:"rxBytes"`
	TxBytes  int64    `json:"txBytes"`
}

type statusDTO struct {
	BackendState    string    `json:"backendState"`
	Running         bool      `json:"running"`
	AuthURL         string    `json:"authUrl"`
	SelfHostName    string    `json:"selfHostName"`
	SelfDNSName     string    `json:"selfDnsName"`
	SelfIPs         []string  `json:"selfIps"`
	MagicDNSSuffix  string    `json:"magicDnsSuffix"`
	TailnetName     string    `json:"tailnetName"`
	AcceptedSubnets []string  `json:"acceptedSubnets"`
	Health          []string  `json:"health"`
	Peers           []peerDTO `json:"peers"`
	SocksPort       int       `json:"socksPort"`
	UdpPort         int       `json:"udpPort"`
	DnsPort         int       `json:"dnsPort"`
	BridgeToken     string    `json:"bridgeToken"`
	Error           string    `json:"error,omitempty"`
}

type pingResp struct {
	Ok        bool   `json:"ok"`
	LatencyMs int64  `json:"latencyMs"`
	PeerRelay string `json:"peerRelay"`
	Error     string `json:"error,omitempty"`
}

var (
	envOnce       sync.Once
	tsMu          sync.Mutex
	activeSrv     *tsNode
	activeState   string
	closeSocks    func()
	closeUdp      func()
	closeDns      func()
	socksPort     int
	udpPort       int
	dnsPort       int
	bridgeToken   string
	lastErr       string
	lastStatus    *ipnstate.Status
	watchCancel   context.CancelFunc
	acceptSubnets bool
)

func toCJSON(v any) *C.char {
	b, err := json.Marshal(v)
	if err != nil {
		return C.CString(`{"ok":false,"error":"marshal error"}`)
	}
	return C.CString(string(b))
}

func filterHealthWarnings(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	out := make([]string, 0, len(in))
	for _, h := range in {
		if strings.Contains(h, "getting OS base config is not supported") {
			continue
		}
		out = append(out, h)
	}
	return out
}

func stopLocked() {
	if watchCancel != nil {
		watchCancel()
		watchCancel = nil
	}
	if closeSocks != nil {
		closeSocks()
		closeSocks = nil
	}
	if closeUdp != nil {
		closeUdp()
		closeUdp = nil
	}
	if closeDns != nil {
		closeDns()
		closeDns = nil
	}
	socksPort, udpPort, dnsPort = 0, 0, 0
	bridgeToken = ""
	if activeSrv != nil {
		_ = activeSrv.Close()
		activeSrv = nil
	}
	lastStatus = nil
}

//export tsnet_init_env
func tsnet_init_env(stateDirC *C.char, cacheDirC *C.char) {
	stateDir := C.GoString(stateDirC)
	cacheDir := C.GoString(cacheDirC)
	envOnce.Do(func() {
		if stateDir != "" {
			_ = os.MkdirAll(stateDir, 0o700)
			_ = os.Setenv("HOME", stateDir)
		}
		if cacheDir != "" {
			_ = os.MkdirAll(cacheDir, 0o700)
			_ = os.Setenv("TMPDIR", cacheDir)
			_ = os.Setenv("XDG_CACHE_HOME", cacheDir)
			_ = os.Setenv("TS_LOGS_DIR", cacheDir)
		}
		_ = os.Setenv("TS_NO_LOGS_NO_SUPPORT", "true")
		ensureControlProxy()
		tsLogf("env initialized stateDir=%q", stateDir)
	})
}

//export tsnet_start
func tsnet_start(
	stateDirC *C.char,
	cacheDirC *C.char,
	hostnameC *C.char,
	authKeyC *C.char,
	controlURLC *C.char,
	acceptSubnetsC C.int,
) *C.char {
	stateDir := C.GoString(stateDirC)
	cacheDir := C.GoString(cacheDirC)
	hostname := strings.TrimSpace(C.GoString(hostnameC))
	authKey := strings.TrimSpace(C.GoString(authKeyC))
	controlURL := strings.TrimSpace(C.GoString(controlURLC))
	wantSubnets := acceptSubnetsC != 0

	ensureControlProxy()

	tsMu.Lock()
	defer tsMu.Unlock()
	stopLocked()

	_ = os.MkdirAll(stateDir, 0o700)
	_ = os.MkdirAll(cacheDir, 0o700)

	var tokBytes [16]byte
	if _, err := rand.Read(tokBytes[:]); err != nil {
		return toCJSON(startResp{Ok: false, Error: "rand: " + err.Error()})
	}
	tok := hex.EncodeToString(tokBytes[:])

	if hostname == "" {
		hostname = "magicalane-android"
	}
	tsLogf("starting tsnet hostname=%q controlURL=%q hasAuthKey=%v acceptSubnets=%v", hostname, controlURL, authKey != "", wantSubnets)
	srv := &tsNode{
		Dir:           stateDir,
		Hostname:      hostname,
		AuthKey:       authKey,
		ControlURL:    controlURL,
		AcceptSubnets: wantSubnets,
		Logf:          tsLogf,
	}
	activeSrv = srv
	activeState = stateDir
	lastErr = ""
	acceptSubnets = wantSubnets

	sp, cs, err := startSocks5Server(srv.Dial, tok)
	if err != nil {
		stopLocked()
		return toCJSON(startResp{Ok: false, Error: "socks5: " + err.Error()})
	}
	up, cu, err := startFramedUdpServer(srv.Dial, tok)
	if err != nil {
		cs()
		stopLocked()
		return toCJSON(startResp{Ok: false, Error: "udp bridge: " + err.Error()})
	}
	dp, cd, err := startMagicDnsServer(func() *ipnstate.Status {
		tsMu.Lock()
		defer tsMu.Unlock()
		return lastStatus
	}, srv.Dial)
	if err != nil {
		cs()
		cu()
		stopLocked()
		return toCJSON(startResp{Ok: false, Error: "dns: " + err.Error()})
	}

	socksPort, udpPort, dnsPort = sp, up, dp
	bridgeToken = tok
	closeSocks, closeUdp, closeDns = cs, cu, cd

	ctx, cancel := context.WithCancel(context.Background())
	watchCancel = cancel

	go func(s *tsNode, sub bool) {
		defer func() {
			if r := recover(); r != nil {
				tsLogLevel("ERROR", "tsnet panic: %v", r)
				tsMu.Lock()
				if activeSrv == s {
					lastErr = fmt.Sprintf("tsnet panic: %v", r)
					stopLocked()
				}
				tsMu.Unlock()
			}
		}()
		if err := s.Start(); err != nil {
			tsLogLevel("ERROR", "tsnet start failed: %v", err)
			tsMu.Lock()
			if activeSrv == s {
				lastErr = err.Error()
				stopLocked()
			}
			tsMu.Unlock()
			return
		}
		lc, err := s.LocalClient()
		if err != nil {
			tsLogLevel("ERROR", "tsnet local client failed: %v", err)
			tsMu.Lock()
			if activeSrv == s {
				lastErr = err.Error()
				stopLocked()
			}
			tsMu.Unlock()
			return
		}
		// Apply AcceptRoutes preference.
		_, _ = lc.EditPrefs(ctx, &ipn.MaskedPrefs{
			Prefs: ipn.Prefs{
				RouteAll: sub,
			},
			RouteAllSet: true,
		})
		// Trigger interactive login if needed (AuthKey handles unattended login).
		loginTriggered := false
		recordedAuthKey := false
		reauthAttempted := false
		prevState := ""
		seenHealth := map[string]bool{}
		pollOnce := func() {
			st, err := lc.Status(ctx)
			if err != nil {
				return
			}
			if st.BackendState != prevState {
				tsLogf("state transition: %q -> %q", prevState, st.BackendState)
				prevState = st.BackendState
			}
			filteredHealth := filterHealthWarnings(st.Health)
			currentHealth := map[string]bool{}
			for _, h := range filteredHealth {
				currentHealth[h] = true
				if !seenHealth[h] {
					tsLogLevel("WARN", "health: %s", h)
				}
			}
			seenHealth = currentHealth
			if st.BackendState == "Running" && !recordedAuthKey && s.AuthKey != "" {
				writeRecordedAuthKeyHash(s.Dir, s.AuthKey)
				recordedAuthKey = true
			}
			if st.BackendState == "NeedsLogin" {
				if s.UsedAuthKey() == "" && s.AuthKey != "" && !reauthAttempted {
					if rec := readRecordedAuthKeyHash(s.Dir); rec != "" && rec != hashAuthKey(s.AuthKey) {
						reauthAttempted = true
						writeRecordedAuthKeyHash(s.Dir, s.AuthKey)
						tsLogf("tsnet: stored auth key changed after NeedsLogin; re-authenticating")
						_ = s.ReauthWithAuthKey(ctx, s.AuthKey)
					} else if st.AuthURL == "" && !loginTriggered {
						loginTriggered = true
						_ = lc.StartLoginInteractive(ctx)
					}
				} else if st.AuthURL == "" && s.UsedAuthKey() == "" && !loginTriggered {
					loginTriggered = true
					_ = lc.StartLoginInteractive(ctx)
				}
			}
			tsMu.Lock()
			if activeSrv == s {
				lastStatus = st
				if st.BackendState == "Running" {
					lastErr = ""
				}
			}
			tsMu.Unlock()
		}

		pollOnce()
		ticker := time.NewTicker(1 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				pollOnce()
			}
		}
	}(srv, wantSubnets)

	return toCJSON(startResp{
		Ok:          true,
		SocksPort:   sp,
		UdpPort:     up,
		DnsPort:     dp,
		BridgeToken: tok,
	})
}

//export tsnet_stop
func tsnet_stop() C.int {
	tsLogf("stopping tsnet")
	tsMu.Lock()
	defer tsMu.Unlock()
	stopLocked()
	return 1
}

//export tsnet_logout
func tsnet_logout() C.int {
	tsLogf("logging out tsnet")
	tsMu.Lock()
	srv := activeSrv
	tsMu.Unlock()
	if srv != nil {
		if lc, err := srv.LocalClient(); err == nil {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = lc.Logout(ctx)
			cancel()
		}
	}
	tsMu.Lock()
	dir := activeState
	stopLocked()
	if dir != "" {
		_ = os.Remove(filepath.Join(dir, "tailscaled.state"))
		clearRecordedAuthKeyHash(dir)
	}
	tsMu.Unlock()
	return 1
}

//export tsnet_status_json
func tsnet_status_json() *C.char {
	tsMu.Lock()
	srv := activeSrv
	st := lastStatus
	sp, up, dp := socksPort, udpPort, dnsPort
	tok := bridgeToken
	errStr := lastErr
	tsMu.Unlock()

	if srv == nil {
		state := "Stopped"
		if errStr != "" {
			state = "Error"
		}
		return toCJSON(statusDTO{BackendState: state, Health: []string{}, Error: errStr})
	}
	if st == nil {
		state := "Starting"
		if errStr != "" {
			state = "Error"
		}
		return toCJSON(statusDTO{
			BackendState: state,
			Health:       []string{},
			SocksPort:    sp,
			UdpPort:      up,
			DnsPort:      dp,
			BridgeToken:  tok,
			Error:        errStr,
		})
	}

	health := filterHealthWarnings(st.Health)
	dto := statusDTO{
		BackendState:    st.BackendState,
		Running:         st.BackendState == "Running",
		AuthURL:         st.AuthURL,
		SelfIPs:         []string{},
		MagicDNSSuffix:  st.MagicDNSSuffix,
		AcceptedSubnets: []string{},
		Health:          health,
		Peers:           []peerDTO{},
		SocksPort:       sp,
		UdpPort:         up,
		DnsPort:         dp,
		BridgeToken:     tok,
		Error:           errStr,
	}
	if st.CurrentTailnet != nil {
		dto.TailnetName = st.CurrentTailnet.Name
	}
	if st.Self != nil {
		dto.SelfHostName = st.Self.HostName
		dto.SelfDNSName = strings.TrimSuffix(st.Self.DNSName, ".")
		for _, ip := range st.Self.TailscaleIPs {
			dto.SelfIPs = append(dto.SelfIPs, ip.String())
		}
	}
	seenSub := map[string]bool{}
	for _, p := range st.Peer {
		if p == nil {
			continue
		}
		pd := peerDTO{
			ID:       string(p.ID),
			HostName: p.HostName,
			DNSName:  strings.TrimSuffix(p.DNSName, "."),
			IPs:      []string{},
			Online:   p.Online,
			OS:       p.OS,
			Subnets:  []string{},
			RxBytes:  p.RxBytes,
			TxBytes:  p.TxBytes,
		}
		for _, ip := range p.TailscaleIPs {
			pd.IPs = append(pd.IPs, ip.String())
		}
		if p.PrimaryRoutes != nil {
			for i := 0; i < p.PrimaryRoutes.Len(); i++ {
				pfx := p.PrimaryRoutes.At(i)
				if pfx.Bits() == 0 {
					// Never treat advertised exit-node default routes (0.0.0.0/0, ::/0)
					// as subnet routes intercepted by the TUN Tailscale bridge.
					continue
				}
				cidr := pfx.String()
				pd.Subnets = append(pd.Subnets, cidr)
				if !seenSub[cidr] {
					seenSub[cidr] = true
					dto.AcceptedSubnets = append(dto.AcceptedSubnets, cidr)
				}
			}
		}
		dto.Peers = append(dto.Peers, pd)
	}
	return toCJSON(dto)
}

//export tsnet_update_interfaces
func tsnet_update_interfaces(rawJSON *C.char) {
	UpdateInterfacesJSON(C.GoString(rawJSON))
}

//export tsnet_set_upstream_proxy
func tsnet_set_upstream_proxy(port C.int, userC *C.char, passC *C.char) {
	SetUpstreamProxy(int(port), C.GoString(userC), C.GoString(passC))
}

//export tsnet_get_logs_json
func tsnet_get_logs_json(limit C.int) *C.char {
	return toCJSON(getTsLogs(int(limit)))
}

//export tsnet_ping_peer
func tsnet_ping_peer(ipC *C.char) *C.char {
	ipStr := strings.TrimSpace(C.GoString(ipC))
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return toCJSON(pingResp{Ok: false, Error: "invalid IP: " + err.Error()})
	}
	tsMu.Lock()
	srv := activeSrv
	tsMu.Unlock()
	if srv == nil {
		return toCJSON(pingResp{Ok: false, Error: "Tailscale is stopped"})
	}
	lc, err := srv.LocalClient()
	if err != nil {
		return toCJSON(pingResp{Ok: false, Error: err.Error()})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	res, err := lc.Ping(ctx, addr, tailcfg.PingDisco)
	if err != nil {
		return toCJSON(pingResp{Ok: false, Error: err.Error()})
	}
	if res.Err != "" {
		return toCJSON(pingResp{Ok: false, Error: res.Err})
	}
	ms := int64(res.LatencySeconds * 1000.0)
	relay := res.Endpoint
	if relay == "" && res.DERPRegionCode != "" {
		relay = "DERP:" + res.DERPRegionCode
	}
	return toCJSON(pingResp{Ok: true, LatencyMs: ms, PeerRelay: relay})
}

//export tsnet_free_string
func tsnet_free_string(p *C.char) {
	if p != nil {
		C.free(unsafe.Pointer(p))
	}
}

func main() {}
