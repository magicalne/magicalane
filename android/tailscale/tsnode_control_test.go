package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"tailscale.com/control/controlclient"
	"tailscale.com/derp"
	"tailscale.com/derp/derphttp"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/ipn/store"
	"tailscale.com/net/netmon"
	"tailscale.com/net/tsdial"
	"tailscale.com/tailcfg"
	"tailscale.com/tsd"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/types/logid"
	"tailscale.com/wgengine"
)

func TestTsNodeControlRequestGoesThroughUpstreamProxy(t *testing.T) {
	ensureTestInterfaceGetter()
	resetNetmonForTest()
	resetTsLogsForTest()

	UpdateInterfacesJSON(`[
		{"name":"rmnet_data1","index":12,"mtu":1460,"up":true,"loopback":false,"default":true,"addrs":["10.120.1.5/24"]},
		{"name":"lo","index":1,"mtu":65536,"up":true,"loopback":true,"addrs":["127.0.0.1/8","::1/128"]}
	]`)

	dummyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen dummy backend: %v", err)
	}
	defer dummyLn.Close()
	go func() {
		for {
			c, err := dummyLn.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	proxyReqCh := make(chan string, 8)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				req, err := http.ReadRequest(bufio.NewReader(conn))
				if err != nil {
					return
				}
				select {
				case proxyReqCh <- req.Method + " " + req.RequestURI:
				default:
				}
				writeProxyResponse(conn, "502 Bad Gateway", "")
			}(c)
		}
	}()
	upPort := ln.Addr().(*net.TCPAddr).Port

	shim := ensureControlProxy()
	if shim == nil {
		t.Fatal("ensureControlProxy returned nil")
	}
	SetUpstreamProxy(upPort, "", "")
	defer SetUpstreamProxy(0, "", "")

	node := &tsNode{
		Dir:        t.TempDir(),
		Hostname:   "android-unit-test",
		AuthKey:    "tskey-auth-unit-test",
		ControlURL: "https://control.invalid.test",
		Logf:       tsLogf,
	}
	if err := node.Start(); err != nil {
		t.Fatalf("node.Start: %v", err)
	}
	defer node.Close()

	select {
	case got := <-proxyReqCh:
		if !strings.Contains(got, "control.invalid.test:443") {
			t.Fatalf("unexpected upstream CONNECT request: %q", got)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("timed out waiting for control request via upstream proxy; logs=%v", getTsLogs(50))
	}

	logs := getTsLogs(200)
	if len(logs) == 0 {
		t.Fatal("expected tsnet logs to be captured")
	}
	for _, line := range logs {
		if shim.token != "" && strings.Contains(line, shim.token) {
			t.Fatalf("leaked proxy token in log line: %q", line)
		}
	}
}

func TestHeadscaleViaMagicalaneProxy(t *testing.T) {
	hsURL := strings.TrimSpace(os.Getenv("HEADSCALE_E2E_URL"))
	if hsURL == "" {
		t.Skip("HEADSCALE_E2E_URL not set; run via env/android-headscale-e2e.sh")
	}
	authKey := strings.TrimSpace(os.Getenv("HEADSCALE_E2E_AUTHKEY"))
	proxyPort, err := strconv.Atoi(strings.TrimSpace(os.Getenv("HEADSCALE_E2E_PROXY_PORT")))
	if err != nil || proxyPort <= 0 {
		t.Fatalf("invalid HEADSCALE_E2E_PROXY_PORT: %q", os.Getenv("HEADSCALE_E2E_PROXY_PORT"))
	}
	proxyUser := os.Getenv("HEADSCALE_E2E_PROXY_USER")
	proxyPass := os.Getenv("HEADSCALE_E2E_PROXY_PASS")
	peerIP := strings.TrimSpace(os.Getenv("HEADSCALE_E2E_PEER_IP"))
	peerHost := strings.TrimSpace(os.Getenv("HEADSCALE_E2E_PEER_HOST"))
	if authKey == "" || peerIP == "" || peerHost == "" {
		t.Fatal("HEADSCALE_E2E_AUTHKEY, HEADSCALE_E2E_PEER_IP, and HEADSCALE_E2E_PEER_HOST are required")
	}

	// 1. Negative twin: direct access to Headscale without proxy must fail.
	directClient := &http.Client{
		Timeout:   3 * time.Second,
		Transport: &http.Transport{Proxy: nil},
	}
	if resp, err := directClient.Get(hsURL + "/health"); err == nil {
		_ = resp.Body.Close()
		t.Fatalf("expected direct access to %s to fail, got status %s", hsURL, resp.Status)
	}

	// 2. Simulate Android 15 5G cellular interface snapshot with VPN tun0 excluded.
	ensureTestInterfaceGetter()
	resetNetmonForTest()
	resetTsLogsForTest()
	UpdateInterfacesJSON(`[
		{"name":"rmnet_data1","index":12,"mtu":1460,"up":true,"loopback":false,"default":true,"addrs":["10.123.45.6/24"]},
		{"name":"tun0","index":99,"mtu":1500,"up":true,"loopback":false,"addrs":["198.18.255.254/32"]},
		{"name":"lo","index":1,"mtu":65536,"up":true,"loopback":true,"addrs":["127.0.0.1/8","::1/128"]}
	]`)

	// 3. Configure control-proxy shim to forward through Magicalane's mixed proxy.
	shim := ensureControlProxy()
	if shim == nil {
		t.Fatal("ensureControlProxy returned nil")
	}
	SetUpstreamProxy(proxyPort, proxyUser, proxyPass)
	defer SetUpstreamProxy(0, "", "")

	// 4. Start tsNode against Headscale.
	stateDir := t.TempDir()
	node := &tsNode{
		Dir:           stateDir,
		Hostname:      "android-hs-e2e",
		AuthKey:       authKey,
		ControlURL:    hsURL,
		AcceptSubnets: true,
		Logf:          tsLogf,
	}
	if err := node.Start(); err != nil {
		t.Fatalf("node.Start: %v", err)
	}
	defer node.Close()

	lc, err := node.LocalClient()
	if err != nil {
		t.Fatalf("LocalClient: %v", err)
	}

	// 5. Wait up to 45s for Running + 100.64.x.y self IP + peer presence.
	waitReady := func(label string, client interface {
		Status(context.Context) (*ipnstate.Status, error)
	}) {
		t.Helper()
		cgnat := netip.MustParsePrefix("100.64.0.0/10")
		deadline := time.Now().Add(45 * time.Second)
		for time.Now().Before(deadline) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			st, err := client.Status(ctx)
			cancel()
			if err == nil && st.BackendState == "Running" && st.Self != nil {
				hasCGNAT := false
				for _, ip := range st.Self.TailscaleIPs {
					if cgnat.Contains(ip) {
						hasCGNAT = true
						break
					}
				}
				hasPeer := false
				for _, p := range st.Peer {
					if p == nil {
						continue
					}
					if p.HostName == peerHost {
						for _, ip := range p.TailscaleIPs {
							if ip.String() == peerIP {
								hasPeer = true
								break
							}
						}
					}
				}
				if hasCGNAT && hasPeer {
					return
				}
			}
			time.Sleep(1 * time.Second)
		}
		t.Fatalf("%s: tsNode did not reach Running with peer %s (%s); logs=%v", label, peerHost, peerIP, getTsLogs(100))
	}
	waitReady("initial", lc)

	fetchPeer := func(n *tsNode, label string) {
		t.Helper()
		want := fmt.Sprintf("TAILNET_PEER_OK:%s:", peerHost)
		var lastErr error
		for attempt := 0; attempt < 10; attempt++ {
			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			conn, err := n.Dial(ctx, "tcp", net.JoinHostPort(peerIP, "8080"))
			cancel()
			if err != nil {
				lastErr = err
				time.Sleep(1 * time.Second)
				continue
			}
			_ = conn.SetDeadline(time.Now().Add(6 * time.Second))
			_, err = fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", peerHost)
			if err != nil {
				_ = conn.Close()
				lastErr = err
				time.Sleep(1 * time.Second)
				continue
			}
			raw, err := io.ReadAll(conn)
			_ = conn.Close()
			if err == nil && strings.Contains(string(raw), want) {
				return
			}
			lastErr = fmt.Errorf("unexpected response %q err=%v", string(raw), err)
			time.Sleep(1 * time.Second)
		}
		t.Fatalf("%s: failed to reach peer %s:%d via DERP-over-Magicalane: %v; logs=%v", label, peerIP, 8080, lastErr, getTsLogs(80))
	}

	// 6. Reach peer over DERP-through-Magicalane QUIC tunnel.
	fetchPeer(node, "initial-cellular")

	// 7. Simulate cellular handover (rmnet_data1 -> rmnet_data2) and verify peer still reachable.
	UpdateInterfacesJSON(`[
		{"name":"rmnet_data2","index":14,"mtu":1460,"up":true,"loopback":false,"default":true,"addrs":["10.222.33.44/24"]},
		{"name":"tun0","index":99,"mtu":1500,"up":true,"loopback":false,"addrs":["198.18.255.254/32"]},
		{"name":"lo","index":1,"mtu":65536,"up":true,"loopback":true,"addrs":["127.0.0.1/8","::1/128"]}
	]`)
	fetchPeer(node, "after-handover")

	// 8. Restart on the same stateDir with an invalid/expired auth key and verify
	// tsNode omits it and stays connected to Headscale and peers.
	_ = node.Close()
	resetTsLogsForTest()
	node2 := &tsNode{
		Dir:           stateDir,
		Hostname:      "android-hs-e2e",
		AuthKey:       "hskey-definitely-invalid-expired-on-restart",
		ControlURL:    hsURL,
		AcceptSubnets: true,
		Logf:          tsLogf,
	}
	if err := node2.Start(); err != nil {
		t.Fatalf("node2.Start: %v", err)
	}
	defer node2.Close()
	lc2, err := node2.LocalClient()
	if err != nil {
		t.Fatalf("node2.LocalClient: %v", err)
	}
	waitReady("after-restart-stale-key", lc2)
	fetchPeer(node2, "after-restart-stale-key")

	// 9. Verify logs are populated, show persisted node reuse, and contain no unredacted secrets.
	logs := getTsLogs(200)
	if len(logs) == 0 {
		t.Fatal("expected non-empty tsnet logs after Headscale E2E")
	}
	sawReuse := false
	for _, line := range logs {
		if strings.Contains(line, "reusing persisted node key") {
			sawReuse = true
		}
		if shim.token != "" && strings.Contains(line, shim.token) {
			t.Fatalf("found unredacted control-proxy token in logs: %q", line)
		}
		if proxyPass != "" && strings.Contains(line, proxyPass) {
			t.Fatalf("found unredacted upstream proxy password in logs: %q", line)
		}
	}
	if !sawReuse {
		t.Fatalf("expected restart log to mention reusing persisted node key; logs=%v", logs)
	}
}

func startLoopbackDERPMap(t *testing.T) *tailcfg.DERPMap {
	t.Helper()
	d := derp.NewServer(key.NewNode(), t.Logf)
	httpsrv := httptest.NewUnstartedServer(derphttp.Handler(d))
	httpsrv.Config.ErrorLog = logger.StdLogger(t.Logf)
	httpsrv.Config.TLSNextProto = make(map[string]func(*http.Server, *tls.Conn, http.Handler))
	httpsrv.StartTLS()
	t.Cleanup(func() {
		httpsrv.CloseClientConnections()
		httpsrv.Close()
		d.Close()
	})
	return &tailcfg.DERPMap{
		Regions: map[int]*tailcfg.DERPRegion{
			1: {
				RegionID:   1,
				RegionCode: "test",
				Nodes: []*tailcfg.DERPNode{
					{
						Name:             "t1",
						RegionID:         1,
						HostName:         "127.0.0.1",
						IPv4:             "127.0.0.1",
						IPv6:             "none",
						STUNPort:         -1,
						DERPPort:         httpsrv.Listener.Addr().(*net.TCPAddr).Port,
						InsecureForTests: true,
					},
				},
			},
		},
	}
}

func startLoopbackTestControl(t *testing.T, authKey string) (*testcontrol.Server, *httptest.Server) {
	t.Helper()
	ctrl := &testcontrol.Server{
		DERPMap:        startLoopbackDERPMap(t),
		RequireAuthKey: authKey,
		Logf:           t.Logf,
	}
	hs := httptest.NewUnstartedServer(ctrl)
	ctrl.HTTPTestServer = hs
	hs.Start()
	t.Cleanup(hs.Close)
	return ctrl, hs
}

func waitForRunningNode(t *testing.T, node *tsNode, label string) string {
	t.Helper()
	lc, err := node.LocalClient()
	if err != nil {
		t.Fatalf("%s: LocalClient: %v", label, err)
	}
	var lastState string
	var lastHealth []string
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		st, err := lc.Status(ctx)
		cancel()
		if err == nil {
			lastState = st.BackendState
			lastHealth = st.Health
			if st.BackendState == "Running" && st.Self != nil && st.Self.PublicKey.String() != "" {
				return st.Self.PublicKey.String()
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("%s: node did not reach Running (lastState=%q health=%v); logs=%v", label, lastState, lastHealth, getTsLogs(100))
	return ""
}

func openLocalBackendForTest(t *testing.T, dir string) (*ipnlocal.LocalBackend, func()) {
	t.Helper()
	sys := new(tsd.System)
	mon, err := netmon.New(t.Logf)
	if err != nil {
		t.Fatalf("netmon.New: %v", err)
	}
	dialer := &tsdial.Dialer{Logf: t.Logf}
	eng, err := wgengine.NewUserspaceEngine(t.Logf, wgengine.Config{
		NetMon:        mon,
		Dialer:        dialer,
		SetSubsystem:  sys.Set,
		ControlKnobs:  sys.ControlKnobs(),
		HealthTracker: sys.HealthTracker(),
		Metrics:       sys.UserMetricsRegistry(),
	})
	if err != nil {
		_ = mon.Close()
		t.Fatalf("NewUserspaceEngine: %v", err)
	}
	sys.Set(eng)
	st, err := store.New(t.Logf, filepath.Join(dir, "tailscaled.state"))
	if err != nil {
		eng.Close()
		_ = dialer.Close()
		_ = mon.Close()
		t.Fatalf("store.New: %v", err)
	}
	sys.Set(st)
	var logID logid.PublicID
	lb, err := ipnlocal.NewLocalBackend(t.Logf, logID, sys, controlclient.LoginDefault|controlclient.LocalBackendStartKeyOSNeutral)
	if err != nil {
		eng.Close()
		_ = dialer.Close()
		_ = mon.Close()
		t.Fatalf("NewLocalBackend: %v", err)
	}
	return lb, func() {
		lb.Shutdown()
		eng.Close()
		_ = dialer.Close()
		_ = mon.Close()
	}
}

func TestSelectStartAuthKey(t *testing.T) {
	ensureTestInterfaceGetter()
	resetNetmonForTest()
	resetTsLogsForTest()
	ensureControlProxy()
	SetUpstreamProxy(0, "", "")
	UpdateInterfacesJSON(`[
		{"name":"rmnet_data1","index":12,"mtu":1460,"up":true,"loopback":false,"default":true,"addrs":["10.120.1.5/24"]},
		{"name":"lo","index":1,"mtu":65536,"up":true,"loopback":true,"addrs":["127.0.0.1/8","::1/128"]}
	]`)

	// Case 1: Fresh store returns configured key.
	freshDir := t.TempDir()
	lbFresh, closeFresh := openLocalBackendForTest(t, freshDir)
	got, reusing := selectStartAuthKey(lbFresh, "https://headscale.example.com", "hskey-1")
	closeFresh()
	if got != "hskey-1" || reusing {
		t.Fatalf("fresh store: got=(%q,%v), want=(\"hskey-1\",false)", got, reusing)
	}

	// Register a real node against loopback testcontrol to persist tailscaled.state.
	_, hs := startLoopbackTestControl(t, "single-use-key-1")
	stateDir := t.TempDir()
	node := &tsNode{
		Dir:        stateDir,
		Hostname:   "select-key-test",
		AuthKey:    "single-use-key-1",
		ControlURL: hs.URL,
		Logf:       tsLogf,
	}
	if err := node.Start(); err != nil {
		t.Fatalf("node.Start: %v", err)
	}
	waitForRunningNode(t, node, "seed")
	_ = node.Close()

	// Case 2: Persisted node with same ControlURL (including trailing slash) omits auth key.
	lbSame, closeSame := openLocalBackendForTest(t, stateDir)
	got, reusing = selectStartAuthKey(lbSame, hs.URL+"/", "single-use-key-1")
	if got != "" || !reusing {
		closeSame()
		t.Fatalf("same control URL: got=(%q,%v), want=(\"\",true)", got, reusing)
	}

	// Case 3: Different ControlURL returns configured auth key.
	got, reusing = selectStartAuthKey(lbSame, "https://other.example.com", "new-key-2")
	if got != "new-key-2" || reusing {
		closeSame()
		t.Fatalf("different control URL: got=(%q,%v), want=(\"new-key-2\",false)", got, reusing)
	}

	// Case 4: Logged-out prefs returns configured auth key.
	if _, err := lbSame.EditPrefs(&ipn.MaskedPrefs{
		Prefs:        ipn.Prefs{LoggedOut: true},
		LoggedOutSet: true,
	}); err != nil {
		closeSame()
		t.Fatalf("EditPrefs LoggedOut: %v", err)
	}
	got, reusing = selectStartAuthKey(lbSame, hs.URL, "fresh-key-3")
	closeSame()
	if got != "fresh-key-3" || reusing {
		t.Fatalf("logged-out prefs: got=(%q,%v), want=(\"fresh-key-3\",false)", got, reusing)
	}
}

func TestTsNodeRestartOmitsAuthKeyOnWire(t *testing.T) {
	ensureTestInterfaceGetter()
	resetNetmonForTest()
	resetTsLogsForTest()
	ensureControlProxy()
	SetUpstreamProxy(0, "", "")
	UpdateInterfacesJSON(`[
		{"name":"rmnet_data1","index":12,"mtu":1460,"up":true,"loopback":false,"default":true,"addrs":["10.120.1.5/24"]},
		{"name":"lo","index":1,"mtu":65536,"up":true,"loopback":true,"addrs":["127.0.0.1/8","::1/128"]}
	]`)

	ctrl, hs := startLoopbackTestControl(t, "single-use-key-1")
	stateDir := t.TempDir()

	// 1. Initial registration sends the auth key and persists the node key.
	node1 := &tsNode{
		Dir:        stateDir,
		Hostname:   "wire-restart-test",
		AuthKey:    "single-use-key-1",
		ControlURL: hs.URL,
		Logf:       tsLogf,
	}
	if err := node1.Start(); err != nil {
		t.Fatalf("node1.Start: %v", err)
	}
	nodeKey1 := waitForRunningNode(t, node1, "node1")
	if node1.UsedAuthKey() != "single-use-key-1" {
		t.Fatalf("expected node1.UsedAuthKey()=single-use-key-1, got %q", node1.UsedAuthKey())
	}
	_ = node1.Close()

	// 2. Restart with the same AuthKey when control no longer requires it:
	// must reuse persisted NodeKey and omit AuthKey.
	ctrl.RequireAuthKey = ""
	node2 := &tsNode{
		Dir:        stateDir,
		Hostname:   "wire-restart-test",
		AuthKey:    "single-use-key-1",
		ControlURL: hs.URL,
		Logf:       tsLogf,
	}
	if err := node2.Start(); err != nil {
		t.Fatalf("node2.Start: %v", err)
	}
	nodeKey2 := waitForRunningNode(t, node2, "node2")
	if nodeKey2 != nodeKey1 {
		t.Fatalf("expected persisted node key %s, got %s", nodeKey1, nodeKey2)
	}
	if node2.UsedAuthKey() != "" {
		t.Fatalf("expected node2.UsedAuthKey()=\"\", got %q", node2.UsedAuthKey())
	}
	_ = node2.Close()

	// 3. Wire-level proof: re-enable RequireAuthKey = "single-use-key-1" and restart
	// with AuthKey = "single-use-key-1". Because tsNode omits req.Auth on restart,
	// testcontrol MUST reject the request with "invalid authkey".
	ctrl.RequireAuthKey = "single-use-key-1"
	node3 := &tsNode{
		Dir:        stateDir,
		Hostname:   "wire-restart-test",
		AuthKey:    "single-use-key-1",
		ControlURL: hs.URL,
		Logf:       tsLogf,
	}
	if err := node3.Start(); err != nil {
		t.Fatalf("node3.Start: %v", err)
	}
	defer node3.Close()
	if node3.UsedAuthKey() != "" {
		t.Fatalf("expected node3.UsedAuthKey()=\"\", got %q", node3.UsedAuthKey())
	}
	lc3, err := node3.LocalClient()
	if err != nil {
		t.Fatalf("node3.LocalClient: %v", err)
	}
	sawRejected := false
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		st, err := lc3.Status(ctx)
		cancel()
		if err == nil {
			for _, h := range st.Health {
				if strings.Contains(h, "invalid authkey") {
					sawRejected = true
					break
				}
			}
		}
		if sawRejected {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !sawRejected {
		t.Fatalf("expected testcontrol to reject restart with 'invalid authkey' (proving req.Auth was omitted); logs=%v", getTsLogs(100))
	}
}

func TestCloseOnErrorPoolAndConcurrentClose(t *testing.T) {
	var order []int
	run := func() (reterr error) {
		var closePool closeOnErrorPool
		defer closePool.closeAllIfError(&reterr)
		closePool.addFunc(func() { order = append(order, 1) })
		closePool.addFunc(func() { order = append(order, 2) })
		closePool.addFunc(func() { order = append(order, 3) })
		return errors.New("boom")
	}
	if err := run(); err == nil {
		t.Fatal("expected error from run()")
	}
	if len(order) != 3 || order[0] != 3 || order[1] != 2 || order[2] != 1 {
		t.Fatalf("expected LIFO cleanup [3 2 1], got %v", order)
	}

	// Verify concurrent Start() and Close() complete without races or panics.
	ensureTestInterfaceGetter()
	resetNetmonForTest()
	ensureControlProxy()
	SetUpstreamProxy(0, "", "")
	for i := 0; i < 5; i++ {
		node := &tsNode{
			Dir:        t.TempDir(),
			Hostname:   fmt.Sprintf("race-close-%d", i),
			ControlURL: "https://control.invalid.test",
			Logf:       func(string, ...any) {},
		}
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_ = node.Start()
		}()
		go func() {
			defer wg.Done()
			time.Sleep(time.Duration(i*2) * time.Millisecond)
			_ = node.Close()
		}()
		wg.Wait()
		_ = node.Close()
	}
}
