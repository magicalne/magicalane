package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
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
	node := &tsNode{
		Dir:           t.TempDir(),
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
	cgnat := netip.MustParsePrefix("100.64.0.0/10")
	deadline := time.Now().Add(45 * time.Second)
	var ready bool
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		st, err := lc.Status(ctx)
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
				ready = true
				break
			}
		}
		time.Sleep(1 * time.Second)
	}
	if !ready {
		t.Fatalf("tsNode did not reach Running with peer %s (%s); logs=%v", peerHost, peerIP, getTsLogs(100))
	}

	fetchPeer := func(label string) {
		t.Helper()
		want := fmt.Sprintf("TAILNET_PEER_OK:%s:", peerHost)
		var lastErr error
		for attempt := 0; attempt < 10; attempt++ {
			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			conn, err := node.Dial(ctx, "tcp", net.JoinHostPort(peerIP, "8080"))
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
	fetchPeer("initial-cellular")

	// 7. Simulate cellular handover (rmnet_data1 -> rmnet_data2) and verify peer still reachable.
	UpdateInterfacesJSON(`[
		{"name":"rmnet_data2","index":14,"mtu":1460,"up":true,"loopback":false,"default":true,"addrs":["10.222.33.44/24"]},
		{"name":"tun0","index":99,"mtu":1500,"up":true,"loopback":false,"addrs":["198.18.255.254/32"]},
		{"name":"lo","index":1,"mtu":65536,"up":true,"loopback":true,"addrs":["127.0.0.1/8","::1/128"]}
	]`)
	fetchPeer("after-handover")

	// 8. Verify logs are populated and contain no unredacted shim token.
	logs := getTsLogs(200)
	if len(logs) == 0 {
		t.Fatal("expected non-empty tsnet logs after Headscale E2E")
	}
	for _, line := range logs {
		if shim.token != "" && strings.Contains(line, shim.token) {
			t.Fatalf("found unredacted control-proxy token in logs: %q", line)
		}
		if proxyPass != "" && strings.Contains(line, proxyPass) {
			t.Fatalf("found unredacted upstream proxy password in logs: %q", line)
		}
	}
}
