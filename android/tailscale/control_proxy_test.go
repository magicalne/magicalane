package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

func startMockUpstreamProxy(t *testing.T, expectedUser, expectedPass string, rewriteTo string) (int, *[]string, *sync.Mutex, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock upstream: %v", err)
	}
	var mu sync.Mutex
	var seen []string
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				if expectedUser != "" || expectedPass != "" {
					want := "Basic " + base64.StdEncoding.EncodeToString([]byte(expectedUser+":"+expectedPass))
					if req.Header.Get("Proxy-Authorization") != want {
						writeProxyResponse(conn, "407 Proxy Authentication Required", "")
						return
					}
				}
				if req.Method != http.MethodConnect {
					writeProxyResponse(conn, "405 Method Not Allowed", "")
					return
				}
				target := req.RequestURI
				mu.Lock()
				seen = append(seen, target)
				mu.Unlock()

				dialAddr := target
				if rewriteTo != "" {
					dialAddr = rewriteTo
				}
				remote, err := net.DialTimeout("tcp", dialAddr, 3*time.Second)
				if err != nil {
					writeProxyResponse(conn, "502 Bad Gateway", "")
					return
				}
				defer remote.Close()
				_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
				spliceConns(&bufferedConn{Conn: conn, r: br}, remote)
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, &seen, &mu, func() { _ = ln.Close() }
}

func basicAuthHeader(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

func TestControlProxyAuthRequired(t *testing.T) {
	srv, err := newControlProxyServer("secret-token")
	if err != nil {
		t.Fatalf("newControlProxyServer: %v", err)
	}
	defer srv.Close()

	for _, hdr := range []string{"", basicAuthHeader("mgl", "wrong-token"), basicAuthHeader("other", "secret-token")} {
		c, err := net.Dial("tcp", srv.ln.Addr().String())
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		req := "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n"
		if hdr != "" {
			req += "Proxy-Authorization: " + hdr + "\r\n"
		}
		req += "\r\n"
		_, _ = io.WriteString(c, req)
		resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
		_ = c.Close()
		if err != nil {
			t.Fatalf("read response: %v", err)
		}
		if resp.StatusCode != http.StatusProxyAuthRequired {
			t.Fatalf("expected 407 for auth %q, got %d", hdr, resp.StatusCode)
		}
	}
}

func TestControlProxyConnectViaUpstreamAndAuth(t *testing.T) {
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer echoLn.Close()
	go func() {
		c, err := echoLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(c, c)
	}()

	upPort, seen, mu, closeUp := startMockUpstreamProxy(t, "u1", "p1", echoLn.Addr().String())
	defer closeUp()

	srv, err := newControlProxyServer("tok123")
	if err != nil {
		t.Fatalf("newControlProxyServer: %v", err)
	}
	defer srv.Close()
	srv.setUpstream(upPort, "u1", "p1")

	c, err := net.Dial("tcp", srv.ln.Addr().String())
	if err != nil {
		t.Fatalf("dial shim: %v", err)
	}
	defer c.Close()
	_, _ = io.WriteString(c, "CONNECT control.example.test:443 HTTP/1.1\r\nHost: control.example.test:443\r\nProxy-Authorization: "+basicAuthHeader("mgl", "tok123")+"\r\n\r\n")
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("read CONNECT resp: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %s", resp.Status)
	}
	payload := "hello-over-connect"
	if _, err := io.WriteString(c, payload); err != nil {
		t.Fatalf("write payload: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(br, got); err != nil {
		t.Fatalf("read echoed payload: %v", err)
	}
	if string(got) != payload {
		t.Fatalf("echo mismatch: got %q want %q", string(got), payload)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(*seen) != 1 || (*seen)[0] != "control.example.test:443" {
		t.Fatalf("expected upstream CONNECT to control.example.test:443, got %v", *seen)
	}
}

func TestControlProxyPlainHttpUpgradeViaUpstream(t *testing.T) {
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen backend: %v", err)
	}
	defer backendLn.Close()
	go func() {
		c, err := backendLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		if req.Header.Get("Proxy-Authorization") != "" || req.Header.Get("Proxy-Connection") != "" {
			_, _ = io.WriteString(c, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
			return
		}
		if !strings.EqualFold(req.Header.Get("Upgrade"), "tailscale-control-protocol") {
			_, _ = io.WriteString(c, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
			return
		}
		_, _ = io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: tailscale-control-protocol\r\nConnection: Upgrade\r\n\r\nSERVER_EARLY")
		buf := make([]byte, 12)
		if _, err := io.ReadFull(br, buf); err == nil {
			_, _ = c.Write([]byte("ECHO:" + string(buf)))
		}
	}()

	upPort, seen, mu, closeUp := startMockUpstreamProxy(t, "", "", backendLn.Addr().String())
	defer closeUp()

	srv, err := newControlProxyServer("tok-up")
	if err != nil {
		t.Fatalf("newControlProxyServer: %v", err)
	}
	defer srv.Close()
	srv.setUpstream(upPort, "", "")

	c, err := net.Dial("tcp", srv.ln.Addr().String())
	if err != nil {
		t.Fatalf("dial shim: %v", err)
	}
	defer c.Close()
	_, _ = io.WriteString(c, "POST http://control.example:18080/ts2021 HTTP/1.1\r\n"+
		"Host: control.example:18080\r\n"+
		"Proxy-Authorization: "+basicAuthHeader("mgl", "tok-up")+"\r\n"+
		"Proxy-Connection: keep-alive\r\n"+
		"Upgrade: tailscale-control-protocol\r\n"+
		"Connection: upgrade\r\n"+
		"Content-Length: 0\r\n\r\n")
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("read 101 response: %v", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("expected 101, got %s", resp.Status)
	}
	early := make([]byte, len("SERVER_EARLY"))
	if _, err := io.ReadFull(br, early); err != nil {
		t.Fatalf("read early upgraded bytes: %v", err)
	}
	if string(early) != "SERVER_EARLY" {
		t.Fatalf("got early=%q, want SERVER_EARLY", string(early))
	}
	if _, err := io.WriteString(c, "NOISE_FRAME!"); err != nil {
		t.Fatalf("write noise frame: %v", err)
	}
	echo := make([]byte, len("ECHO:NOISE_FRAME!"))
	if _, err := io.ReadFull(br, echo); err != nil {
		t.Fatalf("read echoed noise frame: %v", err)
	}
	if string(echo) != "ECHO:NOISE_FRAME!" {
		t.Fatalf("got %q, want ECHO:NOISE_FRAME!", string(echo))
	}

	mu.Lock()
	defer mu.Unlock()
	if len(*seen) != 1 || (*seen)[0] != "control.example:18080" {
		t.Fatalf("expected upstream CONNECT control.example:18080, got %v", *seen)
	}
}

func TestControlProxyPlainHttpNonUpgradeCloses(t *testing.T) {
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen backend: %v", err)
	}
	defer backendLn.Close()
	reqCh := make(chan *http.Request, 1)
	go func() {
		c, err := backendLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		req, err := http.ReadRequest(bufio.NewReader(c))
		if err != nil {
			return
		}
		reqCh <- req
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\npong")
	}()

	upPort, _, _, closeUp := startMockUpstreamProxy(t, "", "", backendLn.Addr().String())
	defer closeUp()

	srv, err := newControlProxyServer("tok-http")
	if err != nil {
		t.Fatalf("newControlProxyServer: %v", err)
	}
	defer srv.Close()
	srv.setUpstream(upPort, "", "")

	c, err := net.Dial("tcp", srv.ln.Addr().String())
	if err != nil {
		t.Fatalf("dial shim: %v", err)
	}
	defer c.Close()
	_, _ = io.WriteString(c, "GET http://control.example:18080/key?v=1 HTTP/1.1\r\n"+
		"Host: control.example:18080\r\n"+
		"Proxy-Authorization: "+basicAuthHeader("mgl", "tok-http")+"\r\n"+
		"Proxy-Connection: keep-alive\r\n"+
		"Connection: keep-alive\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if string(body) != "pong" {
		t.Fatalf("got body %q, want pong", string(body))
	}
	gotReq := <-reqCh
	if gotReq.URL.Scheme != "" || gotReq.URL.Host != "" {
		t.Fatalf("expected origin-form URL, got %q", gotReq.URL.String())
	}
	if gotReq.Header.Get("Proxy-Authorization") != "" || gotReq.Header.Get("Proxy-Connection") != "" {
		t.Fatalf("expected proxy headers stripped, got %v", gotReq.Header)
	}
	if !strings.EqualFold(gotReq.Header.Get("Connection"), "close") {
		t.Fatalf("expected Connection: close, got %q", gotReq.Header.Get("Connection"))
	}
}

func TestControlProxyDirectFallbackWhenUpstreamOffOrRefused(t *testing.T) {
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	_, echoPort, _ := net.SplitHostPort(echoLn.Addr().String())

	// Grab a closed port to simulate an upstream proxy refusing connections.
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen closed: %v", err)
	}
	closedPort := closedLn.Addr().(*net.TCPAddr).Port
	_ = closedLn.Close()

	srv, err := newControlProxyServer("tok-fb")
	if err != nil {
		t.Fatalf("newControlProxyServer: %v", err)
	}
	defer srv.Close()

	// Test 1: upstreamPort == 0 -> direct dial succeeds.
	srv.setUpstream(0, "", "")
	runEcho := func(target string) {
		t.Helper()
		c, err := net.Dial("tcp", srv.ln.Addr().String())
		if err != nil {
			t.Fatalf("dial shim: %v", err)
		}
		defer c.Close()
		_, _ = io.WriteString(c, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\nProxy-Authorization: "+basicAuthHeader("mgl", "tok-fb")+"\r\n\r\n")
		br := bufio.NewReader(c)
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		if err != nil {
			t.Fatalf("read resp: %v", err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200, got %s", resp.Status)
		}
		_, _ = io.WriteString(c, "ok")
		buf := make([]byte, 2)
		if _, err := io.ReadFull(br, buf); err != nil || string(buf) != "ok" {
			t.Fatalf("echo failed: %q %v", string(buf), err)
		}
	}
	runEcho(echoLn.Addr().String())

	// Test 2: upstreamPort refuses connection for a non-loopback host -> falls back to direct dial.
	// Serve a minimal DNS A response pointing fallback.example.test -> 127.0.0.1 so
	// shouldBypassUpstream("fallback.example.test") is false while direct dial hits echoLn.
	dnsConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen fake dns: %v", err)
	}
	defer dnsConn.Close()
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := dnsConn.ReadFrom(buf)
			if err != nil || n < 12 {
				return
			}
			// Walk QNAME end (zero-length label) + 4-byte QTYPE/QCLASS.
			pos := 12
			for pos < n && buf[pos] != 0 {
				pos += int(buf[pos]) + 1
			}
			qend := pos + 5
			if qend > n {
				continue
			}
			resp := make([]byte, 0, qend+16)
			resp = append(resp, buf[0], buf[1], 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00)
			resp = append(resp, buf[12:qend]...)
			// Answer: compression pointer to 0x0c, TYPE A, CLASS IN, TTL 60, RDLEN 4, 127.0.0.1.
			resp = append(resp, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 127, 0, 0, 1)
			_, _ = dnsConn.WriteTo(resp, addr)
		}
	}()
	resetTsLogsForTest()
	srv.directDialer = &net.Dialer{
		Timeout: 5 * time.Second,
		Resolver: &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "udp", dnsConn.LocalAddr().String())
			},
		},
	}
	srv.setUpstream(closedPort, "", "")
	runEcho("fallback.example.test:" + echoPort)

	foundWarn := false
	for _, line := range getTsLogs(50) {
		if strings.Contains(line, "falling back to direct") {
			foundWarn = true
			break
		}
	}
	if !foundWarn {
		t.Fatalf("expected fallback warning log, got %v", getTsLogs(50))
	}
}

func TestControlProxyLoopGuardBypassesLoopbackAndTailnet(t *testing.T) {
	bypassCases := []string{
		"127.0.0.1",
		"127.1.2.3",
		"::1",
		"[::1]",
		"localhost",
		"LOCALHOST",
		"100.64.0.1",
		"100.100.100.100",
		"fd7a:115c:a1e0::1",
		"[fd7a:115c:a1e0::abcd]",
	}
	for _, h := range bypassCases {
		if !shouldBypassUpstream(h) {
			t.Fatalf("expected shouldBypassUpstream(%q) == true", h)
		}
	}
	proxyCases := []string{
		"magicalane.duckdns.org",
		"headscale.lab.internal",
		"8.8.8.8",
		"203.0.113.10",
		"2001:db8::1",
	}
	for _, h := range proxyCases {
		if shouldBypassUpstream(h) {
			t.Fatalf("expected shouldBypassUpstream(%q) == false", h)
		}
	}
}
