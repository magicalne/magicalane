package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"tailscale.com/net/tshttpproxy"
)

const controlNoProxy = "127.0.0.1,localhost,::1,100.64.0.0/10,fd7a:115c:a1e0::/48,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"

var (
	tsCGNATPrefix = netip.MustParsePrefix("100.64.0.0/10")
	tsULAPrefix   = netip.MustParsePrefix("fd7a:115c:a1e0::/48")

	controlProxyOnce   sync.Once
	globalControlProxy *controlProxyServer
)

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}

func (b *bufferedConn) CloseWrite() error {
	if cw, ok := b.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

type controlProxyServer struct {
	ln           net.Listener
	port         int
	token        string
	directDialer *net.Dialer

	mu           sync.RWMutex
	upstreamPort int
	upstreamUser string
	upstreamPass string
}

func newControlProxyServer(token string) (*controlProxyServer, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	s := &controlProxyServer{
		ln:           ln,
		port:         ln.Addr().(*net.TCPAddr).Port,
		token:        token,
		directDialer: &net.Dialer{Timeout: 8 * time.Second},
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.handleConn(c)
		}
	}()
	return s, nil
}

func (s *controlProxyServer) Close() error {
	return s.ln.Close()
}

func (s *controlProxyServer) setUpstream(port int, user, pass string) bool {
	if port < 0 || port > 65535 {
		port = 0
	}
	s.mu.Lock()
	changed := s.upstreamPort != port || s.upstreamUser != user || s.upstreamPass != pass
	s.upstreamPort = port
	s.upstreamUser = user
	s.upstreamPass = pass
	s.mu.Unlock()
	return changed
}

func ensureControlProxy() *controlProxyServer {
	controlProxyOnce.Do(func() {
		var raw [16]byte
		if _, err := rand.Read(raw[:]); err != nil {
			tsLogLevel("ERROR", "control-proxy: failed to generate auth token: %v", err)
			return
		}
		tok := hex.EncodeToString(raw[:])
		srv, err := newControlProxyServer(tok)
		if err != nil {
			tsLogLevel("ERROR", "control-proxy: listen failed: %v", err)
			return
		}
		globalControlProxy = srv
		proxyURL := fmt.Sprintf("http://mgl:%s@127.0.0.1:%d", tok, srv.port)
		_ = os.Setenv("HTTP_PROXY", proxyURL)
		_ = os.Setenv("HTTPS_PROXY", proxyURL)
		_ = os.Setenv("NO_PROXY", controlNoProxy)
		_ = os.Setenv("http_proxy", proxyURL)
		_ = os.Setenv("https_proxy", proxyURL)
		_ = os.Setenv("no_proxy", controlNoProxy)
		tsLogf("control-proxy: listening on 127.0.0.1:%d", srv.port)
	})
	return globalControlProxy
}

// SetUpstreamProxy dynamically updates the Magicalane local mixed-proxy port
// that the permanent loopback control-proxy shim forwards public traffic through.
func SetUpstreamProxy(port int, user, pass string) {
	srv := ensureControlProxy()
	if srv == nil {
		return
	}
	if srv.setUpstream(port, user, pass) {
		tsLogf("control-proxy: upstream port=%d auth=%v", port, user != "")
		tshttpproxy.InvalidateCache()
		notifyActiveNetMon(true)
	}
}

func shouldBypassUpstream(host string) bool {
	h := strings.TrimSpace(strings.Trim(host, "[]"))
	if strings.EqualFold(h, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(h)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	if addr.IsLoopback() {
		return true
	}
	return tsCGNATPrefix.Contains(addr) || tsULAPrefix.Contains(addr)
}

func verifyProxyAuth(req *http.Request, expectedToken string) bool {
	hdr := req.Header.Get("Proxy-Authorization")
	if hdr == "" {
		return false
	}
	parts := strings.SplitN(hdr, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Basic") {
		return false
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(parts[1]))
	if err != nil {
		return false
	}
	cred := strings.SplitN(string(decoded), ":", 2)
	if len(cred) != 2 || cred[0] != "mgl" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(cred[1]), []byte(expectedToken)) == 1
}

func normalizeTarget(rawHost, defaultPort string) string {
	h := strings.TrimSpace(rawHost)
	if h == "" {
		return ""
	}
	if _, _, err := net.SplitHostPort(h); err == nil {
		return h
	}
	return net.JoinHostPort(strings.Trim(h, "[]"), defaultPort)
}

func dialUpstreamConnect(ctx context.Context, upPort int, upUser, upPass, target string) (net.Conn, error) {
	d := net.Dialer{Timeout: 5 * time.Second}
	pconn, err := d.DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", upPort))
	if err != nil {
		return nil, err
	}
	_ = pconn.SetDeadline(time.Now().Add(10 * time.Second))
	var authLine string
	if upUser != "" || upPass != "" {
		encoded := base64.StdEncoding.EncodeToString([]byte(upUser + ":" + upPass))
		authLine = fmt.Sprintf("Proxy-Authorization: Basic %s\r\n", encoded)
	}
	reqStr := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n%s\r\n", target, target, authLine)
	if _, err := io.WriteString(pconn, reqStr); err != nil {
		_ = pconn.Close()
		return nil, err
	}
	pbr := bufio.NewReader(pconn)
	resp, err := http.ReadResponse(pbr, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = pconn.Close()
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = pconn.Close()
		return nil, fmt.Errorf("upstream CONNECT status %s", resp.Status)
	}
	_ = pconn.SetDeadline(time.Time{})
	return &bufferedConn{Conn: pconn, r: pbr}, nil
}

func (s *controlProxyServer) dialTarget(ctx context.Context, target string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		host = target
	}
	s.mu.RLock()
	upPort := s.upstreamPort
	upUser := s.upstreamUser
	upPass := s.upstreamPass
	s.mu.RUnlock()

	if upPort > 0 && !shouldBypassUpstream(host) {
		conn, err := dialUpstreamConnect(ctx, upPort, upUser, upPass, target)
		if err == nil {
			return conn, nil
		}
		tsLogLevel("WARN", "control-proxy: upstream CONNECT %s failed (%v), falling back to direct", target, err)
	}
	return s.directDialer.DialContext(ctx, "tcp", target)
}

func writeProxyResponse(c net.Conn, status, extraHdrs string) {
	_, _ = fmt.Fprintf(c, "HTTP/1.1 %s\r\n%sContent-Length: 0\r\nConnection: close\r\n\r\n", status, extraHdrs)
}

func spliceConns(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	copySide := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}
	go copySide(b, a)
	go copySide(a, b)
	wg.Wait()
}

func (s *controlProxyServer) handleConn(c net.Conn) {
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(15 * time.Second))
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	if !verifyProxyAuth(req, s.token) {
		writeProxyResponse(c, "407 Proxy Authentication Required", "Proxy-Authenticate: Basic realm=\"mgl\"\r\n")
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if req.Method == http.MethodConnect {
		target := normalizeTarget(req.RequestURI, "443")
		if target == "" {
			target = normalizeTarget(req.Host, "443")
		}
		if target == "" {
			writeProxyResponse(c, "400 Bad Request", "")
			return
		}
		remote, err := s.dialTarget(ctx, target)
		if err != nil {
			writeProxyResponse(c, "502 Bad Gateway", "")
			return
		}
		defer remote.Close()
		if _, err := io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		_ = c.SetDeadline(time.Time{})
		spliceConns(&bufferedConn{Conn: c, r: br}, remote)
		return
	}

	defaultPort := "80"
	if strings.EqualFold(req.URL.Scheme, "https") {
		defaultPort = "443"
	}
	targetHost := req.URL.Host
	if targetHost == "" {
		targetHost = req.Host
	}
	target := normalizeTarget(targetHost, defaultPort)
	if target == "" {
		writeProxyResponse(c, "400 Bad Request", "")
		return
	}
	remote, err := s.dialTarget(ctx, target)
	if err != nil {
		writeProxyResponse(c, "502 Bad Gateway", "")
		return
	}
	defer remote.Close()

	req.Header.Del("Proxy-Authorization")
	req.Header.Del("Proxy-Connection")
	isUpgrade := strings.TrimSpace(req.Header.Get("Upgrade")) != ""
	origHost := req.Host
	if origHost == "" {
		origHost = targetHost
	}
	req.URL.Scheme = ""
	req.URL.Host = ""
	req.URL.Opaque = ""
	req.RequestURI = ""
	req.Host = origHost
	if !isUpgrade {
		req.Header.Set("Connection", "close")
		req.Close = true
	}

	if err := req.Write(remote); err != nil {
		return
	}
	_ = c.SetDeadline(time.Time{})
	spliceConns(&bufferedConn{Conn: c, r: br}, remote)
}
