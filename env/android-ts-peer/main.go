package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"tailscale.com/net/netns"
	"tailscale.com/tsnet"
)

func main() {
	stateDir := flag.String("state-dir", "", "tsnet state directory")
	hostname := flag.String("hostname", "testpeer", "tailscale hostname")
	controlURL := flag.String("control-url", "", "headscale control URL")
	authKey := flag.String("auth-key", "", "pre-auth key")
	listenAddr := flag.String("listen", ":8080", "listen address inside tailnet")
	readyFile := flag.String("ready-file", "", "write peer IPv4 to this file once ready")
	flag.Parse()

	if *stateDir == "" || *controlURL == "" || *authKey == "" {
		log.Fatal("state-dir, control-url, and auth-key are required")
	}
	_ = os.MkdirAll(*stateDir, 0o700)
	_ = os.Setenv("TS_NO_LOGS_NO_SUPPORT", "true")
	netns.SetEnabled(false)

	srv := &tsnet.Server{
		Dir:        *stateDir,
		Hostname:   *hostname,
		ControlURL: *controlURL,
		AuthKey:    *authKey,
		Ephemeral:  true,
		Logf:       log.Printf,
	}
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	status, err := srv.Up(ctx)
	cancel()
	if err != nil {
		log.Fatalf("tsnet Up failed: %v", err)
	}
	ip4, _ := srv.TailscaleIPs()
	log.Printf("tsnet peer ready: host=%s ip=%s dns=%s", *hostname, ip4.String(), status.Self.DNSName)
	if *readyFile != "" {
		_ = os.WriteFile(*readyFile, []byte(fmt.Sprintf("%s %s\n", ip4.String(), status.Self.DNSName)), 0o644)
	}

	ln, err := srv.Listen("tcp", *listenAddr)
	if err != nil {
		log.Fatalf("tsnet Listen failed: %v", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "TAILNET_PEER_OK:%s:%s\n", *hostname, ip4.String())
	})
	log.Fatal(http.Serve(ln, mux))
}
