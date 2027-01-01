package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"

	"tailscale.com/client/tailscale"
	"tailscale.com/control/controlclient"
	_ "tailscale.com/feature/condregister"
	"tailscale.com/hostinfo"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/ipn/localapi"
	"tailscale.com/ipn/store"
	"tailscale.com/net/memnet"
	"tailscale.com/net/netmon"
	"tailscale.com/net/tsdial"
	"tailscale.com/tsd"
	"tailscale.com/types/logger"
	"tailscale.com/types/logid"
	"tailscale.com/wgengine"
	"tailscale.com/wgengine/netstack"
)

type closeOnErrorPool []func()

func (p *closeOnErrorPool) add(c io.Closer)   { *p = append(*p, func() { _ = c.Close() }) }
func (p *closeOnErrorPool) addFunc(fn func()) { *p = append(*p, fn) }
func (p closeOnErrorPool) closeAll() {
	for i := len(p) - 1; i >= 0; i-- {
		p[i]()
	}
}
func (p closeOnErrorPool) closeAllIfError(errp *error) {
	if *errp != nil {
		p.closeAll()
	}
}

type tsNode struct {
	Dir           string
	Hostname      string
	AuthKey       string
	ControlURL    string
	AcceptSubnets bool
	Logf          logger.Logf

	initOnce         sync.Once
	initErr          error
	mu               sync.Mutex
	closed           bool
	sys              *tsd.System
	netMon           *netmon.Monitor
	dialer           *tsdial.Dialer
	netstack         *netstack.Impl
	lb               *ipnlocal.LocalBackend
	shutdownCtx      context.Context
	shutdownCancel   context.CancelFunc
	localAPIListener net.Listener
	localAPIServer   *http.Server
	localClient      *tailscale.LocalClient
}

func (n *tsNode) Start() error {
	ensureControlProxy()
	hostinfo.SetPackage("magicalane-android")
	n.initOnce.Do(n.doInit)
	return n.initErr
}

func (n *tsNode) doInit() {
	if err := n.start(); err != nil {
		n.initErr = fmt.Errorf("tsnode: %w", err)
	}
}

func (n *tsNode) start() (reterr error) {
	var closePool closeOnErrorPool
	defer closePool.closeAllIfError(&reterr)

	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return net.ErrClosed
	}
	n.mu.Unlock()

	if n.Dir == "" {
		return fmt.Errorf("state dir is empty")
	}
	if err := os.MkdirAll(n.Dir, 0o700); err != nil {
		return err
	}

	hostname := n.Hostname
	if hostname == "" {
		hostname = "magicalane-android"
	}
	logf := n.Logf
	if logf == nil {
		logf = tsLogf
	}

	sys := new(tsd.System)
	mon, err := netmon.New(logf)
	if err != nil {
		return err
	}
	closePool.add(mon)

	dialer := &tsdial.Dialer{Logf: logf}
	eng, err := wgengine.NewUserspaceEngine(logf, wgengine.Config{
		NetMon:        mon,
		Dialer:        dialer,
		SetSubsystem:  sys.Set,
		ControlKnobs:  sys.ControlKnobs(),
		HealthTracker: sys.HealthTracker(),
		Metrics:       sys.UserMetricsRegistry(),
	})
	if err != nil {
		return err
	}
	closePool.add(dialer)
	sys.Set(eng)
	sys.HealthTracker().SetMetricsRegistry(sys.UserMetricsRegistry())

	ns, err := netstack.Create(
		logf,
		sys.Tun.Get(),
		eng,
		sys.MagicSock.Get(),
		dialer,
		sys.DNSManager.Get(),
		sys.ProxyMapper(),
	)
	if err != nil {
		return fmt.Errorf("netstack.Create: %w", err)
	}
	closePool.add(ns)
	sys.Tun.Get().Start()
	sys.Set(ns)
	ns.ProcessLocalIPs = true
	ns.ProcessSubnets = true

	dialer.UseNetstackForIP = func(ip netip.Addr) bool {
		_, ok := eng.PeerForIP(ip)
		return ok
	}
	dialer.NetstackDialTCP = func(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
		tcpConn, err := ns.DialContextTCP(ctx, dst)
		if err != nil {
			return nil, err
		}
		return tcpConn, nil
	}
	dialer.NetstackDialUDP = func(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
		udpConn, err := ns.DialContextUDP(ctx, dst)
		if err != nil {
			return nil, err
		}
		return udpConn, nil
	}

	stateFile := filepath.Join(n.Dir, "tailscaled.state")
	logf("tsnode running state path %s", stateFile)
	st, err := store.New(logf, stateFile)
	if err != nil {
		return err
	}
	sys.Set(st)

	var logID logid.PublicID
	lb, err := ipnlocal.NewLocalBackend(
		logf,
		logID,
		sys,
		controlclient.LoginDefault|controlclient.LocalBackendStartKeyOSNeutral,
	)
	if err != nil {
		return fmt.Errorf("NewLocalBackend: %w", err)
	}
	lb.SetVarRoot(n.Dir)
	if err := ns.Start(lb); err != nil {
		return fmt.Errorf("failed to start netstack: %w", err)
	}
	closePool.addFunc(func() { lb.Shutdown() })

	prefs := ipn.NewPrefs()
	prefs.Hostname = hostname
	prefs.WantRunning = true
	prefs.ControlURL = n.ControlURL
	prefs.RouteAll = n.AcceptSubnets
	logf("tsnode starting hostname=%q controlURL=%q hasAuthKey=%v acceptSubnets=%v", hostname, n.ControlURL, n.AuthKey != "", n.AcceptSubnets)
	if err := lb.Start(ipn.Options{
		UpdatePrefs: prefs,
		AuthKey:     n.AuthKey,
	}); err != nil {
		return fmt.Errorf("starting backend: %w", err)
	}

	shutdownCtx, shutdownCancel := context.WithCancel(context.Background())
	closePool.addFunc(shutdownCancel)
	if st := lb.State(); st == ipn.NeedsLogin {
		logf("LocalBackend state is %v; running StartLoginInteractive...", st)
		if err := lb.StartLoginInteractive(shutdownCtx); err != nil {
			return fmt.Errorf("StartLoginInteractive: %w", err)
		}
	}

	lah := localapi.NewHandler(lb, logf, logID)
	lah.PermitWrite = true
	lah.PermitRead = true

	lal := memnet.Listen("local-tailscaled.sock:80")
	closePool.add(lal)
	localAPIServer := &http.Server{Handler: lah}
	lc := &tailscale.LocalClient{Dial: lal.Dial}
	lb.ConfigureWebClient(lc)

	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return net.ErrClosed
	}
	n.sys = sys
	n.netMon = mon
	n.dialer = dialer
	n.netstack = ns
	n.lb = lb
	n.shutdownCtx = shutdownCtx
	n.shutdownCancel = shutdownCancel
	n.localAPIListener = lal
	n.localAPIServer = localAPIServer
	n.localClient = lc
	n.mu.Unlock()

	go func() {
		if err := localAPIServer.Serve(lal); err != nil && err != http.ErrServerClosed {
			logf("localapi serve error: %v", err)
		}
	}()

	registerActiveNetMon(mon, n.Rebind)
	mon.InjectEvent()
	return nil
}

func (n *tsNode) LocalClient() (*tailscale.LocalClient, error) {
	if err := n.Start(); err != nil {
		return nil, err
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed || n.localClient == nil {
		return nil, net.ErrClosed
	}
	return n.localClient, nil
}

func (n *tsNode) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if err := n.Start(); err != nil {
		return nil, err
	}
	if err := n.awaitRunning(ctx); err != nil {
		return nil, err
	}
	n.mu.Lock()
	dialer := n.dialer
	closed := n.closed
	n.mu.Unlock()
	if closed || dialer == nil {
		return nil, net.ErrClosed
	}
	return dialer.UserDial(ctx, network, addr)
}

func (n *tsNode) awaitRunning(ctx context.Context) error {
	n.mu.Lock()
	lb := n.lb
	closed := n.closed
	n.mu.Unlock()
	if closed || lb == nil {
		return net.ErrClosed
	}
	st := lb.State()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		switch st {
		case ipn.Running:
			return nil
		case ipn.NoState, ipn.NeedsLogin, ipn.Starting:
			lb.WatchNotifications(ctx, ipn.NotifyInitialState, nil, func(not *ipn.Notify) (keepGoing bool) {
				if not.State != nil {
					st = *not.State
				}
				return st == ipn.NoState || st == ipn.NeedsLogin || st == ipn.Starting
			})
		default:
			return fmt.Errorf("tsnode: backend in state %v", st)
		}
	}
}

func (n *tsNode) Rebind() {
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return
	}
	mon := n.netMon
	sys := n.sys
	n.mu.Unlock()

	if mon != nil {
		mon.InjectEvent()
	}
	if sys != nil {
		if ms := sys.MagicSock.Get(); ms != nil {
			ms.Rebind()
			ms.ReSTUN("android-net-change")
		}
	}
}

func (n *tsNode) InjectNetChange() {
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return
	}
	mon := n.netMon
	n.mu.Unlock()

	if mon != nil {
		mon.InjectEvent()
	}
}

func (n *tsNode) Close() error {
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return nil
	}
	n.closed = true
	mon := n.netMon
	ns := n.netstack
	lb := n.lb
	cancelFn := n.shutdownCancel
	dialer := n.dialer
	lal := n.localAPIListener
	apiSrv := n.localAPIServer
	n.netMon = nil
	n.netstack = nil
	n.lb = nil
	n.shutdownCtx = nil
	n.shutdownCancel = nil
	n.dialer = nil
	n.localAPIListener = nil
	n.localAPIServer = nil
	n.localClient = nil
	n.sys = nil
	n.mu.Unlock()

	if mon != nil {
		unregisterActiveNetMon(mon)
	}
	if cancelFn != nil {
		cancelFn()
	}
	if apiSrv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = apiSrv.Shutdown(ctx)
		cancel()
	}
	if ns != nil {
		_ = ns.Close()
	}
	if lb != nil {
		lb.Shutdown()
	}
	if mon != nil {
		_ = mon.Close()
	}
	if dialer != nil {
		_ = dialer.Close()
	}
	if lal != nil {
		_ = lal.Close()
	}
	return nil
}
