package main

import (
	"os"
	"sync"
	"testing"
	"time"

	"tailscale.com/net/netmon"
)

func TestMain(m *testing.M) {
	// Mirror MagicalaneApp.onCreate(): start the permanent loopback control-proxy
	// shim before any netmon.GetState() call can cache an empty tshttpproxy config.
	ensureControlProxy()
	os.Exit(m.Run())
}

var testIfaceGetterOnce sync.Once

func ensureTestInterfaceGetter() {
	testIfaceGetterOnce.Do(func() {
		netmon.RegisterInterfaceGetter(getAndroidInterfaces)
	})
}

func TestUpdateInterfacesCellularAndDefaultRoute(t *testing.T) {
	ensureTestInterfaceGetter()
	resetNetmonForTest()
	resetTsLogsForTest()

	UpdateInterfacesJSON(`[
		{"name":"rmnet_data1","index":12,"mtu":1460,"up":true,"loopback":false,"default":true,"addrs":["10.123.45.6/24","2409:8900:1234::1/64"]},
		{"name":"v4-rmnet_data1","index":13,"mtu":1432,"up":true,"loopback":false,"addrs":["192.0.0.4/32"]},
		{"name":"tun0","index":99,"mtu":1500,"up":true,"loopback":false,"addrs":["198.18.255.254/32"]},
		{"name":"lo","index":1,"mtu":65536,"up":true,"loopback":true,"addrs":["127.0.0.1/8","::1/128"]}
	]`)

	ifaces, err := getAndroidInterfaces()
	if err != nil {
		t.Fatalf("getAndroidInterfaces: %v", err)
	}
	names := map[string]bool{}
	for _, it := range ifaces {
		names[it.Name] = true
	}
	if names["tun0"] {
		t.Fatalf("expected tun0 to be excluded, got %v", names)
	}
	if !names["rmnet_data1"] || !names["v4-rmnet_data1"] || !names["lo"] {
		t.Fatalf("expected rmnet_data1, v4-rmnet_data1, and lo, got %v", names)
	}
	if got := getPlatformDefaultRouteForTest(); got != "rmnet_data1" {
		t.Fatalf("expected default route rmnet_data1, got %q", got)
	}

	st, err := netmon.GetState()
	if err != nil {
		t.Fatalf("netmon.GetState: %v", err)
	}
	if !st.AnyInterfaceUp() {
		t.Fatalf("expected AnyInterfaceUp() == true, got state=%v", st)
	}
	if !st.HaveV4 || !st.HaveV6 {
		t.Fatalf("expected HaveV4=true and HaveV6=true, got v4=%v v6=%v", st.HaveV4, st.HaveV6)
	}
}

func TestMalformedJSONDoesNotWipeValidInterfaces(t *testing.T) {
	ensureTestInterfaceGetter()
	resetNetmonForTest()

	UpdateInterfacesJSON(`[
		{"name":"rmnet_data1","index":12,"mtu":1460,"up":true,"loopback":false,"default":true,"addrs":["10.123.45.6/24"]}
	]`)
	UpdateInterfacesJSON("")
	UpdateInterfacesJSON("{not valid json")

	st, err := netmon.GetState()
	if err != nil {
		t.Fatalf("netmon.GetState: %v", err)
	}
	if !st.AnyInterfaceUp() || !st.HaveV4 {
		t.Fatalf("malformed JSON wiped valid cellular interfaces: state=%v", st)
	}
	if got := getPlatformDefaultRouteForTest(); got != "rmnet_data1" {
		t.Fatalf("expected default route to remain rmnet_data1, got %q", got)
	}
}

func TestHandoverWakesNetmonImmediately(t *testing.T) {
	ensureTestInterfaceGetter()
	resetNetmonForTest()

	UpdateInterfacesJSON(`[
		{"name":"wlan0","index":5,"mtu":1500,"up":true,"loopback":false,"default":true,"addrs":["192.168.1.50/24"]}
	]`)

	mon, err := netmon.New(t.Logf)
	if err != nil {
		t.Fatalf("netmon.New: %v", err)
	}
	mon.Start()
	defer mon.Close()

	changed := make(chan struct{}, 4)
	unreg := mon.RegisterChangeCallback(func(delta *netmon.ChangeDelta) {
		select {
		case changed <- struct{}{}:
		default:
		}
	})
	defer unreg()

	rebound := make(chan struct{}, 4)
	registerActiveNetMon(mon, func() {
		select {
		case rebound <- struct{}{}:
		default:
		}
	})
	defer unregisterActiveNetMon(mon)

	UpdateInterfacesJSON(`[
		{"name":"rmnet_data1","index":12,"mtu":1460,"up":true,"loopback":false,"default":true,"addrs":["10.20.30.40/24"]}
	]`)

	select {
	case <-changed:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for netmon change callback after Wi-Fi -> 5G handover")
	}
	select {
	case <-rebound:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for rebind callback after default-route change")
	}
	if got := getPlatformDefaultRouteForTest(); got != "rmnet_data1" {
		t.Fatalf("expected default route rmnet_data1, got %q", got)
	}
}

func TestLoopbackOnlyToCellularRecovery(t *testing.T) {
	ensureTestInterfaceGetter()
	resetNetmonForTest()

	UpdateInterfacesJSON(`[
		{"name":"lo","index":1,"mtu":65536,"up":true,"loopback":true,"addrs":["127.0.0.1/8"]}
	]`)
	st, err := netmon.GetState()
	if err != nil {
		t.Fatalf("netmon.GetState: %v", err)
	}
	if st.AnyInterfaceUp() {
		t.Fatalf("expected AnyInterfaceUp() == false with loopback only, got %v", st)
	}

	mon, err := netmon.New(t.Logf)
	if err != nil {
		t.Fatalf("netmon.New: %v", err)
	}
	mon.Start()
	defer mon.Close()

	changed := make(chan struct{}, 4)
	unreg := mon.RegisterChangeCallback(func(delta *netmon.ChangeDelta) {
		select {
		case changed <- struct{}{}:
		default:
		}
	})
	defer unreg()

	registerActiveNetMon(mon, nil)
	defer unregisterActiveNetMon(mon)

	UpdateInterfacesJSON(`[
		{"name":"rmnet_data1","index":12,"mtu":1460,"up":true,"loopback":false,"default":true,"addrs":["10.55.66.77/24"]}
	]`)

	select {
	case <-changed:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for netmon wakeup on loopback -> cellular recovery")
	}
	st, err = netmon.GetState()
	if err != nil {
		t.Fatalf("netmon.GetState after recovery: %v", err)
	}
	if !st.AnyInterfaceUp() || !st.HaveV4 {
		t.Fatalf("expected AnyInterfaceUp() == true after cellular recovery, got %v", st)
	}
}
