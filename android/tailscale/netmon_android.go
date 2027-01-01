//go:build android

package main

import (
	"tailscale.com/net/netmon"
	"tailscale.com/net/netns"
)

func init() {
	netns.SetEnabled(false)
	netmon.RegisterInterfaceGetter(getAndroidInterfaces)
}

func setPlatformDefaultRoute(ifName string) {
	netmon.UpdateLastKnownDefaultRouteInterface(ifName)
}
