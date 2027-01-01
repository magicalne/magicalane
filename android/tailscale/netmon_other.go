//go:build !android

package main

import "sync"

var (
	platformDefaultRouteMu sync.RWMutex
	platformDefaultRoute   string
)

func setPlatformDefaultRoute(ifName string) {
	platformDefaultRouteMu.Lock()
	platformDefaultRoute = ifName
	platformDefaultRouteMu.Unlock()
}

func getPlatformDefaultRouteForTest() string {
	platformDefaultRouteMu.RLock()
	defer platformDefaultRouteMu.RUnlock()
	return platformDefaultRoute
}
