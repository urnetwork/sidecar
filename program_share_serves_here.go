//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"slices"
	"time"
)

// How long the sheet waits to learn who serves the member's links.
const programShareListeningTimeout = 5 * time.Second

// The component that serves the member's shares from this device (program_share_serve.go).
const programShareServerComponentName = "program-shares"

// Whether this device serves the links of its member's shared programs now: ur's daemon does, and a Mac's app that runs
// its Sidecar itself. The builds of a phone and the page hold no such component, so there it is always false.
func (self *Sidecar) ServesProgramShares() bool {
	leg, ok := self.leg.(*sidecarConnectLeg)
	return ok && !self.isClosed() && leg.listed(programShareServerComponentName)
}

// The devices that answer on a share host now: those the sockets service names, each one's own signed claim and binding
// checked (ListSocketListeners). Nil where it can't be read, and then nobody is said to serve.
func (self *Sidecar) programShareListening(ctx context.Context, host string) map[Id]bool {
	ctx, cancel := context.WithTimeout(ctx, programShareListeningTimeout)
	defer cancel()
	listed, err := self.ListSocketListeners(ctx, &SocketAddress{Name: "tls/443/" + host})
	if err != nil {
		return nil
	}
	return programShareListeningOf(listed)
}

// The devices that serve one of listed's listeners now; one that drains takes nobody new and doesn't count.
func programShareListeningOf(listed *SocketListeners) map[Id]bool {
	listening := map[Id]bool{}
	for _, listener := range listed.Listeners {
		if listener.Serving && !listener.Draining {
			listening[listener.SidecarId] = true
		}
	}
	return listening
}

// Whether our servers refused at the last try to let this device serve host (ProgramShareServer.hostRefused, which no phone and no page has). Always false
// on a device that serves no shares.
func (self *Sidecar) programShareHostRefused(host string) bool {
	leg, ok := self.leg.(*sidecarConnectLeg)
	if !ok {
		return false
	}
	return slices.ContainsFunc(leg.componentList(), func(component SidecarComponent) bool {
		server, ok := component.(interface{ hostRefused(host string) bool })
		return ok && server.hostRefused(host)
	})
}
