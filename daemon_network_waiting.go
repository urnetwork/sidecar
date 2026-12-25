//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// Where a device stands with its network's log, over ur daemon (daemon_network_waiting_wire.go), so a desktop app shows a
// computer that waits to be let in the page that a phone shows.
//
// It needs no confirmation: it answers what the core knows, and what it asks of the server for a person who looks is what
// the daemon asks by itself later. What this device signed and posts again was the person's act when they signed it.

package sidecar

import "context"

// network.waiting for this daemon's networks.
func (self *Daemon) NetworkWaitingMethod() *DaemonMethod {
	return &DaemonMethod{Name: DaemonMethodNetworkWaiting, Network: true, Handler: daemonNetworkWaiting}
}

// Answers what this device is waiting on, first posting or reading the network's log when asked to.
func daemonNetworkWaiting(ctx context.Context, call *DaemonCall) (any, error) {
	if call.Sidecar == nil {
		return nil, ErrSidecarNoIdentity
	}
	params := &DaemonNetworkWaitingParams{}
	if err := decodeDaemonSocketParams(call, params); err != nil {
		return nil, err
	}
	if err := params.check(call.Sidecar); err != nil {
		return nil, err
	}
	if params.Ask {
		call.Sidecar.AskNetworkLog()
	}
	if params.Post {
		if err := call.Sidecar.PostPendingStatements(ctx); err != nil {
			// it stays pending, and goes again with the page's next ask or the daemon's next start
			call.Sidecar.log.Infof("[identity]a statement of this device's still waits: %s", err)
		}
	}
	if params.Read {
		if err := call.Sidecar.ReadNetworkLog(ctx); err != nil {
			return nil, err
		}
	}
	waiting := call.Sidecar.Waiting()
	reply := newDaemonNetworkWaitingReply(waiting)
	reply.Unread = call.Sidecar.StandingUnread()
	if waiting.State != SidecarWaitWaiting {
		return reply, nil
	}
	if identity := call.Sidecar.Identity(); identity != nil {
		reply.SidecarId = identity.SidecarId.String()
	}
	// without a number there is nothing to compare, and the page says so
	reply.SafetyNumber, _ = call.Sidecar.SafetyNumber()
	reply.KeepsOldDevice = len(call.Sidecar.KeptDevices()) != 0
	return reply, nil
}
