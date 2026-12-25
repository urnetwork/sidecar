//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension

// When a paired remote-mode app's VPN component may lack something its daemon holds (D-SDK-35; §18.6's community row):
// on a phone the core tells its own sidecar role at once (AddForwardingCallback); a desktop app's role is in another
// process than its core, `ur daemon`, so it waits in a call of the daemon's for the same moment.
//
//	bridge.forwarding.changes  answers how many changes there have been once that is not the number the caller names:
//	                           the component's setup installed, or an entry of a Community network's log applied. At
//	                           LocalSettings.EventWaitTimeout it answers the same number, and the caller asks again.
//	                           The numbers are one daemon's, so an app that dials again begins at 0 and hears at once
//
// The caller's rule is the setup's: a paired app's control session alone. The number says nothing of what changed.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
)

// The wait's method.
const DaemonMethodForwardingChanges = "bridge.forwarding.changes"

var errDaemonForwardingSessionEnded = errors.New("bridge.forwarding: the session ended while its call waited")

// bridge.forwarding.changes' params.
type DaemonForwardingChangesParams struct {
	Network string `json:"network,omitempty"`
	// The change the last reply answered, 0 for none yet, which waits only where nothing changed since the start.
	After uint64 `json:"after,omitempty"`
}

// bridge.forwarding.changes' reply.
type DaemonForwardingChangesReply struct {
	// How often the component may have come to lack something since the network's sidecar started.
	Change uint64 `json:"change"`
}

// One wait for a change (the file's changes row).
func daemonForwardingChanges(ctx context.Context, call *DaemonCall) (*DaemonForwardingChangesReply, error) {
	params := &DaemonForwardingChangesParams{}
	if 0 < len(call.Params) && json.Unmarshal(call.Params, params) != nil {
		return nil, errors.New("bridge.forwarding.changes takes the last change answered")
	}
	changed := make(chan struct{}, 1)
	// before the count is read, so none falls between the two
	remove := call.Sidecar.AddForwardingCallback(func() {
		select {
		case changed <- struct{}{}:
		default:
		}
	})
	defer remove()
	if change := call.Sidecar.forwardingChangeCount.Load(); change != params.After {
		return &DaemonForwardingChangesReply{Change: change}, nil
	}
	select {
	case <-changed:
	case <-call.Sidecar.clock.After(call.Sidecar.settings.LocalSettings.EventWaitTimeout):
	case <-call.SessionDone:
		return nil, errDaemonForwardingSessionEnded
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return &DaemonForwardingChangesReply{Change: call.Sidecar.forwardingChangeCount.Load()}, nil
}
