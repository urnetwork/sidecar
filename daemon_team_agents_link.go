//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// ur daemon's links to the sessions that teammates gave this person (DESIGN-COMPUTE §7.10; harness_device_link.go). Any
// program of the same user may call the daemon's methods, so the way to another person's device opens as it does for `ur
// harness request`: once the person gave this computer's unlock, for the control connection that asked and for no other. A
// list asks for nothing, and says of a session whose way isn't open nothing of its work.

package sidecar

import (
	"context"
	"errors"
	"sync"
)

// Each control connection's own permissions, kept until its reader reports closure.
type daemonTeamAgentLinks struct {
	remote *harnessDaemonRemote

	lock   sync.Mutex
	owners map[harnessDaemonRemoteOwner]*harnessDeviceLinks
}

// The permissions of control connections whose calls person admits.
func newDaemonTeamAgentLinks(person func(ctx context.Context, call *DaemonCall) error) *daemonTeamAgentLinks {
	return &daemonTeamAgentLinks{
		remote: newHarnessDaemonRemote(func(ctx context.Context, call *DaemonCall) bool { return person(ctx, call) == nil }, nil, nil),
		owners: map[harnessDaemonRemoteOwner]*harnessDeviceLinks{},
	}
}

// The permissions of call's connection, nil for a call that has none that could end.
func (self *daemonTeamAgentLinks) of(call *DaemonCall) *harnessDeviceLinks {
	if call.SessionDone == nil || call.Sidecar == nil || call.Hello == nil {
		return nil
	}
	owner := harnessDaemonRemoteOwner{done: call.SessionDone, network: call.NetworkId, core: call.Sidecar, peer: int64(call.Hello.PeerPid)}
	self.lock.Lock()
	defer self.lock.Unlock()
	if links := self.owners[owner]; links != nil {
		return links
	}
	life, end := context.WithCancel(context.Background())
	links := self.remote.deviceLinks(life, call)
	links.ask = func() harnessLinkAsk {
		if call.daemon == nil {
			return nil
		}
		return call.daemon.deviceLinkAsk()
	}
	self.owners[owner] = links
	go func() {
		<-owner.done
		self.lock.Lock()
		delete(self.owners, owner)
		self.lock.Unlock()
		end()
	}()
	return links
}

// ctx, in which a link to a teammate's device opens only by a permission that stands for call's connection. Nobody is asked
// for one.
func (self *daemonTeamAgentLinks) within(ctx context.Context, call *DaemonCall) context.Context {
	links := self.of(call)
	return withTeamAgentPermits(ctx, func(ctx context.Context, device Id) *harnessLinkPermit {
		if links == nil {
			return nil
		}
		return links.stands(ctx, device)
	})
}

// Asks the person at this computer for its unlock, unless call's connection has it for the device of ref. Where nothing was
// given of ref, or not at level, nobody is asked: the call itself says so.
func (self *daemonTeamAgentLinks) open(ctx context.Context, call *DaemonCall, ref TeamAgentRef, level TeamAgentLevel) error {
	if _, _, err := call.Sidecar.teamAgentGiven(ctx, ref, level); err != nil {
		return nil
	}
	links := self.of(call)
	if links == nil {
		return nil
	}
	_, err := links.permit(ctx, "device:"+ref.DeviceId.String())
	// the person's no is one of these too, and a caller hears it
	refusal := (*HarnessLinkRefusal)(nil)
	if errors.Is(err, ErrRemoteHarnessUnavailable) && !errors.As(err, &refusal) {
		// what was given ended meanwhile
		return nil
	}
	return err
}
