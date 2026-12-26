// What earlier sign-ins left on this computer, for an app where nobody is signed in and that may not read the state itself
// (owner decision 1471): the sandboxed macOS app, whose ur goes on after its sign-out. It asks the daemon, and has it erase
// all of it by the person's yes.
//
// Only a daemon that the app itself started does that (`ur app-daemon start`, which gives it --app-started): it ends, erases
// the state once nothing has it open and before another daemon may take it, and is gone. The app starts it again and asks
// what is left. A unit's, a terminal's and one that an agent's command started refuse it, since the person or their work may
// use what is there, and `ur logout` is their way out.

package cli

import (
	"context"
	"errors"

	"github.com/urnetwork/sidecar"
)

const (
	urMethodLeft      = "daemon.left"
	urMethodLeftErase = "daemon.left.erase"
)

// daemon.left's reply, which names neither a person nor a network.
type urLeftReply struct {
	// the app started this daemon, so daemon.left.erase may end it
	AppStarted       bool  `json:"app_started,omitempty"`
	Some             bool  `json:"some,omitempty"`
	ByteCount        int64 `json:"byte_count,omitempty"`
	LastUsedAtMillis int64 `json:"last_used_at_millis,omitempty"`
}

var errUrLeftNotAppStarted = errors.New("nothing was erased: the URnetwork app didn't start this ur. ur logout signs this computer out and can delete its storage")

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urDaemonLeftMethods)
}

// The methods over a target that has a state of its own.
func urDaemonLeftMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	network, ok := target.(*urDaemonNetwork)
	if !ok {
		return nil
	}
	return []*sidecar.DaemonMethod{
		{
			Name:    urMethodLeft,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) { return network.left() },
		},
		{
			Name:    urMethodLeftErase,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) { return nil, network.eraseLeft() },
		},
	}
}

func (self *urDaemonNetwork) left() (*urLeftReply, error) {
	reply := &urLeftReply{AppStarted: self.appStarted && !self.inApp}
	if self.instance == nil {
		return reply, nil
	}
	left, err := self.instance.StateLeft()
	if err != nil {
		return nil, err
	}
	reply.Some, reply.ByteCount = left.Some, left.ByteCount
	if !left.ChangedAt.IsZero() {
		reply.LastUsedAtMillis = left.ChangedAt.UnixMilli()
	}
	return reply, nil
}

// Answers before the daemon ends; the erase is runUrDaemon's, once all of it has closed.
func (self *urDaemonNetwork) eraseLeft() error {
	if !self.appStarted || self.inApp {
		return errUrLeftNotAppStarted
	}
	self.erasesLeft.Store(true)
	return self.endDaemon()
}
