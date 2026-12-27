// What earlier sign-ins left on this computer, for an app where nobody is signed in and that may not read the state itself
// (owner decision 1471): the sandboxed macOS app, whose ur goes on after its sign-out. It asks the daemon, names every
// network to the person, and has it erase those that they left chosen.
//
// Only a daemon that the app itself started does that (`ur app-daemon start`, which gives it --app-started): it ends, erases
// the state once nothing has it open and before another daemon may take it, and is gone. The app starts it again and asks
// what is left. A unit's, a terminal's and one that an agent's command started refuse it, since the person or their work may
// use what is there, and `ur logout` is their way out.

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/urnetwork/sidecar"
)

const (
	urMethodLeft      = "daemon.left"
	urMethodLeftErase = "daemon.left.erase"
)

// One network of daemon.left's reply (sidecar.SidecarNetworkLeft).
type urLeftNetwork struct {
	NetworkId        string `json:"network_id"`
	NetworkName      string `json:"network_name,omitempty"`
	Enrolled         bool   `json:"enrolled,omitempty"`
	ByteCount        int64  `json:"byte_count,omitempty"`
	LastUsedAtMillis int64  `json:"last_used_at_millis,omitempty"`
}

// daemon.left.erase's networks, by daemon.left's ids. None only for a state that names none.
type urLeftEraseArgs struct {
	NetworkIds []string `json:"network_ids,omitempty"`
}

// daemon.left's reply, which names no person.
type urLeftReply struct {
	// the app started this daemon, so daemon.left.erase may end it
	AppStarted       bool             `json:"app_started,omitempty"`
	Some             bool             `json:"some,omitempty"`
	ByteCount        int64            `json:"byte_count,omitempty"`
	LastUsedAtMillis int64            `json:"last_used_at_millis,omitempty"`
	Networks         []*urLeftNetwork `json:"networks,omitempty"`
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
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				args := &urLeftEraseArgs{}
				if 0 < len(call.Params) {
					if err := json.Unmarshal(call.Params, args); err != nil {
						return nil, err
					}
				}
				return nil, network.eraseLeft(args.NetworkIds)
			},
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
	reply.Some, reply.ByteCount, reply.LastUsedAtMillis = left.Some, left.ByteCount, urLeftUsedAt(left.ChangedAt)
	for _, one := range left.Networks {
		reply.Networks = append(reply.Networks, &urLeftNetwork{
			NetworkId: one.NetworkId.String(), NetworkName: one.NetworkName, Enrolled: one.Enrolled,
			ByteCount: one.ByteCount, LastUsedAtMillis: urLeftUsedAt(one.ChangedAt),
		})
	}
	return reply, nil
}

func urLeftUsedAt(changedAt time.Time) int64 {
	if changedAt.IsZero() {
		return 0
	}
	return changedAt.UnixMilli()
}

// Answers before the daemon ends; the erase is runUrDaemon's, once all of it has closed.
func (self *urDaemonNetwork) eraseLeft(networkIds []string) error {
	if !self.appStarted || self.inApp || self.instance == nil {
		return errUrLeftNotAppStarted
	}
	left, err := self.instance.StateLeft()
	if err != nil {
		return err
	}
	if (len(networkIds) == 0) != (len(left.Networks) == 0) {
		// asked before this daemon ends for nothing
		return sidecar.ErrSidecarEraseUnnamed
	}
	ids := []sidecar.Id{}
	for _, text := range networkIds {
		id, err := sidecar.ParseId(text)
		if err != nil {
			return err
		}
		ids = append(ids, id)
	}
	self.erasesLeft.Store(&ids)
	return self.endDaemon()
}
