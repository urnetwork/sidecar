//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// An internal command lifetime. The page, ordinary device dialer and
// external management clients have no way to construct this capability.
package sidecar

import (
	"context"

	"golang.org/x/crypto/ssh"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The native caller requests a private enclave connection and consumes
// the stream itself. Never publish it as a Harness management channel.
type sshCommandDial struct {
	target  Id
	user    string
	origin  *HarnessOrigin
	current func() bool
	// those that the command shares with others, nil for a connection of its own
	connections *sshCommandConnections
	serve       func(*sshDeviceLink, <-chan *ssh.Request, *HarnessAttachOriginArgs, func(*protocol.HarnessAttachOrigin) (*bridge.Signed, error)) error
}

// A context may carry just one native purpose.
type sshCommandDialKey struct{}

// Reject role changes, probes and attempts to combine a command with a
// normal session. Run origins can never enter the root namespace.
func (self *sshCommandDial) allowed(ctx context.Context, target, session Id, origin *HarnessOrigin, probe bool) bool {
	_, launch := ctx.Value(sshLaunchTarget{}).(Id)
	_, hosts := ctx.Value(sshSchedulerTarget{}).(Id)
	if self == nil || self.current == nil || self.serve == nil || ctx.Err() != nil || ctx.Value(sshJoinTarget{}) != nil || hosts || launch || probe || session != (Id{}) ||
		target == (Id{}) || self.target != target || self.user != "agent" && self.user != "root" || harnessOriginCheck(origin) != nil ||
		harnessOriginCheck(self.origin) != nil || self.origin.Kind != origin.Kind || self.origin.Tainted != origin.Tainted || self.origin.Sender != origin.Sender {
		return false
	}
	if origin.Kind != HarnessOriginPerson && (self.user != "agent" || !sshSameLaunchRun(self.origin, origin)) {
		return false
	}
	return self.current()
}
