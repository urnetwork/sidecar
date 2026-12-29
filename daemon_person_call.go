//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// Whether the person made a daemon call, for what is theirs alone and passes without another proof of them: an act that
// lasts and that they start (person_start_daemon.go), and the first recovery code on a computer that can't ask
// (daemon_recovery.go).
//
// A person's call is a control session's of no agent and no container, on this computer's own socket, whose process has no
// harness's among those that started it (Daemon.HarnessAncestor). What can't be told isn't a person's: a caller without a
// process id, one whose ancestry doesn't read, and every caller while a hosted network has lost its keys, since nobody can
// say then which sessions were its own. Another program of the same person passes for them here, as everywhere.

package sidecar

import "context"

// Whether the person made call, by the file header's rule. It is asked for each call anew.
func (self *Daemon) personCalls(ctx context.Context, call *DaemonCall) bool {
	hello := call.Hello
	return hello != nil && hello.Mode == DaemonModeControl && hello.Agent == "" && call.Agent == nil && !hello.fromContainer &&
		0 < hello.PeerPid && !SidecarProgramCalls(ctx) && !self.HarnessAncestor(ctx, int(hello.PeerPid))
}
