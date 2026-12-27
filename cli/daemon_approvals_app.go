// The daemon's request methods for a remote-mode desktop app (MCP-M8-01; §16.6's host table, D-SDK-9): the root's
// approvals.app.requests and approvals.app.request (daemon_approvals_app.go), on which the app's SidecarApprovals lists
// and decides §16.8's requests as the table's remote-mode row, and approvals.unlock, which approves one of this
// sidecar's own with the computer's unlock (approvals_unlock_daemon.go), with the admins' switch for it,
// approvals.unlock.policy and approvals.unlock.set (approvals_unlock_switch_daemon.go). ur approve keeps its own methods
// (cmd_approve_request.go) beside that one, and ur native-host relays none.

package cli

import (
	"github.com/urnetwork/sidecar"
)

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urApprovalsAppMethods)
}

// The root's app request methods, over a target that hosts Sidecars.
func urApprovalsAppMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	running, ok := target.(*urDaemonNetwork)
	if !ok {
		return nil
	}
	if running.daemon == nil {
		return append(sidecar.DaemonApprovalsAppMethods(), sidecar.DaemonApprovalsUnlockPolicyMethods(nil)...)
	}
	methods := append(sidecar.DaemonApprovalsAppMethodsWith(running.daemon.PresenceProvider), running.daemon.ApprovalsUnlockMethods()...)
	return append(methods, sidecar.DaemonApprovalsUnlockPolicyMethods(running.daemon.Sidecars)...)
}
