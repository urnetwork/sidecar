// The daemon's send methods for a remote-mode app's SidecarMail (QD-853, owner decision 288; §5.8, §18.5): the root's
// mail.check_send, mail.send_result, mail.sends and mail.send (mail_send_daemon.go), registered here beside ur mail's and ur id's
// methods over a target that hosts Sidecars, each acting on its call's network. None is a Confirm method: the first three
// read, and mail.send passes the daemon's gate, which holds a send naming an outside recipient for an I-8 approval. No
// ur command sends them yet, and ur native-host relays none of them. Beside them, the send and the address a desktop
// app has finish on approval (mail_on_approval_daemon.go): their starts are Confirm methods, for the app alone.

package cli

import (
	"github.com/urnetwork/sidecar"
)

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urMailSendMethods)
}

// The root's send methods on the composition's backends, over a target that hosts Sidecars.
func urMailSendMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	running, ok := target.(*urDaemonNetwork)
	if !ok {
		return nil
	}
	if running.daemon != nil {
		return append(running.daemon.MailSendMethods(), running.daemon.MailOnApprovalMethods()...)
	}
	return append(sidecar.DaemonMailSendMethods(nil), sidecar.DaemonMailOnApprovalMethods(nil)...)
}
