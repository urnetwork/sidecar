// ur cloud delete's last step: the delete itself, the sign-in that Google wants for the free half of it, and what the
// cloud kept, in the person's words.

package cli

import (
	"context"

	"github.com/urnetwork/sidecar"
)

// Asks the daemon to delete the server. It answers true where nothing is left to ask the person: it's done, or the free
// half failed with a reason to read. A delete that stops for the person's sign-in with nothing left that costs money
// goes on right after it.
func (self *urCloudAct) erase(ctx context.Context, params *sidecar.DaemonCloudDeleteParams) (bool, error) {
	reply := &sidecar.DaemonCloudDeleteReply{}
	err := self.cli.callDaemonWithin(ctx, urCloudDeleteTimeout, sidecar.DaemonMethodCloudDelete, params, true, reply)
	if urCloudErrorCode(err) == sidecar.CloudCodeSignIn && self.isEmptied(ctx) {
		self.cli.printf("the server and its disk are deleted and cost nothing any more; the rest needs your sign-in\n")
		if err := self.signIn(ctx); err != nil {
			return true, err
		}
		err = self.cli.callDaemonWithin(ctx, urCloudDeleteTimeout, sidecar.DaemonMethodCloudDelete, params, true, reply)
	}
	if err != nil {
		return false, err
	}
	self.cli.printf("deleted\n")
	for _, line := range urCloudErasedLines(&reply.CloudErased) {
		self.cli.printf("%s\n", line)
	}
	return true, nil
}

// Whether everything of the server that costs money is deleted.
func (self *urCloudAct) isEmptied(ctx context.Context) bool {
	status := &sidecar.CloudStackStatus{}
	params := &sidecar.DaemonCloudStackParams{Network: self.network, StackId: self.status.StackId}
	return self.cli.callDaemon(ctx, sidecar.DaemonMethodCloudStatus, params, false, status) == nil && status.Emptied
}

// What a delete left, one line for each part with its page, none for nothing.
func urCloudErasedLines(erased *sidecar.CloudErased) []string {
	lines := []string{}
	for _, part := range erased.Left {
		text := "left, and free: "
		switch {
		case part.Costs:
			text = "may still be there and cost money, so look and delete it: "
		case part.State == sidecar.CloudPartMaybe:
			text = "may still be there, and is free: "
		}
		line := text + urCloudPartName(part.Kind)
		if part.Name != "" {
			line += " " + sidecar.HarnessSanitizeLine(part.Name)
		}
		if part.Url != "" {
			line += "\n    " + sidecar.HarnessSanitizeLine(part.Url)
		}
		lines = append(lines, line)
	}
	if erased.IndexerStands {
		lines = append(lines, "the network still names the deleted server as its mail computer: an Owner or Admin has to take that back before another one can be set up")
	}
	return lines
}

func urCloudPartName(kind string) string {
	switch kind {
	case sidecar.CloudPartVm:
		return "the server"
	case sidecar.CloudPartDisk:
		return "its disk"
	case sidecar.CloudPartBootDisk:
		return "the server's own small disk"
	case sidecar.CloudPartAddress:
		return "its address"
	case sidecar.CloudPartNetwork:
		return "its network"
	case sidecar.CloudPartAccess:
		return "the role your devices used"
	}
	return "the stack's own entry"
}
