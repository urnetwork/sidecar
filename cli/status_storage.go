// `ur status`'s storage line (§5.4's SidecarStorageState; owner decision 816): where the network's content lives, as
// the daemon's network sees it, and the quiet sync status, so a person learns from ur status alone that an island holds
// the data or that changes wait for an offline holder. Nothing when the daemon hosts several networks and none is
// named, or answers no storage state.

package cli

import (
	"context"
	"fmt"

	"github.com/urnetwork/sidecar"
)

func init() {
	urStatusSections = append(urStatusSections, printUrStatusStorage)
}

// The storage line.
func printUrStatusStorage(ctx context.Context, cli *urCli) {
	reply := &sidecar.DaemonStorageReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodStorageStatus, &sidecar.DaemonStorageStatusParams{}, false, reply); err != nil || reply.Storage == nil {
		return
	}
	cli.printf("%s\n", urStatusStorageLine(reply.Storage))
	for _, line := range urStorageNotOpenLines(reply.NotOpen) {
		cli.printf("%s\n", line)
	}
}

// The line for state.
func urStatusStorageLine(state *sidecar.DaemonStorageState) string {
	line := "storage:    " + urStorageModeText(state)
	if state.Mode != "hosted" && state.Mode != "" {
		line += " on " + urStorageHolderText(state)
		if state.Full {
			line += ", full"
		}
		if 0 < state.Queued {
			line += fmt.Sprintf(", %d changes waiting", state.Queued)
		}
	}
	if moving := urStorageMovingText(state); moving != "" {
		line += "\n            " + moving
	}
	if apart := urStorageApartText(state); apart != "" {
		line += "\n            " + apart
	}
	return line
}
