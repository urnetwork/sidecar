// `ur status`'s storage line (§5.4's SidecarStorageState; owner decision 816): where the network's content lives, as
// the daemon's network sees it, the quiet sync status and the queued changes that ended refused, so a person learns from
// ur status alone that an island holds the data, that its holder is offline or that changes wait for it. Nothing when the daemon hosts several networks and
// none is named, or answers no storage state.

package cli

import (
	"context"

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
	for _, line := range append(urStorageNotOpenReplyLines(reply), urStorageEnclaveStatusLines(ctx, cli, "")...) {
		cli.printf("%s\n", line)
	}
}

// The line for state.
func urStatusStorageLine(state *sidecar.DaemonStorageState) string {
	line := "storage:    " + urStorageModeText(state)
	if state.Mode != "hosted" && state.Mode != "" {
		line += " on " + urStorageHolderText(state)
		if urStorageHolderAway(state) {
			// so git and the tools answer from what this device holds, which may be old (§11.11's offline row)
			line += ", offline"
		}
		if text := urStorageNotOpenText(state); text != "" {
			line += ", not open: " + text
		}
		if state.Full {
			line += ", full"
		}
	}
	if 0 < state.Queued {
		// on hosted storage too: what this device still has to send is on it alone
		line += ", " + urStorageWaitingText(state.Queued)
	}
	if text := urStorageMovingText(state); state.Mode != "hosted" && text != "" {
		line += "\n            " + text
	}
	if text := urStorageNotOpenText(state); state.Mode == "hosted" && text != "" {
		// a store of before the plan serves until it has moved (D-EVS-80)
		line += "\n            the storage on this device, in use until it has moved, is not open: " + text
	}
	if text := urStorageRefusedText(state); text != "" {
		line += "\n            " + text
	}
	if moving := urStorageSwitchingText(state); moving != "" {
		line += "\n            " + moving
	}
	if apart := urStorageApartText(state); apart != "" {
		line += "\n            " + apart
	}
	return line
}

// Why the storage this device holds is not open, and what ends that; "" while it is open.
func urStorageNotOpenText(state *sidecar.DaemonStorageState) string {
	switch state.NotOpen {
	case "":
		return ""
	case sidecar.StorageNotOpenDiskFull:
		return "this device's disk is full. Make room, and it opens by itself"
	default:
		return "opening it failed, which is tried again: the daemon's log says why"
	}
}

// The repo whose branches come over from the storage that left this device, and why it still waits; "" for none.
func urStorageMovingText(state *sidecar.DaemonStorageState) string {
	if state.MovingRepo == "" {
		return ""
	}
	repo := urSearchSafe(state.MovingRepo)
	why := "its branches did not come over from the storage that left this device. That is tried again"
	switch state.MovingWait {
	case sidecar.StorageMovingNow:
		return repo + ": its branches are coming over from the storage that left this device, and its other changes wait for them"
	case sidecar.StorageMovingSlow:
		why = "git fetched its branches for a long time and then said nothing new. That is tried again, with more time"
	case sidecar.StorageMovingDiskFull:
		why = "this device's disk is full. Make room, and its branches come over by themselves"
	}
	return repo + " waits, with all its changes: " + why
}
