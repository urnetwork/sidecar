// The line that stays while a network needs a newer version of URnetwork than the one that runs here (owner decision
// 1264; DESIGN-UI.md D-UI-153). The daemon says so in its status (update_required). ur says it with the way to update:
//
//	ur status    under the network's line
//	ur doctor    as a finding
//	full screen  above the pills, as long as it holds
//	any other    once on stderr after the command, where a person reads its output at a terminal
//
// It closes nothing, and every command does what it did. An older daemon says nothing of it, and none is started to ask.

package cli

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/urnetwork/sidecar"
)

const (
	urNewerVersionNeeds = "this network needs a newer version of URnetwork"
	// Where this computer is in several, and the line isn't under the network's own.
	urNewerVersionOneNeeds = "one of your networks needs a newer version of URnetwork"
	urNewerVersionAppWay   = "update the URnetwork app"
	// How long a command waits for the daemon's word after its own work is done.
	urNewerVersionWait = time.Second
)

// The commands that say it in their own output, or that are the way to update.
var urNewerVersionOwnWays = []string{"doctor", "status", "update"}

// What the person does: the URnetwork app's update where the daemon is the app's, in its process or started at the
// sign-in from its ur, and else ur's own.
func (self *urCli) newerVersionWay(status *urStatusReply) string {
	if status.InApp {
		return urNewerVersionAppWay
	}
	if signIn, err := newUrAppSignIn(self); err == nil {
		if entry, err := signIn.read(); err == nil && entry.program != "" {
			return urNewerVersionAppWay
		}
	}
	return "ur update"
}

// The line of status, "" where no network needs a newer version.
func (self *urCli) newerVersionLine(status *urStatusReply) string {
	if !status.UpdateRequired && !slices.ContainsFunc(status.Networks, func(network urNetworkStatus) bool { return network.UpdateRequired }) {
		return ""
	}
	needs := urNewerVersionNeeds
	if 1 < len(status.Networks) {
		needs = urNewerVersionOneNeeds
	}
	return needs + ": " + self.newerVersionWay(status)
}

// The line, as a daemon that runs says it now. "" too where none answers in time: nothing is started to ask.
func (self *urCli) readNewerVersion(ctx context.Context) string {
	ctx, cancel := context.WithTimeout(ctx, urNewerVersionWait)
	defer cancel()
	path, err := self.socketPath(self.instance)
	if err != nil {
		return ""
	}
	client, err := self.dialDaemon(ctx, path, self.hello(sidecar.DaemonModeControl))
	if err != nil {
		return ""
	}
	defer client.Close()
	status := &urStatusReply{}
	if err := client.Call(ctx, urMethodStatus, &urStatusParams{}, false, status); err != nil {
		return ""
	}
	return self.newerVersionLine(status)
}

// Says it after the command name, to a person at a terminal, and which programs finished since (program_finish_lines.go).
func (self *urCli) sayNewerVersion(ctx context.Context, name string) {
	if ctx.Err() != nil || self.harnessConsoleRan || slices.Contains(urNewerVersionOwnWays, name) || self.stdoutIsTerminal == nil || !self.stdoutIsTerminal() {
		return
	}
	if line := self.readNewerVersion(ctx); line != "" {
		fmt.Fprintf(self.stderr, "ur: %s\n", line)
	}
	self.sayProgramFinishes(ctx, func(line string) { fmt.Fprintf(self.stderr, "ur: %s\n", line) })
}
