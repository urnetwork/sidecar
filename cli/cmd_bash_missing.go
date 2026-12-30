package cli

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/knowncommands"
)

// The report of the commands that ur bash is missing (DESIGN-COMPUTE §61.4; the root's missing_commands.go).
func urBashMissingMethods(network *urDaemonNetwork) []*sidecar.DaemonMethod {
	return sidecar.DaemonBashMissingMethods(&sidecar.DaemonBashMissingBackends{AncestorRun: urAncestorRun(network), IsKnown: knowncommands.IsKnown})
}

// Finds the run of the harness that a daemon call's process is in, nil for a person's own terminal.
func urAncestorRun(network *urDaemonNetwork) func(ctx context.Context, call *sidecar.DaemonCall) (*sidecar.Id, error) {
	return func(ctx context.Context, call *sidecar.DaemonCall) (*sidecar.Id, error) {
		pid := urCallPid(call)
		if pid <= 0 || network.mcpServer == nil {
			return nil, nil
		}
		return network.mcpServer.Binder().RunForPid(ctx, call.Sidecar, pid)
	}
}

// Has the daemon count what the script missed, where the person wants that, and asks them the first time. A script fails
// for nothing of this.
func (self *urScript) noteMissing(ctx context.Context) {
	self.stateLock.Lock()
	names := self.missingNames
	self.stateLock.Unlock()
	if len(names) == 0 {
		return
	}
	reply := &sidecar.DaemonBashMissingNoteReply{}
	if err := self.cli.callDaemon(ctx, sidecar.DaemonMethodBashMissingNote, &sidecar.DaemonBashMissingNoteParams{Network: self.network, Names: names}, false, reply); err != nil || !reply.Offer {
		return
	}
	fmt.Fprintln(self.cli.stderr, "Tell URnetwork which commands were missing? Only their names: ur bash --missing=on")
}

func runUrBashMissing(ctx context.Context, cli *urCli, parsed *urBashArgs) error {
	method := sidecar.DaemonMethodBashMissingShow
	if parsed.missingSet != "" {
		method = sidecar.DaemonMethodBashMissingSet
	}
	view := &sidecar.MissingCommandsView{}
	if err := cli.callDaemon(ctx, method, &sidecar.DaemonBashMissingParams{Network: parsed.network, On: parsed.missingSet == "on"}, false, view); err != nil {
		return err
	}
	onOff := map[bool]string{true: "on", false: "off"}
	lines := []string{}
	if view.On != nil {
		lines = append(lines, "This session:  "+onOff[*view.On])
	}
	lines = append(lines, "New sessions:  "+onOff[view.DefaultOn], "Not sent yet:  "+urMissingText(view.Waiting))
	for _, sent := range view.Sent {
		lines = append(lines, "Sent "+time.UnixMilli(sent.TimeMillis).Format(time.DateOnly)+": "+urMissingText(sent.Report))
	}
	_, err := fmt.Fprintln(cli.stdout, strings.Join(lines, "\n"))
	return err
}

func urMissingText(report *sidecar.MissingCommandsReport) string {
	if report == nil || len(report.Commands) == 0 && report.Other == 0 {
		return "nothing"
	}
	names := []string{}
	for _, command := range report.Commands {
		names = append(names, fmt.Sprintf("%s %d", sidecar.HarnessSanitizeLine(command.Name), command.Count))
	}
	if 0 < report.Other {
		names = append(names, fmt.Sprintf("other %d", report.Other))
	}
	return strings.Join(names, ", ")
}
