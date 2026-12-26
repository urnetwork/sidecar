// Which programs finished since the person last looked: ur's own telling of the notices that ur program notify turns on
// (DESIGN-UI Q-UI-99), and of a schedule that failed or paused, which is told to every member (DESIGN-COMPUTE §29.10).
//
//	any command  after its output, on stderr, to a person at a terminal
//	ur status    a line for each
//
// The daemon keeps a notice until somebody showed it. An app that runs shows it at once and settles it; else ur does, and
// settles it only after it was printed. A script, and an agent's program, reads and settles nothing. A daemon that
// doesn't run is not started to ask.

package cli

import (
	"context"
	"fmt"
	"time"

	"github.com/urnetwork/sidecar"
)

// How long a command waits for the notices after its own work is done.
const urProgramFinishesWait = time.Second

// What each reason says of the program's name. A reason that this ur has no words for waits for one that has.
var urProgramFinishWords = map[sidecar.ProgramFinishReason]string{
	sidecar.ProgramFinishReasonGoalDone:       "program %s finished: its goal is done",
	sidecar.ProgramFinishReasonStopped:        "program %s stopped",
	sidecar.ProgramFinishReasonFailed:         "program %s failed",
	sidecar.ProgramFinishReasonScheduleFailed: "a scheduled run of program %s failed. The schedule goes on",
	sidecar.ProgramFinishReasonSchedulePaused: "the schedule of program %s is paused: ur program show says what to do",
}

func init() {
	urStatusSections = append(urStatusSections, func(ctx context.Context, cli *urCli) {
		if cli.stdoutIsTerminal != nil && cli.stdoutIsTerminal() {
			cli.sayProgramFinishes(ctx, func(line string) { cli.printf("programs:   %s\n", line) })
		}
	})
}

// Says each notice that waits, in every network that the daemon hosts, and settles those it said.
func (self *urCli) sayProgramFinishes(ctx context.Context, say func(line string)) {
	ctx, cancel := context.WithTimeout(ctx, urProgramFinishesWait)
	defer cancel()
	path, err := self.socketPath(self.instance)
	if err != nil {
		return
	}
	client, err := self.dialDaemon(ctx, path, self.hello(sidecar.DaemonModeControl))
	if err != nil {
		return
	}
	defer client.Close()
	status := &urStatusReply{}
	if err := client.Call(ctx, urMethodStatus, &urStatusParams{}, false, status); err != nil {
		return
	}
	asked := false
	for _, network := range status.Networks {
		networkId := network.NetworkId.String()
		reply := &sidecar.DaemonProgramFinishesReply{}
		if err := client.Call(ctx, sidecar.DaemonMethodProgramFinishes, &sidecar.DaemonProgramFinishesParams{Network: networkId}, false, reply); err != nil {
			continue
		}
		waiting := []*sidecar.ProgramFinishNotice{}
		for _, notice := range reply.Finishes {
			if notice != nil && urProgramFinishWords[notice.Reason] != "" {
				waiting = append(waiting, notice)
			}
		}
		if len(waiting) == 0 {
			continue
		}
		// an agent at a terminal must not take the person's notices from them
		if !asked {
			if under, err := urInstallUnderHarness(ctx, self); err != nil || under {
				return
			}
			asked = true
		}
		names := map[sidecar.Id]string{}
		var programs sidecar.ProgramListView
		if err := client.Call(ctx, sidecar.DaemonMethodProgramList, &sidecar.DaemonProgramListParams{Network: networkId}, false, &programs); err == nil {
			for _, row := range programs.All {
				names[row.Id] = sidecar.HarnessSanitizeLine(row.Name)
			}
		}
		for _, notice := range waiting {
			name := names[notice.ProgramId]
			if name == "" {
				name = notice.ProgramId.String()
			}
			say(fmt.Sprintf(urProgramFinishWords[notice.Reason], name))
		}
		client.Call(ctx, sidecar.DaemonMethodProgramFinishes, &sidecar.DaemonProgramFinishesParams{Network: networkId, Acknowledge: waiting}, false, &sidecar.DaemonProgramFinishesReply{})
	}
}
