// A prompt of ur harness in a session elsewhere, on an enclave or another device of the person's (DESIGN-COMPUTE §7.10,
// CO-257). The session is the open one that the person names or chooses, or a new one that starts with the prompt. The
// answer, the statuses and Ctrl-C are cmd_harness_prompt.go's. Approvals of a session elsewhere aren't sent here.

package cli

import (
	"context"
	"errors"
	"math"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
)

// Why a prompt can't go to a session elsewhere, which takes the person's own words alone.
func urHarnessRemoteAsks(cli *urCli, asked *urHarnessAsked) error {
	switch {
	case asked == nil:
		return nil
	case !asked.person || !asked.attended:
		if tty, err := cli.openTty(); err != nil {
			return errUrNoTty
		} else {
			tty.Close()
		}
		return errors.New("a session elsewhere takes what you type at your terminal, and nothing from a program or a pipe")
	case asked.material != "":
		return errors.New("a session elsewhere takes nothing from a pipe. Put it in a file under /evs, and name the file in the prompt")
	}
	return nil
}

// The Harness elsewhere, over the attached terminal's own connection.
type urHarnessRemoteHost struct {
	attach *urHarnessAttach
}

func (self *urHarnessRemoteHost) prompt(ctx context.Context) (uint64, error) {
	attach := self.attach
	if attach.isStarted {
		// it started with the prompt
		return 0, nil
	}
	if attach.view.running {
		return 0, sidecar.ErrHarnessAgentRunning
	}
	_, err := attach.request(ctx, "command", &sidecar.HarnessRemoteCommand{Agent: attach.view.agent.Agent, Mode: sidecar.HarnessPromptModePrompt, Text: attach.instructions})
	return attach.last, err
}

func (self *urHarnessRemoteHost) stop(ctx context.Context) error {
	_, err := self.attach.request(ctx, "command", &sidecar.HarnessRemoteCommand{Agent: self.attach.view.agent.Agent, Mode: sidecar.HarnessPromptModeAbort})
	return err
}

func (self *urHarnessRemoteHost) respond(ctx context.Context, response *sidecar.HarnessUiResponse) error {
	_, err := self.attach.request(ctx, "respond_ui", response)
	return err
}

// Runs asked in the session that this terminal is attached to.
func (self *urHarnessAttach) askOnce(ctx context.Context, tty urTty, asked *urHarnessAsked, isJson bool) error {
	view := self.view
	run := newUrHarnessPromptRun(view.cli, view, &urHarnessRemoteHost{attach: self}, asked, isJson)
	option, place, _ := strings.Cut(self.name, ":")
	run.goOn += " --" + option + "=" + urHarnessShellWord(place)
	run.tty = tty
	run.openRenderer(view.network)
	self.prompted = run
	if view.cli.stderrIsTerminal() {
		view.notice(view.agent.Name + " on " + view.agent.Model)
	}
	if !self.isStarted {
		// what the session did before is another prompt's
		run.after = math.MaxUint64
		if err := self.events(ctx); err != nil {
			return err
		}
	}
	if err := run.send(ctx); err != nil {
		return err
	}
	ticker := time.NewTicker(sidecar.DefaultHarnessSettings().WorkEventInterval)
	defer ticker.Stop()
	return run.follow(ctx, nil, ticker.C, self.events)
}
