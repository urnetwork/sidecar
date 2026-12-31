// Starting an agent on a remote host from its attached terminal (DESIGN-COMPUTE §7.10, QD-2088). The host makes it a new
// root of its own, over the management link this terminal already holds, and nothing of this device's goes with it.
package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar"
)

var errUrHarnessNotStarted = errors.New("no agent was started")

// The agent this terminal is for: the open one of the name the person gave, or without a name the one they choose. A
// host with neither starts one, once the person has said what it should do.
func (self *urHarnessAttach) choose(ctx context.Context, tty urTty, agents []sidecar.HarnessManageAgent, name, model string) (sidecar.HarnessManageAgent, error) {
	if name != "" {
		agents = slices.DeleteFunc(slices.Clone(agents), func(row sidecar.HarnessManageAgent) bool { return row.Name != name })
	}
	if len(agents) == 0 {
		return self.start(ctx, tty, name, model)
	}
	agent, err := urHarnessChooseRemote(tty, agents)
	if err == nil && model != "" && agent.Model != model {
		return sidecar.HarnessManageAgent{}, fmt.Errorf("agent %+q is open on model %+q, and attaching changes no model", agent.Name, agent.Model)
	}
	return agent, err
}

// Starts one agent. The request is sent once, and a lost answer starts no second one.
func (self *urHarnessAttach) start(ctx context.Context, tty urTty, name, model string) (sidecar.HarnessManageAgent, error) {
	var none sidecar.HarnessManageAgent
	ask := func(question string) (string, error) {
		fmt.Fprint(tty, question)
		line, err := tty.readLine()
		if err != nil {
			return "", err
		}
		if line = strings.TrimSpace(line); line == "" {
			return "", errUrHarnessNotStarted
		}
		return line, nil
	}
	var err error
	if name == "" {
		if name, err = ask("No agent is open there. Name one to start, or press Enter to leave: "); err != nil {
			return none, err
		}
	}
	if model == "" {
		if err := self.listModels(ctx, tty); err != nil {
			return none, err
		}
		if model, err = ask("Enter the model to start it on: "); err != nil {
			return none, err
		}
	}
	instructions := self.instructions
	if instructions == "" {
		if instructions, err = ask(fmt.Sprintf("Start agent %+q on model %+q at %s? Say what it should do, or press Enter to leave: ", name, model, self.name)); err != nil {
			return none, err
		}
	}
	self.isStarted = true
	started, err := self.request(ctx, "launch", &sidecar.HarnessRemoteLaunch{Name: name, Model: model, Instructions: instructions})
	if err != nil {
		return none, err
	}
	// the answer names the agent alone, and its run is in the host's list
	listed, err := self.request(ctx, "manage", nil)
	if err != nil {
		return none, err
	}
	for _, row := range listed.Agents {
		if row.Id != (sidecar.Id{}) && row.Run != (sidecar.Id{}) && row.Id.String() == started.Agent {
			return row, nil
		}
	}
	return none, sidecar.ErrHarnessRpcRefused
}

// Shows the models the host can start an agent on, the one it suggests marked. A combination needs a worker's task,
// which a new agent there does not carry.
func (self *urHarnessAttach) listModels(ctx context.Context, tty urTty) error {
	reply, err := self.request(ctx, "models", &sidecar.HarnessRemoteModels{Task: string(sidecar.PickerChat)})
	if err != nil {
		return err
	}
	count := 0
	if reply.Picker != nil {
		for _, row := range reply.Picker.Rows {
			if row == nil || row.Mentor != nil || row.Disabled != "" {
				continue
			}
			suggested := ""
			if row.Id == reply.Picker.Pick {
				suggested = "  suggested"
			}
			fmt.Fprintf(tty, "Model %+q  %+q  %+q%s\n", row.Id, row.Privacy, row.Price, suggested)
			if notes := urPickerGpuNotes(row); notes != "" {
				fmt.Fprintln(tty, "  "+notes)
			}
			count++
		}
	}
	if count == 0 {
		return errors.New("this remote Harness has no model to start an agent on")
	}
	return nil
}
