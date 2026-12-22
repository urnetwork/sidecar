// ur harness mentor pairs an agent, a program's entry or cheaper workers
// by default. A confirmed terminal and the daemon's ancestry check are both
// required because a consult sends the run's transcript to another model.
package main

import (
	"context"
	"errors"
	"fmt"
	"github.com/docopt/docopt-go"
	"github.com/urnetwork/sidecar"
)

// Registers the mentor subcommand alongside the other harness commands.
func init() {
	registerUrHarnessSubcommand(&urHarnessSubcommand{
		name:  "mentor",
		usage: "  ur harness mentor <mentor_model> [--agent=<name> | --program=<name> | --default] [--acknowledge-label] [--network=<net>]",
		run:   runUrHarnessMentor,
	})
}

// Read acknowledgment on the controlling terminal. An explicit flag allows
// a person pairing a named worker to accept a change in privacy label.
func runUrHarnessMentor(ctx context.Context, cli *urCli, options docopt.Opts) error {
	model, _ := options.String("<mentor_model>")
	agent, _ := options.String("--agent")
	program, _ := options.String("--program")
	network, _ := options.String("--network")
	acknowledge, _ := options.Bool("--acknowledge-label")
	if model == "" || acknowledge && (agent == "" && program == "" || model == "none") {
		return errors.New("choose a mentor model or none. A label change requires a named agent or program")
	}
	where := "new runs on cheaper models with the same privacy label"
	if agent != "" {
		where = fmt.Sprintf("new runs of agent %q", agent)
		if model == "none" {
			// off reaches the run in progress, and a new pairing waits for the next one
			where = fmt.Sprintf("agent %q, its open run included", agent)
		}
	}
	if program != "" {
		where = fmt.Sprintf("new runs of program %q", program)
	}
	question := fmt.Sprintf("Remove the mentor for %s?", where)
	if model != "none" {
		label := ""
		if acknowledge {
			label = " even with a different privacy label"
		}
		question = fmt.Sprintf("Send the run transcript to %q%s for paid advice on %s?", model, label, where)
	}
	confirmed, err := confirmOnTty(cli, sidecar.HarnessSanitize(question))
	if err != nil || !confirmed {
		return err
	}
	params := &sidecar.HarnessMentorParams{Network: network, Model: model, Agent: agent, Program: program, AcknowledgeLabel: acknowledge}
	return cli.callDaemon(ctx, sidecar.HarnessDaemonMethodMentor, params, true, nil)
}
