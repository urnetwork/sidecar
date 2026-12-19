// Refine runs for one program (§31.14.1). The daemon never accepts a Harness caller and the
// CLI asks on the controlling terminal, irrespective of stdin, stdout or the output format.
package main

import (
	"context"
	"fmt"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// Register the command on the owner's CLI only.
func init() {
	registerUrProgramSubcommand(&urProgramSubcommand{
		words: []string{"refine"},
		usage: "  ur program refine <program> (on [--model=<id>] | off) [--json] [--network=<net>]",
		run:   runUrProgramRefine,
	})
}

// Bind the confirmed change to the exact model, cost, disclosure and approval warning just shown.
func runUrProgramRefine(ctx context.Context, cli *urCli, options docopt.Opts) error {
	id, err := urProgramId(options)
	if err != nil {
		return err
	}
	on := urOptionBool(options, "on")
	// Program import accepts several model assignments, so docopt stores
	// this shared option as a list even for the single refining model.
	models := urOptionStrings(options, "--model")
	if len(models) > 1 || len(models) == 1 && (!on || strings.TrimSpace(models[0]) == "") {
		return sidecar.ErrProgramInvalid
	}
	params := &sidecar.DaemonProgramRefineParams{Program: id.String(), Network: urOptionString(options, "--network"), On: &on}
	if len(models) == 1 {
		params.Model = models[0]
	}
	view := &sidecar.ProgramRefineView{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodProgramRefine, params, false, view); err != nil {
		return err
	}
	if view.Program != id || view.Review == "" {
		return sidecar.ErrProgramRefineChanged
	}
	question := fmt.Sprintf("Turn off refined runs for %s?", id)
	if on {
		if strings.TrimSpace(view.Model) == "" || view.Label == "" || strings.TrimSpace(view.Cost) == "" || strings.TrimSpace(view.Approval) == "" ||
			(view.Label != sidecar.ComputeLabelLocal && strings.TrimSpace(view.Disclosure) == "") {
			return sidecar.ErrProgramRefineChanged
		}
		lines := []string{fmt.Sprintf("Refining model %s (%s)", view.Model, view.Label), view.Disclosure, view.Cost, view.Approval}
		for i, line := range lines {
			lines[i] = sidecar.HarnessSanitizeLine(line)
		}
		question = fmt.Sprintf("%s\nTurn on refined runs for %s?", strings.Join(lines, "\n"), id)
	}
	confirmed, err := confirmOnTty(cli, question)
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("No change.\n")
		return nil
	}
	params.Review = view.Review
	result := &sidecar.ProgramRefineView{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodProgramRefine, params, true, result); err != nil {
		return err
	}
	if result.Program != id || result.Enabled != on || on && (result.Model != view.Model || result.Label != view.Label) {
		return sidecar.ErrProgramRefineChanged
	}
	if urOptionBool(options, "--json") {
		return printUrProgramJson(cli, result)
	}
	state := "off"
	if result.Enabled {
		state = "on"
	}
	cli.printf("Refined runs are %s for %s.\n", state, id)
	return nil
}
