// A delivery reviewer sees only the task, result and evidence. Ask the
// registered daemon to quote the current model, disclosure and budget before
// confirming on the controlling terminal. Only that exact quote is saved.
package main

import (
	"context"
	"errors"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// The independent reviewer has no connection to the mentor command.
func init() {
	registerUrHarnessSubcommand(&urHarnessSubcommand{
		name:  "reviewer",
		usage: "  ur harness reviewer <review_model> [--agent=<name> | --program=<name> | --default] [--network=<net>]",
		run:   runUrHarnessReviewer,
	})
}

// The daemon separately checks the caller's ancestry. A decline or a
// changed quote cannot write any member setting.
func runUrHarnessReviewer(ctx context.Context, cli *urCli, options docopt.Opts) error {
	params := &sidecar.HarnessReviewerParams{Inspect: true}
	params.Model, _ = options.String("<review_model>")
	params.Agent, _ = options.String("--agent")
	params.Program, _ = options.String("--program")
	params.Network, _ = options.String("--network")
	if params.Model == "" {
		return errors.New("choose a reviewer model, auto or none")
	}
	tty, err := cli.openTty()
	if err != nil {
		return err
	}
	tty.Close()
	preview := &sidecar.HarnessReviewerPreview{}
	if err := cli.callDaemon(ctx, sidecar.HarnessDaemonMethodReviewer, params, true, preview); err != nil {
		return err
	}
	if preview.Quote == "" || preview.Summary == "" {
		return errors.New("the daemon did not return a complete review choice")
	}
	confirmed, err := confirmOnTty(cli, sidecar.HarnessSanitize(preview.Summary))
	if err != nil || !confirmed {
		return err
	}
	params.Inspect = false
	params.Quote = preview.Quote
	return cli.callDaemon(ctx, sidecar.HarnessDaemonMethodReviewer, params, true, nil)
}
