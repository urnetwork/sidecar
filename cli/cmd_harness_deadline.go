// Terminal access to the person's clock. A change references the exact run
// and revision printed on the terminal, even if the name is reused.
package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

func init() {
	registerUrHarnessSubcommand(&urHarnessSubcommand{
		name:  "deadline",
		usage: "  ur harness deadline <agent> [extend <duration> | change <time> | remove | stop] [--network=<net>]",
		run:   runUrHarnessDeadline,
	})
}

// Explicit changes take a duration or an absolute time including its zone.
func urHarnessDeadlineChange(options docopt.Opts) (*sidecar.HarnessDeadlineChange, error) {
	switch {
	case urOptionBool(options, "extend"):
		amount, err := time.ParseDuration(urOptionString(options, "<duration>"))
		if err != nil || amount <= 0 {
			return nil, errors.New("give a positive duration such as 15m")
		}
		return &sidecar.HarnessDeadlineChange{Extend: amount}, nil
	case urOptionBool(options, "change"):
		due, err := time.Parse(time.RFC3339, urOptionString(options, "<time>"))
		if err != nil {
			return nil, errors.New("give an RFC3339 time with its zone")
		}
		return &sidecar.HarnessDeadlineChange{Due: due}, nil
	case urOptionBool(options, "remove"):
		return &sidecar.HarnessDeadlineChange{Remove: true}, nil
	case urOptionBool(options, "stop"):
		return &sidecar.HarnessDeadlineChange{Stop: true}, nil
	default:
		return nil, nil
	}
}

// Only a terminal can confirm a change, and the daemon also checks the caller.
func runUrHarnessDeadline(ctx context.Context, cli *urCli, options docopt.Opts) error {
	change, err := urHarnessDeadlineChange(options)
	if err != nil {
		return err
	}
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	tty.Close()
	params := &sidecar.HarnessDeadlineParams{Agent: urOptionString(options, "<agent>"), Network: urOptionString(options, "--network")}
	if change == nil {
		params.Card = true
		var card sidecar.HarnessRunCard
		if err := cli.callDaemon(ctx, sidecar.HarnessDaemonMethodDeadline, params, true, &card); err != nil {
			return err
		}
		for _, line := range card.Lines() {
			cli.printf("%s\n", line)
		}
		return nil
	}
	for {
		var clock sidecar.HarnessDeadline
		if err := cli.callDaemon(ctx, sidecar.HarnessDaemonMethodDeadline, params, true, &clock); err != nil {
			return err
		}
		due := "no deadline"
		if !clock.Due.IsZero() {
			due = "due " + clock.Due.Local().Format(time.RFC3339)
		}
		cli.printf("%s · %s · %s · first pass %d of %d · %s\n", clock.Run, due, sidecar.HarnessSanitizeLine(clock.Source), clock.FirstChecked, clock.FirstCount, sidecar.HarnessSanitizeLine(clock.Phase))
		if change == nil || params.Change != nil {
			return nil
		}
		action := "Remove the deadline"
		switch {
		case change.Stop:
			action = "Stop now"
		case change.Extend > 0:
			action = "Extend by " + change.Extend.String()
		case !change.Due.IsZero():
			action = "Change the deadline to " + change.Due.Format(time.RFC3339)
		}
		confirmed, err := confirmOnTty(cli, fmt.Sprintf("%s for run %s (%s)?", action, clock.Run, due))
		if err != nil || !confirmed {
			return err
		}
		change.Revision = clock.Revision
		params.Change, params.Run = change, clock.Run
	}
}
