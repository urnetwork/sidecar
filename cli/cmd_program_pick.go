// ur program pick (DESIGN-COMPUTE §40.14): the model that a program's first agent runs on, over the person's own picks.
// The person's act, through the daemon's program.pick, on exactly the version shown: a program that changed meanwhile is
// refused. A pair of models is chosen with ur harness mentor and ur harness reviewer.

package cli

import (
	"cmp"
	"context"
	"fmt"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// Registers ur program pick.
func init() {
	registerUrProgramSubcommand(&urProgramSubcommand{
		words: []string{"pick"},
		usage: "  ur program pick <program> <model> [--task=<type>] [--network=<net>]",
		run:   runUrProgramPick,
	})
}

// ur program pick: the person's act.
func runUrProgramPick(ctx context.Context, cli *urCli, options docopt.Opts) error {
	id, err := urProgramId(options)
	if err != nil {
		return err
	}
	model := strings.TrimSpace(urOptionString(options, "<model>"))
	if model == "" {
		return fmt.Errorf("%w: give a model, as ur models shows it", sidecar.ErrProgramInvalid)
	}
	network := urOptionString(options, "--network")
	page := &sidecar.ProgramPage{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodProgramShow, &sidecar.DaemonProgramParams{Network: network, Program: id.String()}, false, page); err != nil {
		return err
	}
	if page.Program == nil || page.Pick == nil {
		return fmt.Errorf("%w: the program's model can't be changed here", sidecar.ErrProgramInvalid)
	}
	name, shown := sidecar.HarnessSanitizeLine(page.Program.Name), sidecar.HarnessSanitizeLine(model)
	// a program that declares no type of work takes the one the person names, as an app's picker has them choose it
	task := cmp.Or(strings.TrimSpace(urOptionString(options, "--task")), page.Pick.Task)
	if sidecar.PickerTask(task).Label() == "" {
		types := []string{}
		for _, one := range sidecar.PickerTasks() {
			types = append(types, string(one))
		}
		return fmt.Errorf("%w: say what the program does with --task=<type>, one of %s", sidecar.ErrProgramInvalid, strings.Join(types, ", "))
	}
	if page.Pick.Id == model && page.Pick.Task == task {
		cli.printf("%s runs on %s.\n", name, shown)
		return nil
	}
	question := fmt.Sprintf("Run %s on %s instead of %s?", name, shown, sidecar.HarnessSanitizeLine(page.Pick.Id))
	if page.Schedule != nil {
		// the standing approval names the version that it was given for
		question = fmt.Sprintf("%s\nIts schedule stops until you confirm it again.", question)
	}
	confirmed, err := confirmOnTty(cli, question)
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("Nothing changed.\n")
		return nil
	}
	params := &sidecar.DaemonProgramPickParams{Network: network, Program: id.String(),
		Pick: &sidecar.ProgramPick{Version: page.Pick.Version, Task: task, Id: model}}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodProgramPick, params, true, nil); err != nil {
		return err
	}
	cli.printf("%s runs on %s from its next run on.\n", name, shown)
	return nil
}
