// ur program edit (DESIGN-COMPUTE §15.1, §29.13): the person rewrites what a program tells one of its agents. The text
// opens in their own editor on /dev/tty, the edit is shown there, and one question saves it as a new version. Nothing
// of either text reaches standard output, and nothing here can start, schedule or trust the program.
package main

import (
	"context"
	"fmt"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// Registers ur program edit. Its daemon method registers with import's and trust's.
func init() {
	registerUrProgramSubcommand(&urProgramSubcommand{
		words: []string{"edit"},
		usage: "  ur program edit <program> [--agent=<name>] [--network=<net>]",
		run:   runUrProgramEdit,
	})
}

// Opens the person's own editor.
func runUrProgramEdit(ctx context.Context, cli *urCli, options docopt.Opts) error {
	return runUrProgramEditOn(ctx, cli, options, editUrHarnessInstructionsOnTty)
}

// The edit with the editor given.
func runUrProgramEditOn(ctx context.Context, cli *urCli, options docopt.Opts, editOnTty func(context.Context, string, string) error) error {
	id, err := urProgramId(options)
	if err != nil {
		return err
	}
	network := urOptionString(options, "--network")
	review := &sidecar.ProgramTrustReview{}
	read, err := callUrProgramPersonAct(ctx, cli, sidecar.DaemonMethodProgramTrustReview,
		&sidecar.DaemonProgramParams{Network: network, Program: id.String()},
		fmt.Sprintf("Show program %s's instructions to edit them?", id), review)
	if err != nil {
		return err
	}
	if !read {
		cli.printf("Nothing changed.\n")
		return nil
	}
	if review.ProgramId != id || len(review.Agents) == 0 {
		return sidecar.ErrProgramInvalid
	}
	// the entry agent is the review's first
	agent := &review.Agents[0]
	if name := urOptionString(options, "--agent"); name != "" {
		agent = nil
		names := []string{}
		for i := range review.Agents {
			names = append(names, sidecar.HarnessSanitizeLine(review.Agents[i].Name))
			if review.Agents[i].Name == name {
				agent = &review.Agents[i]
			}
		}
		if agent == nil {
			return fmt.Errorf("%w: the program's agents are %s", sidecar.ErrProgramInvalid, strings.Join(names, ", "))
		}
	}
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	defer tty.Close()
	text, err := editUrHarnessInstructions(ctx, cli.getenv("EDITOR"), &sidecar.HarnessInstructions{Text: agent.Instructions,
		MaxByteCount: sidecar.DefaultProgramSettings().InstructionsMaxByteCount}, editOnTty)
	if err != nil {
		return err
	}
	if text == agent.Instructions {
		cli.printf("Nothing changed.\n")
		return nil
	}
	if text == "" {
		fmt.Fprintln(tty, "(no instructions)")
	} else if err := printUrHarnessInstructionsPreview(tty, text); err != nil {
		return err
	}
	confirmed, err := confirmOnTty(cli, fmt.Sprintf("Save these as %s's instructions in program %s? A schedule of it then needs your approval again.",
		sidecar.HarnessSanitizeLine(agent.Name), id))
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("Nothing changed.\n")
		return nil
	}
	result := &sidecar.ProgramInstructionsResult{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodProgramInstructions, &sidecar.DaemonProgramInstructionsParams{Network: network,
		Program: id.String(), Version: review.Version.String(), Agent: agent.Name, Instructions: &text}, true, result); err != nil {
		return err
	}
	cli.printf("Program %s's new runs use the new instructions.\n", id)
	if result.Reapprove {
		cli.printf("Its schedule waits until you approve it again: ur program schedule %s\n", id)
	}
	return nil
}
