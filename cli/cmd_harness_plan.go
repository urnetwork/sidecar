// The plan of an agent's run in the terminal (DESIGN-UI.md T25): its steps under First pass and Later, and the two changes a
// person makes there: the order of what comes later, and a cut step moved back into the first pass. A change names the run
// and the revision that the terminal showed, so it never reaches a plan that has changed since.
package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

var (
	errUrHarnessPlanStep  = errors.New("no step of this plan has that number or id: ur harness plan <agent> shows them")
	errUrHarnessPlanLater = errors.New("only a step under Later that nobody has started can move, and only before another such step")
	errUrHarnessPlanCut   = errors.New("only a step that was cut from the first pass can move back")
)

func init() {
	registerUrHarnessSubcommand(&urHarnessSubcommand{
		name:  "plan",
		usage: "  ur harness plan <agent> [move <step> [--before=<step>] | back <step>] [--network=<net>]",
		run:   runUrHarnessPlan,
	})
}

// A step by the number the terminal shows, or by its id. An id that is itself a number is taken as the number shown.
func urHarnessPlanStep(card *sidecar.HarnessRunCard, words string) (int, error) {
	if number, err := strconv.Atoi(words); err == nil && 0 < number && number <= len(card.Steps) {
		return number - 1, nil
	}
	if index := slices.IndexFunc(card.Steps, func(step sidecar.HarnessCardStep) bool { return step.Id == words }); 0 <= index {
		return index, nil
	}
	return 0, errUrHarnessPlanStep
}

func urHarnessPlanTitle(step sidecar.HarnessCardStep) string {
	if title := sidecar.HarnessSanitizeLine(step.Title); title != "" {
		return title
	}
	return sidecar.HarnessSanitizeLine(step.Id)
}

func urHarnessPlanLines(card *sidecar.HarnessRunCard) []string {
	if card.Goal == "" && len(card.Steps) == 0 {
		return []string{"This run reported no plan."}
	}
	lines := []string{sidecar.HarnessSanitizeLine(card.Goal)}
	for _, later := range []bool{false, true} {
		heading := "First pass"
		if later {
			heading = "Later"
		}
		for i, step := range card.Steps {
			if step.Later != later {
				continue
			}
			if heading != "" {
				lines = append(lines, heading)
				heading = ""
			}
			line := fmt.Sprintf("  %d  [%s] %s", i+1, urHarnessWorkStateWord(step.State), urHarnessPlanTitle(step))
			if 0 < step.Estimate {
				line += fmt.Sprintf(" · about %d min", step.Estimate)
			}
			if step.Skeleton {
				line += " · skeleton"
			}
			if cut := urHarnessPlanCut(card, step); later && cut != nil {
				line += " · cut: " + sidecar.HarnessSanitizeLine(cut.Why)
			}
			lines = append(lines, line)
		}
	}
	return lines
}

func urHarnessPlanCut(card *sidecar.HarnessRunCard, step sidecar.HarnessCardStep) *sidecar.HarnessPlanCut {
	if index := slices.IndexFunc(card.Fit.Cuts, func(cut sidecar.HarnessPlanCut) bool { return cut.Step == step.Id }); 0 <= index {
		return &card.Fit.Cuts[index]
	}
	return nil
}

// The change that the words ask for on the plan as it was read, and the question that names it. Nil where none is asked. The
// daemon decides whether it holds.
func urHarnessPlanMove(card *sidecar.HarnessRunCard, options docopt.Opts) (*sidecar.HarnessPlanMove, string, error) {
	back := urOptionBool(options, "back")
	if !back && !urOptionBool(options, "move") {
		return nil, "", nil
	}
	index, err := urHarnessPlanStep(card, urOptionString(options, "<step>"))
	if err != nil {
		return nil, "", err
	}
	step := card.Steps[index]
	move := &sidecar.HarnessPlanMove{Revision: card.Clock.Revision, WorkRevision: card.WorkRevision, Step: step.Id, MoveBack: back}
	if back {
		if !step.Later || urHarnessPlanCut(card, step) == nil {
			return nil, "", errUrHarnessPlanCut
		}
		return move, fmt.Sprintf("Move %q back into the first pass?", urHarnessPlanTitle(step)), nil
	}
	pending := func(step sidecar.HarnessCardStep) bool { return step.Later && step.State == sidecar.AgentWorkTodo }
	if !pending(step) {
		return nil, "", errUrHarnessPlanLater
	}
	words := urOptionString(options, "--before")
	if words == "" {
		return move, fmt.Sprintf("Move %q to the end of Later?", urHarnessPlanTitle(step)), nil
	}
	target, err := urHarnessPlanStep(card, words)
	if err != nil {
		return nil, "", err
	}
	before := card.Steps[target]
	if target == index || !pending(before) {
		return nil, "", errUrHarnessPlanLater
	}
	move.Before = before.Id
	return move, fmt.Sprintf("Move %q before %q?", urHarnessPlanTitle(step), urHarnessPlanTitle(before)), nil
}

// Only a terminal can confirm a change, and the daemon also checks the caller.
func runUrHarnessPlan(ctx context.Context, cli *urCli, options docopt.Opts) error {
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	tty.Close()
	params := &sidecar.HarnessDeadlineParams{Card: true, Agent: urOptionString(options, "<agent>"), Network: urOptionString(options, "--network")}
	show := func() (*sidecar.HarnessRunCard, error) {
		card := &sidecar.HarnessRunCard{}
		if err := cli.callDaemon(ctx, sidecar.HarnessDaemonMethodDeadline, params, true, card); err != nil {
			return nil, err
		}
		for _, line := range urHarnessPlanLines(card) {
			cli.printf("%s\n", line)
		}
		return card, nil
	}
	card, err := show()
	if err != nil {
		return err
	}
	move, question, err := urHarnessPlanMove(card, options)
	if err != nil || move == nil {
		return err
	}
	confirmed, err := confirmOnTty(cli, question)
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	params.Run, params.Move = card.Clock.Run, move
	_, err = show()
	return err
}
