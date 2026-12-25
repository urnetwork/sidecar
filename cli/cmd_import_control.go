// What a person does with one skill that runs for them (§43.17), as its page in the apps:
//
//	ur import stop <import> [--json] [--network=<net>]
//	    stops its enclave, which costs nothing while it is stopped
//	ur import retry <import> [--json] [--network=<net>]
//	    sets it up again after a step failed
//	ur import raise <import> <usd> [--json] [--network=<net>]
//	    raises this month's limit, once it is used up. Where that waits for approval, the same command raises it after
//	ur import pull <import> [--branch=<branch>] [--json] [--network=<net>]
//	    opens the pull request it proposes, shown in full first
//
// Each takes the review that import.list gives for that one act (ProgramImportLive.Actions), so nothing is done that
// changed since it was shown.

package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

const urImportControlUsage = `  ur import stop <import> [--json] [--network=<net>]
  ur import retry <import> [--json] [--network=<net>]
  ur import raise <import> <usd> [--json] [--network=<net>]
  ur import pull <import> [--branch=<branch>] [--json] [--network=<net>]`

// Why an act isn't offered now, for the person.
var urImportControlAbsentWords = map[string]string{
	"stop":  "it isn't running",
	"retry": "no step of its setup failed, or it can't be tried again now",
	"raise": "this month's limit isn't used up, or isn't yours to raise. ur import show says what is left",
	"pull":  "it proposes no pull request now",
}

// The act a command line of urImportControlUsage names, "" for any other.
func urImportControlAction(options docopt.Opts) string {
	for _, action := range []string{"stop", "retry", "raise", "pull"} {
		if urOptionBool(options, action) {
			return action
		}
	}
	return ""
}

// The one import name is, as its owner's device shows it now.
func readUrImport(ctx context.Context, cli *urCli, network string, name string) (*sidecar.ProgramImportProgress, error) {
	rows := []*sidecar.ProgramImportProgress{}
	request := &sidecar.ProgramPackRequest{Network: network, Input: name}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodPackList, request, false, &rows); err != nil {
		return nil, err
	}
	if len(rows) != 1 || rows[0] == nil || rows[0].Reference == nil || rows[0].Reference.Name != name || rows[0].Reference.Fields == nil {
		return nil, sidecar.ErrProgramImportChanged
	}
	return rows[0], nil
}

// The one offer of action, of the pull requests the one on branch where it is named.
func urImportOffer(item *sidecar.ProgramImportProgress, action string, branch string) (*sidecar.ProgramImportAction, error) {
	offers := []sidecar.ProgramImportAction{}
	if item.Live != nil {
		offers = slices.DeleteFunc(slices.Clone(item.Live.Actions), func(offer sidecar.ProgramImportAction) bool {
			return offer.Action != action || branch != "" && offer.Branch != branch
		})
	}
	switch {
	case len(offers) == 0:
		return nil, fmt.Errorf("nothing changed: %s", urImportControlAbsentWords[action])
	case 1 < len(offers):
		branches := []string{}
		for _, offer := range offers {
			branches = append(branches, offer.Branch)
		}
		return nil, errors.New("it proposes more than one: name one with --branch: " + sidecar.HarnessSanitizeLine(strings.Join(branches, ", ")))
	}
	offer := &offers[0]
	if offer.Review == (sidecar.ProgramSha256{}) || action == "pull" && (offer.Pull == nil || offer.Branch == "" || offer.Pull.Branch != offer.Branch) {
		return nil, sidecar.ErrProgramImportChanged
	}
	return offer, nil
}

// All that a pull request sends out, each value on lines that no terminal acts on.
func urImportPullText(offer *sidecar.ProgramImportAction) string {
	var text strings.Builder
	line := func(format string, values ...any) {
		text.WriteString(sidecar.HarnessSanitizeLine(fmt.Sprintf(format, values...)))
		text.WriteByte('\n')
	}
	pull := offer.Pull
	line("%s: %s into %s", pull.Repository, pull.Branch, pull.Target)
	if pull.Pull != "" {
		line("Changes the pull request %s", pull.Pull)
	}
	line("Title: %s", pull.Title)
	for _, each := range strings.Split(sidecar.HarnessSanitize(pull.Body), "\n") {
		line("    %s", each)
	}
	for i, commit := range pull.Commits {
		message := ""
		if i < len(pull.CommitMessages) {
			message, _, _ = strings.Cut(pull.CommitMessages[i], "\n")
		}
		line("Commit %s  %s", commit, message)
	}
	for _, file := range pull.Files {
		line("File %s", file)
	}
	return text.String()
}

// What ur import show adds to an import's reference: how it runs now, and what can be done with it.
func urImportLiveText(item *sidecar.ProgramImportProgress) string {
	live := item.Live
	if live == nil {
		return ""
	}
	var text strings.Builder
	line := func(format string, values ...any) {
		text.WriteString(sidecar.HarnessSanitizeLine(fmt.Sprintf(format, values...)))
		text.WriteByte('\n')
	}
	if live.Budget != nil {
		line("Spent %s of %s in %s", urProgramBudgetUsd(live.Budget.SpentNanoUsd), urProgramBudgetUsd(live.Budget.LimitNanoUsd), live.Budget.Period)
	}
	if live.SetupStep != "" {
		line("Setup stopped at %s: %s", live.SetupStep, live.Log)
	}
	names := []string{}
	for name := range live.Commands {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		line("Command %s  %s", name, live.Commands[name])
	}
	for _, offer := range live.Actions {
		switch offer.Action {
		case "stop", "retry":
			line("ur import %s %s", offer.Action, item.Reference.Name)
		case "raise":
			line("This month's limit is used up: ur import raise %s <usd>", item.Reference.Name)
		case "pull":
			line("Proposes a pull request from %s: ur import pull %s", offer.Branch, item.Reference.Name)
		}
	}
	return text.String()
}

func runUrImportControl(ctx context.Context, cli *urCli, options docopt.Opts, action string) error {
	network, name := urOptionString(options, "--network"), urOptionString(options, "<import>")
	request := &sidecar.ProgramPackControl{Network: network, Input: name, Action: action}
	if action == "raise" {
		nano, err := parseUrComputeUsd(urOptionString(options, "<usd>"))
		if err != nil {
			return err
		}
		if nano <= 0 {
			return errors.New("the limit is an amount above 0")
		}
		request.AmountNanoUsd = uint64(nano)
	}
	item, err := readUrImport(ctx, cli, network, name)
	if err != nil {
		return err
	}
	offer, err := urImportOffer(item, action, urOptionString(options, "--branch"))
	if err != nil {
		return err
	}
	request.Review = offer.Review
	display, question := "", ""
	switch action {
	case "stop":
		question = fmt.Sprintf("Stop %s? What it does now ends, and it costs nothing while it is stopped.", name)
	case "retry":
		display = sidecar.HarnessSanitizeLine(item.Live.Log) + "\n"
		question = fmt.Sprintf("Set up %s again?", name)
	case "raise":
		if item.Live.Budget == nil || request.AmountNanoUsd <= item.Live.Budget.LimitNanoUsd {
			return errors.New("enter more than the limit now, which ur import show says")
		}
		question = fmt.Sprintf("Raise this month's limit for %s from %s to %s?", name,
			urProgramBudgetUsd(item.Live.Budget.LimitNanoUsd), urProgramBudgetUsd(request.AmountNanoUsd))
	case "pull":
		display = urImportPullText(offer)
		question = fmt.Sprintf("Open this pull request at %s?", offer.Pull.Repository)
		if offer.Pull.Pull != "" {
			question = fmt.Sprintf("Send this to its pull request at %s?", offer.Pull.Repository)
		}
	}
	yes, err := urImportConfirm(cli, display, question)
	if err != nil {
		return err
	}
	if !yes {
		cli.printf("nothing changed\n")
		return nil
	}
	after := &sidecar.ProgramImportProgress{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodPackControl, request, true, after); err != nil {
		return err
	}
	if urOptionBool(options, "--json") {
		return printUrProgramJson(cli, after)
	}
	switch {
	case action == "raise" && after.Live != nil && after.Live.RaiseOutcome == "approval_pending":
		cli.printf("nothing is raised yet: approve it, which ur approve lists, then run this command again\n")
	case action == "raise":
		cli.printf("up to %s this month\n", urProgramBudgetUsd(request.AmountNanoUsd))
	case action == "pull":
		cli.printf("sent\n")
	default:
		cli.printf("%s\n", sidecar.HarnessSanitizeLine(after.Phase))
	}
	return nil
}
