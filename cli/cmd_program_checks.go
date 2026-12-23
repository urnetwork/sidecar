// A template program's checks at the terminal (§41.13; T52): each check's state, what it fixed and left, its action
// rate and its not-useful share, and for the CI gate the fast loop against its budget. A mark on a finding and a paused
// check's resume are the person's own acts, each asked on /dev/tty for the entry just read.

package main

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

func init() {
	registerUrProgramSubcommand(&urProgramSubcommand{
		words: []string{"checks"},
		usage: "  ur program checks <program> [--not-useful=<finding> | --resume=<check>] [--json] [--network=<net>]",
		run:   runUrProgramChecks,
	})
}

// The program as given: its id, or its template's where the person has one program made from that template.
func urProgramTemplateProgram(ctx context.Context, cli *urCli, options docopt.Opts, network string) (sidecar.Id, error) {
	named := urOptionString(options, "<program>")
	title := ""
	for _, row := range sidecar.ProgramTemplates() {
		if row.Id == named {
			title = row.Name
		}
	}
	if title == "" {
		return urProgramId(options)
	}
	view := &sidecar.ProgramListView{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodProgramList, &sidecar.DaemonProgramListParams{Network: network}, false, view); err != nil {
		return sidecar.Id{}, err
	}
	var id sidecar.Id
	for _, row := range slices.Concat(view.All, view.Running, view.Scheduled, view.Favorites, view.Recent) {
		if row.Kind != sidecar.ProgramKindTemplate || row.Name != title || row.Id == id {
			continue
		}
		if id != (sidecar.Id{}) {
			return sidecar.Id{}, fmt.Errorf("%w: more than one program was made from %s, so give one's id, as ur program ls shows it", sidecar.ErrProgramInvalid, named)
		}
		id = row.Id
	}
	if id == (sidecar.Id{}) {
		return sidecar.Id{}, fmt.Errorf("%w: no program was made from %s", sidecar.ErrProgramNotFound, named)
	}
	return id, nil
}

// One line for each check, then its findings, then the fast loop and the program's pull requests. Every word a tool or
// the repository wrote is data.
func urProgramChecksText(view *sidecar.ProgramTemplateChecksView) string {
	lines := urProgramResultLines(view.Last)
	for _, row := range view.Rows {
		state, rates := row.State, fmt.Sprintf("  acted on %d of %d, not useful %d", row.Health.ActedOn, row.Health.Reported, row.Health.NotUseful)
		if row.Health.Paused {
			// a paused check says why it stopped
			state = fmt.Sprintf("Paused: %d of %d not useful", row.Health.NotUseful, row.Health.Reported)
			rates = fmt.Sprintf("  acted on %d of %d", row.Health.ActedOn, row.Health.Reported)
		}
		line := fmt.Sprintf("%s  %s  %d fixed, %d left", row.Health.Rule, state, row.Fixed, row.Left)
		if row.Health.Measured {
			line += rates
		}
		if row.Waits != "" {
			line += "  waits for " + row.Waits
		}
		if row.Fixed != 0 && row.NanoUsdPerFix != 0 {
			line += fmt.Sprintf("  %s a fix", urProgramUsd(int64(row.NanoUsdPerFix)))
		}
		lines = append(lines, line)
		for _, finding := range row.Findings {
			line := fmt.Sprintf("  %s  %s  %s  %s", finding.Id, finding.Rule, finding.Place, finding.Message)
			if finding.NotUseful {
				line += "  not useful"
			}
			lines = append(lines, line)
		}
	}
	if fast := view.Fast; fast != nil {
		state := "over"
		if fast.WithinBudget {
			state = "within"
		}
		lines = append(lines, fmt.Sprintf("Fast loop  p90 %s, %s its budget of %s", urProgramMillis(fast.P90Millis), state, urProgramMillis(fast.BudgetMillis)))
		for _, test := range fast.Slowest {
			lines = append(lines, fmt.Sprintf("  %s  %s", urProgramMillis(test.Millis), test.Test))
		}
	}
	for _, pull := range []struct {
		label  string
		status *sidecar.ProgramTemplatePullStatus
	}{{label: "Open pull request", status: view.Open}, {label: "Changes checks", status: view.Changes}} {
		if pull.status != nil {
			lines = append(lines, fmt.Sprintf("%s  %s  CI %s", pull.label, pull.status.Pull, pull.status.Ci))
		}
	}
	for i, line := range lines {
		lines[i] = sidecar.HarnessSanitizeLine(line) + "\n"
	}
	return strings.Join(lines, "")
}

// What a template's last run came to (§41.8): its words, then every refusal, failed attempt and note, and the mutation
// score with what the run took. None for a program with no such run.
func urProgramResultLines(result *sidecar.ProgramTemplateRunResult) []string {
	if result == nil {
		return nil
	}
	lines := []string{"Last run: " + result.Words}
	for _, refusal := range result.Refusals {
		lines = append(lines, "  "+refusal)
	}
	for i, failure := range result.Failures {
		lines = append(lines, fmt.Sprintf("  Failed attempt %d: %s", i+1, failure))
	}
	for _, note := range result.Notes {
		line := "  " + note.Text
		if note.Reason != "" {
			// the agent's words, which nothing acts on
			line += " The agent says: " + note.Reason
		}
		lines = append(lines, line)
	}
	if score := result.Score; score != nil && score.Covered != 0 {
		lines = append(lines, fmt.Sprintf("  Mutation score %d%%: %d of %d covered mutants caught", score.Percent(), score.Killed, score.Covered))
	}
	return append(lines, fmt.Sprintf("  %d attempts, %s, %s", result.Attempts, urProgramMillis(result.Millis), urProgramUsd(int64(result.NanoUsd))))
}

func urProgramMillis(millis int64) string {
	return (time.Duration(millis) * time.Millisecond).String()
}

// The check a person names: its rule whole, or its tool alone where one check runs it.
func urProgramCheckRow(view *sidecar.ProgramTemplateChecksView, name string) (*sidecar.ProgramTemplateCheckView, error) {
	var found *sidecar.ProgramTemplateCheckView
	for i := range view.Rows {
		row := &view.Rows[i]
		if row.Health.Rule == name {
			return row, nil
		}
		if strings.EqualFold(row.Tool, name) {
			if found != nil {
				return nil, fmt.Errorf("%w: more than one check runs %s, so give one's whole name", sidecar.ErrProgramInvalid, name)
			}
			found = row
		}
	}
	if found == nil {
		return nil, fmt.Errorf("%w: the program has no check %s", sidecar.ErrProgramNotFound, name)
	}
	return found, nil
}

// Reads the checks, and with a mark or a resume asks for that one act on the entry read.
func runUrProgramChecks(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network := urOptionString(options, "--network")
	id, err := urProgramTemplateProgram(ctx, cli, options, network)
	if err != nil {
		return err
	}
	view := &sidecar.ProgramTemplateChecksView{}
	params := &sidecar.ProgramTemplateReviewParams{Network: network, ProgramId: &id}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodProgramTemplateChecks, params, false, view); err != nil {
		return err
	}
	if view.ProgramId != id || view.EntryId == (sidecar.Id{}) {
		return sidecar.ErrProgramVersionConflict
	}
	mark, resume := urOptionString(options, "--not-useful"), urOptionString(options, "--resume")
	asJson := urOptionBool(options, "--json")
	if mark == "" && resume == "" {
		if asJson {
			return printUrProgramJson(cli, view)
		}
		cli.printf("%s", urProgramChecksText(view))
		return nil
	}
	change := &sidecar.ProgramTemplateCheckRequest{ProgramId: id, EntryId: view.EntryId}
	method, question := sidecar.DaemonMethodProgramTemplateResume, ""
	if mark != "" {
		finding, err := sidecar.ParseId(mark)
		if err != nil || finding == (sidecar.Id{}) {
			return fmt.Errorf("%w: give a finding's id, as ur program checks shows it", sidecar.ErrProgramInvalid)
		}
		for _, row := range view.Rows {
			for _, shown := range row.Findings {
				if shown.Id == finding && shown.CanMark {
					change.Rule = row.Health.Rule
					question = fmt.Sprintf("Mark this finding of %s not useful?\n%s  %s  %s\n", row.Health.Rule, shown.Rule, shown.Place, shown.Message)
				}
			}
		}
		if change.Rule == "" {
			return fmt.Errorf("%w: no such finding can be marked here", sidecar.ErrProgramNotFound)
		}
		method, change.FindingId = sidecar.DaemonMethodProgramTemplateFinding, &finding
	} else {
		row, err := urProgramCheckRow(view, resume)
		if err != nil {
			return err
		}
		if !row.CanResume {
			return fmt.Errorf("%w: %s is not paused here", sidecar.ErrProgramInvalid, row.Health.Rule)
		}
		change.Rule = row.Health.Rule
		question = fmt.Sprintf("Start %s again? Its marks stay.", row.Health.Rule)
	}
	shown := strings.Split(strings.TrimSuffix(question, "\n"), "\n")
	for i, line := range shown {
		shown[i] = sidecar.HarnessSanitizeLine(line)
	}
	confirmed, err := confirmOnTty(cli, strings.Join(shown, "\n"))
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("No change.\n")
		return nil
	}
	if err := cli.callDaemon(ctx, method, &sidecar.ProgramTemplateReviewParams{Network: network, Change: change}, true, nil); err != nil {
		return err
	}
	if asJson {
		return printUrProgramJson(cli, change)
	}
	if mark != "" {
		cli.printf("Marked not useful.\n")
	} else {
		cli.printf("%s runs again.\n", sidecar.HarnessSanitizeLine(change.Rule))
	}
	return nil
}
