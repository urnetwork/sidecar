// ur program import and ur program trust (DESIGN-COMPUTE §29.9, §15.1; PROG-M13-10): the person's acts, through the
// daemon's program.import.review, program.import, program.trust.review and program.trust (program_import_daemon.go),
// which this file registers on ur daemon.
//
//	import  program.import.review on <file> made absolute against ur's working directory, called unconfirmed first
//	        and, where the daemon finds a harness process among ur's ancestors, asked on /dev/tty and called again
//	        confirmed, as every ur program act is (cmd_program.go). The sheet is printed on /dev/tty alone, never
//	        stdout, every text sanitized: the program, each agent's role, model and checks, its tools and those
//	        dropped, its budget as capped, the schedule arriving off and the history staying in the file. Each agent
//	        whose model the router refuses takes a model the sheet offers, from --model=<agent>=<model> or asked on the
//	        terminal; then the question, and program.import, confirmed only by a yes typed there. stdout names the
//	        program, untrusted. A single shared import reference instead shows the recipient's fresh
//	        pack review on the terminal and takes only an explicit Get through the personal import flow.
//	trust   program.trust.review, asked as import's review is; every agent's instructions printed on /dev/tty alone,
//	        each line sanitized; then the question, and program.trust for exactly the version read, confirmed only by a
//	        yes typed there

package main

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// Registers ur program import, ur program trust and the daemon's import and trust methods.
func init() {
	registerUrProgramSubcommand(&urProgramSubcommand{
		words: []string{"import"},
		usage: "  ur program import <file> [--model=<choice>...] [--network=<net>]",
		run:   runUrProgramImport,
	})
	registerUrProgramSubcommand(&urProgramSubcommand{
		words: []string{"trust"},
		usage: "  ur program trust <program> [--network=<net>]",
		run:   runUrProgramTrust,
	})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urProgramImportMethods)
}

// Registers the import and trust methods on the daemon that hosts the selected member's Sidecar.
func urProgramImportMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	network, ok := target.(*urDaemonNetwork)
	if !ok {
		return nil
	}
	return sidecar.ProgramImportDaemonMethods(network.daemon)
}

// The models --model names, by agent.
func urProgramModelChoices(options docopt.Opts) (map[string]string, error) {
	models := map[string]string{}
	for _, raw := range urOptionStrings(options, "--model") {
		agent, model, ok := strings.Cut(raw, "=")
		if !ok || strings.TrimSpace(agent) == "" || strings.TrimSpace(model) == "" {
			return nil, fmt.Errorf("%w: --model takes <agent>=<model>", sidecar.ErrProgramImportModelChoice)
		}
		if _, repeated := models[agent]; repeated {
			return nil, fmt.Errorf("%w: agent %s's model is given twice", sidecar.ErrProgramImportModelChoice, sidecar.HarnessSanitizeLine(agent))
		}
		models[agent] = model
	}
	return models, nil
}

// ur program import: the review, the sheet, the model choices and the question on /dev/tty, and the import.
func runUrProgramImport(ctx context.Context, cli *urCli, options docopt.Opts) error {
	file := urOptionString(options, "<file>")
	if file == "" {
		return fmt.Errorf("ur program import needs a file")
	}
	models, err := urProgramModelChoices(options)
	if err != nil {
		return err
	}
	path := file
	if !filepath.IsAbs(path) {
		directory, err := cli.cwd()
		if err != nil {
			return err
		}
		path = filepath.Join(directory, path)
	}
	path = filepath.Clean(path)
	network := urOptionString(options, "--network")
	sheet := &sidecar.ProgramImportReview{}
	reviewed, err := callUrProgramPersonAct(ctx, cli, sidecar.DaemonMethodProgramImportReview,
		&sidecar.DaemonProgramImportReviewParams{Network: network, Path: path},
		"Review "+sidecar.HarnessSanitizeLine(path)+" for import?", sheet)
	if err != nil {
		return err
	}
	if !reviewed {
		cli.printf("Nothing imported.\n")
		return nil
	}
	if sheet.FileKind == sidecar.ProgramKindImport || sheet.ProgramPackReview != nil {
		if len(models) != 0 {
			return sidecar.ErrProgramImportModelChoice
		}
		pack := sheet.ProgramPackReview
		if sheet.FileKind != sidecar.ProgramKindImport || sheet.ReviewId != "" || sheet.Trusted || sheet.Entry != "" ||
			len(sheet.Agents) != 0 || len(sheet.Models) != 0 || sheet.Schedule != nil || sheet.History.InFile ||
			sheet.TemplateOrigin != "" || pack == nil || pack.Reference == nil || pack.Offer == nil {
			return sidecar.ErrProgramImportShared
		}
		ref := pack.Reference
		if ref.Name == "" || ref.Name != sheet.Name || ref.Task != "build" || ref.Enclave != "" || ref.Snapshot != "" ||
			ref.Removed || ref.Fields == nil || ref.Fields.Featured != nil || ref.Fields.UpdateOf != "" {
			return sidecar.ErrProgramImportShared
		}
		return confirmUrImport(ctx, cli, network, pack, false)
	}
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	fmt.Fprint(tty, urProgramImportSheetText(sheet))
	tty.Close()
	for _, agent := range sheet.Agents {
		if !agent.ModelRefused {
			continue
		}
		if _, given := models[agent.Name]; given {
			continue
		}
		model, err := urProgramAskModel(cli, agent.Name, sheet.Models)
		if err != nil {
			return err
		}
		models[agent.Name] = model
	}
	confirmed, err := confirmOnTty(cli, "Import this program? It stays untrusted until you trust it.")
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("Nothing imported.\n")
		return nil
	}
	result := &sidecar.ProgramImportResult{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodProgramImport,
		&sidecar.DaemonProgramImportParams{Network: network, Review: sheet.ReviewId, Models: models}, true, result); err != nil {
		return err
	}
	cli.printf("Imported program %s, %s, untrusted: its runs start tainted until you trust it.\n", result.ProgramId,
		sidecar.HarnessSanitizeLine(result.Name))
	cli.printf("Read its instructions and trust it with ur program trust %s\n", result.ProgramId)
	return nil
}

// A model for agent, whose model the router refuses, asked on /dev/tty from those the sheet offers.
func urProgramAskModel(cli *urCli, agent string, offered []string) (string, error) {
	name := sidecar.HarnessSanitizeLine(agent)
	if len(offered) == 0 {
		return "", fmt.Errorf("%w: agent %s's model is refused here, and no model is offered in its place",
			sidecar.ErrProgramImportModelChoice, name)
	}
	tty, err := cli.openTty()
	if err != nil {
		return "", fmt.Errorf("%w: agent %s's model is refused here: give one with --model=%s=<model>", sidecar.ErrProgramImportModelChoice,
			name, name)
	}
	defer tty.Close()
	fmt.Fprintf(tty, "Agent %s's model is refused here. Pick one of: %s\nModel for %s: ", name,
		sidecar.HarnessSanitizeLine(strings.Join(offered, ", ")), name)
	model, err := tty.readLine()
	if err != nil {
		return "", err
	}
	model = strings.TrimSpace(model)
	if !slices.Contains(offered, model) {
		return "", fmt.Errorf("%w: %s is not one of the models offered for agent %s", sidecar.ErrProgramImportModelChoice,
			sidecar.HarnessSanitizeLine(model), name)
	}
	return model, nil
}

// The import sheet as the terminal shows it, each text the program's writer chose sanitized.
func urProgramImportSheetText(sheet *sidecar.ProgramImportReview) string {
	var text strings.Builder
	fmt.Fprintf(&text, "Import of %s (a %s program where it came from)\n", sidecar.HarnessSanitizeLine(sheet.Name),
		sidecar.HarnessSanitizeLine(string(sheet.FileKind)))
	if sheet.TemplateOrigin != "" {
		fmt.Fprintf(&text, "  %s\n", sidecar.HarnessSanitizeLine(sheet.TemplateOrigin))
	}
	if sheet.Description != "" {
		fmt.Fprintf(&text, "  %s\n", sidecar.HarnessSanitizeLine(sheet.Description))
	}
	fmt.Fprintf(&text, "File SHA-256: %s\n", sheet.Sha256)
	fmt.Fprintf(&text, "Agents (%d), the first prompt to %s:\n", len(sheet.Agents), sidecar.HarnessSanitizeLine(sheet.Entry))
	for _, agent := range sheet.Agents {
		fmt.Fprintf(&text, "  %s: %s\n", sidecar.HarnessSanitizeLine(agent.Name), sidecar.HarnessSanitizeLine(agent.Role))
		model := sidecar.HarnessSanitizeLine(agent.Model)
		switch {
		case agent.PlanChoice:
			model += " (choose this personal plan model or another model for this agent)"
		case agent.ModelRefused:
			model += " (refused here: pick another)"
		case agent.Check != "":
			model += " (" + sidecar.HarnessSanitizeLine(agent.Check) + ": " + sidecar.HarnessSanitizeLine(agent.CheckMessage) + ")"
		}
		fmt.Fprintf(&text, "    model  %s\n", model)
		tools := "none"
		if 0 < len(agent.Tools) {
			tools = sidecar.HarnessSanitizeLine(strings.Join(agent.Tools, ", "))
		}
		if agent.ProfileTools {
			tools += " (the " + sidecar.HarnessSanitizeLine(string(agent.Profile)) + " profile's)"
		}
		fmt.Fprintf(&text, "    tools  %s\n", tools)
		if 0 < len(agent.DroppedTools) {
			fmt.Fprintf(&text, "    dropped, beyond the %s profile: %s\n", sidecar.HarnessSanitizeLine(string(agent.Profile)),
				sidecar.HarnessSanitizeLine(strings.Join(agent.DroppedTools, ", ")))
		}
		switch {
		case agent.Budget != nil:
			fmt.Fprintf(&text, "    budget %s a day, %s a month, %s a run", urProgramBudgetUsd(agent.Budget.DayNanoUsd),
				urProgramBudgetUsd(agent.Budget.MonthNanoUsd), urProgramBudgetUsd(agent.Budget.RunNanoUsd))
			if agent.BudgetCapped {
				text.WriteString(", capped by your ceilings")
			}
			text.WriteString("\n")
		case agent.FileBudget != nil:
			text.WriteString("    budget the file's is dropped: your ceilings could not be read, so yours apply\n")
		}
	}
	if sheet.Schedule != nil {
		fmt.Fprintf(&text, "Schedule: %s on %s, arriving off\n", sidecar.HarnessSanitizeLine(sheet.Schedule.Trigger),
			sidecar.HarnessSanitizeLine(sheet.Schedule.Runner))
	}
	if sheet.History.InFile {
		fmt.Fprintf(&text, "History: %d bytes, untrusted, stay in the file and are not imported\n", sheet.History.ByteCount)
	} else {
		text.WriteString("History: none in the file\n")
	}
	text.WriteString("The program arrives untrusted: nothing runs until you start it, and its runs start tainted until you trust it.\n")
	fmt.Fprintf(&text, "This review expires at %s.\n", sheet.Expires.Local().Format("15:04:05"))
	return text.String()
}

// nanoUsd as a sheet shows it, "none" for 0.
func urProgramBudgetUsd(nanoUsd uint64) string {
	if nanoUsd == 0 {
		return "none"
	}
	return fmt.Sprintf("$%.2f", float64(nanoUsd)/1e9)
}

// ur program trust: the program's instructions on /dev/tty, the question there, and the trust.
func runUrProgramTrust(ctx context.Context, cli *urCli, options docopt.Opts) error {
	id, err := urProgramId(options)
	if err != nil {
		return err
	}
	network := urOptionString(options, "--network")
	review := &sidecar.ProgramTrustReview{}
	read, err := callUrProgramPersonAct(ctx, cli, sidecar.DaemonMethodProgramTrustReview,
		&sidecar.DaemonProgramParams{Network: network, Program: id.String()},
		fmt.Sprintf("Show program %s's instructions to trust it?", id), review)
	if err != nil {
		return err
	}
	if !read {
		cli.printf("Nothing changed.\n")
		return nil
	}
	if review.Trusted {
		cli.printf("Program %s is trusted already.\n", id)
		return nil
	}
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	fmt.Fprint(tty, urProgramTrustText(review))
	tty.Close()
	confirmed, err := confirmOnTty(cli, fmt.Sprintf("Trust program %s? Its new runs will start untainted.", id))
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("Nothing changed.\n")
		return nil
	}
	result := &sidecar.ProgramTrustResult{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodProgramTrust,
		&sidecar.DaemonProgramTrustParams{Network: network, Program: id.String(), Version: review.Version.String()}, true, result); err != nil {
		return err
	}
	cli.printf("Program %s is trusted.\n", id)
	return nil
}

// Every agent's instructions as the terminal shows them, each line sanitized.
func urProgramTrustText(review *sidecar.ProgramTrustReview) string {
	var text strings.Builder
	fmt.Fprintf(&text, "Program %s, %s: %s\n", review.ProgramId, sidecar.HarnessSanitizeLine(string(review.Kind)),
		sidecar.HarnessSanitizeLine(review.Name))
	if review.Source != "" {
		fmt.Fprintf(&text, "Source: %s\n", sidecar.HarnessSanitizeLine(review.Source))
	}
	fmt.Fprintf(&text, "Read each agent's instructions before you trust it (%d agents):\n", len(review.Agents))
	for _, agent := range review.Agents {
		fmt.Fprintf(&text, "\n== %s, %s, on %s\n", sidecar.HarnessSanitizeLine(agent.Name), sidecar.HarnessSanitizeLine(agent.Role),
			sidecar.HarnessSanitizeLine(agent.Model))
		if agent.Instructions == "" {
			text.WriteString("   (no instructions)\n")
			continue
		}
		for _, line := range strings.Split(agent.Instructions, "\n") {
			fmt.Fprintf(&text, "   %s\n", sidecar.HarnessSanitizeLine(line))
		}
	}
	text.WriteString("\n")
	return text.String()
}
