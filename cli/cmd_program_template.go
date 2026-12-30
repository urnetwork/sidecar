// Release templates at the terminal. The gallery needs no daemon. A preview cannot
// authorize writes. An install binds the preview the person saw to a single tty answer.

package cli

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/docopt/docopt-go"
	"github.com/urnetwork/sidecar"
)

// Registers the gallery, the install and the update's proposal beside other program acts.
func init() {
	registerUrProgramSubcommand(&urProgramSubcommand{words: []string{"templates"}, usage: "  ur program templates [--json]", run: runUrProgramTemplates})
	registerUrProgramSubcommand(&urProgramSubcommand{words: []string{"new"}, usage: "  ur program new --template=<name> --repo=<repo> [--drafts=<model> [--teach=<library> | --practice=<skill>]] [--trigger=<trigger>] [--zone=<zone>] [--code-owner=<name>] [--again] [--dry-run] [--json] [--network=<net>]", run: runUrProgramTemplateInstall})
	registerUrProgramSubcommand(&urProgramSubcommand{words: []string{"update"}, usage: "  ur program update <template> [--repo=<repo>] [--trigger=<trigger>] [--zone=<zone>] [--code-owner=<name>] [--again] [--dry-run] [--json] [--network=<net>]", run: runUrProgramTemplateInstall})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, func(target urDaemonTarget) []*sidecar.DaemonMethod {
		if network, ok := target.(*urDaemonNetwork); ok {
			return sidecar.ProgramTemplateDaemonMethods(network.daemon)
		}
		return nil
	})
}

// Prints only the templates the embedded manifest verifies.
func runUrProgramTemplates(ctx context.Context, cli *urCli, options docopt.Opts) error {
	rows := sidecar.ProgramTemplates()
	if urOptionBool(options, "--json") {
		return printUrProgramJson(cli, rows)
	}
	for _, row := range rows {
		cli.printf("%s %s  %s  %s\n  %s\n  %s\n  %s\n", row.Id, row.Version, row.Name, row.Trigger, row.Summary, strings.Join(row.Languages, ", "), strings.Join(row.Installs, ", "))
		for _, tests := range row.Tests {
			cli.printf("  %s\n", sidecar.HarnessSanitizeLine(tests.Summary))
		}
	}
	return nil
}

// Every line is data, including the member's existing configuration.
func urProgramTemplateText(preview *sidecar.ProgramTemplatePreview) string {
	var text strings.Builder
	fmt.Fprintf(&text, "%s %s  %s\n%s at %s\n%s\n", preview.Name, preview.Version, preview.Sha256, preview.Repository, preview.Base, preview.Instructions)
	if preview.Previous != "" {
		fmt.Fprintf(&text, "Update from %s. Changes to checks wait for separate pull request approval.\n", preview.Previous)
	}
	if len(preview.MissingPins) > 0 {
		fmt.Fprintf(&text, "Install needs verified release checksums for %s.\n", strings.Join(preview.MissingPins, ", "))
	}
	for _, language := range preview.Unsupported {
		fmt.Fprintf(&text, "%s: not supported\n", language)
	}
	for _, check := range preview.Checks {
		fmt.Fprintf(&text, "%s  %s %s  %s\n", check.Language, check.Tool, check.Version, check.Licence)
	}
	show := func(file sidecar.ProgramTemplateChange) {
		fmt.Fprintf(&text, "%s  %s\n", file.Action, file.Path)
		if file.Action == "adopt" {
			return
		}
		for _, line := range file.DiffLines() {
			fmt.Fprintln(&text, line)
		}
	}
	for _, file := range preview.Changes {
		show(file)
	}
	for _, file := range preview.Files {
		show(file)
	}
	for _, name := range slices.Sorted(maps.Keys(preview.Lockfiles)) {
		fmt.Fprintf(&text, "Only new packages may be added to %s.\n", name)
	}
	fmt.Fprintf(&text, "Baselines recorded on the first run in %s\n", preview.Baseline)
	if preview.RunnerId == (sidecar.Id{}) {
		fmt.Fprintf(&text, "Runs in your agents' enclave, and you don't have one yet. Create remote harness, %s an hour.\n", urProgramUsd(int64(preview.CreatePriceNanoUsd)))
	} else {
		fmt.Fprintf(&text, "Runs in %s\n", preview.Runner)
	}
	fmt.Fprintf(&text, "%s (%s), %s for %s, %s a run and %s a month\n", preview.Trigger, preview.Zone, preview.Model, preview.Task, urProgramUsd(int64(preview.RunNanoUsd)), urProgramUsd(int64(preview.MonthNanoUsd)))
	if preview.Tests != nil {
		fmt.Fprintln(&text, preview.Tests.Summary)
	}
	if preview.Line != nil {
		fmt.Fprintf(&text, "Adds to %s: %s\n%s\n", preview.Line.Path, preview.Line.Text, preview.Line.Summary)
	}
	for _, line := range preview.ReviewLines() {
		fmt.Fprintln(&text, line)
	}
	if preview.Hosted {
		fmt.Fprintf(&text, "Only its own pull requests under %s, never the default branch.\n", preview.Prefix)
	} else {
		text.WriteString("Branches stay in EVS. No pull requests.\n")
	}
	if preview.CodeOwner != "" {
		fmt.Fprintf(&text, "Code owner of the CI, check and test settings: %s\n", preview.CodeOwner)
	} else if preview.Template == "ci-gate" && preview.Hosted {
		text.WriteString("No code owner for the CI, check and test settings. --code-owner=<name> names one.\n")
	}
	if !preview.Actions {
		text.WriteString("No CI. Checks run in the enclave only.\n")
	}
	if preview.Proposal {
		text.WriteString("Proposal only. Your changes are preserved.\n")
	}
	var safe strings.Builder
	for line := range strings.Lines(text.String()) {
		safe.WriteString(sidecar.HarnessSanitizeLine(strings.TrimSuffix(line, "\n")) + "\n")
	}
	return safe.String()
}

// Dry runs and refused previews never open a tty. A harness ancestor cannot bypass the daemon's refusal.
func runUrProgramTemplateInstall(ctx context.Context, cli *urCli, options docopt.Opts) error {
	request := &sidecar.ProgramTemplateRequest{Template: urOptionString(options, "--template"), Repository: urOptionString(options, "--repo"), Trigger: urOptionString(options, "--trigger"), Zone: urOptionString(options, "--zone"), CodeOwner: urOptionString(options, "--code-owner"), Network: urOptionString(options, "--network"), Update: urOptionBool(options, "update"), Again: urOptionBool(options, "--again"),
		DraftModel: urOptionString(options, "--drafts"), Library: urOptionString(options, "--teach"), Practice: urOptionString(options, "--practice")}
	if request.Update {
		request.Template = urOptionString(options, "<template>")
	}
	preview := &sidecar.ProgramTemplatePreview{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodProgramTemplatePreview, request, false, preview); err != nil {
		return err
	}
	asJson := urOptionBool(options, "--json")
	if urOptionBool(options, "--dry-run") || !preview.CanInstall {
		if asJson {
			return printUrProgramJson(cli, preview)
		}
		cli.printf("%s", urProgramTemplateText(preview))
		return nil
	}
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	_, err = fmt.Fprint(tty, urProgramTemplateText(preview))
	tty.Close()
	if err != nil {
		return err
	}
	confirmed, err := confirmOnTty(cli, "File this template, its schedule and first run for approval?")
	if err != nil || !confirmed {
		return err
	}
	request.PreviewSha256 = preview.PreviewSha256
	result := &sidecar.ProgramTemplateResult{}
	// once approved, it answers after the first run, whose checks have times of their own
	if err := cli.awaitDaemon(ctx, sidecar.DaemonMethodProgramTemplateInstall, request, true, result); err != nil {
		return err
	}
	if asJson {
		return printUrProgramJson(cli, result)
	}
	cli.printf("%s", urProgramTemplateEnd(result))
	return nil
}

// What an install came to, whose last line is the first run's own where its record has one (DESIGN-COMPUTE §41.29).
func urProgramTemplateEnd(result *sidecar.ProgramTemplateResult) string {
	var text strings.Builder
	words := ""
	if result.Words != "" {
		words = sidecar.HarnessSanitizeLine(result.Words) + "\n"
	}
	switch {
	case result.Pending != "":
		return "Waiting for approval " + sidecar.HarnessSanitizeLine(result.Pending) + "\n"
	case result.Running:
		return fmt.Sprintf("Approved. The first run is on its way: ur program show %s\n", result.Program)
	case result.Parked && result.Pull == "":
		return cmp.Or(words, "First run waiting for review. Nothing pushed.\n")
	}
	fmt.Fprintf(&text, "Program %s, branch %s\n", result.Program, sidecar.HarnessSanitizeLine(result.Branch))
	if result.Pull != "" {
		fmt.Fprintf(&text, "Pull request #%s\n", sidecar.HarnessSanitizeLine(result.Pull))
	}
	text.WriteString(words)
	return text.String()
}
