// One selection, one preview and one approval. Each install remains independently recoverable.
package cli

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/docopt/docopt-go"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
)

// docopt represents a repeated argument as a slice. Direct command callers may have a single name.
func urInstallNames(options docopt.Opts) []string {
	if names, ok := options["<harness>"].([]string); ok {
		return names
	}
	if name, _ := options.String("<harness>"); name != "" {
		return []string{name}
	}
	return nil
}

// Share the daemon's process attribution and the updater's fail-closed offline fallback.
func urInstallCheckCaller(ctx context.Context, cli *urCli, yes, dryRun bool) error {
	if !yes || dryRun {
		return nil
	}
	if under, err := urInstallUnderHarness(ctx, cli); err != nil || under {
		return errors.New("--yes is yours alone: run it yourself at a terminal")
	}
	return nil
}

// Whether an agent's program runs this ur.
func urInstallUnderHarness(ctx context.Context, cli *urCli) (bool, error) {
	updater := cli.updater()
	settings := *updater.settings
	settings.HarnessProcessNames = append(slices.Clone(settings.HarnessProcessNames), "copilot")
	return updater.host.underHarness(ctx, cli, &settings)
}

// The caller must already have checked the ancestry of a noninteractive approval.
func urInstallConfirm(cli *urCli, yes bool, question string) (bool, error) {
	if yes {
		return true, nil
	}
	ok, err := confirmOnTty(cli, question)
	if errors.Is(err, errUrNoTty) {
		return false, fmt.Errorf("%w. Use --yes to approve without a terminal", err)
	}
	return ok, err
}

// A named command still reports an unsupported option. In a set, skip just the incompatible rows.
func urInstallSkip(options docopt.Opts, harness string) string {
	if urOptionBool(options, "--gateway") {
		if harness == "grok" {
			return "grok: no --gateway, since Grok can't use the local gateway\n"
		}
		if err := mcp.CheckHarnessGatewayInstall(harness, urOptionBool(options, "--default")); err != nil {
			return fmt.Sprintf("%s: %s\n", harness, err)
		}
	}
	if urOptionBool(options, "--project") && !slices.Contains([]string{"claude", "codex", "grok"}, harness) {
		return harness + ": no --project files in this release\n"
	}
	if urOptionString(options, "--cloud-key-file") != "" && harness == "grok" {
		return harness + ": no --cloud-key-file (no session start hook)\n"
	}
	return ""
}

// Use the same candidate list for scripts and people. The weak rows never enter an automatic selection.
func urInstallSelect(ctx context.Context, cli *urCli, options docopt.Opts, names []string, home, state string, skills *urInstallSkills, helper *urInstallTunHelper) ([]string, error) {
	if len(names) > 0 {
		var picked []string
		for _, row := range urHarnessLocations() {
			if !slices.Contains(names, row.binary) {
				continue
			}
			if reason := urInstallSkip(options, row.binary); reason != "" {
				cli.printf("%s", reason)
				continue
			}
			picked = append(picked, row.binary)
		}
		return picked, nil
	}
	rows, notes := cli.findHarnesses(home)
	if len(rows) == 0 && len(skills.available) == 0 && helper.place == nil {
		cli.printf("No harness this release sets up was found.\n%s", notes)
		return nil, nil
	}
	seals, _, err := mcp.ReadHarnessSeals(state, cli.ingest.HarnessConfigByteCount)
	if err != nil {
		return nil, err
	}
	project := ""
	if urOptionBool(options, "--project") {
		project, err = cli.cwd()
		if err != nil {
			return nil, err
		}
		project, err = filepath.Abs(project)
		if err != nil {
			return nil, err
		}
	}
	hashes := mcp.NewHarnessConfigHashes(&mcp.HarnessConfigHashesArgs{StateDirectory: state, Ingest: cli.ingest, Executable: urHarnessExecutable})
	list := urInstallChecklist{notes: notes}
	for _, row := range rows {
		if reason := urInstallSkip(options, row.binary); reason != "" {
			list.notes += reason
			continue
		}
		status := "not set up"
		for _, seal := range seals {
			if seal.Harness != row.binary || seal.ProjectDirectory != project {
				continue
			}
			status = "set up: checking it writes ur's entries again"
			changed, err := hashes.Check(ctx, row.binary, project)
			if err != nil || changed || project == "" && seal.Locations != cli.installLocations(row.binary, home) {
				status = "changed since ur set it up: checking it restores ur's entries"
			}
			break
		}
		row.label += " · " + status
		list.rows = append(list.rows, row)
	}
	harnesses := len(list.rows)
	if err := skills.addRows(ctx, cli, &list); err != nil {
		return nil, err
	}
	helper.addRow(cli, home, &list)
	if len(list.rows) == 0 {
		cli.printf("%s", list.notes)
		return nil, nil
	}
	list.title = "ur install found " + urHarnessCountText(harnesses) + " on this computer. Pick the ones to set up:"
	if harnesses == 0 && len(skills.choices) == 0 {
		list.title = "No harness this release sets up was found. Pick what to set up:"
	}
	picked, err := list.pick(ctx, cli, "install", urOptionBool(options, "--all") || urOptionBool(options, "--dry-run"))
	if err == nil {
		picked = helper.selections(skills.selections(picked))
	}
	if err == nil && len(picked) == 0 && len(skills.selected) == 0 && !helper.picked {
		cli.printf("Nothing set up; nothing written.\n")
	}
	return picked, err
}

// The settings alone cannot activate a harness that waits for the person's trust.
func urInstallTrust(cli *urCli, harness string, project bool) {
	switch harness {
	case "codex":
		cli.printf("codex: open codex and trust ur's hooks in /hooks; until then nothing is recorded\n")
	case "claude":
		if project {
			cli.printf("claude: approve ur's server in .mcp.json\n")
		}
	case "grok", "gemini":
		if project {
			cli.printf("%s: trust this project's hooks\n", harness)
		}
	}
	cli.printf("start a new %s session to use ur\n", harness)
}

// An interrupt's result: the harnesses set up before it, by name, out of the count picked (DESIGN-COMPUTE §38.11's stop).
func urInstallInterrupted(done []string, count int) error {
	if len(done) == 0 {
		return fmt.Errorf("interrupted: 0 of %d set up", count)
	}
	return fmt.Errorf("interrupted: %d of %d set up: %s", len(done), count, strings.Join(done, ", "))
}

// Keep later plans live when a peer fails. Declines and errors release every uncommitted grant.
func urInstallBatch(ctx context.Context, cli *urCli, options docopt.Opts, prepare urGatewayInstaller, names []string, home, state, urPath string, required bool, note string, readRule sidecar.ComputeModelRule, skills *urInstallSkills, helper *urInstallTunHelper) error {
	dryRun := urOptionBool(options, "--dry-run")
	yes := urOptionBool(options, "--yes")
	if len(skills.selected) > 0 && (yes || dryRun || urOptionBool(options, "--all")) {
		return errUrNoTty
	}
	var plans []*urPlannedInstall
	defer func() {
		for _, item := range plans {
			item.plan.Close()
			item.gateway.undo(context.WithoutCancel(ctx), cli)
		}
	}()
	if urOptionBool(options, "--gateway") {
		if dryRun {
			prepare = urPreviewHarnessGateway
		} else {
			batch := *cli
			batch.installDisclosures = new([]string)
			cli = &batch
		}
	}
	var failures []error
	fail := func(name string, err error) {
		message := sidecar.HarnessSanitizeLine(strings.ReplaceAll(err.Error(), home, "~"))
		failures = append(failures, fmt.Errorf("%s failed: %s. Fix it, then ur install %s, or run ur doctor.", name, message, name))
	}
	changed := 0
	for _, name := range names {
		if ctx.Err() != nil {
			return &urExitError{code: 130, err: ctx.Err()}
		}
		item, err := urPlanInstall(ctx, cli, options, prepare, name, home, state, urPath, required)
		if err != nil {
			cli.printf("%s: %s; left out\n", name, sidecar.HarnessSanitizeLine(strings.ReplaceAll(err.Error(), home, "~")))
			fail(name, err)
			continue
		}
		if item.changed {
			changed++
		}
		plans = append(plans, item)
	}
	if cli.installDisclosures != nil && len(plans) > 0 {
		for _, line := range urGatewayAskDisclosures(ctx, cli, urOptionString(options, "--network"), *cli.installDisclosures) {
			cli.printf("%s\n", line)
		}
	}
	if err := skills.review(ctx, cli); err != nil {
		return err
	}
	cli.printf("%s", note)
	for _, item := range plans {
		plan := item.plan
		name := plan.Seal.Harness
		if !item.changed {
			cli.printf("%s: ur's entries were already there, nothing changed\n", name)
			continue
		}
		label, _ := mcp.HarnessOwnModels(name)
		cli.printf("\n%s (%s) · %d files\n%s", label, name, len(plan.Files), mcp.HarnessInstallNote(name))
		for _, path := range plan.KeptSkills {
			cli.printf("leaving an edited or shared skill in place at %s\n", path)
		}
		cli.printf("%s", plan.Preview(urOptionBool(options, "--diff")))
		urInstallReaders(cli, plan.WhoReads, name, readRule)
	}
	if changed > 0 {
		// The one switch covers every selected harness, even on a dry run.
		cli.printf("%s\n%s\n", urInstallHarnessMailSwitchLine, urInstallRecordVaultLine)
	}
	if dryRun {
		return errors.Join(failures...)
	}
	if err := skills.preview(cli); err != nil {
		return err
	}
	helper.preview(ctx, cli)
	if changed > 0 || len(skills.reviews) > 0 || helper.picked {
		question := fmt.Sprintf("Write these changes to %d harnesses' files and seal them?", changed)
		if changed == 1 {
			question = "Write these changes to 1 harness's files and seal them?"
		}
		if len(skills.reviews) > 0 {
			question = skills.question(changed)
		} else if changed == 0 {
			question = ""
		}
		question = helper.question(question)
		ok, err := urInstallConfirm(cli, yes, question)
		if err != nil {
			return err
		}
		if !ok {
			cli.printf("Nothing set up; nothing written.\n")
			return errors.Join(failures...)
		}
	}
	if changed > 0 {
		urInstallRecordVault(ctx, cli, urOptionString(options, "--network"))
	}
	var done []string
	for i, item := range plans {
		plan := item.plan
		name := plan.Seal.Harness
		if ctx.Err() != nil {
			return &urExitError{code: 130, err: urInstallInterrupted(done, len(names))}
		}
		if item.changed {
			if err := plan.Write(); err != nil {
				fail(name, err)
				continue
			}
			for _, next := range plans[i+1:] {
				next.plan.ShareSkills(plan)
			}
			cli.printf("%s set up, sealed %s\n", name, plan.Seal.ConfigSha256)
			urInstallReplanned(cli, plan, home)
			urInstallTrust(cli, name, plan.Seal.ProjectDirectory != "")
		}
		cli.printf("%s", item.exporterNote)
		urInstallHarnessGatewayDone(ctx, cli, name, item.gateway, plan)
		item.gateway = nil
		urInstallHarnessReload(ctx, cli, plan.Telemetry())
		done = append(done, name)
	}
	if err := skills.request(ctx, cli); err != nil {
		failures = append(failures, err)
	}
	helper.install(ctx, cli)
	if len(failures) > 0 && len(names) > 0 {
		cli.printf("%d of %d set up.\n", len(done), len(names))
	}
	return errors.Join(failures...)
}
