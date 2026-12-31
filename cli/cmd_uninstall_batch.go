// Choose whole installs from the instance's seals. Nothing here removes the daemon or its data.
package cli

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/docopt/docopt-go"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
)

// A row identifies a scope, including a project whose working directory was deleted.
type urRemovalRow struct {
	harness, project string
	plan             *mcp.HarnessRemoval
}

// A shell-safe instruction for a project that remains installed, its folder under the home as ~, which a shell
// expands only outside quotes.
func urProjectUninstallCommand(home, path string) string {
	if strings.ContainsAny(path, " \t\n\r$'\"&();|<>`\\*?[]{}!#~") {
		path = "'" + strings.ReplaceAll(path, "'", "'\\''") + "'"
	} else {
		path = urInstallPath(home, path)
	}
	return sidecar.HarnessSanitizeLine("cd " + path + " && ur uninstall --project")
}

// Other projects carry committed files that teammates may use. Only a missing project's
// private metadata can be removed without first entering that project.
func urUninstallSelect(ctx context.Context, cli *urCli, options docopt.Opts, home, state, project string) ([]*urRemovalRow, error) {
	names := urInstallNames(options)
	for _, name := range names {
		if label, _ := mcp.HarnessOwnModels(name); label == "" {
			return nil, fmt.Errorf("%w: %q", mcp.ErrHarnessUnknown, name)
		}
	}
	seals, unread, err := mcp.ReadHarnessSeals(state, cli.ingest.HarnessConfigByteCount)
	if err != nil {
		return nil, err
	}
	if unread > 0 {
		return nil, fmt.Errorf("%d install seals could not be read, run ur doctor", unread)
	}
	var rows []*urRemovalRow
	var list urInstallChecklist
	var dirs []string
	if len(names) == 0 {
		dirs = cli.installProgramDirs(home)
	}
	for _, seal := range seals {
		dir := seal.ProjectDirectory
		missing := false
		if dir != project {
			if dir == "" {
				continue
			}
			_, err := os.Lstat(dir)
			missing = errors.Is(err, os.ErrNotExist)
			if !missing {
				if list.notes == "" {
					list.notes = "In projects, left as they are (committed files your team may share):\n"
				}
				list.notes += fmt.Sprintf("  %s  %s  %s\n", sidecar.HarnessSanitizeLine(urInstallPath(home, dir)), sidecar.HarnessSanitizeLine(seal.Harness), urProjectUninstallCommand(home, dir))
				continue
			}
		}
		if len(names) > 0 {
			continue
		}
		name := seal.Harness
		if label, _ := mcp.HarnessOwnModels(name); label == "" {
			return nil, fmt.Errorf("%w: %q", mcp.ErrHarnessUnknown, name)
		}
		var files []string
		for _, file := range seal.Files {
			if file != nil {
				files = append(files, urInstallPath(home, file.Path))
			}
		}
		label := name + "   " + strings.Join(files, ", ") + " · skills"
		if paths, _ := cli.installPrograms(home, dirs, name); len(paths) == 0 {
			label += " · program gone; its files still hold ur's entries"
		}
		if seal.Gateway != nil {
			label += " · revoke the gateway grant"
			if seal.Gateway.Default {
				label += " · the gateway's default: restored"
			}
		}
		if missing {
			label = name + "   " + dir + " · project gone, drop only its install metadata"
		}
		rows = append(rows, &urRemovalRow{harness: name, project: dir})
		list.rows = append(list.rows, urHarnessChoice{binary: name, label: sidecar.HarnessSanitizeLine(label), checked: true})
	}
	if len(names) > 0 {
		cli.printf("%s", list.notes)
		var seen []string
		for _, name := range names {
			if !slices.Contains(seen, name) {
				rows = append(rows, &urRemovalRow{harness: name, project: project})
				seen = append(seen, name)
			}
		}
		return rows, nil
	}
	if project == "" && !urOptionBool(options, "--all") {
		list.notes += urUninstallTunHelperNote()
	}
	if len(rows) == 0 {
		cli.printf("%snothing to uninstall for this instance\n", list.notes)
		return nil, nil
	}
	list.title = "ur is set up in " + urHarnessCountText(len(rows)) + ". Pick the ones to take it out of:"
	command := "uninstall"
	if project != "" {
		command += " --project"
	}
	_, err = list.pick(ctx, cli, command, urOptionBool(options, "--all") || urOptionBool(options, "--dry-run"))
	if err != nil {
		return nil, err
	}
	var selected []*urRemovalRow
	for i, row := range rows {
		if !list.cancelled && list.rows[i].checked {
			selected = append(selected, row)
		}
	}
	if len(selected) == 0 {
		cli.printf("nothing changed\n")
	}
	return selected, nil
}

// Plan ordinary Codex first so the original ownership transaction can retain skills used
// by peers. The last approved peer will remove each unchanged shared file.
func runUrUninstallWhole(ctx context.Context, cli *urCli, options docopt.Opts) error {
	yes, dry := urOptionBool(options, "--yes"), urOptionBool(options, "--dry-run")
	if err := urInstallCheckCaller(ctx, cli, yes, dry); err != nil {
		return err
	}
	path, err := urHarnessExecutable()
	if err != nil {
		return err
	}
	home, err := urHarnessHome()
	if err != nil {
		return err
	}
	state, err := cli.stateDirectory(cli.instance)
	if err != nil {
		return err
	}
	project := ""
	if urOptionBool(options, "--project") {
		cwd, err := cli.cwd()
		if err != nil {
			return err
		}
		project, err = filepath.Abs(cwd)
		if err != nil {
			return err
		}
	}
	// what a stopped install left goes back first; what stood before it can then be removed as any other install
	unfinished, elsewhere, err := urUnfinishedInstalls(cli, state, home, project, urInstallNames(options))
	if err != nil {
		return err
	}
	cli.printf("%s", elsewhere)
	if ready, err := urPutBackUnfinished(ctx, cli, unfinished, "Put this back?", yes, true, dry); err != nil || !ready {
		return err
	}
	// a record that does not read keeps its own harness as it is, and no other
	unreadable, err := urUnreadableInstalls(cli, state, project, urInstallNames(options))
	if err != nil {
		return err
	}
	putBack := map[string]bool{}
	for _, install := range unfinished {
		putBack[install.Harness] = true
	}
	if 0 < len(putBack) && len(urInstallNames(options)) == 0 {
		// the list below would say that there is nothing to uninstall
		seals, _, err := mcp.ReadHarnessSeals(state, cli.ingest.HarnessConfigByteCount)
		if err != nil {
			return err
		}
		if len(unreadable) == 0 && !slices.ContainsFunc(seals, func(seal *mcp.HarnessSeal) bool { return seal.ProjectDirectory == project }) {
			return urRetireHarnessTelemetry(ctx, cli, state)
		}
	}
	rows, err := urUninstallSelect(ctx, cli, options, home, state, project)
	if err != nil {
		return err
	}
	slices.SortStableFunc(rows, func(left, right *urRemovalRow) int {
		if left.harness == "codex" && right.harness != "codex" {
			return -1
		}
		if left.harness != "codex" && right.harness == "codex" {
			return 1
		}
		return 0
	})
	var plans []*urRemovalRow
	var failures, unowned []error
	for _, harness := range slices.Sorted(maps.Keys(unreadable)) {
		failures = append(failures, fmt.Errorf("%s failed: %w", harness, unreadable[harness]))
	}
	rows = slices.DeleteFunc(rows, func(row *urRemovalRow) bool { return row.project == project && unreadable[row.harness] != nil })
	earlier := map[string][]string{}
	for _, row := range rows {
		if ctx.Err() != nil {
			return &urExitError{code: 130, err: ctx.Err()}
		}
		plan, err := mcp.PlanHarnessRemoval(&mcp.HarnessUninstallArgs{Harness: row.harness, Instance: cli.instance, Home: home, StateDirectory: state, UrPath: path, Ingest: cli.ingest}, row.project, earlier[row.project])
		if errors.Is(err, mcp.ErrHarnessUnowned) {
			unowned = append(unowned, fmt.Errorf("%s: %w", row.harness, err))
			continue
		}
		if err != nil {
			failures = append(failures, fmt.Errorf("%s failed: %w", row.harness, err))
			continue
		}
		if plan == nil && putBack[row.harness] {
			continue
		}
		if plan == nil {
			cli.printf("no %s install for this instance, nothing to uninstall\n", mcp.HarnessDisplayName(row.harness))
			continue
		}
		defer plan.Close()
		row.plan = plan
		plans = append(plans, row)
		earlier[row.project] = append(earlier[row.project], row.harness)
	}
	// QD-1810: every seal's ownership is known before anything is shown or written, and one without its record
	// refuses them all
	if len(unowned) > 0 {
		return fmt.Errorf("nothing changed: ur cannot tell its own entries from yours; remove them by hand or leave them in place: %w", errors.Join(unowned...))
	}
	for _, row := range plans {
		if err := row.preview(cli); err != nil {
			return err
		}
	}
	if len(plans) == 0 || dry {
		return errors.Join(failures...)
	}
	ok, err := urInstallConfirm(cli, yes, "Apply these changes and remove the selected install metadata for this instance?")
	if err != nil {
		return err
	}
	if !ok {
		cli.printf("nothing changed\n")
		return errors.Join(failures...)
	}
	done := 0
	for _, row := range plans {
		if ctx.Err() != nil {
			return &urExitError{code: 130, err: fmt.Errorf("interrupted after %d of %d removed", done, len(plans))}
		}
		plan := row.plan
		err := plan.Write()
		if plan.GatewayRemoved {
			for _, line := range urUninstallHarnessRevoke(ctx, cli, plan.Gateway.NetworkId, row.harness, plan.Gateway.Agent) {
				cli.printf("%s\n", line)
			}
		}
		kind, retry := "user", ""
		if row.project != "" {
			kind, retry = "project", " --project"
		}
		if err != nil {
			failures = append(failures, fmt.Errorf("the %s removal did not finish: once the error is resolved, run ur --instance=%s uninstall %s%s again: %w", row.harness, cli.instance, row.harness, retry, err))
			continue
		}
		cli.printf("removed ur's %s %s install for this instance\n", mcp.HarnessDisplayName(row.harness), kind)
		done++
	}
	if err := urRetireHarnessTelemetry(ctx, cli, state); err != nil {
		failures = append(failures, err)
	}
	if len(failures) > 0 {
		cli.printf("%d of %d removed.\n", done, len(rows))
	}
	return errors.Join(failures...)
}

// With the last harness that sent its model calls to ur, the token and the port go too, and a daemon that runs stops
// listening there. One that doesn't run finds no pair at its next start.
func urRetireHarnessTelemetry(ctx context.Context, cli *urCli, state string) error {
	retired, err := mcp.RetireHarnessTelemetry(state, cli.ingest)
	if err != nil {
		return fmt.Errorf("the port that took the harnesses' model calls was not given back: %w", err)
	}
	if retired {
		urTelemetryReloadRunning(ctx, cli)
	}
	return nil
}

// Failure to print any part of the preview prevents the write.
func (self *urRemovalRow) preview(cli *urCli) error {
	var out strings.Builder
	fmt.Fprintf(&out, "%s · remove install metadata\n", self.harness)
	if self.plan.MissingProject {
		fmt.Fprintf(&out, "project %q gone, drop only its install metadata\n", self.project)
	} else if self.project != "" {
		fmt.Fprintln(&out, "kept: .ur names this project's network")
	}
	if self.plan.Gateway != nil {
		fmt.Fprintln(&out, "revoke the gateway grant and its tokens")
		if self.plan.Gateway.Default {
			fmt.Fprintln(&out, "the gateway's default: restored")
		}
	}
	for _, path := range self.plan.RetainedPluginFiles {
		fmt.Fprintf(&out, "keeping changed Claude plugin file %q\n", path)
	}
	for _, path := range self.plan.RetainedSkills {
		fmt.Fprintf(&out, "keeping edited skill %q (kept: changed since ur wrote it)\n", path)
	}
	for _, path := range self.plan.SharedSkills {
		fmt.Fprintf(&out, "keeping shared skill %q while another install needs it\n", path)
	}
	out.WriteString(self.plan.Diff())
	_, err := fmt.Fprint(cli.printed(), out.String())
	return err
}
