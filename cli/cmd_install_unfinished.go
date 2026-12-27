// An install that stopped before its end (mcp/harness_install_record.go): what ur install, ur uninstall and ur doctor
// say of it, and how the person has it put back. Nothing is put back without a yes: the terminal's, or
// ur uninstall --yes, which an agent's program may not give (decision 1171). Files are named, never what they hold.

package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
)

// What a run says of one unfinished install.
type urUnfinishedInstall struct {
	*mcp.HarnessUnfinishedInstall
	home string
	// Its project's folder is not there any more: only its record is left.
	gone bool
}

func newUrUnfinishedInstall(install *mcp.HarnessUnfinishedInstall, home string) *urUnfinishedInstall {
	return &urUnfinishedInstall{HarnessUnfinishedInstall: install, home: home, gone: mcp.HarnessProjectGone(install.ProjectDirectory)}
}

// The unfinished installs of the instance in project, "" for the person's own files, and of projects that are gone: those
// of names, or all with none.
// The rest, in other projects, come back as the lines that say how to put each back. A record that does not read is
// left out: it is its own harness's alone (urUnreadableInstalls).
func urUnfinishedInstalls(cli *urCli, state string, home string, project string, names []string) ([]*urUnfinishedInstall, string, error) {
	installs, err := mcp.UnfinishedHarnessInstalls(state, cli.ingest)
	if err != nil {
		return nil, "", err
	}
	unfinished, elsewhere := []*urUnfinishedInstall{}, ""
	for _, install := range installs {
		if install.Unreadable != nil {
			continue
		}
		one := newUrUnfinishedInstall(install, home)
		here := (install.ProjectDirectory == project || one.gone) && (len(names) == 0 || slices.Contains(names, install.Harness))
		switch {
		case here && install.Running:
			return nil, "", errors.New("another ur install or uninstall is running. Try again when it has ended")
		case here:
			unfinished = append(unfinished, one)
		case install.ProjectDirectory != project && install.ProjectDirectory != "" && !one.gone && !install.Running:
			elsewhere += fmt.Sprintf("%s in %s stopped before its end: %s\n", one.name(), urInstallShown(home, install.ProjectDirectory), urProjectUninstallCommand(home, install.ProjectDirectory))
		}
	}
	return unfinished, elsewhere, nil
}

// Why a harness of project can be neither installed nor uninstalled: the record of its stopped install does not read. By
// harness, those of names, or all with none.
func urUnreadableInstalls(cli *urCli, state string, project string, names []string) (map[string]error, error) {
	installs, err := mcp.UnfinishedHarnessInstalls(state, cli.ingest)
	if err != nil {
		return nil, err
	}
	unreadable := map[string]error{}
	for _, install := range installs {
		if install.Unreadable != nil && install.In(project) && (len(names) == 0 || slices.Contains(names, install.Harness)) {
			unreadable[install.Harness] = install.Unreadable
		}
	}
	return unreadable, nil
}

// A path as a line shows it.
func urInstallShown(home string, path string) string {
	return sidecar.HarnessSanitizeLine(urInstallPath(home, path))
}

// The install, at a sentence's start.
func (self *urUnfinishedInstall) name() string {
	return "ur's install in " + sidecar.HarnessSanitizeLine(mcp.HarnessDisplayName(self.Harness))
}

// The command that puts it back.
func (self *urUnfinishedInstall) command(cli *urCli) string {
	command := "ur "
	if cli.instance != "" && cli.instance != sidecar.DefaultSidecarSettings().Instance {
		command += "--instance=" + cli.instance + " "
	}
	command += "uninstall " + self.Harness
	if self.ProjectDirectory != "" && !self.gone {
		command += " --project"
	}
	return sidecar.HarnessSanitizeLine(command)
}

// Whether the stopped install left nothing: no file of ur's, none changed since, no grant.
func (self *urUnfinishedInstall) empty() bool {
	return len(self.Restored)+len(self.Removed)+len(self.Changed) == 0 && self.Gateway == nil
}

// What putting it back does, a line a file.
func (self *urUnfinishedInstall) lines() string {
	text := strings.Builder{}
	if self.gone {
		return fmt.Sprintf("%s in %s stopped before its end, and that folder is gone. Only its record is left to remove. If the folder is on a drive that isn't connected, connect it first.\n", self.name(), urInstallShown(self.home, self.ProjectDirectory))
	}
	fmt.Fprintf(&text, "%s stopped before its end.\n", self.name())
	for _, path := range self.Restored {
		fmt.Fprintf(&text, "  put back    %s\n", urInstallShown(self.home, path))
	}
	for _, path := range self.Removed {
		fmt.Fprintf(&text, "  remove      %s (ur made it)\n", urInstallShown(self.home, path))
	}
	for _, path := range self.Changed {
		fmt.Fprintf(&text, "  leave       %s (changed since)\n", urInstallShown(self.home, path))
	}
	if self.Gateway != nil {
		fmt.Fprintf(&text, "  revoke      the gateway grant it made for %s\n", sidecar.HarnessSanitizeLine(self.Gateway.Agent))
	}
	return text.String()
}

// The doctor's line: the files, and the command.
func (self *urUnfinishedInstall) finding(cli *urCli) string {
	files := []string{}
	for _, path := range slices.Concat(self.Restored, self.Removed, self.Changed) {
		files = append(files, urInstallShown(self.home, path))
	}
	if self.Unreadable != nil {
		return self.name() + ": " + sidecar.HarnessSanitizeLine(self.Unreadable.Error())
	}
	if self.gone {
		return strings.TrimSpace(self.lines()) + " " + self.command(cli) + " removes it."
	}
	text := self.name() + " stopped before its end."
	if 0 < len(files) {
		text += " It reached " + strings.Join(files, ", ") + "."
	}
	if self.Gateway != nil {
		text += " A gateway grant it made may still stand."
	}
	if self.ProjectDirectory != "" {
		return text + " To put it back: " + urProjectUninstallCommand(self.home, self.ProjectDirectory)
	}
	return text + " " + self.command(cli) + " puts it back."
}

// Puts one back, and says what it did.
func (self *urUnfinishedInstall) undo(ctx context.Context, cli *urCli) error {
	revoked := true
	if self.Gateway != nil {
		var err error
		if revoked, err = urRevokeUnfinishedGrant(ctx, cli, self.Gateway); err != nil {
			cli.printf("The gateway grant that install made still stands: %s. Run %s again once ur runs.\n", sidecar.HarnessSanitizeLine(err.Error()), self.command(cli))
		}
	}
	if err := self.Undo(revoked); err != nil {
		return fmt.Errorf("%s was not put back whole: %w. Run %s again", self.name(), err, self.command(cli))
	}
	if self.gone {
		cli.printf("The record is removed.\n")
		return nil
	}
	for _, path := range self.Changed {
		cli.printf("%s changed since, so it stays as it is. ur's entries may still be in it.\n", urInstallShown(self.home, path))
	}
	if 0 < len(self.Restored)+len(self.Removed) {
		cli.printf("%s is as it was before ur install.\n", sidecar.HarnessSanitizeLine(mcp.HarnessDisplayName(self.Harness)))
	}
	if !revoked {
		return errors.New("a gateway grant still stands")
	}
	return nil
}

// Revokes the grants a stopped install may have made: those of its harness and agent that did not stand before it.
func urRevokeUnfinishedGrant(ctx context.Context, cli *urCli, gateway *mcp.HarnessUnfinishedGateway) (bool, error) {
	listed := &sidecar.GatewayGrantsReply{}
	params := &sidecar.GatewayGrantsParams{Action: sidecar.GatewayGrantsActionList, Network: gateway.Network}
	if err := callUrUninstallGatewayGrants(ctx, cli, params, listed); err != nil {
		return false, err
	}
	if 0 < len(listed.Unread) {
		return false, errors.New("the grants did not read")
	}
	for _, view := range listed.Grants {
		if view == nil || view.Grant == nil {
			continue
		}
		grant := view.Grant
		if grant.Harness != gateway.Harness || grant.AgentLabel != gateway.Agent || slices.Contains(gateway.Standing, grant.GrantId) {
			continue
		}
		reply := &sidecar.GatewayGrantsReply{}
		params := &sidecar.GatewayGrantsParams{Action: sidecar.GatewayGrantsActionRevoke, GrantId: &grant.GrantId}
		if err := callUrUninstallGatewayGrants(ctx, cli, params, reply); err != nil {
			return false, err
		}
		if !reply.Revoked {
			return false, fmt.Errorf("grant %s was not revoked", grant.GrantId)
		}
		cli.printf("revoked    grant %s and its tokens\n", grant.GrantId)
	}
	return true, nil
}

// Has the person put the unfinished installs back, where there are any. ask is the question, and scripted says that
// --yes answers it. False where they said no, or a dry run only showed them.
func urPutBackUnfinished(ctx context.Context, cli *urCli, unfinished []*urUnfinishedInstall, ask string, yes bool, scripted bool, dryRun bool) (bool, error) {
	open := []*urUnfinishedInstall{}
	for _, install := range unfinished {
		if !install.empty() {
			open = append(open, install)
			cli.printf("%s", install.lines())
		} else if !dryRun {
			// nothing of it stands, so there is nothing to ask
			if err := install.Undo(true); err != nil {
				return false, err
			}
		}
	}
	if len(open) == 0 {
		return true, nil
	}
	if dryRun {
		return false, nil
	}
	commands := []string{}
	for _, install := range open {
		commands = append(commands, install.command(cli))
	}
	if under, err := urInstallUnderHarness(ctx, cli); err != nil || under {
		return false, fmt.Errorf("nothing changed. Putting it back is yours alone: run %s yourself at a terminal", strings.Join(commands, " and "))
	}
	if !yes || !scripted {
		ok, err := confirmOnTty(cli, ask)
		if errors.Is(err, errUrNoTty) {
			return false, fmt.Errorf("nothing changed. %s --yes puts it back without a terminal", strings.Join(commands, " --yes and "))
		}
		if err != nil {
			return false, err
		}
		if !ok {
			cli.printf("nothing changed\n")
			return false, nil
		}
	}
	for _, install := range open {
		if err := install.undo(ctx, cli); err != nil {
			return false, err
		}
	}
	return true, nil
}

// Before an install: what any earlier one left is put back first, so this one starts from the person's own files and
// takes over no skill of a stopped peer. False ends the command. A container's install has nobody to ask, and finishes the earlier one in its own write.
func urInstallAfterUnfinished(ctx context.Context, cli *urCli, home string, state string, project string, dryRun bool) (bool, error) {
	if cli.container {
		return true, nil
	}
	unfinished, elsewhere, err := urUnfinishedInstalls(cli, state, home, project, nil)
	if err != nil {
		return false, err
	}
	cli.printf("%s", elsewhere)
	ready, err := urPutBackUnfinished(ctx, cli, unfinished, "Put this back, then go on with the install?", false, false, dryRun)
	if dryRun && !ready && err == nil {
		cli.printf("ur install shows its own changes once this is put back\n")
	}
	return ready, err
}
