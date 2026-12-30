// A repair is an install planned from the release's template and the original scope. A changed config alone
// can never become a new seal. Competing entries are diagnosed independently and remain the person's.
package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar/mcp"
)

// Reconstruct only a scope already installed. Never request a new gateway grant or draw a new exporter token.
func (self *urDoctor) harnessPlan(seal *mcp.HarnessSeal, required bool) (*mcp.HarnessInstallPlan, error) {
	if seal.Instance != "" && seal.Instance != self.cli.instance {
		return nil, errors.New("the seal names another instance")
	}
	args := &mcp.HarnessInstallArgs{
		Harness: seal.Harness, Agent: seal.Agent, Instance: self.cli.instance,
		Home: self.env.home, UrPath: self.executable, StateDirectory: self.state,
		ProjectDirectory: seal.ProjectDirectory, CloudKeyFile: seal.CloudKeyFile,
		RecordRequired: seal.RecordRequired || required,
		Enclave:        seal.SkillEnclave, SupportSkill: seal.SupportSkill, Gateway: seal.Gateway, Ingest: self.cli.ingest,
	}
	if seal.ProjectDirectory == "" {
		if seal.Home != args.Home {
			return nil, errors.New("the seal names another home")
		}
		args.Locations = self.cli.installLocations(seal.Harness, args.Home)
	} else if info, err := os.Lstat(args.ProjectDirectory); err != nil || !info.IsDir() {
		return nil, errors.New("the project directory is missing or has moved")
	}
	if seal.TelemetryPort != 0 {
		pair, err := mcp.ReadHarnessTelemetry(self.state, args.Ingest.HarnessConfigByteCount)
		if err != nil || pair.Port != seal.TelemetryPort {
			return nil, errors.New("the telemetry pair is missing or changed")
		}
		args.Telemetry = pair
	}
	args.SetSkills(urHarnessSkillSettings())
	return mcp.PlanHarnessRepair(args, seal)
}

// Check the actual install path too. A versioned executable may still be the same inode today but not tomorrow.
func (self *urDoctor) harness(ctx context.Context, seal *mcp.HarnessSeal, required bool) []urDoctorFinding {
	cli := self.cli
	name := seal.Harness
	if seal.ProjectDirectory != "" {
		name += " in " + seal.ProjectDirectory
	}
	manual := ". Check the files, then run " + self.command("install "+seal.Harness)
	if seal.ProjectDirectory != "" {
		manual += " --project"
	}
	hashes := mcp.NewHarnessConfigHashes(&mcp.HarnessConfigHashesArgs{
		StateDirectory: self.state, Ingest: cli.ingest,
		Executable:     func() (string, error) { return self.executable, nil },
		RecordRequired: func() bool { return required },
	})
	changed, checkErr := hashes.Check(ctx, seal.Harness, seal.ProjectDirectory)
	plan, err := self.harnessPlan(seal, required)
	if err != nil {
		return []urDoctorFinding{urDoctorFailure(name + " cannot be restored automatically. " + err.Error() + manual)}
	}
	keep := false
	defer func() {
		if !keep {
			plan.Close()
		}
	}()
	findings := []urDoctorFinding{}
	competing, err := plan.CompetingEntries()
	if err != nil {
		return []urDoctorFinding{urDoctorFailure(name + " cannot be checked" + manual)}
	}
	for _, location := range competing {
		findings = append(findings, urDoctorFailure(location+". Yours to remove. It makes runs tainted."))
	}
	writes, err := plan.Changed()
	if err != nil {
		return append(findings, urDoctorFailure(name+" has unreadable settings"+manual))
	}
	for _, file := range plan.Files {
		if file.Remove {
			return append(findings, urDoctorFailure(name+" needs an install that removes a stale file"+manual))
		}
	}
	if !writes {
		if len(competing) == 0 {
			if changed || checkErr != nil {
				return append(findings, urDoctorFailure(name+" has changed settings"+manual))
			}
			findings = append(findings, urDoctorFinding{message: name + " matches its seal and this release's skills"})
		}
		return findings
	}
	reason := "ur's entries or skills changed"
	switch {
	case required && !seal.RecordRequired:
		reason = "a Team requires fail-closed hooks"
	case seal.UrPath != self.executable:
		what := "ur's commands"
		if _, hooked := mcp.HookAdapterFor(seal.Harness); hooked {
			what = "ur's hooks"
		}
		if seal.Gateway != nil {
			what += " and token command"
		}
		reason = what + " name " + urDoctorPath(seal.UrPath) + ", not " + self.executable
	case seal.Locations != plan.Seal.Locations:
		reason = "the harness now reads a different folder"
	}
	if old := urDoctorSkills(plan); len(old) > 0 {
		reason += "; not this release's skill: " + strings.Join(old, ", ")
	}
	preview := fmt.Sprintf("Restore %s from ur install's template and check the seal.\n%s", name, plan.Diff())
	keep = true
	return append(findings, urDoctorFinding{
		message: name + ": " + reason, failure: true, preview: preview, close: plan.Close,
		apply: func(ctx context.Context) error {
			if err := plan.Write(); err != nil {
				return err
			}
			if len(competing) == 0 {
				changed, err := hashes.Check(ctx, seal.Harness, seal.ProjectDirectory)
				if err != nil {
					return err
				}
				if changed {
					return errors.New("the settings still differ. Check ur status")
				}
			}
			return nil
		},
	})
}

// The skill files of a plan that this release would write differently, which an older or later ur left.
func urDoctorSkills(plan *mcp.HarnessInstallPlan) []string {
	paths := []string{}
	for _, file := range plan.Files {
		if file.Existed && file.Changed() && filepath.Base(file.Path) == "SKILL.md" {
			paths = append(paths, file.Path)
		}
	}
	return paths
}

// A detected program with no seal is an invitation to install, never a repair target.
func (self *urDoctor) harnesses(ctx context.Context) []urDoctorFinding {
	cli := self.cli
	seals, unreadable, err := mcp.ReadHarnessSeals(self.state, cli.ingest.HarnessConfigByteCount)
	if err != nil {
		return []urDoctorFinding{urDoctorFailure("Cannot read the harness seals. Check " + filepath.Join(self.state, "harness"))}
	}
	findings := []urDoctorFinding{}
	if unreadable != 0 {
		findings = append(findings, urDoctorFailure("Unreadable harness seals. Check ur status and reinstall those harnesses."))
	}
	required := false
	if len(seals) > 0 {
		if reply, err := urRunningDaemonSettings(ctx, cli); err == nil {
			networks, _ := reply.required()
			required = len(networks) > 0
		}
	}
	installed := map[string]bool{}
	unfinished, err := mcp.UnfinishedHarnessInstalls(self.state, cli.ingest)
	if err != nil {
		findings = append(findings, urDoctorFailure("Cannot read the record of a stopped install. "+err.Error()))
	}
	for _, one := range unfinished {
		if one.Running {
			// its writer is at work: neither stopped nor to be repaired
			findings = append(findings, urDoctorNote("ur install or ur uninstall is running. Run ur doctor again when it has ended."))
			break
		}
		install := newUrUnfinishedInstall(one, self.env.home)
		installed[one.Harness] = true
		findings = append(findings, urDoctorFailure(install.finding(cli)))
	}
	for _, seal := range seals {
		if ctx.Err() != nil {
			break
		}
		installed[seal.Harness] = true
		if slices.ContainsFunc(unfinished, func(one *mcp.HarnessUnfinishedInstall) bool {
			return one.Harness == seal.Harness && one.In(seal.ProjectDirectory)
		}) {
			// a repair would seal half an install
			continue
		}
		findings = append(findings, self.harness(ctx, seal, required)...)
	}
	plain := map[string]bool{}
	for _, location := range urHarnessLocations() {
		for _, server := range mcp.HarnessPlainUrServers(location.binary, self.env.home, cli.installLocations(location.binary, self.env.home), cli.ingest) {
			if server.Replaced && installed[location.binary] {
				// the repair above puts ur install's entry back
				continue
			}
			plain[location.binary] = true
			findings = append(findings, urDoctorFailure(self.plainUr(location.binary, server)))
		}
	}
	rows, _ := cli.findHarnesses(self.env.home)
	for _, row := range rows {
		if !installed[row.binary] && !plain[row.binary] && !strings.Contains(row.label, "config only:") {
			findings = append(findings, urDoctorNote(row.binary+" is found and not set up. Run "+self.command("install "+row.binary)+"."))
		}
	}
	return findings
}

// What to do about an entry of a harness that starts plain ur, which prints help and speaks no MCP (CO-257). ur install
// writes the right one under its own name, in the place of one of that name.
func (self *urDoctor) plainUr(harness string, server *mcp.HarnessPlainUr) string {
	said := fmt.Sprintf("%s starts ur alone as its MCP server %q in %s, and ur alone only prints help. ", harness, server.Server, urInstallPath(self.env.home, server.Path))
	if mcp.HarnessReleased(harness, self.cli.ingest) != nil {
		return said + `Give it the argument "mcp" there.`
	}
	if server.Replaced {
		return said + "Run " + self.command("install "+harness) + "."
	}
	return said + "Run " + self.command("install "+harness) + ", and take that entry out."
}
