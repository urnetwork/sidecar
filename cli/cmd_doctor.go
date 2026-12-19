// Local diagnostics and a single approval for reversible setup repairs (DESIGN-COMPUTE §38.16).
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/docopt/docopt-go"
	"github.com/urnetwork/sidecar"
)

// A check can suggest a command, or prepare an exact, reviewable change. Only apply may write.
type urDoctorFinding struct {
	message string
	failure bool
	note    bool
	preview string
	apply   func(context.Context) error
	close   func()
}

// Each check has its own cancellation and resources, so one missing service cannot suppress the others.
type urDoctorCheck struct {
	name string
	read func(context.Context) []urDoctorFinding
}

// Local timing and location settings. The unit, release and harness checks use their own packages' settings.
type urDoctorSettings struct {
	checkTimeout     time.Duration
	clockTolerance   time.Duration
	updateAge        time.Duration
	systemUpdatePath string
}

// The release's desktop defaults.
func defaultUrDoctorSettings() *urDoctorSettings {
	return &urDoctorSettings{
		checkTimeout:     10 * time.Second,
		clockTolerance:   time.Minute,
		updateAge:        7 * 24 * time.Hour,
		systemUpdatePath: "/etc/ur/update.json",
	}
}

// One immutable view of this invocation or one of its selected instances.
type urDoctor struct {
	cli        *urCli
	settings   *urDoctorSettings
	updater    *urUpdater
	executable string
	state      string
	env        *unitEnv
}

// Register with the ordinary subcommand parser. Global --instance works on either side.
func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urDoctorHooksMethods)
	registerUrCommand(&urCommand{
		name:    "doctor",
		usage:   "  ur doctor [--dry-run] [--yes]",
		summary: "check this computer's setup and fix what can be repaired locally",
		run:     runUrDoctor,
	})
}

// An informational line that never changes the exit code.
func urDoctorNote(message string) urDoctorFinding {
	return urDoctorFinding{message: message, note: true}
}

// An unresolved problem with the person's next step.
func urDoctorFailure(message string) urDoctorFinding {
	return urDoctorFinding{message: message, failure: true}
}

// Dispose of any private planning buffers on cancellation, refusal and success.
func closeUrDoctorFindings(findings []urDoctorFinding) {
	for _, finding := range findings {
		if finding.close != nil {
			finding.close()
		}
	}
}

// A stalled file or service cannot block the report. A late plan is discarded by its owner.
func (self *urDoctor) read(ctx context.Context, check urDoctorCheck) []urDoctorFinding {
	ctx, cancel := context.WithTimeout(ctx, self.settings.checkTimeout)
	defer cancel()
	result := make(chan []urDoctorFinding)
	go func() {
		findings := check.read(ctx)
		select {
		case result <- findings:
		case <-ctx.Done():
			closeUrDoctorFindings(findings)
		}
	}()
	select {
	case findings := <-result:
		if ctx.Err() != nil {
			closeUrDoctorFindings(findings)
			return []urDoctorFinding{urDoctorFailure(check.name + " unknown, check timed out. Run ur doctor again.")}
		}
		if len(findings) == 0 {
			return []urDoctorFinding{{message: check.name}}
		}
		return findings
	case <-ctx.Done():
		return []urDoctorFinding{urDoctorFailure(check.name + " unknown, check timed out. Run ur doctor again.")}
	}
}

// Show the entire read-only report before asking once. The next run rechecks each manual step.
func (self *urDoctor) report(ctx context.Context, checks []urDoctorCheck, dry, yes bool) error {
	cli := self.cli
	pending := []urDoctorFinding{}
	defer func() { closeUrDoctorFindings(pending) }()
	failed := false
	for _, check := range checks {
		if check.read == nil {
			fmt.Fprintln(cli.stdout, check.name)
			continue
		}
		for _, finding := range self.read(ctx, check) {
			mark := "✓"
			if finding.note {
				mark = "·"
			}
			if finding.failure {
				mark = "✗"
				if finding.apply == nil {
					failed = true
				}
			}
			fmt.Fprintf(cli.stdout, "  %s %s\n", mark, sidecar.RedactAuthKey(sidecar.HarnessSanitizeLine(finding.message)))
			if finding.apply != nil {
				pending = append(pending, finding)
			}
		}
	}
	if len(pending) > 0 {
		fmt.Fprintln(cli.stdout, "\nProposed fixes")
		for _, item := range pending {
			fmt.Fprintln(cli.stdout, strings.TrimSpace(item.preview))
		}
		ok := false
		if !dry {
			prompt := fmt.Sprintf("Apply these %d fixes?", len(pending))
			if len(pending) == 1 {
				prompt = "Apply this fix?"
			}
			var err error
			ok, err = urInstallConfirm(cli, yes, prompt)
			if err != nil && !errors.Is(err, errUrNoTty) {
				return err
			}
		}
		if !ok {
			failed = true
		} else {
			for _, item := range pending {
				if err := ctx.Err(); err != nil {
					return err
				}
				if err := item.apply(ctx); err != nil {
					failed = true
					fmt.Fprintf(cli.stdout, "  ✗ %s. Fix failed. %s\n", sidecar.HarnessSanitizeLine(item.message), sidecar.RedactAuthKey(sidecar.HarnessSanitizeLine(err.Error())))
				} else {
					fmt.Fprintf(cli.stdout, "  ✓ Fixed %s\n", sidecar.HarnessSanitizeLine(item.message))
				}
			}
		}
	}
	if failed {
		return errors.New("some checks still need attention")
	}
	return nil
}

// Consult the instance directory and unit names without opening a data store or spawning a daemon.
func (self *urDoctor) instances() []string {
	if self.cli.instanceSelected {
		return []string{self.cli.instance}
	}
	found := map[string]bool{}
	add := func(name string) {
		if name != "" {
			if _, err := sidecar.SidecarInstanceName(name); err == nil {
				found[name] = true
			}
		}
	}
	if directory, err := self.cli.stateDirectory(self.cli.instance); err == nil {
		entries, _ := os.ReadDir(filepath.Dir(directory))
		for _, entry := range entries {
			if entry.IsDir() {
				add(entry.Name())
			}
		}
	}
	if plan, err := unitPlanFor(self.env, self.cli.instance, self.executable, 0); err == nil && plan.path != "" {
		entries, _ := os.ReadDir(filepath.Dir(plan.path))
		for _, entry := range entries {
			name := entry.Name()
			if strings.HasPrefix(name, unitLaunchAgentPrefix) && strings.HasSuffix(name, ".plist") {
				add(strings.TrimSuffix(strings.TrimPrefix(name, unitLaunchAgentPrefix), ".plist"))
			}
			if strings.HasPrefix(name, unitSystemdPrefix) && strings.HasSuffix(name, unitSystemdServiceSuffix) {
				add(strings.TrimSuffix(strings.TrimPrefix(name, unitSystemdPrefix), unitSystemdServiceSuffix))
			}
		}
	}
	if len(found) == 0 {
		return []string{self.cli.instance}
	}
	names := []string{}
	for name := range found {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// Root never runs doctor. An automated approval uses the installer's ancestor check.
func runUrDoctor(ctx context.Context, cli *urCli, options docopt.Opts) error {
	dry, yes := urOptionBool(options, "--dry-run"), urOptionBool(options, "--yes")
	updater := cli.updater()
	if updater.host.euid() == 0 {
		return errors.New("run ur doctor as yourself. It prints any sudo commands for you to review")
	}
	if err := urInstallCheckCaller(ctx, cli, yes, dry); err != nil {
		return err
	}
	path, err := updater.host.executable()
	if err != nil {
		return err
	}
	executable, err := urStableExecutable(updater.host.goos, path, updater.settings)
	if err != nil {
		return err
	}
	env, err := cli.unitEnv()
	if err != nil {
		return err
	}
	settings := cli.settings.Doctor
	if settings == nil {
		settings = defaultUrDoctorSettings()
	}
	doctor := &urDoctor{cli: cli, settings: settings, updater: updater, executable: executable, env: env}
	checks := []urDoctorCheck{
		{name: "This computer"},
		{name: "Binary and links", read: doctor.binary},
		{name: "Updates", read: doctor.updates},
		{name: "Clock", read: doctor.clock},
		{name: "Hosts", read: doctor.hosts},
		{name: "Setup requirements", read: doctor.requirements},
	}
	for _, name := range doctor.instances() {
		instance := *cli
		instance.instance = name
		view := *doctor
		view.cli = &instance
		view.state, err = cli.stateDirectory(name)
		if err != nil {
			return err
		}
		checks = append(checks,
			urDoctorCheck{name: "Instance " + name},
			urDoctorCheck{name: "Daemon and unit", read: view.daemon},
			urDoctorCheck{name: "Sign-in and keys", read: view.identity},
			urDoctorCheck{name: "Gateway", read: view.gateway},
			urDoctorCheck{name: "Mail records", read: view.mailRecords},
			urDoctorCheck{name: "Extension host", read: view.nativeHost},
			urDoctorCheck{name: "Harnesses", read: view.harnesses},
			urDoctorCheck{name: "Hook trust", read: view.hooks},
			urDoctorCheck{name: "State permissions", read: view.permissions},
		)
	}
	return doctor.report(ctx, checks, dry, yes)
}
