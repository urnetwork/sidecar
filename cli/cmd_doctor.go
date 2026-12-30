// Local diagnostics and a single approval for reversible setup repairs (DESIGN-COMPUTE §38.16).
package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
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
	// A command only root may run, as the person types it after sudo. Doctor prints it and never runs it (Q-INST-19).
	command string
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
	// how the engine beside ur-engine reads; nil for sidecar.ReadInferEngineInstalled
	engine func(helperPath string, platform string) (*sidecar.InferEngineInstalled, error)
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

// A problem only root can fix, with the command the person runs.
func urDoctorSudo(message string, command string) urDoctorFinding {
	return urDoctorFinding{message: message + ". Run sudo " + command, failure: true, command: command}
}

// The ur command that acts on this view's instance: a bare one would act on the default instance.
func (self *urDoctor) command(rest string) string {
	if self.cli.instance == "" || self.cli.instance == nativeHostInstance {
		return "ur " + rest
	}
	return "ur --instance=" + self.cli.instance + " " + rest
}

// What the preview holds, before the question: "2 fixes, and 1 command for you to run with sudo."
func urDoctorCount(fixes int, commands int) string {
	count := func(n int, one string, more string) string {
		if n == 1 {
			return "1 " + one
		}
		return fmt.Sprintf("%d %s", n, more)
	}
	parts := []string{}
	if 0 < fixes {
		parts = append(parts, count(fixes, "fix", "fixes"))
	}
	if 0 < commands {
		parts = append(parts, count(commands, "command", "commands")+" for you to run with sudo")
	}
	return strings.Join(parts, ", and ") + "."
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

// An auth key or a Team invite as the session record's rules find them (record_redact_rules.go), each with its client-only
// part where it has one.
var urDoctorCredential = regexp.MustCompile("(ur-authkey-)[A-Za-z0-9_#-]+|(ur-invite-)[a-z2-7]{26}-[A-Za-z0-9_#-]+")

// A fix's preview with each auth key and invite in it covered, and all else as it is. RedactCredentials would cover the
// whole of a text that holds any other #, as a skill's headings and a config file's comments do.
func urDoctorPreview(preview string) string {
	return urDoctorCredential.ReplaceAllString(preview, "${1}${2}[redacted]")
}

// Show the entire read-only report before asking once. The next run rechecks each manual step.
func (self *urDoctor) report(ctx context.Context, checks []urDoctorCheck, dry, yes bool) error {
	cli := self.cli
	pending := []urDoctorFinding{}
	commands := []string{}
	defer func() { closeUrDoctorFindings(pending) }()
	failed := false
	for _, check := range checks {
		if check.read == nil {
			cli.printf("%s\n", check.name)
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
			cli.printf("  %s %s\n", mark, sidecar.RedactCredentials(sidecar.HarnessSanitizeLine(finding.message)))
			if finding.apply != nil {
				pending = append(pending, finding)
			}
			if finding.command != "" {
				commands = append(commands, finding.command)
			}
		}
	}
	if len(pending) > 0 {
		cli.printf("\nProposed fixes\n")
		for _, item := range pending {
			cli.printf("%s\n", urDoctorPreview(strings.TrimSpace(item.preview)))
		}
	}
	if len(commands) > 0 {
		cli.printf("\nFor you to run, since ur doctor never runs sudo\n")
		for _, command := range commands {
			cli.printf("  sudo %s\n", sidecar.HarnessSanitizeLine(command))
		}
	}
	if len(pending)+len(commands) > 0 {
		cli.printf("\n%s\n", urDoctorCount(len(pending), len(commands)))
	}
	if len(pending) > 0 {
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
					cli.printf("  ✗ %s. Fix failed. %s\n", sidecar.RedactCredentials(sidecar.HarnessSanitizeLine(item.message)), sidecar.RedactCredentials(sidecar.HarnessSanitizeLine(err.Error())))
				} else {
					cli.printf("  ✓ Fixed %s\n", sidecar.RedactCredentials(sidecar.HarnessSanitizeLine(item.message)))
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
	for _, place := range self.env.places() {
		plan, err := unitPlanFor(place, self.cli.instance, self.executable, 0)
		if err != nil || plan.path == "" {
			continue
		}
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
		{name: "Local models", read: doctor.localModels},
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
			urDoctorCheck{name: "Daemon and unit", read: view.daemonAndCrashes},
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
