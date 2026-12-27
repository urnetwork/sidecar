// Machine-wide checks share the updater's install paths and the status command's probes.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// A shell argument printed for the person. The doctor never invokes these privileged commands.
func urDoctorQuote(path string) string {
	return "'" + strings.ReplaceAll(path, "'", "'\\''") + "'"
}

// Check the same file, not just matching basenames. A regular helpfully named program is never replaced.
func (self *urDoctor) link(target os.FileInfo, name string) urDoctorFinding {
	path := filepath.Join(filepath.Dir(self.executable), name)
	actual, err := os.Stat(path)
	if err == nil && os.SameFile(actual, target) {
		return urDoctorFinding{message: name + " names this ur"}
	}
	before, err := os.Lstat(path)
	missing := errors.Is(err, os.ErrNotExist)
	message := name + " is missing beside ur"
	if !missing {
		if err != nil || before.Mode()&os.ModeSymlink == 0 {
			return urDoctorFailure(name + " is another file. Check " + path + " and reinstall ur.")
		}
		old, _ := os.Readlink(path)
		message = name + " names " + old
	}
	directory, err := os.Stat(filepath.Dir(path))
	if err != nil || !urDoctorOwned(directory) {
		return urDoctorFailure(message + ". Run sudo ln -sfn " + urDoctorQuote(self.executable) + " " + urDoctorQuote(path))
	}
	return urDoctorFinding{message: message, failure: true, preview: "Point " + path + " at " + self.executable, apply: func(ctx context.Context) error {
		current, err := os.Lstat(path)
		if missing && errors.Is(err, os.ErrNotExist) {
			return os.Symlink(self.executable, path)
		}
		if err != nil || missing || !os.SameFile(current, before) {
			return errors.New("link changed since preview")
		}
		stage, err := os.MkdirTemp(filepath.Dir(path), ".ur-link-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(stage)
		temporary := filepath.Join(stage, "link")
		if err = os.Symlink(self.executable, temporary); err != nil {
			return err
		}
		return os.Rename(temporary, path)
	}}
}

// Match PATH precedence, installed copies and the package directory. Only links beside this ur are editable.
func (self *urDoctor) binary(ctx context.Context) []urDoctorFinding {
	u := self.updater
	target, err := os.Stat(self.executable)
	if err != nil || !target.Mode().IsRegular() {
		return []urDoctorFinding{urDoctorFailure("Cannot read " + self.executable + ". Reinstall ur.")}
	}
	found := []urDoctorFinding{}
	install, err := u.findInstall(ctx)
	if err != nil {
		found = append(found, urDoctorFailure("Cannot identify the install. Check ur update --check."))
	} else {
		found = append(found, urDoctorFinding{message: fmt.Sprintf("ur %s at %s. %s", u.host.version, self.executable, install.who)})
	}
	if u.host.goos == "darwin" {
		resolved, _ := filepath.EvalSymlinks(self.executable)
		if bundle, ok := strings.CutSuffix(resolved, "/Contents/MacOS/ur"); ok {
			_, verifyErr := u.host.run(ctx, []string{"codesign", "--verify", "--strict", "-R=anchor apple generic and certificate leaf[subject.OU] = \"6BGU69Q742\"", bundle})
			if engine, err := os.Stat(filepath.Join(bundle, "Contents", "Helpers", "ur-engine.app", "Contents", "MacOS", "ur-engine")); verifyErr != nil || err != nil || !engine.Mode().IsRegular() {
				found = append(found, urDoctorFailure("The bundle signature or ur-engine is missing. Run install.sh again."))
			}
		}
	}
	command := "ur"
	if u.host.goos != "windows" {
		for _, name := range []string{"git-remote-ur", "git-credential-ur"} {
			found = append(found, self.link(target, name))
		}
	} else {
		command = "ur.exe"
	}
	dirs := filepath.SplitList(self.cli.getenv("PATH"))
	dirs = append(dirs, u.settings.ScriptBinDirectory, filepath.Dir(u.settings.PackageBinPath))
	copies := []string{}
	firstMatches := true
	seen := []os.FileInfo{}
	for _, dir := range dirs {
		if !filepath.IsAbs(dir) {
			continue
		}
		path := filepath.Join(dir, command)
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() || slices.ContainsFunc(seen, func(other os.FileInfo) bool { return os.SameFile(info, other) }) {
			continue
		}
		if len(copies) == 0 {
			firstMatches = os.SameFile(info, target)
		}
		seen = append(seen, info)
		if path == u.settings.PackageBinPath {
			path += " (package)"
		} else if dir == u.settings.ScriptBinDirectory {
			path += " (script)"
		}
		copies = append(copies, path)
	}
	if len(copies) > 1 || !firstMatches {
		found = append(found, urDoctorFailure("Check PATH: "+strings.Join(copies, ", ")+". The unit and harnesses should name "+self.executable+". Remove an extra package with its manager or inspect uninstall.sh --dry-run."))
	}
	return found
}

// Only read the daily preference here. Unknown update fields belong to the updater.
func (self *urDoctor) dailyOff(path string) (bool, error) {
	data, err := urReleaseReadBounded(path, self.updater.settings.StatementByteCount)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	preference := struct {
		Daily string `json:"daily"`
	}{}
	if err = json.Unmarshal(data, &preference); err != nil {
		return false, err
	}
	return preference.Daily == "off", nil
}

// Stale checks and signed dates are independent. Never delete an unfinished update on the person's behalf.
func (self *urDoctor) updates(ctx context.Context) []urDoctorFinding {
	u := self.updater
	state, err := u.readState()
	if err != nil {
		return []urDoctorFinding{urDoctorFailure("Updates: unreadable state. Run ur update --check.")}
	}
	now := u.host.now()
	found := []urDoctorFinding{}
	path, err := u.statePath()
	if err != nil {
		return []urDoctorFinding{urDoctorFailure("Cannot locate the update state. Run ur update --check.")}
	}
	disabled, err := self.dailyOff(path)
	if err != nil {
		found = append(found, urDoctorFailure("Check "+path))
	}
	if u.host.goos == "linux" {
		off, err := self.dailyOff(self.settings.systemUpdatePath)
		if err != nil {
			found = append(found, urDoctorFailure("Ask the administrator to check "+self.settings.systemUpdatePath))
		}
		disabled = disabled || off
	}
	if !disabled && !state.CheckedAt.IsZero() && now.Sub(state.CheckedAt) > self.settings.updateAge {
		found = append(found, urDoctorFailure(fmt.Sprintf("Updates: the last good check was %d days ago. Run ur update --check.", int(now.Sub(state.CheckedAt).Hours()/24))))
	}
	clock := u.releaseClock(ctx, state.Signed)
	if !state.Expires.IsZero() && !clock.now.Before(state.Expires) {
		found = append(found, urDoctorFailure("The release statement expired. Run ur update --check."))
	}
	if clock.beforeSigned {
		found = append(found, urDoctorFailure("The clock is behind the newest signed statement. Check system time settings and run ur update --check."))
	}
	if resolved, err := filepath.EvalSymlinks(self.executable); err == nil {
		if current, ok := u.scriptRelease(resolved); ok {
			// The updater already knows which archive, newer folders and temporary link a cut-off switch leaves.
			steps, _, err := u.scriptLeftovers(&urUpdateInstall{current: current})
			if err != nil {
				found = append(found, urDoctorFailure("Cannot inspect release folders. Run ur update --check."))
			}
			for _, step := range steps {
				if len(step.argv) == 3 && step.argv[0] == "rm" {
					found = append(found, urDoctorFailure("An update was cut off. Verify no updater is running, then run sudo rm "+step.argv[1]+" "+urDoctorQuote(step.argv[2])+" and ur update --check."))
				}
			}
		}
	}
	return found
}

// The API time is the updater's last trusted observation. A missing observation cannot certify the clock.
func (self *urDoctor) clock(ctx context.Context) []urDoctorFinding {
	api, known := self.updater.host.apiTime(ctx)
	if !known {
		return []urDoctorFinding{urDoctorNote("No recent API time. Check the system clock.")}
	}
	skew := self.updater.host.now().Sub(api)
	if skew.Abs() > self.settings.clockTolerance {
		direction := "ahead of"
		if skew < 0 {
			direction = "behind"
		}
		return []urDoctorFinding{urDoctorFailure("The clock is " + urUpdateDistance(skew.Abs()) + " " + direction + " the API's time. Check system time settings.")}
	}
	return nil
}

// Keep the classification and host, never credentials, addresses returned by a proxy, or certificates.
func urDoctorHostFailures(report *urHostReport) []urDoctorFinding {
	findings := []urDoctorFinding{}
	if report.ProxyRefusal != "" {
		findings = append(findings, urDoctorFailure("The proxy was refused. Check HTTPS_PROXY."))
	}
	for _, probe := range report.Probes {
		if !probe.Reached {
			findings = append(findings, urDoctorFailure("Cannot reach "+probe.Entry.Host+". Check the network or proxy."))
		} else if probe.Chain == urHostChainIntercepted {
			findings = append(findings, urDoctorFailure("Connection to "+probe.Entry.Host+" intercepted. Check the proxy."))
		}
	}
	return findings
}

// Use the same proxy settings and TLS pins as ur status.
func (self *urDoctor) hosts(ctx context.Context) []urDoctorFinding {
	list, err := self.cli.hostList()
	if err != nil {
		return []urDoctorFinding{urDoctorFailure("Cannot read the service host list. Run ur status.")}
	}
	return urDoctorHostFailures(self.cli.reportHosts(ctx, list))
}

// A pipe can run unattended repairs. The setup reminder is for later interactive work.
func (self *urDoctor) requirements(ctx context.Context) []urDoctorFinding {
	found := []urDoctorFinding{}
	if term, err := self.cli.openTty(); err == nil {
		term.Close()
	} else {
		found = append(found, urDoctorNote("Use a terminal for interactive ur setup."))
	}
	if self.env.goos != "windows" {
		output, err := self.updater.host.run(ctx, []string{"ssh", "-V"})
		var major, minor int
		_, parseErr := fmt.Sscanf(string(output), "OpenSSH_%d.%d", &major, &minor)
		if err != nil || parseErr != nil || major < 8 || major == 8 && minor < 1 {
			found = append(found, urDoctorFailure("install.sh needs OpenSSH 8.1 or later. Check ssh -V."))
		}
	}
	if self.env.goos == "linux" && !self.env.headless && self.cli.getenv("DBUS_SESSION_BUS_ADDRESS") == "" {
		found = append(found, urDoctorFailure("Check Secret Service in your desktop session before ur setup."))
	}
	return found
}
