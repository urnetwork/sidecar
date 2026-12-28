// Machine-wide checks share the updater's install paths and the status command's probes.
package cli

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar/mcp"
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
		return urDoctorSudo(message, "ln -sfn "+urDoctorQuote(self.executable)+" "+urDoctorQuote(path))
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

// A Windows release holds git's helpers as copies of ur.exe, and winget links each by its own alias (§4.10). One that
// is gone, or was left from another release, is told, and the person installs the release whole.
func (self *urDoctor) helperCopy(target os.FileInfo, name string) urDoctorFinding {
	name += ".exe"
	path := filepath.Join(filepath.Dir(self.executable), name)
	actual, err := os.Stat(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return urDoctorFailure(name + " is missing beside ur.exe, and git runs it by that name. Reinstall ur.")
	case err != nil || !actual.Mode().IsRegular():
		return urDoctorFailure("Cannot read " + path + ". Reinstall ur.")
	case os.SameFile(actual, target):
		return urDoctorFinding{message: name + " names this ur"}
	}
	same := actual.Size() == target.Size()
	if same {
		if same, err = urDoctorSameContent(path, self.executable); err != nil {
			return urDoctorFailure("Cannot read " + path + ". Reinstall ur.")
		}
	}
	if !same {
		return urDoctorFailure(name + " is not a copy of this ur. Check " + path + " and reinstall ur.")
	}
	return urDoctorFinding{message: name + " is a copy of this ur"}
}

// Whether two files hold the same bytes, read by their digests, since a release's program is large.
func urDoctorSameContent(paths ...string) (bool, error) {
	digests := map[[sha256.Size]byte]bool{}
	for _, path := range paths {
		digest, err := func() ([sha256.Size]byte, error) {
			file, err := os.Open(path)
			if err != nil {
				return [sha256.Size]byte{}, err
			}
			defer file.Close()
			hash := sha256.New()
			if _, err := io.Copy(hash, file); err != nil {
				return [sha256.Size]byte{}, err
			}
			return [sha256.Size]byte(hash.Sum(nil)), nil
		}()
		if err != nil {
			return false, err
		}
		digests[digest] = true
	}
	return len(digests) == 1, nil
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
	helper := self.link
	if u.host.goos == "windows" {
		command = "ur.exe"
		helper = self.helperCopy
	}
	for _, name := range []string{"git-remote-ur", "git-credential-ur"} {
		found = append(found, helper(target, name))
	}
	dirs := filepath.SplitList(self.cli.getenv("PATH"))
	dirs = append(dirs, u.settings.ScriptBinDirectory, filepath.Dir(u.settings.PackageBinPath))
	copies := []string{}
	places := []string{}
	removals := []string{}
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
		places = append(places, path)
		source := ""
		if path == u.settings.PackageBinPath {
			source = " (package)"
		} else if dir == u.settings.ScriptBinDirectory {
			source = " (script)"
		}
		copies = append(copies, path+source)
		if !os.SameFile(info, target) {
			removals = append(removals, self.removal(ctx, path, source))
		}
	}
	if len(copies) > 1 || !firstMatches {
		words := "This computer has one ur, and it isn't this one: "
		if len(copies) > 1 {
			words = fmt.Sprintf("%d ur on this computer: ", len(copies))
		}
		words += strings.Join(copies, ", ") + ". " + self.named(places)
		if !firstMatches {
			words += " Your shell finds " + places[0] + " first, not " + self.executable + "."
		}
		found = append(found, urDoctorFailure(strings.TrimSpace(words+" "+strings.Join(removals, " "))))
	}
	return found
}

// How the person takes away an extra ur: by the manager that owns it, or by install.sh's own way back. Doctor removes
// no binary and no package.
func (self *urDoctor) removal(ctx context.Context, path string, source string) string {
	u := self.updater
	if source == " (script)" {
		return "To keep the other, see what uninstall.sh --dry-run removes of " + path + "."
	}
	owner, err := u.packageOwner(ctx, path)
	if err != nil || owner == nil {
		return "Check where " + path + " came from before you remove it."
	}
	if !u.urnetworkPackage(owner) {
		return path + " belongs to the package " + owner.name + ", which isn't URnetwork's."
	}
	return "To remove " + path + ", run sudo " + urUpdateQuote(u.packageRemoval(owner)) + "."
}

// Which ur each instance's unit and harnesses name, so the person keeps that one.
func (self *urDoctor) named(places []string) string {
	users := map[string][]string{}
	add := func(place string, user string) {
		if slices.Contains(places, place) && !slices.Contains(users[place], user) {
			users[place] = append(users[place], user)
		}
	}
	for _, name := range self.instances() {
		if plan, err := unitPlanFor(self.env.standing(name, self.executable), name, self.executable, 0); err == nil && plan.path != "" {
			if data, err := urReleaseReadBounded(plan.path, self.cli.ingest.HarnessConfigByteCount); err == nil {
				add(urDoctorUnitExecutable(data), "the unit")
			}
		}
		if state, err := self.cli.stateDirectory(name); err == nil {
			seals, _, _ := mcp.ReadHarnessSeals(state, self.cli.ingest.HarnessConfigByteCount)
			for _, seal := range seals {
				add(seal.UrPath, seal.Harness)
			}
		}
	}
	lines := []string{}
	for _, place := range places {
		if len(users[place]) == 0 {
			continue
		}
		verb := " names "
		if len(users[place]) > 1 {
			verb = " name "
		}
		text := strings.Join(users[place], " and ")
		lines = append(lines, strings.ToUpper(text[:1])+text[1:]+verb+place+".")
	}
	if len(lines) == 0 {
		return "No unit or harness names one of them."
	}
	return strings.Join(lines, " ")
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
	// a check that fails, as each one does while ur.io is out of reach, is no good check, however recent it is
	if !disabled && !state.CheckedAt.IsZero() {
		if state.GoodAt.IsZero() {
			found = append(found, urDoctorFailure("Updates: no check has passed yet. Run ur update --check."))
		} else if age := now.Sub(state.GoodAt); age > self.settings.updateAge {
			found = append(found, urDoctorFailure(fmt.Sprintf("Updates: the last good check was %d days ago. Run ur update --check.", int(age.Hours()/24))))
		}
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
					finding := urDoctorFailure("An update was cut off. Verify no updater is running, then run sudo rm " + step.argv[1] + " " + urDoctorQuote(step.argv[2]) + " and ur update --check.")
					finding.command = "rm " + step.argv[1] + " " + urDoctorQuote(step.argv[2])
					found = append(found, finding)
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
		} else if !probe.Verified {
			// an interception shows by this alone at a host the table pins no issuer for
			findings = append(findings, urDoctorFailure("The certificate of "+probe.Entry.Host+" is not trusted here: something may open the connection. Check the proxy."))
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
