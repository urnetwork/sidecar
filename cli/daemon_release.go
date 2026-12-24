// The release a daemon leaves in its instance's state, <state>/release.json (§5.8, §18.4): which ur last ran it, from
// where, and whether it restarts when it is asked to. A computer can hold more than one ur, install.sh's, a package's
// and the URnetwork app's own (cmd_app_daemon.go), over the one state of an instance.
//
//	older     an older release does not open what a newer one wrote: it could misread it. Such a daemon ends before it
//	          opens a network, and the ur that would spawn it says why. The path the newer one ran from is no such
//	          case: there `ur update --rollback` or the package manager put the older one, as the person chose. Nor is
//	          `ur daemon --allow-older`, by hand
//	format    a state in a format this ur does not know is opened by none of these: the ur says so and changes nothing
//	source    a build from source names no release: it checks nothing and leaves the record as it is
//
// Written under the instance's lock, whole.

package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/urnetwork/sidecar"
)

// The record's name in <state>, and its cap.
const (
	urDaemonReleaseName         = "release.json"
	urDaemonReleaseMaxByteCount = 16 * 1024
)

// The format of what a daemon keeps in <state>. A release that writes there what the one before it cannot read raises it;
// a new field of sidecar.json is such a change (state_json_test.go holds the list).
const urDaemonStateFormat = 2

// A release as ur.io and the archives name it: a binary carries a + before its code, and they a -.
func urReleaseName(version string) string {
	return strings.Replace(version, "+", "-", 1)
}

// Whether both name releases and a is the older.
func urReleaseOlder(a string, b string) bool {
	aVersion, aErr := parseUrUpdateVersion(urReleaseName(a))
	bVersion, bErr := parseUrUpdateVersion(urReleaseName(b))
	return aErr == nil && bErr == nil && aVersion.compare(bVersion) < 0
}

// What ur says where the URnetwork app runs the instance's daemon in its own process and is of another release: only one
// release can use the instance's state at a time.
func urAppOtherReleaseText(appVersion string, version string) string {
	named := func(version string) string {
		if version == "" {
			return "a build from source"
		}
		return urReleaseName(version)
	}
	text := fmt.Sprintf("The URnetwork app runs ur %s on this computer, and this ur is %s. ", named(appVersion), named(version))
	switch {
	case urReleaseOlder(version, appVersion):
		return text + "Update this ur: ur update"
	case urReleaseOlder(appVersion, version):
		return text + "Update the app, or quit it and run ur again."
	}
	return text + "They work together only as the same release. Quit the app and run ur again."
}

// The release that last ran an instance's daemon.
type urDaemonRelease struct {
	// As the binary carries it.
	Version string `json:"version"`
	// The path it is started by, whose program an update replaces.
	Path string `json:"path"`
	// The URnetwork app ran it in its own process, so Path is the app's program.
	App bool `json:"app,omitempty"`
	// Its unit runs it.
	Unit bool `json:"unit,omitempty"`
	// It restarts when it is asked to (daemon_update.go). One run by hand does not.
	Restarts bool `json:"restarts,omitempty"`
	// Its urDaemonStateFormat, zero for none.
	Format int `json:"format,omitempty"`
}

// The record in stateDirectory, nil for none, and for one a crash left broken, which would otherwise keep every ur from
// running. One that cannot be read is an error.
func readUrDaemonRelease(stateDirectory string) (*urDaemonRelease, error) {
	path := filepath.Join(stateDirectory, urDaemonReleaseName)
	data, err := urReleaseReadBounded(path, urDaemonReleaseMaxByteCount)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%s cannot be read: %w", path, err)
	}
	release := &urDaemonRelease{}
	if err := json.Unmarshal(data, release); err != nil {
		return nil, nil
	}
	return release, nil
}

// Keeps release in stateDirectory, whole: a temporary file beside it, then one rename.
func writeUrDaemonRelease(stateDirectory string, release *urDaemonRelease) error {
	data, err := json.Marshal(release)
	if err != nil {
		return err
	}
	temporary, err := os.CreateTemp(stateDirectory, "."+urDaemonReleaseName+".*")
	if err != nil {
		return err
	}
	defer os.Remove(temporary.Name())
	if _, err = temporary.Write(append(data, '\n')); err == nil {
		err = temporary.Sync()
	}
	if err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(temporary.Name(), filepath.Join(stateDirectory, urDaemonReleaseName))
}

// A newer release last ran the instance, from another path or in a format this one does not know.
type urNewerStateError struct {
	instance string
	// the newer release and its path
	release *urDaemonRelease
	// this one
	version string
}

func (self *urNewerStateError) Error() string {
	if self.release.App {
		return fmt.Sprintf("The URnetwork app last ran ur %s on this computer, and this ur is the older %s: nothing was changed. Update this ur: ur update",
			urReleaseName(self.release.Version), urReleaseName(self.version))
	}
	if !self.release.readable() {
		return fmt.Sprintf("ur %s last ran the daemon of instance %s, and this ur, %s, cannot read what it wrote: nothing was changed; install ur %s or a newer one again",
			self.release.Version, self.instance, self.version, self.release.Version)
	}
	return fmt.Sprintf("ur %s at %s last ran the daemon of instance %s, and this ur is the older %s: update it, or run that one",
		self.release.Version, self.release.Path, self.instance, self.version)
}

// Whether version, started by path, may run the instance whose state release last ran: a *urNewerStateError where not.
func (self *urDaemonRelease) allows(instance string, version string, path string) error {
	if self.readable() && (self == nil || !urReleaseOlder(version, self.Version) || self.Path == path) {
		return nil
	}
	return &urNewerStateError{instance: instance, release: self, version: version}
}

// Whether this ur knows the format of the state the release wrote.
func (self *urDaemonRelease) readable() bool {
	return self == nil || self.Format <= urDaemonStateFormat
}

// The path this process's ur is started by, for the record.
func urDaemonReleasePath() (string, error) {
	executable, err := urCommandExecutable()
	if err != nil {
		return "", err
	}
	return urStableCommandPath(executable)
}

// Whether this ur may start the instance's daemon.
func (self *urCli) checkDaemonRelease() error {
	if sidecar.Version == "" {
		return nil
	}
	stateDirectory, err := self.stateDirectory(self.instance)
	if err != nil {
		return err
	}
	release, err := readUrDaemonRelease(stateDirectory)
	if err != nil {
		return err
	}
	path, err := urDaemonReleasePath()
	if err != nil {
		return err
	}
	return release.allows(self.instance, sidecar.Version, path)
}

// The daemon's own check once it holds the instance's lock, and its record: allowOlder is the person's word for an
// older release, which reads no newer format for it. app is the URnetwork app, whose process runs the daemon.
func takeUrDaemonRelease(stateDirectory string, instance string, version string, app bool, unit bool, autoSpawned bool, allowOlder bool) error {
	if version == "" {
		return nil
	}
	pathOf := urDaemonReleasePath
	if app {
		pathOf = urInAppProgramPath
	}
	path, err := pathOf()
	if err != nil {
		return err
	}
	last, err := readUrDaemonRelease(stateDirectory)
	if err != nil && !allowOlder {
		return err
	}
	if err := last.allows(instance, version, path); err != nil && !(allowOlder && last.readable()) {
		return err
	}
	return writeUrDaemonRelease(stateDirectory, &urDaemonRelease{
		Version: version, Path: path, App: app, Unit: unit, Restarts: unit || autoSpawned, Format: urDaemonStateFormat,
	})
}

// Whether executable is the ur the URnetwork app came with, whose package or bundle alone updates it.
func urAppShipped(goos string, executable string, settings *urUpdateSettings) bool {
	switch goos {
	case "linux":
		for _, path := range settings.AppBinPaths {
			if executable == path {
				return true
			}
			if target, err := filepath.EvalSymlinks(path); err == nil && target == executable {
				return true
			}
		}
	case "darwin":
		return strings.HasSuffix(executable, settings.AppBundleSuffix)
	case "windows":
		info, err := os.Stat(filepath.Join(filepath.Dir(executable), settings.AppProgramName))
		return err == nil && info.Mode().IsRegular()
	}
	return false
}
