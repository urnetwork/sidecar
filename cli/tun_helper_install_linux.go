//go:build linux

// Installing and removing ur tun's root helper on Linux with systemd (§17.11.1): ur tun helper install and remove, and the
// question ur tun itself asks where there is none.
//
//	package  the deb, rpm and Arch packages bring the program and both unit templates, switched off: installing is switching
//	         one person's socket on, and removing is switching it off
//	else     the program lies beside ur. Its bytes go to root's folder through a pipe from ur, which read them, so root
//	         opens no file of the person's. ur then reads root's copy back, and only then does it take the program's name
//	folder   /usr/local/libexec, for programs that only another one runs. SELinux lets systemd start them there
//	unit     one socket for each person, theirs alone, mode 0600. systemd starts a run of the helper for each connection.
//	         With no tunnel up nothing of it runs
//	caller   any program of the account, since one of them can put its code into ur's process here

package cli

import (
	"bytes"
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

// The unit templates, as the packages have them.
//
//go:embed ur-tun-helper/units
var urTunHelperUnits embed.FS

func init() {
	urTunHelperSays.installed = ""
	if urTunHelperSystemd() {
		urTunHelperPlatform = newUrTunHelperLinux
	}
}

const (
	urTunHelperName              = "ur-tun-helper"
	urTunHelperFolder            = "/usr/local/libexec/urnetwork"
	urTunHelperUnitFolder        = "/etc/systemd/system"
	urTunHelperPackageFolder     = "/usr/libexec/urnetwork"
	urTunHelperPackageUnitFolder = "/usr/lib/systemd/system"
)

// The helper on this computer for one person.
type urTunHelperLinux struct {
	tools *urSystemTools
	// Ask the running manager for the effective fragment, including runtime overrides.
	unitProperties func(context.Context, string) ([]byte, error)
	uid            int
	// Runs argv with input as its standard input, sudo's question on the terminal.
	run func(ctx context.Context, argv []string, input []byte) error
	// Calls the helper for its number.
	build func() (int, error)
	// Whether the account asking may administer this computer: sudo refuses any other.
	administers func() bool
	// ur's own program, links followed.
	executable func() (string, error)
	// The file system's root, a test's folder.
	root string
}

func newUrTunHelperLinux(account string) (urTunHelperPlace, error) {
	uid := os.Getuid()
	if account != "" {
		found, err := user.Lookup(account)
		if err != nil {
			return nil, fmt.Errorf("no account %s on this computer", account)
		}
		if uid, err = strconv.Atoi(found.Uid); err != nil {
			return nil, err
		}
	}
	return &urTunHelperLinux{
		tools:          urTools,
		uid:            uid,
		unitProperties: urTunHelperLinuxProperties(urTools),
		run:            urTunHelperLinuxRun(urTools),
		build: func() (int, error) {
			conn, welcome, _, err := urTunHelperCall(urTunHelperSocketPath(uid), false, defaultUrTunSettings().PlatformTimeout)
			if err != nil {
				return 0, err
			}
			conn.Close()
			return welcome.Build, nil
		},
		administers: func() bool {
			groups, _ := os.Getgroups()
			return os.Geteuid() == 0 || slices.ContainsFunc(groups, func(id int) bool {
				group, err := user.LookupGroupId(strconv.Itoa(id))
				return err == nil && slices.Contains([]string{"sudo", "wheel", "admin"}, group.Name)
			})
		},
		executable: func() (string, error) {
			path, err := urRunningExecutable()
			if err != nil {
				return "", err
			}
			return filepath.EvalSymlinks(path)
		},
	}, nil
}

func urTunHelperLinuxProperties(tools *urSystemTools) func(ctx context.Context, name string) ([]byte, error) {
	return func(ctx context.Context, name string) ([]byte, error) {
		command, err := tools.command(ctx, []string{"systemctl", "show", "--all", "--property=FragmentPath,DropInPaths,NeedDaemonReload", name})
		if err != nil {
			return nil, err
		}
		return command.Output()
	}
}

func urTunHelperLinuxRun(tools *urSystemTools) func(ctx context.Context, argv []string, input []byte) error {
	return func(ctx context.Context, argv []string, input []byte) error {
		command, err := tools.command(ctx, argv)
		if err != nil {
			return err
		}
		command.Stdin, command.Stderr = bytes.NewReader(input), os.Stderr
		return command.Run()
	}
}

func (self *urTunHelperLinux) socket() string {
	return fmt.Sprintf("%s@%d.socket", urTunHelperName, self.uid)
}

func (self *urTunHelperLinux) program() string {
	return filepath.Join(self.root, urTunHelperFolder, urTunHelperName)
}

// Any vendor component selects the package path. Incomplete packages must be repaired first.
func (self *urTunHelperLinux) packaged() bool {
	for _, path := range []string{filepath.Join(urTunHelperPackageFolder, urTunHelperName), filepath.Join(urTunHelperPackageUnitFolder, urTunHelperName+"@.service"), filepath.Join(urTunHelperPackageUnitFolder, urTunHelperName+"@.socket")} {
		if _, err := os.Lstat(filepath.Join(self.root, path)); !errors.Is(err, os.ErrNotExist) {
			return true
		}
	}
	return false
}

// Refuse unrecognized templates, overrides and drop-ins. No other account's units are migrated or removed.
func (self *urTunHelperLinux) checkUnits(ctx context.Context, packaged bool) error {
	folder, program := urTunHelperUnitFolder, self.program()
	if packaged {
		folder, program = urTunHelperPackageUnitFolder, filepath.Join(self.root, urTunHelperPackageFolder, urTunHelperName)
	}
	if err := self.rootsFoldersFor(filepath.Dir(program), filepath.Join(self.root, folder)); err != nil {
		return err
	}
	if err := self.rootsAlone(program, 0); err != nil {
		return err
	}
	if info, err := os.Stat(program); err != nil || info.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("%s is not executable", program)
	}
	units, err := self.units(packaged)
	if err != nil {
		return err
	}
	for name, want := range units {
		path := filepath.Join(self.root, folder, name)
		if err := self.rootsAlone(path, 0); err != nil {
			return err
		}
		if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, want) {
			return fmt.Errorf("unexpected tunnel helper unit at %s", path)
		}
		instance := self.socket()
		if strings.HasSuffix(name, ".service") {
			instance = fmt.Sprintf("%s@0-%d.service", urTunHelperName, self.uid)
		}
		for _, dir := range []string{urTunHelperUnitFolder, "/run/systemd/system", "/usr/local/lib/systemd/system", urTunHelperPackageUnitFolder} {
			for _, entry := range []string{name, instance, name + ".d", instance + ".d"} {
				if entry == name && dir == folder {
					continue
				}
				candidate := filepath.Join(self.root, dir, entry)
				if _, err := os.Lstat(candidate); !errors.Is(err, os.ErrNotExist) {
					return fmt.Errorf("conflicting systemd unit at %s", candidate)
				}
			}
		}
		if self.unitProperties != nil {
			data, err := self.unitProperties(ctx, instance)
			if err != nil {
				return fmt.Errorf("cannot check %s: %w", instance, err)
			}
			lines := strings.Split(string(data), "\n")
			if !slices.Contains(lines, "FragmentPath="+path) || !slices.Contains(lines, "DropInPaths=") || !slices.Contains(lines, "NeedDaemonReload=no") {
				return fmt.Errorf("systemd does not use %s unchanged for %s", path, instance)
			}
		}
	}
	return nil
}

// What systemctl enable makes for a person's socket.
func (self *urTunHelperLinux) wanted(socket string) string {
	return filepath.Join(self.root, urTunHelperUnitFolder, "sockets.target.wants", socket)
}

func (self *urTunHelperLinux) Installed() bool {
	_, err := os.Lstat(self.wanted(self.socket()))
	return err == nil
}

// Nobody signs a program for Linux in a way that the helper could ask for.
func (self *urTunHelperLinux) OwnBuild(ctx context.Context) bool {
	return false
}

// A package ships the embedded templates unchanged. A manual install uses /usr/local.
func (self *urTunHelperLinux) units(packaged bool) (map[string][]byte, error) {
	units := map[string][]byte{}
	for _, kind := range []string{"@.service", "@.socket"} {
		unit, err := urTunHelperUnits.ReadFile("ur-tun-helper/units/" + urTunHelperName + kind)
		if err != nil {
			return nil, err
		}
		if !packaged {
			unit = bytes.ReplaceAll(unit, []byte("="+urTunHelperPackageFolder+"/"), []byte("="+urTunHelperFolder+"/"))
		}
		units[urTunHelperName+kind] = unit
	}
	return units, nil
}

func (self *urTunHelperLinux) Fits(ctx context.Context) bool {
	return self.checkUnits(ctx, self.packaged()) == nil
}

func (self *urTunHelperLinux) Administers() bool {
	return self.administers()
}

func (self *urTunHelperLinux) Build() (int, error) {
	return self.build()
}

func (self *urTunHelperLinux) Run(ctx context.Context, silent bool, step *urTunHelperStep) error {
	if step.check != nil {
		return step.check(ctx)
	}
	argv := urTunHelperArgv(silent, step)
	if err := self.run(ctx, argv, step.input); err != nil {
		return fmt.Errorf("%s: %w", urUpdateQuote(argv), err)
	}
	return nil
}

// The steps that put the helper in place, or this ur's in an older one's.
func (self *urTunHelperLinux) InstallSteps(ctx context.Context) ([]*urTunHelperStep, error) {
	on := []*urTunHelperStep{
		{argv: []string{"systemctl", "enable", self.socket()}},
		// started, and anew where its unit has changed
		{argv: []string{"systemctl", "restart", self.socket()}},
	}
	if self.packaged() {
		if err := self.checkUnits(ctx, true); err != nil {
			return nil, err
		}
		return urTunHelperFullSteps(self.tools, on)
	}
	executable, err := self.executable()
	if err != nil {
		return nil, err
	}
	program, err := os.ReadFile(filepath.Join(filepath.Dir(executable), urTunHelperName))
	if err != nil {
		return nil, fmt.Errorf("this ur came without its tunnel helper: %w", err)
	}
	units, err := self.units(false)
	if err != nil {
		return nil, err
	}
	folder, staged := filepath.Join(self.root, urTunHelperFolder), self.program()+".new"
	steps := []*urTunHelperStep{
		{argv: []string{"install", "-d", "-m", "755", folder}},
		{own: "checks that only root can write to the folders of the program and the units", check: func(ctx context.Context) error {
			return self.rootsFolders()
		}},
		{argv: []string{"tee", staged}, input: program},
		{own: "checks that root's copy is this ur's helper", check: func(ctx context.Context) error {
			if copied, err := os.ReadFile(staged); err != nil || !bytes.Equal(copied, program) {
				return errors.New("root's copy of the helper is not what ur wrote: nothing uses it")
			}
			return nil
		}},
		{argv: []string{"chmod", "755", staged}},
		{argv: []string{"mv", "-f", staged, self.program()}},
	}
	for _, name := range []string{urTunHelperName + "@.service", urTunHelperName + "@.socket"} {
		steps = append(steps, &urTunHelperStep{argv: []string{"tee", filepath.Join(self.root, urTunHelperUnitFolder, name)}, input: units[name]})
	}
	return urTunHelperFullSteps(self.tools, append(append(steps, &urTunHelperStep{argv: []string{"systemctl", "daemon-reload"}}), on...))
}

// The steps that take this person's helper away, and with the last person's what ur put in place.
func (self *urTunHelperLinux) RemoveSteps(ctx context.Context) ([]*urTunHelperStep, error) {
	steps := []*urTunHelperStep{
		{argv: []string{"systemctl", "disable", "--now", self.socket()}},
		// systemd numbers each run, and ends its name with the caller's account
		{argv: []string{"systemctl", "stop", fmt.Sprintf("%s@*-%d.service", urTunHelperName, self.uid)}},
	}
	others, err := filepath.Glob(self.wanted(urTunHelperName + "@*.socket"))
	if err != nil {
		return nil, err
	}
	if slices.ContainsFunc(others, func(other string) bool { return other != self.wanted(self.socket()) }) {
		return urTunHelperFullSteps(self.tools, steps)
	}
	// a package's files are the package's to remove
	units := filepath.Join(self.root, urTunHelperUnitFolder, urTunHelperName)
	return urTunHelperFullSteps(self.tools, append(steps,
		&urTunHelperStep{argv: []string{"rm", "-f", units + "@.socket", units + "@.service", self.program()}},
		&urTunHelperStep{argv: []string{"systemctl", "daemon-reload"}}))
}

func (self *urTunHelperLinux) RootsAlone() error {
	return self.checkUnits(context.Background(), self.packaged())
}

// Every folder on the way to the program and the units, links followed.
func (self *urTunHelperLinux) rootsFolders() error {
	return self.rootsFoldersFor(filepath.Join(self.root, urTunHelperFolder), filepath.Join(self.root, urTunHelperUnitFolder))
}

// Include every directory containing the selected executable and units.
func (self *urTunHelperLinux) rootsFoldersFor(folders ...string) error {
	for _, folder := range folders {
		path, err := filepath.EvalSymlinks(folder)
		if err != nil {
			return err
		}
		for {
			if err := self.rootsAlone(path, fs.ModeDir); err != nil {
				return err
			}
			if path == "/" || path == self.root {
				break
			}
			path = filepath.Dir(path)
		}
	}
	return nil
}

// Refuses a folder or a file that anybody but root can change: what root runs from there would be theirs to choose.
func (self *urTunHelperLinux) rootsAlone(path string, kind fs.FileMode) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	owner := uint32(0)
	if self.root != "" {
		// a test's folder is the test's own
		owner = uint32(os.Getuid())
	}
	if !ok || info.Mode().Type() != kind || stat.Uid != owner || info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s can be changed by others than root", path)
	}
	return nil
}

// What a helper that doesn't answer may be.
func (self *urTunHelperLinux) Silent(err error) string {
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED) {
		return "systemd doesn't listen for it: systemctl status " + self.socket() + " says why, or run ur tun helper install"
	}
	return strings.TrimSpace(err.Error()) + ". journalctl -t " + urTunHelperName + " has what it says"
}
