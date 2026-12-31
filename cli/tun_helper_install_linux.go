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
	"os/exec"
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
	uid int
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
		uid: uid,
		run: func(ctx context.Context, argv []string, input []byte) error {
			command := exec.CommandContext(ctx, argv[0], argv[1:]...)
			command.Stdin, command.Stderr = bytes.NewReader(input), os.Stderr
			return command.Run()
		},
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

func (self *urTunHelperLinux) socket() string {
	return fmt.Sprintf("%s@%d.socket", urTunHelperName, self.uid)
}

func (self *urTunHelperLinux) program() string {
	return filepath.Join(self.root, urTunHelperFolder, urTunHelperName)
}

// Whether a package brought the program and its units.
func (self *urTunHelperLinux) packaged() bool {
	for _, path := range []string{filepath.Join(urTunHelperPackageFolder, urTunHelperName), filepath.Join(urTunHelperPackageUnitFolder, urTunHelperName+"@.socket")} {
		if _, err := os.Lstat(filepath.Join(self.root, path)); err != nil {
			return false
		}
	}
	return true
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

// The two templates by their names, for the program where ur puts it.
func (self *urTunHelperLinux) units() (map[string][]byte, error) {
	units := map[string][]byte{}
	for _, kind := range []string{"@.service", "@.socket"} {
		unit, err := urTunHelperUnits.ReadFile("ur-tun-helper/units/" + urTunHelperName + kind)
		if err != nil {
			return nil, err
		}
		units[urTunHelperName+kind] = bytes.ReplaceAll(unit, []byte("="+urTunHelperPackageFolder+"/"), []byte("="+urTunHelperFolder+"/"))
	}
	return units, nil
}

func (self *urTunHelperLinux) Fits(ctx context.Context) bool {
	units, err := self.units()
	if err != nil {
		return false
	}
	for name, unit := range units {
		if held, err := os.ReadFile(filepath.Join(self.root, urTunHelperUnitFolder, name)); !self.packaged() && (err != nil || !bytes.Equal(held, unit)) {
			return false
		}
	}
	return true
}

func (self *urTunHelperLinux) Administers() bool {
	return self.administers()
}

func (self *urTunHelperLinux) Build() (int, error) {
	return self.build()
}

func (self *urTunHelperLinux) Run(ctx context.Context, sudo []string, step *urTunHelperStep) error {
	if step.check != nil {
		return step.check(ctx)
	}
	argv := append(slices.Clone(sudo), step.argv...)
	if os.Geteuid() == 0 {
		// root needs no sudo, which a server may not have
		argv = step.argv
	}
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
		return on, nil
	}
	executable, err := self.executable()
	if err != nil {
		return nil, err
	}
	program, err := os.ReadFile(filepath.Join(filepath.Dir(executable), urTunHelperName))
	if err != nil {
		return nil, fmt.Errorf("this ur came without its tunnel helper: %w", err)
	}
	units, err := self.units()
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
	return append(append(steps, &urTunHelperStep{argv: []string{"systemctl", "daemon-reload"}}), on...), nil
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
		return steps, nil
	}
	// a package's files are the package's to remove
	units := filepath.Join(self.root, urTunHelperUnitFolder, urTunHelperName)
	return append(steps,
		&urTunHelperStep{argv: []string{"rm", "-f", units + "@.socket", units + "@.service", self.program()}},
		&urTunHelperStep{argv: []string{"systemctl", "daemon-reload"}}), nil
}

func (self *urTunHelperLinux) RootsAlone() error {
	if self.packaged() {
		return nil
	}
	if err := self.rootsFolders(); err != nil {
		return err
	}
	for _, path := range []string{self.program(), filepath.Join(self.root, urTunHelperUnitFolder, urTunHelperName+"@.service"),
		filepath.Join(self.root, urTunHelperUnitFolder, urTunHelperName+"@.socket")} {
		if err := self.rootsAlone(path, 0); err != nil {
			return err
		}
	}
	return nil
}

// Every folder on the way to the program and the units, links followed.
func (self *urTunHelperLinux) rootsFolders() error {
	for _, folder := range []string{urTunHelperFolder, urTunHelperUnitFolder} {
		path, err := filepath.EvalSymlinks(filepath.Join(self.root, folder))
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
