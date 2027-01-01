//go:build darwin

// Installing and removing ur tun's root helper on macOS (§17.11.1): ur tun helper install and remove, and the question
// ur tun itself asks where there is none.
//
//	asks     one yes on /dev/tty, No by default, then sudo's own question. Never an agent: a caller below one is refused
//	root     plain system commands, each under sudo and each shown by --dry-run. ur itself never runs as root (§45.2)
//	program  its bytes go to root's folder through a pipe from ur, which read them, so root opens no file of the
//	         person's. ur then reads root's copy back, which only root can change, and holds it to our signature where
//	         this ur has it. Only then does it take the program's name
//	caller   the helper answers only an ur that we signed. One's own build has no signature of ours, so its install writes
//	         own-build behind the person's number: only root can, so no program in the account can do it alone
//	unit     one plist for each person: launchd listens on a socket of theirs alone, mode 0600, and starts the helper for
//	         each connection, as it does sshd (inetdCompatibility). With no tunnel up nothing of it runs

package cli

import (
	"bytes"
	"context"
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

func init() {
	urTunHelperPlatform = newUrTunHelperMac
}

// The helper's program as each release has it, beside ur, and as root keeps it.
const (
	urTunHelperName       = "ur-tun-helper"
	urTunHelperFolder     = "/Library/PrivilegedHelperTools"
	urTunHelperUnitFolder = "/Library/LaunchDaemons"
	urTunHelperLogFolder  = "/var/log"
)

// What codesign holds a program of ours to, by its identifier.
func urTunHelperRequirement(identifier string) string {
	return `=identifier "` + identifier + `" and anchor apple generic and certificate leaf[subject.OU] = "6BGU69Q742"`
}

// The plist: the program, the person's number, their socket and the log. 384 is 0600, since a plist has no octal. At
// most 8 run at once, so that no program of the person's starts root's without end. launchd.plist(5) doesn't have that
// key, and Apple's own ssh.plist does.
const urTunHelperPlist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>%[1]s.%[2]d</string>
	<key>AssociatedBundleIdentifiers</key>
	<string>network.ur.cli</string>
	<key>ProgramArguments</key>
	<array>
		<string>%[3]s/%[1]s</string>
		<string>%[2]d</string>%[6]s
	</array>
	<key>Sockets</key>
	<dict>
		<key>Listeners</key>
		<dict>
			<key>SockPathName</key>
			<string>%[4]s</string>
			<key>SockPathOwner</key>
			<integer>%[2]d</integer>
			<key>SockPathMode</key>
			<integer>384</integer>
		</dict>
	</dict>
	<key>inetdCompatibility</key>
	<dict>
		<key>Wait</key>
		<false/>
		<key>Instances</key>
		<integer>8</integer>
	</dict>
	<key>StandardErrorPath</key>
	<string>%[5]s/%[1]s.%[2]d.log</string>
</dict>
</plist>
`

// Only positive evidence of a local build permits the broader caller policy.
var errUrTunHelperLocalBuild = errors.New("local build of ur")

// The helper on this Mac for one person.
type urTunHelperMac struct {
	tools *urSystemTools
	// Populated on a plan-specific copy so a later installation verifies its own executable.
	verifiedPath string
	localBuild   bool
	uid          int
	// Runs argv with input as its standard input, sudo's question on the terminal.
	run func(ctx context.Context, argv []string, input []byte) error
	// Calls the helper for its number.
	build func() (int, error)
	// Whether the account asking may administer this Mac: sudo refuses any other.
	administers func() bool
	// ur's own program, links followed.
	executable func() (string, error)
	// The file system's root, a test's folder.
	root string
}

func newUrTunHelperMac(account string) (urTunHelperPlace, error) {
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
	return &urTunHelperMac{
		tools: urTools,
		uid:   uid,
		run:   urTunHelperMacRun(urTools),
		build: func() (int, error) {
			conn, welcome, _, err := urTunHelperCall(urTunHelperSocketPath(uid), false, defaultUrTunSettings().PlatformTimeout)
			if err != nil {
				return 0, err
			}
			conn.Close()
			return welcome.Build, nil
		},
		administers: func() bool {
			// the group admin
			groups, err := os.Getgroups()
			return err == nil && slices.Contains(groups, 80)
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

func urTunHelperMacRun(tools *urSystemTools) func(ctx context.Context, argv []string, input []byte) error {
	return func(ctx context.Context, argv []string, input []byte) error {
		command, err := tools.command(ctx, argv)
		if err != nil {
			return err
		}
		command.Stdin = bytes.NewReader(input)
		if filepath.Base(argv[0]) == "sudo" {
			// what goes wrong as root is the person's to read. The questions ur asks for itself aren't
			command.Stderr = os.Stderr
		}
		err = command.Run()
		var exit *exec.ExitError
		if argv[0] != "codesign" || !errors.As(err, &exit) || exit.ExitCode() <= 0 || argv[len(argv)-2] != urTunHelperRequirement("network.ur.cli") {
			return err
		}
		// Distinguish unsigned and valid ad-hoc builds from a damaged release or an unavailable verifier.
		path := argv[len(argv)-1]
		display, displayErr := tools.command(ctx, []string{"codesign", "--display", "--verbose=2", path})
		if displayErr != nil {
			return displayErr
		}
		output, displayErr := display.CombinedOutput()
		if displayErr == nil && slices.Contains(strings.Split(string(output), "\n"), "Signature=adhoc") {
			verify, verifyErr := tools.command(ctx, []string{"codesign", "--verify", "--strict", path})
			if verifyErr == nil {
				verifyErr = verify.Run()
			}
			if verifyErr != nil {
				return verifyErr
			}
			return errUrTunHelperLocalBuild
		}
		if errors.As(displayErr, &exit) && exit.ExitCode() == 1 && strings.TrimSpace(string(output)) == path+": code object is not signed at all" {
			return errUrTunHelperLocalBuild
		}
		return err
	}
}

func (self *urTunHelperMac) label() string {
	return fmt.Sprintf("%s.%d", urTunHelperLabel, self.uid)
}

func (self *urTunHelperMac) program() string {
	return filepath.Join(self.root, urTunHelperFolder, urTunHelperLabel)
}

func (self *urTunHelperMac) unit() string {
	return filepath.Join(self.root, urTunHelperUnitFolder, self.label()+".plist")
}

func (self *urTunHelperMac) Installed() bool {
	_, err := os.Lstat(self.unit())
	return err == nil
}

// A failure to determine identity aborts the plan before any privileged operation.
func (self *urTunHelperMac) prepareInstall(ctx context.Context) (urTunHelperPlace, error) {
	if self.verifiedPath != "" {
		return self, nil
	}
	executable, err := self.executable()
	if err != nil {
		return nil, err
	}
	err = self.run(ctx, []string{"codesign", "--verify", "--strict", "-R", urTunHelperRequirement("network.ur.cli"), executable}, nil)
	if err != nil && !errors.Is(err, errUrTunHelperLocalBuild) {
		return nil, fmt.Errorf("could not verify the identity of ur: %w", err)
	}
	plan := *self
	plan.verifiedPath = executable
	plan.localBuild = err != nil
	return &plan, nil
}

// The approval warning follows the same decision as staged verification and the plist.
func (self *urTunHelperMac) OwnBuild(context.Context) bool { return self.localBuild }

// The plist that this ur writes.
func (self *urTunHelperMac) unitText(ctx context.Context) []byte {
	callers := ""
	if self.OwnBuild(ctx) {
		callers = "\n\t\t<string>own-build</string>"
	}
	return []byte(fmt.Sprintf(urTunHelperPlist, urTunHelperLabel, self.uid, urTunHelperFolder, urTunHelperSocketPath(self.uid), urTunHelperLogFolder, callers))
}

func (self *urTunHelperMac) Fits(ctx context.Context) bool {
	plan, err := self.prepareInstall(ctx)
	if err != nil {
		return false
	}
	held, err := os.ReadFile(self.unit())
	return err == nil && bytes.Equal(held, plan.(*urTunHelperMac).unitText(ctx))
}

func (self *urTunHelperMac) Administers() bool {
	return self.administers()
}

func (self *urTunHelperMac) Build() (int, error) {
	return self.build()
}

func (self *urTunHelperMac) Run(ctx context.Context, silent bool, step *urTunHelperStep) error {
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
func (self *urTunHelperMac) InstallSteps(ctx context.Context) ([]*urTunHelperStep, error) {
	plan, err := self.prepareInstall(ctx)
	if err != nil {
		return nil, err
	}
	self = plan.(*urTunHelperMac)
	program, err := os.ReadFile(filepath.Join(filepath.Dir(self.verifiedPath), urTunHelperName))
	if err != nil {
		return nil, fmt.Errorf("this ur came without its tunnel helper: %w", err)
	}
	// an ur we signed brings a helper we signed; one's own build brings one's own
	signed := !self.OwnBuild(ctx)
	folder, staged := filepath.Join(self.root, urTunHelperFolder), self.program()+".new"
	steps := []*urTunHelperStep{
		{argv: []string{"mkdir", "-p", folder}},
		{own: "checks that only root can write to the folders of the program and the unit", check: func(ctx context.Context) error {
			return self.rootsFolders()
		}},
		{argv: []string{"tee", staged}, input: program},
		{own: "checks that root's copy is this ur's helper" + map[bool]string{true: ", signed by URnetwork", false: ""}[signed], check: func(ctx context.Context) error {
			copied, err := os.ReadFile(staged)
			if err != nil || !bytes.Equal(copied, program) {
				return errors.New("root's copy of the helper is not what ur wrote: nothing uses it")
			}
			if !signed {
				return nil
			}
			if err := self.run(ctx, []string{"codesign", "--verify", "--strict", "-R", urTunHelperRequirement(urTunHelperLabel), staged}, nil); err != nil {
				return errors.New("the helper beside this ur is not signed by URnetwork: nothing uses it")
			}
			return nil
		}},
		{argv: []string{"chmod", "755", staged}},
		{argv: []string{"mv", "-f", staged, self.program()}},
	}
	if !self.Fits(ctx) || !self.loaded(ctx) {
		steps = append(steps, self.unloadSteps(ctx)...)
		steps = append(steps, &urTunHelperStep{argv: []string{"tee", self.unit()}, input: self.unitText(ctx)},
			&urTunHelperStep{argv: []string{"launchctl", "bootstrap", "system", self.unit()}})
	}
	return urTunHelperFullSteps(self.tools, steps)
}

// The steps that take this person's helper away, and with the last person's the program.
func (self *urTunHelperMac) RemoveSteps(ctx context.Context) ([]*urTunHelperStep, error) {
	steps := append(self.unloadSteps(ctx), &urTunHelperStep{argv: []string{"rm", "-f", self.unit(),
		filepath.Join(self.root, urTunHelperLogFolder, self.label()+".log")}})
	units, err := filepath.Glob(filepath.Join(self.root, urTunHelperUnitFolder, urTunHelperLabel+".*.plist"))
	if err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(units, func(unit string) bool { return unit != self.unit() }) {
		steps = append(steps, &urTunHelperStep{argv: []string{"rm", "-f", self.program()}})
	}
	return urTunHelperFullSteps(self.tools, steps)
}

// Whether launchd knows the unit, which anybody may ask.
func (self *urTunHelperMac) loaded(ctx context.Context) bool {
	return self.run(ctx, []string{"launchctl", "print", "system/" + self.label()}, nil) == nil
}

func (self *urTunHelperMac) unloadSteps(ctx context.Context) []*urTunHelperStep {
	if !self.loaded(ctx) {
		return nil
	}
	return []*urTunHelperStep{{argv: []string{"launchctl", "bootout", "system/" + self.label()}}}
}

func (self *urTunHelperMac) RootsAlone() error {
	if err := self.rootsFolders(); err != nil {
		return err
	}
	if err := self.rootsAlone(self.program(), 0); err != nil {
		return err
	}
	return self.rootsAlone(self.unit(), 0)
}

func (self *urTunHelperMac) rootsFolders() error {
	for _, folder := range []string{"/Library", urTunHelperFolder, urTunHelperUnitFolder} {
		if err := self.rootsAlone(filepath.Join(self.root, folder), fs.ModeDir); err != nil {
			return err
		}
	}
	return nil
}

// Refuses a folder or a file that anybody but root can change: what root runs from there would be theirs to choose.
func (self *urTunHelperMac) rootsAlone(path string, kind fs.FileMode) error {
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

// What a helper that doesn't answer may be: launchd listens for one that is installed and allowed.
func (self *urTunHelperMac) Silent(err error) string {
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED) {
		return "macOS doesn't start it: look for it in System Settings, General, Login Items & Extensions, or run ur tun helper install"
	}
	if errors.Is(err, errUrTunHelperNotOurs) {
		return "It answers only an ur signed by URnetwork. For this one, run ur tun helper install"
	}
	return strings.TrimSpace(err.Error()) + ". Its log is " + filepath.Join(urTunHelperLogFolder, self.label()+".log")
}
