// Package computer gives a test a Linux computer of its own inside the one test container (INTEGRATION.md §10.8 item 16;
// UPD-1 to UPD-13, INST-14 to INST-27): real programs that install into /usr/local, /usr/bin and /var, the real dpkg,
// rpm, dnf and pacman with databases of their own, and a sudo, for a test that is not root, may start no container and
// may not change the machine it runs on.
//
// A computer's root is a folder. A program started in it (Start, Run) sees that folder as /, with the machine's own
// programs and libraries where they always are, and everything it writes lands in the folder. The test follows it and
// all it starts with ptrace, each from a thread of its own, and changes the paths in their system calls; no program
// knows, a static Go binary included, and none needs to be built for it. The computer differs from the machine in what
// the test says: which package manager it has, its /etc/os-release and /etc/hosts, the certificates it trusts, and its
// wall clock.
//
//	person   a program runs as the computer's person, uid 1000. It may write in the home folder, /tmp and /run/user, and
//	         is refused elsewhere, as the kernel would refuse it.
//	others   more people (Others), uid 1001 and on, each with a home, a session folder and units of their own. A command
//	         names who starts it, and none reaches a folder another keeps closed.
//	root     what sudo starts, and nothing else, may write anywhere. sudo here is a script with a policy (Sudo): a
//	         password on the terminal, none, or a refusal.
//	terminal OpenTerminal starts a program at a terminal a test reads and types at.
//	units    with Units, systemctl --user and loginctl really start, keep and stop the person's units. A unit has the
//	         variables of /etc/environment, as systemd gives them, and those of its own file.
//	log      Execs holds every program started, by whom, from where and with what; Writes every path a program asked to
//	         change, and as whom. So a test holds that no ur ran as root and that sudo ran only the steps a preview named.
//	faults   OnExec stops a program just before it starts and asks the test: go on, kill everything as a power cut does,
//	         or change a file first. Refuse answers a path's changes with an error, a full disk say.
//
// The person's programs share the machine's network, processes, /proc and /dev, and nothing else: this is no sandbox, and
// holds nothing a program sets out to escape from. Every file is the test's own on the machine, so an owner is told by
// place: the person's in the home and temporary folders, root's elsewhere. It runs on Linux on arm64 and
// amd64, and its programs are of the machine's own architecture; elsewhere New answers ErrUnsupported, and a test says it
// was not run.
package computer

import (
	"cmp"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

var (
	// This machine cannot make a computer: another system, another architecture, or a kernel that refuses its parts.
	ErrUnsupported = errors.New("computer: this machine cannot give a test a computer of its own")
	// Arguments no computer takes.
	ErrArgs = errors.New("computer: arguments")
	// A program did what the supervisor does not follow, so what it saw may not be the computer's.
	ErrUnfollowed = errors.New("computer: a program made a call the computer does not follow")
	// Stop, or a kill the test asked for, ended the program.
	ErrStopped = errors.New("computer: the program was stopped")
)

// Which package managers a computer has (identifiers).
type Family string

const (
	// dpkg and apt-get.
	Debian Family = "debian"
	// dpkg alone.
	Dpkg Family = "dpkg"
	// rpm and dnf.
	Fedora Family = "fedora"
	// rpm alone.
	Rpm Family = "rpm"
	// pacman.
	Arch Family = "arch"
	// None.
	Plain Family = "plain"
	// macOS's folders and names, for a shell script: uname says Darwin on MacosGoarch, and pkgutil, launchctl, codesign and
	// sysctl are the test's stand-ins (Programs). A program in it is still a Linux one.
	Macos Family = "macos"
	// A Windows account's folders, for a script of Windows' that a test runs in its own interpreter: the home is
	// /Users/<person>, a \ in a path a program names is a / as Windows has it, and there is no sudo. The drive has no
	// letter, a name's case counts, a file a program runs from can be removed, and what Windows' own programs answer is
	// the test's stand-ins' (Programs). A program in it is still a Linux one.
	Windows Family = "windows"
)

// The processor a computer laid out as a Mac says it has, as Go and macOS name it, whatever this machine's is.
const MacosGoarch = "arm64"

// What sudo does (identifiers).
type SudoPolicy string

const (
	// Runs what it is given and asks nothing.
	SudoFree SudoPolicy = "free"
	// Asks the terminal for Password first, and refuses where there is no terminal.
	SudoPassword SudoPolicy = "password"
	// Says the person is not allowed.
	SudoDenied SudoPolicy = "denied"
	// There is no sudo.
	SudoAbsent SudoPolicy = "absent"
)

// A computer's settings.
type Settings struct {
	// How long Close and a kill wait for a program to end. Positive.
	StopTimeout time.Duration
	// How many scripts may name a script as their interpreter, as the kernel bounds it. Positive.
	ScriptDepth int
	// How many links one path may go through, as the kernel bounds it. Positive.
	LinkCount int
	// The memory each program lends its supervisor for the paths it changes, and how many of its threads may be in a
	// call at once. Positive.
	SlotByteCount int
	SlotCount     int
	// The room each of a program's two outputs has before it starts, so a program that fills this machine's own disk
	// is still heard. Positive.
	OutputByteCount int64
}

// The defaults, the only place one is set.
func DefaultSettings() *Settings {
	return &Settings{
		StopTimeout:     20 * time.Second,
		ScriptDepth:     5,
		LinkCount:       40,
		SlotByteCount:   64 * 1024,
		SlotCount:       64,
		OutputByteCount: 64 * 1024,
	}
}

// What New makes.
type Args struct {
	// Nil takes DefaultSettings.
	Settings *Settings
	// An empty folder for the computer's root, which stays the caller's to remove. Required.
	Directory string
	// Required.
	Family Family
	// The person's account name; empty takes dana.
	Person string
	// More people with an account on the computer, each with a home folder of their own.
	Others []string
	// Names in /etc/hosts and their addresses; localhost is there already.
	Hosts map[string]string
	// Certificates the computer trusts beside none others, in PEM.
	RootPem []byte
	Sudo    SudoPolicy
	// SudoPassword's.
	Password string
	// Gives the person a systemd of their own: systemctl --user and loginctl, which start, keep and stop the units in
	// ~/.config/systemd/user (systemctl.py). A program that finds neither is on a computer without one.
	Units bool
	// Programs of the test's own, by path: /usr/bin/launchctl. Each is a script or a binary, owned by root.
	Programs map[string][]byte
	// The machine's programs this computer lacks, by name, beside the package managers its family lacks.
	Lacks []string
	// The machine's files and folders this computer has beside its /usr and /lib, which it always has:
	// /usr/local/bin/node and /usr/local/lib/node_modules, say. A program may change none but as root.
	Lends []string
	// Added to the machine's wall clock: a computer whose clock is wrong.
	ClockOffset time.Duration
	// Lets SetClockOffset move the clock later, and Elapse let time pass, for the programs that run then too. Theirs
	// then answers each question with a stop of the program, as any ClockOffset's does.
	ClockMoves bool
}

// A program that was started.
type Exec struct {
	Pid    int
	Parent int
	// Its path in the computer, the script's own for a script.
	Path string
	Argv []string
	Dir  string
	// Whose it was: who started it, or whose sudo did.
	Person string
	// Whether it ran as root.
	Root bool
}

// Its arguments on one line, the first by its name alone.
func (self *Exec) String() string {
	if len(self.Argv) == 0 {
		return ""
	}
	return strings.Join(append([]string{path.Base(self.Argv[0])}, self.Argv[1:]...), " ")
}

// A change a program asked for: the kernel may still have refused it.
type Write struct {
	Pid int
	// open, mkdir, unlink, rename, link, symlink, chmod, chown, truncate, utimes, mknod, bind or setxattr.
	Kind string
	// The path in the computer, a rename's or link's new name.
	Path string
	// Whose program asked, and whether as root.
	Person string
	Root   bool
	// The computer refused it, since the person may not write there or a test's Refuse said so.
	Refused bool
}

// What a test does with a program about to start.
type Action struct {
	// Kills everything running in the computer at that moment, with no chance to clean up.
	Kill bool
}

// See the package comment.
type Computer struct {
	settings *Settings
	view     *view
	family   Family
	password string
	// The folder the supervisors' own files are in, outside the root.
	control string
	// A folder with a short name on the machine, for the sockets whose own is too long for a socket's address; made when
	// the first one is.
	sockets string
	// Whether programs ask the computer for the wall clock.
	clocked bool

	stateLock sync.Mutex
	execs     []Exec
	writes    []Write
	problems  []error
	hooks     []*execHook
	refusals  []*Refusal
	running   map[*Process]bool
	started   int
	offset    time.Duration
	// How much more time has passed for its programs than for the machine: Elapse's, which never goes back.
	elapsed time.Duration
	// Who each process ran as, by its id, for a socket's other end; one that has ended stays.
	identities map[int]uint32
}

type execHook struct {
	match func(exec *Exec) bool
	act   func(exec *Exec) Action
	left  int
}

// A test's refusal of changes to some paths.
type Refusal struct {
	// A path.Match pattern of the whole path, or a folder ending in /, for everything below it. Required.
	Path string
	// The kernel's error by its name: ENOSPC, EACCES, EROFS or EIO. Required.
	Error string
	// How many changes it refuses before it stops; 0 is every one.
	Count int

	stateLock sync.Mutex
	acted     int
}

// How many changes it refused.
func (self *Refusal) Acted() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.acted
}

//go:embed systemctl.py
var systemctlProgram []byte

// The first person's uid and gid, which are the test's own.
const personId = 1000

// Someone with an account on a computer.
type account struct {
	name string
	id   uint32
	home string
}

// Their session's folder.
func (self *account) session() string {
	return fmt.Sprintf("/run/user/%d", self.id)
}

// The package managers' programs, each with the families that have it.
var managerPrograms = map[string][]Family{
	"dpkg": {Debian, Dpkg}, "dpkg-query": {Debian, Dpkg}, "dpkg-deb": {Debian, Dpkg}, "dpkg-split": {Debian, Dpkg}, "dpkg-trigger": {Debian, Dpkg},
	"apt": {Debian}, "apt-get": {Debian}, "apt-cache": {Debian}, "apt-config": {Debian}, "apt-mark": {Debian},
	"rpm": {Fedora, Rpm}, "rpmdb": {Fedora, Rpm}, "rpmkeys": {Fedora, Rpm}, "rpmquery": {Fedora, Rpm}, "rpmverify": {Fedora, Rpm},
	"dnf": {Fedora}, "dnf-3": {Fedora}, "dnf4": {Fedora}, "yum": {Fedora},
	"pacman": {Arch}, "pacman-conf": {Arch}, "pacman-key": {Arch}, "vercmp": {Arch},
	// no computer builds packages
	"rpmbuild": {}, "createrepo_c": {}, "repo-add": {},
}

// Folders whose names a computer has of its own, each beside the machine's own entries in it.
var ownFolders = []string{"/usr", "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/share", "/usr/share/doc"}

// The machine's files of /etc a computer copies, for its programs' libraries.
var copiedFiles = []string{"/etc/ld.so.cache", "/etc/ld.so.conf", "/etc/nsswitch.conf", "/etc/protocols", "/etc/services", "/etc/ssl/openssl.cnf", "/etc/login.defs", "/etc/debian_version"}

// Lays a computer out in args.Directory.
func New(args *Args) (*Computer, error) {
	if err := supported(); err != nil {
		return nil, err
	}
	return newComputer(args)
}

func newComputer(args *Args) (*Computer, error) {
	if args == nil || !filepath.IsAbs(args.Directory) || !slices.Contains([]Family{Debian, Dpkg, Fedora, Rpm, Arch, Plain, Macos, Windows}, args.Family) {
		return nil, fmt.Errorf("%w: a computer needs an absolute folder and a family", ErrArgs)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultSettings()
	}
	if settings.StopTimeout <= 0 || settings.ScriptDepth <= 0 || settings.LinkCount <= 0 || settings.SlotByteCount < 16*1024 || settings.SlotCount <= 0 ||
		settings.OutputByteCount <= 0 {
		return nil, fmt.Errorf("%w: a setting that is not positive", ErrArgs)
	}
	directory, err := filepath.EvalSymlinks(args.Directory)
	if err != nil {
		return nil, err
	}
	if entries, err := os.ReadDir(directory); err != nil || 0 < len(entries) {
		return nil, fmt.Errorf("%w: %s is not an empty folder: %w", ErrArgs, directory, err)
	}
	accounts := []*account{}
	for i, name := range append([]string{cmp.Or(args.Person, "dana")}, args.Others...) {
		if name == "root" || strings.Trim(name, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" || name == "" ||
			slices.ContainsFunc(accounts, func(other *account) bool { return other.name == name }) {
			return nil, fmt.Errorf("%w: an account named %q", ErrArgs, name)
		}
		home := "/home/" + name
		if args.Family == Macos || args.Family == Windows {
			home = "/Users/" + name
		}
		accounts = append(accounts, &account{name: name, id: uint32(personId + i), home: home})
	}
	policy := args.Sudo
	if policy == "" {
		policy = SudoFree
		if args.Family == Windows {
			policy = SudoAbsent
		}
	}
	self := &Computer{
		settings: settings,
		family:   args.Family,
		password: args.Password,
		control:  filepath.Join(directory, "c"),
		clocked:  args.ClockMoves || args.ClockOffset != 0,
		offset:   args.ClockOffset,
		running:  map[*Process]bool{},

		identities: map[int]uint32{},
	}
	self.view = &view{root: filepath.Join(directory, "r"), accounts: accounts, scratch: self.control, linkCount: settings.LinkCount, windows: args.Family == Windows}
	if err := os.Mkdir(self.control, 0o700); err != nil {
		return nil, err
	}
	lacks := map[string]bool{"sudo": policy == SudoAbsent}
	for name, families := range managerPrograms {
		lacks[name] = !slices.Contains(families, args.Family)
	}
	for _, name := range args.Lacks {
		lacks[name] = true
	}
	// the machine's would ask the machine's own
	lacks["systemctl"], lacks["loginctl"] = true, true
	if err := self.layOut(args, lacks, policy); err != nil {
		return nil, fmt.Errorf("computer: laying out %s: %w", directory, err)
	}
	return self, nil
}

// The home folder's path in the computer.
func (self *Computer) Home() string {
	return self.view.accounts[0].home
}

// Another person's home folder; empty for a name that has no account here.
func (self *Computer) HomeOf(person string) string {
	if account := self.account(person); account != nil {
		return account.home
	}
	return ""
}

// The account of a name, an empty one the person's; nil where there is none.
func (self *Computer) account(name string) *account {
	for i, account := range self.view.accounts {
		if account.name == name || i == 0 && name == "" {
			return account
		}
	}
	return nil
}

// Where a path of the computer is on the machine. A link in it is not followed.
func (self *Computer) Host(name string) string {
	return filepath.Join(self.view.root, filepath.FromSlash(path.Clean("/"+name)))
}

// Writes a file as whoever owns its folder, making the folders above it.
func (self *Computer) WriteFile(name string, data []byte, mode fs.FileMode) error {
	host := self.Host(name)
	if err := self.folder(path.Dir(path.Clean("/" + name))); err != nil {
		return err
	}
	if err := os.WriteFile(host, data, mode); err != nil {
		return err
	}
	return os.Chmod(host, mode)
}

// Makes a link in the computer.
func (self *Computer) Symlink(target string, name string) error {
	if err := self.folder(path.Dir(path.Clean("/" + name))); err != nil {
		return err
	}
	return os.Symlink(target, self.Host(name))
}

// Makes a folder of the computer's and those above it, as a mkdir with a login's umask does whatever the test's is.
func (self *Computer) folder(name string) error {
	host := self.Host(name)
	if _, err := os.Stat(host); err == nil || name == "/" {
		return err
	}
	if err := self.folder(path.Dir(name)); err != nil {
		return err
	}
	if err := os.Mkdir(host, 0o755); err != nil {
		return err
	}
	return os.Chmod(host, 0o755)
}

// A file's content, its links followed as a program in the computer follows them.
func (self *Computer) ReadFile(name string) ([]byte, error) {
	place, err := self.view.resolve("/", name, true, nil)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(place.host)
}

// Where a path's links end, as `readlink -f` in the computer answers, and an error where nothing is there.
func (self *Computer) Resolve(name string) (string, error) {
	place, err := self.view.resolve("/", name, true, nil)
	if err != nil {
		return "", err
	}
	if _, err := os.Stat(place.host); err != nil {
		return "", err
	}
	return place.guest, nil
}

// A link's target; an error for anything else.
func (self *Computer) Readlink(name string) (string, error) {
	return os.Readlink(self.Host(name))
}

// Whether anything is at a path, a link whose target is gone included.
func (self *Computer) Exists(name string) bool {
	_, err := os.Lstat(self.Host(name))
	return err == nil
}

// Moves the computer's wall clock to offset from the machine's, for the programs running and those to come. What waits
// for a time to pass waits as long as before: only the date changes. An error where Args did not ask for a clock.
func (self *Computer) SetClockOffset(offset time.Duration) error {
	if !self.clocked {
		return fmt.Errorf("%w: a computer whose clock moves needs ClockMoves", ErrArgs)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.offset = offset
	return nil
}

// The time the computer's wall clock shows.
func (self *Computer) Now() time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return time.Now().Add(self.offset)
}

// Lets duration pass at once, for the programs running and those to come: the wall clock and the clocks a program
// measures a wait with move on together, and every program is interrupted, so that one whose wait is over by then goes
// on, as each of Go's does. One that had read the time and not yet begun to wait misses the interruption, so a test that
// waits for what the time brings calls Elapse(0) at each look. A program that sleeps until a time of the kernel's own
// clock, as a C program's clock_nanosleep may, sleeps on.
func (self *Computer) Elapse(duration time.Duration) error {
	if !self.clocked || duration < 0 {
		return fmt.Errorf("%w: time passes forward, in a computer with ClockMoves", ErrArgs)
	}
	self.stateLock.Lock()
	self.offset += duration
	self.elapsed += duration
	running := []*Process{}
	for process := range self.running {
		running = append(running, process)
	}
	self.stateLock.Unlock()
	for _, process := range running {
		process.interrupt()
	}
	return nil
}

// Every file, folder and link below a folder of the computer's own, by path: a link with its target, a file with its
// mode, size and SHA-256. The machine's own entries are left out. Two answers differ where anything changed.
func (self *Computer) Files(folder string) (map[string]string, error) {
	files := map[string]string{}
	root := self.Host(folder)
	err := filepath.WalkDir(root, func(name string, entry fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) && name == root {
			return filepath.SkipAll
		}
		if err != nil {
			return err
		}
		guest := self.view.guestOf(name)
		if entry.Type()&fs.ModeSymlink != 0 {
			target, err := os.Readlink(name)
			if err == nil && !strings.HasPrefix(target, machineMark) {
				files[guest] = "-> " + target
			}
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		files[guest] = info.Mode().String()
		if info.Mode().IsRegular() {
			digest, err := digestOf(name)
			if err != nil {
				return err
			}
			files[guest] += fmt.Sprintf(" %d %s", info.Size(), digest)
		}
		return nil
	})
	return files, err
}

func digestOf(name string) (string, error) {
	file, err := os.Open(name)
	if err != nil {
		return "", err
	}
	defer file.Close()
	digest := sha256.New()
	_, err = io.Copy(digest, file)
	return hex.EncodeToString(digest.Sum(nil)), err
}

// Every program started so far, in order.
func (self *Computer) Execs() []Exec {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.execs)
}

// What sudo ran, each as one line without the sudo.
func (self *Computer) RootSteps() []string {
	steps := []string{}
	sudos := map[int]bool{}
	for _, exec := range self.Execs() {
		if exec.Path == sudoPath {
			sudos[exec.Pid] = true
			continue
		}
		// sudo's own process becomes the program it was asked for
		if exec.Root && sudos[exec.Pid] {
			steps = append(steps, exec.String())
			delete(sudos, exec.Pid)
		}
	}
	return steps
}

// Every change a program asked for so far, in order.
func (self *Computer) Writes() []Write {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.writes)
}

// What the supervisor could not follow, joined; nil where a test's programs were all followed.
func (self *Computer) Err() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return errors.Join(self.problems...)
}

// Asks act about the next count programs that match just before each starts, 0 for every one. act runs while the
// program waits, so what it changes the program finds; it must start nothing in the computer.
func (self *Computer) OnExec(count int, match func(exec *Exec) bool, act func(exec *Exec) Action) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if count == 0 {
		count = -1
	}
	self.hooks = append(self.hooks, &execHook{match: match, act: act, left: count})
}

// Refuses changes from now on; the refusal answered counts them.
func (self *Computer) Refuse(refusal *Refusal) (*Refusal, error) {
	if refusal == nil || refusal.Count < 0 || !strings.HasPrefix(refusal.Path, "/") || errorNumbers[refusal.Error] == 0 {
		return nil, fmt.Errorf("%w: a refusal needs a whole path and an error's name", ErrArgs)
	}
	if _, err := path.Match(refusal.Path, "/"); err != nil {
		return nil, fmt.Errorf("%w: the pattern %q", ErrArgs, refusal.Path)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.refusals = append(self.refusals, refusal)
	return refusal, nil
}

// Ends every refusal and every OnExec.
func (self *Computer) ClearFaults() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.refusals = nil
	self.hooks = nil
}

// The error a change is refused with, 0 for none.
func (self *Computer) refused(name string) int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, refusal := range slices.Backward(self.refusals) {
		matched, _ := path.Match(refusal.Path, name)
		if !matched && !(strings.HasSuffix(refusal.Path, "/") && strings.HasPrefix(name, refusal.Path)) {
			continue
		}
		refusal.stateLock.Lock()
		spent := 0 < refusal.Count && refusal.Count <= refusal.acted
		if !spent {
			refusal.acted += 1
		}
		refusal.stateLock.Unlock()
		if !spent {
			return errorNumbers[refusal.Error]
		}
	}
	return 0
}

// What the test's hooks say of a program about to start.
func (self *Computer) ask(exec *Exec) Action {
	self.stateLock.Lock()
	acts := []func(exec *Exec) Action{}
	for _, hook := range self.hooks {
		if hook.left != 0 && hook.match(exec) {
			hook.left -= 1
			acts = append(acts, hook.act)
		}
	}
	self.stateLock.Unlock()
	action := Action{}
	for _, act := range acts {
		action.Kill = act(exec).Kill || action.Kill
	}
	return action
}

// The kernel's numbers for the errors a refusal names; the same on every Linux.
var errorNumbers = map[string]int{"EIO": 5, "EACCES": 13, "ENOSPC": 28, "EROFS": 30}

// A program to run.
type Command struct {
	// The program, a path or a name PATH finds, and its arguments. Required.
	Argv []string
	// Who starts it: one of Others, or empty for the person.
	Person string
	// Its whole environment; nil takes that person's (EnvironOf).
	Env []string
	// Its folder in the computer; empty is that person's home folder.
	Dir   string
	Stdin io.Reader
	// The terminal it runs at, a pseudo-terminal's program side: its session's own, and its input and output. Stdin is
	// then not read, and Result holds no output.
	Terminal *os.File
}

// What a program left.
type Result struct {
	// Its exit status, or 128 and the signal that ended it.
	Exit   int
	Stdout string
	Stderr string
}

// The environment a person's shell has: HOME, PATH and the few names programs read, and the certificates' file. One of
// more's names takes the place of the same name here.
func (self *Computer) Environ(more ...string) []string {
	return self.EnvironOf("", more...)
}

// The same for another person's shell; nil for a name that has no account here.
func (self *Computer) EnvironOf(person string, more ...string) []string {
	account := self.account(person)
	if account == nil {
		return nil
	}
	environ := []string{}
	named := func(pair string) string { return strings.SplitN(pair, "=", 2)[0] + "=" }
	for _, pair := range []string{
		"HOME=" + account.home, "USER=" + account.name, "LOGNAME=" + account.name, "SHELL=/bin/sh", "LANG=C.UTF-8", "TERM=xterm-256color",
		"PATH=/usr/local/bin:/usr/bin:/bin", "TMPDIR=/tmp", "XDG_RUNTIME_DIR=" + account.session(),
		"SSL_CERT_FILE=" + certificatesPath, "CURL_CA_BUNDLE=" + certificatesPath, "NODE_EXTRA_CA_CERTS=" + certificatesPath,
	} {
		if !slices.ContainsFunc(more, func(other string) bool { return strings.HasPrefix(other, named(pair)) }) {
			environ = append(environ, pair)
		}
	}
	return append(environ, more...)
}

const (
	sudoPath         = "/usr/bin/sudo"
	certificatesPath = "/etc/ssl/certs/ca-certificates.crt"
	// The program sudo hands over to, which is no file: the supervisor takes a start of it as root's start of its first
	// argument.
	asRootPath = "/usr/lib/computer/as-root"
)

// Puts the root together: folders with the machine's entries in them, and the files that are the computer's own.
func (self *Computer) layOut(args *Args, lacks map[string]bool, policy SudoPolicy) error {
	if err := os.Mkdir(self.view.root, 0o755); err != nil {
		return err
	}
	if err := os.Chmod(self.view.root, 0o755); err != nil {
		return err
	}
	private := []string{"/root"}
	homes := []string{}
	passwd := &strings.Builder{}
	group := &strings.Builder{}
	passwd.WriteString("root:x:0:0:root:/root:/bin/sh\n")
	group.WriteString("root:x:0:\n")
	for _, account := range self.view.accounts {
		private = append(private, account.session())
		homes = append(homes, account.home)
		fmt.Fprintf(passwd, "%s:x:%d:%d::%s:/bin/sh\n", account.name, account.id, account.id, account.home)
		fmt.Fprintf(group, "%s:x:%d:\n", account.name, account.id)
	}
	passwd.WriteString("nobody:x:65534:65534::/:/bin/false\n")
	group.WriteString("nogroup:x:65534:\n")
	for _, folder := range append(append([]string{"/usr/local/bin", "/usr/local/lib", "/usr/local/sbin", "/usr/local/share", "/etc", "/var/lib", "/var/cache", "/var/log", "/var/tmp",
		"/tmp", "/opt", "/srv", "/mnt", "/run/lock", "/usr/lib/computer"}, private...), homes...) {
		if err := self.folder(folder); err != nil {
			return err
		}
	}
	for _, folder := range []string{"/tmp", "/var/tmp"} {
		if err := os.Chmod(self.Host(folder), 0o777|fs.ModeSticky); err != nil {
			return err
		}
	}
	for _, folder := range private {
		if err := os.Chmod(self.Host(folder), 0o700); err != nil {
			return err
		}
	}
	// /bin, /lib and /sbin are links on the machine too, and /proc, /dev and /sys are its own
	if err := self.lend("/", func(name string) bool {
		return slices.Contains([]string{"proc", "dev", "sys", "lib64"}, name) || strings.HasPrefix(name, "lib") || name == "bin" || name == "sbin"
	}); err != nil {
		return err
	}
	for _, folder := range ownFolders {
		if err := self.folder(folder); err != nil {
			return err
		}
	}
	for _, folder := range ownFolders {
		inPath := folder == "/usr/bin" || folder == "/usr/sbin"
		if err := self.lend(folder, func(name string) bool { return !inPath || !lacks[name] }); err != nil {
			return err
		}
	}
	for _, name := range copiedFiles {
		data, err := os.ReadFile(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if err := self.WriteFile(name, data, 0o644); err != nil {
			return err
		}
	}
	if err := self.lendFile("/etc/alternatives"); err != nil {
		return err
	}
	hosts := &strings.Builder{}
	hosts.WriteString("127.0.0.1\tlocalhost\n::1\tlocalhost\n")
	for _, name := range slices.Sorted(maps.Keys(args.Hosts)) {
		fmt.Fprintf(hosts, "%s\t%s\n", args.Hosts[name], name)
	}
	files := map[string]string{
		"/etc/passwd":                     passwd.String(),
		"/etc/group":                      group.String(),
		"/etc/hosts":                      hosts.String(),
		"/etc/hostname":                   self.view.accounts[0].name + "-" + string(self.family) + "\n",
		"/etc/resolv.conf":                "",
		"/etc/shells":                     "/bin/sh\n",
		"/etc/machine-id":                 strings.Repeat("0", 31) + "1\n",
		certificatesPath:                  string(args.RootPem),
		"/etc/os-release":                 osReleases[self.family],
		"/usr/lib/computer/sudo-password": args.Password,
	}
	for _, name := range slices.Sorted(maps.Keys(files)) {
		if (self.family == Macos || self.family == Windows) && name == "/etc/os-release" {
			continue
		}
		if err := self.WriteFile(name, []byte(files[name]), 0o644); err != nil {
			return err
		}
	}
	if err := self.layOutManager(); err != nil {
		return err
	}
	for _, name := range args.Lends {
		if err := self.folder(path.Dir(path.Clean("/" + name))); err != nil {
			return err
		}
		if err := self.lendFile(path.Clean("/" + name)); err != nil {
			return err
		}
	}
	programs := maps.Clone(args.Programs)
	if programs == nil {
		programs = map[string][]byte{}
	}
	if policy != SudoAbsent && programs[sudoPath] == nil {
		programs[sudoPath] = []byte(sudoScript(policy, self.view.accounts))
	}
	for _, name := range []string{"/usr/bin/systemctl", "/usr/bin/loginctl"} {
		if args.Units && programs[name] == nil {
			programs[name] = systemctlProgram
		}
	}
	if self.family == Macos && programs["/usr/bin/uname"] == nil {
		programs["/usr/bin/uname"] = []byte("#!/bin/sh\ncase \"${1:-}\" in\n-m) echo " + MacosGoarch + " ;;\n*) echo Darwin ;;\nesac\n")
	}
	for _, name := range slices.Sorted(maps.Keys(programs)) {
		// a program of the test's stands where the machine's was lent
		if err := os.Remove(self.Host(name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if err := self.WriteFile(name, programs[name], 0o755); err != nil {
			return err
		}
	}
	return nil
}

// Lends the machine's entries of a folder, those the computer has none of its own for.
func (self *Computer) lend(folder string, take func(name string) bool) error {
	entries, err := os.ReadDir(folder)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !take(entry.Name()) || self.Exists(path.Join(folder, entry.Name())) {
			continue
		}
		if err := self.lendFile(path.Join(folder, entry.Name())); err != nil {
			return err
		}
	}
	return nil
}

func (self *Computer) lendFile(name string) error {
	return os.Symlink(machineMark+name, self.Host(name))
}

// What each family's /etc/os-release says.
var osReleases = map[Family]string{
	Debian: "PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nNAME=\"Debian GNU/Linux\"\nVERSION_ID=\"13\"\nID=debian\n",
	Dpkg:   "PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nNAME=\"Debian GNU/Linux\"\nVERSION_ID=\"13\"\nID=debian\n",
	Fedora: "NAME=\"Fedora Linux\"\nVERSION_ID=43\nID=fedora\nPRETTY_NAME=\"Fedora Linux 43\"\n",
	Rpm:    "NAME=\"openSUSE Leap\"\nVERSION_ID=\"16.0\"\nID=\"opensuse-leap\"\nID_LIKE=\"suse opensuse\"\n",
	Arch:   "NAME=\"Arch Linux\"\nID=arch\nPRETTY_NAME=\"Arch Linux\"\n",
	Plain:  "NAME=\"Fixture Linux\"\nID=fixture\nVERSION_ID=\"1\"\n",
}

// The family's package database, empty, and its settings: no repository of the network's.
func (self *Computer) layOutManager() error {
	files := map[string]string{}
	folders := []string{}
	switch self.family {
	case Debian, Dpkg:
		files["/var/lib/dpkg/status"] = ""
		files["/var/lib/dpkg/available"] = ""
		files["/etc/apt/apt.conf.d/00computer"] = "APT::Sandbox::User \"root\";\nDir::Cache::pkgcache \"\";\nDir::Cache::srcpkgcache \"\";\nDpkg::Use-Pty \"0\";\n"
		files["/etc/apt/sources.list"] = ""
		folders = []string{"/etc/dpkg/dpkg.cfg.d", "/var/lib/dpkg/info", "/var/lib/dpkg/updates", "/var/lib/dpkg/triggers", "/var/lib/dpkg/alternatives", "/var/lib/apt/lists/partial",
			"/var/cache/apt/archives/partial", "/etc/apt/preferences.d", "/etc/apt/sources.list.d", "/etc/apt/trusted.gpg.d", "/var/log/apt"}
	case Fedora, Rpm:
		files["/etc/dnf/dnf.conf"] = "[main]\ngpgcheck=0\ncachedir=/var/cache/dnf\nplugins=0\n"
		files["/etc/dnf/vars/releasever"] = "43\n"
		folders = []string{"/var/lib/rpm", "/etc/yum.repos.d", "/etc/dnf/vars", "/etc/dnf/modules.d", "/var/cache/dnf", "/var/lib/dnf", "/etc/rpm"}
	case Arch:
		files["/etc/pacman.conf"] = "[options]\nHoldPkg = pacman glibc\nArchitecture = auto\nSigLevel = Never\nLocalFileSigLevel = Never\n"
		files["/var/lib/pacman/local/ALPM_DB_VERSION"] = "9\n"
		folders = []string{"/var/lib/pacman/sync", "/var/cache/pacman/pkg", "/etc/pacman.d/hooks", "/etc/pacman.d/gnupg", "/usr/share/libalpm/hooks"}
	}
	for _, folder := range folders {
		// a folder the machine lent becomes the computer's own
		if target, err := os.Readlink(self.Host(folder)); err == nil && strings.HasPrefix(target, machineMark) {
			if err := os.Remove(self.Host(folder)); err != nil {
				return err
			}
		}
		if err := self.folder(folder); err != nil {
			return err
		}
	}
	for _, name := range slices.Sorted(maps.Keys(files)) {
		if err := self.WriteFile(name, []byte(files[name]), 0o644); err != nil {
			return err
		}
	}
	return nil
}

// The computer's sudo: it reads the options ur, install.sh and uninstall.sh use, does what its policy says, and starts
// the program as root with sudo's own PATH.
func sudoScript(policy SudoPolicy, accounts []*account) string {
	ids := ""
	for _, account := range accounts {
		ids += fmt.Sprintf("%s) id=%d ;;\n", account.name, account.id)
	}
	ask := ""
	switch policy {
	case SudoDenied:
		ask = "echo \"$person is not in the sudoers file.\" >&2\nexit 1\n"
	case SudoPassword:
		ask = `if [ ! -e "$stamp" ]; then
	[ "$quiet" = 0 ] || { echo 'sudo: a password is required' >&2; exit 1; }
	(: > /dev/tty) 2> /dev/null || { echo 'sudo: a terminal is required to read the password' >&2; exit 1; }
	tries=0
	while :; do
		stty -echo < /dev/tty
		printf '[sudo] password for %s: ' "$person" > /dev/tty
		IFS= read -r answer < /dev/tty || answer=
		stty echo < /dev/tty
		echo > /dev/tty
		[ "$answer" != "$(cat /usr/lib/computer/sudo-password)" ] || break
		tries=$((tries + 1))
		[ "$tries" -lt 3 ] || { echo 'sudo: 3 incorrect password attempts' >&2; exit 1; }
		echo 'Sorry, try again.' > /dev/tty
	done
	: > "$stamp"
fi
`
	}
	return `#!/bin/sh
# the computer's sudo (sidecartest/computer)
person=${LOGNAME:-` + accounts[0].name + `}
case "$person" in
` + ids + `*) echo "sudo: no account $person" >&2; exit 1 ;;
esac
stamp="/run/user/$id/sudo-stamp"
quiet=0
validate=0
while [ "$#" -gt 0 ]; do
	case "$1" in
	-n | --non-interactive) quiet=1 ;;
	-v | --validate) validate=1 ;;
	-k | --reset-timestamp) rm -f "$stamp"; [ "$#" -gt 1 ] || exit 0 ;;
	-H | -E) ;;
	--) shift; break ;;
	-*) echo "sudo: this computer's sudo has no $1" >&2; exit 1 ;;
	*) break ;;
	esac
	shift
done
` + ask + `[ "$validate" = 0 ] || exit 0
[ "$#" -gt 0 ] || { echo 'usage: sudo command' >&2; exit 1; }
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
case "$1" in
*/*) program=$1 ;;
*)
	# command -v would answer a builtin's bare name, true's say, and sudo starts files
	program=
	IFS=:
	for folder in $PATH; do
		[ ! -f "$folder/$1" ] || [ ! -x "$folder/$1" ] || { program=$folder/$1; break; }
	done
	unset IFS
	;;
esac
[ -n "$program" ] || { echo "sudo: $1: command not found" >&2; exit 1; }
export SUDO_USER="$person" SUDO_UID="$id" USER=root LOGNAME=root
exec ` + asRootPath + ` "$program" "$@"
`
}
