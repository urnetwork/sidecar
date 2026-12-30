//go:build !sidecar_http && !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// The local tier's git runner (§11.11): the system git, never a library, run by its absolute path with a clean
// environment, so no user or system config, credential helper, askpass or proxy of the daemon's environment reaches
// it, and no credential ever rides in a url or a variable (I-7). go-git is the tests' oracle only, never the server.
// A git below 2.34, the floor of §22.9's matrix (receive.procReceiveRefs and receive.advertiseAtomic need 2.29), is
// refused with a message that names the version found and the one needed.
//
// Desktop legs only. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// §22.9's matrix floor.
var evsLocalGitMinVersion = [3]int{2, 34, 0}

var (
	// The system git is older than the local tier needs.
	ErrEvsGitTooOld = errors.New("evs: git too old")
	// A git command failed. Its output is not repeated, since it may name paths (I-13).
	ErrEvsGitFailed = errors.New("evs: git failed")
)

// The system git, by its absolute path.
type EvsGitRunner struct {
	gitPath  string
	version  [3]int
	settings *EvsSettings
	clock    Clock
	// HOME for every command: a directory of the daemon's, holding no config
	home string
}

// The runner of the git at gitPath, which must be absolute, its version read and held to the floor. home is the
// daemon-owned directory git sees as HOME.
func NewEvsGitRunner(ctx context.Context, gitPath string, home string, settings *EvsSettings, clock Clock) (*EvsGitRunner, error) {
	if !filepath.IsAbs(gitPath) || !filepath.IsAbs(home) {
		return nil, fmt.Errorf("%w: git and its home by absolute paths", errInvalidSettings)
	}
	self := &EvsGitRunner{gitPath: gitPath, settings: settings, clock: clockOrReal(clock), home: home}
	out, err := self.Run(ctx, "", "--version")
	if err != nil {
		return nil, err
	}
	version, err := evsParseGitVersion(string(out))
	if err != nil {
		return nil, err
	}
	if evsCompareGitVersion(version, evsLocalGitMinVersion) < 0 {
		return nil, fmt.Errorf("%w: found git %d.%d.%d, and the local tier needs %d.%d or later", ErrEvsGitTooOld,
			version[0], version[1], version[2], evsLocalGitMinVersion[0], evsLocalGitMinVersion[1])
	}
	self.version = version
	return self, nil
}

// The version `git --version` prints: "git version 2.43.0", any suffix after the third number ignored.
func evsParseGitVersion(text string) ([3]int, error) {
	fields := strings.Fields(text)
	if len(fields) < 3 || fields[0] != "git" || fields[1] != "version" {
		return [3]int{}, fmt.Errorf("%w: an unreadable git version", ErrEvsGitFailed)
	}
	version := [3]int{}
	parts := strings.SplitN(fields[2], ".", 4)
	for i := 0; i < 3 && i < len(parts); i += 1 {
		digits := parts[i]
		end := 0
		for end < len(digits) && '0' <= digits[end] && digits[end] <= '9' {
			end += 1
		}
		number, err := strconv.Atoi(digits[:end])
		if err != nil {
			return [3]int{}, fmt.Errorf("%w: an unreadable git version", ErrEvsGitFailed)
		}
		version[i] = number
	}
	return version, nil
}

// Orders versions.
func evsCompareGitVersion(a [3]int, b [3]int) int {
	for i := range 3 {
		if a[i] != b[i] {
			return a[i] - b[i]
		}
	}
	return 0
}

// The git version found.
func (self *EvsGitRunner) Version() [3]int {
	return self.version
}

// The environment every command runs in: nothing of the daemon's, so no config, credential or proxy leaks in. A
// replacement (git-replace(1)) that a person keeps in a repository changes no answer either: evs carries the objects as
// they are, and what a git-lfs prune or a tip check reads has to be what every other device checks out.
func (self *EvsGitRunner) environment() []string {
	environment := []string{
		"HOME=" + self.home,
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_NO_REPLACE_OBJECTS=1",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_ASKPASS=",
		"LC_ALL=C",
	}
	if self.settings.GitLocalOnly {
		environment = append(environment, GitLocalOnlyEnvironment)
	}
	return environment
}

// Runs git with args in dir (none: no -C), bounded by GitCommandTimeout, answering its standard output. A failure is
// ErrEvsGitFailed with the exit status, never git's own text; a full disk it named is the error's syscall.ENOSPC.
func (self *EvsGitRunner) Run(ctx context.Context, dir string, args ...string) ([]byte, error) {
	return self.RunWith(ctx, &EvsGitRunArgs{Dir: dir, Args: args})
}

// One git command beyond Run's: its standard input, and variables added to the clean environment.
type EvsGitRunArgs struct {
	// Absolute, or empty for no -C.
	Dir  string
	Args []string
	// What `git update-ref --stdin` and `git index-pack --stdin` read; nil for none.
	Input io.Reader
	// NAME=value pairs beside environment()'s, such as a quarantine's object directories. Never a credential.
	Env []string
	// Bounds what the command goes without writing to its error output instead of the whole of it, for one told to show its
	// progress whose work has no size of ours; 0 bounds the whole by GitCommandTimeout.
	SilentTimeout time.Duration
	// What git says of a failure that it exits 0 with, or that crashes it, each in its words under LC_ALL=C: a command that
	// says one refused, however it ends of itself.
	FailsOn []string
}

// git's words for a full disk under LC_ALL=C, a quota's among them, which macOS spells its own way.
var evsGitDiskFullWords = []string{"No space left on device", "Disk quota exceeded", "Disc quota exceeded"}

// git's words for memory, a process or an open file that the system would not give it just then.
var evsGitStarvedWords = []string{
	"Out of memory", "out of memory", "Cannot allocate memory", "Too many open files", "Resource temporarily unavailable",
}

// The time bound of one git command and its error output, whose every write is a sign that the command moves.
type evsGitBound struct {
	clock     Clock
	byteCount int
	// what to listen for in the whole error output, of which only the end is kept
	words []string
	// the command's whole time, or with moves the longest it may write nothing
	timeout time.Duration
	moves   bool
	// with moves, when it ends however it moves; zero for never
	endsAt time.Time
	cancel context.CancelFunc

	stateLock sync.Mutex
	movedAt   time.Time
	output    []byte
	heard     map[string]bool
	stop      func() bool
	ended     bool
	// the bound ended the command
	passed bool
}

// Keeps the end of the error output, notes the words it says and that the command moved.
func (self *evsGitBound) Write(data []byte) (int, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.movedAt = self.clock.Now()
	before := len(self.output)
	self.output = append(self.output, data...)
	for _, words := range self.words {
		// a write may end within them
		if bytes.Contains(self.output[max(0, before-len(words)+1):], []byte(words)) {
			if self.heard == nil {
				self.heard = map[string]bool{}
			}
			self.heard[words] = true
		}
	}
	if over := len(self.output) - self.byteCount; 0 < over {
		self.output = append(self.output[:0], self.output[over:]...)
	}
	return len(data), nil
}

// Looks at the command again after wait.
func (self *evsGitBound) after(wait time.Duration) {
	stop := self.clock.AfterFunc(wait, self.look)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.ended {
		stop()
		return
	}
	self.stop = stop
}

// Ends the command at its bound, or waits on where it moved since.
func (self *evsGitBound) look() {
	rest := func() time.Duration {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.ended {
			return 0
		}
		now := self.clock.Now()
		rest := self.timeout - now.Sub(self.movedAt)
		if !self.endsAt.IsZero() {
			rest = min(rest, self.endsAt.Sub(now))
		}
		if self.moves && 0 < rest {
			return rest
		}
		self.ended, self.passed = true, true
		return 0
	}()
	if 0 < rest {
		self.after(rest)
		return
	}
	self.cancel()
}

// Ends the bound with its command: whether it ended it, and the error output.
func (self *evsGitBound) close() (bool, []byte) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.ended = true
	if self.stop != nil {
		self.stop()
		self.stop = nil
	}
	return self.passed, self.output
}

// Whether the error output said one of words, each of which it was to listen for.
func (self *evsGitBound) said(words []string) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.ContainsFunc(words, func(each string) bool { return self.heard[each] })
}

// The time bound of one command that starts now.
func (self *EvsGitRunner) bound(args *EvsGitRunArgs, cancel context.CancelFunc) *evsGitBound {
	bound := &evsGitBound{
		clock: self.clock, byteCount: self.settings.GitErrorByteCount, words: slices.Concat(evsGitDiskFullWords, evsGitStarvedWords, args.FailsOn),
		timeout: self.settings.GitCommandTimeout, cancel: cancel, movedAt: self.clock.Now(),
	}
	if 0 < args.SilentTimeout {
		bound.timeout, bound.moves, bound.endsAt = args.SilentTimeout, true, bound.movedAt.Add(self.settings.GitMovingMaxTimeout)
	}
	return bound
}

// Runs one command as Run does, with its input and added variables. The exit status of a failure is in
// EvsGitExitError, which ErrEvsGitFailed wraps.
func (self *EvsGitRunner) RunWith(ctx context.Context, args *EvsGitRunArgs) ([]byte, error) {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	fullArgs := args.Args
	if args.Dir != "" {
		if !filepath.IsAbs(args.Dir) {
			return nil, fmt.Errorf("%w: a git directory by a relative path", errInvalidSettings)
		}
		fullArgs = append([]string{"-C", args.Dir}, args.Args...)
	}
	command := CommandWithoutWindow(exec.CommandContext(runCtx, self.gitPath, fullArgs...))
	command.Env = append(self.environment(), args.Env...)
	command.Dir = self.home
	command.Stdin = args.Input
	stdout := &bytes.Buffer{}
	command.Stdout = stdout
	bound := self.bound(args, cancel)
	command.Stderr = bound
	bound.after(bound.timeout)
	err := command.Run()
	passed, _ := bound.close()
	failed := bound.said(args.FailsOn)
	if err != nil || failed {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		exitCode := -1
		var exitError *exec.ExitError
		// one its time bound ended chose no code, though Windows gives it one
		if errors.As(err, &exitError) && runCtx.Err() == nil {
			exitCode = exitError.ExitCode()
		}
		if failed && exitCode < 0 && runCtx.Err() == nil {
			exitCode = 1
		}
		return nil, &EvsGitExitError{
			Command: firstWordOf(args.Args), Code: exitCode, DiskFull: bound.said(evsGitDiskFullWords), Starved: bound.said(evsGitStarvedWords), TimedOut: passed,
		}
	}
	return stdout.Bytes(), nil
}

// Packs the objects list names, each with a name that orders its deltas, as objects/pack/<prefix>-<hash>.pack and .idx
// of the bare repository at directory, answering the hash (GitStorePacker).
func (self *EvsGitRunner) packStore(ctx context.Context, directory string, prefix string, list io.Reader) (string, error) {
	out, err := self.RunWith(ctx, &EvsGitRunArgs{Dir: directory, Input: list, Args: []string{"pack-objects", "-q", "objects/pack/" + prefix}})
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

// A git command that failed: its subcommand and exit code, never git's own text, which may name paths.
type EvsGitExitError struct {
	Command string
	// -1 for a command that did not start, or that its time bound or a signal ended; 1 for one that said what it fails on
	// (EvsGitRunArgs.FailsOn) and chose no code for it.
	Code int
	// Git said that this device's disk has no room.
	DiskFull bool
	// Git said that the system gave it no memory, process or open file.
	Starved bool
	// Its time bound ended it.
	TimedOut bool
}

// TimedOut, for a caller that is built without git too.
func (self *EvsGitExitError) timedOut() bool {
	return self.TimedOut
}

// The subcommand and code.
func (self *EvsGitExitError) Error() string {
	return fmt.Sprintf("%s: %s exited %d", ErrEvsGitFailed, self.Command, self.Code)
}

// ErrEvsGitFailed, and syscall.ENOSPC beside it on a full disk.
func (self *EvsGitExitError) Unwrap() []error {
	if self.DiskFull {
		return []error{ErrEvsGitFailed, syscall.ENOSPC}
	}
	return []error{ErrEvsGitFailed}
}

// The exit code of a git command's failure, false for an error that is no exit.
func EvsGitExitCode(err error) (int, bool) {
	var exitError *EvsGitExitError
	if errors.As(err, &exitError) {
		return exitError.Code, true
	}
	return 0, false
}

// Whether git itself refused, which it does again for the same input: an exit it chose for another reason than a full
// disk or what the system would not give it just then. A command that did not start, or that its time bound or the system
// ended, says nothing of its input.
func evsGitRefused(err error) bool {
	var exitError *EvsGitExitError
	return errors.As(err, &exitError) && 0 < exitError.Code && !exitError.Starved && !storeDiskFull(err)
}

// The absolute path of the git it runs.
func (self *EvsGitRunner) Path() string {
	return self.gitPath
}

// The environment git runs in, for a command the caller starts itself, such as git-receive-pack behind a front,
// with extra added: nothing of the daemon's own.
func (self *EvsGitRunner) Environment(extra ...string) []string {
	return append(self.environment(), extra...)
}

// The git subcommand, for an error that names no path.
func firstWordOf(args []string) string {
	for 2 < len(args) && args[0] == "-c" {
		args = args[2:]
	}
	if len(args) == 0 {
		return "git"
	}
	return args[0]
}

// A long-lived git process with its standard input and output piped: one a reader such as cat-file --batch keeps open
// and asks in turn. It runs in Run's environment, bounded by ctx and by Close, not by GitCommandTimeout; its standard
// error is dropped, since it may name paths (I-13).
type EvsGitProcess struct {
	command *exec.Cmd
	cancel  context.CancelFunc
	Stdin   io.WriteCloser
	Stdout  io.ReadCloser
}

// Starts git with args in dir, which must be absolute.
func (self *EvsGitRunner) Start(ctx context.Context, dir string, args ...string) (*EvsGitProcess, error) {
	return self.StartWith(ctx, dir, nil, args...)
}

// Starts git as Start does, env added to the clean environment: a hook's quarantine.
func (self *EvsGitRunner) StartWith(ctx context.Context, dir string, env []string, args ...string) (*EvsGitProcess, error) {
	if !filepath.IsAbs(dir) {
		return nil, fmt.Errorf("%w: a git directory by a relative path", errInvalidSettings)
	}
	runCtx, cancel := context.WithCancel(ctx)
	command := CommandWithoutWindow(exec.CommandContext(runCtx, self.gitPath, append([]string{"-C", dir}, args...)...))
	command.Env = append(self.environment(), env...)
	command.Dir = self.home
	command.Stderr = io.Discard
	stdin, err := command.StdinPipe()
	if err != nil {
		cancel()
		return nil, err
	}
	stdout, err := command.StdoutPipe()
	if err != nil {
		cancel()
		return nil, err
	}
	if err := command.Start(); err != nil {
		cancel()
		return nil, fmt.Errorf("%w: %s did not start", ErrEvsGitFailed, firstWordOf(args))
	}
	return &EvsGitProcess{command: command, cancel: cancel, Stdin: stdin, Stdout: stdout}, nil
}

// Waits for the end of a process whose output was read to its end, nil where git ended well: the output of one that gave up
// or was killed ends as any other does. Close may still follow.
func (self *EvsGitProcess) Ended() error {
	self.Stdin.Close()
	err := self.command.Wait()
	self.cancel()
	if err != nil {
		return fmt.Errorf("%w: a listing cut short", ErrEvsGitFailed)
	}
	return nil
}

// Ends it: its input closed and the process stopped, so a reader that left output unread never blocks it, then
// waited for.
func (self *EvsGitProcess) Close() error {
	self.Stdin.Close()
	self.cancel()
	self.command.Wait()
	return nil
}
