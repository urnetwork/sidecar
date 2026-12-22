package computer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

// A program that Start started, and everything it started.
type Process struct {
	computer *Computer
	// Its process id.
	pid    int
	stdout string
	stderr string
	// Closed when the program itself has ended, and when everything it started has too.
	exited chan struct{}
	ended  chan struct{}
	exit   int

	stateLock sync.Mutex
	// Every process running, the program's own and those it started.
	pids    map[int]bool
	stopped bool
}

// Starts a program in the computer as its person, or as the one the command names. What it writes to its output is kept in files, so a program it leaves
// running holds nothing open.
func (self *Computer) Start(command *Command) (*Process, error) {
	if command == nil || len(command.Argv) == 0 || command.Argv[0] == "" {
		return nil, fmt.Errorf("%w: a command needs a program", ErrArgs)
	}
	account := self.account(command.Person)
	if account == nil {
		return nil, fmt.Errorf("%w: no account %s", ErrArgs, command.Person)
	}
	env := command.Env
	if env == nil {
		env = self.EnvironOf(account.name)
	}
	dir := command.Dir
	if dir == "" {
		dir = account.home
	}
	folder, err := self.view.resolve("/", dir, true, nil)
	if err != nil || folder.info == nil {
		return nil, fmt.Errorf("computer: the folder %s: %w", dir, errors.Join(err, fs.ErrNotExist))
	}
	program, err := self.find(command.Argv[0], env, folder.guest)
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	self.started += 1
	prefix := filepath.Join(self.control, fmt.Sprintf("%d", self.started))
	self.stateLock.Unlock()
	process := &Process{
		computer: self,
		stdout:   prefix + ".out",
		stderr:   prefix + ".err",
		exited:   make(chan struct{}),
		ended:    make(chan struct{}),
		pids:     map[int]bool{},
	}
	files := []*os.File{}
	defer func() {
		// a terminal stays the caller's
		for _, file := range files {
			if file != command.Terminal {
				file.Close()
			}
		}
	}()
	if command.Terminal != nil {
		files = append(files, command.Terminal, command.Terminal, command.Terminal)
	} else {
		stdin, err := os.Open(os.DevNull)
		var feed *os.File
		if command.Stdin != nil && err == nil {
			stdin.Close()
			stdin, feed, err = os.Pipe()
		}
		if err != nil {
			return nil, err
		}
		files = append(files, stdin)
		if feed != nil {
			go func() {
				// the program may end before it has read everything
				io.Copy(feed, command.Stdin)
				feed.Close()
			}()
		}
		for _, name := range []string{process.stdout, process.stderr} {
			file, err := os.OpenFile(name, os.O_CREATE|os.O_WRONLY|os.O_APPEND|os.O_EXCL, 0o600)
			if err != nil {
				return nil, err
			}
			files = append(files, file)
			if err := reserve(file, self.settings.OutputByteCount); err != nil {
				return nil, fmt.Errorf("computer: this machine has no room for what %s says: %w", program, err)
			}
		}
	}
	started := make(chan error, 1)
	self.stateLock.Lock()
	self.running[process] = true
	self.stateLock.Unlock()
	go func() {
		self.supervise(process, &launch{account: account, program: program, argv: command.Argv, env: env, dir: folder.host, files: files, terminal: command.Terminal != nil}, started)
		self.stateLock.Lock()
		delete(self.running, process)
		self.stateLock.Unlock()
		close(process.ended)
	}()
	if err := <-started; err != nil {
		return nil, fmt.Errorf("computer: starting %s: %w", program, err)
	}
	return process, nil
}

// What a supervisor starts.
type launch struct {
	account  *account
	program  string
	argv     []string
	env      []string
	dir      string
	files    []*os.File
	terminal bool
}

// The program a name means, as a shell finds it.
func (self *Computer) find(name string, env []string, dir string) (string, error) {
	names := []string{name}
	if !strings.Contains(name, "/") {
		names = nil
		for _, pair := range env {
			if folders, ok := strings.CutPrefix(pair, "PATH="); ok {
				names = nil
				for _, folder := range strings.Split(folders, ":") {
					names = append(names, path.Join("/", folder, name))
				}
			}
		}
	}
	for _, candidate := range names {
		found, err := self.view.resolve(dir, candidate, true, nil)
		if err == nil && found.info != nil && found.info.Mode().IsRegular() && found.info.Mode()&0o111 != 0 {
			if !path.IsAbs(candidate) {
				candidate = path.Join(dir, candidate)
			}
			return candidate, nil
		}
	}
	return "", fmt.Errorf("computer: no program %s: %w", name, fs.ErrNotExist)
}

// Runs a program to its end; what it leaves running goes on. When ctx ends first, the program and all it started are
// killed, and the error is ErrStopped.
func (self *Computer) Run(ctx context.Context, command *Command) (*Result, error) {
	process, err := self.Start(command)
	if err != nil {
		return nil, err
	}
	result, err := process.Wait(ctx)
	if err != nil {
		process.Stop()
	}
	return result, err
}

// Its process id.
func (self *Process) Pid() int {
	return self.pid
}

// Closed when the program itself has ended.
func (self *Process) Exited() <-chan struct{} {
	return self.exited
}

// Its output so far.
func (self *Process) Output() (stdout string, stderr string) {
	out, _ := os.ReadFile(self.stdout)
	errs, _ := os.ReadFile(self.stderr)
	return string(out), string(errs)
}

// Waits for the program itself to end. When it was killed by a test, Stop, Kill or OnExec, the error is ErrStopped and
// the result holds what it had written.
func (self *Process) Wait(ctx context.Context) (*Result, error) {
	var err error
	select {
	case <-self.exited:
	case <-ctx.Done():
		err = fmt.Errorf("%w: %w", ErrStopped, context.Cause(ctx))
	}
	result := &Result{}
	result.Stdout, result.Stderr = self.Output()
	if err != nil {
		return result, err
	}
	result.Exit = self.exit
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.stopped {
		return result, ErrStopped
	}
	return result, nil
}

// Sends the program a signal.
func (self *Process) Signal(signal syscall.Signal) error {
	select {
	case <-self.exited:
		return os.ErrProcessDone
	default:
		return sendSignal(self.pid, signal)
	}
}

// Kills the program and everything it started, and waits for their end.
func (self *Process) Stop() error {
	self.kill()
	timer := time.NewTimer(self.computer.settings.StopTimeout)
	defer timer.Stop()
	select {
	case <-self.ended:
		return nil
	case <-timer.C:
		return fmt.Errorf("computer: a killed program has not ended in %s", self.computer.settings.StopTimeout)
	}
}

func (self *Process) kill() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.stopped = true
	for pid := range self.pids {
		sendSignal(pid, syscall.SIGKILL)
	}
}

// Kills everything running in the computer at once, as a power cut does, and waits for its end. The computer can be
// used on.
func (self *Computer) Kill() error {
	errs := []error{}
	processes := self.killAll()
	for _, process := range processes {
		errs = append(errs, process.Stop())
	}
	return errors.Join(errs...)
}

func (self *Computer) killAll() []*Process {
	self.stateLock.Lock()
	processes := []*Process{}
	for process := range self.running {
		processes = append(processes, process)
	}
	self.stateLock.Unlock()
	for _, process := range processes {
		process.kill()
	}
	return processes
}

// Kills what still runs and answers Err. The root stays.
func (self *Computer) Close() error {
	err := self.Kill()
	self.stateLock.Lock()
	sockets := self.sockets
	self.sockets = ""
	self.stateLock.Unlock()
	if sockets != "" {
		err = errors.Join(err, os.RemoveAll(sockets))
	}
	return errors.Join(err, self.Err())
}

func (self *Computer) problem(err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.problems = append(self.problems, err)
}
