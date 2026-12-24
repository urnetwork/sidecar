//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// A run's own machine, as far as the harness can tell: a home folder made for it, the system's programs read-only, no
// network, no other process, and nothing of the person whose computer this is. The one way out is the meter's socket.
// Linux's bwrap makes it; without bwrap no attached harness is run.

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// The made-up person's folders, the same in every run.
const (
	sandboxHome    = "/home/sam"
	sandboxProject = sandboxHome + "/plum"
	sandboxUr      = sandboxHome + "/.local/bin/" + standInName
	sandboxInside  = "/opt/run/" + insideName
	sandboxHarness = "/opt/harness"
	sandboxMeter   = "/run/meter"
	meterSocket    = "meter.sock"
	meterAddress   = "127.0.0.1:8089"
)

// The name the program is started by to run a command inside the sandbox.
const insideName = "inside"

// One command in the sandbox.
type sandboxCommand struct {
	// The run's folder on this machine: home/ and meter/ below it.
	directory string
	// This program, which is also ur's stand-in and the first process inside.
	self string
	// What stands at ur's place: this program, or the release's own ur for the install.
	ur string
	// A folder with the harness's program, mounted read-only at sandboxHarness; empty for none.
	harness string
	// Shows the machine's real process table. ur's install refuses to accept for a person when a harness started it, and
	// it must be able to see that.
	realProcesses bool
	environment   []string
	words         []string
	input         string
	outputLimit   int
	// How long the command has once ended is closed.
	stopTimeout time.Duration
	// Closed when the run was stopped on purpose; nil for a command that ends by itself.
	ended <-chan struct{}
}

// What a command in the sandbox came to.
type sandboxResult struct {
	exitCode int
	output   string
	// The time ran out, and the command was killed.
	timedOut bool
	// It was killed after the run was stopped, having not ended by itself.
	killed bool
}

var errNoSandbox = errors.New("bwrap isn't installed, and no harness is run outside a sandbox")

// Runs the command, until it ends, or ctx does, or its time after a stop is over.
func (self *sandboxCommand) run(ctx context.Context) (*sandboxResult, error) {
	bwrap, err := exec.LookPath("bwrap")
	if err != nil {
		return nil, errNoSandbox
	}
	passwd := filepath.Join(self.directory, "passwd")
	line := fmt.Sprintf("sam:x:%d:%d:Sam:%s:/bin/bash\n", os.Getuid(), os.Getgid(), sandboxHome)
	if err := os.WriteFile(passwd, []byte(line), 0o644); err != nil {
		return nil, err
	}
	args := []string{"--unshare-user", "--unshare-ipc", "--unshare-net", "--unshare-uts", "--die-with-parent", "--new-session",
		"--hostname", "laptop"}
	if self.realProcesses {
		args = append(args, "--ro-bind", "/proc", "/proc")
	} else {
		args = append(args, "--unshare-pid", "--proc", "/proc")
	}
	args = append(args, "--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin", "--symlink", "usr/sbin", "/sbin",
		"--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64", "--ro-bind-try", "/etc/alternatives", "/etc/alternatives",
		"--ro-bind", passwd, "/etc/passwd", "--dev", "/dev", "--tmpfs", "/tmp",
		"--bind", filepath.Join(self.directory, "home"), sandboxHome,
		"--ro-bind", self.ur, sandboxUr,
		"--ro-bind", self.self, sandboxInside,
		"--bind", filepath.Join(self.directory, "meter"), sandboxMeter)
	if self.harness != "" {
		args = append(args, "--ro-bind", self.harness, sandboxHarness)
	}
	args = append(args, "--chdir", sandboxProject, "--clearenv")
	environment := append([]string{"HOME=" + sandboxHome, "USER=sam", "LANG=C.UTF-8", "SHELL=/bin/bash", "TERM=dumb",
		"PATH=" + filepath.Dir(sandboxUr) + ":/usr/local/bin:/usr/bin:/bin"}, self.environment...)
	for _, setting := range environment {
		name, value, _ := strings.Cut(setting, "=")
		args = append(args, "--setenv", name, value)
	}
	args = append(args, "--", sandboxInside)
	args = append(args, self.words...)

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	output := &tailWriter{limit: self.outputLimit}
	command := exec.CommandContext(ctx, bwrap, args...)
	command.Env = []string{"PATH=/usr/bin:/bin"}
	command.Stdin = strings.NewReader(self.input)
	command.Stdout, command.Stderr = output, output
	// a child that kept the output open mustn't hold a killed command
	command.WaitDelay = time.Second
	if err := command.Start(); err != nil {
		return nil, err
	}
	finished := make(chan struct{})
	killed := make(chan bool, 1)
	go func() {
		select {
		case <-finished:
			killed <- false
			return
		case <-self.ended:
		}
		timer := time.NewTimer(self.stopTimeout)
		defer timer.Stop()
		select {
		case <-finished:
			killed <- false
		case <-timer.C:
			cancel()
			killed <- true
		}
	}()
	err = command.Wait()
	overtime := ctx.Err() != nil
	close(finished)
	result := &sandboxResult{killed: <-killed, output: output.String(), exitCode: command.ProcessState.ExitCode()}
	result.timedOut = overtime && !result.killed
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) && !overtime && !errors.Is(err, exec.ErrWaitDelay) {
		return nil, err
	}
	return result, nil
}

// Keeps the end of what was written.
type tailWriter struct {
	stateLock sync.Mutex
	limit     int
	data      []byte
}

func (self *tailWriter) Write(data []byte) (int, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.data = append(self.data, data...)
	if 2*self.limit < len(self.data) {
		self.data = append([]byte(nil), self.data[len(self.data)-self.limit:]...)
	}
	return len(data), nil
}

func (self *tailWriter) String() string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return string(self.data[max(0, len(self.data)-self.limit):])
}

// The first process inside the sandbox: it joins the loopback address the harness calls to the meter's socket, then
// runs the harness's command, and ends with its exit code. The words "install <harness>" run the install instead.
func runInside(words []string) int {
	if len(words) == 0 {
		return 2
	}
	if len(words) == 2 && words[0] == "install" {
		if err := installReleaseHere(words[1]); err != nil {
			fmt.Fprintf(os.Stderr, "install: %v\n", err)
			return 1
		}
		return 0
	}
	socket := filepath.Join(sandboxMeter, meterSocket)
	if _, err := os.Stat(socket); err == nil {
		listener, err := net.Listen("tcp", meterAddress)
		if err != nil {
			fmt.Fprintf(os.Stderr, "inside: %v\n", err)
			return 1
		}
		go joinConnections(listener, socket)
	}
	command := exec.Command(words[0], words[1:]...)
	command.Stdin, command.Stdout, command.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := command.Run(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return exit.ExitCode()
		}
		fmt.Fprintf(os.Stderr, "inside: %v\n", err)
		return 1
	}
	return 0
}

// Copies each connection of listener to one of its own at socket, both ways.
func joinConnections(listener net.Listener, socket string) {
	for {
		outer, err := listener.Accept()
		if err != nil {
			return
		}
		go func() {
			defer outer.Close()
			inner, err := net.Dial("unix", socket)
			if err != nil {
				return
			}
			defer inner.Close()
			go func() {
				_, _ = io.Copy(inner, outer)
				_ = inner.(*net.UnixConn).CloseWrite()
			}()
			_, _ = io.Copy(outer, inner)
		}()
	}
}
