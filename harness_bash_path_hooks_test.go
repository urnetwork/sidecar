//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js && (darwin || linux)

// bash's first path (HARN-M14-05's bash brought forward under CO-57; plan HARNESS-MODES's harness-bash-timeout): an
// enclave's Harness, its agents' container wired, runs an enclave-profile agent on a real Sidecar's session journal
// and run store, and computetest's scripted model calls bash through INFER's own router. The container is this host
// standing in for the agents' container: each Exec runs its argv directly, as a real process in a process group of its
// own that a kill ends whole, as the container's cgroup leaf is (enclave_container_linux.go). The Harness's clock is a
// fake one the test moves, so the limit fires only once the command's output so far has been read.
//
// Recorded conditions: the host's /bin/bash, the Harness's settings at their defaults, strong harness (the scripted model
// is unmeasured), no turn hooks. ENC's systemd-nspawn container, its seccomp shim and cgroup.kill, and `ur harness
// serve` on the enclave leg are not on this path: their own tests and the enclave leg's integration runs hold them.

package sidecar_test

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// This host's stand-in for the agents' container: each Exec a real process in a group of its own, its streams
// counted as they arrive so the test knows what the command wrote before it moves the clock.
type testHarnessBashHostContainer struct {
	t *testing.T

	stateLock sync.Mutex
	groups    []int
	commands  [][]string
	// the bytes each stream has carried, and a channel that closes at the next write
	written map[string]int
	wrote   chan struct{}
}

func newTestHarnessBashHostContainer(t *testing.T) *testHarnessBashHostContainer {
	container := &testHarnessBashHostContainer{t: t, written: map[string]int{}, wrote: make(chan struct{})}
	// leaves no process of the test's behind, whatever the test reached
	t.Cleanup(container.killAll)
	return container
}

// Kills every group this container started, so a failing test's stuck call ends before the Harness closes.
func (self *testHarnessBashHostContainer) killAll() {
	for _, group := range self.processGroups() {
		syscall.Kill(-group, syscall.SIGKILL)
	}
}

// Runs spec's argv here, in a group of its own, with spec's environment and this host's search path.
func (self *testHarnessBashHostContainer) Exec(ctx context.Context, spec *sidecar.EnclaveContainerExec) (sidecar.EnclaveContainerProcess, error) {
	if len(spec.Argv) == 0 || spec.User != "root" {
		return nil, sidecar.ErrEnclaveContainerRefused
	}
	cmd := exec.Command(spec.Argv[0], spec.Argv[1:]...)
	cmd.Env = append(slices.Clone(spec.Env), "PATH=/usr/bin:/bin")
	cmd.Dir = self.t.TempDir()
	cmd.Stdin = spec.Stdin
	cmd.Stdout = &testHarnessBashCountedWriter{container: self, stream: "stdout", writer: spec.Stdout}
	cmd.Stderr = &testHarnessBashCountedWriter{container: self, stream: "stderr", writer: spec.Stderr}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.commands = append(self.commands, slices.Clone(spec.Argv))
	self.groups = append(self.groups, cmd.Process.Pid)
	return &testHarnessBashHostProcess{cmd: cmd}, nil
}

func (self *testHarnessBashHostContainer) processGroups() []int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.groups)
}

// Returns once stdout and stderr have each carried at least the bytes asked, or fails the test when ctx ends.
func (self *testHarnessBashHostContainer) awaitWritten(ctx context.Context, stdout int, stderr int) {
	self.t.Helper()
	for {
		var wrote chan struct{}
		var enough bool
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			wrote = self.wrote
			enough = stdout <= self.written["stdout"] && stderr <= self.written["stderr"]
		}()
		if enough {
			return
		}
		select {
		case <-wrote:
		case <-ctx.Done():
			self.t.Fatalf("the command wrote %v, want %d and %d bytes", self.written, stdout, stderr)
		}
	}
}

// One stream of a host process: what the tool keeps, counted for the test.
type testHarnessBashCountedWriter struct {
	container *testHarnessBashHostContainer
	stream    string
	writer    io.Writer
}

func (self *testHarnessBashCountedWriter) Write(data []byte) (int, error) {
	n, err := self.writer.Write(data)
	self.container.stateLock.Lock()
	defer self.container.stateLock.Unlock()
	self.container.written[self.stream] += n
	close(self.container.wrote)
	self.container.wrote = make(chan struct{})
	return n, err
}

// A host process as the container's system answers one (enclave_container_linux.go): its exit code, -1 for a signal.
type testHarnessBashHostProcess struct {
	cmd *exec.Cmd
}

func (self *testHarnessBashHostProcess) Pid() int {
	return self.cmd.Process.Pid
}

func (self *testHarnessBashHostProcess) Wait() (int, error) {
	err := self.cmd.Wait()
	if self.cmd.ProcessState == nil {
		return -1, err
	}
	var exitErr *exec.ExitError
	if err != nil && !errors.As(err, &exitErr) {
		return -1, err
	}
	return self.cmd.ProcessState.ExitCode(), nil
}

func (self *testHarnessBashHostProcess) Signal(signal os.Signal) error {
	sig, ok := signal.(syscall.Signal)
	if !ok {
		return sidecar.ErrEnclaveContainerRefused
	}
	return syscall.Kill(-self.cmd.Process.Pid, sig)
}

func (self *testHarnessBashHostProcess) Terminate() error {
	return self.cmd.Process.Signal(syscall.SIGTERM)
}

// Ends the process's whole group, as cgroup.kill ends an Exec's leaf; a group already gone is no error.
func (self *testHarnessBashHostProcess) Kill() error {
	if err := syscall.Kill(-self.cmd.Process.Pid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
		return err
	}
	return nil
}

// The fixed skill an enclave agent starts with here.
type testHarnessBashSkill struct{}

func (self testHarnessBashSkill) Text(profile sidecar.HarnessProfile) (string, error) {
	return "Run the commands you are asked to in the enclave and report what they printed.", nil
}

func (self testHarnessBashSkill) Register(ctx context.Context, registration *sidecar.HarnessAgentRegistration) (string, error) {
	return registration.Name, nil
}

// Returns once clock has a timer pending at at, or fails the test when ctx ends.
func testHarnessBashAwaitTimerAt(ctx context.Context, t *testing.T, clock *sidecartest.FakeClock, at time.Time) {
	t.Helper()
	for {
		pending, added := clock.WatchTimers()
		if slices.ContainsFunc(pending, at.Equal) {
			return
		}
		select {
		case <-added:
		case <-ctx.Done():
			t.Fatalf("no timer at %s: %v", at, pending)
		}
	}
}

// The model's prompt and the results it reads, which its next turns match.
const (
	testHarnessBashPrompt = "Run the build's slow check, then the quick one, and report both."
	// the slow check starts a child that holds both streams, writes to each, and waits on the child; the child is
	// started before the writes, so once the test has read them no fork can race the stop's group kill (on darwin a
	// child forked as its group is killed can outlive it)
	testHarnessBashSlow       = `sleep 1000 & printf 'partial <out>'; printf 'partial err' >&2; wait`
	testHarnessBashSlowResult = `{"timed_out":true,"stdout":"partial <out>","stderr":"partial err"}`
	testHarnessBashQuick      = `printf 'quick done'; printf 'warned' >&2; exit 3`
	testHarnessBashQuickText  = `{"exit_code":3,"timed_out":false,"stdout":"quick done","stderr":"warned"}`
	// bash's schema answers a timeout_s of 0 before bash reads it (DESIGN-COMPUTE §31.5)
	testHarnessBashRangeText = `Arguments member "timeout_s" must be at least 1.`
	testHarnessBashAnswer    = "The slow check timed out after its partial output; the quick one exited 3."
)

// The strong model records its plan through work_plan before asking bash to run either command.
// An enclave agent's model calls bash with timeout_s 1 on a command that writes to both streams and then waits on a
// child holding them: once both writes are read the test moves the Harness's clock to the limit exactly, and the
// model reads the output so far marked timed_out. The call returned only once the command's whole group was killed and
// every holder of its pipes had exited, since the process's Wait returns only then, so nothing it started outlives it.
// The model then calls bash on a quick command, which answers its exit code and both streams on time, and a timeout_s
// of 0, which bash's schema refuses before anything runs. The run reads as the container's, and the agent's first request
// declared bash with its schema. A Harness with no container refuses the enclave profile, and an enclave's Harness
// the local one.
func TestHarnessBashFirstPathOnAnEnclaveHarness(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	net := sidecartest.NewNet(ctx, nil)
	defer net.Close()
	device, err := net.AddSidecar("enclave-bash", nil)
	if err != nil {
		t.Fatal(err)
	}
	journal, err := device.Sidecar().SessionJournal()
	if err != nil {
		t.Fatal(err)
	}
	runs, err := device.Sidecar().Runs()
	if err != nil {
		t.Fatal(err)
	}
	const plan = `{"goal":"Run both build checks","done":"Report both outcomes",` +
		`"first_pass":["Run the slow check then the quick check"],"deadline":"during this run"}`
	model, err := computetest.NewScriptedModel(&computetest.ScriptedModelArgs{Turns: []*computetest.ScriptedTurn{
		{Match: &computetest.ScriptedMatch{UserText: testHarnessBashPrompt}, ToolCalls: []*computetest.ScriptedToolCall{
			{Id: "plan", Name: sidecar.AgentToolWorkPlan, Arguments: plan}}},
		{Match: &computetest.ScriptedMatch{ToolCallId: "plan", ToolResultText: "Work plan updated."}, ToolCalls: []*computetest.ScriptedToolCall{
			{Id: "slow", Name: "bash", Arguments: `{"command":"` + testHarnessBashSlow + `","timeout_s":1}`}}},
		{Match: &computetest.ScriptedMatch{ToolCallId: "slow", ToolResultText: testHarnessBashSlowResult}, ToolCalls: []*computetest.ScriptedToolCall{
			{Id: "quick", Name: "bash", Arguments: `{"command":"` + testHarnessBashQuick + `"}`}}},
		{Match: &computetest.ScriptedMatch{ToolCallId: "quick", ToolResultText: testHarnessBashQuickText}, ToolCalls: []*computetest.ScriptedToolCall{
			{Id: "zero", Name: "bash", Arguments: `{"command":"printf never","timeout_s":0}`}}},
		{Match: &computetest.ScriptedMatch{ToolCallId: "zero", ToolResultText: testHarnessBashRangeText}, Text: []string{testHarnessBashAnswer}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	router, err := model.Router(nil)
	if err != nil {
		t.Fatal(err)
	}
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	sources := sidecar.NewSessionHarnessSources(&sidecar.SessionHarnessSourcesArgs{Journal: journal, Runs: runs, Version: sidecar.Version})
	settings := sidecar.DefaultHarnessSettings()
	settings.RetryCount = 0

	harnessArgs := func(container sidecar.HarnessContainer) *sidecar.HarnessArgs {
		return &sidecar.HarnessArgs{
			Router: router, Settings: settings, Clock: clock, Journal: sources.Journal, Runs: runs, Skill: testHarnessBashSkill{},
			WorkspaceParent: t.TempDir(), TurnHooks: map[string]sidecar.HarnessTurnHook{}, Observer: sources.Observer,
			Container: container,
		}
	}
	deviceHarness, err := sidecar.NewHarness(harnessArgs(nil))
	if err != nil {
		t.Fatal(err)
	}
	defer deviceHarness.Close()
	if _, err := deviceHarness.NewAgent(ctx, &sidecar.HarnessAgentSpec{Name: "builder", Model: computetest.ScriptedModelDefaultName,
		Profile: sidecar.HarnessProfileEnclave, Tools: []string{"bash"}}); !errors.Is(err, sidecar.ErrHarnessSpecInvalid) {
		t.Fatalf("a Harness with no container started an enclave agent: %v", err)
	}

	container := newTestHarnessBashHostContainer(t)
	harness, err := sidecar.NewHarness(harnessArgs(container))
	if err != nil {
		t.Fatal(err)
	}
	defer harness.Close()
	// before the Harness closes: a call stuck on a process that outlived its kill ends
	defer container.killAll()
	sources.Bind(harness)
	if _, err := harness.NewAgent(ctx, &sidecar.HarnessAgentSpec{Name: "local", Model: computetest.ScriptedModelDefaultName,
		Profile: sidecar.HarnessProfileLocal}); !errors.Is(err, sidecar.ErrHarnessSpecInvalid) {
		t.Fatalf("an enclave's Harness started a local agent: %v", err)
	}
	agent, err := harness.NewAgent(ctx, &sidecar.HarnessAgentSpec{Name: "builder", Model: computetest.ScriptedModelDefaultName,
		Tools: []string{"bash", sidecar.AgentToolWorkPlan}})
	if err != nil {
		t.Fatal(err)
	}
	started := clock.Now()
	if err := agent.Prompt(ctx, testHarnessBashPrompt, nil); err != nil {
		t.Fatal(err)
	}
	container.awaitWritten(ctx, len("partial <out>"), len("partial err"))
	testHarnessBashAwaitTimerAt(ctx, t, clock, started.Add(time.Second))
	clock.Advance(time.Second)
	if err := agent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}

	if model.Remaining() != 0 {
		t.Fatalf("the model has %d turns left: it did not read the results it expected", model.Remaining())
	}
	calls := model.Calls()
	if len(calls) != 5 {
		t.Fatalf("the model took %d calls", len(calls))
	}
	declared, planDeclared := false, false
	for _, tool := range calls[0].Request.Tools {
		planDeclared = planDeclared || tool.Name == sidecar.AgentToolWorkPlan
		declared = declared || tool.Name == "bash" && strings.Contains(string(tool.Schema), `"timeout_s"`)
	}
	if !planDeclared {
		t.Error("the agent's first request did not declare work_plan")
	}
	if !declared {
		t.Error("the agent's first request did not declare bash with timeout_s")
	}
	if !slices.Contains(agent.Run().TaintReasons(), sidecar.RunTaintEnclaveContainer) {
		t.Errorf("the run's taint reasons are %v", agent.Run().TaintReasons())
	}
	func() {
		container.stateLock.Lock()
		defer container.stateLock.Unlock()
		commands := container.commands
		if len(commands) != 4 {
			t.Errorf("%d commands ran, want two checks and their two commands", len(commands))
			return
		}
		for _, index := range []int{0, 2} {
			run := commands[index+1]
			if len(run) != 3 || !slices.Equal(commands[index], []string{"/bin/bash", "-n", "-c", run[2]}) {
				t.Errorf("check and command %q", commands[index:index+2])
			}
		}
	}()
	// the slow command's stop bound, and the quick one's limit, each set from the clock as it stood then
	for _, at := range []time.Time{started.Add(time.Second + settings.BashStopTimeout), started.Add(time.Second + settings.BashTimeout)} {
		if pending := clock.PendingTimers(); slices.ContainsFunc(pending, at.Equal) {
			t.Errorf("a wait at %s is still armed: %v", at, pending)
		}
	}
}
