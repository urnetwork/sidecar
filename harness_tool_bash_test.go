//go:build !ios_extension && !sidecar_http

// bash (harness_tool_bash.go) through the tool-call path on a fake container whose processes the test ends, on
// synctest's clock, each world (its run store and run) made outside the bubble and each call inside it: the command bash runs and how, the limit and the default, the exit code, each stream's cap, every
// refusal before anything runs, the taint before the process starts, a cancel, a kill that fails, and the profiles:
// the local profile has no bash, and an enclave Harness with no container runs nothing. A real process under a real
// Harness and model is harness_bash_path_test.go's.

package sidecar

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// A process of the fake container: it ends when the test exits it, or at a kill where kills end it.
type testHarnessBashProcess struct {
	exited   chan struct{}
	exitOnce sync.Once
	code     int
	// whether a kill ends it, and what a kill answers
	killEnds bool
	killErr  error
	// whether the kernel ended it for memory
	memoryKilled bool

	stateLock sync.Mutex
	kills     int
}

// The most memory a killed process of the fake container held.
const testHarnessBashPeak = int64(3) * 1024 * 1024 * 1024

// See EnclaveContainerMemoryKill.
func (self *testHarnessBashProcess) MemoryKill() (int64, bool) {
	if !self.memoryKilled {
		return 0, false
	}
	return testHarnessBashPeak, true
}

func (self *testHarnessBashProcess) exit(code int) {
	self.exitOnce.Do(func() {
		self.code = code
		close(self.exited)
	})
}

func (self *testHarnessBashProcess) Pid() int {
	return 20
}

func (self *testHarnessBashProcess) Wait() (int, error) {
	<-self.exited
	return self.code, nil
}

func (self *testHarnessBashProcess) Signal(signal os.Signal) error {
	return nil
}

func (self *testHarnessBashProcess) Terminate() error {
	return nil
}

func (self *testHarnessBashProcess) Kill() error {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.kills += 1
	}()
	if self.killEnds {
		self.exit(-1)
	}
	return self.killErr
}

func (self *testHarnessBashProcess) killCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.kills
}

// A container whose each Exec writes the output the test set, whole, before it returns the process, which then runs
// until the test or a kill ends it.
type testHarnessBashContainer struct {
	stdout [][]byte
	stderr [][]byte
	// called at each Exec before anything is written; an error refuses the Exec
	onExec   func(spec *EnclaveContainerExec) error
	killErr  error
	killEnds bool
	// whether the kernel ends each process for memory
	memoryKilled bool
	// where set, takes each process once it runs
	began chan *testHarnessBashProcess

	stateLock sync.Mutex
	execs     []*EnclaveContainerExec
	processes []*testHarnessBashProcess
}

func newTestHarnessBashContainer() *testHarnessBashContainer {
	return &testHarnessBashContainer{killEnds: true}
}

func (self *testHarnessBashContainer) Exec(ctx context.Context, spec *EnclaveContainerExec) (EnclaveContainerProcess, error) {
	if self.onExec != nil {
		if err := self.onExec(spec); err != nil {
			return nil, err
		}
	}
	for _, data := range self.stdout {
		spec.Stdout.Write(data)
	}
	for _, data := range self.stderr {
		spec.Stderr.Write(data)
	}
	process := &testHarnessBashProcess{exited: make(chan struct{}), killEnds: self.killEnds, killErr: self.killErr, memoryKilled: self.memoryKilled}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.execs = append(self.execs, spec)
	self.processes = append(self.processes, process)
	if self.began != nil {
		self.began <- process
	}
	return process, nil
}

func (self *testHarnessBashContainer) started() ([]*EnclaveContainerExec, []*testHarnessBashProcess) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.execs), slices.Clone(self.processes)
}

// A run store whose taints fail, so nothing past one runs.
type testHarnessBashTaintFails struct {
	*RunStore
}

func (self *testHarnessBashTaintFails) Taint(ctx context.Context, runId Id, reason RunTaintReason) error {
	return errors.New("planted: the run file does not write")
}

// bash on container for a Harness with settings, and one enclave-profile run's call of it through the tool-call path.
type testHarnessBashWorld struct {
	tool      *harnessBashTool
	spec      *HarnessToolSpec
	container *testHarnessBashContainer
	run       *HarnessRun
}

func newTestHarnessBashWorld(t *testing.T, settings *HarnessSettings, runs HarnessRunStore) *testHarnessBashWorld {
	t.Helper()
	if settings == nil {
		settings = DefaultHarnessSettings()
	}
	if runs == nil {
		_, runs, _ = newTestRunStoreOn(t, NewSidecarMemoryBackend())
	}
	container := newTestHarnessBashContainer()
	harness := &Harness{settings: settings, clock: RealClock{}, container: container}
	spec := harnessToolSpecs[harnessToolBash]
	tool, err := spec.New(harness)
	if err != nil {
		t.Fatal(err)
	}
	run, err := NewHarnessRun(context.Background(), &HarnessRunArgs{RunId: NewId(), AgentId: NewId(), Runs: runs})
	if err != nil {
		t.Fatal(err)
	}
	return &testHarnessBashWorld{tool: tool.(*harnessBashTool), spec: spec, container: container, run: run}
}

// One call of the world's run in profile.
func (self *testHarnessBashWorld) call(ctx context.Context, profile HarnessProfile, args string) (*HarnessToolResult, error) {
	call := NewHarnessCall(&HarnessCallArgs{Run: self.run, AgentName: "builder", Profile: profile,
		ToolCallId: NewId().String(), ToolName: harnessToolBash})
	ran, err := harnessRunToolCall(ctx, call, self.spec, self.tool, []byte(args), nil)
	if err != nil {
		return nil, err
	}
	return ran.result, nil
}

// What a call returned, and when, on the bubble's clock, since the call began.
type testHarnessBashSettled struct {
	result  *HarnessToolResult
	err     error
	elapsed time.Duration
}

// Starts one enclave call on its own goroutine, settling into the returned channel.
func (self *testHarnessBashWorld) start(ctx context.Context, args string) <-chan testHarnessBashSettled {
	settled := make(chan testHarnessBashSettled, 1)
	go func() {
		clock := RealClock{}
		started := clock.Now()
		result, err := self.call(ctx, HarnessProfileEnclave, args)
		settled <- testHarnessBashSettled{result: result, err: err, elapsed: clock.Now().Sub(started)}
	}()
	return settled
}

// A command still running at its limit, the default, the least and the most, is stopped with what it started at the
// limit exactly, and its output so far returns marked timed_out, with no exit code; bash ran the command with bash -c
// as root with HOME, from the container's root, and the run is tainted as the container's.
func TestHarnessBashTimeout(t *testing.T) {
	for _, fixture := range []struct {
		args string
		want time.Duration
	}{
		{args: `{"command":"make test","timeout_s":17}`, want: 17 * time.Second},
		{args: `{"command":"make test"}`, want: 120 * time.Second},
		{args: `{"command":"make test","timeout_s":1}`, want: time.Second},
		{args: `{"command":"make test","timeout_s":86400}`, want: 24 * time.Hour},
	} {
		world := newTestHarnessBashWorld(t, nil, nil)
		synctest.Test(t, func(t *testing.T) {
			world.container.stdout = [][]byte{[]byte("partial <out>")}
			world.container.stderr = [][]byte{[]byte("partial err")}
			settled := <-world.start(t.Context(), fixture.args)
			if settled.err != nil || settled.elapsed != fixture.want {
				t.Fatalf("%s settled after %s: %v", fixture.args, settled.elapsed, settled.err)
			}
			if want := `{"timed_out":true,"stdout":"partial <out>","stderr":"partial err"}`; settled.result.Text != want ||
				string(settled.result.Details) != want || settled.result.Trust != HarnessToolUntrusted {
				t.Errorf("%s returned %q, %s, %s", fixture.args, settled.result.Text, settled.result.Details, settled.result.Trust)
			}
			execs, processes := world.container.started()
			if len(execs) != 1 || processes[0].killCount() != 1 {
				t.Fatalf("%d commands ran, killed %d times", len(execs), processes[0].killCount())
			}
			exec := execs[0]
			if !slices.Equal(exec.Argv, []string{"/bin/bash", "-c", "make test"}) || exec.User != "root" ||
				!slices.Equal(exec.Env, []string{"HOME=/root", "UR_AGENT=1"}) || exec.Dir != "" || exec.Stdin != nil {
				t.Errorf("the command ran as %+v", exec)
			}
			if !slices.Contains(world.run.TaintReasons(), harnessContainerTaint) {
				t.Errorf("the run's taint reasons are %v", world.run.TaintReasons())
			}
		})
	}
}

// A command that ends by itself before its limit answers its exit code and its whole output, unkilled and not timed
// out, at the moment it ended.
func TestHarnessBashReturnsTheExitCode(t *testing.T) {
	world := newTestHarnessBashWorld(t, nil, nil)
	synctest.Test(t, func(t *testing.T) {
		world.container.stdout = [][]byte{[]byte("ok\n")}
		settled := world.start(t.Context(), `{"command":"go test ./...","timeout_s":600}`)
		synctest.Wait()
		_, processes := world.container.started()
		<-RealClock{}.After(5 * time.Minute)
		processes[0].exit(3)
		result := <-settled
		if result.err != nil || result.elapsed != 5*time.Minute {
			t.Fatalf("settled after %s: %v", result.elapsed, result.err)
		}
		if want := `{"exit_code":3,"timed_out":false,"stdout":"ok\n","stderr":""}`; result.result.Text != want {
			t.Errorf("returned %s, want %s", result.result.Text, want)
		}
		if processes[0].killCount() != 0 {
			t.Error("a command that ended by itself was killed")
		}
	})
}

// Each stream keeps its first BashStreamByteCount bytes, every write past it read whole and dropped, and only the
// stream that overflowed is marked truncated.
func TestHarnessBashCapsEachStream(t *testing.T) {
	settings := DefaultHarnessSettings()
	world := newTestHarnessBashWorld(t, settings, nil)
	synctest.Test(t, func(t *testing.T) {
		byteCount := int(settings.BashStreamByteCount)
		world.container.stdout = [][]byte{[]byte(strings.Repeat("a", byteCount-1)), []byte("bc"), []byte("dropped")}
		world.container.stderr = [][]byte{[]byte("short")}
		settled := world.start(t.Context(), `{"command":"cat /dev/urandom"}`)
		synctest.Wait()
		_, processes := world.container.started()
		processes[0].exit(0)
		result := <-settled
		if result.err != nil {
			t.Fatal(result.err)
		}
		want := `{"exit_code":0,"timed_out":false,"stdout":"` + strings.Repeat("a", byteCount-1) + `b","stderr":"short","stdout_truncated":true}`
		if result.result.Text != want {
			t.Errorf("returned %d bytes, ending %q", len(result.result.Text), result.result.Text[max(0, len(result.result.Text)-80):])
		}
	})
}

// A call with no command, an empty one, arguments that do not read, a timeout_s outside 1 to 86,400 or not a whole
// number, or no stop time, is refused before anything runs, and the run stays untainted.
func TestHarnessBashRefusesBeforeItRuns(t *testing.T) {
	for _, args := range []string{
		`{}`, `{"command":""}`, `{"command":7}`, `not json`,
		`{"command":"ls","timeout_s":0}`, `{"command":"ls","timeout_s":86401}`, `{"command":"ls","timeout_s":-1}`,
		`{"command":"ls","timeout_s":1.5}`, `{"command":"ls","timeout_s":"120"}`, `{"command":"ls","timeout_s":null}`,
		`{"command":"ls","timeout_s":9223372036854775807}`,
	} {
		world := newTestHarnessBashWorld(t, nil, nil)
		if result, err := world.call(t.Context(), HarnessProfileEnclave, args); err == nil {
			t.Errorf("%s ran: %+v", args, result)
		}
		if execs, _ := world.container.started(); len(execs) != 0 || world.run.Tainted() {
			t.Errorf("%s ran %d commands, tainted %t", args, len(execs), world.run.Tainted())
		}
	}
	settings := DefaultHarnessSettings()
	settings.BashStopTimeout = 0
	world := newTestHarnessBashWorld(t, settings, nil)
	if _, err := world.call(t.Context(), HarnessProfileEnclave, `{"command":"ls"}`); !errors.Is(err, errHarnessEnclaveProcessArgs) {
		t.Errorf("no stop time: %v", err)
	}
	if execs, _ := world.container.started(); len(execs) != 0 || world.run.Tainted() {
		t.Error("a command ran with no time to stop it")
	}
}

// A run store whose marks do not read, which a reader takes as every mark.
type testHarnessBashMarksUnread struct {
	*RunStore
}

func (self *testHarnessBashMarksUnread) Marks(runId Id) ([]string, error) {
	return nil, errors.New("planted: the run file's marks do not read")
}

// A run that holds its person's private data, or whose marks do not read, runs no command and takes no container
// taint (QD-1315), until HARN-M14-06's crossing asks the person.
func TestHarnessBashRefusesAPrivateRun(t *testing.T) {
	world := newTestHarnessBashWorld(t, nil, nil)
	if err := world.run.Mark(t.Context(), HarnessMarkPrivate); err != nil {
		t.Fatal(err)
	}
	if _, err := world.call(t.Context(), HarnessProfileEnclave, `{"command":"ls"}`); !errors.Is(err, errHarnessBashPrivate) {
		t.Errorf("a private run's bash: %v", err)
	}
	if execs, _ := world.container.started(); len(execs) != 0 || world.run.Tainted() {
		t.Error("a private run ran a command, or took the container's taint")
	}

	_, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	world = newTestHarnessBashWorld(t, nil, &testHarnessBashMarksUnread{RunStore: runs})
	if _, err := world.call(t.Context(), HarnessProfileEnclave, `{"command":"ls"}`); !errors.Is(err, errHarnessBashPrivate) {
		t.Errorf("bash in a run whose marks do not read: %v", err)
	}
	if execs, _ := world.container.started(); len(execs) != 0 {
		t.Error("a run whose marks do not read ran a command")
	}
}

// The run reads as the container's before the process exists (D-HARN-11), under the reason the container socket uses,
// and a taint that does not persist starts nothing.
func TestHarnessContainerToolTaintsAtStart(t *testing.T) {
	if harnessContainerTaint != connectionContainerTaint {
		t.Fatalf("the container tools' taint %q is not the socket's %q", harnessContainerTaint, connectionContainerTaint)
	}
	world := newTestHarnessBashWorld(t, nil, nil)
	synctest.Test(t, func(t *testing.T) {
		taintedAtExec := false
		world.container.onExec = func(spec *EnclaveContainerExec) error {
			taintedAtExec = slices.Contains(world.run.TaintReasons(), harnessContainerTaint)
			return nil
		}
		settled := world.start(t.Context(), `{"command":"true"}`)
		synctest.Wait()
		_, processes := world.container.started()
		processes[0].exit(0)
		if result := <-settled; result.err != nil || !taintedAtExec {
			t.Fatalf("tainted at the exec %t: %v", taintedAtExec, result.err)
		}
	})

	_, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	world = newTestHarnessBashWorld(t, nil, &testHarnessBashTaintFails{RunStore: runs})
	if _, err := world.call(t.Context(), HarnessProfileEnclave, `{"command":"true"}`); err == nil {
		t.Fatal("a call ran with a taint that did not persist")
	}
	if execs, _ := world.container.started(); len(execs) != 0 {
		t.Fatal("a command started with its taint unwritten")
	}
}

// A cancelled turn stops the command and what it started, joins it, and fails the call with none of its output.
func TestHarnessBashCancellationStopsTheCommand(t *testing.T) {
	world := newTestHarnessBashWorld(t, nil, nil)
	synctest.Test(t, func(t *testing.T) {
		world.container.stdout = [][]byte{[]byte("held")}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		settled := world.start(ctx, `{"command":"sleep 1000"}`)
		synctest.Wait()
		<-RealClock{}.After(time.Second)
		cancel()
		result := <-settled
		if result.result != nil || !errors.Is(result.err, context.Canceled) || result.elapsed != time.Second {
			t.Fatalf("a cancel after %s returned %+v, %v", result.elapsed, result.result, result.err)
		}
		if _, processes := world.container.started(); processes[0].killCount() != 1 {
			t.Error("a cancel did not kill the command")
		}
	})
}

// A kill that fails, or one that does not end the command within BashStopTimeout, fails the call with none of its
// output, at the stop bound.
func TestHarnessBashUnconfirmedStopWithholdsOutput(t *testing.T) {
	for _, killErr := range []error{nil, errors.New("planted: cgroup.kill did not write")} {
		world := newTestHarnessBashWorld(t, nil, nil)
		synctest.Test(t, func(t *testing.T) {
			world.container.stdout = [][]byte{[]byte("held")}
			world.container.killEnds = false
			world.container.killErr = killErr
			settled := world.start(t.Context(), `{"command":"sleep 1000","timeout_s":10}`)
			result := <-settled
			if result.result != nil || !errors.Is(result.err, errHarnessEnclaveProcessIncomplete) || result.elapsed != 40*time.Second {
				t.Errorf("an unconfirmed stop returned %+v, %v after %s", result.result, result.err, result.elapsed)
			}
			_, processes := world.container.started()
			processes[0].exit(-1)
		})
	}
}

// The local profile has no bash, even on an enclave's Harness, and a Harness serves one profile: the enclave's where
// its container is wired and the local one elsewhere, an empty spec taking its own; bash on a Harness with no
// container refuses and runs nothing.
func TestHarnessLocalProfileStillHasNoBash(t *testing.T) {
	spec := harnessToolSpecs[harnessToolBash]
	if spec == nil || !slices.Equal(spec.Profiles, []HarnessProfile{HarnessProfileEnclave}) || !spec.BuiltIn {
		t.Fatalf("bash's registration %+v", spec)
	}
	container := newTestHarnessBashContainer()
	enclave := &Harness{settings: DefaultHarnessSettings(), clock: RealClock{}, container: container}
	registry := newHarnessToolRegistry(enclave, map[string]*HarnessToolSpec{harnessToolBash: spec})
	if _, _, ok := registry.Tool(harnessToolBash, HarnessProfileLocal); ok || slices.Contains(registry.Names(HarnessProfileLocal), harnessToolBash) {
		t.Error("the local profile serves bash")
	}
	if _, _, ok := registry.Tool(harnessToolBash, HarnessProfileEnclave); !ok {
		t.Error("the enclave profile does not serve bash")
	}
	world := newTestHarnessBashWorld(t, nil, nil)
	if _, err := world.call(t.Context(), HarnessProfileLocal, `{"command":"ls"}`); !errors.Is(err, ErrHarnessToolOutsideProfile) {
		t.Errorf("a local run's bash: %v", err)
	}

	device := &Harness{settings: DefaultHarnessSettings(), clock: RealClock{}}
	for _, fixture := range []struct {
		harness *Harness
		profile HarnessProfile
		want    HarnessProfile
	}{
		{harness: device, profile: "", want: HarnessProfileLocal},
		{harness: device, profile: HarnessProfileLocal, want: HarnessProfileLocal},
		{harness: device, profile: HarnessProfileEnclave},
		{harness: enclave, profile: "", want: HarnessProfileEnclave},
		{harness: enclave, profile: HarnessProfileEnclave, want: HarnessProfileEnclave},
		{harness: enclave, profile: HarnessProfileLocal},
		{harness: enclave, profile: "kiosk"},
	} {
		profile, err := fixture.harness.agentProfile(fixture.profile)
		if fixture.want == "" && !errors.Is(err, ErrHarnessSpecInvalid) || fixture.want != "" && (err != nil || profile != fixture.want) {
			t.Errorf("profile %q on the %s Harness: %q, %v", fixture.profile, fixture.harness.profile(), profile, err)
		}
	}

	tool, err := spec.New(device)
	if err != nil {
		t.Fatal(err)
	}
	world.tool = tool.(*harnessBashTool)
	if _, err := world.call(t.Context(), HarnessProfileEnclave, `{"command":"ls"}`); !errors.Is(err, ErrHarnessContainerUnavailable) {
		t.Errorf("bash with no container: %v", err)
	}
	if world.run.Tainted() {
		t.Error("bash with no container tainted its run")
	}
}
