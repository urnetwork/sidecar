//go:build ((linux && !android) || (darwin && !ios)) && !sdk_mobile_bind

// A caller's ancestry over real processes and a real socket (daemon_peer.go): the test's own process is the harness of
// a tainted run, so whatever it starts is an agent's program.

package sidecar

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
)

// What the test binary does when a test here starts it, by daemonPeerStepName: its descriptor 3 ends once the test lets
// it go on, 4 takes the daemon's answer, and 5 is the connection another program opened.
const (
	daemonPeerStepName   = "UR_TEST_DAEMON_PEER_STEP"
	daemonPeerSocketName = "UR_TEST_DAEMON_PEER_SOCKET"
	daemonPeerMethodName = "UR_TEST_DAEMON_PEER_METHOD"
	// opens the connection and says hello, leaves it to another program, and ends
	daemonPeerStepConnect = "connect"
	// the same, with the hello left to the other program
	daemonPeerStepConnectOnly = "connect-only"
	// asks on the connection it was left
	daemonPeerStepAsk = "ask"
	// asks on the connection it was left, after its hello
	daemonPeerStepHelloAsk = "hello-ask"
	// opens a connection of its own and asks
	daemonPeerStepAlone = "alone"
	// stands for a harness in a process group of its own: once a byte comes in, runs the shell script that
	// daemonPeerScriptName holds over the program of step alone, says that the shell has ended on descriptor 5, and
	// stays until its input ends
	daemonPeerStepHarness = "harness"
	daemonPeerScriptName  = "UR_TEST_DAEMON_PEER_SCRIPT"
	// the shell gets a session of its own
	daemonPeerSessionName = "UR_TEST_DAEMON_PEER_SESSION"
	// what the harness adds to its shell's environment
	daemonPeerMarkName = "UR_TEST_DAEMON_PEER_MARK"
	// makes TestDaemonThatAnAgentStarted the daemon
	daemonPeerDaemonName = "UR_TEST_DAEMON_PEER_DAEMON"
)

// Not a test: the programs the tests here start.
func TestDaemonPeerProgram(t *testing.T) {
	step := os.Getenv(daemonPeerStepName)
	if step == "" {
		t.Skip("started by the tests beside it")
	}
	gate, result := os.NewFile(3, "gate"), os.NewFile(4, "result")
	sayHello := func(conn net.Conn) {
		line, err := json.Marshal(&DaemonHello{UrLocal: daemonLocalProtocol, Mode: DaemonModeControl, Version: testDaemonVersion})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Write(append(line, '\n')); err != nil {
			t.Fatal(err)
		}
		// a byte at a time, since what follows the line belongs to whoever has the connection then
		for one := []byte{0}; one[0] != '\n'; {
			if _, err := conn.Read(one); err != nil {
				t.Fatal(err)
			}
		}
	}
	ask := func(conn net.Conn) {
		if _, err := conn.Write([]byte(`{"jsonrpc":"2.0","id":1,"method":"` + os.Getenv(daemonPeerMethodName) + `"}` + "\n")); err != nil {
			t.Fatal(err)
		}
		line, err := bufio.NewReader(conn).ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		result.WriteString(line)
	}
	dial := func() net.Conn {
		conn, err := net.Dial("unix", os.Getenv(daemonPeerSocketName))
		if err != nil {
			t.Fatal(err)
		}
		return conn
	}
	left := func() net.Conn {
		conn, err := net.FileConn(os.NewFile(5, "connection"))
		if err != nil {
			t.Fatal(err)
		}
		return conn
	}
	switch step {
	case daemonPeerStepConnect, daemonPeerStepConnectOnly:
		conn := dial()
		next := daemonPeerStepHelloAsk
		if step == daemonPeerStepConnect {
			sayHello(conn)
			next = daemonPeerStepAsk
		}
		file, err := conn.(*net.UnixConn).File()
		if err != nil {
			t.Fatal(err)
		}
		if err := daemonPeerProgram(next, os.Getenv(daemonPeerSocketName), os.Getenv(daemonPeerMethodName), gate, result, file).Start(); err != nil {
			t.Fatal(err)
		}
	case daemonPeerStepAsk, daemonPeerStepHelloAsk:
		io.Copy(io.Discard, gate)
		conn := left()
		if step == daemonPeerStepHelloAsk {
			sayHello(conn)
		}
		ask(conn)
	case daemonPeerStepAlone:
		io.Copy(io.Discard, gate)
		conn := dial()
		sayHello(conn)
		ask(conn)
	case daemonPeerStepHarness:
		ready := os.NewFile(5, "ready")
		if _, err := os.Stdin.Read([]byte{0}); err != nil {
			t.Fatal(err)
		}
		program := daemonPeerProgram(daemonPeerStepAlone, os.Getenv(daemonPeerSocketName), os.Getenv(daemonPeerMethodName))
		shell := daemonPeerShell(t, program, os.Getenv(daemonPeerScriptName))
		shell.Stdin, shell.ExtraFiles = os.Stdin, []*os.File{gate, result, ready}
		if mark := os.Getenv(daemonPeerMarkName); mark != "" {
			shell.Env = append(shell.Env, mark)
		}
		shell.SysProcAttr = &syscall.SysProcAttr{Setsid: os.Getenv(daemonPeerSessionName) != ""}
		if err := shell.Start(); err != nil {
			t.Fatal(err)
		}
		// the test reads the answer until nobody holds it open
		result.Close()
		if err := shell.Wait(); err != nil {
			t.Fatal(err)
		}
		ready.WriteString("\n")
		io.Copy(io.Discard, os.Stdin)
	}
}

// command as the arguments of a shell's script.
func daemonPeerShell(t *testing.T, command *exec.Cmd, script string) *exec.Cmd {
	t.Helper()
	path, err := exec.LookPath("sh")
	if err != nil {
		t.Fatal(err)
	}
	command.Args = append([]string{"sh", "-c", script, "sh"}, command.Args...)
	command.Path = path
	return command
}

// This test binary as the program of step, with none of the marks that the agent which runs this test gave it.
func daemonPeerProgram(step string, socketPath string, method string, files ...*os.File) *exec.Cmd {
	return daemonPeerProgramIn(EnvironmentWithoutAgentMarks(os.Environ()), step, socketPath, method, files...)
}

// This test binary as the program of step, in environment.
func daemonPeerProgramIn(environment []string, step string, socketPath string, method string, files ...*os.File) *exec.Cmd {
	command := exec.Command(os.Args[0], "-test.run=^TestDaemonPeerProgram$")
	command.Env = append(environment, daemonPeerStepName+"="+step, daemonPeerSocketName+"="+socketPath, daemonPeerMethodName+"="+method)
	command.ExtraFiles = files
	return command
}

func init() {
	testSettingsProcesses = testTopProcessTable{}
}

// The system's processes with this one at the top, as a terminal's shell is: it has no starter and leads its group and
// its session, so that whoever runs the tests, a person or an agent, is no part of what they show.
type testTopProcessTable struct {
	systemProcessTable
}

func (self testTopProcessTable) Process(pid int) (*ProcessInfo, error) {
	process, err := self.systemProcessTable.Process(pid)
	if err != nil {
		return nil, err
	}
	top, err := self.systemProcessTable.Process(os.Getpid())
	if err != nil {
		return nil, err
	}
	if process.GroupPid == top.GroupPid {
		process.GroupPid = top.Identity.Pid
	}
	if process.SessionPid == top.SessionPid {
		process.SessionPid = top.Identity.Pid
	}
	if pid == top.Identity.Pid {
		process.ParentPid = 1
	}
	return process, nil
}

// A daemon whose synthetic.letter taints the caller's runs before it answers outside text, and whose synthetic.person
// answers whether the caller is taken for the person, over a run of the harness that this process stands for.
type testDaemonPeerWorld struct {
	started *testDaemon
	runs    *RunStore
	runId   Id
}

func newTestDaemonPeerWorld(t *testing.T) *testDaemonPeerWorld {
	t.Helper()
	own, err := SystemProcessTable().Process(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	world := newTestDaemonPeerWorldOf(t)
	if err := world.runs.Create(t.Context(), &RunFile{RunId: world.runId, Harness: "claude", ProcessId: own.Identity.Pid, ProcessStartMillis: own.Identity.StartMillis}); err != nil {
		t.Fatal(err)
	}
	return world
}

// newTestDaemonPeerWorld before any harness runs: the test creates the run of runId.
func newTestDaemonPeerWorldOf(t *testing.T) *testDaemonPeerWorld {
	t.Helper()
	_, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	withoutTestDaemonRules(t)
	world := &testDaemonPeerWorld{started: startTestDaemon(t, nil), runs: runs, runId: NewId()}
	ingest := DefaultSidecarSettings().Ingest
	table := testSettingsProcesses
	for _, method := range []*DaemonMethod{
		{Name: "synthetic.letter", Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			if err := taintAncestorRunsOn(ctx, runs, table, ingest, int(call.Hello.PeerPid)); err != nil {
				return nil, err
			}
			return "outside text", nil
		}},
		{Name: "synthetic.person", Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			return !harnessAncestorOn(ctx, runs, table, ingest, int(call.Hello.PeerPid)), nil
		}},
	} {
		if err := world.started.daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
	}
	return world
}

// Runs start, given the gate and the result, waits until what it started has ended, opens the gate and answers what the
// program behind it was told.
func (self *testDaemonPeerWorld) answerAfter(t *testing.T, start func(gate *os.File, result *os.File) *exec.Cmd) *daemonRpcResponse {
	t.Helper()
	gateReader, gateWriter, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer gateReader.Close()
	defer gateWriter.Close()
	resultReader, resultWriter, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer resultReader.Close()
	defer resultWriter.Close()
	command := start(gateReader, resultWriter)
	if err := command.Run(); err != nil {
		t.Fatalf("the starter: %v", err)
	}
	if _, err := SystemProcessTable().Process(command.Process.Pid); err == nil {
		t.Fatal("the starter still reads")
	}
	// the pipe ends once the last program that holds it does
	resultWriter.Close()
	gateWriter.Close()
	line, err := io.ReadAll(resultReader)
	if err != nil {
		t.Fatal(err)
	}
	response := &daemonRpcResponse{}
	if err := json.Unmarshal(line, response); err != nil {
		t.Fatalf("the answer %q: %v", line, err)
	}
	return response
}

// An agent's program that connects, leaves the connection to a program of its own and ends is given nothing that had to
// taint the agent's run, and nothing that is the person's, whichever of the two said hello.
func TestDaemonCallerThatEndedLeavesItsConnectionNoRights(t *testing.T) {
	for _, step := range []string{daemonPeerStepConnect, daemonPeerStepConnectOnly} {
		func(t *testing.T) {
			world := newTestDaemonPeerWorld(t)
			answer := func(method string) *daemonRpcResponse {
				return world.answerAfter(t, func(gate *os.File, result *os.File) *exec.Cmd {
					return daemonPeerProgram(step, world.started.socketPath, method, gate, result)
				})
			}
			letter := answer("synthetic.letter")
			if letter.Error == nil && !world.runs.TaintRecorded(world.runId) {
				t.Errorf("%s: the agent was given %s and its run is untainted", step, letter.Result)
			}
			if letter.Error == nil || letter.Result != nil {
				t.Errorf("%s: a caller that ended was given %s", step, letter.Result)
			}
			if person := answer("synthetic.person"); person.Error != nil || string(person.Result) != "false" {
				t.Errorf("%s: whether a caller that ended is the person: %s %+v", step, person.Result, person.Error)
			}
		}(t)
	}
}

// What a harness, a process of its own group with a run, is answered through a shell of its own that runs script; the
// shell in a session of its own where detached, and with mark in its environment unless that is empty.
func (self *testDaemonPeerWorld) answerInHarness(t *testing.T, method string, script string, detached bool, mark string) *daemonRpcResponse {
	t.Helper()
	files := map[string][2]*os.File{}
	for _, name := range []string{"gate", "result", "ready"} {
		reader, writer, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer reader.Close()
		defer writer.Close()
		files[name] = [2]*os.File{reader, writer}
	}
	harness := daemonPeerProgram(daemonPeerStepHarness, self.started.socketPath, method, files["gate"][0], files["result"][1], files["ready"][1])
	harness.Env = append(harness.Env, daemonPeerScriptName+"="+script, daemonPeerMarkName+"="+mark)
	if detached {
		harness.Env = append(harness.Env, daemonPeerSessionName+"=1")
	}
	harness.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	input, err := harness.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := harness.Start(); err != nil {
		t.Fatal(err)
	}
	defer harness.Wait()
	defer input.Close()
	files["result"][1].Close()
	files["ready"][1].Close()
	process, err := SystemProcessTable().Process(harness.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	if err := self.runs.Create(t.Context(), &RunFile{RunId: self.runId, Harness: "claude", ProcessId: process.Identity.Pid, ProcessStartMillis: process.Identity.StartMillis}); err != nil {
		t.Fatal(err)
	}
	if _, err := input.Write([]byte("\n")); err != nil {
		t.Fatal(err)
	}
	// from here on the program has lost its starter
	if _, err := files["ready"][0].Read([]byte{0}); err != nil {
		t.Fatal(err)
	}
	files["gate"][1].Close()
	line, err := io.ReadAll(files["result"][0])
	if err != nil {
		t.Fatal(err)
	}
	response := &daemonRpcResponse{}
	if err := json.Unmarshal(line, response); err != nil {
		t.Fatalf("the answer %q: %v", line, err)
	}
	return response
}

const (
	// leaves a program behind and ends
	testShellLeaves = `("$@" >/dev/null 2>&1 &)`
	// leaves a program behind, says so and waits for its input's end
	testShellLeavesAndStays = `("$@" >/dev/null 2>&1 &); exec 4>&-; echo >&5; cat >/dev/null`
)

// `(ur ... &)` in an agent's shell: the program has another parent by the time it asks, and its group or its session
// still say whose it is.
func TestDaemonCallerWhoseStarterEndedIsPlacedByItsLeaders(t *testing.T) {
	for _, each := range []struct {
		name     string
		script   string
		detached bool
	}{
		{name: "a shell in the harness's group", script: testShellLeaves, detached: false},
		{name: "a shell in the harness's group that stays", script: testShellLeavesAndStays, detached: false},
		{name: "a shell of its own session that stays", script: testShellLeavesAndStays, detached: true},
	} {
		t.Log(each.name)
		world := newTestDaemonPeerWorldOf(t)
		if person := world.answerInHarness(t, "synthetic.person", each.script, each.detached, ""); person.Error != nil || string(person.Result) != "false" {
			t.Errorf("whether the agent's program is the person: %s %+v", person.Result, person.Error)
		}
		world = newTestDaemonPeerWorldOf(t)
		letter := world.answerInHarness(t, "synthetic.letter", each.script, each.detached, "")
		if letter.Error != nil || !world.runs.TaintRecorded(world.runId) {
			t.Errorf("the agent was given %s and its run is untainted, %+v", letter.Result, letter.Error)
		}
	}
}

// A person's own `(ur ... &)` in the terminal where a harness runs, whose session both are in: the harness is no
// leader of the person's program, so the program stays the person's.
func TestDaemonCallerThePersonLeftBesideAHarness(t *testing.T) {
	world := newTestDaemonPeerWorldOf(t)
	harness := exec.Command("sleep", "600")
	harness.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := harness.Start(); err != nil {
		t.Fatal(err)
	}
	defer harness.Wait()
	defer harness.Process.Kill()
	process, err := SystemProcessTable().Process(harness.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	if own, err := SystemProcessTable().Process(os.Getpid()); err != nil || own.SessionPid != process.SessionPid {
		t.Fatalf("the harness is in another session: %+v, %v", own, err)
	}
	if err := world.runs.Create(t.Context(), &RunFile{RunId: world.runId, Harness: "claude", ProcessId: process.Identity.Pid, ProcessStartMillis: process.Identity.StartMillis}); err != nil {
		t.Fatal(err)
	}
	person := world.answerAfter(t, func(gate *os.File, result *os.File) *exec.Cmd {
		return daemonPeerShell(t, daemonPeerProgram(daemonPeerStepAlone, world.started.socketPath, "synthetic.person", gate, result), testShellLeaves)
	})
	if person.Error != nil || string(person.Result) != "true" {
		t.Errorf("whether the person's program is the person's: %s %+v", person.Result, person.Error)
	}
}

// The same in a shell that had a session of its own and has ended, as Claude Code's have: nothing that leads the program
// is left, and the harness's mark in its environment says that an agent started it. No run can be named, so nothing that
// had to taint one is answered.
func TestDaemonCallerWhoseLeadersEndedIsPlacedByItsMark(t *testing.T) {
	for _, mark := range []string{AgentMarkEnvironment, "CLAUDE_CODE_CHILD_SESSION=1"} {
		world := newTestDaemonPeerWorldOf(t)
		if person := world.answerInHarness(t, "synthetic.person", testShellLeaves, true, mark); person.Error != nil || string(person.Result) != "false" {
			t.Errorf("%s: whether the agent's program is the person: %s %+v", mark, person.Result, person.Error)
		}
		world = newTestDaemonPeerWorldOf(t)
		letter := world.answerInHarness(t, "synthetic.letter", testShellLeaves, true, mark)
		variable, _, _ := strings.Cut(mark, "=")
		if letter.Error == nil || letter.Result != nil || letter.Error.AgentMark != variable || !strings.Contains(letter.Error.Error(), variable+" is set") {
			t.Errorf("%s: the agent's program was given %s, %+v", mark, letter.Result, letter.Error)
		}
	}
}

// A daemon that an agent's ur command started is the person's: it drops the agent's marks as it starts, so what it
// starts later is no agent's. The agent's own calls to that daemon still are. The daemon here is a process of its own.
func TestDaemonThatAnAgentStarted(t *testing.T) {
	const mark = "CLAUDE_CODE_CHILD_SESSION"
	if os.Getenv(daemonPeerDaemonName) == "" {
		daemon := exec.Command(os.Args[0], "-test.run=^TestDaemonThatAnAgentStarted$")
		daemon.Env = append(os.Environ(), daemonPeerDaemonName+"=1", mark+"=1", AgentMarkEnvironment)
		daemon.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		if output, err := daemon.CombinedOutput(); err != nil {
			t.Errorf("the daemon: %v\n%s", err, output)
		}
		return
	}
	if started, err := systemProcessMark(os.Getpid()); err != nil || started == "" {
		t.Fatalf("the daemon was started with no mark: %v", err)
	}
	if err := DropAgentMarks(); err != nil {
		t.Fatal(err)
	}
	world := newTestDaemonPeerWorldOf(t)
	answer := func(method string, environment []string, script string) *daemonRpcResponse {
		return world.answerAfter(t, func(gate *os.File, result *os.File) *exec.Cmd {
			return daemonPeerShell(t, daemonPeerProgramIn(environment, daemonPeerStepAlone, world.started.socketPath, method, gate, result), script)
		})
	}
	if person := answer("synthetic.person", os.Environ(), testShellLeaves); person.Error != nil || string(person.Result) != "true" {
		t.Errorf("whether what the daemon started is the person's: %s %+v", person.Result, person.Error)
	}
	if letter := answer("synthetic.letter", os.Environ(), testShellLeaves); letter.Error != nil || !strings.Contains(string(letter.Result), "outside text") {
		t.Errorf("what the daemon started was given %s, %+v", letter.Result, letter.Error)
	}
	agents := append(os.Environ(), mark+"=1")
	if person := answer("synthetic.person", agents, testShellLeaves); person.Error != nil || string(person.Result) != "false" {
		t.Errorf("whether the agent's own call is the person's: %s %+v", person.Result, person.Error)
	}
	if letter := answer("synthetic.letter", agents, testShellLeaves); letter.Error == nil || letter.Error.AgentMark != mark || letter.Result != nil {
		t.Errorf("the agent's own call was given %s, %+v", letter.Result, letter.Error)
	}
}

// The limit of every rule that reads a caller's ancestry (toldProcessAncestors), shown so that nobody takes it for
// closed: `(ur ... &)` in an agent's shell that had a session of its own and has ended, of a harness that gives no mark
// or with the mark taken out (`env -i`). Nothing that leads the program is left, and the daemon takes what an agent
// started for the person. Whoever closes it turns the two answers round.
func TestDaemonCallerWithNothingLeftLooksLikeThePerson(t *testing.T) {
	world := newTestDaemonPeerWorldOf(t)
	if person := world.answerInHarness(t, "synthetic.person", testShellLeaves, true, ""); person.Error != nil || string(person.Result) != "true" {
		t.Errorf("the limit is closed, or the test no longer shows it: %s %+v", person.Result, person.Error)
	}
	world = newTestDaemonPeerWorldOf(t)
	letter := world.answerInHarness(t, "synthetic.letter", testShellLeaves, true, "")
	if letter.Error != nil || !strings.Contains(string(letter.Result), "outside text") || world.runs.TaintRecorded(world.runId) {
		t.Errorf("the limit is closed, or the test no longer shows it: %s %+v", letter.Result, letter.Error)
	}
}
