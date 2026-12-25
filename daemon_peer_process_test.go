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
	}
}

// This test binary as the program of step.
func daemonPeerProgram(step string, socketPath string, method string, files ...*os.File) *exec.Cmd {
	command := exec.Command(os.Args[0], "-test.run=^TestDaemonPeerProgram$")
	command.Env = append(os.Environ(), daemonPeerStepName+"="+step, daemonPeerSocketName+"="+socketPath, daemonPeerMethodName+"="+method)
	command.ExtraFiles = files
	return command
}

func init() {
	testSettingsProcesses = testTopProcessTable{}
}

// The system's processes with this one at the top, as a terminal's shell is: it has no starter, so that whoever runs the
// tests, a person or an agent, is no part of what they show.
type testTopProcessTable struct {
	systemProcessTable
}

func (self testTopProcessTable) Process(pid int) (*ProcessInfo, error) {
	process, err := self.systemProcessTable.Process(pid)
	if err != nil {
		return nil, err
	}
	if pid == os.Getpid() {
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
	_, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	own, err := SystemProcessTable().Process(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	withoutTestDaemonRules(t)
	world := &testDaemonPeerWorld{started: startTestDaemon(t, nil), runs: runs, runId: NewId()}
	if err := runs.Create(t.Context(), &RunFile{RunId: world.runId, Harness: "claude", ProcessId: own.Identity.Pid, ProcessStartMillis: own.Identity.StartMillis}); err != nil {
		t.Fatal(err)
	}
	ingest := DefaultSidecarSettings().Ingest
	for _, method := range []*DaemonMethod{
		{Name: "synthetic.letter", Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			if err := taintAncestorRunsOn(ctx, runs, SystemProcessTable(), ingest, int(call.Hello.PeerPid)); err != nil {
				return nil, err
			}
			return "outside text", nil
		}},
		{Name: "synthetic.person", Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			return !harnessAncestorOn(ctx, runs, SystemProcessTable(), ingest, int(call.Hello.PeerPid)), nil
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

// The limit of every rule that reads a caller's ancestry (toldProcessAncestors), shown so that nobody takes it for
// closed: `(ur ... &)` in an agent's shell. The shell ends, the system gives ur another parent, and the daemon takes
// what an agent started for the person. Whoever closes it turns the two answers round.
func TestDaemonCallerWhoseStarterEndedLooksLikeThePerson(t *testing.T) {
	world := newTestDaemonPeerWorld(t)
	answer := func(method string, script string) *daemonRpcResponse {
		return world.answerAfter(t, func(gate *os.File, result *os.File) *exec.Cmd {
			command := daemonPeerProgram(daemonPeerStepAlone, world.started.socketPath, method, gate, result)
			command.Args = append([]string{"sh", "-c", script, "sh"}, command.Args...)
			path, err := exec.LookPath("sh")
			if err != nil {
				t.Fatal(err)
			}
			command.Path = path
			return command
		})
	}
	background := `("$@" >/dev/null 2>&1 &)`
	if person := answer("synthetic.person", background); person.Error != nil || string(person.Result) != "true" {
		t.Errorf("the limit is closed, or the test no longer shows it: %s %+v", person.Result, person.Error)
	}
	letter := answer("synthetic.letter", background)
	if letter.Error != nil || !strings.Contains(string(letter.Result), "outside text") || world.runs.TaintRecorded(world.runId) {
		t.Errorf("the limit is closed, or the test no longer shows it: %s %+v", letter.Result, letter.Error)
	}
}
