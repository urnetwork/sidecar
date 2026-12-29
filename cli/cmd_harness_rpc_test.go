package cli

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The daemon's harness-rpc mode as a test fakes it: each hello recorded, then each line answered with a response to
// its id and type, whose data holds a C1 control and a bidi override; with refuse, the first line is answered as the
// daemon refuses a session and the session ends.
func fakeUrHarnessRpcMode(hellos chan *sidecar.DaemonHello, refuse string) func(daemon *sidecar.Daemon) {
	return func(daemon *sidecar.Daemon) {
		err := daemon.RegisterMode(sidecar.DaemonModeHarnessRpc, func(ctx context.Context, hello *sidecar.DaemonHello, stream io.ReadWriter) error {
			hellos <- hello
			reader := bufio.NewReader(stream)
			for {
				line, err := reader.ReadString('\n')
				if err != nil {
					return nil
				}
				command := struct {
					Id   string `json:"id"`
					Type string `json:"type"`
				}{}
				json.Unmarshal([]byte(line), &command)
				answer := map[string]any{"type": "response", "id": command.Id, "command": command.Type, "success": refuse == ""}
				if refuse != "" {
					answer["error"] = refuse
				} else {
					answer["data"] = map[string]any{"name": "agent\u009b2J\u202eeman"}
				}
				encoded, _ := json.Marshal(answer)
				// json.Marshal leaves C1 controls and bidi overrides raw, as a daemon's UTF-8 may hold them
				if _, err := stream.Write(append(encoded, '\n')); err != nil || refuse != "" {
					return err
				}
			}
		})
		if err != nil {
			panic(err)
		}
	}
}

// The person at a terminal: ur harness rpc --manage reads their lines from /dev/tty and opens the session confirmed,
// with the link's mode, harness and network; each answer reaches stdout as the same JSON value with nothing a
// terminal reads as a control; the end of their input ends the session, and ur exits ok.
func TestUrHarnessRpcManageRelaysThePersonsLines(t *testing.T) {
	hellos := make(chan *sidecar.DaemonHello, 4)
	daemon := startTestUrDaemon(t, shortTestDirectory(t), fakeUrHarnessRpcMode(hellos, ""))
	cli, _, stderr := newTestUrCli(daemon.socketPath)
	stdout := newSyncBuffer()
	cli.stdout = stdout
	cli.stdinIsTerminal = func() bool { return true }
	tty := &testUrHarnessTty{lines: make(chan string, 4)}
	tty.lines <- `{"id":"1","type":"ur_hello","version":1,"pi":"1.5.0","mode":"manage","harness":"ur"}`
	tty.lines <- `{"id":"2","type":"ur_list_agents"}`
	close(tty.lines)
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(context.Background(), []string{"ur", "harness", "rpc", "--manage", "--network=k7q2m9"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	hello := <-hellos
	if !hello.Confirmed || hello.Network != "k7q2m9" || hello.RpcMode != string(sidecar.HarnessRpcModeManage) ||
		hello.RpcHarness != sidecar.HarnessRpcHarnessUr {
		t.Fatalf("the session's hello %+v", hello)
	}
	lines := strings.Split(strings.TrimRight(stdout.String(), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("%d answers:\n%s", len(lines), stdout.String())
	}
	for i, line := range lines {
		answer := struct {
			Id      string `json:"id"`
			Success bool   `json:"success"`
			Data    struct {
				Name string `json:"name"`
			} `json:"data"`
		}{}
		if err := json.Unmarshal([]byte(line), &answer); err != nil || answer.Id != []string{"1", "2"}[i] || !answer.Success ||
			answer.Data.Name != "agent\u009b2J\u202eeman" {
			t.Fatalf("answer %d %q: %+v %v", i, line, answer, err)
		}
		if testUrHarnessHoldsControl(line) || strings.Contains(line, "\u202e") {
			t.Errorf("answer %d holds a control: %q", i, line)
		}
	}
}

// Lines piped to stdin are relayed as they come, the session unconfirmed, an unknown run's; a session the daemon
// refuses shows its answer on stdout, and ur exits failed with the reason.
func TestUrHarnessRpcPipedSessionUnconfirmedAndRefusalFails(t *testing.T) {
	hellos := make(chan *sidecar.DaemonHello, 4)
	daemon := startTestUrDaemon(t, shortTestDirectory(t), fakeUrHarnessRpcMode(hellos, "this session may not manage this Harness"))
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	cli.stdin = strings.NewReader(`{"id":"1","type":"ur_hello","version":1,"pi":"1.5.0","mode":"manage","harness":"ur"}` + "\n")
	if code := cli.main(context.Background(), []string{"ur", "harness", "rpc", "--manage"}); code != urExitFailed {
		t.Fatalf("exit %d", code)
	}
	if hello := <-hellos; hello.Confirmed || hello.Network != "" {
		t.Fatalf("a piped session's hello %+v", hello)
	}
	if !strings.Contains(stdout.String(), `"success":false`) || !strings.Contains(stderr.String(), "may not manage this Harness") {
		t.Fatalf("stdout %q, stderr %q", stdout.String(), stderr.String())
	}
}

// The person's session mode reaches the daemon as such: the open session they name by its id in either form, or a new
// one, which names none, whether or not they write --new.
func TestUrHarnessRpcSessionNamesItsSession(t *testing.T) {
	hellos := make(chan *sidecar.DaemonHello, 4)
	daemon := startTestUrDaemon(t, shortTestDirectory(t), fakeUrHarnessRpcMode(hellos, ""))
	named := sidecar.Id{1, 2, 3}
	for _, test := range []struct {
		args    []string
		session string
	}{
		{args: []string{"ur", "harness", "rpc", "--network=k7q2m9"}},
		{args: []string{"ur", "harness", "rpc", "--new", "--network=k7q2m9"}},
		{args: []string{"ur", "harness", "rpc", "--session=" + named.String(), "--network=k7q2m9"}, session: named.String()},
		{args: []string{"ur", "harness", "rpc", "--session=" + hex.EncodeToString(named[:]), "--network=k7q2m9"}, session: named.String()},
	} {
		cli, _, stderr := newTestUrCli(daemon.socketPath)
		cli.stdout = newSyncBuffer()
		cli.stdinIsTerminal = func() bool { return true }
		tty := &testUrHarnessTty{lines: make(chan string, 1)}
		tty.lines <- `{"id":"1","type":"ur_hello","version":1,"pi":"1.5.0","mode":"session","harness":"ur"}`
		close(tty.lines)
		cli.openTty = func() (urTty, error) { return tty, nil }
		if code := cli.main(context.Background(), test.args); code != urExitOk {
			t.Fatalf("%v: exit %d: %s", test.args, code, stderr.String())
		}
		hello := <-hellos
		if !hello.Confirmed || hello.Network != "k7q2m9" || hello.RpcMode != string(sidecar.HarnessRpcModeSession) ||
			hello.RpcHarness != sidecar.HarnessRpcHarnessUr || hello.RpcSession != test.session {
			t.Fatalf("%v: the session's hello %+v", test.args, hello)
		}
	}
}

// A --session that is no id is refused before any daemon is reached, so a name is never taken for another session.
func TestUrHarnessRpcSessionRefusesWhatIsNoId(t *testing.T) {
	hellos := make(chan *sidecar.DaemonHello, 4)
	daemon := startTestUrDaemon(t, shortTestDirectory(t), fakeUrHarnessRpcMode(hellos, ""))
	for _, named := range []string{"run-1", sidecar.Id{}.String()} {
		cli, _, stderr := newTestUrCli(daemon.socketPath)
		if code := cli.main(context.Background(), []string{"ur", "harness", "rpc", "--session=" + named}); code != urExitFailed ||
			!strings.Contains(stderr.String(), errUrHarnessRpcSessionId.Error()) {
			t.Fatalf("%q: exit %d, stderr %q", named, code, stderr.String())
		}
	}
	if len(hellos) != 0 {
		t.Fatalf("%d sessions reached the daemon", len(hellos))
	}
}

// HIMP-12: the link reaches the ur Harness alone, so neither form takes --harness. `ur harness rpc --harness pig`, with
// --manage or without, is an unknown option: ur exits with its usage, whose forms name no --harness, and no session
// reaches the daemon. Naming ur changes nothing, since there is no choice to make.
func TestUrHarnessRpcHarnessIsAnUnknownOption(t *testing.T) {
	hellos := make(chan *sidecar.DaemonHello, 4)
	daemon := startTestUrDaemon(t, shortTestDirectory(t), fakeUrHarnessRpcMode(hellos, ""))
	for _, args := range [][]string{
		{"ur", "harness", "rpc", "--harness", "pig"},
		{"ur", "harness", "rpc", "--harness=pig"},
		{"ur", "harness", "rpc", "--manage", "--harness", "pig"},
		{"ur", "harness", "rpc", "--manage", "--harness=pig"},
		{"ur", "harness", "rpc", "--manage", "--harness=pig", "--network=k7q2m9"},
		{"ur", "harness", "rpc", "--new", "--harness=pig"},
		{"ur", "harness", "rpc", "--session=run-1", "--harness=pig"},
		{"ur", "harness", "rpc", "--manage", "--harness=ur"},
	} {
		cli, stdout, stderr := newTestUrCli(daemon.socketPath)
		cli.stdin = strings.NewReader(`{"id":"1","type":"ur_hello","version":1,"pi":"1.5.0","mode":"manage","harness":"pig"}` + "\n")
		code := cli.main(context.Background(), args)
		if code != urExitUsage || !strings.Contains(stderr.String(), "Usage:") || !strings.Contains(stderr.String(), "ur harness rpc --manage") {
			t.Fatalf("%v: exit %d, stderr %q", args, code, stderr.String())
		}
		if _, forms, _ := strings.Cut(stderr.String(), "Usage:"); strings.Contains(forms, "--harness") || stdout.Len() != 0 {
			t.Fatalf("%v: a form takes --harness, or an answer was relayed: stdout %q, stderr %q", args, stdout.String(), stderr.String())
		}
	}
	if len(hellos) != 0 {
		t.Fatalf("%d sessions reached the daemon", len(hellos))
	}
}
