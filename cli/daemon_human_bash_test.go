package main

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/docopt/docopt-go"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
	"github.com/urnetwork/sidecar/sidecartest"
)

// What this file's test is when it runs again as a process of its own under the harness: its ur mcp, or its ur hook.
const testUrHumanBashChild = "UR_TEST_HUMAN_BASH_CHILD"

// HUMAN-6, DESIGN-COMPUTE 37.16: ur daemon, whole and by its own constructor, reads whose an ur bash is from the relays
// open on its own MCP server. This process is the harness: ur mcp and ur hook are children of it, and ur bash is asked
// from it. Until the relay is open the command is the person's. With it open and no run recorded the command can be the
// agent's, so it is nobody's; and once a hook has recorded the run, the command is the relay's agent's, which this
// device's enclaves then answer.
func TestDaemonReadsAnUrBashsAgentFromItsOwnRelays(t *testing.T) {
	const instance = "human-bash"
	newCli := func() *urCli {
		cli, _, _ := newTestUrCli("")
		cli.instance = instance
		cli.socketPath = sidecar.DaemonSocketPath
		return cli
	}
	if child := os.Getenv(testUrHumanBashChild); child != "" {
		os.Exit(testUrHumanBashChildMain(t, newCli(), child))
	}
	home := shortTestDirectory(t)
	for _, name := range []string{"HOME", "LOCALAPPDATA", "XDG_STATE_HOME", "XDG_RUNTIME_DIR", "TMPDIR"} {
		t.Setenv(name, home)
	}
	held := urDaemonClients
	t.Cleanup(func() { urDaemonClients = held })
	ctx, cancel := context.WithTimeout(t.Context(), 5*urTestTimeout)
	defer cancel()
	net := sidecartest.NewNet(ctx, nil)
	t.Cleanup(net.Close)
	api, err := net.Api()
	if err != nil {
		t.Fatal(err)
	}

	served := newCli()
	served.serviceUrls = func(settings *sidecar.SidecarSettings) error {
		// the Net ties an instance's settings to itself, and this instance is for nothing else
		tied, err := net.StartInstance("ur", &sidecartest.TestInstanceArgs{Settings: func() *sidecar.SidecarSettings { return settings }})
		if err == nil {
			t.Cleanup(tied.Close)
		}
		return err
	}
	parser := &docopt.Parser{HelpHandler: docopt.NoHelpHandler, SkipHelpFlags: true}
	options, err := parseUrCommandUsage(parser, urCommands["daemon"].usage, []string{"daemon", "--ephemeral"})
	if err != nil {
		t.Fatal(err)
	}
	ended := make(chan error, 1)
	go func() { ended <- runUrDaemon(ctx, served, options) }()
	defer func() {
		cancel()
		if err := <-ended; err != nil {
			t.Errorf("the daemon ended with %v", err)
		}
	}()

	cli := newCli()
	directory := t.TempDir()
	cli.cwd = func() (string, error) { return directory, nil }
	// the daemon starts here, not by a spawn: the first call waits until it answers
	cli.spawnDaemon = func(args []string) error { return nil }
	enroll := &urEnrollParams{AuthKey: api.NewAuthKey(&sidecartest.FakeApiAuthKeyArgs{NetworkId: net.DefaultNetworkId()})}
	if err := cli.callDaemon(ctx, urMethodEnroll, enroll, false, &urEnrollReply{}); err != nil {
		t.Fatal(err)
	}
	bash := func() (*sidecar.DaemonHumanBashReply, error) {
		reply := &sidecar.DaemonHumanBashReply{}
		return reply, cli.callDaemon(ctx, urBashMethod, &sidecar.HumanBashParams{Enclave: "none-such", Command: "echo hi"}, false, reply)
	}
	if reply, err := bash(); err != nil || !reply.NeedsTerminal {
		t.Fatalf("a command under no relay, which the person confirms: %+v, %v", reply, err)
	}

	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := func(name string) *exec.Cmd {
		command := exec.CommandContext(ctx, executable, "-test.run=^"+t.Name()+"$")
		command.Env = append(os.Environ(), testUrHumanBashChild+"="+name)
		command.Dir = directory
		return command
	}
	relay, answers := child("mcp"), newSyncBuffer()
	relay.Stdout = answers
	requests, err := relay.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := relay.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		requests.Close()
		if err := relay.Wait(); err != nil {
			t.Errorf("ur mcp ended with %v", err)
		}
	}()
	if _, err := io.WriteString(requests, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`+"\n"); err != nil {
		t.Fatal(err)
	}
	answers.awaitContains(t, `"serverInfo":{"name":"ur"`)
	if reply, err := bash(); err == nil || !strings.Contains(err.Error(), "can't tell which run this command comes from") {
		t.Fatalf("a command under a relay whose run nothing recorded: %+v, %v", reply, err)
	}

	if output, err := child("hook").CombinedOutput(); err != nil {
		t.Fatalf("the hook ended with %v: %s", err, output)
	}
	// the refusal is of the enclave named, past the agent's
	if reply, err := bash(); err == nil || !strings.Contains(err.Error(), sidecar.ErrHumanInputEnclave.Error()) {
		t.Fatalf("the relay's agent's command: %+v, %v", reply, err)
	}
}

// A child of the harness: the relay ur install sets up for an agent, or one event of the harness's hooks.
func testUrHumanBashChildMain(t *testing.T, cli *urCli, child string) int {
	ctx := t.Context()
	cli.stdin, cli.stdout, cli.stderr = os.Stdin, os.Stdout, os.Stderr
	if child == "mcp" {
		return cli.main(ctx, []string{"ur", "--instance", cli.instance, "mcp", "--harness=claude", "--agent=builder"})
	}
	socketPath, err := cli.socketPath(cli.instance)
	if err != nil {
		t.Fatal(err)
	}
	hello := cli.hello(sidecar.DaemonModeHook)
	hello.Harness = "claude"
	client, err := sidecar.DialDaemon(ctx, socketPath, hello)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	payload, err := json.Marshal(map[string]any{"hook_event_name": "SessionStart", "session_id": "one", "source": "startup", "cwd": hello.Cwd})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Call(ctx, mcp.McpHookMethod, &mcp.HookEventParams{Payload: payload, ByteCount: int64(len(payload))}, false, nil); err != nil {
		t.Fatal(err)
	}
	return 0
}
