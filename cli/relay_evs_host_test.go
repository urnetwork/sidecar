package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
)

// Use the actual daemon grammar without starting a daemon or touching state.
func testRelayEvsDaemonOption(t *testing.T, args ...string) (string, error) {
	t.Helper()
	rest, _, err := takeInstanceFlag(args)
	if err != nil {
		t.Fatal(err)
	}
	parser := &docopt.Parser{HelpHandler: docopt.NoHelpHandler, SkipHelpFlags: true}
	options, err := parser.ParseArgs("Usage:\n"+urCommands["daemon"].usage+"\n", append([]string{"daemon"}, rest...), "")
	if err != nil {
		t.Fatal(err)
	}
	return urEvsReadOption(defaultUrSettings(), options)
}

func TestRelayEvsReadHostOptions(t *testing.T) {
	const flag = "--mcp-evs-read-extension="
	for _, c := range []struct {
		args           []string
		settings, want string
	}{
		{args: []string{"mcp"}},
		{args: []string{"mcp", flag + testRelayEvsName}, want: testRelayEvsName},
		{args: []string{"mcp"}, settings: testRelayEvsName, want: testRelayEvsName},
		{args: []string{"mcp", flag + testRelayEvsName}, settings: "other.example/evs-read", want: testRelayEvsName},
	} {
		cli, stdout, _ := newTestUrCli("unused")
		cli.settings.RelayEvsReadExtension = c.settings
		dials, spawns := 0, 0
		cli.dialDaemon = func(_ context.Context, _ string, hello *sidecar.DaemonHello) (*sidecar.DaemonClient, error) {
			dials++
			if hello.Mode != sidecar.DaemonModeMcp || hello.Agent != "" || hello.Harness != "" {
				t.Fatal("the option changed the hello")
			}
			return nil, errors.New("no test daemon")
		}
		cli.spawnDaemon = func(args []string) error {
			spawns++
			want := []string{"--instance", "work", "--auto-spawned"}
			if c.want != "" {
				want = append(want, flag+c.want)
			}
			if !slices.Equal(args, want) {
				t.Fatalf("spawn arguments %q, want %q", args, want)
			}
			if name, err := testRelayEvsDaemonOption(t, args...); err != nil || name != c.want {
				t.Fatalf("daemon option %q, %v", name, err)
			}
			return errors.New("synthetic stop before spawn")
		}
		args := append([]string{"ur", "--instance=work"}, c.args...)
		if code := cli.main(t.Context(), args); code != urExitFailed || dials != 1 || spawns != 1 ||
			stdout.Len() != 0 || cli.settings.RelayEvsReadExtension != c.settings {
			t.Fatalf("unexpected startup for %q, exit %d, dials %d, spawns %d", args, code, dials, spawns)
		}
	}
	for _, name := range []string{"", "invalid", "a/b/c", "vendor/white space"} {
		if _, err := testRelayEvsDaemonOption(t, flag+name); err == nil {
			t.Fatalf("accepted malformed daemon option %q", name)
		}
		cli, _, _ := newTestUrCli("unused")
		cli.dialDaemon = func(context.Context, string, *sidecar.DaemonHello) (*sidecar.DaemonClient, error) {
			t.Fatal("invalid relay option reached a dial")
			return nil, nil
		}
		if cli.main(t.Context(), []string{"ur", "mcp", flag + name}) == urExitOk {
			t.Fatal("accepted malformed relay option")
		}
	}
}

// Only an MCP session is needed. The host has no network and no agent.
type testRelayEvsHost struct{}

func (*testRelayEvsHost) ResolveNetwork(*sidecar.DaemonHello, string) (sidecar.Id, error) {
	return sidecar.Id{}, errors.New("no test network")
}

func (*testRelayEvsHost) Network(sidecar.Id) (mcp.McpNetwork, bool) {
	return nil, false
}

func (*testRelayEvsHost) Agent(*sidecar.DaemonHello) (*sidecar.SidecarAgent, error) {
	return nil, nil
}

// An existing daemon may differ from this process. Exercise its actual
// catalog, resources and SDK exchange through the relay, with local pipes.
func TestRelayEvsReadRunning(t *testing.T) {
	for _, discover := range []bool{false, true} {
		for _, c := range []struct {
			daemon   []string
			relay    string
			accepted bool
		}{
			{relay: testRelayEvsName},
			{daemon: []string{"--mcp-evs-read-extension=other.example/evs-read"}, relay: testRelayEvsName},
			{daemon: []string{"--auto-spawned", "--mcp-evs-read-extension=" + testRelayEvsName}, relay: testRelayEvsName, accepted: true},
			{daemon: []string{"--mcp-evs-read-extension=" + testRelayEvsName}, accepted: true},
			{daemon: []string{"--unit", "--mcp-evs-read-extension", testRelayEvsName}, relay: "other.example/evs-read", accepted: true},
		} {
			name, err := testRelayEvsDaemonOption(t, c.daemon...)
			if err != nil {
				t.Fatal(err)
			}
			testRelayEvsRunning(t, name, c.relay, discover, c.accepted)
		}
	}
}

func testRelayEvsRunning(t *testing.T, daemonName, relayName string, discover, accepted bool) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	settings := mcp.NewMcpServerSettings(sidecar.DefaultSidecarSettings(), sidecar.Version)
	server := mcp.NewMcpServer(&testRelayEvsHost{}, settings)
	if err := installUrMcpCatalog(ctx, server, nil, daemonName, nil); err != nil {
		t.Fatal(err)
	}
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		defer right.Close()
		server.Serve(ctx, &sidecar.DaemonHello{Mode: sidecar.DaemonModeMcp}, right)
	}()
	cli, _, _ := newTestUrCli("unused")
	input, writer := io.Pipe()
	defer input.Close()
	defer writer.Close()
	stdout := newSyncBuffer()
	cli.stdin, cli.stdout = input, stdout
	finished := make(chan error, 1)
	dials := 0
	go func() {
		finished <- runUrRelay(ctx, cli, relayName, func(context.Context) (*urRelayConnection, error) {
			dials++
			if dials != 1 {
				return nil, &sidecar.DaemonHelloRefusal{Code: sidecar.DaemonHelloErrorMode}
			}
			return newUrRelayConnection(left, left), nil
		})
	}()
	if _, err := fmt.Fprintln(writer, testRelayEvsHandshake(discover, testRelayEvsName, testRelayEvsSettings)); err != nil {
		t.Fatal(err)
	}
	stdout.awaitContains(t, `"id":1`)
	var answer struct {
		Result *struct {
			Capabilities struct {
				Extensions map[string]json.RawMessage `json:"extensions"`
			} `json:"capabilities"`
		} `json:"result"`
	}
	if json.Unmarshal([]byte(stdout.String()), &answer) != nil || answer.Result == nil ||
		(answer.Result.Capabilities.Extensions[testRelayEvsName] != nil) != accepted {
		t.Fatalf("daemon %q, relay %q, discovery %t, answer %s", daemonName, relayName, discover, stdout.String())
	}
	right.Close()
	select {
	case err := <-finished:
		if err != errUrRelayEvsReadReconnect || dials != 1 {
			t.Fatalf("unexpected restart %v after %d dials", err, dials)
		}
	case <-time.After(urTestTimeout):
		t.Fatal("relay did not close on loss")
	}
	select {
	case <-serverDone:
	case <-time.After(urTestTimeout):
		t.Fatal("session did not close")
	}
}

// A replacement daemon accepted an offer the original declined. End the
// pipe before replaying initialized, subscriptions or a queued new call.
func TestRelayEvsReadChangedReplay(t *testing.T) {
	for _, name := range []string{"", "other.example/evs-read"} {
		relay := newTestRelayEvs(t, name)
		first := relay.offer(t, false, false)
		relay.send(t, `{"jsonrpc":"2.0","id":2,"method":"resources/subscribe","params":{"uri":"ur://approval/kept"}}`)
		first.answer(t, first.next(t), "{}")
		relay.stdout.awaitContains(t, `"id":2,"result"`)
		before := relay.stdout.String()
		first.stream.(io.Closer).Close()
		second := relay.nextSession(t)
		replay := second.next(t)
		if string(replay["method"]) != `"initialize"` {
			t.Fatal("missing private initialize")
		}
		relay.send(t, `{"jsonrpc":"2.0","id":3,"method":"tools/list"}`)
		second.answer(t, replay, fmt.Sprintf(`{"protocolVersion":"2025-11-25","capabilities":{"extensions":{%q:%s}}}`, testRelayEvsName, testRelayEvsSettings))
		select {
		case <-relay.done:
			if relay.err != errUrRelayEvsReadReconnect || relay.dials.Load() != 2 || relay.stdout.String() != before {
				t.Fatalf("unexpected replay outcome %v, %s", relay.err, relay.stdout.String())
			}
		case line := <-second.lines:
			t.Fatalf("forwarded work after a changed agreement: %s", line)
		case <-time.After(urTestTimeout):
			t.Fatal("relay kept a hidden agreement")
		}
	}
}
