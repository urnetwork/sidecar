// The daemon tells an agent that a resource it subscribed to has changed (§16.5): an approval it waits for, the grants
// and the record, from the network's bridge being built until it ends.

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
	"github.com/urnetwork/sidecar/protocol"
)

// One MCP session of the daemon's server, as `ur mcp` relays one, and how many updates of each resource it was told.
type testUrMcpSession struct {
	t          *testing.T
	encoder    *json.Encoder
	decoder    *json.Decoder
	nextId     int
	uriUpdates map[string]int
}

func newTestUrMcpSession(t *testing.T, ctx context.Context, server *mcp.McpServer) *testUrMcpSession {
	t.Helper()
	client, served := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		server.Serve(ctx, &sidecar.DaemonHello{Mode: sidecar.DaemonModeMcp}, served)
	}()
	// a wait that the world's end cuts short
	stop := context.AfterFunc(ctx, func() { client.Close() })
	t.Cleanup(func() {
		stop()
		client.Close()
		served.Close()
		<-done
	})
	session := &testUrMcpSession{t: t, encoder: json.NewEncoder(client), decoder: json.NewDecoder(client), uriUpdates: map[string]int{}}
	if failure := session.call("initialize", map[string]any{
		"protocolVersion": "2025-11-25", "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "test", "version": "1"},
	}); failure != "" {
		t.Fatal(failure)
	}
	if err := session.encoder.Encode(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"}); err != nil {
		t.Fatal(err)
	}
	return session
}

// Reads one message: the id it answers, 0 for a notification, and the answer's refusal.
func (self *testUrMcpSession) read() (int, string) {
	self.t.Helper()
	message := struct {
		Id     int    `json:"id"`
		Method string `json:"method"`
		Params struct {
			Uri string `json:"uri"`
		} `json:"params"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}{}
	if err := self.decoder.Decode(&message); err != nil {
		self.t.Fatal(err)
	}
	if message.Method == "notifications/resources/updated" {
		self.uriUpdates[message.Params.Uri] += 1
	}
	if message.Error != nil {
		return message.Id, message.Error.Message
	}
	return message.Id, ""
}

func (self *testUrMcpSession) call(method string, params map[string]any) string {
	self.t.Helper()
	self.nextId += 1
	if err := self.encoder.Encode(map[string]any{"jsonrpc": "2.0", "id": self.nextId, "method": method, "params": params}); err != nil {
		self.t.Fatal(err)
	}
	for {
		if id, failure := self.read(); id == self.nextId {
			return failure
		}
	}
}

func (self *testUrMcpSession) subscribe(uris ...string) {
	self.t.Helper()
	for _, uri := range uris {
		if failure := self.call("resources/subscribe", map[string]any{"uri": uri}); failure != "" {
			self.t.Fatalf("subscribe to %s: %s", uri, failure)
		}
	}
}

// Waits for an update of uri past the count told already.
func (self *testUrMcpSession) awaitUpdate(uri string, told int) {
	self.t.Helper()
	for self.uriUpdates[uri] <= told {
		self.read()
	}
}

// An agent that subscribed to the approval it waits for, to the grants and to the record is told of each change, over
// the parts ur daemon builds: the network's bridge with its gate, before the MCP server has its resources as at a
// daemon's start. It is refused an approval that nobody here asked for, and once the bridge has ended nothing of the
// network is watched.
func TestUrDaemonTellsAnAgentWhatChanged(t *testing.T) {
	world, running, _, record, vault, _ := hostedRecordNote(t, false)
	network := world.networks[0]
	network.Sync()
	world.saveBlock(network, 80)
	world.standing(running, network)

	watches := &urMcpWatches{}
	built := make(chan error, 4)
	bridges := newUrBridgeDaemon(world.ctx, &urBridgeDaemonArgs{
		Instance: "watched",
		System:   world.system,
		Settings: testUrTunSettings(),
		Build: newUrBridgeBuild(&urBridgeBuildArgs{
			StateDirectory: t.TempDir(), Settings: sidecar.DefaultSidecarSettings(), McpWatches: watches, Log: sidecar.NewNoopLogger(),
		}),
		OnFollowBuilt: func(networkId sidecar.Id, err error) { built <- err },
	})
	closeBridges := sync.OnceFunc(bridges.close)
	t.Cleanup(closeBridges)
	bridges.follow(running, running.ConfigFollower())
	select {
	case err := <-built:
		if err != nil {
			t.Fatal(err)
		}
	case <-world.ctx.Done():
		t.Fatal("no bridge was built")
	}

	var server *mcp.McpServer
	startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := daemon.AddSidecar(network.NetworkId(), running); err != nil {
			t.Fatal(err)
		}
		server = mcp.NewMcpServer(mcp.DaemonOf(daemon), mcp.NewMcpServerSettings(sidecar.DefaultSidecarSettings(), sidecar.Version))
		if err := installUrMcpCatalog(world.ctx, server, nil, "", watches); err != nil {
			t.Fatal(err)
		}
	})

	// two runs that read a page each ask for a fetch, which waits for the person
	kind := sidecar.SidecarActionFetchUnlistedUrl
	effects := testUrApprovalEffects{}
	t.Cleanup(running.RegisterEffectLookup(kind, effects.lookup))
	runs, err := running.Runs()
	if err != nil {
		t.Fatal(err)
	}
	ask := func(path string) (sidecar.Id, sidecar.Id) {
		t.Helper()
		runId := sidecar.NewId()
		if err := runs.Create(world.ctx, &sidecar.RunFile{RunId: runId}); err != nil {
			t.Fatal(err)
		}
		if err := runs.Taint(world.ctx, runId, sidecar.RunTaintWebTool); err != nil {
			t.Fatal(err)
		}
		url := "https://fixture.example/" + path
		stored, err := sidecar.NewCanonicalAction(&protocol.CanonicalAction{
			Kind: uint32(kind), Host: "fixture.example", Url: url, TaintReasons: []string{string(sidecar.RunTaintWebTool)},
			Auto: sidecar.SafetyAutoFields(kind, &sidecar.SafetyAutoFacts{Text: url, Secrets: sidecar.NewSecretMatcher(nil, nil)}, nil),
		})
		if err != nil {
			t.Fatal(err)
		}
		action, err := sidecar.NewSidecarAction(stored, sidecar.SidecarRiskNormal, sidecar.SidecarRiskNormal, &runId, nil)
		if err != nil {
			t.Fatal(err)
		}
		action.Effect = effects
		var wait *sidecar.ApprovalPendingError
		if err := running.Authorize(world.ctx, action, nil); !errors.As(err, &wait) {
			t.Fatalf("%s: expected a pending request, got %v", path, err)
		}
		return runId, wait.ApprovalId
	}
	firstRunId, firstId := ask("first")
	secondRunId, secondId := ask("second")
	firstUri, secondUri := mcp.McpApprovalUri(firstId), mcp.McpApprovalUri(secondId)
	recordUri := mcp.McpRecordUri(sidecar.RecordProjectionLogVault)

	session := newTestUrMcpSession(t, world.ctx, server)
	session.subscribe(firstUri, secondUri, mcp.McpAclGrantsUri, recordUri)
	if failure := session.call("resources/subscribe", map[string]any{"uri": mcp.McpApprovalUri(sidecar.NewId())}); failure == "" {
		t.Error("subscribed to an approval that nobody here asked for")
	}

	gate, err := running.ApprovalGate()
	if err != nil {
		t.Fatal(err)
	}
	if err := gate.Inbox().WithdrawRun(firstRunId, sidecar.Id{}, false); err != nil {
		t.Fatal(err)
	}
	session.awaitUpdate(firstUri, 0)
	if session.uriUpdates[secondUri] != 0 {
		t.Error("told of an approval that did not change")
	}

	// what the watch told of the grants at its start went out before the approval's update
	told := session.uriUpdates[mcp.McpAclGrantsUri]
	network.ConsentedMember("a new member")
	world.standing(running, network)
	session.awaitUpdate(mcp.McpAclGrantsUri, told)

	told = session.uriUpdates[recordUri]
	if err := record.Reader().Sync(world.ctx, vault); err != nil {
		t.Fatal(err)
	}
	session.awaitUpdate(recordUri, told)

	closeBridges()
	if err := gate.Inbox().WithdrawRun(secondRunId, sidecar.Id{}, false); err != nil {
		t.Fatal(err)
	}
	// sent after anything the withdrawal queued
	told = session.uriUpdates[recordUri]
	watches.resources.Notify(recordUri)
	session.awaitUpdate(recordUri, told)
	if session.uriUpdates[secondUri] != 0 {
		t.Error("the network is watched after its bridge ended")
	}
}
