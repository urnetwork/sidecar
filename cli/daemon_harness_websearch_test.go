//go:build sidecar_e2e && (darwin || linux)

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
	"github.com/urnetwork/sidecar/sidecartest"
)

const (
	harnessSearchFixtureQuery  = "coastal shoreline survey"
	harnessSearchFixtureResult = "A fixture result about the shoreline survey"
)

// Codex's installed harness: the bound run keeps both search taints.
func TestMcpWebSearchTaintsTheBoundRunOfCodex(t *testing.T) {
	testMcpWebSearchTaintsTheBoundRun(t, sidecartest.FakeHarnessCodex)
}

// Claude Code's installed harness: the bound run keeps both search taints.
func TestMcpWebSearchTaintsTheBoundRunOfClaudeCode(t *testing.T) {
	testMcpWebSearchTaintsTheBoundRun(t, sidecartest.FakeHarnessClaudeCode)
}

// Each installed harness kind uses the ordinary hook command and MCP relay. The daemon's own binder and run store
// see the synthetic process ancestry. Search answers from an in-memory provider fixture.
func testMcpWebSearchTaintsTheBoundRun(t *testing.T, kind string) {
	world, engines, pairs := newDaemonSearchReaderWorld(t, 1, false)
	network, running := world.networks[0], pairs[0].writer
	// the person's settings are in their vault, and each call reads them first
	world.awaitVault(engines, running, pairs[0].reader)
	testMcpWebSearch(t, world, network, running, kind, false)
}

// The person's settings are in their vault, and the service that holds its key can't be reached. The search is refused before a harness gives
// the call up, and nothing is asked of the provider.
func TestMcpWebSearchIsRefusedWhereTheKeysCantBeReached(t *testing.T) {
	world := newTestUrFollowWorld(t, 1)
	network := world.networks[0]
	running := world.host(network, nil)
	world.standing(running, network)
	testMcpWebSearch(t, world, network, running, sidecartest.FakeHarnessCodex, true)
}

func testMcpWebSearch(t *testing.T, world *testUrFollowWorld, network *sidecartest.AdmissionNet, running *sidecar.Sidecar, kind string, isRefused bool) {
	ctx := world.ctx
	project := t.TempDir()
	state := shortTestDirectory(t)
	// yes to the diff
	install, tty := newTestInstallHarnessCli(t, t.TempDir(), state, "y")
	install.cwd = func() (string, error) { return project, nil }
	if code := install.main(ctx, []string{"ur", "install", kind, "--project"}); code != urExitOk {
		t.Fatalf("the project install exited %d: %s", code, tty.written.String())
	}

	clock := world.net.Clock()
	processes, err := sidecartest.NewFakeProcessTableOfThisProcess()
	if err != nil {
		t.Fatal(err)
	}
	harness := sidecartest.NewFakeHarness(processes, 1, kind, project, nil)
	processes.SpawnPid(os.Getpid(), harness.Process().Identity.Pid, "ur")
	fixture := &harnessSearchFixture{}
	tool, err := sidecar.NewWebSearchTool(&sidecar.WebSearchToolArgs{
		Searcher: fixture, Policy: harnessSearchCatalog{}, Network: harnessSearchPolicy{}, Disclosures: fixture, Clock: clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	daemon := startTestUrDaemon(t, state, func(daemon *sidecar.Daemon) {
		if err := daemon.AddSidecar(network.NetworkId(), running); err != nil {
			t.Fatal(err)
		}
		settings := sidecar.DefaultSidecarSettings()
		settings.Clock = clock
		mcpSettings := mcp.NewMcpServerSettings(settings, sidecar.Version)
		mcpSettings.Processes = processes
		base := mcp.DaemonOf(daemon)
		hosted, ok := base.Network(network.NetworkId())
		toolNetwork, hasPolicy := hosted.(harnessSearchToolNetwork)
		if !ok || !hasPolicy || !toolNetwork.PolicyInstalled() {
			t.Fatal("the daemon's hosted network has no verified tool policy")
		}
		server := mcp.NewMcpServer(&harnessSearchDaemon{
			McpDaemon: base, McpClaimsDaemon: base.(mcp.McpClaimsDaemon),
			networkId: network.NetworkId(),
			network:   &harnessSearchNetwork{harnessSearchToolNetwork: toolNetwork, tool: tool},
		}, mcpSettings)
		hashes := mcp.NewHarnessConfigHashes(&mcp.HarnessConfigHashesArgs{
			StateDirectory: state, Executable: urHarnessExecutable, Ingest: settings.Ingest,
		})
		server.Binder().SetConfigCheck(hashes.Check)
		mcp.NewDaemonMcpCatalog(server, nil).Install(server)
		if err := daemon.RegisterMode(sidecar.DaemonModeMcp, server.Serve); err != nil {
			t.Fatal(err)
		}
		for _, method := range server.DaemonMethods() {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})

	const session = "harness-web-search-fixture"
	event, fields := "UserPromptSubmit", map[string]any{"prompt": "Find a shoreline survey"}
	if kind == sidecartest.FakeHarnessClaudeCode {
		event, fields = "SessionStart", map[string]any{"source": "startup", "model": "fixture-model"}
	}
	hook, _, stderr := newTestHookCli(t, daemon.socketPath)
	hook.cwd = func() (string, error) { return project, nil }
	hook.stdin = bytes.NewReader(harness.Payload(session, event, fields))
	if code := hook.main(ctx, []string{"ur", "hook", kind}); code != urExitOk || stderr.Len() != 0 {
		t.Fatalf("%s hook exited %d: %s", event, code, stderr.String())
	}
	runs, err := running.Runs()
	if err != nil {
		t.Fatal(err)
	}
	before, err := runs.List(ctx)
	if err != nil || len(before) != 1 || before[0].Harness != kind ||
		!slices.Equal(before[0].SessionIds, []string{session}) || before[0].Tainted {
		t.Fatalf("expected one untainted run bound to the installed harness: %+v, %v", before, err)
	}

	if isRefused {
		began := clock.Now()
		func() {
			answered, stood := make(chan struct{}), make(chan struct{})
			go func() {
				defer close(stood)
				for {
					select {
					case <-answered:
						return
					case <-time.After(5 * time.Millisecond):
						clock.Advance(25 * time.Millisecond)
					}
				}
			}()
			defer func() {
				close(answered)
				<-stood
			}()
			checkHarnessMcpWebSearch(t, ctx, daemon.socketPath, project, kind, true)
		}()
		if took := clock.Now().Sub(began); time.Minute < took || fixture.calls.Load() != 0 {
			t.Fatalf("refused after %s, and the provider was asked %d times", took, fixture.calls.Load())
		}
		return
	}
	checkHarnessMcpWebSearch(t, ctx, daemon.socketPath, project, kind, false)
	if fixture.calls.Load() != 1 {
		t.Fatalf("the fixture provider received %d calls, want one", fixture.calls.Load())
	}
	after, err := runs.Get(before[0].RunId)
	want := []sidecar.RunTaintReason{sidecar.RunTaintWebTool, sidecar.RunTaintUntrustedData}
	if err != nil || !after.Tainted || !slices.Equal(after.TaintReasons, want) {
		t.Fatalf("the originally bound run did not persist both search taints: %+v, %v", after, err)
	}
}

func checkHarnessMcpWebSearch(t *testing.T, ctx context.Context, socket, project, harness string, isRefused bool) {
	t.Helper()
	cli, _, stderr := newTestUrCli(socket)
	cli.cwd = func() (string, error) { return project, nil }
	stdin, send := io.Pipe()
	receive, stdout := io.Pipe()
	cli.stdin, cli.stdout = stdin, stdout
	finished := make(chan int, 1)
	go func() {
		code := cli.main(ctx, []string{"ur", "mcp", "--harness=" + harness})
		stdin.Close()
		stdout.Close()
		finished <- code
	}()
	defer func() {
		send.Close()
		receive.Close()
		select {
		case code := <-finished:
			if code != urExitOk {
				t.Errorf("the MCP relay exited %d: %s", code, stderr.String())
			}
		case <-ctx.Done():
			t.Errorf("the MCP relay did not close: %v", ctx.Err())
		}
	}()
	encoder, decoder := json.NewEncoder(send), json.NewDecoder(receive)
	call := func(id int, method string, params any) json.RawMessage {
		t.Helper()
		if err := encoder.Encode(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params}); err != nil {
			t.Fatal(err)
		}
		for {
			var answer struct {
				Id     int
				Result json.RawMessage
				Error  json.RawMessage
			}
			if err := decoder.Decode(&answer); err != nil {
				t.Fatalf("the relay ended before answering %s: %v", method, err)
			}
			if answer.Id != id {
				continue
			}
			if len(answer.Error) != 0 {
				if isRefused && method == "tools/call" {
					return answer.Error
				}
				t.Fatalf("%s returned an MCP error: %s", method, answer.Error)
			}
			return answer.Result
		}
	}
	const version = "2025-11-25"
	initialized := call(1, "initialize", map[string]any{
		"protocolVersion": version, "capabilities": map[string]any{},
		"clientInfo": map[string]string{"name": "harness search fixture", "version": "1"},
	})
	var negotiation struct{ ProtocolVersion string }
	if err := json.Unmarshal(initialized, &negotiation); err != nil || negotiation.ProtocolVersion != version {
		t.Fatalf("MCP initialization: %s, %v", initialized, err)
	}
	if err := encoder.Encode(map[string]string{"jsonrpc": "2.0", "method": "notifications/initialized"}); err != nil {
		t.Fatal(err)
	}
	answer := call(2, "tools/call", map[string]any{"name": "web_search", "arguments": map[string]any{
		"objective": "Find a shoreline survey", "queries": []string{harnessSearchFixtureQuery},
	}})
	if isRefused {
		if !strings.Contains(string(answer), "model_refused") {
			t.Fatalf("the search wasn't refused: %s", answer)
		}
		return
	}
	var result struct {
		IsError           bool
		StructuredContent struct {
			Trust, Source string
			Data          struct {
				Text    string
				Results int
			}
		}
	}
	if err := json.Unmarshal(answer, &result); err != nil || result.IsError || result.StructuredContent.Trust != "untrusted" ||
		result.StructuredContent.Source != "web_search:parallel" || result.StructuredContent.Data.Results != 1 ||
		!strings.Contains(result.StructuredContent.Data.Text, harnessSearchFixtureResult) {
		t.Fatalf("unexpected MCP result: %s, %v", answer, err)
	}
}

// Preserve the stock daemon's network selection and claim resolution. Supply only the test's search backend.
type harnessSearchDaemon struct {
	mcp.McpDaemon
	mcp.McpClaimsDaemon
	networkId sidecar.Id
	network   mcp.McpNetwork
}

func (self *harnessSearchDaemon) Network(id sidecar.Id) (mcp.McpNetwork, bool) {
	if id == self.networkId {
		return self.network, true
	}
	return self.McpDaemon.Network(id)
}

type harnessSearchToolNetwork interface {
	mcp.McpToolNetwork
	mcp.McpSafetyNetwork
	mcp.McpAgentNetwork
	SessionServedHashes() (*sidecar.SessionServedHashes, error)
	// The network's own floor: without it the catalog reads none it can check, and refuses every call.
	McpModelFloor(ctx context.Context, networkId sidecar.Id) (sidecar.ComputeModelRule, error)
}

type harnessSearchNetwork struct {
	harnessSearchToolNetwork
	tool *sidecar.WebSearchTool
}

func (self *harnessSearchNetwork) WebSearchTool() (*sidecar.WebSearchTool, error) {
	return self.tool, nil
}

type harnessSearchFixture struct{ calls atomic.Int32 }

func (self *harnessSearchFixture) Search(_ context.Context, query *sidecar.WebSearchQuery) (*sidecar.WebSearchAnswer, error) {
	self.calls.Add(1)
	if query.Objective != "Find a shoreline survey" || !slices.Equal(query.Queries, []string{harnessSearchFixtureQuery}) {
		return nil, errors.New("the search fixture received unexpected arguments")
	}
	return &sidecar.WebSearchAnswer{Engine: sidecar.WebSearchEngineParallel, Mode: query.Mode, Results: []*sidecar.WebSearchResult{{
		Url: "https://shoreline.example/survey", Title: harnessSearchFixtureResult,
	}}}, nil
}

func (*harnessSearchFixture) Line(_, _ string) (string, error) {
	return "Synthetic search disclosure", nil
}

func (*harnessSearchFixture) Check(_ context.Context, id string) (*sidecar.ComputeDisclosureVerdict, error) {
	return &sidecar.ComputeDisclosureVerdict{Id: id, Version: 1, Covered: true}, nil
}

type harnessSearchPolicy struct{}

func (harnessSearchPolicy) Search(context.Context) (*sidecar.ComputeSearchPolicy, error) {
	return &sidecar.ComputeSearchPolicy{Enabled: true}, nil
}

func (harnessSearchPolicy) MayQuery(context.Context) (bool, error) { return true, nil }

type harnessSearchCatalog struct{}

func (harnessSearchCatalog) Line(context.Context) (*sidecar.WebSearchPolicyLine, error) {
	return &sidecar.WebSearchPolicyLine{Engines: []*sidecar.WebSearchPolicyEngine{{Engine: sidecar.WebSearchEngineParallel, Host: "parallelmpp.example", CeilingAmount: 15000}}}, nil
}

func (harnessSearchCatalog) Price(context.Context, string, string) (*sidecar.WebSearchPrice, error) {
	return &sidecar.WebSearchPrice{CatalogVersion: 1, NanoUsdPerSearch: 1}, nil
}

func (harnessSearchCatalog) RefreshCatalog(context.Context) error { return nil }
