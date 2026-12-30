// evs_repos over the stdio relay and the production MCP catalog, hosted on an admitted Sidecar with its own EVS client
// (§16.5's evs_repos row, owner decision 819 (c), QD-1758).
package cli

import (
	"encoding/json"
	"io"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
)

// One evs_repos row as an agent reads it.
type testUrMcpEvsRepoRow struct {
	RepoId  string  `json:"id"`
	Repo    string  `json:"repo"`
	Path    string  `json:"path"`
	Kind    string  `json:"kind"`
	Write   bool    `json:"write"`
	Url     *string `json:"url"`
	RefMode *string `json:"ref_mode"`
}

// A readable repo's row names the ur:// remote git-remote-ur takes, by the canonical network id where the daemon has
// no label, before anything of the repo was read; once an ordinary read verified main's signed head the row names its
// mode, file for a repo written by paths. The config repo, which evs_repos alone names, carries neither field.
func TestUrMcpEvsReposNameUrlAndRefMode(t *testing.T) {
	world := newTestUrFollowWorld(t, 1)
	network := world.networks[0]
	// a reader of the new repo waits for the gate, not for the Net's clock (testUrHostedEnginesSettings)
	engines := enginenet.NewEngines(t, world.net, testUrHostedEnginesSettings())
	engines.OpenNetwork(network.NetworkId())
	running := world.host(network, nil)
	world.standing(running, network)
	world.awaitMcpPolicy(running, network.Tip())
	if err := engines.Sync(world.ctx, network.NetworkId()); err != nil {
		t.Fatal(err)
	}
	gkm, err := urDaemonGkmClient(running)
	if err != nil {
		t.Fatal(err)
	}
	repoId, err := engines.CreateRepo(world.ctx, &enginenet.CreateRepoArgs{Sidecar: running, Gkm: gkm, Kind: protocol.RepoKind_REPO_KIND_GENERAL})
	if err != nil {
		t.Fatal(err)
	}
	evs, err := urNetworkEvsClient(running)
	if err != nil {
		t.Fatal(err)
	}
	const fileText = "evs_repos names this repo's remote and mode."
	if _, err := evs.Repo(repoId).WritePaths(world.ctx, &sidecar.EvsWritePathsArgs{Writes: []*sidecar.EvsPathWrite{
		{Path: "README", Content: strings.NewReader(fileText)},
	}}); err != nil {
		t.Fatal(err)
	}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := daemon.AddSidecar(network.NetworkId(), running); err != nil {
			t.Fatal(err)
		}
		server := mcp.NewMcpServer(mcp.DaemonOf(daemon), mcp.NewMcpServerSettings(sidecar.DefaultSidecarSettings(), sidecar.Version))
		mcp.NewDaemonMcpCatalog(server, nil).Install(server)
		if err := daemon.RegisterMode(sidecar.DaemonModeMcp, server.Serve); err != nil {
			t.Fatal(err)
		}
	})

	cli, _, stderr := newTestUrCli(daemon.socketPath)
	input, send := io.Pipe()
	receive, output := io.Pipe()
	cli.stdin, cli.stdout = input, output
	finished := make(chan int, 1)
	go func() {
		code := cli.main(world.ctx, []string{"ur", "mcp"})
		input.Close()
		output.Close()
		finished <- code
	}()
	closeRelay := sync.OnceFunc(func() {
		send.Close()
		io.Copy(io.Discard, receive)
		receive.Close()
		if code := <-finished; code != urExitOk {
			t.Errorf("relay exit %d: %s", code, stderr.String())
		}
	})
	defer closeRelay()
	encoder, decoder := json.NewEncoder(send), json.NewDecoder(receive)
	nextId := 0
	call := func(method string, params map[string]any) (json.RawMessage, string) {
		t.Helper()
		nextId++
		if err := encoder.Encode(map[string]any{"jsonrpc": "2.0", "id": nextId, "method": method, "params": params}); err != nil {
			t.Fatal(err)
		}
		for {
			var response struct {
				Id     int             `json:"id"`
				Result json.RawMessage `json:"result"`
				Error  struct {
					Message string `json:"message"`
				} `json:"error"`
			}
			if err := decoder.Decode(&response); err != nil {
				t.Fatal(err)
			}
			if response.Id == nextId {
				return response.Result, response.Error.Message
			}
		}
	}
	if _, failure := call("initialize", map[string]any{
		"protocolVersion": "2025-11-25", "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "test", "version": "1"},
	}); failure != "" {
		t.Fatal(failure)
	}
	if err := encoder.Encode(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"}); err != nil {
		t.Fatal(err)
	}
	tool := func(name string, arguments map[string]any) (json.RawMessage, string) {
		return call("tools/call", map[string]any{"name": name, "arguments": arguments})
	}
	listing := func() (map[string]testUrMcpEvsRepoRow, json.RawMessage) {
		t.Helper()
		result, failure := tool("evs_repos", map[string]any{})
		var answer struct {
			Content struct {
				Data struct {
					Repos []testUrMcpEvsRepoRow `json:"repos"`
				} `json:"data"`
			} `json:"structuredContent"`
		}
		if failure != "" || json.Unmarshal(result, &answer) != nil {
			t.Fatalf("evs_repos: %s %s", result, failure)
		}
		rows := map[string]testUrMcpEvsRepoRow{}
		for _, row := range answer.Content.Data.Repos {
			rows[row.RepoId] = row
		}
		return rows, result
	}

	wantUrl := "ur://" + network.NetworkId().String() + "/id:" + repoId.String()
	before, raw := listing()
	row, ok := before[repoId.String()]
	if !ok || row.Url == nil || *row.Url != wantUrl || row.RefMode != nil {
		t.Fatalf("before any read, the repo's row names its URL alone: %s", raw)
	}
	parsed, err := sidecar.ParseGitRemoteUrl(*row.Url)
	if err != nil || parsed.Network != network.NetworkId().String() || parsed.RepoId != repoId {
		t.Fatalf("git-remote-ur's parser: %+v, %v", parsed, err)
	}
	if name, err := sidecar.EvsGitRemoteRepo(*row.Url); err != nil || name != network.NetworkId().String()+"/id:"+repoId.String() {
		t.Fatalf("the daemon's Git resolver: %q, %v", name, err)
	}
	config, ok := before[network.ConfigRepoId().String()]
	if !ok || config.Kind != "config" || config.Url != nil || config.RefMode != nil {
		t.Fatalf("the config repo is named with neither field: %s", raw)
	}

	if file, failure := tool("evs_read", map[string]any{"repo": repoId.String(), "path": "README"}); failure != "" || !strings.Contains(string(file), fileText) {
		t.Fatalf("read: %s %s", file, failure)
	}
	// what the row has names the repo to every other tool
	for _, path := range []string{row.Path, *row.Url, "/evs/" + row.Repo} {
		if file, failure := tool("evs_read", map[string]any{"path": path + "/README"}); failure != "" || !strings.Contains(string(file), fileText) {
			t.Fatalf("read by %s: %s %s", path, file, failure)
		}
	}
	if file, failure := tool("evs_read", map[string]any{"path": "ur://" + sidecar.NewId().String() + "/id:" + repoId.String() + "/README"}); !strings.Contains(failure, "isn't of this session's network") {
		t.Fatalf("read by another network's address: %s %s", file, failure)
	}
	after, raw := listing()
	row = after[repoId.String()]
	if row.Url == nil || *row.Url != wantUrl || row.RefMode == nil || *row.RefMode != "file" {
		t.Fatalf("after a verified read of main, the row names its mode: %s", raw)
	}
	if config := after[network.ConfigRepoId().String()]; config.Url != nil || config.RefMode != nil {
		t.Fatalf("the config repo gained a field: %s", raw)
	}
}
