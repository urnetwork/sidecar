//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// A caller's runs in every network that its daemon hosts (record_run_beside.go): what one network's Sidecar is asked,
// tainted and marked for reaches the run that another network holds.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A daemon that hosts two networks. A call asks the first, and the second holds the run, of a harness that isn't listed
// and gives no mark, so that the run alone tells an agent. Process 50 is the person's `ur`, 70 one that the harness's
// shell runs.
type testCallerNetworks struct {
	t      *testing.T
	daemon *Daemon
	table  *testMarkTable
	asked  *Sidecar
	other  *Sidecar
	runs   *RunStore
	runId  Id
}

func newTestCallerNetworks(t *testing.T) *testCallerNetworks {
	t.Helper()
	networks := &testCallerNetworks{t: t, daemon: newDispatchTestDaemon(t), table: &testMarkTable{testProcessTable: testProcessTable{}, marks: map[int]string{10: "", 50: "", 60: "", 70: ""}}}
	networks.table.add(10, 1, 100, "zsh")
	networks.table.add(50, 10, 500, "ur")
	networks.table.add(60, 10, 600, "renamed")
	networks.table.add(70, 60, 700, "ur")
	networks.daemon.settings.Ingest.Processes = networks.table
	networks.asked, networks.other = networks.host(), networks.host()
	runs, err := networks.other.Runs()
	if err != nil {
		t.Fatal(err)
	}
	run := &RunFile{RunId: NewId(), Harness: "renamed", ProcessId: 60, ProcessStartMillis: 600}
	if err := runs.Create(t.Context(), run); err != nil {
		t.Fatal(err)
	}
	networks.runs, networks.runId = runs, run.RunId
	return networks
}

func (self *testCallerNetworks) host() *Sidecar {
	self.t.Helper()
	network := NewId()
	hosted := &Sidecar{settings: testDefaultSettings(), networkId: &network, log: NewNoopLogger()}
	hosted.settings.Ingest.Processes = self.table
	hosted.instance = newInstanceOn(self.t, NewSidecarMemoryBackend(), newFakeKeyStore())
	if err := hosted.instance.Unlock(nil); err != nil {
		self.t.Fatal(err)
	}
	enrollTestNetwork(self.t, hosted.instance, network)
	if err := self.daemon.AddSidecar(network, hosted); err != nil {
		self.t.Fatal(err)
	}
	return hosted
}

// The other network's run, as its store has it now.
func (self *testCallerNetworks) run() *RunFile {
	self.t.Helper()
	run, err := self.runs.Get(self.runId)
	if err != nil {
		self.t.Fatal(err)
	}
	return run
}

// The one place: a Sidecar's three questions of a caller ask each network that the daemon hosts, for as long as it does.
func TestCallersRunsOfEveryHostedNetwork(t *testing.T) {
	networks := newTestCallerNetworks(t)
	asked, ctx := networks.asked, t.Context()
	if asked.HarnessAncestor(ctx, 50) || networks.other.HarnessAncestor(ctx, 50) {
		t.Error("the person is an agent")
	}
	if err := errors.Join(asked.TaintAncestorRuns(ctx, 50), asked.MarkAncestorRuns(ctx, 50, RunMarkLimitedUse)); err != nil {
		t.Errorf("a person's own reading: %v", err)
	}
	if run := networks.run(); run.Tainted || len(run.Marks) != 0 {
		t.Errorf("a person's reading reached a run: %+v", run)
	}
	if !asked.HarnessAncestor(ctx, 70) {
		t.Error("an agent of the other network's run is the person here")
	}
	if own, err := asked.HarnessAncestorKnown(ctx, 70); err != nil || own {
		t.Errorf("the other network's run reads as this one's: %t, %v", own, err)
	}
	if err := errors.Join(asked.TaintAncestorRuns(ctx, 70), asked.MarkAncestorRuns(ctx, 70, daemonContentPrivateMark), asked.MarkAncestorRuns(ctx, 70, RunMarkLimitedUse)); err != nil {
		t.Fatal(err)
	}
	if run := networks.run(); !run.Tainted || !slices.Contains(run.Marks, daemonContentPrivateMark) || !slices.Contains(run.Marks, RunMarkLimitedUse) {
		t.Errorf("the other network's run: %+v", run)
	}
	// a caller that doesn't read is told of as before
	if err := asked.TaintAncestorRuns(ctx, 999); !errors.Is(err, ErrProcessUnknown) || !asked.HarnessAncestor(ctx, 999) {
		t.Errorf("an unknown process: %v", err)
	}
	// a third network counts from the moment it's hosted, and one that left no longer does
	if beside, err := asked.RunsBeside(ctx, []ProcessIdentity{{Pid: 60, StartMillis: 600}}); err != nil || len(beside) != 1 || beside[0].Hosted != networks.other || beside[0].RunId != networks.runId {
		t.Errorf("the runs beside: %+v, %v", beside, err)
	}
	if beside, err := asked.RunsBeside(ctx, []ProcessIdentity{{Pid: 60, StartMillis: 601}, {Pid: 10, StartMillis: 100}}); err != nil || len(beside) != 0 {
		t.Errorf("the runs beside of others: %+v, %v", beside, err)
	}
	third := networks.host()
	if !third.HarnessAncestor(ctx, 70) || len(asked.besideSidecars()) != 2 {
		t.Error("a network that came later isn't told of the others, or they of it")
	}
	if networks.daemon.RemoveSidecar(*networks.other.networkId) != networks.other {
		t.Fatal("the fixture's network isn't hosted")
	}
	if asked.HarnessAncestor(ctx, 70) || len(asked.besideSidecars()) != 1 {
		t.Error("a network that left is still asked")
	}
	if beside := (&Sidecar{}).besideSidecars(); len(beside) != 0 {
		t.Errorf("a Sidecar that no daemon hosts has %d beside it", len(beside))
	}
}

// While another hosted network's keys are lost, a person works on here as before, and what would have to taint that
// network's runs is refused to an agent.
func TestCallersRunsWhileAnotherNetworksKeysAreLost(t *testing.T) {
	networks := newTestCallerNetworks(t)
	networks.table.add(20, 10, 200, "claude")
	networks.table.add(40, 20, 400, "ur")
	networks.table.marks[20], networks.table.marks[40] = "", ""
	lost := newStartOverTestWorld(t)
	ingest := *DefaultSidecarSettings().Ingest
	ingest.Processes = networks.table
	lost.sidecar.settings.Ingest = &ingest
	if err := networks.daemon.AddSidecar(NewId(), lost.sidecar); err != nil {
		t.Fatal(err)
	}
	asked, ctx := networks.asked, t.Context()
	if asked.HarnessAncestor(ctx, 50) {
		t.Error("a person is an agent while another network's keys are lost")
	}
	if err := asked.TaintAncestorRuns(ctx, 50); err != nil {
		t.Errorf("a person's reading: %v", err)
	}
	if !asked.HarnessAncestor(ctx, 40) {
		t.Error("an agent is the person")
	}
	if err := asked.TaintAncestorRuns(ctx, 40); !errors.Is(err, ErrSidecarKeystoreLost) {
		t.Errorf("an agent's reading: %v", err)
	}
	var named *NetworkKeysLostError
	if beside, err := asked.RunsBeside(ctx, []ProcessIdentity{{Pid: 60, StartMillis: 600}}); !errors.Is(err, ErrSidecarKeystoreLost) || !errors.As(err, &named) || named.NetworkId != *lost.sidecar.knownNetworkId() {
		t.Errorf("a session's runs beside: %+v, %v", beside, err)
	}
}

// While another hosted network's keychain is locked, a person works on in every network that stands, and an agent of a run
// that can be told is one still, whose runs in each open network are tainted. One that the names alone tell is refused
// what would have to taint the locked network's runs. The locked network itself lets nobody through.
func TestCallersRunsWhileAnotherNetworkIsLocked(t *testing.T) {
	networks := newTestCallerNetworks(t)
	networks.table.add(20, 10, 200, "claude")
	networks.table.add(40, 20, 400, "ur")
	networks.table.marks[20], networks.table.marks[40] = "", ""
	own, err := networks.asked.Runs()
	if err != nil {
		t.Fatal(err)
	}
	ownId := NewId()
	if err := own.Create(t.Context(), &RunFile{RunId: ownId, Harness: "renamed", ProcessId: 60, ProcessStartMillis: 600}); err != nil {
		t.Fatal(err)
	}
	locked := networks.host()
	locked.instance.Lock()
	asked, ctx := networks.asked, t.Context()
	if asked.HarnessAncestor(ctx, 50) {
		t.Error("a locked network holds the person from every other one")
	}
	if !locked.HarnessAncestor(ctx, 50) {
		t.Error("a caller is let through to a network whose own runs cannot be read")
	}
	if err := errors.Join(asked.TaintAncestorRuns(ctx, 50), asked.MarkAncestorRuns(ctx, 50, RunMarkLimitedUse)); err != nil {
		t.Errorf("a person's reading: %v", err)
	}
	if err := errors.Join(asked.TaintAncestorRuns(ctx, 70), asked.MarkAncestorRuns(ctx, 70, RunMarkLimitedUse)); err != nil {
		t.Errorf("an agent's reading: %v", err)
	}
	if run := networks.run(); !run.Tainted || !slices.Contains(run.Marks, RunMarkLimitedUse) {
		t.Errorf("the other network's run: %+v", run)
	}
	if run, err := own.Get(ownId); err != nil || !run.Tainted || !slices.Contains(run.Marks, RunMarkLimitedUse) {
		t.Errorf("the network's own run: %+v, %v", run, err)
	}
	if !asked.HarnessAncestor(ctx, 40) {
		t.Error("an agent is the person")
	}
	if err := asked.TaintAncestorRuns(ctx, 40); !errors.Is(err, ErrSidecarStoreLocked) {
		t.Errorf("the reading of an agent whose runs can't be told: %v", err)
	}
	// the named network's own runs still fail the read they cannot be tainted for
	asked.instance.Lock()
	if err := asked.TaintAncestorRuns(ctx, 70); !errors.Is(err, ErrSidecarStoreLocked) || !asked.HarnessAncestor(ctx, 70) {
		t.Errorf("a read of a locked network taints: %v", err)
	}
}

// A page that an agent fetches in another network than its run's taints that run before it returns.
func TestFetchTaintsAnotherNetworksRun(t *testing.T) {
	for pid, tainted := range map[int64]bool{50: false, 70: true} {
		networks := newTestCallerNetworks(t)
		method := DaemonFetchMethods(&DaemonFetchBackends{Fetch: func(ctx context.Context, sidecar *Sidecar, rawUrl string) (*FetchedPage, error) {
			return &FetchedPage{Url: rawUrl, FinalUrl: rawUrl, Status: 200}, nil
		}})[0]
		if _, err := method.Handler(t.Context(), &DaemonCall{Params: []byte(`{"url":"https://page.example/"}`), Sidecar: networks.asked, Hello: &DaemonHello{PeerPid: pid}}); err != nil {
			t.Fatal(err)
		}
		if run := networks.run(); run.Tainted != tainted {
			t.Errorf("process %d: the run is %+v", pid, run)
		}
	}
}

// A web search under another network's run is an agent's: no confirmation of personal data counts, its run is tainted,
// and the record of its own network can stub what was printed.
func TestWebSearchTaintsAnotherNetworksRun(t *testing.T) {
	networks, world := newTestCallerNetworks(t), newTestDaemonWebSearchWorld(t)
	served := []*Sidecar{}
	method := DaemonWebSearchMethods(&DaemonWebSearchBackends{
		Tool: func(sidecar *Sidecar) (*WebSearchTool, error) { return world.tool, nil },
		Served: func(sidecar *Sidecar) (*SessionServedHashes, error) {
			served = append(served, sidecar)
			return world.served, nil
		},
	})[0]
	call := func(pid int64, params *DaemonWebSearchParams) (*DaemonWebSearchReply, error) {
		encoded, err := json.Marshal(params)
		if err != nil {
			t.Fatal(err)
		}
		reply, err := method.Handler(t.Context(), &DaemonCall{Params: encoded, Confirmed: true, Sidecar: networks.asked, Hello: &DaemonHello{PeerPid: pid}})
		if err != nil {
			return nil, err
		}
		return reply.(*DaemonWebSearchReply), nil
	}
	personal := &DaemonWebSearchParams{Queries: []string{"rent of sam@acme.example"}, PersonalConfirmed: true}
	if reply, err := call(70, personal); !errors.Is(err, ErrWebSearchQueryPersonal) || reply != nil || world.searcher.count() != 0 {
		t.Fatalf("an agent confirmed personal data: %+v, %v", reply, err)
	}
	if reply, err := call(70, testDaemonWebSearchParams()); err != nil || reply.Output == "" {
		t.Fatalf("an agent's search: %+v, %v", reply, err)
	}
	if run := networks.run(); !run.Tainted || !slices.Contains(run.TaintReasons, RunTaintWebTool) || len(served) == 0 || served[len(served)-1] != networks.other {
		t.Errorf("the other network's run: %+v", run)
	}
	served = nil
	if reply, err := call(50, personal); err != nil || reply.Output == "" || len(served) != 0 {
		t.Errorf("the person's search: %+v, %v", reply, err)
	}
}

// A built-in command of an inner harness reaches the outer one's run too, which another network holds.
func TestHarnessUrTerminalTaintsAnotherNetworksRun(t *testing.T) {
	network := newHarnessTestNetwork()
	repoId, repo := network.addRepo(protocol.RepoKind_REPO_KIND_GENERAL)
	network.names = map[Id]string{repoId: "notes"}
	network.remotes = func(kinds map[Id]protocol.RepoKind) map[Id]EvsRepoRemote {
		return map[Id]EvsRepoRemote{repoId: {Url: "ur://acme/notes"}}
	}
	world, networks := newHarnessDesignTestWorld(t, network, nil, nil), newTestCallerNetworks(t)
	repo.put("notes.md", "A saved note", NewId(), nil)
	read := &HarnessCommandParams{Words: []string{"evs", "read", "ur://acme/notes/notes.md"}}
	bound := []*RunFile{{RunId: world.run.Id()}}
	if _, err := world.harness.terminalCommand(t.Context(), read, bound, nil, &harnessCommandRun{store: networks.runs, id: networks.runId}); err != nil {
		t.Fatal(err)
	}
	if !world.run.Tainted() || !networks.run().Tainted {
		t.Errorf("the inner run is tainted: %t, the outer one: %+v", world.run.Tainted(), networks.run())
	}
	runs := &harnessCommandRuns{HarnessRunStore: world.runs, ids: []Id{world.run.Id()}, beside: []*harnessCommandRun{{store: networks.runs, id: networks.runId}}}
	if err := runs.Mark(t.Context(), world.run.Id(), daemonContentPrivateMark); err != nil || !slices.Contains(networks.run().Marks, daemonContentPrivateMark) {
		t.Errorf("the outer run's mark: %+v, %v", networks.run(), err)
	}
	if marks, err := runs.Marks(world.run.Id()); err != nil || !slices.Equal(marks, []string{daemonContentPrivateMark}) {
		t.Errorf("the marks of both: %v, %v", marks, err)
	}
}

// What carries the limited_use mark reaches a harness's shell only while the harness holds a run handle at the gateway of
// its run's network (DESIGN-COMPUTE §25.10), and a person's own program always.
func TestAnAgentsShellGetsLimitedUseThroughTheGateway(t *testing.T) {
	networks := newTestCallerNetworks(t)
	ctx := t.Context()
	store := newSidecarGatewayGrants(networks.other, nil)
	networks.other.compute.Store(newSidecarComputeComponents(networks.other, []*sidecarComputeRegistration{{
		name: gatewayGrantsComponent, construct: func(*Sidecar) (any, error) { return store, nil },
	}}))
	for _, asked := range []*Sidecar{networks.asked, networks.other} {
		if err := asked.AncestorRunsHeld(ctx, 50); err != nil {
			t.Errorf("a person's own reading: %v", err)
		}
		if err := asked.AncestorRunsHeld(ctx, 70); !errors.Is(err, ErrShellServiceModel) {
			t.Errorf("a harness with its own login: %v", err)
		}
	}
	grant, _, err := store.Make(ctx, &GatewayGrantArgs{Harness: "codex", AgentLabel: "agent1", AgentId: NewId()})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.Mint(ctx, grant.GrantId, &GatewayRunHandle{Process: ProcessIdentity{Pid: 60, StartMillis: 600}}); err != nil {
		t.Fatal(err)
	}
	for _, asked := range []*Sidecar{networks.asked, networks.other} {
		if err := asked.AncestorRunsHeld(ctx, 70); err != nil {
			t.Errorf("a harness at the gateway: %v", err)
		}
	}
	// a harness that ur's hooks don't reach has no run to mark
	networks.table.add(80, 10, 800, "codex")
	networks.table.add(90, 80, 900, "ur")
	networks.table.marks[80], networks.table.marks[90] = "", ""
	if err := networks.asked.AncestorRunsHeld(ctx, 90); !errors.Is(err, ErrShellServiceModel) {
		t.Errorf("a harness with no run: %v", err)
	}
}

// Every daemon method that taints its caller's runs, and how its handler reaches those of every hosted network. A method
// added to daemon_method_rules.go with methodTaints fails here until it's listed, and one whose file no longer makes the
// call fails too.
func TestDaemonMethodsTaintEveryNetworksRuns(t *testing.T) {
	const taints, marks, beside = "TaintAncestorRuns(", "MarkAncestorRuns(", "callerRunsBeside("
	agents, record := []string{"cli/cmd_agents_send.go", taints}, []string{"cli/cmd_record_export.go", taints}
	support, mail := []string{"support_daemon.go", taints}, []string{"cli/daemon_mail.go", taints}
	hows := map[string][]string{
		"agents.graph": agents, "agents.inbox": agents, "agents.list": agents, "agents.send": agents, "agents.watch": agents,
		"approvals.app.requests": {"daemon_approvals_app.go", taints},
		"calendar.list":          {"calendar_daemon.go", taints, marks},
		"calendar.proposed":      {"cli/cmd_calendar_proposed.go", taints},
		"directory.list":         {"daemon_directory.go", taints},
		"directory.projects":     {"cli/directory_cmd.go", taints},
		"directory.requests":     {"cli/directory_cmd.go", taints},
		"fetch":                  {"fetch_daemon.go", taints},
		// asks the call's guard, which holds every hosted network
		"files.find": {"daemon_file_find.go", "guard.taintContent", "guard.markPrivate("},
		"files.rg":   {"daemon_rg.go", taints, marks},
		// git.run's checks: it answers paths alone, and taints before an untrusted push's bytes land
		"files.rg_sparse": {"daemon_rg_sparse.go", "gitDaemonTaint(", "gitDaemonConnection("},
		"git.run":         {"git_daemon.go", taints, "HarnessAncestor("},
		// refused where another network holds a run above the caller
		"goapps.build":      {"go_app_agent_outside.go", ".RunsBeside("},
		"goapps.build.show": {"go_app_agent_outside.go", ".RunsBeside("},
		"goapps.module":     {"cli/cmd_go_modules.go", taints},
		"harness.command":   {"harness_command_daemon.go", beside},
		"harness.export":    {"cli/cmd_harness_history.go", taints},
		"harness.show":      {"cli/cmd_harness_show.go", taints},
		// binds its harness's run itself, and tells the other networks' of a web tool
		"hook.event": {"mcp/hook_coverage.go", "taintBeside("},
		"mail.find":  {"cli/daemon_mail_find.go", "taint(ctx, call, params.Network)"},
		"mail.list":  mail, "mail.read": mail,
		"record.export": record, "record.export.follow": record,
		"runs.answer": agents, "runs.list": agents, "runs.offers": agents, "runs.start": agents, "runs.steer": agents, "runs.stop": agents,
		"search": {"daemon_search.go", taints}, "search.agents": {"daemon_search.go", taints},
		// by the same env's Taint, before a snippet of an untrusted version
		"search.verify":       {"daemon_search.go", taints},
		"ssh.run_command":     {"daemon_ssh_run.go", taints},
		"storage.left.export": {"daemon_storage_left.go", taints},
		"support.show":        support, "support.watch": support,
		"web_search": {"websearch_daemon.go", beside},
	}
	sources := map[string]string{}
	source := func(file string) string {
		if _, ok := sources[file]; !ok {
			content, err := os.ReadFile(filepath.FromSlash(file))
			if err != nil {
				t.Fatal(err)
			}
			sources[file] = string(content)
		}
		return sources[file]
	}
	for name, rule := range daemonMethodRules {
		how := hows[name]
		if (rule&methodTaints != 0) != (how != nil) {
			t.Errorf("%s taints its caller's runs: %t. Say here how it reaches those of every hosted network: Sidecar.TaintAncestorRuns does, by itself", name, rule&methodTaints != 0)
			continue
		}
		for i := 1; i < len(how); i++ {
			if !strings.Contains(source(how[0]), how[i]) {
				t.Errorf("%s: %s has no %s any more", name, how[0], how[i])
			}
		}
	}
	for name := range hows {
		if _, ok := daemonMethodRules[name]; !ok {
			t.Errorf("no method is named %s", name)
		}
	}
}

// Whoever looks for the runs above a process itself could miss those of the daemon's other networks, so each file that
// does says why it doesn't. A new one asks Sidecar.HarnessAncestor, TaintAncestorRuns, MarkAncestorRuns or
// callerRunsBeside instead.
func TestCallersRunsAreAskedForInOnePlace(t *testing.T) {
	whys := map[string]string{
		"agents_ancestor.go":          "names the run that an agent's message shows: one without a run of this network says it's tainted, file_missing",
		"cli/caller_harness.go":       "asks each hosted network's, and reads the programs' names beside them",
		"cli/cmd_update_caller.go":    "asks the daemon who updates, and reads the programs' names where none answers",
		"daemon_content_guard.go":     "asks each hosted network's",
		"daemon_proc.go":              "reads the processes",
		"go_app_agent_outside.go":     "asks RunsBeside too, and refuses a caller with a run of another network's",
		"go_app_daemon.go":            "hands the processes to go_app_agent_outside.go",
		"harness_command_daemon.go":   "asks callerRunsBeside too",
		"mail_browser_daemon.go":      "asks each hosted network's by Daemon.HarnessAncestor, and names the browser that started the process",
		"mcp/hook_bind.go":            "binds a session's or a hook's own runs, and asks for the others' in hook_bind_beside.go",
		"mcp/hook_bind_gateway.go":    "as mcp/hook_bind.go",
		"mcp/hook_coverage.go":        "as mcp/hook_bind.go; a gap stays in its own network",
		"mcp/result.go":               "says whether a mark reaches this network's gateway",
		"oauth_mark_gateway.go":       "asks each hosted network's whether their model calls are checked",
		"record_disclose_ancestor.go": "HarnessAncestor itself",
		"record_run_ancestor.go":      "TaintAncestorRuns and MarkAncestorRuns themselves",
		"record_run_beside.go":        "the one place",
		"support_files_daemon.go":     "support.agent_send, which always waits for the person, and says it's tainted without a run of this network",
		"websearch_daemon.go":         "asks callerRunsBeside too",
	}
	seen := map[string]bool{}
	for _, pattern := range []string{"*.go", "cli/*.go", "mcp/*.go"} {
		files, err := filepath.Glob(pattern)
		if err != nil || len(files) == 0 {
			t.Fatalf("%s: %v", pattern, err)
		}
		for _, file := range files {
			if strings.HasSuffix(file, "_test.go") {
				continue
			}
			content, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.ContainsFunc([]string{"toldProcessAncestors(", "sidecar.ProcessAncestors(", ".processRuns(", "webSearchAncestorRunsOn(", "readHarnessAncestorOn("}, func(call string) bool { return strings.Contains(string(content), call) }) {
				continue
			}
			file = filepath.ToSlash(file)
			seen[file] = true
			if whys[file] == "" {
				t.Errorf("%s looks for a caller's runs itself: which networks' does it miss?", file)
			}
		}
	}
	for file := range whys {
		if !seen[file] {
			t.Errorf("%s no longer looks for a caller's runs", file)
		}
	}
}
