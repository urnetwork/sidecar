// ur harness runs (CTXH-M11-06; DESIGN-COMPUTE §24.10's see row): the runs with their nodes' and blobs' bytes apart,
// history's totals and the caps' warning with the largest runs; --size asks largest first and --agent one agent; the
// one tap and the switch ask on the terminal and call the daemon confirmed, nothing before a yes.

package main

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A daemon target that answers the runs methods as a test sets them.
type testUrHarnessRunsTarget struct {
	testUrDaemonTarget
	stateLock      sync.Mutex
	asked          []*sidecar.HarnessRunsParams
	expiries       []bool
	switches       []bool
	planned        []*sidecar.SessionPruneSpec
	pruned         []*sidecar.SessionPruneSpec
	underHarness   bool
	ancestryChecks int
}

func (self *testUrHarnessRunsTarget) harnessRuns(ctx context.Context, params *sidecar.HarnessRunsParams) (*sidecar.SessionSizes, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.asked = append(self.asked, params)
	big := &sidecar.SessionRunSize{RunId: sidecar.NewId(), AgentLabel: "planner", NodeCount: 150, NodeByteCount: 600 * 1024, BlobCount: 4, BlobByteCount: 30 * 1024 * 1024}
	small := &sidecar.SessionRunSize{RunId: sidecar.NewId(), AgentLabel: "planner", NodeCount: 12, NodeByteCount: 40 * 1024, WithheldCount: 3}
	return &sidecar.SessionSizes{Runs: []*sidecar.SessionRunSize{big, small}, NodeByteCount: 640 * 1024, BlobByteCount: 30 * 1024 * 1024,
		VaultByteCount: 40 * 1024 * 1024, Largest: []*sidecar.SessionRunSize{big},
		Caps: &sidecar.SessionCapState{StorageLimit: 48 * 1024 * 1024, NetworkCap: 43 * 1024 * 1024, NetworkUsed: 40 * 1024 * 1024, NetworkUsedEstimated: true,
			MemberShare: 1, MemberCap: 48 * 1024 * 1024, MemberUsed: 31 * 1024 * 1024, Warning: sidecar.SessionCapNetwork, ExpiryNeed: 6 * 1024 * 1024}}, nil
}

// Counts the ancestry checks before any search can reach the record.
func (self *testUrHarnessRunsTarget) harnessRunsUnderHarness(_ context.Context, _ *sidecar.DaemonCall) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.ancestryChecks++
	return self.underHarness
}

func (self *testUrHarnessRunsTarget) harnessRunsExpire(ctx context.Context, params *sidecar.HarnessRunsExpireParams, pid int, confirmed bool) (*sidecar.SessionExpired, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.expiries = append(self.expiries, confirmed)
	return &sidecar.SessionExpired{BlobCount: 2, ByteCount: 7 * 1024 * 1024, NeedCount: 6 * 1024 * 1024}, nil
}

func (self *testUrHarnessRunsTarget) harnessRunsAutoExpire(ctx context.Context, params *sidecar.HarnessRunsAutoExpireParams, pid int, confirmed bool) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.switches = append(self.switches, params.On && confirmed)
	return nil
}

func (self *testUrHarnessRunsTarget) harnessRunsPrunePlan(_ context.Context, _ *sidecar.Sidecar, spec *sidecar.SessionPruneSpec) (*sidecar.SessionPrunePlan, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.planned = append(self.planned, spec)
	return &sidecar.SessionPrunePlan{}, nil
}

func (self *testUrHarnessRunsTarget) harnessRunsPrune(_ context.Context, _ *sidecar.Sidecar, spec *sidecar.SessionPruneSpec) (*sidecar.SessionPruned, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.pruned = append(self.pruned, spec)
	return &sidecar.SessionPruned{Erased: spec.EntryIds}, nil
}

// A hosted network can near its cap by bytes no expiry frees: the warning still names the largest run, and offers none.
func TestUrHarnessRunsOffersNoEmptyExpiry(t *testing.T) {
	cli, stdout, _ := newTestUrCli("")
	run := &sidecar.SessionRunSize{RunId: sidecar.NewId(), NodeCount: 1, NodeByteCount: 1024}
	printUrHarnessRuns(cli, &sidecar.SessionSizes{Runs: []*sidecar.SessionRunSize{run}, Largest: []*sidecar.SessionRunSize{run}, Caps: &sidecar.SessionCapState{
		StorageLimit: 8 * 1024 * 1024, NetworkCap: 7 * 1024 * 1024, NetworkUsed: 7 * 1024 * 1024, MemberShare: 1, MemberCap: 8 * 1024 * 1024, MemberUsed: 1024 * 1024, Warning: sidecar.SessionCapNetwork}})
	out := stdout.String()
	if !strings.Contains(out, "warning: history is near the network cap; the largest runs:\n  "+run.RunId.String()) ||
		!strings.Contains(out, "expiring blobs frees nothing") || strings.Contains(out, "frees 0 B") {
		t.Fatalf("the view:\n%s", out)
	}
}

// The runs print their nodes' and blobs' bytes apart, what is held back, the totals and the warning naming the largest
// run; --size and --agent reach the daemon; --expire and --auto-expire call nothing before a yes, then call confirmed.
func TestUrHarnessRunsSizesBlobsApart(t *testing.T) {
	target := &testUrHarnessRunsTarget{}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	if code := cli.main(context.Background(), []string{"ur", "harness", "runs", "--size", "--agent=planner"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	out := stdout.String()
	for _, want := range []string{"nodes 150 600.0 KiB, blobs 4 30.0 MiB", "nodes 12 40.0 KiB, blobs 0 0 B, 3 held back", "history: nodes 640.0 KiB, blobs 30.0 MiB",
		"this vault's alone", "warning: history is near the network cap", "frees 6.0 MiB"} {
		if !strings.Contains(out, want) {
			t.Errorf("the view lacks %q:\n%s", want, out)
		}
	}
	if len(target.asked) != 1 || !target.asked[0].BySize || target.asked[0].AgentLabel != "planner" {
		t.Fatalf("asked %+v", target.asked)
	}
	cli, _, _ = newTestUrCli(daemon.socketPath)
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"n"}}, nil }
	if code := cli.main(context.Background(), []string{"ur", "harness", "runs", "--expire"}); code != urExitOk || len(target.expiries) != 0 {
		t.Fatalf("a declined tap: exit %d, %v", code, target.expiries)
	}
	cli, stdout, _ = newTestUrCli(daemon.socketPath)
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"y"}}, nil }
	if code := cli.main(context.Background(), []string{"ur", "harness", "runs", "--expire", "--cap=network"}); code != urExitOk || len(target.expiries) != 1 ||
		!target.expiries[0] || !strings.Contains(stdout.String(), "expired 2 blobs") {
		t.Fatalf("the tap: exit %d, %v, %q", code, target.expiries, stdout.String())
	}
	cli, _, _ = newTestUrCli(daemon.socketPath)
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
	if code := cli.main(context.Background(), []string{"ur", "harness", "runs", "--auto-expire=on"}); code != urExitOk || len(target.switches) != 1 || !target.switches[0] {
		t.Fatalf("the switch: exit %d, %v", code, target.switches)
	}
	cli, _, _ = newTestUrCli(daemon.socketPath)
	if code := cli.main(context.Background(), []string{"ur", "harness", "runs", "--expire", "--cap=everything"}); code == urExitOk {
		t.Fatal("a cap that is none was taken")
	}
}

// Search requires the confirmed control caller and a readable ancestry, independently of listing.
func TestUrHarnessRunsSearchRefusesHookAndHarnessBeforeReading(t *testing.T) {
	target := &testUrHarnessRunsTarget{underHarness: true}
	var search, list *sidecar.DaemonMethod
	for _, method := range urHarnessRunsMethods(target) {
		switch method.Name {
		case sidecar.HarnessDaemonMethodRunsSearch:
			search = method
		case sidecar.HarnessDaemonMethodRuns:
			list = method
		}
	}
	if search == nil || !search.Network || !search.Confirm || list == nil || list.Confirm ||
		slices.Contains(nativeHostRelayedMethods, sidecar.HarnessDaemonMethodRunsSearch) {
		t.Fatalf("wrong listing or search authority: list=%+v search=%+v", list, search)
	}

	params := json.RawMessage(`{"network":"device-network","query":"owned text"}`)
	for _, call := range []*sidecar.DaemonCall{
		{Params: params, Confirmed: true, Sidecar: &sidecar.Sidecar{}, Hello: &sidecar.DaemonHello{Mode: sidecar.DaemonModeHook, PeerPid: 42}},
		{Params: params, Confirmed: true, Sidecar: &sidecar.Sidecar{}, Hello: &sidecar.DaemonHello{Mode: sidecar.DaemonModeControl}},
		{Params: params, Sidecar: &sidecar.Sidecar{}, Hello: &sidecar.DaemonHello{Mode: sidecar.DaemonModeControl, PeerPid: 42}},
		{Params: params, Confirmed: true, Sidecar: &sidecar.Sidecar{}, Hello: &sidecar.DaemonHello{Mode: sidecar.DaemonModeControl, PeerPid: 42}},
	} {
		if result, err := search.Handler(t.Context(), call); result != nil || !errors.Is(err, sidecar.ErrHarnessPersonOnly) {
			t.Fatalf("an unauthorized search: %+v, %v", result, err)
		}
	}
	if target.ancestryChecks != 1 {
		t.Fatalf("ancestry was checked %d times", target.ancestryChecks)
	}
	target.underHarness = false
	call := &sidecar.DaemonCall{Params: params, Confirmed: true, Sidecar: &sidecar.Sidecar{}, NetworkId: sidecar.NewId(),
		Hello: &sidecar.DaemonHello{Mode: sidecar.DaemonModeControl, PeerPid: 42}}
	if result, err := search.Handler(t.Context(), call); result != nil || err == nil || errors.Is(err, sidecar.ErrHarnessPersonOnly) {
		t.Fatalf("a resolved Sidecar without this network cannot serve the authorized search: %+v, %v", result, err)
	}
	call.Params = json.RawMessage(`{"query":"owned text","log":"another-vault"}`)
	if result, err := search.Handler(t.Context(), call); result != nil || err == nil || strings.Contains(err.Error(), "owned text") {
		t.Fatalf("a query carrying a vault override: %+v, %v", result, err)
	}
	if result, err := list.Handler(t.Context(), &sidecar.DaemonCall{Params: params}); result != nil || err == nil {
		t.Fatalf("the legacy route accepted a query: %+v, %v", result, err)
	}
}

// A confirmed native app call reaches the selected member's Sidecar and searches a held run.
func TestUrHarnessRunsSearchReadsSelectedMemberVault(t *testing.T) {
	world, running, _, record, vault, _ := hostedRecordNote(t, false)
	run := &sidecar.SessionRun{RunId: sidecar.NewId()}
	runs, err := running.Runs()
	if err != nil {
		t.Fatal(err)
	}
	if err := runs.Create(world.ctx, &sidecar.RunFile{RunId: run.RunId, Harness: sidecar.HarnessRunHarnessName}); err != nil {
		t.Fatal(err)
	}
	journal, err := running.SessionJournal()
	if err != nil {
		t.Fatal(err)
	}
	const text = "searchable member prompt"
	now := world.net.Clock().Now()
	item := sidecar.NewHarnessPiMessageEntry(sidecar.NewHarnessPiEntryId(), "", now, sidecar.NewHarnessPiUserMessage(text, nil, now.UnixMilli()))
	encoded, err := item.Json()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := journal.Journal(world.ctx, run, &sidecar.SessionNode{Key: item.Id(), Type: sidecar.SessionNodeMessage, Item: encoded}); err != nil {
		t.Fatal(err)
	}
	if err := record.Flush(world.ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := record.SessionReader().Open(world.ctx, vault, run.RunId); err != nil {
		t.Fatal(err)
	}

	network := running.Identity().NetworkId
	started := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := daemon.AddSidecar(network, running); err != nil {
			t.Fatal(err)
		}
		if err := registerUrDaemonMethods(daemon, "test", &urDaemonNetwork{daemon: daemon}, osKeyStoreKeyFile,
			func() []sidecar.SidecarHostCredentialStore { return nil }); err != nil {
			t.Fatal(err)
		}
	})
	cli, _, _ := newTestUrCli(started.socketPath)
	client, err := sidecar.DialDaemon(world.ctx, started.socketPath, cli.hello(sidecar.DaemonModeControl))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	searchCtx, cancel := context.WithTimeout(world.ctx, urTestTimeout)
	defer cancel()
	params := &sidecar.HarnessRunsSearchParams{Network: network.String(), SessionSearchFilter: sidecar.SessionSearchFilter{Query: text}}
	for attempt := 1; ; attempt++ {
		var result sidecar.SessionSearchResult
		if err := client.Call(searchCtx, sidecar.HarnessDaemonMethodRunsSearch, params, true, &result); err != nil {
			t.Fatalf("confirmed search for run %s in vault %s on attempt %d: %v", run.RunId, vault, attempt, err)
		}
		incomplete := result.Incomplete
		if incomplete == nil && len(result.Runs) == 1 && result.Runs[0] != nil && result.Runs[0].RunId == run.RunId {
			break
		}
		if incomplete == nil || !incomplete.HistoryUnavailable || incomplete.StoppedEarly ||
			len(incomplete.NotSearched) != 0 || len(incomplete.PartiallySearched) != 0 || len(result.Runs) != 0 || len(result.Tree) != 0 {
			reply, _ := json.Marshal(&result)
			t.Fatalf("confirmed search for run %s in vault %s returned %s", run.RunId, vault, reply)
		}
		// Retry only after the daemon answers. The same deadline bounds every attempt.
		if err := searchCtx.Err(); err != nil {
			t.Fatalf("history unavailable for run %s in vault %s after %d attempts: %v", run.RunId, vault, attempt, err)
		}
	}

	params.Network = sidecar.NewId().String()
	err = client.Call(world.ctx, sidecar.HarnessDaemonMethodRunsSearch, params, true, nil)
	var refusal *sidecar.DaemonRpcError
	if !errors.As(err, &refusal) || refusal.Code != sidecar.DaemonRpcFailedPrecondition || strings.Contains(err.Error(), text) {
		t.Fatalf("another selected network returned %v", err)
	}
}

// A prune or its plan that waits for the network's log gets no record once its caller has left, so it goes no further.
func TestUrHarnessRunsRecordAnswersNoCallerThatLeft(t *testing.T) {
	world := newTestUrFollowWorldWithSettings(t, 1, func() *sidecar.SidecarSettings {
		return testUrHostedDaemonSettings(sidecar.DefaultSidecarSettings())
	})
	api, err := world.net.Api()
	if err != nil {
		t.Fatal(err)
	}
	// the log is not read while the test runs
	held := make(chan struct{})
	defer close(held)
	api.SetRouteGate(func(method string, path string) bool {
		if strings.HasPrefix(path, "/network/config/") {
			select {
			case <-held:
			case <-world.ctx.Done():
			}
		}
		return true
	})
	running := world.host(world.networks[0], nil)
	ctx, leave := context.WithCancel(t.Context())
	leave()
	if record, err := urHarnessRunsRecord(ctx, running); record != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("a caller that left has the record %t: %v", record != nil, err)
	}
}
