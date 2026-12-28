//go:build darwin || linux

// What a desktop app asks ur daemon of its own member's runs, over the control socket and against a signed vault: the
// search for the member it is signed in as, and a prune of a run, listed first and then confirmed.

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Every call on the network a person named goes there and nowhere else: a daemon that hosts another one refuses it,
// where it used to answer from the only network it hosts, and expire that one's blobs.
func TestUrHarnessRunsKeepToTheNetworkNamed(t *testing.T) {
	member := newTestUrHarnessMember(t)
	ctx, cancel := context.WithTimeout(member.world.ctx, urTestTimeout)
	defer cancel()
	other := sidecar.NewId().String()
	for _, call := range []struct {
		method    string
		params    any
		confirmed bool
	}{
		{method: sidecar.HarnessDaemonMethodRuns, params: &sidecar.HarnessRunsParams{Network: other}},
		{method: sidecar.HarnessDaemonMethodRunsExpire, params: &sidecar.HarnessRunsExpireParams{Network: other}, confirmed: true},
		{method: sidecar.HarnessDaemonMethodRunsAutoExpire, params: &sidecar.HarnessRunsAutoExpireParams{Network: other, On: true}, confirmed: true},
		{method: sidecar.HarnessDaemonMethodRunsPrunePlan, params: &sidecar.HarnessRunsPruneParams{Network: other,
			SessionPruneSpec: sidecar.SessionPruneSpec{RunId: &member.runId}}},
		{method: sidecar.HarnessDaemonMethodContinuePlan, params: &sidecar.HarnessContinueParams{Network: other,
			SessionContinueSpec: sidecar.SessionContinueSpec{RunId: member.runId}}},
		{method: sidecar.HarnessDaemonMethodExport, params: &sidecar.HarnessExportParams{Network: other, Run: member.runId}, confirmed: true},
		{method: urMethodHarnessShow, params: &urHarnessShowParams{Network: other, Run: member.runId.String()}},
	} {
		reply := json.RawMessage{}
		err := member.cli.callDaemon(ctx, call.method, call.params, call.confirmed, &reply)
		var refusal *sidecar.DaemonRpcError
		// refused for the network it names: a call that found the hosted one's run may refuse it for something else
		if !errors.As(err, &refusal) || len(reply) != 0 ||
			!strings.Contains(refusal.Message, "no network of this client goes by that name") {
			t.Errorf("%s on a network this daemon does not host answered %s, %v", call.method, reply, err)
		}
	}
	sizes := &sidecar.SessionSizes{}
	named := &sidecar.HarnessRunsParams{Network: member.running.Identity().NetworkId.String()}
	if err := member.cli.callDaemon(ctx, sidecar.HarnessDaemonMethodRuns, named, false, sizes); err != nil ||
		!slices.ContainsFunc(sizes.Runs, func(run *sidecar.SessionRunSize) bool { return run.RunId == member.runId }) {
		t.Fatalf("the hosted network's runs, by its id: %+v, %v", sizes.Runs, err)
	}
}

// An agent whose harness runs under one hosted network names another: it expires nothing of that one's, and what it is
// shown of a run there taints the run it is in (record_run_beside.go).
func TestUrHarnessAsksEveryHostedNetworkForItsCallersHarness(t *testing.T) {
	member := newTestUrHarnessMember(t)
	ctx, cancel := context.WithTimeout(member.world.ctx, urTestTimeout)
	defer cancel()
	network := member.running.Identity().NetworkId.String()
	other, err := member.world.net.AddSidecarIn("agent", sidecar.NewId(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := member.daemon.AddSidecar(other.NetworkId(), other.Sidecar()); err != nil {
		t.Fatal(err)
	}
	autoExpire := &sidecar.HarnessRunsAutoExpireParams{Network: network}
	if err := member.cli.callDaemon(ctx, sidecar.HarnessDaemonMethodRunsAutoExpire, autoExpire, true, &struct{}{}); err != nil {
		t.Fatalf("the person's own switch: %v", err)
	}
	// the caller of each call is this process, which from here on is a harness of the other network
	process, err := sidecar.SystemProcessTable().Process(os.Getpid())
	if err != nil || !process.Identity.Known() {
		t.Fatalf("this process cannot be read: %v", err)
	}
	runs, err := other.Sidecar().Runs()
	if err != nil {
		t.Fatal(err)
	}
	agentRun := func() sidecar.Id {
		t.Helper()
		runId := sidecar.NewId()
		if err := runs.Create(ctx, &sidecar.RunFile{
			RunId: runId, Harness: "fixture", ProcessId: process.Identity.Pid, ProcessStartMillis: process.Identity.StartMillis,
		}); err != nil {
			t.Fatal(err)
		}
		return runId
	}
	runId := agentRun()
	refused := sidecar.ErrDaemonMethodPersonOnly.Error()
	if err := member.cli.callDaemon(ctx, sidecar.HarnessDaemonMethodRunsAutoExpire, autoExpire, true, &struct{}{}); err == nil || !strings.Contains(err.Error(), refused) {
		t.Errorf("an agent of another hosted network turned the switch: %v", err)
	}
	if err := member.cli.callDaemon(ctx, sidecar.HarnessDaemonMethodRunsExpire, &sidecar.HarnessRunsExpireParams{Network: network}, true,
		&sidecar.SessionExpired{}); err == nil || !strings.Contains(err.Error(), refused) {
		t.Errorf("an agent of another hosted network expired blobs: %v", err)
	}
	if runs.TaintRecorded(runId) {
		t.Fatal("the agent's run was tainted before anything was read")
	}
	show := &urHarnessShowParams{Network: network, Run: member.runId.String()}
	if err := member.cli.callDaemon(ctx, urMethodHarnessShow, show, false, &urHarnessShowReply{}); err != nil {
		t.Fatal(err)
	}
	if !runs.TaintRecorded(runId) {
		t.Error("an agent was shown another network's run, and its own run reads untainted")
	}
	// an export is the person's alone, and an agent's is refused before anything is read
	exported := &sidecar.HarnessExportReply{}
	if err := member.cli.callDaemon(ctx, sidecar.HarnessDaemonMethodExport, &sidecar.HarnessExportParams{Network: network, Run: member.runId}, true,
		exported); err == nil || !strings.Contains(err.Error(), refused) || !reflect.DeepEqual(exported, &sidecar.HarnessExportReply{}) {
		t.Errorf("an agent exported another network's run: %+v, %v", exported, err)
	}
}

// The search an app asks for the member it is signed in as reads that member's vault through the daemon, and nobody
// else's.
func TestUrHarnessRunsSearchMemberReadsTheEnrolledMembersVault(t *testing.T) {
	member := newTestUrHarnessMember(t)
	ctx, cancel := context.WithTimeout(member.world.ctx, urTestTimeout)
	defer cancel()
	params := &sidecar.HarnessRunsSearchMemberParams{Network: member.running.Identity().NetworkId.String(), Member: member.memberId,
		Query: testUrConsoleMemberQuery}
	for {
		result := &sidecar.SessionSearchResult{}
		if err := member.cli.callDaemon(ctx, sidecar.HarnessDaemonMethodRunsSearchMember, params, true, result); err != nil {
			t.Fatalf("the enrolled member's search: %v", err)
		}
		if result.Incomplete == nil && len(result.Runs) == 1 && result.Runs[0].RunId == member.runId {
			break
		}
		if result.Incomplete == nil || !result.Incomplete.HistoryUnavailable || len(result.Runs) != 0 {
			answer, _ := json.Marshal(result)
			t.Fatalf("the enrolled member's search answered %s", answer)
		}
		// the daemon was reading the vault, which it says instead of waiting: ask again until it is done
		if ctx.Err() != nil {
			t.Fatalf("the vault stayed unread: %v", ctx.Err())
		}
	}
	params.Member = sidecar.NewId()
	result := &sidecar.SessionSearchResult{}
	if err := member.cli.callDaemon(ctx, sidecar.HarnessDaemonMethodRunsSearchMember, params, true, result); err == nil || len(result.Runs) != 0 ||
		strings.Contains(err.Error(), testUrConsoleMemberQuery) {
		t.Fatalf("a member who is not enrolled here read %+v, %v", result, err)
	}
}

// An app's prune over the daemon: the plan lists the run's entries and erases none, the confirmed prune erases exactly
// those, and the run is gone from the vault. A prune that names the run is refused, since it could take more than the
// person was shown.
func TestUrHarnessRunsPruneErasesWhatItsPlanListed(t *testing.T) {
	member := newTestUrHarnessMember(t)
	ctx, cancel := context.WithTimeout(member.world.ctx, urTestTimeout)
	defer cancel()
	network := member.running.Identity().NetworkId.String()
	byRun := &sidecar.HarnessRunsPruneParams{Network: network, SessionPruneSpec: sidecar.SessionPruneSpec{RunId: &member.runId}}
	plan := &sidecar.SessionPrunePlan{}
	if err := member.cli.callDaemon(ctx, sidecar.HarnessDaemonMethodRunsPrunePlan, byRun, false, plan); err != nil {
		t.Fatal(err)
	}
	if plan.LogId != member.vaultId || len(plan.Items) == 0 || plan.Impact == nil ||
		slices.ContainsFunc(plan.Items, func(item *sidecar.SessionPruneItem) bool { return item.Erased }) {
		t.Fatalf("the plan of the run: %+v", plan)
	}
	if err := member.cli.callDaemon(ctx, sidecar.HarnessDaemonMethodRunsPrune, byRun, true, &sidecar.SessionPruned{}); err == nil ||
		!strings.Contains(err.Error(), sidecar.ErrHarnessPruneUnlisted.Error()) {
		t.Fatalf("a prune that names the run: %v", err)
	}
	listed := []sidecar.Id{}
	for _, item := range plan.Items {
		listed = append(listed, item.EntryId)
	}
	prune := &sidecar.HarnessRunsPruneParams{Network: network, SessionPruneSpec: sidecar.SessionPruneSpec{EntryIds: listed, LogId: &plan.LogId}}
	if err := member.cli.callDaemon(ctx, sidecar.HarnessDaemonMethodRunsPrune, prune, false, &sidecar.SessionPruned{}); err == nil {
		t.Fatal("an unconfirmed prune was taken")
	}
	if entry, ok := member.record.Reader().Entry(member.vaultId, listed[0]); !ok || entry.State.KeyGone() {
		t.Fatalf("a refused prune erased the run's entry: %+v", entry)
	}
	pruned := &sidecar.SessionPruned{}
	if err := member.cli.callDaemon(ctx, sidecar.HarnessDaemonMethodRunsPrune, prune, true, pruned); err != nil {
		t.Fatal(err)
	}
	if pruned.LogId != member.vaultId || len(pruned.Erased) != len(listed) || len(pruned.ErasureIds) == 0 || pruned.KeyCount == 0 ||
		slices.ContainsFunc(listed, func(entryId sidecar.Id) bool { return !slices.Contains(pruned.Erased, entryId) }) {
		t.Fatalf("the prune of %v erased %+v", listed, pruned)
	}
	if err := member.record.Reader().Sync(ctx, member.vaultId); err != nil {
		t.Fatal(err)
	}
	for _, entryId := range listed {
		if entry, ok := member.record.Reader().Entry(member.vaultId, entryId); ok && !entry.State.KeyGone() {
			t.Errorf("entry %s still opens after its prune", entryId)
		}
	}
}

// A harness reads no plan and prunes nothing, and neither does a hook.
func TestUrHarnessRunsPruneIsThePersonsAlone(t *testing.T) {
	target := &testUrHarnessRunsTarget{underHarness: true}
	byName := map[string]*sidecar.DaemonMethod{}
	for _, method := range urHarnessRunsMethods(target) {
		byName[method.Name] = method
	}
	plan, prune := byName[sidecar.HarnessDaemonMethodRunsPrunePlan], byName[sidecar.HarnessDaemonMethodRunsPrune]
	if plan == nil || !plan.Network || plan.Confirm || prune == nil || !prune.Network || !prune.Confirm {
		t.Fatalf("the prune's methods: %+v, %+v", plan, prune)
	}
	for _, name := range []string{plan.Name, prune.Name, sidecar.HarnessDaemonMethodRunsSearchMember} {
		if slices.Contains(nativeHostRelayedMethods, name) {
			t.Errorf("a browser's page reaches %s", name)
		}
	}
	entryId := sidecar.NewId()
	call := &sidecar.DaemonCall{Hello: &sidecar.DaemonHello{Mode: sidecar.DaemonModeControl, PeerPid: 42}, Confirmed: true,
		Sidecar: &sidecar.Sidecar{}, Params: json.RawMessage(`{"entries":["` + entryId.String() + `"]}`)}
	for _, method := range []*sidecar.DaemonMethod{plan, prune} {
		if reply, err := method.Handler(t.Context(), call); reply != nil || !errors.Is(err, sidecar.ErrHarnessPersonOnly) {
			t.Errorf("%s under a harness: %+v, %v", method.Name, reply, err)
		}
	}
	target.underHarness = false
	if _, err := prune.Handler(t.Context(), &sidecar.DaemonCall{Hello: call.Hello, Sidecar: call.Sidecar, Params: call.Params}); !errors.Is(err, sidecar.ErrHarnessPersonOnly) {
		t.Errorf("an unconfirmed prune: %v", err)
	}
	if len(target.planned) != 0 || len(target.pruned) != 0 {
		t.Fatalf("a refused call reached the record: %d plans, %d prunes", len(target.planned), len(target.pruned))
	}
	if _, err := plan.Handler(t.Context(), call); err != nil {
		t.Fatal(err)
	}
	if _, err := prune.Handler(t.Context(), call); err != nil {
		t.Fatal(err)
	}
	if len(target.planned) != 1 || len(target.pruned) != 1 || !slices.Equal(target.pruned[0].EntryIds, []sidecar.Id{entryId}) {
		t.Fatalf("the person's own calls: %+v, %+v", target.planned, target.pruned)
	}
}
