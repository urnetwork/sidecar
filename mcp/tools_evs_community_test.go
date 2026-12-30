//go:build !js && !ios && !android && !sdk_mobile_bind

// The evs tools on Community (§16.5's store and offline rows; owner decision 816; D-MCP-36, D-MCP-37; §22.5's §16
// row, since no FS row names these answers), on tools_evs_test.go's fake repo with a holder that goes away: evs_repos'
// read-only store; a read the cache answers carrying offline, one it cannot answering EVS_HOLDER_OFFLINE at once; writes
// queued with a queue_id and the queue's count, a later write waiting behind one through base_queue_id, a version's
// base of a path with a change waiting a conflict; and a delivery conflict's evs_conflict reaching ur://evs's
// subscriptions of the path. The queue, the cache and delivery are the root's (evs_queue*.go, evs_read_offline.go), on
// the engine; the outward effect's refusal before its Reserve and its queued use are record_gate_spend_holder_test.go's.

package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// Sets the storage status the network reports, nil for none.
func (self *testEvsToolEnv) setStorage(state *sidecar.SidecarStorageState) {
	self.evs.stateLock.Lock()
	defer self.evs.stateLock.Unlock()
	self.evs.storage = state
}

// A network store whose holder, desktop, another device, is away since a minute ago: the fake repo's holder and the
// network's storage status alike. Answers the refusal the repo answers and the offline note a refusal or a cached
// read names.
func (self *testEvsToolEnv) holderAway(repoId sidecar.Id) (*sidecar.EvsHolderOfflineError, *McpHolderOffline) {
	self.t.Helper()
	holderId := sidecar.NewId()
	since := time.UnixMilli(self.clock.Now().Add(-time.Minute).UnixMilli())
	self.setStorage(&sidecar.SidecarStorageState{Mode: string(sidecar.StorageModeNetwork), Holder: "desktop", HolderId: &holderId})
	away := &sidecar.EvsHolderOfflineError{HolderId: holderId, Holder: "desktop", Since: since, Err: sidecar.ErrStorageHolderOffline}
	repo := self.evs.repos[repoId]
	repo.stateLock.Lock()
	repo.away = away
	repo.stateLock.Unlock()
	return away, &McpHolderOffline{Holder: "desktop", HolderId: holderId.String(), SinceMillis: since.UnixMilli()}
}

// The error a response answers holds UNAVAILABLE, retryable, EVS_HOLDER_OFFLINE, its data naming want, and none of
// the call's path.
func testWantHolderOffline(t *testing.T, response *testMcpResponse, want *McpHolderOffline, path string) {
	t.Helper()
	wantMcpError(t, response, McpCodeUnavailable, sidecar.EvsHolderOfflineCode)
	if _, retryable := mcpErrorCode(t, responseError(response)); !retryable {
		t.Error("EVS_HOLDER_OFFLINE is not retryable")
	}
	data := struct {
		Retryable bool              `json:"retryable"`
		Offline   *McpHolderOffline `json:"offline"`
	}{}
	if err := json.Unmarshal(response.Error.Data, &data); err != nil {
		t.Fatal(err)
	}
	if data.Offline == nil || *data.Offline != *want || !data.Retryable {
		t.Errorf("the refusal's data %s, want %+v", response.Error.Data, want)
	}
	if path != "" && (strings.Contains(response.Error.Message, path) || strings.Contains(string(response.Error.Data), path)) {
		t.Errorf("the refusal names the path: %s %s", response.Error.Message, response.Error.Data)
	}
}

// A repo that a move has not brought to the hosted store yet is said to be moving, not to be with a device that is
// offline, by an evs tool and by any other call: the person would wait for a device that is there, or start it again.
func TestMcpHolderOfflineSaysThatARepoIsStillMoving(t *testing.T) {
	holderId := sidecar.NewId()
	for _, moving := range []bool{false, true} {
		err := fmt.Errorf("reading: %w", &sidecar.EvsHolderOfflineError{HolderId: holderId, Holder: "nas", Moving: moving})
		for _, told := range []error{mcpEvsError(err), mcpWireError(err)} {
			var refusal *McpError
			message := told.Error()
			if errors.As(told, &refusal) && (refusal.Code != McpCodeUnavailable || !refusal.Retryable || refusal.Offline == nil) {
				t.Errorf("moving %t: %+v", moving, refusal)
			}
			if !strings.Contains(message, sidecar.EvsHolderOfflineCode) || strings.Contains(message, "still moving") != moving || strings.Contains(message, "is offline") == moving {
				t.Errorf("moving %t is told as %q", moving, message)
			}
		}
	}
}

// Whether two JSON values decode alike.
func testJsonEqual(t *testing.T, got []byte, want string) bool {
	t.Helper()
	var gotValue, wantValue any
	if err := json.Unmarshal(got, &gotValue); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(want), &wantValue); err != nil {
		t.Fatal(err)
	}
	return reflect.DeepEqual(gotValue, wantValue)
}

// evs_repos names where the network's store lives, read-only, from the Sidecar's storage status (D-MCP-37): a network
// store whose holder is away, with changes waiting, full and in a grace; an island this device holds, which answers;
// a hosted store, which names no holder; an indexer enclave's provider; and a network that reports no status names no
// store. The repos list beside it is as before.
func TestMcpEvsReposReportsTheStore(t *testing.T) {
	env := newTestEvsToolEnv(t)
	conn := env.conn("2025-11-25")
	storeOf := func() json.RawMessage {
		t.Helper()
		envelope := testEnvelopeOf(t, env.callTool(conn, "2025-11-25", "evs_repos", map[string]any{}))
		data := struct {
			Repos []json.RawMessage `json:"repos"`
			Store json.RawMessage   `json:"store"`
		}{}
		if err := json.Unmarshal(envelope.Data, &data); err != nil {
			t.Fatal(err)
		}
		if len(data.Repos) != 4 || envelope.Trust != McpTrustOwn {
			t.Errorf("the repos beside the store: %d, trust %s", len(data.Repos), envelope.Trust)
		}
		return data.Store
	}
	setStorage := env.setStorage
	if store := storeOf(); store != nil {
		t.Errorf("a network that reports no status names a store: %s", store)
	}

	holderId := sidecar.NewId()
	graceEnd := env.clock.Now().Add(30 * 24 * time.Hour)
	setStorage(&sidecar.SidecarStorageState{
		Mode: string(sidecar.StorageModeNetwork), Holder: "desktop", HolderId: &holderId, Queued: 2, Full: true,
		GraceKind: "chosen", GraceEnd: graceEnd, StoreBytes: 1 << 30, CapBytes: 2 << 30, CacheBytes: 1 << 20,
	})
	want := `{"mode": "network", "holder": "desktop", "holder_id": "` + holderId.String() + `", "reachable": false, "queued": 2,
		"full": true, "grace": {"kind": "chosen", "end_millis": ` + jsonNumber(graceEnd.UnixMilli()) + `}}`
	if store := storeOf(); !testJsonEqual(t, store, want) {
		t.Errorf("a network store whose holder is away: %s", store)
	}

	thisId := env.tools.identity.SidecarId
	setStorage(&sidecar.SidecarStorageState{Mode: string(sidecar.StorageModeIsland), Holder: "laptop", HolderId: &thisId, HolderThis: true})
	want = `{"mode": "island", "holder": "laptop", "holder_id": "` + thisId.String() + `", "holder_this": true, "reachable": true,
		"queued": 0, "full": false}`
	if store := storeOf(); !testJsonEqual(t, store, want) {
		t.Errorf("an island this device holds: %s", store)
	}

	setStorage(&sidecar.SidecarStorageState{Mode: string(sidecar.StorageModeHosted), GraceKind: "lapse", GraceReason: sidecar.StorageGraceReasonPaymentFailed, GraceEnd: graceEnd})
	want = `{"mode": "hosted", "reachable": true, "queued": 0, "full": false, "grace": {"kind": "lapse", "end_millis": ` +
		jsonNumber(graceEnd.UnixMilli()) + `}}`
	if store := storeOf(); !testJsonEqual(t, store, want) {
		t.Errorf("a hosted store in a lapse's grace, whose reason no agent reads: %s", store)
	}

	enclaveId := sidecar.NewId()
	setStorage(&sidecar.SidecarStorageState{
		Mode: string(sidecar.StorageModeNetwork), Holder: "indexer", HolderId: &enclaveId, HolderEnclave: true,
		HolderProvider: "a provider", HolderReachable: true, Queued: 1, QueueWaits: sidecar.EvsQueueWaitsFull, Conflicts: 3,
	})
	want = `{"mode": "network", "holder": "indexer", "holder_id": "` + enclaveId.String() + `", "holder_provider": "a provider",
		"reachable": true, "queued": 1, "waiting_for": "storage_full", "unsaved": 3, "full": false}`
	if store := storeOf(); !testJsonEqual(t, store, want) {
		t.Errorf("an indexer enclave's store: %s", store)
	}
}

// A number as JSON writes it.
func jsonNumber(value int64) string {
	encoded, _ := json.Marshal(value)
	return string(encoded)
}

// While a Community store's holder is away evs_read answers from this device's cache, never waiting (NoWait): the
// envelope carries offline naming the holder and since when, the data the version the cache verified, and nothing is
// metered, since no byte crossed to the holder; ur://evs reads the same. Online, the same read carries no offline and
// meters its bytes, and on a store this device holds itself nothing is metered either.
func TestMcpEvsReadOfflineFromTheCache(t *testing.T) {
	env := newTestEvsToolEnv(t)
	conn := env.conn("2025-11-25")
	env.putWith(env.general, "notes.md", "cached words", sidecar.NewId(), testEvsCleanProvenance())
	arguments := map[string]any{"repo": env.general.String(), "path": "notes.md"}
	reachableId := sidecar.NewId()
	env.setStorage(&sidecar.SidecarStorageState{Mode: string(sidecar.StorageModeNetwork), Holder: "desktop", HolderId: &reachableId, HolderReachable: true})
	online := &mcpEvsReadOut{}
	envelope := testViewData(t, env.callTool(conn, "2025-11-25", "evs_read", arguments), online)
	if envelope.Offline != nil || envelope.MeteredBytes != int64(len("cached words")) || online.Content != "cached words" {
		t.Errorf("an online read: offline %+v, %d bytes metered, %+v", envelope.Offline, envelope.MeteredBytes, online)
	}

	away, want := env.holderAway(env.general)
	repo := env.evs.repos[env.general]
	repo.stateLock.Lock()
	repo.cached = map[string]*sidecar.EvsOfflineRead{"notes.md": {
		HolderId: away.HolderId, Holder: away.Holder, Since: away.Since, CachedAt: env.clock.Now().Add(-time.Hour),
	}}
	repo.stateLock.Unlock()
	cached := &mcpEvsReadOut{}
	envelope = testViewData(t, env.callTool(conn, "2025-11-25", "evs_read", arguments), cached)
	if envelope.Offline == nil || *envelope.Offline != *want {
		t.Errorf("a cached read's offline %+v, want %+v", envelope.Offline, want)
	}
	if cached.Content != "cached words" || cached.Version != 3 || cached.State != "kept" || envelope.MeteredBytes != 0 || envelope.Trust != McpTrustMember {
		t.Errorf("a cached read: %+v, %d bytes metered, trust %s", cached, envelope.MeteredBytes, envelope.Trust)
	}
	uri := McpEvsUri(env.general, "notes.md")
	resource := testResourceEnvelope(t, conn.call("resources/read", map[string]any{"uri": uri}), uri)
	if resource.Offline == nil || *resource.Offline != *want || resource.MeteredBytes != 0 {
		t.Errorf("ur://evs's cached read: offline %+v, %d bytes metered", resource.Offline, resource.MeteredBytes)
	}
	repo.stateLock.Lock()
	reads := repo.readArgs
	repo.stateLock.Unlock()
	for _, args := range reads {
		if !args.NoWait {
			t.Errorf("a read of %s may wait for the holder", args.Path)
		}
	}

	// the holder back, on the island this device holds: online, and nothing left the device to meter
	repo.stateLock.Lock()
	repo.away = nil
	repo.stateLock.Unlock()
	thisId := env.tools.identity.SidecarId
	env.setStorage(&sidecar.SidecarStorageState{Mode: string(sidecar.StorageModeIsland), Holder: "laptop", HolderId: &thisId, HolderThis: true})
	envelope = testViewData(t, env.callTool(conn, "2025-11-25", "evs_read", arguments), &mcpEvsReadOut{})
	if envelope.Offline != nil || envelope.MeteredBytes != 0 {
		t.Errorf("a read of this device's own island: offline %+v, %d bytes metered", envelope.Offline, envelope.MeteredBytes)
	}
}

// A repo that is still on its way to the hosted store is not said to be on a device that is offline: the agent is told to
// send the call again once the repo is there, and of an island's repo no holder is named.
func TestMcpEvsReadSaysThatARepoStillMoves(t *testing.T) {
	env := newTestEvsToolEnv(t)
	conn := env.conn("2025-11-25")
	away, want := env.holderAway(env.general)
	arguments := map[string]any{"repo": env.general.String(), "path": "to-come.md"}
	for _, named := range []bool{true, false} {
		moving := &sidecar.EvsHolderOfflineError{Since: away.Since, Moving: true}
		wantHolder := &McpHolderOffline{SinceMillis: want.SinceMillis}
		if named {
			moving.HolderId, moving.Holder, wantHolder = away.HolderId, away.Holder, want
		}
		repo := env.evs.repos[env.general]
		repo.stateLock.Lock()
		repo.away = moving
		repo.stateLock.Unlock()
		response := env.callTool(conn, "2025-11-25", "evs_read", arguments)
		testWantHolderOffline(t, response, wantHolder, "to-come.md")
		if words := response.Error.Message; !strings.Contains(words, "still moving") || strings.Contains(words, "is offline") {
			t.Errorf("with a holder named %t the refusal reads %q", named, words)
		}
	}
}

// A version the cache lacks answers UNAVAILABLE, retryable, EVS_HOLDER_OFFLINE at once, its data naming the holder and
// nothing of the path, and nothing of the version returns; a path the cache never saw answers the same, and evs_list
// and evs_history, which no cache answers, too. ur://evs refuses alike.
func TestMcpEvsReadUncachedAnswersHolderOfflineAtOnce(t *testing.T) {
	env := newTestEvsToolEnv(t)
	conn := env.conn("2025-11-25")
	env.putWith(env.general, "uncached.md", "the holder's words", sidecar.NewId(), testEvsCleanProvenance())
	_, want := env.holderAway(env.general)
	calls := []struct {
		tool      string
		arguments map[string]any
		path      string
	}{
		{tool: "evs_read", arguments: map[string]any{"repo": env.general.String(), "path": "uncached.md"}, path: "uncached.md"},
		{tool: "evs_read", arguments: map[string]any{"repo": env.general.String(), "path": "never/seen.md"}, path: "never/seen.md"},
		{tool: "evs_read", arguments: map[string]any{"repo": env.general.String(), "path": "uncached.md", "version": 2}, path: "uncached.md"},
		{tool: "evs_list", arguments: map[string]any{"repo": env.general.String()}},
		{tool: "evs_history", arguments: map[string]any{"repo": env.general.String(), "path": "uncached.md"}, path: "uncached.md"},
	}
	for _, call := range calls {
		response := env.callTool(conn, "2025-11-25", call.tool, call.arguments)
		testWantHolderOffline(t, response, want, call.path)
		if strings.Contains(string(response.Result), "the holder's words") {
			t.Errorf("%s returned the version", call.tool)
		}
	}
	uri := McpEvsUri(env.general, "uncached.md")
	response := conn.call("resources/read", map[string]any{"uri": uri})
	if response.Error == nil || response.Error.Code != McpCodeUnavailable || !strings.Contains(response.Error.Message, sidecar.EvsHolderOfflineCode) {
		t.Errorf("ur://evs's uncached read: %+v", response.Error)
	}
	repo := env.evs.repos[env.general]
	repo.stateLock.Lock()
	reads := repo.readArgs
	repo.stateLock.Unlock()
	if len(reads) != 4 {
		t.Errorf("%d reads", len(reads))
	}
	for _, args := range reads {
		if !args.NoWait {
			t.Errorf("a read of %s waited for the holder", args.Path)
		}
	}
	if env.taintedOnDisk(env.runId) {
		t.Error("a refused read tainted the run")
	}
}

// While the holder is away evs_write and evs_delete answer queued with the change's queue_id and the queue's count, no
// version, and nothing metered; the queued push carries the run's provenance and its base as an online one would;
// evs_read then shows the queued change as the path's newest, state queued with its queue_id and version 0, untrusted
// until its push is verified. A queued removal reads absent. An agent-config file's outward write answers
// EVS_HOLDER_OFFLINE where its spend was refused before the Reserve, queued where its effect's push went to the
// queue after it, and refuses base_queue_id, its action naming a version the store holds.
func TestMcpEvsWriteQueuesWithAQueueId(t *testing.T) {
	env := newTestEvsToolEnv(t)
	conn := env.conn("2025-11-25")
	away, want := env.holderAway(env.general)
	repo := env.evs.repos[env.general]
	written := &mcpEvsWriteOut{}
	envelope := testViewData(t, env.callTool(conn, "2025-11-25", "evs_write", map[string]any{
		"repo": env.general.String(), "path": "notes.md", "content": "offline words", "base_version": 0,
	}), written)
	repo.stateLock.Lock()
	queue := append([]*fakeEvsQueued{}, repo.queue...)
	repo.stateLock.Unlock()
	if len(queue) != 1 || written.Status != "queued" || written.QueueId != queue[0].queueId.String() || written.QueueCount != 1 ||
		written.Version != 0 || written.PushId != "" || envelope.MeteredBytes != 0 {
		t.Fatalf("a write while the holder is away: %+v, %d bytes metered", written, envelope.MeteredBytes)
	}
	agentId := env.sessionAgentId()
	args := queue[0].args
	if args.IfBaseVersion == nil || *args.IfBaseVersion != 0 || args.IfQueued != nil || args.Tainted || args.AgentId == nil ||
		*args.AgentId != agentId || string(queue[0].content) != "offline words" {
		t.Errorf("the queued push: %+v", args)
	}
	repo.stateLock.Lock()
	reached := len(repo.writes)
	repo.stateLock.Unlock()
	if reached != 0 {
		t.Error("a queued write reached the holder")
	}
	deleted := &mcpEvsWriteOut{}
	testViewData(t, env.callTool(conn, "2025-11-25", "evs_delete", map[string]any{"repo": env.general.String(), "path": "old.md", "base_version": 2}), deleted)
	if deleted.Status != "queued" || deleted.QueueId == "" || deleted.QueueId == written.QueueId || deleted.QueueCount != 2 {
		t.Errorf("a delete while the holder is away: %+v", deleted)
	}

	read := &mcpEvsReadOut{}
	envelope = testViewData(t, env.callTool(conn, "2025-11-25", "evs_read", map[string]any{"repo": env.general.String(), "path": "notes.md"}), read)
	if read.State != "queued" || read.QueueId != written.QueueId || read.Version != 0 || read.CommitVersion != 0 ||
		read.Content != McpUntrustedBegin+"\noffline words\n"+McpUntrustedEnd || envelope.Trust != McpTrustUntrusted ||
		envelope.MeteredBytes != 0 || envelope.Offline != nil {
		t.Errorf("the queued change read: %+v, trust %s, %d bytes metered", read, envelope.Trust, envelope.MeteredBytes)
	}
	wantMcpError(t, env.callTool(conn, "2025-11-25", "evs_read", map[string]any{"repo": env.general.String(), "path": "old.md"}),
		McpCodeFailedPrecondition, "nothing stands")

	// the outward path: refused before its Reserve while the holder is away
	env.evs.authorize = func(action *sidecar.SidecarAction) error {
		return away
	}
	outward := map[string]any{"repo": env.general.String(), "path": "docs/CLAUDE.md", "content": "rules", "base_version": 1}
	testWantHolderOffline(t, env.callTool(conn, "2025-11-25", "evs_write", outward), want, "CLAUDE.md")
	// the holder lost after the Reserve: the effect's push in the queue, the use uncertain until delivered
	queueId := sidecar.NewId()
	env.evs.authorize = func(action *sidecar.SidecarAction) error {
		action.Outcome = &sidecar.SidecarOutcome{
			State: sidecar.ApprovalOutcomeUncertain, Err: &sidecar.EvsEffectQueuedError{Queued: sidecar.EvsQueued{QueueId: queueId, Count: 3}},
		}
		return nil
	}
	queued := &mcpEvsWriteOut{}
	testViewData(t, env.callTool(conn, "2025-11-25", "evs_write", outward), queued)
	if queued.Status != "queued" || queued.QueueId != queueId.String() || queued.QueueCount != 3 {
		t.Errorf("an outward write whose push queued: %+v", queued)
	}
	// a standing grant's run, which sends nothing while the holder is away
	env.evs.authorize = func(action *sidecar.SidecarAction) error {
		action.Outcome = &sidecar.SidecarOutcome{
			State: sidecar.ApprovalOutcomeNotDone, Err: fmt.Errorf("%w: %w", sidecar.ErrSidecarEffectNotDone, away),
		}
		return nil
	}
	testWantHolderOffline(t, env.callTool(conn, "2025-11-25", "evs_write", outward), want, "CLAUDE.md")
	actions := len(env.evs.actions)
	outward["base_version"], outward["base_queue_id"] = 0, written.QueueId
	wantMcpError(t, env.callTool(conn, "2025-11-25", "evs_write", outward), McpCodeFailedPrecondition, "never on a queued change")
	if len(env.evs.actions) != actions {
		t.Error("an outward write on a queued change reached the gate")
	}
}

func TestMcpEvsCommunityQueuedReadPreservesLimitedUse(t *testing.T) {
	env, network := newTestMarkEnv(t)
	conn := env.conn("2025-11-25")
	env.holderAway(env.general)
	const path = "summary.md"
	const content = "a local summary"
	repo := env.evs.repos[env.general]
	queued, err := repo.Write(t.Context(), &sidecar.EvsWriteArgs{
		Path: path, Content: strings.NewReader(content), Size: int64(len(content)), LimitedUse: true,
	})
	if err != nil || queued == nil || queued.Queued == nil {
		t.Fatalf("queue the marked write: %+v, %v", queued, err)
	}
	args := map[string]any{"repo": env.general.String(), "path": path}
	wantMcpError(t, env.callTool(conn, "2025-11-25", "evs_read", args), McpCodeRefused, "service_model")
	if testMarkedOnDisk(t, env, env.runId) {
		t.Fatal("the refused read marked the run")
	}

	network.hold(env.claude.Process().Identity)
	read := &mcpEvsReadOut{}
	envelope := testViewData(t, env.callTool(conn, "2025-11-25", "evs_read", args), read)
	if envelope.Trust != McpTrustUntrusted || read.State != "queued" || read.QueueId != queued.Queued.QueueId.String() ||
		read.Content != McpUntrustedBegin+"\n"+content+"\n"+McpUntrustedEnd {
		t.Fatalf("the queued read: trust %s, %+v", envelope.Trust, read)
	}
	if !testMarkedOnDisk(t, env, env.runId) || !env.taintedOnDisk(env.runId) {
		t.Fatal("the queued read did not mark and taint the run on disk")
	}
}

// An id's text parsed, failing the test where it is none.
func mustParseId(t *testing.T, text string) sidecar.Id {
	t.Helper()
	id, err := sidecar.ParseId(text)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// A later write of a path names its queued change as base_queue_id, bare or as queued:<id>, base_version 0, and waits
// behind it, the queue keeping the writes in the order made; one naming a queued change that is not the path's newest,
// or naming a version while a change of the path waits, is the conflict FAILED_PRECONDITION answers, queuing nothing;
// and base_queue_id beside a base_version, or one that names no change, is refused as arguments.
func TestMcpEvsWriteBehindAQueuedBase(t *testing.T) {
	env := newTestEvsToolEnv(t)
	conn := env.conn("2025-11-25")
	env.holderAway(env.general)
	repo := env.evs.repos[env.general]
	write := func(arguments map[string]any) *mcpEvsWriteOut {
		t.Helper()
		arguments["repo"], arguments["path"] = env.general.String(), "notes.md"
		out := &mcpEvsWriteOut{}
		testViewData(t, env.callTool(conn, "2025-11-25", "evs_write", arguments), out)
		if out.Status != "queued" || out.QueueId == "" {
			t.Fatalf("a write behind a queued change: %+v", out)
		}
		return out
	}
	first := write(map[string]any{"content": "first", "base_version": 3})
	read := &mcpEvsReadOut{}
	testViewData(t, env.callTool(conn, "2025-11-25", "evs_read", map[string]any{"repo": env.general.String(), "path": "notes.md"}), read)
	if read.State != "queued" || read.QueueId != first.QueueId {
		t.Fatalf("the path reads %+v", read)
	}
	second := write(map[string]any{"content": "second", "base_version": 0, "base_queue_id": read.QueueId})
	// base_version stays required, 0 beside a queued base
	if response := env.callTool(conn, "2025-11-25", "evs_write", map[string]any{
		"repo": env.general.String(), "path": "notes.md", "content": "no base_version", "base_queue_id": second.QueueId,
	}); response.Error == nil || response.Error.Code != McpCodeInvalidArguments {
		t.Fatalf("a queued base without base_version: %+v", response.Error)
	}
	third := write(map[string]any{"content": "third", "base_version": 0, "base_queue_id": sidecar.EvsQueuedBase(mustParseId(t, second.QueueId))})
	if second.QueueCount != 2 || third.QueueCount != 3 {
		t.Errorf("the queue's counts %d and %d", second.QueueCount, third.QueueCount)
	}
	repo.stateLock.Lock()
	calls := append([]*sidecar.EvsWriteArgs{}, repo.writeCall...)
	repo.stateLock.Unlock()
	if len(calls) != 3 || calls[1].IfQueued == nil || calls[1].IfQueued.String() != first.QueueId || calls[1].IfBaseVersion != nil ||
		calls[2].IfQueued == nil || calls[2].IfQueued.String() != second.QueueId {
		t.Fatalf("the writes' bases: %+v", calls)
	}

	refusals := []struct {
		arguments map[string]any
		code      int64
		text      string
	}{
		// the path's newest queued change is third's now
		{arguments: map[string]any{"content": "stale", "base_version": 0, "base_queue_id": first.QueueId}, code: McpCodeFailedPrecondition, text: "moved past"},
		// D-MCP-36's any other base_version of a path with a change waiting
		{arguments: map[string]any{"content": "a version", "base_version": 3}, code: McpCodeFailedPrecondition, text: "moved past"},
		{arguments: map[string]any{"content": "both", "base_version": 3, "base_queue_id": third.QueueId}, code: McpCodeInvalidArguments, text: "base_queue_id"},
		{arguments: map[string]any{"content": "no id", "base_version": 0, "base_queue_id": "queued:nothing"}, code: McpCodeInvalidArguments, text: "base_queue_id"},
	}
	for _, refusal := range refusals {
		refusal.arguments["repo"], refusal.arguments["path"] = env.general.String(), "notes.md"
		wantMcpError(t, env.callTool(conn, "2025-11-25", "evs_write", refusal.arguments), refusal.code, refusal.text)
	}
	removed := &mcpEvsWriteOut{}
	testViewData(t, env.callTool(conn, "2025-11-25", "evs_delete", map[string]any{
		"repo": env.general.String(), "path": "notes.md", "base_version": 0, "base_queue_id": third.QueueId,
	}), removed)
	repo.stateLock.Lock()
	order := []string{}
	for _, queued := range repo.queue {
		order = append(order, queued.queueId.String())
	}
	repo.stateLock.Unlock()
	if want := []string{first.QueueId, second.QueueId, third.QueueId, removed.QueueId}; !reflect.DeepEqual(order, want) {
		t.Errorf("the queue holds %v, want %v", order, want)
	}
}

// A queued change that met a newer version at delivery ends in PATH_CONFLICT and raises evs_conflict naming the repo,
// the path and the queue_id: ur://evs's subscription of that path hears it as resources/updated, carrying the URI
// alone, while a subscription of another path or of the path's pinned version, and the same path's conflict in another
// repo, hear nothing of it; and once the change is gone the path reads the holder's version again, never rebased for
// the agent.
func TestMcpEvsQueuedConflictRaisesEvsConflict(t *testing.T) {
	env := newTestEvsToolEnv(t)
	member := sidecar.NewId()
	env.putWith(env.general, "notes.md", "the version read", member, testEvsCleanProvenance())
	env.putWith(env.general, "other.md", "another file", member, testEvsCleanProvenance())
	conn := env.conn("2025-11-25")
	uri, otherUri := McpEvsUri(env.general, "notes.md"), McpEvsUri(env.general, "other.md")
	// the version read, pinned: it reads as it did whatever the queue's change came to
	pinnedUri := uri + "?network=" + env.networkId.String() + "&version=3"
	for _, subscribed := range []string{uri, otherUri, pinnedUri} {
		if response := conn.call("resources/subscribe", map[string]any{"uri": subscribed}); response.Error != nil {
			t.Fatalf("subscribe %s: %s", subscribed, response.Error.Message)
		}
	}
	env.holderAway(env.general)
	written := &mcpEvsWriteOut{}
	testViewData(t, env.callTool(conn, "2025-11-25", "evs_write", map[string]any{
		"repo": env.general.String(), "path": "notes.md", "content": "my offline words", "base_version": 3,
	}), written)
	if written.Status != "queued" {
		t.Fatalf("the write: %+v", written)
	}
	queueId := mustParseId(t, written.QueueId)

	// the holder back: delivery met another member's newer version and ended the change in a conflict
	repo := env.evs.repos[env.general]
	repo.stateLock.Lock()
	repo.away, repo.queue = nil, nil
	repo.files["notes.md"] = &fakeEvsFile{content: []byte("their newer words"), signer: member, version: 4, provenance: testEvsCleanProvenance()}
	repo.stateLock.Unlock()
	otherRepo := sidecar.NewId()
	env.evs.emit(sidecar.SidecarEvent{Kind: sidecar.SidecarEventEvsConflict, RepoId: &otherRepo, Path: "other.md", RequestId: &queueId})
	env.evs.emit(sidecar.SidecarEvent{Kind: sidecar.SidecarEventEvsAlarm, RepoId: &env.general, Path: "other.md"})
	env.evs.emit(sidecar.SidecarEvent{Kind: sidecar.SidecarEventEvsConflict, RepoId: &env.general, Path: "notes.md", RequestId: &queueId})
	testAwaitResourceUpdated(t, conn, uri)
	// a round trip after the update: anything sent with it has arrived
	conn.call("ping", map[string]any{})
	if testResourceUpdatedSeen(conn, otherUri) {
		t.Error("another path's subscription heard the conflict")
	}
	if testResourceUpdatedSeen(conn, pinnedUri) {
		t.Error("a pinned version's subscription heard the conflict")
	}
	read := &mcpEvsReadOut{}
	envelope := testViewData(t, env.callTool(conn, "2025-11-25", "evs_read", map[string]any{"repo": env.general.String(), "path": "notes.md"}), read)
	if read.State != "kept" || read.Version != 4 || read.Content != "their newer words" || read.QueueId != "" || envelope.Trust != McpTrustMember {
		t.Errorf("the path after its conflict: %+v, trust %s", read, envelope.Trust)
	}
}

// Read the field as raw JSON. A null decoded into an int64 would look like zero.
func testEvsReadCount(t *testing.T, raw json.RawMessage, want string) *mcpWireEnvelope {
	t.Helper()
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	if got := string(fields["metered_bytes"]); got != want {
		t.Fatalf("metered_bytes %q, want %q in %s", got, want, raw)
	}
	var envelope mcpWireEnvelope
	if err := json.Unmarshal(raw, &envelope); err != nil {
		t.Fatal(err)
	}
	return &envelope
}

// One evs_read and a separate read of the same synthetic file, following the pin when truncated.
func testEvsReadResponses(t *testing.T, env *testEvsToolEnv, conn *testMcpConn, version, path, want string, truncated bool) *mcpWireEnvelope {
	t.Helper()
	response := env.callTool(conn, version, "evs_read", map[string]any{"repo": env.general.String(), "path": path})
	if response.Error != nil {
		t.Fatal(response.Error.Message)
	}
	testValidateWire(t, version, response.Result)
	var wire testWireResult
	if err := json.Unmarshal(response.Result, &wire); err != nil || len(wire.Content) != 1 {
		t.Fatalf("evs_read %s, %v", response.Result, err)
	}
	envelope := testEvsReadCount(t, wire.StructuredContent, want)
	if envelope.Truncated != truncated || (envelope.Data == nil) != truncated {
		t.Fatalf("unexpected truncation in %s", wire.StructuredContent)
	}
	uri := McpEvsUri(env.general, path)
	content := wire.Content[0]
	if truncated {
		if !strings.HasPrefix(envelope.Resource, uri+"?") {
			t.Fatal("missing pinned resource")
		}
		uri = envelope.Resource
		if version >= mcpResourceLinkVersion {
			if content.Type != "resource_link" || content.Uri != uri {
				t.Fatalf("link %+v", content)
			}
		} else if content.Type != "text" || !strings.HasSuffix(content.Text, string(wire.StructuredContent)) {
			t.Fatalf("truncated text %q", content.Text)
		}
	} else if content.Type != "text" || content.Text != string(wire.StructuredContent) {
		t.Fatalf("text and structured content differ in %s", response.Result)
	}

	params := map[string]any{"uri": uri}
	if version == "2026-07-28" {
		params["_meta"] = testMcpLatestMeta()
	}
	resource := conn.call("resources/read", params)
	if resource.Error != nil {
		t.Fatal(resource.Error.Message)
	}
	var result struct {
		Contents []struct {
			Text string `json:"text"`
		} `json:"contents"`
	}
	if err := json.Unmarshal(resource.Result, &result); err != nil || len(result.Contents) != 1 {
		t.Fatalf("resource %s, %v", resource.Result, err)
	}
	full := testEvsReadCount(t, json.RawMessage(result.Contents[0].Text), want)
	if full.Truncated || full.Data == nil || full.Trust != envelope.Trust || full.Source != envelope.Source ||
		!reflect.DeepEqual(full.Offline, envelope.Offline) || !truncated && result.Contents[0].Text != string(wire.StructuredContent) {
		t.Fatalf("resource and tool disagree for %s", path)
	}
	return full
}

// Each protocol version can serve either catalog. Both require the key and only a compatible evs_read admits null.
func TestMcpEvsCommunityMeterSchema(t *testing.T) {
	for _, profile := range []*mcpEvsReadResponses{nil, {}} {
		env := newTestEvsToolEnvWithResponses(t, profile)
		env.putWith(env.general, "notes", "abc", env.tools.identity.SidecarId, testEvsCleanProvenance())
		env.setStorage(&sidecar.SidecarStorageState{Mode: string(sidecar.StorageModeNetwork), HolderReachable: true})
		for _, version := range testMcpVersions {
			conn := env.conn(version)
			for _, name := range []string{"evs_read", "evs_repos", "evs_write"} {
				schema := testOutputSchema(t, conn, version, name)
				instance := map[string]any{"trust": "own", "source": "evs"}
				if schema.Validate(instance) == nil {
					t.Fatalf("%s %s accepted an absent count", version, name)
				}
				for _, value := range []any{nil, float64(0), float64(19), float64(-1), 0.5, "0"} {
					instance["metered_bytes"] = value
					want := value == float64(0) || value == float64(19) || value == nil && profile != nil && name == "evs_read"
					if err := schema.Validate(instance); (err == nil) != want {
						t.Fatalf("%s %s compatible %v, count %v, validation %v", version, name, profile != nil, value, err)
					}
				}
			}
			want := "3"
			if profile != nil {
				want = "null"
			}
			testEvsReadResponses(t, env, conn, version, "notes", want, false)
		}
	}
}

// A synthetic backend returning the chosen outcome alongside one fake read.
// The lookup is test input picked before the read, independent of its result.
func testEvsReadProfile(outcomes map[string]mcpEvsReadReport) *mcpEvsReadResponses {
	return &mcpEvsReadResponses{observe: func(ctx context.Context, repo McpEvsRepo, args *sidecar.EvsReadArgs, out io.Writer, queued bool) (*sidecar.EvsFileInfo, mcpEvsReadReport, error) {
		report := outcomes[args.Path]
		info, _, err := (*mcpEvsReadResponses)(nil).fetch(ctx, repo, args, out, queued)
		return info, report, err
	}}
}

// Synthetic sealed outcomes exercise the output contract. No stored content or status proves a relay count.
func TestMcpEvsCommunityMeterEvidence(t *testing.T) {
	cases := []struct {
		path   string
		report mcpEvsReadReport
		want   string
	}{
		{path: "absent", want: "null"},
		{path: "partial", report: mcpEvsReadReport{relayed: 5}, want: "null"},
		{path: "direct", report: mcpEvsReadReport{complete: true}, want: "0"},
		{path: "relay", report: mcpEvsReadReport{complete: true, relayed: 417}, want: "417"},
		{path: "largest", report: mcpEvsReadReport{complete: true, relayed: math.MaxInt64}, want: "9223372036854775807"},
		{path: "overflow", report: mcpEvsReadReport{complete: true, relayed: math.MaxInt64 + 1}, want: "null"},
		{path: "hosted", report: mcpEvsReadReport{complete: true, hostedOnly: true}, want: "3"},
		{path: "mixed", report: mcpEvsReadReport{complete: true, hostedOnly: true, relayed: 9}, want: "null"},
	}
	reports := map[string]mcpEvsReadReport{}
	env := newTestEvsToolEnvWithResponses(t, testEvsReadProfile(reports))
	for _, c := range cases {
		reports[c.path] = c.report
		env.putWith(env.general, c.path, "abc", env.tools.identity.SidecarId, testEvsCleanProvenance())
	}
	// The status at response time need not describe the actual attempt.
	env.setStorage(&sidecar.SidecarStorageState{Mode: string(sidecar.StorageModeIsland), HolderThis: true})
	conn := env.conn("2025-11-25")
	for _, c := range cases {
		testEvsReadResponses(t, env, conn, "2025-11-25", c.path, c.want, false)
	}
}

// An offline fallback can follow relay traffic, and a missing report stays unknown even on a cached read.
func TestMcpEvsCommunityMeterOffline(t *testing.T) {
	env := newTestEvsToolEnvWithResponses(t, testEvsReadProfile(map[string]mcpEvsReadReport{
		"retry": {complete: true, relayed: 351},
	}))
	away, want := env.holderAway(env.general)
	repo := env.evs.repos[env.general]
	repo.cached = map[string]*sidecar.EvsOfflineRead{}
	for _, path := range []string{"retry", "cached"} {
		env.putWith(env.general, path, "abc", sidecar.NewId(), testEvsCleanProvenance())
		repo.cached[path] = &sidecar.EvsOfflineRead{HolderId: away.HolderId, Holder: away.Holder, Since: away.Since}
	}
	conn := env.conn("2025-11-25")
	for path, count := range map[string]string{"retry": "351", "cached": "null"} {
		full := testEvsReadResponses(t, env, conn, "2025-11-25", path, count, false)
		if full.Trust != McpTrustMember || !reflect.DeepEqual(full.Offline, want) {
			t.Fatalf("offline tags %+v", full)
		}
	}
	refused := env.callTool(conn, "2025-11-25", "evs_read", map[string]any{"repo": env.general.String(), "path": "missing"})
	testWantHolderOffline(t, refused, want, "missing")
	if len(refused.Result) != 0 {
		t.Fatal("a refused read has an envelope")
	}
	repo.stateLock.Lock()
	defer repo.stateLock.Unlock()
	if len(repo.readArgs) != 5 {
		t.Fatalf("got %d reads, want 5", len(repo.readArgs))
	}
	for _, args := range repo.readArgs {
		if !args.NoWait {
			t.Fatal("read could wait for the holder")
		}
	}
}

func TestMcpEvsCommunityMeterTruncated(t *testing.T) {
	env := newTestEvsToolEnvWithResponses(t, &mcpEvsReadResponses{})
	env.server.settings.Mcp.ResultByteCount = 768
	env.put(env.general, "large", strings.Repeat("example", 300), sidecar.NewId())
	for _, version := range testMcpVersions {
		conn := env.conn(version)
		full := testEvsReadResponses(t, env, conn, version, "large", "null", true)
		if full.Trust != McpTrustUntrusted || !env.taintedOnDisk(env.runId) {
			t.Fatal("the read lost its trust or taint")
		}
	}
}
