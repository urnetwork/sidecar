//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Exercise the actual installed reader, pin index, monitor, mirror
// predicate and retention hook. The exposed reader stays resident.
func TestRecordRetentionEnrolledReads(t *testing.T) {
	world := newTestRecordBodyWorld()
	logId := world.auth.logId
	host, reader, pins := testPinSession(t, logId)
	t.Cleanup(host.Close)
	record, err := host.Record()
	if err != nil {
		t.Fatal(err)
	}
	world.writerId, world.auth.writerId = reader.sidecarId, reader.sidecarId
	auth := &testPayloadArchiveAuth{testRecordVaultAuth: world.auth}
	streams := &testPayloadUpdates{world: world, version: 1}
	record.Bind(streams, func() RecordAuthView { return auth })
	record.writer.clock = testPayloadArchiveClock{}
	env := testRecordSealEnv(t, world.writerId, world.key, nil)
	body, err := proto.Marshal(&protocol.RetentionPolicy{
		LogId: logId.Bytes(), Class: uint32(RecordClassCoordination), KeepDays: 7, Archive: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	signed, err := env.Sign(RecordEntryPurpose, bridge.SignedType_SIGNED_RETENTION_POLICY, body, nil)
	if err != nil {
		t.Fatal(err)
	}
	policy := &RecordSealArgs{
		LogId: logId, Kind: RecordKindRetention, Source: RecordSourceApprover,
		TimeMillis: 1762387200000, PolicyVersion: 7, Body: signed,
	}
	for i, args := range []*RecordSealArgs{testRecordNoteArgs(logId, "resident"), policy} {
		entry, err := RecordSeal(env, args)
		if err != nil {
			t.Fatal(err)
		}
		streams.entries[i] = entry
		streams.slots[i] = RecordSlot{SlotId: NewEvsSlotId(), Rows: []*RecordSlotRow{entry.SlotRow(0)}}
	}
	var calls []string
	record.SetFetchEveryBody(func(id Id) bool {
		calls = append(calls, "mirror")
		return id == logId
	})
	retention := record.Retention()
	reader.addSyncHook(func(context.Context, Id) { calls = append(calls, "after") })
	for _, version := range []uint64{1, 2} {
		streams.version = version
		if err := reader.Sync(t.Context(), logId); err != nil {
			t.Fatal(err)
		}
	}
	log := reader.readLog(logId)
	if reader.pinSession != pins || log.pinIndex == nil || log.payloadReserved || log.readPolicies != nil ||
		!slices.Equal(calls, []string{"mirror", "after", "mirror", "after"}) {
		t.Fatalf("unexpected reader selection or observer order %v", calls)
	}
	before := reader.Entries(logId)
	if len(before) != 2 || len(before[1].Body) == 0 || len(before[1].SignedBytes) == 0 {
		t.Fatal("missing legacy payload")
	}
	policies, err := retention.ReadPolicies(t.Context(), logId)
	if err != nil || !reflect.DeepEqual(policies, retention.Policies(logId)) {
		t.Fatalf("fallible and legacy policies differ: %v", err)
	}
	change := &RecordRetentionSetArgs{LogId: logId, Class: RecordClassCoordination, KeepDays: 7}
	start := auth.decisions
	current, shortens, err := retention.Plan(t.Context(), change)
	if err != nil || current == nil || !current.Archive || current.KeepDays != 7 || !shortens || auth.decisions != start+1 {
		t.Fatalf("plan did not use exactly one current policy: %+v, %t, %v", current, shortens, err)
	}
	if !reflect.DeepEqual(before, reader.Entries(logId)) || !slices.Equal(streams.after, []uint64{0, 1}) {
		t.Fatal("policy read changed payloads or reread a stream")
	}
	// Abort between successful Sync and the fresh shortening read, on
	// both confirmation paths. The signer must never see the request.
	record.writer.sign = func(string, bridge.SignedType, []byte, *Id) (*bridge.Signed, error) {
		t.Fatal("signed on an unreadable policy")
		return nil, nil
	}
	var stop context.CancelFunc
	reader.addSyncHook(func(context.Context, Id) {
		if stop != nil {
			stop()
		}
	})
	for _, confirmed := range []bool{false, true} {
		change.Confirmed = confirmed
		ctx, cancel := context.WithCancel(t.Context())
		stop = cancel
		ref, err := retention.Set(ctx, change)
		cancel()
		stop = nil
		if ref != nil || !errors.Is(err, context.Canceled) {
			t.Fatalf("confirmed %t: %v, %v", confirmed, ref, err)
		}
		if rows, err := retention.ReadPolicies(ctx, logId); rows != nil || !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled show returned rows: %v", err)
		}
	}
	// The installed factory runs after Sync and before the policy read.
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	retention.SetHold(func(context.Context) (func(*RecordReadEntry) bool, error) {
		cancel()
		return func(*RecordReadEntry) bool {
			t.Fatal("hold ran with unreadable policies")
			return false
		}, nil
	})
	pass, err := retention.Expire(ctx, &RecordRetentionExpireArgs{LogId: logId})
	if pass != nil || !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "expiry policies") {
		t.Fatalf("expiry proceeded past its failed input: %+v, %v", pass, err)
	}
	if !reflect.DeepEqual(before, reader.Entries(logId)) {
		t.Fatal("canceled reads changed the legacy result")
	}
}

// A failed refresh can have advanced the internal metadata of earlier
// rows even when no rows were added. A new policy decision waits for a
// successful retry. The older walk still serves its published entries.
func TestRecordRetentionPendingPolicies(t *testing.T) {
	g, streams, auth := testPayloadArchiveOwner(t, recordPayloadArchiveLimits{rows: 2, bytes: 2 * 4096})
	read := g.archive.observer.readGoverning
	if _, err := read(t.Context(), g.logId); !errors.Is(err, errRecordPayloadBusy) {
		t.Fatalf("read an unpublished generation: %v", err)
	}
	if err := g.sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	body := g.rows[3].committed
	broken := &testInlineStore{SidecarStore: body.store, fault: errors.New("policy scratch interrupted")}
	body.store = broken
	if err := g.sync(t.Context()); !errors.Is(err, broken.fault) || !g.published || !g.complete || g.visible != len(g.rows) {
		t.Fatalf("expected a failed unchanged refresh: %v", err)
	}
	broken.fault = nil
	if rows, err := read(t.Context(), g.logId); rows != nil || !errors.Is(err, errRecordPayloadBusy) || auth.decisions != 1 {
		t.Fatalf("used metadata of a failed refresh: %v", err)
	}
	testPayloadArchiveStates(t, g, RecordEntryLive, RecordEntryArchived, RecordEntryWithheld, RecordEntryLive)
	if err := g.sync(t.Context()); err != nil || !slices.Equal(streams.after, []uint64{0}) {
		t.Fatalf("retry reread a stream: %v", err)
	}
	policies, err := read(t.Context(), g.logId)
	if err != nil || !policies[RecordClassCoordination].Archive || auth.decisions != 3 {
		t.Fatalf("missing published policy: %v", err)
	}
}

// Match the archive slot's exact source rules, including a late error on
// the second policy. No decision, backend message or partial result escapes.
func TestRecordRetentionPolicyLease(t *testing.T) {
	g, streams, auth := testPayloadArchiveOwner(t, recordPayloadArchiveLimits{rows: 2, bytes: 2 * 4096})
	if err := g.sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	streams.version = 2
	if err := g.sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	observer := g.archive.observer
	start := auth.decisions
	fault := errors.New("private backend detail")
	last := g.rows[4].committed
	store := &testInlineStore{SidecarStore: last.store, fault: fault}
	last.store = store
	if result, err := observer.readGoverning(t.Context(), g.logId); result != nil || !errors.Is(err, fault) ||
		strings.Contains(err.Error(), fault.Error()) || auth.decisions != start || g.refs != 1 {
		t.Fatalf("partial decision or lease after scratch fault: %v", err)
	}
	store.fault = nil
	source := g.rows[4].inner
	g.rows[4].inner = &testPayloadArchiveBody{BlobSource: source, after: func(n int) (int, error) {
		if err := g.sync(t.Context()); err != errRecordPayloadBusy {
			t.Fatalf("refresh entered a policy read: %v", err)
		}
		if !g.reader.stateLock.TryLock() {
			t.Fatal("read under reader lock")
		}
		g.reader.stateLock.Unlock()
		return n, fault
	}}
	if result, err := observer.readGoverning(t.Context(), g.logId); result != nil || !errors.Is(err, fault) || auth.decisions != start {
		t.Fatalf("lost a full-count error: %v", err)
	}
	g.rows[4].inner = source
	auth.onPolicy = func() {
		if g.refs != 1 || g.refreshing {
			t.Fatal("policy decision held a storage lease")
		}
	}
	policies, err := observer.readGoverning(t.Context(), g.logId)
	if err != nil || policies[RecordClassCoordination].Archive || auth.decisions != start+2 {
		t.Fatalf("missing superseding policy: %v", err)
	}
	// An already selected reader must refuse a fresh read after close.
	if err := g.close(); err != nil {
		t.Fatal(err)
	}
	if result, err := observer.readGoverning(t.Context(), g.logId); result != nil || !errors.Is(err, ErrBlobClosed) {
		t.Fatalf("a retired reader supplied defaults: %v", err)
	}
}

// The first candidate may arrive after the open call's context ends.
// Failure then invalidates membership, even at the same reader revision.
func TestRecordRetentionMemberReadFailure(t *testing.T) {
	world := newTestMemberView(t)
	kind := protocol.RepoKind_REPO_KIND_VAULT
	repo := &SearchScopeRepo{RepoId: world.repo, Kind: kind}
	row := &indexRow{refId: world.ref.Bytes(), locator: world.path}
	row.fields[indexFieldFirstRegistered] = RecordKindNote.String()
	ctx, cancel := context.WithCancel(t.Context())
	rows, valid := world.source.recordIndexRows(ctx, repo)
	cancel()
	if !rows(row) || !valid() {
		t.Fatal("lazy read was tied to the expired open request")
	}
	// An unprovisioned reservation must fail closed on every consumer.
	world = newTestMemberView(t)
	world.log.payloadReserved = true
	repo.RepoId = world.repo
	row = &indexRow{refId: bytes.Clone(world.ref.Bytes()), locator: world.path}
	row.fields[indexFieldFirstRegistered] = RecordKindNote.String()
	rows, valid = world.source.recordIndexRows(t.Context(), repo)
	if !valid() || rows(row) || valid() {
		t.Fatal("unreadable policy left the index valid")
	}
	if remote, check := world.source.remoteRecordRows(t.Context(), world.repo, kind); remote != nil || check != nil {
		t.Fatal("remote rows assumed unlimited age")
	}
	if _, check := world.source.directoryAge(t.Context(), world.repo); check != nil {
		t.Fatal("directory assumed unlimited age")
	}
	if view, err := world.source.recordScan(t.Context(), world.repo, world.ref, kind, world.key); view != nil || !errors.Is(err, errRecordPayloadMode) {
		t.Fatalf("opened a scan on unavailable policies: %v", err)
	}
	retention := world.source.record.Retention()
	if result, err := retention.ReadPolicies(t.Context(), world.repo); result != nil || !errors.Is(err, errRecordPayloadMode) {
		t.Fatalf("show supplied defaults: %v", err)
	}
	if policy, shortens, err := retention.Plan(t.Context(), &RecordRetentionSetArgs{LogId: world.repo, Class: RecordClassCoordination}); policy != nil ||
		shortens || !errors.Is(err, errRecordPayloadMode) {
		t.Fatalf("plan supplied a decision: %v", err)
	}
}
