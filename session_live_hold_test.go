//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

func testLiveHoldRow(kind RecordKind, id byte) *RecordReadEntry {
	return &RecordReadEntry{Header: &StoredRecordHeader{Header: &protocol.RecordHeader{
		Kind: uint32(kind), RunId: bytes.Repeat([]byte{id}, 16),
	}}}
}

// The installed reader still owns both payloads, the pin session and the
// ordinary mirror and monitor order. Expire invokes the installed hold.
func TestSessionLiveHoldEnrolled(t *testing.T) {
	args, streams := testPayloadSource(t)
	disk := args.Store.(*sealedStore)
	auth := &testPayloadArchiveAuth{testRecordVaultAuth: streams.world.auth}
	host := &Sidecar{
		instance: disk.instance, networkId: disk.networkId, ctx: t.Context(), done: make(chan struct{}),
		settings: DefaultSidecarSettings(), log: NewNoopLogger(),
		identity: &SidecarIdentity{NetworkId: *disk.networkId, SidecarId: args.SidecarId},
	}
	t.Cleanup(host.closeRecordPinSession)
	t.Cleanup(host.Close)
	record, err := host.Record()
	if err != nil {
		t.Fatal(err)
	}
	tracker := host.storeTracker()
	tracker.inUse = StorageStoreRef{Mode: StorageModeIsland, HolderId: &args.SidecarId}
	tracker.initialized = true
	record.Bind(streams, func() RecordAuthView { return auth })
	reader := record.Reader()
	var mirrors, calls int
	record.SetFetchEveryBody(func(id Id) bool {
		mirrors++
		return id == auth.logId
	})
	storage, err := NewSessionStorage(&SessionStorageArgs{Record: record, Live: testSessionHoldStatus(func(agent, run Id) (AgentState, error) {
		calls++
		if agent != Id(bytes.Repeat([]byte{0x88}, 16)) || run != Id(bytes.Repeat([]byte{0x77}, 16)) || !reader.stateLock.TryLock() {
			t.Fatal("wrong status input or reader lock held")
		}
		reader.stateLock.Unlock()
		return "", errors.New("status unavailable")
	})})
	if err != nil {
		t.Fatal(err)
	}
	retention := record.Retention()
	retention.SetHold(storage.LiveHold)
	pass, err := retention.Expire(t.Context(), &RecordRetentionExpireArgs{LogId: auth.logId})
	if err != nil || pass == nil || len(pass.Erasures) != 0 || calls != 1 || mirrors != 1 {
		t.Fatalf("expiry and installed factory: %+v, %d, %d, %v", pass, calls, mirrors, err)
	}
	hold, err := storage.LiveHold(t.Context())
	if err != nil || !hold(testLiveHoldRow(RecordKindSessionEntry, 9)) || hold(testLiveHoldRow(RecordKindSessionBlob, 9)) ||
		calls != 2 || mirrors != 1 {
		t.Fatalf("resident continuation or extra sync: %v", err)
	}
	log := reader.readLog(auth.logId)
	rows := reader.Entries(auth.logId)
	if log.readLiveHold != nil || log.payloadReserved || log.pinIndex == nil || reader.pinSession != host.records.pinSession ||
		len(rows) != 2 || len(rows[1].Body) == 0 || len(rows[1].SignedBytes) == 0 {
		t.Fatal("hold changed the enrolled reader or resident aliases")
	}
}

// A consumer of this private owner's exact vault and binding. No hooks
// are installed here so the owner can exercise refresh and retry.
func testPrivateLiveHold(t *testing.T, g *recordPayloadGeneration) *SessionStorage {
	t.Helper()
	reader := g.reader
	writer := newRecordWriter(&SidecarRecordArgs{
		Store: reader.store, SidecarId: reader.sidecarId, Auth: reader.auth, Streams: reader.streams(), Settings: reader.settings,
	})
	storage, err := NewSessionStorage(&SessionStorageArgs{Record: &SidecarRecord{reader: reader, writer: writer}})
	if err != nil {
		t.Fatal(err)
	}
	return storage
}

func testLiveHoldRefused(t *testing.T, ctx context.Context, storage *SessionStorage, want error) {
	t.Helper()
	hold, err := storage.LiveHold(ctx)
	if hold != nil || !errors.Is(err, want) {
		t.Fatalf("hold returned %t, %v, want no hold and %v", hold != nil, err, want)
	}
}

// Fail closed before status calls after even a row-count-neutral failed
// publication. A retry reads only the still-published dependency IDs.
func TestSessionLiveHoldPending(t *testing.T) {
	g, streams, _ := testPayloadArchiveOwner(t, recordPayloadArchiveLimits{rows: 2, bytes: 2 * 4096})
	storage := testPrivateLiveHold(t, g)
	calls := 0
	var during func()
	storage.live = testSessionHoldStatus(func(_, _ Id) (AgentState, error) {
		calls++
		if during != nil {
			during()
		}
		return AgentStateIdle, nil
	})
	testLiveHoldRefused(t, t.Context(), storage, errRecordPayloadBusy)
	if err := g.sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(g.rows) != 4 || g.rows[3].committed == nil || !g.rows[3].inline ||
		!g.rows[2].entry.BodyApart || g.rows[2].committed != nil || g.rows[0].continues == nil {
		t.Fatal("missing inline policy or context, or unexpected session payload")
	}
	blob := g.rows[3].committed
	store := &testInlineStore{SidecarStore: blob.store, fault: errors.New("policy read interrupted")}
	blob.store = store
	fail := func() {
		if err := g.sync(t.Context()); !errors.Is(err, store.fault) || !g.archive.pending || !g.complete || g.visible != len(g.rows) {
			t.Fatalf("expected a failed unchanged refresh: %v", err)
		}
	}
	fail()
	testLiveHoldRefused(t, t.Context(), storage, errRecordPayloadBusy)
	if calls != 0 {
		t.Fatal("status ran on an unpublished or pending vault")
	}
	blob.store = store.SidecarStore
	if err := g.sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	hold, err := storage.LiveHold(t.Context())
	if err != nil || calls != 1 || !hold(testLiveHoldRow(RecordKindSessionEntry, 9)) || len(streams.after) != 1 {
		t.Fatalf("retry lost its continuation: %v", err)
	}
	blob.store = store
	during = fail
	testLiveHoldRefused(t, t.Context(), storage, errRecordPayloadBusy)
	if calls != 2 || !hold(testLiveHoldRow(RecordKindSessionEntry, 9)) {
		t.Fatal("pending refresh changed a returned hold")
	}
}

// A successful projection uses the captured IDs even when scratch
// cannot be reread. Only a new hold observes a change in the vault.
func TestSessionLiveHoldCurrency(t *testing.T) {
	args, streams := testPayloadSource(t)
	g, err := newRecordPayloadGeneration(t.Context(), args, streams.world.auth.logId)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { g.close() })
	storage := testPrivateLiveHold(t, g)
	reader := g.reader
	if len(g.rows) != 2 || !g.rows[0].entry.BodyApart || g.rows[0].committed != nil ||
		g.rows[1].committed == nil || !g.rows[1].inline || g.rows[1].continues == nil {
		t.Fatal("expected a session header and an inline continuation")
	}
	ref := g.rows[1]
	ref.committed.store = &testInlineStore{SidecarStore: ref.committed.store, fault: errors.New("unexpected body read")}
	var during func()
	storage.live = testSessionHoldStatus(func(_, _ Id) (AgentState, error) {
		if !reader.stateLock.TryLock() {
			t.Fatal("reader lock held over a status call")
		}
		reader.stateLock.Unlock()
		if !g.lock.TryLock() {
			t.Fatal("owner lock held over a status call")
		}
		refs := g.refs
		g.lock.Unlock()
		if refs != 1 {
			t.Fatal("payload lease held over a status call")
		}
		if during != nil {
			during()
		}
		return "", errors.New("status unavailable")
	})
	node := testLiveHoldRow(RecordKindSessionEntry, 0x77)
	prior := testLiveHoldRow(RecordKindSessionEntry, 9)
	before, err := storage.LiveHold(t.Context())
	if err != nil || !before(node) || !before(prior) || before(testLiveHoldRow(RecordKindSessionBlob, 9)) {
		t.Fatalf("hold omitted a dependency or included a blob: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	during = cancel
	testLiveHoldRefused(t, ctx, storage, context.Canceled)
	during = func() {
		other := newTestRecordBodyWorld()
		other.auth.logId = NewId()
		storage.record.Bind(nil, func() RecordAuthView { return other.auth })
	}
	testLiveHoldRefused(t, t.Context(), storage, errRecordPayloadMode)
	storage.record.Bind(nil, args.Auth)
	during = func() { reader.noteErased(g.logId, []Id{ref.entry.EntryId}, nil) }
	testLiveHoldRefused(t, t.Context(), storage, errRecordPayloadBusy)
	during = nil
	after, err := storage.LiveHold(t.Context())
	if err != nil || !after(node) || after(prior) || !before(prior) || !ref.committed.closed.Load() {
		t.Fatalf("withdrawal did not change exactly the next snapshot: %v", err)
	}
	during = func() {
		if err := g.close(); err != nil {
			t.Fatal(err)
		}
	}
	testLiveHoldRefused(t, t.Context(), storage, ErrBlobClosed)
	testLiveHoldRefused(t, t.Context(), storage, ErrBlobClosed)
	if !before(prior) || !after(node) || after(prior) {
		t.Fatal("a returned hold depended on the retired reader")
	}
	testPayloadGone(t, args)
}

func TestSessionLiveHoldIncomplete(t *testing.T) {
	args, streams := testPayloadChanges(t)
	g, err := newRecordPayloadGeneration(t.Context(), args, streams.world.auth.logId)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { g.close() })
	storage := testPrivateLiveHold(t, g)
	streams.version = 0
	if err := g.sync(t.Context()); err != nil || g.complete || !g.published {
		t.Fatalf("expected an incomplete published vault after rewind: %v", err)
	}
	testLiveHoldRefused(t, t.Context(), storage, errRecordPayloadBusy)
}

// The same device administers a second log. Its ordinary sync can
// succeed even though the installed hold must read the reserved vault.
type testLiveHoldAuth struct {
	*testRecordVaultAuth
	ledger Id
}

func (self *testLiveHoldAuth) Logs() *RecordLogIds {
	return &RecordLogIds{LedgerIds: []Id{self.ledger}}
}

func (self *testLiveHoldAuth) Reads(logId, who Id) bool {
	return logId == self.ledger && who == self.writerId || self.testRecordVaultAuth.Reads(logId, who)
}

// The second log too, for the same device.
func (self *testLiveHoldAuth) Writes(logId, who Id) bool {
	return logId == self.ledger && who == self.writerId || self.testRecordVaultAuth.Writes(logId, who)
}

func (self *testLiveHoldAuth) Admins(logId, who Id) bool {
	return logId == self.ledger && who == self.writerId
}

type testLiveHoldStreams struct {
	*testPayloadStreams
	ledger Id
	reads  int
}

func (self *testLiveHoldStreams) Streams(ctx context.Context, logId Id) ([]*RecordStreamHead, error) {
	if logId == self.ledger {
		self.reads++
		return nil, nil
	}
	return self.testPayloadStreams.Streams(ctx, logId)
}

// Stage the private vault inside the reader factory before the ordinary
// monitor is installed. All subsequent Sync calls are on the ledger.
// The production Expire path must stop on the vault's cleanup error.
func TestSessionLiveHoldExpiryFailure(t *testing.T) {
	args, source := testPayloadSource(t)
	auth := &testLiveHoldAuth{testRecordVaultAuth: source.world.auth, ledger: NewId()}
	streams := &testLiveHoldStreams{testPayloadStreams: source, ledger: auth.ledger}
	var g *recordPayloadGeneration
	record, err := newSidecarRecord(&SidecarRecordArgs{
		Store: args.Store, SidecarId: args.SidecarId, Auth: func() RecordAuthView { return auth },
		Streams: streams, Settings: defaultSidecarRecordSettings(), Sign: testRecordSigner(args.SidecarId, source.world.key),
	}, func(input *RecordReaderArgs) (*RecordReader, error) {
		var err error
		g, err = newRecordPayloadGeneration(t.Context(), input, auth.logId)
		if err != nil {
			t.Fatal(err)
		}
		return g.reader, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	fault := errors.New("private chunk name")
	t.Cleanup(func() {
		if err := g.close(); !errors.Is(err, fault) {
			t.Errorf("missing cleanup error: %v", err)
		}
		testPayloadGone(t, args)
	})
	storage, err := NewSessionStorage(&SessionStorageArgs{Record: record, Live: testSessionHoldStatus(func(_, _ Id) (AgentState, error) {
		t.Fatal("status ran on an unavailable vault")
		return "", nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	retention := record.Retention()
	retention.SetHold(storage.LiveHold)
	if len(g.rows) != 2 || !g.rows[0].entry.BodyApart || g.rows[0].committed != nil ||
		g.rows[1].committed == nil || !g.rows[1].inline || g.rows[1].continues == nil {
		t.Fatal("expected a session header and an inline continuation")
	}
	ref := g.rows[1]
	ref.committed.store = &testPayloadWithdrawalStore{SidecarStore: ref.committed.store, remove: func() error { return fault }}
	record.reader.noteErased(auth.logId, []Id{ref.entry.EntryId}, nil)
	pass, err := retention.Expire(t.Context(), &RecordRetentionExpireArgs{LogId: auth.ledger})
	if pass != nil || !errors.Is(err, fault) || strings.Contains(err.Error(), fault.Error()) ||
		!strings.Contains(err.Error(), "nothing expires") || streams.reads != 1 || !record.reader.readLog(auth.ledger).complete {
		t.Fatalf("expiry crossed a failed hold: %+v, %v", pass, err)
	}
}

// Request a local withdrawal at the context check inside a leased scan.
type testLiveHoldContext struct {
	context.Context
	during func()
}

func (self *testLiveHoldContext) Err() error {
	if during := self.during; during != nil {
		self.during = nil
		during()
	}
	return self.Context.Err()
}

func TestSessionLiveHoldLease(t *testing.T) {
	args, streams := testPayloadSource(t)
	args.Settings = defaultSidecarRecordSettings()
	args.Settings.ReadBodyByteCount = 1
	g, err := newRecordPayloadGeneration(t.Context(), args, streams.world.auth.logId)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { g.close() })
	if len(g.rows) != 2 || !g.rows[0].entry.BodyApart || g.rows[0].committed != nil ||
		g.rows[1].committed == nil || g.rows[1].inline || g.rows[1].inner == nil {
		t.Fatal("expected a session header and a streamed context")
	}
	storage := testPrivateLiveHold(t, g)
	calls := 0
	storage.live = testSessionHoldStatus(func(_, _ Id) (AgentState, error) {
		calls++
		return AgentStateWorking, nil
	})
	hold, err := storage.LiveHold(t.Context())
	if err != nil || calls != 1 || !hold(testLiveHoldRow(RecordKindSessionEntry, 0x77)) || hold(testLiveHoldRow(RecordKindSessionEntry, 9)) {
		t.Fatalf("above-threshold context entered the hold: %v", err)
	}
	ref := g.rows[1]
	child, cancel := context.WithCancel(t.Context())
	defer cancel()
	ctx := &testLiveHoldContext{Context: child, during: func() {
		if g.refs != 2 {
			t.Fatal("withdrawal outside the lease")
		}
		g.reader.noteErased(g.logId, []Id{ref.entry.EntryId}, nil)
		cancel()
	}}
	rejected, err := storage.LiveHold(ctx)
	if rejected != nil || !errors.Is(err, errRecordPayloadBusy) || !errors.Is(err, context.Canceled) ||
		calls != 1 || !ref.committed.closed.Load() || g.refs != 1 {
		t.Fatalf("lost cancellation or revoked lease: %v", err)
	}
}
