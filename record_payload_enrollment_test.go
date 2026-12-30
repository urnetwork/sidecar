//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

type testPayloadEnrollmentClock struct {
	RealClock
	at   time.Time
	hook func()
}

func (self testPayloadEnrollmentClock) Now() time.Time {
	if self.hook != nil {
		self.hook()
	}
	return self.at
}

type testPayloadEnrollmentFixture struct {
	world      *DirectoryAuthTestNetwork
	follower   *SidecarConfigFollower
	config     *ConfigClient
	enrollment *Id
	evs        *EvsClient
	args       *SidecarRecordArgs
	limits     recordPayloadArchiveLimits
}

func newTestPayloadEnrollmentFixture(t *testing.T) *testPayloadEnrollmentFixture {
	t.Helper()
	return testPayloadEnrollmentFor(t, NewDirectoryAuthTestNetwork(t))
}

func testPayloadEnrollmentFor(t *testing.T, world *DirectoryAuthTestNetwork) *testPayloadEnrollmentFixture {
	t.Helper()
	state := world.net.log.State()
	network, member := state.NetworkId(), world.MemberDevice
	backend, err := NewSidecarOsBackend(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	instance := newInstanceOn(t, backend, newFakeKeyStore())
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	enrollTestNetwork(t, instance, network)
	identity := &SidecarIdentity{NetworkId: network, SidecarId: member, IdentityPublicKey: state.IdentityKey(member)}
	host := &Sidecar{
		instance: instance, networkId: &network, ctx: t.Context(), done: make(chan struct{}),
		settings: testDefaultSettings(), log: NewNoopLogger(), identity: identity,
	}
	t.Cleanup(host.closeRecordPinSession)
	tracker := host.storeTracker()
	tracker.inUse = StorageStoreRef{Mode: StorageModeIsland, HolderId: &member}
	tracker.initialized = true
	config := &ConfigClient{args: &ConfigClientArgs{NetworkId: network}}
	follower := &SidecarConfigFollower{
		sidecar: host, ctx: t.Context(), client: config, state: NewMonitorValue(SidecarConfigFollowerCatchingUp),
	}
	enrollment := host.recordEnrollment()
	store, err := host.LocalStore().Directory(recordComponentName, recordComponentName)
	if err != nil {
		t.Fatal(err)
	}
	host.configFollower.Store(follower)
	return &testPayloadEnrollmentFixture{
		world: world, follower: follower, config: config, enrollment: enrollment,
		evs: &EvsClient{args: &EvsClientArgs{NetworkId: network, Identity: host.Identity}},
		args: &SidecarRecordArgs{
			SidecarId: member, IdentityPublicKey: identity.IdentityPublicKey, Store: store, Sign: host.Sign,
			Settings: host.settings.Record, Clock: testPayloadEnrollmentClock{at: time.UnixMilli(state.TimeMs())},
		},
		limits: recordPayloadArchiveLimits{rows: 2, bytes: 2 * 4096},
	}
}

func (f *testPayloadEnrollmentFixture) advance(label string) {
	world := f.world
	device := world.net.device("directory member first device", world.MemberId)
	mailbox := testConfigId(label)
	world.net.mustPost(device, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: world.net.header(), RepoId: mailbox.Bytes(), Kind: protocol.RepoKind_REPO_KIND_MAILBOX,
	})
}

// Reserve before stand, then exercise the follower's actual live binding
// with a local empty stream. No public alias may construct another reader.
func TestRecordPayloadEnrollment(t *testing.T) {
	f := newTestPayloadEnrollmentFixture(t)
	world, follower, config := f.world, f.follower, f.config
	host, enrollment, member := follower.sidecar, f.enrollment, world.MemberDevice
	clock := f.args.Clock.(testPayloadEnrollmentClock)
	f.args.Clock = &clock
	writer := newRecordWriter(f.args)
	record := &SidecarRecord{writer: writer}
	config.starting.Store(world.net.log)
	config.unconfirmed.Store(world.net.log)
	if got, err := follower.reserveRecordPayload(enrollment, config, f.evs, record, f.limits); got != nil || err != ErrEvsNoConfig ||
		host.records.pinSession != nil || record.reader != nil {
		t.Fatalf("unpublished config reserved a reader, error %v", err)
	}
	config.configLog.Store(world.net.log)
	other := &ConfigClient{args: config.args}
	other.configLog.Store(world.net.log)
	if got, err := follower.reserveRecordPayload(enrollment, other, f.evs, record, f.limits); got != nil || err != ErrEvsNoConfig ||
		host.records.pinSession != nil || record.reader != nil {
		t.Fatalf("accepted a different client of the same network, error %v", err)
	}
	stale := *enrollment
	if got, err := follower.reserveRecordPayload(&stale, config, f.evs, record, f.limits); got != nil || err != ErrSidecarClosed ||
		host.records.pinSession != nil || record.reader != nil {
		t.Fatalf("accepted a different enrollment of the same network, error %v", err)
	}
	binding, err := follower.reserveRecordPayload(enrollment, config, f.evs, record, f.limits)
	if err != nil {
		t.Fatal(err)
	}
	owner, reader := binding.owner, record.reader
	session := host.records.pinSession
	if f.evs.preDecryptHook != nil || owner.logId != world.VaultId || owner.reader != reader || owner.pinHost != session ||
		session == nil || reader.pinSession != session || owner.archive.retention.record != record ||
		record.receipts.writer != writer || record.approvals.reader != reader || record.approvals.writer != writer ||
		host.records.record != nil || len(reader.logs) != 1 || !reader.logs[world.VaultId].payloadReserved {
		t.Fatal("different owner, vault, reader or session")
	}
	if got, err := host.Record(); got != nil || err != errRecordPayloadMode {
		t.Fatalf("public record entered the reservation, error %v", err)
	}
	if pages, err := host.RecordPages(); pages != nil || err != errRecordPayloadMode {
		t.Fatalf("public pages entered the reservation, error %v", err)
	}
	if got, err := host.RecordProjection(); got != nil || err != errRecordPayloadMode {
		t.Fatalf("public projection entered the reservation, error %v", err)
	}
	streams := &testRunEntriesStreams{}
	record.Bind(streams, nil)
	if err := binding.sync(t.Context()); err != ErrEvsNoConfig || reader.authNow().Reads(world.VaultId, member) ||
		owner.published || streams.calls != 0 || host.records.pinSession != session {
		t.Fatal("reservation or binding granted an early read")
	}
	if _, err := record.Retention().start.refresh(t.Context(), clock.at); err != ErrEvsNoConfig || streams.calls != 0 {
		t.Fatalf("the private retention slot bypassed standing, error %v", err)
	}
	follower.moveTo(SidecarConfigFollowerStanding, "")
	before := config.State()
	clock.hook = func() {
		clock.hook = nil
		f.advance("record payload mailbox")
	}
	if err := binding.sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	if clock.hook != nil || config.State() == before || !owner.published || !owner.complete ||
		reader.logs[world.VaultId].pinIndex == nil || streams.calls != 1 ||
		host.records.pinSession != session || host.records.record != nil {
		t.Fatal("standing did not publish the same reader and indexed pin")
	}
	follower.moveTo(SidecarConfigFollowerClosed, "")
	if reader.authNow().Reads(world.VaultId, member) {
		t.Fatal("the former binding still granted reads")
	}
	host.Close()
	host.closeRecordPinSession()
	if err := owner.wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	if owner.reader != nil || host.records.pinSession != nil || host.records.record != nil {
		t.Fatal("retirement left an owner installed")
	}
	if err := reader.Sync(t.Context(), world.VaultId); err != ErrSidecarClosed || streams.calls != 1 {
		t.Fatalf("retired alias reached a stream, error %v", err)
	}
}

// Change the follower during the clock callback after the first config
// check. Nothing from this attempt may keep the public cache reserved.
func TestRecordPayloadEnrollmentAdmission(t *testing.T) {
	f := newTestPayloadEnrollmentFixture(t)
	host, config := f.follower.sidecar, f.config
	for _, change := range []string{"refused", "closed", "replacement", "client", "publication"} {
		func(t *testing.T) {
			t.Logf("case %v", change)
			config.configLog.Store(f.world.net.log)
			follower := &SidecarConfigFollower{
				sidecar: host, ctx: t.Context(), client: config, state: NewMonitorValue(SidecarConfigFollowerCatchingUp),
			}
			host.configFollower.Store(follower)
			args := *f.args
			clock := args.Clock.(testPayloadEnrollmentClock)
			calls := 0
			clock.hook = func() {
				calls++
				switch change {
				case "refused":
					follower.moveTo(SidecarConfigFollowerRefused, "")
				case "closed":
					follower.moveTo(SidecarConfigFollowerClosed, "")
				case "replacement":
					host.configFollower.Store(f.follower)
				case "client":
					follower.stateLock.Lock()
					follower.client = nil
					follower.stateLock.Unlock()
				case "publication":
					config.configLog.Store(nil)
				}
			}
			args.Clock = clock
			record := &SidecarRecord{writer: newRecordWriter(&args)}
			binding, err := follower.reserveRecordPayload(f.enrollment, config, f.evs, record, f.limits)
			if !errors.Is(err, ErrEvsNoConfig) || binding != nil || calls != 1 || host.records.pinSession != nil ||
				host.records.record != nil || f.evs.preDecryptHook != nil {
				t.Fatalf("stale reservation after %d clock calls, error %v", calls, err)
			}
		}(t)
	}
}

type testPayloadEnrollmentStreams struct {
	testRunEntriesStreams
	changed func()
}

func (self *testPayloadEnrollmentStreams) Streams(ctx context.Context, logId Id) ([]*RecordStreamHead, error) {
	self.changed()
	return self.testRunEntriesStreams.Streams(ctx, logId)
}

func TestRecordPayloadEnrollmentRollback(t *testing.T) {
	f := newTestPayloadEnrollmentFixture(t)
	host, config, follower := f.follower.sidecar, f.config, f.follower
	config.configLog.Store(f.world.net.log)
	record := &SidecarRecord{writer: newRecordWriter(f.args)}
	if binding, err := follower.reserveRecordPayload(f.enrollment, config, nil, record, f.limits); binding != nil ||
		!errors.Is(err, ErrRecordDraftInvalid) || record.reader == nil || host.records.pinSession != nil {
		t.Fatalf("failed binding retained its reservation, error %v", err)
	}
	if err := record.reader.Sync(t.Context(), f.world.VaultId); err != ErrSidecarClosed {
		t.Fatalf("failed binding left an active reader, error %v", err)
	}
	reserve := func() *recordPayloadEnrollment {
		t.Helper()
		record := &SidecarRecord{writer: newRecordWriter(f.args)}
		binding, err := follower.reserveRecordPayload(f.enrollment, config, f.evs, record, f.limits)
		if err != nil {
			t.Fatal(err)
		}
		return binding
	}
	first := reserve()
	streams := &testRunEntriesStreams{}
	first.record.Bind(streams, nil)
	follower.moveTo(SidecarConfigFollowerStanding, "")
	config.configLog.Store(nil)
	if err := first.sync(t.Context()); err != ErrEvsNoConfig || streams.calls != 0 || host.records.pinSession != nil {
		t.Fatalf("withdrawn publication reached a stream or retained its slot, error %v", err)
	}
	config.configLog.Store(f.world.net.log)
	second := reserve()
	first.release()
	if host.records.pinSession != second.owner.pinHost {
		t.Fatal("a late release removed the replacement")
	}
	during := &testPayloadEnrollmentStreams{changed: func() { config.configLog.Store(nil) }}
	second.record.Bind(during, nil)
	if err := second.sync(t.Context()); err != ErrEvsNoConfig || during.calls != 1 || host.records.pinSession != nil {
		t.Fatalf("publication withdrawal during refresh returned %v after %d listings", err, during.calls)
	}
	config.configLog.Store(f.world.net.log)
	third := reserve()
	// A late pin error is retryable if the route is still readable.
	late := errors.New("late pin error")
	chain := third.record.reader.chain
	pins := &pinLateFailure{SidecarStore: chain.store, fault: late}
	chain.store = pins
	third.record.Bind(streams, nil)
	if err := third.sync(t.Context()); !errors.Is(err, late) || streams.calls != 1 || host.records.pinSession != third.owner.pinHost {
		t.Fatalf("lost the current owner on a retryable error %v", err)
	}
	// a withdrawal the reader can't notice any more: its pin is already committed
	pins.committed = func() { config.configLog.Store(nil) }
	if err := third.sync(t.Context()); !errors.Is(err, late) || streams.calls != 2 || host.records.pinSession != nil {
		t.Fatalf("withdrawal during retry retained its reservation or lost the pin error %v", err)
	}
	config.configLog.Store(f.world.net.log)
	fourth := reserve()
	if err := fourth.refresh(fourth.owner.close); err != nil || host.records.pinSession != nil {
		t.Fatalf("retirement on a successful callback left the session attached, error %v", err)
	}
	resident, err := host.Record()
	if err != nil || resident == nil || resident.reader == fourth.record.reader || host.records.record != resident {
		t.Fatalf("retirement did not permit resident assembly, error %v", err)
	}
	fourth.release()
	if host.records.record != resident || host.records.pinSession != resident.reader.pinSession {
		t.Fatal("a late release removed the resident reader")
	}
}

func TestRecordPayloadEnrollmentChurn(t *testing.T) {
	f := newTestPayloadEnrollmentFixture(t)
	host := f.follower.sidecar
	f.config.configLog.Store(f.world.net.log)
	f.follower.moveTo(SidecarConfigFollowerStanding, "")
	clock := f.args.Clock.(testPayloadEnrollmentClock)
	f.args.Clock = &clock
	record := &SidecarRecord{writer: newRecordWriter(f.args)}
	binding, err := f.follower.reserveRecordPayload(f.enrollment, f.config, f.evs, record, f.limits)
	if err != nil {
		t.Fatal(err)
	}
	streams := &testRunEntriesStreams{}
	record.Bind(streams, nil)
	changes := []string{"record payload first", "record payload second"}
	clock.hook = func() {
		if len(changes) == 0 {
			t.Fatal("retried an unstable route more than once")
		}
		f.advance(changes[0])
		changes = changes[1:]
	}
	if err := binding.sync(t.Context()); err != ErrEvsNoConfig || len(changes) != 0 ||
		streams.calls != 0 || host.records.pinSession != nil {
		t.Fatalf("an unstable publication kept its reservation, error %v", err)
	}
}

// The private reader never takes ownership of the caller's receipt gate.
func TestRecordPayloadEnrollmentReceipts(t *testing.T) {
	f := newTestPayloadEnrollmentFixture(t)
	host, evs, config := f.follower.sidecar, f.evs, f.config
	config.configLog.Store(f.world.net.log)
	evs.verifier = newEvsVerifier(evs)
	evs.args.Config = func() GkmAuthView { return f.world.net.log.State() }
	bind := func() (*recordPayloadEnrollment, error) {
		record := &SidecarRecord{writer: newRecordWriter(f.args)}
		return f.follower.reserveRecordPayload(f.enrollment, config, evs, record, f.limits)
	}
	gate := func() error { return evs.preDecrypt(t.Context(), f.world.VaultId, Id{}, nil) }
	binding, err := bind()
	if err != nil {
		t.Fatal(err)
	}
	evs.args.Identity = func() *SidecarIdentity { return &SidecarIdentity{SidecarId: f.world.ReadOnly} }
	if evs.preDecryptHook != nil || gate() != ErrEvsReceiptGate {
		t.Fatal("the default receipt gate opened")
	}
	binding.release()
	if evs.preDecryptHook != nil || gate() != ErrEvsReceiptGate {
		t.Fatal("the released binding changed the default gate")
	}

	prior := errors.New("prior gate")
	evs.SetPreDecrypt(func(context.Context, Id, Id, [][]byte) error { return prior })
	evs.args.Identity = func() *SidecarIdentity {
		config.configLog.Store(nil)
		return host.Identity()
	}
	if got, err := bind(); got != nil || err != ErrEvsNoConfig || host.records.pinSession != nil || gate() != prior {
		t.Fatalf("post-bind refusal did not preserve the prior gate, error %v", err)
	}
	config.configLog.Store(f.world.net.log)
	evs.args.Identity = host.Identity
	binding, err = bind()
	if err != nil || gate() != prior {
		t.Fatalf("binding replaced the prior gate, error %v", err)
	}
	replacement := errors.New("replacement gate")
	evs.SetPreDecrypt(func(context.Context, Id, Id, [][]byte) error { return replacement })
	binding.release()
	if gate() != replacement {
		t.Fatal("release undid the caller's replacement")
	}
}
