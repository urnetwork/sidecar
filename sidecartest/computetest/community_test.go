//go:build !ios_extension && !sidecar_http && !js

// D-CTXH-13's caps on Community (DESIGN-COMPUTE §24.10's caps row; D-CCTX-3, D-HARN-17; storage-compute-history),
// against a holder's real storage service in process, its status read over GET /evs/v1/store/status on the store's own
// endpoint as a Sidecar's session component reads it (session_cap.go's Sidecar.sessionStoreStatus): the stop at 90% and
// the warning at 80% of the holder's cap where its person set one, and on an unbounded store of the holder's disk,
// whatever filled it; the network's one member's share all of it; this device's queue, its record's journal and its
// evs write queue, counted as pushed, against the holder's last status while the holder is away, that status kept in
// the session component's store across a restart; and no hosted call: none of the hosted sources is read on Community,
// and a hosted endpoint's status is refused before anything is sent, while a hosted store's caps read as before.

package computetest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/heapprobe"
)

// The holder's evs and gkm engines: ready, and serving nothing the caps reach.
type communityEngine struct{}

func (communityEngine) Ready() bool           { return true }
func (communityEngine) Drain()                {}
func (communityEngine) Close()                {}
func (communityEngine) Handler() http.Handler { return http.NotFoundHandler() }

// The store's holder, which a test sends away and brings back.
type communityHolder struct {
	holderId sidecar.Id
	name     string
	since    time.Time
	away     atomic.Bool
}

// The holder's offline error while it is away, nil while it answers.
func (self *communityHolder) offline() *sidecar.EvsHolderOfflineError {
	if !self.away.Load() {
		return nil
	}
	return &sidecar.EvsHolderOfflineError{HolderId: self.holderId, Holder: self.name, Since: self.since, Err: sidecar.ErrStorageHolderOffline}
}

// A device's record streams over the store: while the holder is away each call answers its offline error, as the
// evs/store link's do, so an entry the device appends stays in its journal.
type communityStreams struct {
	sidecar.RecordStreams
	holder *communityHolder
}

func (self *communityStreams) Append(ctx context.Context, repoId sidecar.Id, push *sidecar.RecordStreamPush) (*sidecar.RecordStreamCommit, error) {
	if offline := self.holder.offline(); offline != nil {
		return nil, offline
	}
	return self.RecordStreams.Append(ctx, repoId, push)
}

func (self *communityStreams) Streams(ctx context.Context, repoId sidecar.Id) ([]*sidecar.RecordStreamHead, error) {
	if offline := self.holder.offline(); offline != nil {
		return nil, offline
	}
	return self.RecordStreams.Streams(ctx, repoId)
}

func (self *communityStreams) ReadStream(ctx context.Context, repoId sidecar.Id, writerSidecarId sidecar.Id, afterVersion uint64) ([]*sidecar.RecordStreamVersion, error) {
	if offline := self.holder.offline(); offline != nil {
		return nil, offline
	}
	return self.RecordStreams.ReadStream(ctx, repoId, writerSidecarId, afterVersion)
}

// A transport that counts what it is asked to send, and sends nothing.
type communityCountingTransport struct {
	sent atomic.Int32
}

func (self *communityCountingTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	self.sent.Add(1)
	return nil, errors.New("a request was sent")
}

// A Community network: its holder's storage service on a fake disk, the store's in-process handle naming the holder,
// and one consented device's record over the store; the bytes the device's evs write queue holds, as a test sets them,
// and the reads of a hosted source, which must stay none.
type communityWorld struct {
	t           *testing.T
	clock       *sidecartest.FakeClock
	holder      *communityHolder
	disk        *sidecartest.FakeFs
	service     *sidecar.StorageService
	handle      *sidecar.StorageStoreHandle
	record      *sidecar.SidecarRecord
	recordStore sidecar.SidecarStore
	genesis     []byte
	queued      atomic.Int64
	hostedReads atomic.Int32
	fills       int
}

func newCommunityWorld(t *testing.T) *communityWorld {
	t.Helper()
	world := newCommunityWorldBeforeCount(t)
	if _, err := world.service.Backend().CountBytes(t.Context()); err != nil {
		t.Fatal(err)
	}
	return world
}

// Pause background jobs to keep the initial count under the test's control.
func newCommunityWorldBeforeCount(t *testing.T) *communityWorld {
	t.Helper()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	holder := &communityHolder{holderId: sidecar.NewId(), name: "den-mini", since: clock.Now()}
	networkId := sidecar.NewId()
	disk := sidecartest.NewFakeFs(nil, nil)
	service, err := sidecar.OpenStorageService(&sidecar.StorageServiceArgs{
		NetworkId: networkId, Fs: disk, Clock: clock, AppHost: true,
		Engines: func(host *sidecar.ServiceHost) (sidecar.HttpEngine, sidecar.HttpEngine, error) {
			return communityEngine{}, communityEngine{}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { service.Close() })
	holderId := holder.holderId
	handle := sidecar.NewStorageInProcessStoreHandle(
		sidecar.StorageStoreRef{Mode: sidecar.StorageModeNetwork, HolderId: &holderId, Name: holder.name}, service,
		&sidecar.StoragePeer{NetworkId: networkId, ClientId: sidecar.NewId(), SidecarId: holderId, InProcess: true})

	streams := sidecartest.NewFakeRecordStreams(clock, nil, nil)
	vaultId, err := streams.NewRepo(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	writerId, memberId := sidecar.NewId(), sidecar.NewId()
	key := sidecartest.TestSigningKey("Community history writer")
	public := key.PublicKey()
	if err := streams.Grant(vaultId, writerId, sidecartest.RecordStreamsScope{Read: true, Write: true, Deposit: true}); err != nil {
		t.Fatal(err)
	}
	auth := sidecartest.NewFakeRecordAuth()
	auth.Append(&sidecartest.FakeRecordAuthFixture{
		IdentityKeys: map[sidecar.Id][]byte{writerId: public},
		Members:      map[sidecar.Id]sidecar.Id{writerId: memberId},
		Vaults:       map[sidecar.Id]sidecar.Id{memberId: vaultId},
		Repos: map[sidecar.Id]*sidecartest.FakeRecordRepoAuth{vaultId: {
			Readers: []sidecar.Id{writerId}, Writers: []sidecar.Id{writerId}, Consented: []sidecar.Id{writerId},
		}},
		TimeMillis: clock.Now().UnixMilli(),
	})
	store, err := sidecartest.NewFakeStore().Root().Directory("record", "record")
	if err != nil {
		t.Fatal(err)
	}
	record, err := sidecar.NewSidecarRecord(&sidecar.SidecarRecordArgs{
		SidecarId: writerId, IdentityPublicKey: public, Store: store, Runs: sidecartest.NewFakeRunView(),
		Streams: &communityStreams{RecordStreams: streams.For(writerId), holder: holder},
		Auth:    auth.Tip, Clock: clock, Settings: sidecar.DefaultSidecarSettings().Record,
		Sign: func(purpose string, signedType bridge.SignedType, body []byte, _ *sidecar.Id) (*bridge.Signed, error) {
			return &bridge.Signed{
				Body: bytes.Clone(body), SignerId: writerId.Bytes(),
				Signature: key.Sign(purpose, signedType, body), Type: uint32(signedType),
			}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := record.PrepareDirectWrites(t.Context()); err != nil {
		t.Fatal(err)
	}
	return &communityWorld{
		t: t, clock: clock, holder: holder, disk: disk, service: service, handle: handle, record: record,
		genesis: bytes.Repeat([]byte{1}, 32), recordStore: store,
	}
}

// The store's status as a Sidecar's session component reads it: over the store's own endpoint, naming the holder; while
// the holder is away, the holder alone beside its offline error.
func (self *communityWorld) storeStatus(ctx context.Context) (*sidecar.SessionStoreStatus, error) {
	named := &sidecar.SessionStoreStatus{
		HolderId: self.holder.holderId, Holder: self.holder.name,
		StoreMode: sidecar.StorageModeNetwork, StoreGenesisSha256: self.genesis,
	}
	if offline := self.holder.offline(); offline != nil {
		return named, offline
	}
	status, err := sidecar.SessionStoreStatusOf(ctx, self.handle.Evs(), nil, self.clock)
	if err != nil {
		return named, err
	}
	status.HolderId, status.Holder = named.HolderId, named.Holder
	status.StoreMode, status.StoreGenesisSha256 = named.StoreMode, named.StoreGenesisSha256
	return status, nil
}

// The holder's status now, which must read.
func (self *communityWorld) status() *sidecar.SessionStoreStatus {
	self.t.Helper()
	status, err := self.storeStatus(self.t.Context())
	if err != nil {
		self.t.Fatal(err)
	}
	return status
}

// Caps over the world's record as the session component installs them on Community, the holder's last status kept in
// store; each hosted source counts a read.
func (self *communityWorld) caps(store sidecar.SidecarStore) *sidecar.SessionCaps {
	self.t.Helper()
	return self.capsWithSettings(store, nil)
}

// A restart may use a different limit for the saved status.
func (self *communityWorld) capsWithSettings(store sidecar.SidecarStore, settings *sidecar.SessionSettings) *sidecar.SessionCaps {
	self.t.Helper()
	caps, err := sidecar.NewSessionCaps(&sidecar.SessionCapsArgs{
		Record: self.record, Store: store, Clock: self.clock, Settings: settings,
		Sources: &sidecar.SessionCapSources{
			StorageLimit: func(ctx context.Context) (int64, error) {
				self.hostedReads.Add(1)
				return 1 << 40, nil
			},
			NetworkStored: func(ctx context.Context) (int64, bool, error) {
				self.hostedReads.Add(1)
				return 0, true, nil
			},
			MemberCount: func() (int, error) {
				self.hostedReads.Add(1)
				return 4, nil
			},
			MemberShare: func(ctx context.Context) (*sidecar.SessionMemberShare, error) {
				self.hostedReads.Add(1)
				return nil, nil
			},
			StoreStatus: self.storeStatus,
			QueuedBytes: func() (int64, error) {
				return self.queued.Load(), nil
			},
		},
	})
	if err != nil {
		self.t.Fatal(err)
	}
	return caps
}

// A check of caps, which must read.
func (self *communityWorld) check(caps *sidecar.SessionCaps) *sidecar.SessionCapState {
	self.t.Helper()
	state, err := caps.Check(self.t.Context())
	if err != nil {
		self.t.Fatal(err)
	}
	return state
}

// Another program fills the holder's disk so that its used bytes and queued are fraction of it.
func (self *communityWorld) fill(fraction float64, queued int64) {
	self.t.Helper()
	status := self.status()
	need := int64(fraction*float64(status.DiskBytes)) - queued - (status.DiskBytes - status.FreeBytes)
	if need <= 0 {
		self.t.Fatalf("the disk is past %.2f already", fraction)
	}
	self.fills += 1
	self.disk.Plant(fmt.Sprintf("other/program-%d.bin", self.fills), make([]byte, need))
}

// The world's device appends a note, journaled before it is pushed.
func (self *communityWorld) note(text string) {
	self.t.Helper()
	if _, err := self.record.Writer().Append(&sidecar.RecordDraft{Kind: sidecar.RecordKindNote, Source: sidecar.RecordSourceAgent,
		Body: &protocol.CoordinationBody{Text: text}}); err != nil {
		self.t.Fatal(err)
	}
}

// On a store whose holder set a cap, the caps take the cap as the store's size and the store's bytes, with this
// device's queue, as what fills it: under 80% nothing warns, at 85% the warning names the network's storage, at 95%
// history stops leaving the device, and a queue that takes it past 90% stops it too. The one member's share is all of
// it, and none of the hosted sources is read.
func TestCommunitySessionCapAgainstHolderCap(t *testing.T) {
	world := newCommunityWorld(t)
	caps := world.caps(nil)
	world.queued.Store(1 << 20)
	status := world.status()
	capBytes := (status.StoreBytes + 1<<20) * 100
	if err := world.service.SetCap(capBytes); err != nil {
		t.Fatal(err)
	}
	state := world.check(caps)
	if state.StoreSize != sidecar.SessionStoreSizeCap || state.StorageLimit != capBytes || state.MemberShare != 1 ||
		state.MemberCap != capBytes || state.HolderId == nil || *state.HolderId != world.holder.holderId ||
		state.Holder != "den-mini" || state.HolderAway || state.QueuedByteCount < 1<<20 ||
		state.NetworkUsed != status.StoreBytes+state.QueuedByteCount || state.Warning != "" || state.Capped() {
		t.Fatalf("far under the holder's cap: %+v", state)
	}
	used := state.NetworkUsed

	capBytes = used * 100 / 85
	if err := world.service.SetCap(capBytes); err != nil {
		t.Fatal(err)
	}
	state = world.check(caps)
	if state.StorageLimit != capBytes || state.Warning != sidecar.SessionCapNetwork || state.AtNetworkCap || state.Capped() ||
		state.ExpiryNeed != state.NetworkUsed-int64(0.7*float64(capBytes)) {
		t.Fatalf("at 85%% of the holder's cap: %+v", state)
	}

	capBytes = used * 100 / 95
	if err := world.service.SetCap(capBytes); err != nil {
		t.Fatal(err)
	}
	state = world.check(caps)
	if !state.AtNetworkCap || !state.Capped() || state.NetworkCap != int64(0.9*float64(capBytes)) {
		t.Fatalf("at 95%% of the holder's cap: %+v", state)
	}

	// the queue counts as pushed: at 85% of the cap, a write queue of a tenth of it takes history past 90%
	capBytes = used * 100 / 85
	if err := world.service.SetCap(capBytes); err != nil {
		t.Fatal(err)
	}
	if state := world.check(caps); state.Capped() {
		t.Fatalf("at 85%% again: %+v", state)
	}
	world.queued.Add(capBytes / 10)
	state = world.check(caps)
	if state.QueuedByteCount < capBytes/10 || !state.Capped() || !caps.Capped() {
		t.Fatalf("a queue past the cap: %+v", state)
	}
	if reads := world.hostedReads.Load(); reads != 0 {
		t.Fatalf("%d reads of a hosted source on Community", reads)
	}
}

// On an unbounded store the caps take the holder's disk as the store's size, filled by whatever fills it: another
// program's files count as the store's do, so at 85% of the disk the warning comes, and at 95% history stops leaving
// the device, the one tap's need what brings the disk under 70% full.
func TestCommunitySessionCapAgainstHolderDisk(t *testing.T) {
	world := newCommunityWorld(t)
	caps := world.caps(nil)
	diskBytes := int64(8 << 20)
	world.disk.SetDiskByteCount(diskBytes)
	state := world.check(caps)
	status := world.status()
	if state.StoreSize != sidecar.SessionStoreSizeDisk || state.StorageLimit != diskBytes || status.CapBytes != 0 ||
		state.NetworkUsed != status.DiskBytes-status.FreeBytes+state.QueuedByteCount || state.Warning != "" || state.Capped() {
		t.Fatalf("an unbounded store, its disk nearly empty: %+v, %+v", state, status)
	}

	world.fill(0.85, state.QueuedByteCount)
	state = world.check(caps)
	if state.Warning != sidecar.SessionCapNetwork || state.Capped() {
		t.Fatalf("the disk 85%% full: %+v", state)
	}

	world.fill(0.95, state.QueuedByteCount)
	state = world.check(caps)
	if !state.AtNetworkCap || !state.Capped() || state.ExpiryNeed != state.NetworkUsed-int64(0.7*float64(diskBytes)) {
		t.Fatalf("the disk 95%% full: %+v", state)
	}
	if reads := world.hostedReads.Load(); reads != 0 {
		t.Fatalf("%d reads of a hosted source on Community", reads)
	}
}

// While the holder is away the caps count against its last status: the device keeps writing, each entry journaled, its
// queue growing, and a queue that reaches the cap stops history leaving the device, so it never queues past the cap. The
// holder's last status is kept in the session component's store, so a restart away from the holder counts against it;
// a device that never read the holder's status holds history while it is away. Once the holder is back the caps read
// its status again.
func TestCommunitySessionCapHolderAwayCountsQueue(t *testing.T) {
	world := newCommunityWorld(t)
	sessionStore, err := sidecartest.NewFakeStore().Root().Directory("session", "session")
	if err != nil {
		t.Fatal(err)
	}
	caps := world.caps(sessionStore)
	world.queued.Store(1 << 20)
	status := world.status()
	capBytes := status.StoreBytes + 64<<20
	if err := world.service.SetCap(capBytes); err != nil {
		t.Fatal(err)
	}
	state := world.check(caps)
	if state.HolderAway || state.StorageLimit != capBytes || state.Capped() {
		t.Fatalf("with the holder answering: %+v", state)
	}
	readMillis, journaled := state.StatusMillis, state.QueuedByteCount

	world.clock.Advance(time.Minute)
	world.holder.away.Store(true)
	for i := range 4 {
		world.note(fmt.Sprintf("the venue holds forty, note %d", i))
	}
	state = world.check(caps)
	if !state.HolderAway || state.StatusMillis != readMillis || state.StorageLimit != capBytes || state.Holder != "den-mini" ||
		state.QueuedByteCount <= journaled || state.NetworkUsed != status.StoreBytes+state.QueuedByteCount || state.Capped() {
		t.Fatalf("the holder away, the device journaling: %+v (journaled %d before)", state, journaled)
	}

	// the write queue alone takes history to the cap while the holder is away
	world.queued.Store(capBytes)
	state = world.check(caps)
	if !state.HolderAway || !state.AtNetworkCap || !state.Capped() {
		t.Fatalf("a queue at the cap while the holder is away: %+v", state)
	}

	// a restart, still away from the holder: the kept status counts
	restarted := world.caps(sessionStore)
	state = world.check(restarted)
	if !state.HolderAway || state.StatusMillis != readMillis || state.StorageLimit != capBytes || !state.Capped() {
		t.Fatalf("a restart away from the holder: %+v", state)
	}

	// a device that never read the holder's status holds history until the status can be checked
	freshStore, err := sidecartest.NewFakeStore().Root().Directory("session", "session")
	if err != nil {
		t.Fatal(err)
	}
	fresh := world.caps(freshStore)
	if state, err := fresh.Check(t.Context()); state == nil || !state.StatusUnavailable || !fresh.Capped() ||
		!errors.Is(err, sidecar.ErrEvsHolderOffline) {
		t.Fatalf("no status kept, the holder away: %+v, %v", state, err)
	}

	world.holder.away.Store(false)
	world.queued.Store(0)
	state = world.check(caps)
	if state.HolderAway || state.StatusMillis <= readMillis || state.Capped() {
		t.Fatalf("the holder back: %+v", state)
	}
	if reads := world.hostedReads.Load(); reads != 0 {
		t.Fatalf("%d reads of a hosted source on Community", reads)
	}
}

func TestCommunitySessionCapRestartRejectsStatusOfThePreviousStore(t *testing.T) {
	world := newCommunityWorld(t)
	sessionStore, err := sidecartest.NewFakeStore().Root().Directory("session", "session")
	if err != nil {
		t.Fatal(err)
	}
	caps := world.caps(sessionStore)
	if state := world.check(caps); state.Capped() || state.StatusUnavailable {
		t.Fatalf("the original store: %+v", state)
	}

	world.genesis = bytes.Repeat([]byte{2}, 32)
	world.holder.away.Store(true)
	restarted := world.caps(sessionStore)
	for _, check := range []*sidecar.SessionCaps{caps, restarted} {
		state, err := check.Check(t.Context())
		if !errors.Is(err, sidecar.ErrEvsHolderOffline) || state == nil || !state.StatusUnavailable ||
			state.StorageLimit != -1 || !state.HolderAway || !check.Capped() {
			t.Fatalf("the previous store's saved status was applied: %+v, %v", state, err)
		}
	}

	world.holder.away.Store(false)
	if state := world.check(restarted); state.Capped() || state.StatusUnavailable {
		t.Fatalf("a fresh status from the new store did not release history: %+v", state)
	}
}

func TestCommunitySessionCapKeepsLargeByteCountsPositive(t *testing.T) {
	world := newCommunityWorld(t)
	if err := world.service.SetCap(math.MaxInt64); err != nil {
		t.Fatal(err)
	}
	world.queued.Store(math.MaxInt64)
	state := world.check(world.caps(nil))
	if state.MemberCap != math.MaxInt64 || state.NetworkUsed != math.MaxInt64 || !state.AtNetworkCap || !state.Capped() {
		t.Fatalf("a large queue should reach the cap: %+v", state)
	}
}

func TestCommunitySessionCapHoldsWhileQueueSizeIsUnavailable(t *testing.T) {
	world := newCommunityWorld(t)
	caps := world.caps(nil)
	world.queued.Store(-1)
	state, err := caps.Check(t.Context())
	if err == nil || state == nil || !state.StatusUnavailable || !caps.Capped() {
		t.Fatalf("a queue of unknown size should hold history: %+v, %v", state, err)
	}
	world.queued.Store(0)
	if state := world.check(caps); state.StatusUnavailable || state.Capped() {
		t.Fatalf("a known queue size did not release history: %+v", state)
	}
}

// No hosted call: a hosted endpoint's status is refused before anything is sent, as is an endpoint with no transport,
// and a hosted store's caps read the network's storage as before, the store's status no part of them.
func TestCommunitySessionCapNoHostedCall(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	transport := &communityCountingTransport{}
	for _, endpoint := range []sidecar.StorageEndpoint{
		{Url: "https://evs.example.invalid", Transport: transport},
		{Url: "https://evs.example.invalid", Transport: transport, PeerAuthenticated: true},
		{Url: sidecar.StorageServiceUrl, PeerAuthenticated: true},
		{Transport: transport, PeerAuthenticated: true},
		{Url: sidecar.StorageServiceUrl, Transport: transport, PeerAuthenticated: true,
			Token: func(context.Context, string, []string) (string, error) {
				t.Fatal("a holder must not mint a service token")
				return "", nil
			}},
	} {
		if status, err := sidecar.SessionStoreStatusOf(t.Context(), endpoint, nil, clock); status != nil || !errors.Is(err, sidecar.ErrSessionStoreHosted) {
			t.Fatalf("the status of %+v: %+v, %v", endpoint, status, err)
		}
	}
	if sent := transport.sent.Load(); sent != 0 {
		t.Fatalf("%d requests sent to a hosted endpoint", sent)
	}

	world := newCommunityWorld(t)
	limit := int64(1 << 30)
	statusReads := atomic.Int32{}
	caps, err := sidecar.NewSessionCaps(&sidecar.SessionCapsArgs{
		Record: world.record, Clock: world.clock,
		Sources: &sidecar.SessionCapSources{
			StorageLimit: func(ctx context.Context) (int64, error) {
				return limit, nil
			},
			StoreStatus: func(ctx context.Context) (*sidecar.SessionStoreStatus, error) {
				// Pro and Team: the store in use is hosted
				statusReads.Add(1)
				return nil, nil
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	state := world.check(caps)
	if state.StoreSize != "" || state.HolderId != nil || state.StorageLimit != limit || state.NetworkCap != int64(0.9*float64(limit)) ||
		state.MemberShare != 1 || state.QueuedByteCount != 0 || statusReads.Load() != 1 {
		t.Fatalf("a hosted store's caps: %+v", state)
	}
}

// A local status route. It deliberately omits Content-Length so the reader must enforce the wire limit.
type communityStatusTransport []byte

func (self communityStatusTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.Method != http.MethodGet || request.URL.Path != "/evs/v1/store/status" ||
		request.Header.Get("Authorization") != "" || request.Header.Get("Cookie") != "" {
		return nil, errors.New("unexpected holder request")
	}
	return &http.Response{StatusCode: http.StatusOK, ContentLength: -1, Body: io.NopCloser(bytes.NewReader(self)),
		Header: http.Header{"X-Urnetwork-Store-Counted": {"1"}}}, nil
}

func communityStatusEndpoint(body []byte) sidecar.StorageEndpoint {
	return sidecar.StorageEndpoint{Url: sidecar.StorageServiceUrl, PeerAuthenticated: true, Transport: communityStatusTransport(body)}
}

// An unusable status cannot release history. Repeated migrations are checked, even though the cap only reads counters.
func TestCommunitySessionCapChecksStatusWire(t *testing.T) {
	settings := sidecar.DefaultEvsSettings()
	settings.ReplyMaxByteCount = 8
	for _, body := range [][]byte{
		nil,
		{0x10, 0x00},
		{0x18, 0x03, 0x20, 0x04},
		{0x10, 0x01, 0x32, 0x01, 0x80},
		{0x10, 0x01, 0x32, 0x04, 0x0a},
		{0x10, 0x01, 0x10, 0x02, 0x10, 0x03, 0x10, 0x04, 0x10, 0x05},
	} {
		if status, err := sidecar.SessionStoreStatusOf(t.Context(), communityStatusEndpoint(body), settings, nil); status != nil ||
			!errors.Is(err, sidecar.ErrEvsReplyInvalid) {
			t.Fatalf("status %x: %+v, %v", body, status, err)
		}
	}
	// Last scalar wins, and an unknown field need not be kept.
	body := []byte{0x10, 0x01, 0x10, 0x02, 0x3a, 0x02, 'a', 'b'}
	status, err := sidecar.SessionStoreStatusOf(t.Context(), communityStatusEndpoint(body), settings, nil)
	if err != nil || status.CapBytes != 2 {
		t.Fatalf("valid status: %+v, %v", status, err)
	}
}

// Force a spill, then check both the status and the scratch cleanup on success and a broken nested message.
func TestCommunitySessionCapSpillsLargeStatus(t *testing.T) {
	store := sidecartest.NewFakeStore().Root()
	settings := sidecar.DefaultEvsSettings()
	settings.DeltaBaseMemoryByteCount = 1
	body := append([]byte{0x10, 0x64}, bytes.Repeat([]byte{0x32, 0x02, 0x18, 0x01}, 1<<16)...)
	for _, broken := range []bool{false, true} {
		if broken {
			body[len(body)-1] = 0x80
		}
		status, err := sidecar.SessionStoreStatusOf(t.Context(), communityStatusEndpoint(body), settings, nil, store)
		if broken {
			if !errors.Is(err, sidecar.ErrEvsReplyInvalid) || status != nil {
				t.Fatalf("accepted broken migration: %+v, %v", status, err)
			}
		} else if err != nil || status.CapBytes != 100 {
			t.Fatalf("spilled status: %+v, %v", status, err)
		}
		if files, err := store.List(""); err != nil || len(files) != 0 {
			t.Fatalf("leftover status chunks: %v, %v", files, err)
		}
	}
}

// Repeated rows used to expand into a full slice of protobuf messages. The probe measures just the
// consumer over an already built reply. Keep the fixture live through the last sample.
func TestCommunitySessionCapStatusWorkingSet(t *testing.T) {
	row, err := proto.Marshal(&protocol.EvsStoreStatus{
		Migrations: []*protocol.EvsStoreMigration{{MigrationId: sidecar.NewId().Bytes()}},
	})
	if err != nil {
		t.Fatal(err)
	}
	body := append([]byte{0x10, 0x64}, bytes.Repeat(row, 50000)...)
	endpoint := communityStatusEndpoint(body)
	heapprobe.Run(t, "status", func() {
		for range 16 {
			status, err := sidecar.SessionStoreStatusOf(t.Context(), endpoint, nil, nil)
			if err != nil || status.CapBytes != 100 {
				t.Fatalf("status: %+v, %v", status, err)
			}
		}
		heapprobe.Sample()
		runtime.KeepAlive(body)
	}, 4<<20)
}

// An old snapshot cannot release bodies after a permission failure, a malformed reply, or another
// holder's offline answer. The matching holder's own offline answer can use the snapshot.
func TestCommunitySessionCapReusesOnlyMatchingOfflineStatus(t *testing.T) {
	world := newCommunityWorld(t)
	store := sidecartest.NewFakeStore().Root()
	world.check(world.caps(store))
	unexpected := errors.New("holder refused this caller")
	for _, cause := range []error{
		unexpected, sidecar.ErrEvsReplyInvalid, &sidecar.EvsHolderOfflineError{HolderId: sidecar.NewId()},
	} {
		caps, err := sidecar.NewSessionCaps(&sidecar.SessionCapsArgs{
			Record: world.record, Store: store, Clock: world.clock,
			Sources: &sidecar.SessionCapSources{
				StorageLimit: func(context.Context) (int64, error) {
					t.Fatal("read a hosted limit for an unavailable Community store")
					return 0, nil
				},
				StoreStatus: func(context.Context) (*sidecar.SessionStoreStatus, error) {
					return &sidecar.SessionStoreStatus{HolderId: world.holder.holderId, StoreMode: sidecar.StorageModeNetwork,
						StoreGenesisSha256: world.genesis}, cause
				},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		state, err := caps.Check(t.Context())
		if !errors.Is(err, cause) || state == nil || !state.StatusUnavailable || !caps.Capped() {
			t.Fatalf("applied an earlier status after %v: %+v, %v", cause, state, err)
		}
		view, err := sidecar.NewSessionStorage(&sidecar.SessionStorageArgs{Record: world.record, Caps: caps})
		if err != nil {
			t.Fatal(err)
		}
		if sizes, err := view.Sizes(t.Context(), nil); sizes != nil || !errors.Is(err, cause) {
			t.Fatalf("exposed a cached view after %v: %+v, %v", cause, sizes, err)
		}
	}
	world.holder.away.Store(true)
	if state := world.check(world.caps(store)); !state.HolderAway || state.StatusUnavailable || state.Capped() {
		t.Fatalf("matching offline status: %+v", state)
	}
	world.genesis = nil
	state, err := world.caps(store).Check(t.Context())
	if err == nil || state == nil || !state.Capped() {
		t.Fatalf("missing generation: %+v, %v", state, err)
	}
}

// A syntactically valid older record with trailing whitespace beyond the bound must not open.
func TestCommunitySessionCapBoundsSavedStatus(t *testing.T) {
	world := newCommunityWorld(t)
	store := sidecartest.NewFakeStore().Root()
	world.check(world.caps(store))
	files, err := store.List("")
	if err != nil || len(files) != 1 {
		t.Fatalf("expected one saved status: %v, %v", files, err)
	}
	name := files[0].Name
	reader, err := store.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	writer, err := store.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	if _, err := io.Copy(writer, reader); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write(bytes.Repeat([]byte(" "), int(sidecar.DefaultSessionSettings().HolderStatusByteCount))); err != nil {
		t.Fatal(err)
	}
	if err := writer.Commit(); err != nil {
		t.Fatal(err)
	}
	world.holder.away.Store(true)
	state, err := world.caps(store).Check(t.Context())
	if !errors.Is(err, sidecar.ErrEvsHolderOffline) || state == nil || !state.StatusUnavailable || !state.Capped() {
		t.Fatalf("accepted an oversized saved status: %+v, %v", state, err)
	}
}

// A queue can fill between two ticks. The journal must stop creating blobs before the next tick,
// including on the first use before a usable holder snapshot exists.
func TestCommunitySessionCapChecksBetweenTicks(t *testing.T) {
	world := newCommunityWorld(t)
	caps := world.caps(nil)
	if !caps.Capped() {
		t.Fatal("released history before the first status")
	}
	if err := world.service.SetCap(1 << 20); err != nil {
		t.Fatal(err)
	}
	state := world.check(caps)
	if state.Capped() || caps.Capped() {
		t.Fatalf("empty queue: %+v", state)
	}
	world.holder.away.Store(true)
	room := state.NetworkCap - state.NetworkUsed
	world.queued.Store(room - 1)
	if caps.Capped() {
		t.Fatal("held history below the limit")
	}
	world.queued.Add(1)
	if !caps.Capped() {
		t.Fatal("queue reached the cap between ticks")
	}
	world.queued.Store(-1)
	if !caps.Capped() {
		t.Fatal("released history with an unavailable queue")
	}
	world.queued.Store(room - 1)
	world.note("The journal counts too.")
	if !caps.Capped() {
		t.Fatal("journal reached the cap between ticks")
	}
}

// The old count listed all files. A hundred and eighty thousand tiny journal records already exceed
// four MiB in names and sizes alone. Build them before the child measures the check.
func TestCommunitySessionCapJournalWorkingSet(t *testing.T) {
	world := newCommunityWorld(t)
	caps := world.caps(nil)
	state := world.check(caps)
	const count = 180000
	for seq := range count {
		file, err := world.recordStore.Create(fmt.Sprintf("journal/%032x/%020d", 1, seq))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := file.Write([]byte{0}); err != nil {
			t.Fatal(err)
		}
		if err := file.Commit(); err != nil {
			t.Fatal(err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
	}
	heapprobe.Run(t, "journal", func() {
		for range 4 {
			measured := world.check(caps)
			if measured.QueuedByteCount != state.QueuedByteCount+count {
				t.Fatalf("journal count changed: %+v, %+v", state, measured)
			}
		}
		heapprobe.Sample()
		runtime.KeepAlive(world)
	}, 4<<20)
}

// A disk sample remains usable without the startup walk. A configured cap requires evidence that
// the count includes the files present at open. An incomplete response cannot seed offline reuse.
func TestCommunitySessionCapRequiresCompleteHolderCount(t *testing.T) {
	world := newCommunityWorldBeforeCount(t)
	store := sidecartest.NewFakeStore().Root()
	if status := world.status(); status.StoreCounted || status.DiskBytes <= 0 {
		t.Fatalf("uncapped disk before recount: %+v", status)
	}
	caps := world.caps(store)
	world.check(caps)
	if err := world.service.SetCap(1 << 30); err != nil {
		t.Fatal(err)
	}
	state, err := caps.Check(t.Context())
	if !errors.Is(err, sidecar.ErrSessionStoreCounting) || state == nil || !state.StatusUnavailable || !caps.Capped() {
		t.Fatalf("partial count released history: %+v, %v", state, err)
	}
	world.holder.away.Store(true)
	state, err = world.caps(store).Check(t.Context())
	if !errors.Is(err, sidecar.ErrEvsHolderOffline) || state == nil || !state.StatusUnavailable {
		t.Fatalf("partial count became an offline quota: %+v, %v", state, err)
	}
	world.holder.away.Store(false)
	counted, err := world.service.Backend().CountBytes(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if status := world.status(); !status.StoreCounted || status.StoreBytes != counted {
		t.Fatalf("complete count %d: %+v", counted, status)
	}
	if state := world.check(caps); state.StatusUnavailable || state.Capped() {
		t.Fatalf("complete count did not release history: %+v", state)
	}
	world.holder.away.Store(true)
	if state := world.check(world.caps(store)); !state.HolderAway || state.StatusUnavailable || state.Capped() {
		t.Fatalf("offline complete count: %+v", state)
	}
}

// Fail removal before it changes the saved allowance. Replacements use the underlying store.
type communityStatusRemoveFailure struct {
	sidecar.SidecarStore
	err error
}

func (self *communityStatusRemoveFailure) Remove(name string) error {
	if name == "caps-holder-status" {
		return self.err
	}
	return self.SidecarStore.Remove(name)
}

// A new cap supersedes yesterday's disk allowance even if the store cannot unlink it.
func TestCommunitySessionCapFailedRemovalInvalidatesSavedStatus(t *testing.T) {
	world := newCommunityWorldBeforeCount(t)
	files := sidecartest.NewFakeStore()
	store := files.Root()
	world.check(world.caps(store))
	world.holder.away.Store(true)
	if state := world.check(world.caps(store)); !state.HolderAway || state.StoreSize != sidecar.SessionStoreSizeDisk || state.Capped() {
		t.Fatalf("initial offline disk allowance: %+v", state)
	}
	world.holder.away.Store(false)
	if err := world.service.SetCap(1024 * 1024 * 1024); err != nil {
		t.Fatal(err)
	}
	removeErr := errors.New("holder status removal failed")
	caps := world.caps(&communityStatusRemoveFailure{SidecarStore: store, err: removeErr})
	state, err := caps.Check(t.Context())
	if !errors.Is(err, sidecar.ErrSessionStoreCounting) || !errors.Is(err, removeErr) ||
		state == nil || !state.StatusUnavailable || !caps.Capped() {
		t.Fatalf("partial count with failed removal: %+v, %v", state, err)
	}
	world.holder.away.Store(true)
	restarted := world.caps(store)
	state, err = restarted.Check(t.Context())
	if !errors.Is(err, sidecar.ErrEvsHolderOffline) || state == nil || !state.HolderAway ||
		!state.StatusUnavailable || state.StorageLimit != -1 || !restarted.Capped() {
		t.Fatalf("restored a stale disk allowance after failed removal: %+v, %v", state, err)
	}
	// Corrupt bytes would hold history too. Require a complete marker that older readers also refuse.
	if data, ok := files.Contents("caps-holder-status"); !ok || string(data) != `{"version":1,"status":null,"invalidated":true}` {
		t.Fatal("missing explicit invalidation in the saved holder status")
	}
	world.holder.away.Store(false)
	if _, err := world.service.Backend().CountBytes(t.Context()); err != nil {
		t.Fatal(err)
	}
	if state := world.check(restarted); state.Capped() || state.StoreSize != sidecar.SessionStoreSizeCap {
		t.Fatalf("complete count did not replace invalidation: %+v", state)
	}
	world.holder.away.Store(true)
	if state := world.check(world.caps(store)); !state.HolderAway || state.Capped() || state.StoreSize != sidecar.SessionStoreSizeCap {
		t.Fatalf("offline after complete count: %+v", state)
	}
}

// With no durable operation available, report both failures and never reload the old file in this process.
func TestCommunitySessionCapFailedInvalidationHoldsHistory(t *testing.T) {
	world := newCommunityWorldBeforeCount(t)
	files := sidecartest.NewFakeStore()
	store := &communityStatusRemoveFailure{SidecarStore: files.Root(), err: errors.New("holder status removal failed")}
	world.check(world.caps(store))
	before, ok := files.Contents("caps-holder-status")
	if !ok {
		t.Fatal("missing initial disk allowance")
	}
	if err := world.service.SetCap(1024 * 1024 * 1024); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		limit      int64
		diagnostic string
	}{
		{limit: 0, diagnostic: "cannot replace saved holder status while persistence is disabled"},
		{limit: 1, diagnostic: "saved holder status exceeds its size limit"},
		{limit: sidecar.DefaultSessionSettings().HolderStatusByteCount},
	} {
		settings := sidecar.DefaultSessionSettings()
		settings.HolderStatusByteCount = test.limit
		failCommit := test.diagnostic == ""
		if failCommit {
			files.FailWritesAfter(0)
		}
		caps := world.capsWithSettings(store, settings)
		state, err := caps.Check(t.Context())
		if !errors.Is(err, sidecar.ErrSessionStoreCounting) || !errors.Is(err, store.err) ||
			errors.Is(err, sidecartest.ErrFakeStoreWriteFailed) != failCommit ||
			state == nil || !state.StatusUnavailable || !caps.Capped() {
			t.Fatalf("failed invalidation at limit %d: %+v, %v", test.limit, state, err)
		}
		if !failCommit && !strings.Contains(err.Error(), test.diagnostic) {
			t.Fatalf("missing replacement failure at limit %d: %v", test.limit, err)
		}
		if after, ok := files.Contents("caps-holder-status"); !ok || !bytes.Equal(before, after) {
			t.Fatalf("changed the saved status despite failed invalidation at limit %d", test.limit)
		}
		world.holder.away.Store(true)
		state, err = caps.Check(t.Context())
		if !errors.Is(err, sidecar.ErrEvsHolderOffline) || state == nil || !state.HolderAway ||
			!state.StatusUnavailable || !caps.Capped() {
			t.Fatalf("reloaded a stale allowance at limit %d: %+v, %v", test.limit, state, err)
		}
		world.holder.away.Store(false)
	}
}

// A confirmation removes the writer's journal documents. Until a new sample arrives
// those body bytes are still charged, even if the holder goes away and we restart.
func TestCommunitySessionCapKeepsCommittedBytesUntilNextSample(t *testing.T) {
	world := newCommunityWorld(t)
	store := sidecartest.NewFakeStore().Root()
	caps := world.caps(store)
	if err := world.service.SetCap(1 << 20); err != nil {
		t.Fatal(err)
	}
	initial := world.check(caps)
	const payload = 16 << 10
	if _, err := world.record.Writer().Append(&sidecar.RecordDraft{
		Kind: sidecar.RecordKindSessionBlob, Source: sidecar.RecordSourceObserved, Rides: true,
		Body:        &protocol.SessionBlobBody{PartSha256: bytes.Repeat([]byte{0x70}, 32), Count: 1},
		BodyContent: sidecar.BlobOf(make([]byte, payload)),
	}); err != nil {
		t.Fatal(err)
	}
	if err := world.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	world.queued.Store(initial.NetworkCap - initial.NetworkUsed - payload)
	if !caps.Capped() {
		t.Fatal("acknowledged journal bytes were spent again before a fresh holder sample")
	}
	world.holder.away.Store(true)
	restarted := world.caps(store)
	stale := world.check(restarted)
	if !stale.HolderAway || stale.NetworkUsed < initial.NetworkCap || !restarted.Capped() || stale.StatusMillis != initial.StatusMillis {
		t.Fatalf("lost committed bytes after restart: %+v", stale)
	}
	// The fixture's record stream is separate from the holder counter. A fresh
	// authoritative sample supersedes the estimate, even when the new value is lower.
	world.holder.away.Store(false)
	fresh := world.check(restarted)
	if fresh.HolderAway || fresh.NetworkUsed != initial.NetworkCap-payload || restarted.Capped() {
		t.Fatalf("a fresh sample counted the same body twice: %+v", fresh)
	}
}

// A verified disk allowance, followed by an incomplete capped sample while both durable operations fail.
func communityPendingInvalidation(t *testing.T, blockRemove bool) (*communityWorld, *sidecartest.FakeStore, *sidecar.SessionCaps, *communityStatusPublicationFault) {
	t.Helper()
	world := newCommunityWorldBeforeCount(t)
	files := sidecartest.NewFakeStore()
	store := files.Root()
	if blockRemove {
		store = &communityStatusRemoveFailure{SidecarStore: store, err: errors.New("holder status removal failed")}
	}
	fault := &communityStatusPublicationFault{SidecarStore: store}
	caps := world.caps(fault)
	if initial := world.check(caps); initial.StoreSize != sidecar.SessionStoreSizeDisk || initial.Capped() {
		t.Fatalf("initial disk allowance: %+v", initial)
	}
	before, ok := files.Contents("caps-holder-status")
	if !ok {
		t.Fatal("missing disk allowance")
	}
	if err := world.service.SetCap(1 << 30); err != nil {
		t.Fatal(err)
	}
	files.FailWritesAfter(0)
	state, err := caps.Check(t.Context())
	if !errors.Is(err, sidecar.ErrSessionStoreCounting) || !errors.Is(err, sidecartest.ErrFakeStoreWriteFailed) ||
		state == nil || !state.StatusUnavailable || !caps.Capped() {
		t.Fatalf("failed initial invalidation: %+v, %v", state, err)
	}
	if got, ok := files.Contents("caps-holder-status"); !ok || !bytes.Equal(got, before) {
		t.Fatal("the failed operations changed the old allowance")
	}
	return world, files, caps, fault
}

func communityOfflineHold(t *testing.T, caps *sidecar.SessionCaps) error {
	t.Helper()
	state, err := caps.Check(t.Context())
	if !errors.Is(err, sidecar.ErrEvsHolderOffline) || state == nil || !state.HolderAway ||
		!state.StatusUnavailable || state.StorageLimit != -1 || !caps.Capped() {
		t.Fatalf("expected an offline hold: %+v, %v", state, err)
	}
	return err
}

func TestCommunitySessionCapRetriesInvalidationForSameStore(t *testing.T) {
	world, files, caps, _ := communityPendingInvalidation(t, false)
	world.holder.away.Store(true)
	if err := communityOfflineHold(t, caps); !errors.Is(err, sidecartest.ErrFakeStoreWriteFailed) {
		t.Fatalf("missing retry error while storage was still unavailable: %v", err)
	}

	// Another generation on the same holder cannot retire this retry.
	files.FailWritesAfter(-1)
	before, ok := files.Contents("caps-holder-status")
	if !ok {
		t.Fatal("the persistent fault unexpectedly removed the allowance")
	}
	world.genesis[0]++
	communityOfflineHold(t, caps)
	if after, ok := files.Contents("caps-holder-status"); !ok || !bytes.Equal(before, after) {
		t.Fatal("the retry ran for a different store")
	}
	world.genesis[0]--
	communityOfflineHold(t, caps)
	if _, ok := files.Contents("caps-holder-status"); ok {
		t.Fatal("the recovered store still holds the stale allowance")
	}
	communityOfflineHold(t, world.caps(files.Root()))
}

func TestCommunitySessionCapRetriesInvalidationByReplacement(t *testing.T) {
	world, files, caps, _ := communityPendingInvalidation(t, true)
	world.holder.away.Store(true)
	files.FailWritesAfter(-1)
	communityOfflineHold(t, caps)
	if data, ok := files.Contents("caps-holder-status"); !ok || string(data) != `{"version":1,"status":null,"invalidated":true}` {
		t.Fatal("a recovered replacement did not invalidate the allowance")
	}
	files.FailWritesAfter(0)
	if err := communityOfflineHold(t, caps); errors.Is(err, sidecartest.ErrFakeStoreWriteFailed) {
		t.Fatalf("retried after the marker committed: %v", err)
	}
	communityOfflineHold(t, world.caps(files.Root()))
}

func TestCommunitySessionCapNewCountSupersedesInvalidationRetry(t *testing.T) {
	world, files, caps, _ := communityPendingInvalidation(t, false)
	if _, err := world.service.Backend().CountBytes(t.Context()); err != nil {
		t.Fatal(err)
	}
	// The live sample is usable, but its first save also fails.
	state, err := caps.Check(t.Context())
	if !errors.Is(err, sidecartest.ErrFakeStoreWriteFailed) || state == nil || state.StatusUnavailable ||
		state.StoreSize != sidecar.SessionStoreSizeCap || state.Capped() {
		t.Fatalf("new count during storage failure: %+v, %v", state, err)
	}
	world.holder.away.Store(true)
	files.FailWritesAfter(-1)
	if state := world.check(caps); !state.HolderAway || state.StoreSize != sidecar.SessionStoreSizeCap || state.Capped() {
		t.Fatalf("the retry discarded a newer live sample: %+v", state)
	}
	files.FailWritesAfter(0)
	for _, check := range []*sidecar.SessionCaps{caps, world.caps(files.Root())} {
		if state := world.check(check); !state.HolderAway || state.StoreSize != sidecar.SessionStoreSizeCap ||
			state.StorageLimit != 1<<30 || state.Capped() {
			t.Fatalf("the retry lost the newer durable sample: %+v", state)
		}
	}
}

// Model a caller receiving an error after a new name or an unlink is visible. The fake
// store cannot model which version would survive a power cut.
type communityStatusPublicationFault struct {
	sidecar.SidecarStore
	beforeCreate error
	afterCommit  error
	afterRemove  error
	removals     int
}

type communityStatusPublishedWriter struct {
	sidecar.SidecarStoreWriter
	err error
}

func (self *communityStatusPublicationFault) Create(name string) (sidecar.SidecarStoreWriter, error) {
	if name == "caps-holder-status" && self.beforeCreate != nil {
		return nil, self.beforeCreate
	}
	writer, err := self.SidecarStore.Create(name)
	if err != nil || name != "caps-holder-status" || self.afterCommit == nil {
		return writer, err
	}
	return &communityStatusPublishedWriter{SidecarStoreWriter: writer, err: self.afterCommit}, nil
}

func (self *communityStatusPublishedWriter) Commit() error {
	if err := self.SidecarStoreWriter.Commit(); err != nil {
		return err
	}
	return self.err
}

func (self *communityStatusPublicationFault) Remove(name string) error {
	if name != "caps-holder-status" {
		return self.SidecarStore.Remove(name)
	}
	self.removals++
	if err := self.SidecarStore.Remove(name); err != nil {
		return err
	}
	return self.afterRemove
}

// The visible slot can still hold A or already show B after a failed save. An incomplete
// count at B must leave history held at both stores until the file has been retired.
func TestCommunitySessionCapRetriesAcrossIncompleteStores(t *testing.T) {
	for _, published := range []bool{false, true} {
		world, files, caps, fault := communityPendingInvalidation(t, false)
		before, _ := files.Contents("caps-holder-status")
		world.genesis[0]++
		if published {
			if err := world.service.SetCap(0); err != nil {
				t.Fatal(err)
			}
			// Only the first publication succeeds. Its error and the following failed
			// removal and marker replacement leave B visible with A still uncertain.
			files.FailWritesAfter(1)
			fault.afterCommit = errors.New("directory sync failed after replacement")
			state, err := caps.Check(t.Context())
			if !errors.Is(err, fault.afterCommit) || state == nil || state.StoreSize != sidecar.SessionStoreSizeDisk {
				t.Fatalf("visible replacement: %+v, %v", state, err)
			}
			fault.afterCommit = nil
			files.FailWritesAfter(0)
			if err := world.service.SetCap(1 << 30); err != nil {
				t.Fatal(err)
			}
		}
		state, err := caps.Check(t.Context())
		if !errors.Is(err, sidecar.ErrSessionStoreCounting) || !errors.Is(err, sidecartest.ErrFakeStoreWriteFailed) ||
			state == nil || !state.StatusUnavailable || !caps.Capped() {
			t.Fatalf("second incomplete store: %+v, %v", state, err)
		}
		if visible, ok := files.Contents("caps-holder-status"); !ok || bytes.Equal(visible, before) == published {
			t.Fatalf("unexpected visible contents after publication %t", published)
		}
		world.holder.away.Store(true)
		world.genesis[0]--
		files.FailWritesAfter(-1)
		communityOfflineHold(t, caps)
		if _, ok := files.Contents("caps-holder-status"); ok {
			t.Fatalf("uncertain file survived recovery after publication %t", published)
		}
		communityOfflineHold(t, world.caps(files.Root()))
		world.genesis[0]++
		communityOfflineHold(t, world.caps(files.Root()))
	}
}

// A newer complete sample at another store remains usable only at that store. Rewriting
// it durably also retires uncertainty about the older allowance.
func TestCommunitySessionCapRetryKeepsOtherStoreSample(t *testing.T) {
	world, files, caps, _ := communityPendingInvalidation(t, false)
	world.genesis[0]++
	if _, err := world.service.Backend().CountBytes(t.Context()); err != nil {
		t.Fatal(err)
	}
	state, err := caps.Check(t.Context())
	if !errors.Is(err, sidecartest.ErrFakeStoreWriteFailed) || state == nil || state.StatusUnavailable ||
		state.StoreSize != sidecar.SessionStoreSizeCap || state.Capped() {
		t.Fatalf("second store's usable sample: %+v, %v", state, err)
	}
	world.holder.away.Store(true)
	files.FailWritesAfter(-1)
	// A failed save of a good sample at B does not mark a third store as affected.
	before, ok := files.Contents("caps-holder-status")
	if !ok {
		t.Fatal("missing unresolved allowance")
	}
	world.genesis[0]++
	communityOfflineHold(t, caps)
	if got, ok := files.Contents("caps-holder-status"); !ok || !bytes.Equal(got, before) {
		t.Fatal("an unrelated store triggered recovery")
	}
	world.genesis[0] -= 2
	communityOfflineHold(t, caps)
	communityOfflineHold(t, world.caps(files.Root()))
	files.FailWritesAfter(0)
	world.genesis[0]++
	for _, check := range []*sidecar.SessionCaps{caps, world.caps(files.Root())} {
		if state := world.check(check); !state.HolderAway || state.StoreSize != sidecar.SessionStoreSizeCap || state.Capped() {
			t.Fatalf("lost the second store's sample: %+v", state)
		}
	}
}

func TestCommunitySessionCapRetriesAfterVisibleUnlink(t *testing.T) {
	world, files, caps, fault := communityPendingInvalidation(t, false)
	world.holder.away.Store(true)
	files.FailWritesAfter(1)
	fault.afterRemove = errors.New("directory sync failed after unlink")
	if err := communityOfflineHold(t, caps); !errors.Is(err, fault.afterRemove) || !errors.Is(err, sidecartest.ErrFakeStoreWriteFailed) {
		t.Fatalf("missing unlink or replacement failure: %v", err)
	}
	if _, ok := files.Contents("caps-holder-status"); ok {
		t.Fatal("the interrupted unlink did not remove the visible file")
	}
	removed := fault.removals
	fault.afterRemove = nil
	files.FailWritesAfter(-1)
	communityOfflineHold(t, caps)
	communityOfflineHold(t, caps)
	if fault.removals != removed+1 {
		t.Fatalf("expected one durable retry of the absent name, got %d", fault.removals-removed)
	}
}

func TestCommunitySessionCapRetiresExpiredFileWithLimitedPersistence(t *testing.T) {
	for _, limit := range []int64{0, 1} {
		world := newCommunityWorldBeforeCount(t)
		files := sidecartest.NewFakeStore()
		world.check(world.caps(files.Root()))
		settings := sidecar.DefaultSessionSettings()
		settings.HolderStatusByteCount = limit
		caps := world.capsWithSettings(files.Root(), settings)
		if err := world.service.SetCap(1 << 30); err != nil {
			t.Fatal(err)
		}
		files.FailWritesAfter(0)
		if state, err := caps.Check(t.Context()); !errors.Is(err, sidecar.ErrSessionStoreCounting) ||
			!errors.Is(err, sidecartest.ErrFakeStoreWriteFailed) || state == nil || !state.Capped() {
			t.Fatalf("initial failed invalidation with limit %d: %+v, %v", limit, state, err)
		}
		if _, err := world.service.Backend().CountBytes(t.Context()); err != nil {
			t.Fatal(err)
		}
		state, err := caps.Check(t.Context())
		if !errors.Is(err, sidecartest.ErrFakeStoreWriteFailed) || state == nil || state.Capped() ||
			state.StoreSize != sidecar.SessionStoreSizeCap {
			t.Fatalf("new sample with limit %d: %+v, %v", limit, state, err)
		}
		world.holder.away.Store(true)
		files.FailWritesAfter(-1)
		state, err = caps.Check(t.Context())
		if (err != nil) != (limit > 0) || state == nil || !state.HolderAway || state.Capped() ||
			state.StoreSize != sidecar.SessionStoreSizeCap {
			t.Fatalf("live sample lost with limit %d: %+v, %v", limit, state, err)
		}
		if _, ok := files.Contents("caps-holder-status"); ok {
			t.Fatalf("stale file still present at limit %d", limit)
		}
		communityOfflineHold(t, world.caps(files.Root()))
	}
}

// Removal can recover before Create or Commit. Check both the fresh sample and its
// later offline retry, with a save failure before publication or just after it.
func TestCommunitySessionCapRecoversRemovalDuringSaveFailure(t *testing.T) {
	for _, offline := range []bool{false, true} {
		for _, published := range []bool{false, true} {
			world, files, caps, fault := communityPendingInvalidation(t, false)
			world.genesis[0]++
			if _, err := world.service.Backend().CountBytes(t.Context()); err != nil {
				t.Fatal(err)
			}
			saveErr := errors.New("cannot finish saving the new sample")
			if !published {
				fault.beforeCreate = saveErr
			}
			if offline {
				// The first live save and fallback removal still fail together.
				state, err := caps.Check(t.Context())
				if !errors.Is(err, sidecartest.ErrFakeStoreWriteFailed) || (!published && !errors.Is(err, saveErr)) ||
					state == nil || state.StoreSize != sidecar.SessionStoreSizeCap || state.Capped() {
					t.Fatalf("both operations unavailable: %+v, %v", state, err)
				}
				world.holder.away.Store(true)
			}
			files.FailWritesAfter(-1)
			if published {
				fault.afterCommit = saveErr
			}
			removals := fault.removals
			state, err := caps.Check(t.Context())
			if !errors.Is(err, saveErr) || state == nil || state.HolderAway != offline || state.Capped() ||
				state.StoreSize != sidecar.SessionStoreSizeCap || caps.Capped() {
				t.Fatalf("save failure with removal restored, offline %t, published %t: %+v, %v", offline, published, state, err)
			}
			if _, ok := files.Contents("caps-holder-status"); ok || fault.removals != removals+1 {
				t.Fatalf("the uncertain file survived, offline %t, published %t", offline, published)
			}
			world.holder.away.Store(true)
			if state := world.check(caps); !state.HolderAway || state.StoreSize != sidecar.SessionStoreSizeCap ||
				state.Capped() || fault.removals != removals+1 {
				t.Fatalf("the durable removal lost the live sample or retried: %+v", state)
			}
			world.genesis[0]--
			communityOfflineHold(t, world.caps(files.Root()))
		}
	}
}
