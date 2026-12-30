//go:build !sidecar_http

// record_writer.go's Append on sidecartest's store, streams, authorization state and run files, with an in-memory
// spool: Append returning with evs down, the journal then draining in seq order; a locked daemon's drafts spooled and
// sealed at unlock in capture order, and once each across a kill mid-drain; taint from the run's fsync on and never
// back, a missing run and an unbound session tainted; kinds no personal log holds refused; a sidecar with no author
// spooling with no_vault counted; a planned push resent unchanged after a kill. External, since sidecartest imports
// the root, and off the sidecar_http leg, whose root lacks what sidecartest's engine suites link.

package sidecar_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// §16.7's spool as the writer sees it: Append keeps records whether locked or not, and Drain, refused while locked,
// hands taint records first and then the rest in capture order. Rewind puts back what a kill before the drain's cursor
// would deliver again.
type testRecordSpool struct {
	stateLock sync.Mutex
	locked    bool
	full      bool
	segmentId sidecar.Id
	nextIndex uint64
	waiting   []*testRecordSpooled
	consumed  []*testRecordSpooled
	// Drain calls, refused or not
	drainCount int
}

type testRecordSpooled struct {
	id     sidecar.SpoolRecordId
	record *sidecar.SpoolRecord
}

func newTestRecordSpool() *testRecordSpool {
	return &testRecordSpool{segmentId: sidecar.NewId()}
}

func (self *testRecordSpool) Append(record *sidecar.SpoolRecord) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.full {
		return sidecar.ErrSpoolFull
	}
	id := sidecar.SpoolRecordId{SegmentId: self.segmentId, Index: self.nextIndex}
	self.nextIndex += 1
	self.waiting = append(self.waiting, &testRecordSpooled{
		id:     id,
		record: &sidecar.SpoolRecord{Kind: record.Kind, RunId: record.RunId, Bytes: bytes.Clone(record.Bytes)},
	})
	return nil
}

func (self *testRecordSpool) Drain(ctx context.Context, consume func(id sidecar.SpoolRecordId, record *sidecar.SpoolRecord) error) error {
	ordered := func() []*testRecordSpooled {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.drainCount += 1
		if self.locked {
			return nil
		}
		ordered := []*testRecordSpooled{}
		for _, spooled := range self.waiting {
			if spooled.record.Kind == sidecar.SpoolRecordTaint {
				ordered = append(ordered, spooled)
			}
		}
		for _, spooled := range self.waiting {
			if spooled.record.Kind != sidecar.SpoolRecordTaint {
				ordered = append(ordered, spooled)
			}
		}
		return ordered
	}()
	if ordered == nil && self.isLocked() {
		return fmt.Errorf("spool: %w", sidecar.ErrSidecarStoreLocked)
	}
	for _, spooled := range ordered {
		if err := consume(spooled.id, spooled.record); err != nil {
			return err
		}
		self.stateLock.Lock()
		self.waiting = slices.DeleteFunc(self.waiting, func(waiting *testRecordSpooled) bool { return waiting == spooled })
		self.consumed = append(self.consumed, spooled)
		self.stateLock.Unlock()
	}
	return nil
}

func (self *testRecordSpool) Read(visit func(id sidecar.SpoolRecordId, record *sidecar.SpoolRecord) error) error {
	self.stateLock.Lock()
	waiting := slices.Clone(self.waiting)
	isLocked := self.locked
	self.stateLock.Unlock()
	if isLocked {
		return fmt.Errorf("spool: %w", sidecar.ErrSidecarStoreLocked)
	}
	for _, spooled := range waiting {
		if spooled.record.Kind == sidecar.SpoolRecordCapture {
			if err := visit(spooled.id, spooled.record); err != nil {
				return err
			}
		}
	}
	return nil
}

func (self *testRecordSpool) isLocked() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.locked
}

func (self *testRecordSpool) setLocked(locked bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.locked = locked
}

// Puts the last count records drained back in front, as a kill before the drain's cursor passed them would.
func (self *testRecordSpool) rewind(count int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	back := self.consumed[len(self.consumed)-count:]
	self.consumed = self.consumed[:len(self.consumed)-count]
	self.waiting = append(slices.Clone(back), self.waiting...)
}

func (self *testRecordSpool) waitingCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.waiting)
}

// evs as a device reaches it, which a test can take down, or stop from answering a listing, or have lose the outcome of a push it committed, and which
// keeps every push and deposit it was handed.
type testRecordStreamsTap struct {
	sidecar.RecordStreams

	stateLock       sync.Mutex
	down            bool
	stalled         bool
	loseNextOutcome bool
	// repos that take no push while evs answers all else, each log's push being its own
	refusedRepoIds map[sidecar.Id]bool
	// what the next pushes are answered with, one each in turn, before any reaches evs again
	refusals []error
	pushes   []*sidecar.RecordStreamPush
	deposits []*sidecar.RecordStreamDeposit
	// what the device does while a push of it is under way, nil for nothing
	pushing func(repoId sidecar.Id)
	// what happens in the world just before a listing of a repo's streams answers, nil for nothing
	listing func(repoId sidecar.Id)
}

var errTestRecordEvsDown = errors.New("evs unreachable")

func (self *testRecordStreamsTap) isDown() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.down
}

func (self *testRecordStreamsTap) setDown(down bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.down = down
}

// Whether repoId's pushes are refused.
func (self *testRecordStreamsTap) refusesRepo(repoId sidecar.Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.refusedRepoIds[repoId]
}

// Has repoId's pushes refused, or taken again.
func (self *testRecordStreamsTap) setRepoRefused(repoId sidecar.Id, refused bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.refusedRepoIds == nil {
		self.refusedRepoIds = map[sidecar.Id]bool{}
	}
	self.refusedRepoIds[repoId] = refused
}

// Has the next pushes answered with refusals, one each in turn, and none after them.
func (self *testRecordStreamsTap) refuseNext(refusals ...error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.refusals = refusals
}

// The answer to the push under way in place of evs's own, nil for none.
func (self *testRecordStreamsTap) nextRefusal() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(self.refusals) == 0 {
		return nil
	}
	refusal := self.refusals[0]
	self.refusals = self.refusals[1:]
	return refusal
}

// Whether a listing gets no answer now.
func (self *testRecordStreamsTap) isStalled() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.stalled
}

// Has listings go unanswered, or answered again.
func (self *testRecordStreamsTap) setStalled(stalled bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.stalled = stalled
}

func (self *testRecordStreamsTap) loseOutcome() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	lose := self.loseNextOutcome
	self.loseNextOutcome = false
	return lose
}

func (self *testRecordStreamsTap) Append(ctx context.Context, repoId sidecar.Id, push *sidecar.RecordStreamPush) (*sidecar.RecordStreamCommit, error) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.pushes = append(self.pushes, push)
	}()
	if self.isDown() || self.refusesRepo(repoId) {
		return nil, errTestRecordEvsDown
	}
	if err := self.nextRefusal(); err != nil {
		return nil, err
	}
	if self.pushing != nil {
		self.pushing(repoId)
	}
	commit, err := self.RecordStreams.Append(ctx, repoId, push)
	if err == nil && self.loseOutcome() {
		return nil, errTestRecordEvsDown
	}
	return commit, err
}

func (self *testRecordStreamsTap) Deposit(ctx context.Context, repoId sidecar.Id, deposit *sidecar.RecordStreamDeposit) (*sidecar.RecordStreamCommit, error) {
	// the batch is lent for this call alone, so what the tap keeps is a copy of it
	batch, err := sidecar.RecordStreamBytes(deposit.Batch)
	if err != nil {
		return nil, err
	}
	kept := *deposit
	kept.Batch = sidecar.BlobOf(batch)
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.deposits = append(self.deposits, &kept)
	}()
	if self.isDown() {
		return nil, errTestRecordEvsDown
	}
	commit, err := self.RecordStreams.Deposit(ctx, repoId, deposit)
	if err == nil && self.loseOutcome() {
		return nil, errTestRecordEvsDown
	}
	return commit, err
}

// Sets what runs with each listing of a repo's streams.
func (self *testRecordStreamsTap) setListing(listing func(repoId sidecar.Id)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.listing = listing
}

func (self *testRecordStreamsTap) Streams(ctx context.Context, repoId sidecar.Id) ([]*sidecar.RecordStreamHead, error) {
	listing := func() func(repoId sidecar.Id) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.listing
	}()
	if listing != nil {
		listing(repoId)
	}
	if self.isStalled() {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if self.isDown() {
		return nil, errTestRecordEvsDown
	}
	return self.RecordStreams.Streams(ctx, repoId)
}

func (self *testRecordStreamsTap) ReadStream(ctx context.Context, repoId sidecar.Id, writerSidecarId sidecar.Id, afterVersion uint64) ([]*sidecar.RecordStreamVersion, error) {
	if self.isDown() {
		return nil, errTestRecordEvsDown
	}
	return self.RecordStreams.ReadStream(ctx, repoId, writerSidecarId, afterVersion)
}

func (self *testRecordStreamsTap) pushCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.pushes)
}

// A personal network with one member and its vault, on one clock.
type testRecordWorld struct {
	t        *testing.T
	clock    *sidecartest.FakeClock
	streams  *sidecartest.FakeRecordStreams
	auth     *sidecartest.FakeRecordAuth
	runs     *sidecartest.FakeRunView
	memberId sidecar.Id
	vaultId  sidecar.Id
	fixture  *sidecartest.FakeRecordAuthFixture
	readerId sidecar.Id
}

func newTestRecordWorld(t *testing.T) *testRecordWorld {
	t.Helper()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	streams := sidecartest.NewFakeRecordStreams(clock, nil, nil)
	vaultId, err := streams.NewRepo(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	memberId := sidecar.NewId()
	readerId := sidecar.NewId()
	if err := streams.Grant(vaultId, readerId, sidecartest.RecordStreamsScope{Read: true}); err != nil {
		t.Fatal(err)
	}
	world := &testRecordWorld{
		t:        t,
		clock:    clock,
		streams:  streams,
		auth:     sidecartest.NewFakeRecordAuth(),
		runs:     sidecartest.NewFakeRunView(),
		memberId: memberId,
		vaultId:  vaultId,
		readerId: readerId,
		fixture: &sidecartest.FakeRecordAuthFixture{
			IdentityKeys: map[sidecar.Id][]byte{},
			Members:      map[sidecar.Id]sidecar.Id{},
			Sponsors:     map[sidecar.Id]sidecar.Id{},
			Repos:        map[sidecar.Id]*sidecartest.FakeRecordRepoAuth{vaultId: {Readers: []sidecar.Id{readerId}}},
			Vaults:       map[sidecar.Id]sidecar.Id{memberId: vaultId},
		},
	}
	world.publish()
	return world
}

// Appends the fixture as the log's next position.
func (self *testRecordWorld) publish() {
	self.fixture.TimeMillis = self.clock.Now().UnixMilli()
	self.auth.Append(self.fixture)
}

// One device of the world's member: consented, it writes its own stream of the vault; not, it deposits there.
type testRecordDevice struct {
	t         *testing.T
	world     *testRecordWorld
	sidecarId sidecar.Id
	key       ed25519.PrivateKey
	files     *sidecartest.FakeStore
	store     sidecar.SidecarStore
	spool     *testRecordSpool
	tap       *testRecordStreamsTap
	settings  *sidecar.SidecarRecordSettings
	// Sidecar.SignProvenance's stand-in, nil for a device with no agent subkeys (record_agent_body_test.go)
	signProvenance sidecar.RecordAgentEntrySignFunction
	// the record's randomness, nil for the system's (record_retention_test.go)
	random io.Reader
	// the rights it judges by, nil for the world's (record_ingest_unjudged_test.go, record_unchecked_test.go)
	auth func() sidecar.RecordAuthView
	// this device's own clock, nil for the world's
	clock sidecar.Clock

	stateLock sync.Mutex
	// called each time this device's record asks for the authorization, before it is answered, nil for never
	asked  func()
	locked bool
	// whether the store locks for the one signature of body, nil for never
	locks  func(body []byte) bool
	gaps   []string
	alarms []*sidecar.RecordAlarm
}

func (self *testRecordWorld) device(consented bool) *testRecordDevice {
	self.t.Helper()
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		self.t.Fatal(err)
	}
	files := sidecartest.NewFakeStore()
	store, err := files.Root().Directory("record", "record")
	if err != nil {
		self.t.Fatal(err)
	}
	device := &testRecordDevice{
		t:         self.t,
		world:     self,
		sidecarId: sidecar.NewId(),
		key:       key,
		files:     files,
		store:     store,
		spool:     newTestRecordSpool(),
		settings:  sidecar.DefaultSidecarSettings().Record,
	}
	// the notice of a pass that stands is a second timer on the world's clock while a pass runs, which a test that
	// waits for the loop's own would take for it; record_hold_test.go tests the notice
	device.settings.HoldNoticeAfter = 0
	device.tap = &testRecordStreamsTap{RecordStreams: self.streams.For(device.sidecarId)}
	self.fixture.IdentityKeys[device.sidecarId] = sidecartest.IdentityPublicKeyOf(key)
	self.fixture.Members[device.sidecarId] = self.memberId
	repo := self.fixture.Repos[self.vaultId]
	scope := sidecartest.RecordStreamsScope{Read: true, Deposit: true}
	if consented {
		repo.Readers = append(repo.Readers, device.sidecarId)
		repo.Writers = append(repo.Writers, device.sidecarId)
		repo.Consented = append(repo.Consented, device.sidecarId)
		scope.Write = true
	} else {
		repo.Depositors = append(repo.Depositors, device.sidecarId)
		scope.Read = false
	}
	if err := self.streams.Grant(self.vaultId, device.sidecarId, scope); err != nil {
		self.t.Fatal(err)
	}
	self.publish()
	return device
}

// Sidecar.Sign with this device's key, or ErrSidecarStoreLocked while it is locked.
func (self *testRecordDevice) sign(purpose string, signedType bridge.SignedType, body []byte, agentId *sidecar.Id) (*bridge.Signed, error) {
	self.stateLock.Lock()
	locked := self.locked || self.locks != nil && self.locks(body)
	self.stateLock.Unlock()
	if locked {
		return nil, fmt.Errorf("sign: %w", sidecar.ErrSidecarStoreLocked)
	}
	return &bridge.Signed{
		Body:      bytes.Clone(body),
		SignerId:  self.sidecarId.Bytes(),
		Signature: sidecartest.SigningKeyOf(self.key).Sign(purpose, signedType, body),
		Type:      uint32(signedType),
	}, nil
}

// The world's authorization as this device's record asks for it.
func (self *testRecordDevice) authorization() sidecar.RecordAuthView {
	asked := func() func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.asked
	}()
	if asked != nil {
		asked()
	}
	if self.auth != nil {
		return self.auth()
	}
	return self.world.auth.Tip()
}

func (self *testRecordDevice) setAsked(asked func()) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.asked = asked
}

func (self *testRecordDevice) setLocked(locked bool) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.locked = locked
	}()
	self.spool.setLocked(locked)
}

func (self *testRecordDevice) takeGaps() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	gaps := self.gaps
	self.gaps = nil
	return gaps
}

// One process's life of this device's record, over what its store holds now.
func (self *testRecordDevice) open() *sidecar.SidecarRecord {
	self.t.Helper()
	record := self.cold()
	if err := record.PrepareDirectWrites(self.t.Context()); err != nil {
		self.t.Fatal(err)
	}
	return record
}

// A new life before the direct writer has reconciled its stream.
func (self *testRecordDevice) cold() *sidecar.SidecarRecord {
	self.t.Helper()
	clock := self.clock
	if clock == nil {
		clock = self.world.clock
	}
	record, err := sidecar.NewSidecarRecord(&sidecar.SidecarRecordArgs{
		SidecarId:         self.sidecarId,
		IdentityPublicKey: sidecartest.IdentityPublicKeyOf(self.key),
		Store:             self.store,
		Sign:              self.sign,
		Spool:             self.spool,
		Runs:              self.world.runs,
		Gap: func(runId sidecar.Id, code string) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.gaps = append(self.gaps, runId.String()+" "+code)
		},
		Streams: self.tap,
		Auth:    self.authorization,
		Alarm: func(alarm *sidecar.RecordAlarm) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.alarms = append(self.alarms, alarm)
		},
		Clock:          clock,
		Settings:       self.settings,
		SignProvenance: self.signProvenance,
		Random:         self.random,
	})
	if err != nil {
		self.t.Fatal(err)
	}
	return record
}

// A note an agent files in run, nil for none.
func testRecordNote(runId *sidecar.Id, text string) *sidecar.RecordDraft {
	return &sidecar.RecordDraft{
		Kind:   sidecar.RecordKindNote,
		Source: sidecar.RecordSourceAgent,
		RunId:  runId,
		Body:   &protocol.CoordinationBody{Text: text},
	}
}

// Appends a draft that must take, answering its one ref.
func testRecordAppend(t *testing.T, record *sidecar.SidecarRecord, draft *sidecar.RecordDraft) *sidecar.RecordEntryRef {
	t.Helper()
	refs, err := record.Writer().Append(draft)
	if err != nil {
		t.Fatal(err)
	}
	if len(refs) != 1 {
		t.Fatalf("%d refs for one draft", len(refs))
	}
	return refs[0]
}

// One entry as a reader of the vault finds it in a writer's stream: where it sits, its header, and its body opened
// with its slot row.
type testRecordStored struct {
	version  uint64
	path     string
	slotId   sidecar.Id
	keyIndex uint32
	entry    *protocol.RecordEntry
	header   *protocol.RecordHeader
	body     []byte
}

// Every entry of writerId's stream in the vault, in push order, each body opened.
func (self *testRecordWorld) storedEntries(writerId sidecar.Id) []*testRecordStored {
	self.t.Helper()
	reader := self.streams.For(self.readerId)
	versions, err := reader.ReadStream(self.t.Context(), self.vaultId, writerId, 0)
	if err != nil {
		self.t.Fatal(err)
	}
	stored := []*testRecordStored{}
	for _, version := range versions {
		slot, err := reader.ReadSlot(self.t.Context(), self.vaultId, version.SlotId)
		if err != nil {
			self.t.Fatal(err)
		}
		for _, streamEntry := range version.Entries {
			entry := &protocol.RecordEntry{}
			if err := proto.Unmarshal(recordEvsWorldEntryBytes(self.t, streamEntry), entry); err != nil {
				self.t.Fatal(err)
			}
			header, err := sidecar.ParseStoredRecordHeader(entry.GetHeader().GetBody())
			if err != nil {
				self.t.Fatal(err)
			}
			item := &testRecordStored{
				version:  version.Version,
				path:     streamEntry.Path,
				slotId:   sidecar.Id(entry.GetKeySlotId()),
				keyIndex: entry.GetKeyIndex(),
				entry:    entry,
				header:   header.Header,
			}
			for _, row := range slot.Rows {
				if row.KeyIndex == entry.GetKeyIndex() {
					key, salt, err := sidecar.RecordSlotRowSplit(row.Row)
					if err != nil {
						self.t.Fatal(err)
					}
					sealed := entry.GetSealedBody()
					if entry.GetBodyApart() {
						path := "s/" + strings.TrimPrefix(streamEntry.Path, "e/")
						file, err := reader.ReadBody(self.t.Context(), self.vaultId, writerId, version.Version, path)
						if err != nil {
							self.t.Fatal(err)
						}
						sealed, err = io.ReadAll(file.Reader())
						if err = errors.Join(err, file.Close()); err != nil {
							self.t.Fatal(err)
						}
					}
					body, err := sidecar.RecordOpen(header, sealed, key, salt)
					if err != nil {
						self.t.Fatal(err)
					}
					item.body = body
				}
			}
			stored = append(stored, item)
		}
	}
	return stored
}

// The note texts of entries, in order.
func testRecordTexts(t *testing.T, stored []*testRecordStored) []string {
	t.Helper()
	texts := []string{}
	for _, item := range stored {
		body := &protocol.CoordinationBody{}
		if err := proto.Unmarshal(item.body, body); err != nil {
			t.Fatal(err)
		}
		texts = append(texts, body.GetText())
	}
	return texts
}

// Append is durable in the journal with evs down: each entry has its seq, nothing reached evs, and once evs is back
// a flush carries them in seq order and leaves no journal record behind.
func TestRecordWriterAppendReturnsWithEvsDown(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	record := device.open()
	device.tap.setDown(true)
	for index := range 3 {
		ref := testRecordAppend(t, record, testRecordNote(nil, fmt.Sprintf("note %d", index)))
		if ref.Spooled || ref.LogId != world.vaultId || ref.Seq != uint64(index+1) {
			t.Fatalf("entry %d: %+v", index, ref)
		}
	}
	if err := record.Flush(t.Context()); err == nil {
		t.Fatal("a flush with evs down reported every entry sent")
	}
	if stored := world.storedEntries(device.sidecarId); len(stored) != 0 {
		t.Fatalf("%d entries reached evs while it was down", len(stored))
	}
	device.tap.setDown(false)
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	stored := world.storedEntries(device.sidecarId)
	if got := testRecordTexts(t, stored); !slices.Equal(got, []string{"note 0", "note 1", "note 2"}) {
		t.Fatalf("the stream holds %v", got)
	}
	for index, item := range stored {
		if item.header.GetSeq() != uint64(index+1) || item.path != fmt.Sprintf("e/0/0/%d", index+1) {
			t.Errorf("entry %d is seq %d at %s", index, item.header.GetSeq(), item.path)
		}
	}
	logIds, err := sidecar.NewRecordChainStore(device.store, device.sidecarId).PendingLogIds()
	if err != nil || len(logIds) != 0 {
		t.Errorf("journal records left for %v: %v", logIds, err)
	}
}

// A locked daemon spools its drafts unsealed; at unlock the next Append seals them first, in capture order, each with
// its capture time, and then itself.
func TestRecordWriterSealsTheSpoolInCaptureOrderAfterUnlock(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	record := device.open()
	device.setLocked(true)
	captureMillis := []int64{}
	for index := range 3 {
		captureMillis = append(captureMillis, world.clock.Now().UnixMilli())
		ref := testRecordAppend(t, record, testRecordNote(nil, fmt.Sprintf("locked %d", index)))
		if !ref.Spooled {
			t.Fatalf("a locked draft was not spooled: %+v", ref)
		}
		world.clock.Advance(time.Second)
	}
	device.setLocked(false)
	ref := testRecordAppend(t, record, testRecordNote(nil, "unlocked"))
	if ref.Spooled || ref.Seq != 4 {
		t.Fatalf("the first draft after unlock: %+v", ref)
	}
	if count := device.spool.waitingCount(); count != 0 {
		t.Fatalf("%d records left in the spool", count)
	}
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	stored := world.storedEntries(device.sidecarId)
	if got := testRecordTexts(t, stored); !slices.Equal(got, []string{"locked 0", "locked 1", "locked 2", "unlocked"}) {
		t.Fatalf("the stream holds %v", got)
	}
	for index, millis := range captureMillis {
		if stored[index].header.GetTimeMillis() != millis {
			t.Errorf("spooled entry %d took time %d, not its capture's %d", index, stored[index].header.GetTimeMillis(), millis)
		}
	}
}

// A drain cut short by a kill delivers its last records again: each was sealed once, by its capture id in the journal
// and the mark, so the stream holds each capture once.
func TestRecordWriterSealsASpooledCaptureOnceAcrossAKill(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	record := device.open()
	device.setLocked(true)
	for index := range 3 {
		testRecordAppend(t, record, testRecordNote(nil, fmt.Sprintf("locked %d", index)))
	}
	device.setLocked(false)
	if err := record.DrainSpool(t.Context()); err != nil {
		t.Fatal(err)
	}
	// the kill: a new life on the same files, and a spool that hands the last two over again
	device.spool.rewind(2)
	record = device.open()
	if err := record.DrainSpool(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := testRecordTexts(t, world.storedEntries(device.sidecarId)); !slices.Equal(got, []string{"locked 0", "locked 1", "locked 2"}) {
		t.Fatalf("the stream holds %v", got)
	}
}

// Section 5.3's tainted row: an entry takes its run's bit at sealing, so entries turn tainted from the run's taint on
// and never back; a run with no readable file is tainted, as is an entry a session files with no run, and only an
// entry no session touched is not.
func TestRecordWriterSealsTaintFromTheRunsFsyncOn(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	record := device.open()
	runId := sidecar.NewId()
	world.runs.StartRun(runId)
	testRecordAppend(t, record, testRecordNote(&runId, "before"))
	world.runs.Taint(runId)
	testRecordAppend(t, record, testRecordNote(&runId, "after"))
	world.runs.StartRun(runId)
	testRecordAppend(t, record, testRecordNote(&runId, "rewritten"))
	lostRunId := sidecar.NewId()
	world.runs.StartRun(lostRunId)
	world.runs.LoseRun(lostRunId)
	testRecordAppend(t, record, testRecordNote(&lostRunId, "lost"))
	testRecordAppend(t, record, testRecordNote(nil, "unbound"))
	person := testRecordNote(nil, "person")
	person.NoSession = true
	person.Source = sidecar.RecordSourceApprover
	testRecordAppend(t, record, person)
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	stored := world.storedEntries(device.sidecarId)
	want := map[string]bool{"before": false, "after": true, "rewritten": true, "lost": true, "unbound": true, "person": false}
	for index, text := range testRecordTexts(t, stored) {
		if stored[index].header.GetTainted() != want[text] {
			t.Errorf("%s sealed tainted %t", text, stored[index].header.GetTainted())
		}
	}
}

// Section 6.3's Personal none: no personal log holds D's kinds, a copy or T's and R's upkeep, so the writer refuses
// them rather than write them anywhere, and a read receipt is deposited, never appended.
func TestRecordWriterRefusesKindsNoPersonalLogHolds(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	record := device.open()
	draft := &sidecar.RecordDraft{Kind: sidecar.RecordKindCopy, Source: sidecar.RecordSourceObserved, NoSession: true, Body: &protocol.CopyBody{}}
	if _, err := record.Writer().Append(draft); !errors.Is(err, sidecar.ErrRecordRouteTeamOnly) {
		t.Errorf("a copy: %v", err)
	}
	receipt := &sidecar.RecordDraft{
		Kind:      sidecar.RecordKindRead,
		Source:    sidecar.RecordSourceObserved,
		NoSession: true,
		Body:      &protocol.ReadBody{ObjectIds: [][]byte{sidecar.NewId().Bytes()}, Purpose: 1},
	}
	if _, err := record.Writer().Append(receipt); !errors.Is(err, sidecar.ErrRecordRouteReceipt) {
		t.Errorf("a read receipt: %v", err)
	}
	over := testRecordNote(nil, string(bytes.Repeat([]byte{'x'}, 1025)))
	if _, err := record.Writer().Append(over); !errors.Is(err, sidecar.ErrRecordDraftInvalid) {
		t.Errorf("a note past its cap: %v", err)
	}
	if count := device.spool.waitingCount(); count != 0 {
		t.Errorf("%d refused drafts spooled", count)
	}
}

// A sidecar no member's admission names and no sponsor holds has no author: its capture stays in the spool and the
// run's coverage names no_vault, until a log takes it.
func TestRecordWriterSpoolsWithNoAuthor(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	delete(world.fixture.Members, device.sidecarId)
	world.publish()
	record := device.open()
	runId := sidecar.NewId()
	world.runs.StartRun(runId)
	ref := testRecordAppend(t, record, testRecordNote(&runId, "orphan"))
	if !ref.Spooled {
		t.Fatalf("an authorless draft: %+v", ref)
	}
	if gaps := device.takeGaps(); !slices.Equal(gaps, []string{runId.String() + " no_vault"}) {
		t.Errorf("gaps %v", gaps)
	}
	// the member's admission arrives: the spooled draft seals into the vault
	world.fixture.Members[device.sidecarId] = world.memberId
	world.publish()
	if err := record.DrainSpool(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := testRecordTexts(t, world.storedEntries(device.sidecarId)); !slices.Equal(got, []string{"orphan"}) {
		t.Fatalf("the stream holds %v", got)
	}
}

// A planned push goes again after a kill exactly as planned: the same push id, slot id and bytes, which evs answers
// with the commit it made, so the stream holds each entry once.
func TestRecordWriterResendsAPlannedPushUnchangedAfterAKill(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	record := device.open()
	testRecordAppend(t, record, testRecordNote(nil, "one"))
	testRecordAppend(t, record, testRecordNote(nil, "two"))
	// the push commits, and the kill takes its answer
	device.tap.stateLock.Lock()
	device.tap.loseNextOutcome = true
	device.tap.stateLock.Unlock()
	if err := record.Flush(t.Context()); err == nil {
		t.Fatal("a lost outcome flushed clean")
	}
	record = device.open()
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if count := device.tap.pushCount(); count != 2 {
		t.Fatalf("%d pushes", count)
	}
	first, second := device.tap.pushes[0], device.tap.pushes[1]
	if first.PushId != second.PushId || first.SlotId != second.SlotId || len(first.Entries) != len(second.Entries) {
		t.Fatalf("the resent push changed: %s/%s, %s/%s", first.PushId, second.PushId, first.SlotId, second.SlotId)
	}
	for index := range first.Entries {
		firstBytes, err := sidecar.RecordStreamBytes(first.Entries[index].Entry)
		if err != nil {
			t.Fatal(err)
		}
		secondBytes, err := sidecar.RecordStreamBytes(second.Entries[index].Entry)
		if err != nil {
			t.Fatal(err)
		}
		if first.Entries[index].Path != second.Entries[index].Path || !bytes.Equal(firstBytes, secondBytes) {
			t.Errorf("entry %d changed between attempts", index)
		}
	}
	if got := testRecordTexts(t, world.storedEntries(device.sidecarId)); !slices.Equal(got, []string{"one", "two"}) {
		t.Fatalf("the stream holds %v", got)
	}
}

// A taint record no handler takes stops every drain, failing closed: nothing spooled behind it seals, and each draft
// after it spools too. A drain that failed is not tried again until PushCoalesce has passed, so a run of Appends reads
// the spool once, not once each.
func TestRecordWriterTriesAFailedDrainOncePerCoalesce(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	record := device.open()
	runId := sidecar.NewId()
	if err := device.spool.Append(&sidecar.SpoolRecord{Kind: sidecar.SpoolRecordTaint, RunId: runId, Bytes: []byte("taint")}); err != nil {
		t.Fatal(err)
	}
	for index := range 10 {
		ref := testRecordAppend(t, record, testRecordNote(nil, fmt.Sprintf("behind the taint %d", index)))
		if !ref.Spooled {
			t.Fatalf("draft %d sealed ahead of an unapplied taint record", index)
		}
	}
	device.spool.stateLock.Lock()
	drainCount := device.spool.drainCount
	device.spool.stateLock.Unlock()
	if drainCount != 1 {
		t.Fatalf("%d drains for 10 appends", drainCount)
	}
	world.clock.Advance(device.settings.PushCoalesce)
	testRecordAppend(t, record, testRecordNote(nil, "after the wait"))
	device.spool.stateLock.Lock()
	drainCount = device.spool.drainCount
	device.spool.stateLock.Unlock()
	if drainCount != 2 {
		t.Fatalf("%d drains after the wait", drainCount)
	}
	// MCP-M3-15's handler, once installed, applies the taint first, and the rest seal in capture order
	applied := []sidecar.Id{}
	record.SetSpoolHandlers(func(id sidecar.SpoolRecordId, spooled *sidecar.SpoolRecord) error {
		applied = append(applied, spooled.RunId)
		world.runs.Taint(spooled.RunId)
		return nil
	}, nil)
	if err := record.DrainSpool(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(applied, []sidecar.Id{runId}) {
		t.Errorf("taints applied %v", applied)
	}
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if stored := world.storedEntries(device.sidecarId); len(stored) != 11 {
		t.Errorf("%d entries sealed", len(stored))
	}
}

// A cold writer restored from an empty backup captures offline and signs only after adopting the higher remote head.
func TestRecordWriterRestoredDirectCaptureContinuesTheVerifiedStream(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	record := device.open()
	first := testRecordAppend(t, record, testRecordNote(nil, "before restore"))
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	device.files = sidecartest.NewFakeStore()
	var err error
	device.store, err = device.files.Root().Directory("record", "record")
	if err != nil {
		t.Fatal(err)
	}
	device.tap.setDown(true)
	record = device.cold()
	if ref := testRecordAppend(t, record, testRecordNote(nil, "after restore")); !ref.Spooled {
		t.Fatal("cold direct writer signed before verifying its stream")
	}
	if err := record.Flush(t.Context()); err == nil {
		t.Fatal("offline cold writer reported the capture delivered")
	}
	head, err := sidecar.NewRecordChainStore(device.store, device.sidecarId).Head(world.vaultId)
	if err != nil || head.Seq != 0 {
		t.Fatalf("cold chain moved before its stream was available: %+v, %v", head, err)
	}
	device.tap.setDown(false)
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	entries := world.storedEntries(device.sidecarId)
	if len(entries) != 2 || entries[1].header.GetSeq() != first.Seq+1 ||
		!bytes.Equal(entries[1].header.GetPrevSha256(), first.Leaf[:]) {
		t.Fatalf("restored direct writer did not extend the existing leaf: %+v", entries)
	}
	if err := record.Reader().Sync(t.Context(), world.vaultId); err != nil {
		t.Fatal(err)
	}
	if alarms := device.alarmReasons(); len(alarms) != 0 {
		t.Fatalf("restored writer raised %v", alarms)
	}
}

// A snapshot taken between a journaled entry and its first push has no push id. Its exact committed entry is enough
// to acknowledge the journal, and a second restore still sees the higher remote head.
func TestRecordWriterRestoredJournalKeepsTheNewestStreamHead(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	record := device.open()
	first := testRecordAppend(t, record, testRecordNote(nil, "old journal"))
	backup := sidecartest.NewFakeStore()
	for _, path := range device.files.Paths() {
		content, ok := device.files.Contents(path)
		if !ok {
			t.Fatal("missing journal in backup")
		}
		file, err := backup.Root().Create(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := file.Write(content); err != nil {
			t.Fatal(err)
		}
		if err := file.Commit(); err != nil {
			t.Fatal(err)
		}
		file.Close()
	}
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	newest := testRecordAppend(t, record, testRecordNote(nil, "newer commit"))
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}

	for _, store := range []*sidecartest.FakeStore{backup, sidecartest.NewFakeStore()} {
		var err error
		device.files = store
		device.store, err = store.Root().Directory("record", "record")
		if err != nil {
			t.Fatal(err)
		}
		record = device.open()
		if got := world.storedEntries(device.sidecarId); len(got) != 2 ||
			!bytes.Equal(got[0].header.GetEntryId(), first.EntryId[:]) || !bytes.Equal(got[1].header.GetEntryId(), newest.EntryId[:]) {
			t.Fatalf("restored journal appended another copy: %d entries", len(got))
		}
	}
	fresh := testRecordAppend(t, record, testRecordNote(nil, "after both restores"))
	if fresh.Seq != newest.Seq+1 {
		t.Fatalf("fresh sequence %d after stream head %d", fresh.Seq, newest.Seq)
	}
}
