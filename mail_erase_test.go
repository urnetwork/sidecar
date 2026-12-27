// MAIL-M7-16's erasure on the vault's store stand-in, which keeps a slot per chain and loses a version with its
// slot's key: FS-13's erased message, row and deposit; a 429 that waits and resumes (FS-47's mail case); restarts
// between the erasure's steps; a writer racing a CLOSURE; the refusals; the trash shred and its clock guard.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The erase store in memory: the vault's stand-in with CLOSUREs, each a checkpoint of its path in a new slot, and
// each path's pushes, dated by pushClock as evs holds them near its own.
type mailEraseTestStore struct {
	*mailVaultTestStore
	pushClock Clock

	eraseLock sync.Mutex
	pushes    map[string][]*mailEraseTestPush
	// paths whose versions name no slot, a body no ERASE can destroy
	slotlessPaths map[string]bool
	// called before the next ERASE is judged, once, with no lock held: what another device does first
	beforeErase func()
	closures    []*EvsClosure
	// the next CLOSURE fails with this before it writes, once
	failClosure error
	// the next ERASE after the first fails with this before it commits, once: a crash between a CLOSURE and its ERASE
	failErase   error
	eraseCount  int
	closedPaths []string
	// the versions of the completion ERASEs taken (QD-1132), which destroyed nothing
	completionVersions map[uint64]bool
	// takes no completion ERASE, answering it NOTHING_TO_ERASE as evs does one whose key a completion named last, and
	// how many it refused so
	refusesCompletions bool
	refusedCompletions int
}

func newMailEraseTestStore() *mailEraseTestStore {
	return &mailEraseTestStore{
		mailVaultTestStore: newMailVaultTestStore(), pushClock: &mailTestClock{now: time.UnixMilli(testMailIngestPushMillis)},
		pushes: map[string][]*mailEraseTestPush{}, slotlessPaths: map[string]bool{}, completionVersions: map[uint64]bool{},
	}
}

// One push of a path: its content whole, and the push's time.
type mailEraseTestPush struct {
	content []byte
	time    time.Time
}

// The vault's write, each path's push kept with its time.
func (self *mailEraseTestStore) Write(ctx context.Context, writes []*mailStoreWrite) ([]uint64, error) {
	versions, err := self.mailVaultTestStore.Write(ctx, writes)
	if err != nil {
		return nil, err
	}
	pushTime := self.pushClock.Now()
	self.eraseLock.Lock()
	defer self.eraseLock.Unlock()
	for _, write := range writes {
		self.pushes[write.Path] = append(self.pushes[write.Path], &mailEraseTestPush{content: bytes.Clone(write.Content), time: pushTime})
	}
	return versions, nil
}

func (self *mailEraseTestStore) ReadNewest(ctx context.Context, path string, maxByteCount int) ([]byte, time.Time, error) {
	content, _, err := self.Read(ctx, path, maxByteCount)
	if err != nil {
		return nil, time.Time{}, err
	}
	self.eraseLock.Lock()
	defer self.eraseLock.Unlock()
	pushTime := time.Time{}
	if pushes := self.pushes[path]; 0 < len(pushes) {
		pushTime = pushes[len(pushes)-1].time
	}
	return content, pushTime, nil
}

// The version that stands, with its push's time.
func (self *mailEraseTestStore) ReadStanding(ctx context.Context, path string, maxByteCount int, fresh bool) ([]byte, *mailStanding, error) {
	content, standing, err := self.mailVaultTestStore.ReadStanding(ctx, path, maxByteCount, fresh)
	if err != nil {
		return nil, nil, err
	}
	self.eraseLock.Lock()
	defer self.eraseLock.Unlock()
	if pushes := self.pushes[path]; 0 < len(pushes) {
		standing.time = pushes[len(pushes)-1].time
	}
	return content, standing, nil
}

func (self *mailEraseTestStore) ReadPushedBy(ctx context.Context, path string, by time.Time, present time.Time, maxByteCount int) (*mailPushedContent, error) {
	self.eraseLock.Lock()
	defer self.eraseLock.Unlock()
	for _, push := range slices.Backward(self.pushes[path]) {
		if !by.Before(push.time) {
			return &mailPushedContent{Stood: true, Content: bytes.Clone(push.content)}, nil
		}
	}
	if len(self.pushes[path]) == 0 {
		return nil, ErrEvsPathAbsent
	}
	return &mailPushedContent{}, nil
}

// The newest push time of any path, zero before the first.
func (self *mailEraseTestStore) newestPushTime() time.Time {
	self.eraseLock.Lock()
	defer self.eraseLock.Unlock()
	newest := time.Time{}
	for _, pushes := range self.pushes {
		for _, push := range pushes {
			if newest.Before(push.time) {
				newest = push.time
			}
		}
	}
	return newest
}

func (self *mailEraseTestStore) History(ctx context.Context, path string, args *EvsReadArgs) (*EvsHistory, error) {
	history, err := self.mailVaultTestStore.History(ctx, path, args)
	self.eraseLock.Lock()
	defer self.eraseLock.Unlock()
	if err == nil && self.slotlessPaths[path] {
		for _, version := range history.Versions {
			version.SlotIds = []Id{}
		}
	}
	return history, err
}

func (self *mailEraseTestStore) Erase(ctx context.Context, args *EvsEraseArgs) error {
	before := func() func() {
		self.eraseLock.Lock()
		defer self.eraseLock.Unlock()
		before := self.beforeErase
		self.beforeErase = nil
		return before
	}()
	if before != nil {
		before()
	}
	fail := func() error {
		self.eraseLock.Lock()
		defer self.eraseLock.Unlock()
		self.eraseCount += 1
		if err := self.failErase; err != nil && 1 < self.eraseCount {
			self.failErase = nil
			return err
		}
		return nil
	}()
	if fail != nil {
		return fail
	}
	taken := func() bool {
		self.vaultLock.Lock()
		defer self.vaultLock.Unlock()
		if !self.takesCompletionWithLock(args) {
			return false
		}
		if self.refusesCompletions {
			self.refusedCompletions += 1
			return false
		}
		version := uint64(len(self.erasures) + 1)
		self.erasures = append(self.erasures, &EvsErasure{
			Version: version, ErasureId: args.ErasureId, Complete: true, Completion: true, Keys: slices.Clone(args.Keys), Note: slices.Clone(args.Note),
		})
		self.completionVersions[version] = true
		return true
	}()
	if taken {
		return nil
	}
	return self.mailVaultTestStore.Erase(ctx, args)
}

// Whether evs takes args as a completion ERASE (QD-1137), where the vault's stand-in commits only an ERASE of a held
// key: flagged COMPLETION, saying complete, naming no key a slot holds, an earlier ERASE having named each key it names
// and the newest such being no completion. The vault's lock held.
func (self *mailEraseTestStore) takesCompletionWithLock(args *EvsEraseArgs) bool {
	if !args.Completion || !args.Complete || len(args.Keys) == 0 {
		return false
	}
	for _, key := range args.Keys {
		if key.KeyIndex == 0 && self.heldSlotIds[key.SlotId] {
			return false
		}
	}
	newestCompletion := map[EvsErasedKey]bool{}
	for _, erasure := range self.erasures {
		for _, key := range erasure.Keys {
			newestCompletion[*key] = self.completionVersions[erasure.Version]
		}
	}
	for _, key := range args.Keys {
		if completion, named := newestCompletion[*key]; !named || completion {
			return false
		}
	}
	return true
}

// The committed ERASEs after afterVersion as a reader reads them (QD-1137's readers): a completion ends its erasure
// only where an earlier ERASE of its erasure named each key it names, and reads as completing nothing otherwise.
func (self *mailEraseTestStore) Erasures(ctx context.Context, afterVersion uint64) ([]*EvsErasure, error) {
	self.vaultLock.Lock()
	defer self.vaultLock.Unlock()
	erasures := []*EvsErasure{}
	for index, erasure := range self.erasures {
		if erasure.Version <= afterVersion {
			continue
		}
		read := *erasure
		if self.completionVersions[erasure.Version] {
			read.Completion = true
			named := map[EvsErasedKey]bool{}
			for _, earlier := range self.erasures[:index] {
				if earlier.ErasureId == erasure.ErasureId {
					for _, key := range earlier.Keys {
						named[*key] = true
					}
				}
			}
			for _, key := range erasure.Keys {
				read.Complete = read.Complete && named[*key]
			}
		}
		erasures = append(erasures, &read)
	}
	return erasures, nil
}

func (self *mailEraseTestStore) Closure(ctx context.Context, erasureId Id, path string, content []byte, ifVersion uint64, erased []*EvsErasedKey) error {
	fail := func() error {
		self.eraseLock.Lock()
		defer self.eraseLock.Unlock()
		err := self.failClosure
		self.failClosure = nil
		return err
	}()
	if fail != nil {
		return fail
	}
	func() {
		// a whole checkpoint under a fresh key
		self.vaultLock.Lock()
		defer self.vaultLock.Unlock()
		self.chainCounts[path] = self.chainLength
	}()
	versions, err := self.mailVaultTestStore.Write(ctx, []*mailStoreWrite{{Path: path, Content: content, IfVersion: ifVersion}})
	if err != nil {
		return err
	}
	self.eraseLock.Lock()
	defer self.eraseLock.Unlock()
	self.closures = append(self.closures, &EvsClosure{Version: versions[0], ErasureId: erasureId, Keys: slices.Clone(erased)})
	self.closedPaths = append(self.closedPaths, path)
	return nil
}

func (self *mailEraseTestStore) Closures(ctx context.Context) ([]*EvsClosure, error) {
	self.eraseLock.Lock()
	defer self.eraseLock.Unlock()
	return slices.Clone(self.closures), nil
}

func (self *mailEraseTestStore) slotHeld(slotId Id) bool {
	self.vaultLock.Lock()
	defer self.vaultLock.Unlock()
	return self.heldSlotIds[slotId]
}

// A deposit's slot, which holds its key until an ERASE or a CONSUME takes it.
func (self *mailEraseTestStore) holdSlot(slotId Id) {
	self.vaultLock.Lock()
	defer self.vaultLock.Unlock()
	self.heldSlotIds[slotId] = true
}

// Whether the admin answer is yes.
type mailEraseTestAuthority struct {
	admin bool
}

func (self *mailEraseTestAuthority) Erases(repoId Id, sidecarId Id) bool {
	return self.admin
}

// What a device's local purge was handed.
type mailEraseTestPurge struct {
	messageIds []Id
}

func (self *mailEraseTestPurge) PurgeMail(ctx context.Context, repoId Id, messageIds []Id) error {
	self.messageIds = append(self.messageIds, messageIds...)
	return nil
}

// A mailbox with ingest and an eraser over one erase store.
type mailEraseTestWorld struct {
	*mailIngestTestWorld
	eraseStore *mailEraseTestStore
	authority  *mailEraseTestAuthority
	purge      *mailEraseTestPurge
	clock      *mailTestClock
	// what our server's clock says, clock's time unless a test sets another
	serverTime func() (time.Time, bool)
	// who holds the storage, our servers unless a test says another
	hostedStorage func() (bool, bool)
	// the device's own, which outlives each eraser as a file outlives a restart
	trashDates SidecarStore
	events     []*SidecarErasure
	month      MailYearMonth
}

func newMailEraseTestWorld(t *testing.T) *mailEraseTestWorld {
	world := &mailEraseTestWorld{
		mailIngestTestWorld: newMailIngestTestWorld(t), eraseStore: newMailEraseTestStore(),
		authority: &mailEraseTestAuthority{admin: true}, purge: &mailEraseTestPurge{},
		clock: &mailTestClock{now: time.UnixMilli(int64(testMailIngestPushMillis))},
		month: MailYearMonthOf(testMailIngestReceiveMillis),
	}
	world.eraseStore.pushClock = world.clock
	world.trashDates = newMailEraseTestJournalStore()
	world.serverTime = func() (time.Time, bool) { return world.clock.now, true }
	world.hostedStorage = func() (bool, bool) { return true, true }
	world.store = world.eraseStore.mailTestStore
	world.repo.slotHeld = world.eraseStore.slotHeld
	world.repo.onDeposit = world.eraseStore.holdSlot
	world.repo.erasureSource = world.eraseStore.Erasures
	return world
}

// An ingestor writing through the erase store, so each write takes a slot.
func (self *mailEraseTestWorld) slotIngestor() *MailIngestor {
	args := &MailIngestArgs{SidecarId: NewId(), Root: testMailIngestRoot, Authority: self.mailIngestTestWorld.authority}
	return newMailIngestor(self.repoId, self.repo, self.eraseStore, args)
}

// The signed fields of standing deposits, independent of whether the body opens, each walk begun on the versions that
// stand then.
func (self *mailIngestTestRepo) depositWalks(ctx context.Context, depositorId Id, messageIds []Id, stretches func(ctx context.Context) ([]*evsErasedStretch, error)) ([]*mailDepositWalk, error) {
	deposits := func() []*mailIngestTestDeposit {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return slices.Clone(self.standing[depositorId])
	}()
	walks := []*mailDepositWalk{}
	for _, deposit := range deposits {
		if !slices.Contains(messageIds, deposit.id) {
			continue
		}
		walk := &evsEraseWalk{
			path: string(deposit.id[:]), pageVersionCount: 256, stretches: stretches,
			read: func(ctx context.Context, args *EvsReadArgs) (*EvsHistory, error) {
				return testMailHistoryPage("", self.versionsOf(deposit), args)
			},
		}
		if err := walk.begin(ctx); err != nil {
			return nil, err
		}
		walks = append(walks, &mailDepositWalk{messageId: deposit.id, walk: walk})
	}
	return walks, nil
}

// A deposit's versions, newest first.
func (self *mailIngestTestRepo) versionsOf(deposit *mailIngestTestDeposit) []*EvsHistoryVersion {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	versions := []*EvsHistoryVersion{}
	for index, slotId := range append(slices.Clone(deposit.olderSlotIds), deposit.slotId) {
		versions = append(versions, &EvsHistoryVersion{
			Version: uint64(index) + 1, Created: index == 0, State: "kept", SlotIds: []Id{slotId},
			paddedSize: EvsPadme(uint64(len(deposit.plaintext))),
		})
	}
	slices.Reverse(versions)
	return versions
}

// Its depositor writes a deposit again, count times, each under a slot of its own.
func (self *mailEraseTestWorld) writeDepositAgain(deposit *mailIngestTestDeposit, count int) {
	for range count {
		slotId := NewId()
		self.eraseStore.holdSlot(slotId)
		func() {
			self.repo.stateLock.Lock()
			defer self.repo.stateLock.Unlock()
			deposit.olderSlotIds, deposit.slotId = append(deposit.olderSlotIds, deposit.slotId), slotId
		}()
	}
}

// The slot keys of every version of path, as an eraser with nothing destroyed yet finds them.
func testMailEraseKeysOf(t *testing.T, eraser *MailEraser, path string) []*EvsErasedKey {
	t.Helper()
	taken, err := eraser.inventory(t.Context(), path, nil, 1<<20)
	if err != nil || taken.isShort {
		t.Fatalf("the keys of %s: %+v, %v", path, taken, err)
	}
	return taken.keys
}

// A deposit ref cannot disappear from inventory because its owner or the listing is incomplete.
func TestMailDepositInventoryRequiresEveryRef(t *testing.T) {
	repoId, depositorId := NewId(), NewId()
	head := &protocol.EvsHeadSummary{
		RefKind: protocol.EvsRefKind_EVS_REF_DEPOSIT, OwnerSidecarId: depositorId.Bytes(),
		RefId: EvsDepositRefId(repoId, depositorId).Bytes(),
	}
	reply := &protocol.EvsRefsReply{Refs: []*protocol.EvsHeadSummary{head}}
	if _, err := mailDepositRefOwners(repoId, reply); !errors.Is(err, ErrEvsReplyInvalid) {
		t.Fatalf("partial inventory: %v", err)
	}
	reply.All = true
	owners, err := mailDepositRefOwners(repoId, reply)
	if err != nil || !slices.Equal(owners, []Id{depositorId}) {
		t.Fatalf("deposit ref owners: %v, %v", owners, err)
	}
	head.OwnerSidecarId = NewId().Bytes()
	if _, err := mailDepositRefOwners(repoId, reply); !errors.Is(err, ErrEvsReplyInvalid) {
		t.Fatalf("inconsistent ref owner: %v", err)
	}
	reply.Refs[0] = nil
	if _, err := mailDepositRefOwners(repoId, reply); !errors.Is(err, ErrEvsReplyInvalid) {
		t.Fatalf("unidentified ref: %v", err)
	}
}

// An interrupted CONSUME leaves an authenticated deposit slot even while its body cannot be read.
func TestMailErasureUsesTheStandingDepositSlotWithoutOpeningItsBody(t *testing.T) {
	world := newMailEraseTestWorld(t)
	ctx := t.Context()
	deposit := world.depositMessage(testMailIngestMessage("Deposit inventory", "body"))
	world.repo.failConsumeBefore = errors.New("transient consume failure")
	if _, err := world.slotIngestor().Ingest(ctx); err == nil {
		t.Fatal("ingest did not stop before CONSUME")
	}
	deposit.openErr = errors.New("deposit content temporarily unavailable")
	erasure, err := world.eraser().Erase(ctx, world.month, []Id{deposit.id})
	if err != nil || erasure.State != MailErasureDone {
		t.Fatalf("erasure from the verified entry: %+v, %v", erasure, err)
	}
	if world.eraseStore.slotHeld(deposit.slotId) {
		t.Fatal("the completed erasure left its standing deposit slot open")
	}
}

// An eraser as a device makes one: a restart, or another admin's device.
func (self *mailEraseTestWorld) eraser() *MailEraser {
	return newMailEraser(self.repoId, self.eraseStore, self.repo, &MailEraserArgs{
		SidecarId: NewId(), Authority: self.authority, Purge: self.purge, Clock: self.clock, ServerTime: self.serverTime,
		TrashDates: self.trashDates, HostedStorage: self.hostedStorage,
		Progress: func(erasure *SidecarErasure) { self.events = append(self.events, erasure) },
	})
}

// Deposits and ingests one message a subject, and gives their ids.
func (self *mailEraseTestWorld) ingestMessages(subjects ...string) []Id {
	self.t.Helper()
	ids := []Id{}
	for _, subject := range subjects {
		ids = append(ids, self.depositMessage(testMailIngestMessage(subject, "body")).id)
	}
	if pass, err := self.slotIngestor().Ingest(context.Background()); err != nil || pass.Ingested != len(subjects) {
		self.t.Fatalf("ingest: %+v, %v", pass, err)
	}
	return ids
}

// Mail's production EVS history adapter paired with the in-memory erasure ref and slot rewrite.
type mailHistoryTestStore struct {
	*mailEraseTestStore
	history *mailVaultEvsStore
}

func (self *mailHistoryTestStore) History(ctx context.Context, path string, args *EvsReadArgs) (*EvsHistory, error) {
	return self.history.History(ctx, path, args)
}

func (self *mailHistoryTestStore) ErasePortion() (int, int) {
	return self.history.ErasePortion()
}

// A removed and recreated body has a different key in each life. Display can show partial history, while erasure
// waits for both authenticated slots and a restarted eraser can destroy them together.
func TestMailEraseRequiresWholeBodyHistoryAcrossLives(t *testing.T) {
	ctx := t.Context()
	writer := newEvsTestWriter(t)
	writer.world.config.repo.Kind = protocol.RepoKind_REPO_KIND_MAILBOX
	month, messageId := MailYearMonthOf(testMailIngestReceiveMillis), NewId()
	path := MailMessagePath(month, messageId)
	write := func(path string, content []byte) {
		t.Helper()
		if _, err := writer.write(t, path, content); err != nil {
			t.Fatal(err)
		}
	}
	write("other", []byte("other"))
	write(path, []byte("first life"))
	first, err := IdFromBytes(writer.entry(t, path).GetSlotIds()[0])
	if err != nil {
		t.Fatal(err)
	}
	write(path, nil)
	write("other", []byte("later"))
	write(path, []byte("second life"))
	second, err := IdFromBytes(writer.entry(t, path).GetSlotIds()[0])
	if err != nil || first == second {
		t.Fatalf("distinct slots across a removal: %v", err)
	}
	store := &mailHistoryTestStore{
		mailEraseTestStore: newMailEraseTestStore(),
		history:            &mailVaultEvsStore{mailEvsStore: newMailEvsStore(writer.repo, nil, nil)},
	}
	store.holdSlot(first)
	store.holdSlot(second)
	start := func() *MailEraser {
		return newMailEraser(writer.repo.RepoId(), store, nil, &MailEraserArgs{SidecarId: NewId(), Authority: &mailEraseTestAuthority{admin: true}})
	}
	refuse := func() {
		t.Helper()
		history, err := writer.repo.History(ctx, &EvsReadArgs{Path: path, Fresh: true})
		if err != nil || history.Whole || len(history.Versions) == 0 {
			t.Fatalf("ordinary history %+v: %v", history, err)
		}
		if erased, err := start().Erase(ctx, month, []Id{messageId}); erased != nil || !errors.Is(err, ErrEvsSlotKeysIncomplete) {
			t.Fatalf("short history returned %+v: %v", erased, err)
		}
		if !store.slotHeld(first) || !store.slotHeld(second) || len(store.committedErasures()) != 0 {
			t.Fatal("partial history changed the durable erasure state")
		}
	}
	writer.world.belowRefused = true
	refuse()
	writer.world.belowRefused = false
	// A missing predecessor below a removal ends History with the readable newest life.
	writer.world.mutatePath = func(reply *protocol.EvsReadPathReply) {
		entry := &protocol.EvsEntryVersion{}
		if raw := reply.GetVersion().GetEntryVersion(); len(raw) != 0 && proto.Unmarshal(raw, entry) == nil && len(entry.GetSlotIds()) == 1 && bytes.Equal(entry.GetSlotIds()[0], first.Bytes()) {
			reply.Version, reply.Statement, reply.Proof, reply.Absences = nil, nil, nil, nil
		}
	}
	refuse()
	writer.world.mutatePath = nil
	erased, err := start().Erase(ctx, month, []Id{messageId})
	if err != nil || erased == nil || erased.State != MailErasureDone || store.slotHeld(first) || store.slotHeld(second) {
		t.Fatalf("restart with both lives visible %+v: %v", erased, err)
	}
	if committed := store.committedErasures(); len(committed) != 1 || !committed[0].Complete || len(committed[0].Keys) != 2 {
		t.Fatalf("durable erasure %+v", committed)
	}
}

// A malformed suffix can follow a readable target row. Its index segment must be repaired before a complete
// slot inventory can be committed, and its old versions must then lose their keys.
func TestMailEraseRefusesAPartiallyReadableSegment(t *testing.T) {
	ctx := t.Context()
	world := newMailEraseTestWorld(t)
	ids := world.ingestMessages("Erase", "Keep")
	path := MailIndexPath(world.month, 0)
	content, version, err := world.eraseStore.Read(ctx, path, mailIndexSegmentReadMaxByteCount)
	if err != nil {
		t.Fatal(err)
	}
	broken := append(slices.Clone(content), 0x80)
	versions, err := world.eraseStore.Write(ctx, []*mailStoreWrite{{Path: path, Content: broken, IfVersion: version}})
	if err != nil {
		t.Fatal(err)
	}
	seen := false
	err = mailSegmentRecords(broken, func(index int, record []byte) error {
		id, _, ok := mailIndexRecordKey(record)
		seen = seen || (ok && id == ids[0])
		return nil
	})
	if !seen || !errors.Is(err, ErrMailSegmentInvalid) {
		t.Fatalf("readable row before the damaged suffix %t: %v", seen, err)
	}
	if erased, err := world.eraser().Erase(ctx, world.month, ids[:1]); erased != nil || !errors.Is(err, ErrMailSegmentInvalid) {
		t.Fatalf("partially readable segment returned %+v: %v", erased, err)
	}
	if len(world.eraseStore.committedErasures()) != 0 || len(world.eraseStore.openableVersions(MailMessagePath(world.month, ids[0]))) == 0 {
		t.Fatal("incomplete inventory changed the durable erasure state")
	}
	if _, err := world.eraseStore.Write(ctx, []*mailStoreWrite{{Path: path, Content: content, IfVersion: versions[0]}}); err != nil {
		t.Fatal(err)
	}
	erased, err := world.eraser().Erase(ctx, world.month, ids[:1])
	if err != nil || erased == nil || erased.State != MailErasureDone || !slices.Equal(world.rowIds(), ids[1:]) || len(world.eraseStore.openableVersions(path)) != 1 {
		t.Fatalf("restarted erasure after segment repair %+v: %v", erased, err)
	}
}

// A second runner wins the conditional CLOSURE and stops before its ERASE.
type mailRacingClosureTestStore struct{ mailEraseStore }

func (self *mailRacingClosureTestStore) Closure(ctx context.Context, erasureId Id, path string, content []byte, ifVersion uint64, keys []*EvsErasedKey) error {
	if err := self.mailEraseStore.Closure(ctx, erasureId, path, content, ifVersion, keys); err != nil {
		return err
	}
	return &MailStoreConflictError{Paths: []string{path}}
}

// Even a second segment must wait while a concurrent runner's first CLOSURE has no paired ERASE.
func TestMailEraseRecoversACompetingRunnersClosureBeforeCompletion(t *testing.T) {
	ctx := t.Context()
	for _, segmentCount := range []int{1, 2} {
		world := newMailEraseTestWorld(t)
		ids := world.ingestMessages("One", "Kept")
		path := MailIndexPath(world.month, 0)
		if segmentCount == 2 {
			content, _, err := world.eraseStore.Read(ctx, path, mailIndexSegmentReadMaxByteCount)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := world.eraseStore.Write(ctx, []*mailStoreWrite{{Path: MailIndexPath(world.month, 1), Content: content}}); err != nil {
				t.Fatal(err)
			}
		}
		runner := world.eraser()
		runner.store = &mailRacingClosureTestStore{mailEraseStore: world.eraseStore}
		erasure, err := runner.Erase(ctx, world.month, ids[:1])
		if err != nil || erasure == nil || erasure.State != MailErasureRewriting || mailErasureComplete(world.eraseStore.committedErasures(), erasure.ErasureId) {
			t.Fatalf("%d segments, unpaired CLOSURE %+v: %v", segmentCount, erasure, err)
		}
		if len(world.eraseStore.openableVersions(path)) < 2 {
			t.Fatal("the paused runner did not leave its old segment key pending")
		}
		// A completion naming the orphan's still-live key supplies no physical erasure evidence.
		closures, err := world.eraseStore.Closures(ctx)
		if err != nil || len(closures) != 1 {
			t.Fatalf("pending closure %v: %v", closures, err)
		}
		func() {
			world.eraseStore.vaultLock.Lock()
			defer world.eraseStore.vaultLock.Unlock()
			version := uint64(len(world.eraseStore.erasures) + 1)
			world.eraseStore.completionVersions[version] = true
			world.eraseStore.erasures = append(world.eraseStore.erasures, &EvsErasure{
				Version: version, ErasureId: erasure.ErasureId, Complete: true, Keys: closures[0].Keys,
				Note: mailErasureNote([]mailErasedMessage{{Month: world.month, MessageId: NewId()}}, nil),
			})
		}()
		resumed, err := world.eraser().Resume(ctx)
		if err != nil || len(resumed) != 1 || resumed[0].State != MailErasureDone || !slices.Equal(resumed[0].MessageIds, ids[:1]) {
			t.Fatalf("%d segments after restart %+v: %v", segmentCount, resumed, err)
		}
		committed, err := world.eraseStore.Erasures(ctx, 0)
		if err != nil || !mailErasureComplete(committed, erasure.ErasureId) {
			t.Fatalf("restarted eraser left no durable completion: %v", err)
		}
		for n := range segmentCount {
			if open := world.eraseStore.openableVersions(MailIndexPath(world.month, uint64(n))); len(open) != 1 {
				t.Fatalf("segment %d open versions %v", n, open)
			}
		}
	}
}

// The ids of the month's i/ rows, as stored, whether or not a key opens them.
func (self *mailEraseTestWorld) rowIds() []Id {
	self.t.Helper()
	ids := []Id{}
	for _, entry := range self.entries(self.month) {
		ids = append(ids, Id(entry.GetId()))
	}
	return ids
}

// FS-13: an erased message's body, its row and its unconsumed deposit are gone, and nothing brings it back. The
// first ERASE names the messages and takes the bodies' and the deposit's keys; the segment is written again without
// their rows and every older version of it loses its key; this device's copies are purged; and a later ingest
// consumes the deposits with no message.
func TestMailEraseDestroysTheBodyTheRowAndTheDeposit(t *testing.T) {
	world := newMailEraseTestWorld(t)
	ctx := context.Background()
	kept := world.ingestMessages("Kept", "Also kept")
	// a message whose CONSUME was lost, so its deposit stands beside its m/
	leftover := world.depositMessage(testMailIngestMessage("Leftover", "body"))
	world.repo.failConsumeBefore = errors.New("killed before the CONSUME")
	if _, err := world.slotIngestor().Ingest(ctx); err == nil {
		t.Fatal("the kill did not stop the pass")
	}
	// a deposit no reader took yet
	unread := world.depositMessage(testMailIngestMessage("Unread", "body"))
	if world.repo.standingCount(world.receiverId) != 2 || world.store.file(MailMessagePath(world.month, leftover.id)) == nil {
		t.Fatal("the leftover deposit should stand beside its message")
	}

	segmentPath := MailIndexPath(world.month, 0)
	olderVersions := world.eraseStore.openableVersions(segmentPath)
	erasure, err := world.eraser().Erase(ctx, world.month, []Id{leftover.id, unread.id})
	if err != nil || erasure.State != MailErasureDone || erasure.SegmentsLeft != 0 {
		t.Fatalf("erase: %+v, %v", erasure, err)
	}
	if _, _, err := world.eraseStore.Read(ctx, MailMessagePath(world.month, leftover.id), 1024*1024); !errors.Is(err, ErrEvsEntryRefused) {
		t.Errorf("the erased body still opens: %v", err)
	}
	if len(world.eraseStore.openableVersions(MailMessagePath(world.month, leftover.id))) != 0 {
		t.Error("a version of the erased body keeps its key")
	}
	if ids := world.rowIds(); !slices.Equal(ids, kept) {
		t.Errorf("rows after the erasure: %d, want the 2 kept", len(ids))
	}
	if openable := world.eraseStore.openableVersions(segmentPath); len(openable) != 1 || slices.Contains(olderVersions, openable[0]) {
		t.Errorf("the segment's versions with a key: %v, before %v", openable, olderVersions)
	}
	for _, id := range kept {
		if _, _, err := world.eraseStore.Read(ctx, MailMessagePath(world.month, id), 1024*1024); err != nil {
			t.Errorf("a kept body does not open: %v", err)
		}
	}
	erasures, _ := world.eraseStore.Erasures(ctx, 0)
	if len(erasures) != 2 || erasures[0].Complete || !erasures[1].Complete || erasures[0].ErasureId != erasure.ErasureId || erasures[1].ErasureId != erasure.ErasureId {
		t.Fatalf("erases %+v", erasures)
	}
	messages, segments, ok := parseMailErasureNote(erasures[0].Note)
	if !ok || len(messages) != 2 || len(segments) != 0 || len(erasures[0].Keys) != 3 {
		t.Errorf("the first ERASE names %d messages and %d keys", len(messages), len(erasures[0].Keys))
	}
	if _, segments, ok := parseMailErasureNote(erasures[1].Note); !ok || !slices.Equal(segments, []mailErasedSegment{{Month: world.month, N: 0}}) {
		t.Errorf("the part's ERASE names %v", segments)
	}
	if !slices.Equal(world.purge.messageIds, []Id{leftover.id, unread.id}) {
		t.Errorf("purged %d messages", len(world.purge.messageIds))
	}
	if len(world.events) != 1 || world.events[0].State != MailErasureDone || world.events[0].ErasureId != erasure.ErasureId {
		t.Errorf("events %+v", world.events)
	}

	// neither deposit opens, and ingest consumes both with no message
	pass, err := world.slotIngestor().Ingest(ctx)
	if err != nil || pass.Erased != 2 || pass.Ingested != 0 || pass.Consumed != 2 || world.repo.standingCount(world.receiverId) != 0 {
		t.Fatalf("ingest after the erasure: %+v, %v", pass, err)
	}
	if ids := world.rowIds(); !slices.Equal(ids, kept) || world.store.file(MailMessagePath(world.month, unread.id)) != nil {
		t.Error("an erased deposit came back")
	}
	// erasing them again destroys nothing more
	again, err := world.eraser().Erase(ctx, world.month, []Id{leftover.id, unread.id})
	if erasures, _ := world.eraseStore.Erasures(ctx, 0); err != nil || again.State != MailErasureDone || len(erasures) != 2 {
		t.Errorf("erasing again: %+v, %v", again, err)
	}
}

// FS-47's mail case: a part evs refuses 429 leaves the erasure waiting, its bodies gone and its rows still listed,
// with the time to try again and the estimate at the floor; Resume after the wait finishes it from evs alone.
func TestMailEraseRefused429WaitsAndResumes(t *testing.T) {
	world := newMailEraseTestWorld(t)
	ctx := context.Background()
	ids := world.ingestMessages("One", "Two", "Three")
	world.eraseStore.failClosure = &EvsError{Status: http.StatusTooManyRequests, RetryAfter: 90 * time.Second}
	erasure, err := world.eraser().Erase(ctx, world.month, ids[:2])
	if err != nil || erasure.State != MailErasureWaiting || erasure.SegmentsLeft != 1 || erasure.BytesLeft <= 0 {
		t.Fatalf("a refused part: %+v, %v", erasure, err)
	}
	if !erasure.NextTry.Equal(world.clock.Now().Add(90 * time.Second)) {
		t.Errorf("next try %s", erasure.NextTry)
	}
	// under the floor's bytes a day: the next 00:00 UTC
	if want := world.clock.Now().UTC().Truncate(24 * time.Hour).Add(24 * time.Hour); !erasure.Finish.Equal(want) {
		t.Errorf("finish %s, want %s", erasure.Finish, want)
	}
	event := world.events[len(world.events)-1]
	if event.State != MailErasureWaiting || event.ObjectsLeft != 1 || !event.NextTry.Equal(erasure.NextTry) {
		t.Errorf("event %+v", event)
	}
	if len(world.eraseStore.openableVersions(MailMessagePath(world.month, ids[0]))) != 0 || len(world.rowIds()) != 3 {
		t.Error("while waiting: the bodies should be gone and the rows still listed")
	}

	// another admin's device resumes with nothing but evs
	resumed, err := world.eraser().Resume(ctx)
	if err != nil || len(resumed) != 1 || resumed[0].ErasureId != erasure.ErasureId || resumed[0].State != MailErasureDone {
		t.Fatalf("resume: %+v, %v", resumed, err)
	}
	if rows := world.rowIds(); !slices.Equal(rows, ids[2:]) {
		t.Errorf("rows after the resume: %d", len(rows))
	}
	erasures, _ := world.eraseStore.Erasures(ctx, 0)
	if len(erasures) != 2 || !erasures[1].Complete {
		t.Errorf("erases after the resume: %d", len(erasures))
	}
	if resumed, err := world.eraser().Resume(ctx); err != nil || len(resumed) != 0 {
		t.Errorf("a resume with nothing left: %+v, %v", resumed, err)
	}
}

// A restart mid-erasure resumes: killed after the first ERASE, the restarted device re-keys the segment; killed
// between a CLOSURE and its ERASE, it finds the CLOSURE and destroys the keys it lists, completing the erasure.
func TestMailEraseResumesAfterARestartAtEachStep(t *testing.T) {
	for _, step := range []string{"before the closure", "between the closure and its erase"} {
		world := newMailEraseTestWorld(t)
		ctx := context.Background()
		ids := world.ingestMessages("One", "Two")
		segmentPath := MailIndexPath(world.month, 0)
		killed := errors.New("killed " + step)
		if step == "before the closure" {
			world.eraseStore.failClosure = killed
		} else {
			world.eraseStore.failErase = killed
		}
		erasure, err := world.eraser().Erase(ctx, world.month, ids[:1])
		if !errors.Is(err, killed) || erasure == nil || erasure.State != MailErasureRewriting {
			t.Fatalf("%s: %+v, %v", step, erasure, err)
		}
		if step != "before the closure" && len(world.eraseStore.openableVersions(segmentPath)) < 2 {
			t.Fatalf("%s: the replaced chain's keys should still stand", step)
		}
		resumed, err := world.eraser().Resume(ctx)
		if err != nil || len(resumed) != 1 || resumed[0].State != MailErasureDone || resumed[0].ErasureId != erasure.ErasureId {
			t.Fatalf("%s: resume %+v, %v", step, resumed, err)
		}
		if rows := world.rowIds(); !slices.Equal(rows, ids[1:]) {
			t.Errorf("%s: rows %d", step, len(rows))
		}
		if openable := world.eraseStore.openableVersions(segmentPath); len(openable) != 1 {
			t.Errorf("%s: %d versions of the segment keep a key", step, len(openable))
		}
		erasures, _ := world.eraseStore.Erasures(ctx, 0)
		if len(erasures) != 2 || !erasures[1].Complete || len(world.eraseStore.closedPaths) != 1 {
			t.Errorf("%s: %d erases, %d closures", step, len(erasures), len(world.eraseStore.closedPaths))
		}
	}
}

// A device whose i/ write meets the CLOSURE's 409 re-applies without the erased rows: an ingest's append that lost
// to an erasure lands on the segment the CLOSURE left.
func TestMailIndexWriterLosingToAClosureWritesNoErasedRowBack(t *testing.T) {
	world := newMailEraseTestWorld(t)
	ctx := context.Background()
	ids := world.ingestMessages("One", "Two")
	later := world.depositMessage(testMailIngestMessage("Later", "body"))
	// the erasure lands between the ingest's read of the segment and its push
	world.store.beforeWrite = func() {
		if erasure, err := world.eraser().Erase(ctx, world.month, ids[:1]); err != nil || erasure.State != MailErasureDone {
			t.Errorf("the racing erasure: %+v, %v", erasure, err)
		}
	}
	if pass, err := world.slotIngestor().Ingest(ctx); err != nil || pass.Ingested != 1 {
		t.Fatalf("the ingest that lost: %+v, %v", pass, err)
	}
	if rows := world.rowIds(); !slices.Equal(rows, []Id{ids[1], later.id}) {
		t.Errorf("rows after the race: %d", len(rows))
	}
}

// The refusals: a sidecar that does not administer the repo, a message that never stood, and a general repo's
// versions, which name no slot, each with nothing destroyed.
func TestMailEraseRefusals(t *testing.T) {
	world := newMailEraseTestWorld(t)
	ctx := context.Background()
	ids := world.ingestMessages("One")
	world.authority.admin = false
	eraser := world.eraser()
	if _, err := eraser.Erase(ctx, world.month, ids); !errors.Is(err, ErrMailNotEraser) {
		t.Errorf("a non-admin erase: %v", err)
	}
	if _, err := eraser.Resume(ctx); !errors.Is(err, ErrMailNotEraser) {
		t.Errorf("a non-admin resume: %v", err)
	}
	if _, err := eraser.ShredTrash(ctx); !errors.Is(err, ErrMailNotEraser) {
		t.Errorf("a non-admin shred: %v", err)
	}
	unbound := newMailEraser(world.repoId, world.eraseStore, world.repo, &MailEraserArgs{SidecarId: NewId()})
	if _, err := unbound.Erase(ctx, world.month, ids); !errors.Is(err, ErrMailNotEraser) {
		t.Errorf("an erase with no authority: %v", err)
	}
	world.authority.admin = true
	if _, err := world.eraser().Erase(ctx, world.month, []Id{ids[0], NewId()}); !errors.Is(err, ErrMailMessageAbsent) {
		t.Errorf("a message that never stood: %v", err)
	}
	if erasures, _ := world.eraseStore.Erasures(ctx, 0); len(erasures) != 0 {
		t.Fatalf("a refused erase destroyed keys: %d", len(erasures))
	}

	group := newMailEraseTestWorld(t)
	group.eraseStore.slotless = true
	groupIds := group.ingestMessages("To the group")
	if _, err := group.eraser().Erase(ctx, group.month, groupIds); !errors.Is(err, ErrMailNotShreddable) {
		t.Errorf("a general repo's message: %v", err)
	}
	if erasures, _ := group.eraseStore.Erasures(ctx, 0); len(erasures) != 0 || len(group.purge.messageIds) != 0 {
		t.Error("a message that cannot be shredded was claimed erased")
	}
}

// A reader's Refresh purges this device's copies of what another device erased, once.
func TestMailEraseRefreshPurgesWhatAnotherDeviceErased(t *testing.T) {
	world := newMailEraseTestWorld(t)
	ctx := context.Background()
	ids := world.ingestMessages("One", "Two")
	readerPurge := &mailEraseTestPurge{}
	reader := newMailEraser(world.repoId, world.eraseStore, world.repo, &MailEraserArgs{SidecarId: NewId(), Purge: readerPurge})
	if erased, err := reader.Refresh(ctx); err != nil || len(erased) != 0 {
		t.Fatalf("a refresh with no erasure: %v, %v", erased, err)
	}
	if _, err := world.eraser().Erase(ctx, world.month, ids[:1]); err != nil {
		t.Fatal(err)
	}
	if erased, err := reader.Refresh(ctx); err != nil || !slices.Equal(erased, ids[:1]) || !slices.Equal(readerPurge.messageIds, ids[:1]) {
		t.Fatalf("the reader's refresh: %v, %v, purged %d", erased, err, len(readerPurge.messageIds))
	}
	if erased, err := reader.Refresh(ctx); err != nil || len(erased) != 0 || len(readerPurge.messageIds) != 1 {
		t.Errorf("a second refresh: %v, %v", erased, err)
	}
}

// One message holds back no other's erasure: a group message trashed in a member's mailbox, whose body is not here, and one
// whose body is gone while its row stands are passed over, a month whose flags do not read is left, saying so, and what
// can go of their months and the later ones goes. A segment cut short may have lost a message's way out of trash, so
// nothing of its month goes.
func TestMailShredTrashPassesOverWhatItCannotErase(t *testing.T) {
	world := newMailEraseTestWorld(t)
	ctx := t.Context()
	ids := world.ingestMessages("Old trash", "Body gone", "Also old", "Kept")
	groupId, unreadId := NewId(), NewId()
	flags := func(month MailYearMonth, messageId Id) *MailFlagChange {
		return &MailFlagChange{Month: month, MessageId: messageId, Kind: protocol.MailFlagKind_MAIL_FLAG_TRASH, Set: true}
	}
	writer := NewMailFlagWriter(world.eraseStore, NewMailHlc(world.clock), NewId(), DefaultMailStoreSettings())
	// two months before the world's: one with a trashed group message alone, one whose segment is cut short
	groupMonth, unreadMonth := MailYearMonth(202001), MailYearMonth(202002)
	for _, change := range []*MailFlagChange{
		flags(groupMonth, NewId()), flags(unreadMonth, unreadId),
		flags(world.month, ids[0]), flags(world.month, ids[1]), flags(world.month, groupId), flags(world.month, ids[2]),
	} {
		if _, err := writer.Apply(ctx, []*MailFlagChange{change}); err != nil {
			t.Fatal(err)
		}
	}
	unreadPath := MailFlagPath(unreadMonth, 0)
	whole := world.eraseStore.file(unreadPath).content
	world.eraseStore.put(unreadPath, append(bytes.Clone(whole), whole[:len(whole)-1]...))
	bodyPath := MailMessagePath(world.month, ids[1])
	if err := world.eraseStore.Remove(ctx, bodyPath, world.eraseStore.file(bodyPath).version); err != nil {
		t.Fatal(err)
	}
	func() {
		// nothing of the body's history is left
		world.eraseStore.vaultLock.Lock()
		defer world.eraseStore.vaultLock.Unlock()
		delete(world.eraseStore.versions, bodyPath)
	}()
	world.clock.now = world.clock.now.Add(31 * 24 * time.Hour)

	shred, err := world.eraser().ShredTrash(ctx)
	if !errors.Is(err, ErrMailSegmentInvalid) || shred == nil {
		t.Fatalf("the shred: %+v, %v", shred, err)
	}
	if shred.Elsewhere != 2 || shred.Refused != 1 || shred.Waiting != 0 {
		t.Errorf("%d elsewhere, %d refused, %d waiting", shred.Elsewhere, shred.Refused, shred.Waiting)
	}
	erased := []Id{}
	for _, erasure := range shred.Erasures {
		if erasure.State != MailErasureDone {
			t.Errorf("an erasure %v", erasure.State)
		}
		erased = append(erased, erasure.MessageIds...)
	}
	want := []Id{ids[0], ids[2]}
	slices.SortFunc(erased, mailIdCompare)
	slices.SortFunc(want, mailIdCompare)
	if !slices.Equal(erased, want) {
		t.Errorf("%d erased, want the two whose bodies stand", len(erased))
	}
	for _, messageId := range want {
		if versions := world.eraseStore.openableVersions(MailMessagePath(world.month, messageId)); len(versions) != 0 {
			t.Errorf("%d versions of an erased body still open", len(versions))
		}
	}
	if len(world.eraseStore.openableVersions(MailMessagePath(world.month, ids[3]))) == 0 {
		t.Error("the kept message went")
	}
	// the cut segment holds its trash whole before the fault, and nothing of its month was judged by it
	if again, err := world.eraser().ShredTrash(ctx); !errors.Is(err, ErrMailSegmentInvalid) || len(again.Erasures) != 0 {
		t.Errorf("a second shred: %+v, %v", again, err)
	}
}

// The erase store with files that are served and do not open, each read of one ending in err.
type mailEraseUnopenedTestStore struct {
	*mailEraseTestStore
	unopened []string
	err      error
}

func (self *mailEraseUnopenedTestStore) Read(ctx context.Context, path string, maxByteCount int) ([]byte, uint64, error) {
	if slices.Contains(self.unopened, path) {
		return nil, 0, fmt.Errorf("%w: a file", self.err)
	}
	return self.mailEraseTestStore.Read(ctx, path, maxByteCount)
}

func (self *mailEraseUnopenedTestStore) ReadNewest(ctx context.Context, path string, maxByteCount int) ([]byte, time.Time, error) {
	if slices.Contains(self.unopened, path) {
		return nil, time.Time{}, fmt.Errorf("%w: a file", self.err)
	}
	return self.mailEraseTestStore.ReadNewest(ctx, path, maxByteCount)
}

// A month whose flags or index do not open is left, saying so, and holds back no later month's trash: no shred after it
// would read them either. A read that fails still ends the shred, for the next to try whole.
func TestMailShredTrashGoesPastAMonthThatDoesNotOpen(t *testing.T) {
	oldMonth := MailYearMonth(202001)
	away := errors.New("the store is away")
	for _, path := range []string{MailFlagPath(oldMonth, 0), MailIndexPath(oldMonth, 0)} {
		for _, readErr := range []error{ErrEvsSealInvalid, ErrEvsErased, ErrEvsObjectMissing, ErrEvsEntryRefused, away} {
			world := newMailEraseTestWorld(t)
			ctx := t.Context()
			ids := world.ingestMessages("Old trash")
			world.eraseStore.put(MailIndexPath(oldMonth, 0), mailSegmentAppend(nil, testMailRecord(t, testMailIndexEntry(1, testMailDayMillis(oldMonth, 1)))))
			writer := NewMailFlagWriter(world.eraseStore, NewMailHlc(world.clock), NewId(), DefaultMailStoreSettings())
			for _, change := range []*MailFlagChange{
				{Month: oldMonth, MessageId: testMailId(1), Kind: protocol.MailFlagKind_MAIL_FLAG_TRASH, Set: true},
				{Month: world.month, MessageId: ids[0], Kind: protocol.MailFlagKind_MAIL_FLAG_TRASH, Set: true},
			} {
				if _, err := writer.Apply(ctx, []*MailFlagChange{change}); err != nil {
					t.Fatal(err)
				}
			}
			world.clock.now = world.clock.now.Add(31 * 24 * time.Hour)
			store := &mailEraseUnopenedTestStore{mailEraseTestStore: world.eraseStore, unopened: []string{path}, err: readErr}
			eraser := newMailEraser(world.repoId, store, world.repo, &MailEraserArgs{
				SidecarId: NewId(), Authority: world.authority, Purge: world.purge, Clock: world.clock,
				ServerTime: world.serverTime, HostedStorage: world.hostedStorage, TrashDates: world.trashDates,
			})
			shred, err := eraser.ShredTrash(ctx)
			if !errors.Is(err, readErr) || shred == nil {
				t.Fatalf("%s, %v: %+v, %v", path, readErr, shred, err)
			}
			if readErr == away {
				if len(shred.Erasures) != 0 {
					t.Errorf("%s: a read that fails: %d erasures", path, len(shred.Erasures))
				}
				continue
			}
			if len(shred.Erasures) != 1 || shred.Erasures[0].State != MailErasureDone || !slices.Equal(shred.Erasures[0].MessageIds, ids) {
				t.Errorf("%s, %v: the later month's trash stays: %+v", path, readErr, shred)
			}
		}
	}
}

// A message of month with its i/ row, each in a slot of its own, written as an ingest of that month would.
func (self *mailEraseTestWorld) writeMessage(month MailYearMonth, n uint64) Id {
	self.t.Helper()
	entry := testMailIndexEntry(n, testMailDayMillis(month, 1))
	if _, err := self.eraseStore.Write(self.t.Context(), []*mailStoreWrite{
		{Path: MailMessagePath(month, testMailId(n)), Content: testMailIngestMessage("Old", "body")},
		{Path: MailIndexPath(month, 0), Content: mailSegmentAppend(nil, testMailRecord(self.t, entry))},
	}); err != nil {
		self.t.Fatal(err)
	}
	return testMailId(n)
}

// An erasure whose month holds an i/ segment that does not open stays open, saying so, and holds back no erasure after
// it: that segment reads the same at each resume. A read that fails still ends the resume. Once the segment opens the
// next resume finishes it.
func TestMailEraseResumeGoesPastAMonthThatDoesNotOpen(t *testing.T) {
	oldMonth := MailYearMonth(202001)
	away := errors.New("the store is away")
	for _, readErr := range []error{ErrEvsSealInvalid, ErrEvsErased, ErrEvsObjectMissing, ErrEvsEntryRefused, ErrMailSegmentInvalid, away} {
		world := newMailEraseTestWorld(t)
		ctx := t.Context()
		ids := world.ingestMessages("Later")
		oldId := world.writeMessage(oldMonth, 1)
		killed := errors.New("killed before the part")
		erase := func(month MailYearMonth, messageId Id) Id {
			world.eraseStore.failClosure = killed
			erasure, err := world.eraser().Erase(ctx, month, []Id{messageId})
			if !errors.Is(err, killed) || erasure == nil || erasure.State != MailErasureRewriting {
				t.Fatalf("the killed erasure: %+v, %v", erasure, err)
			}
			return erasure.ErasureId
		}
		oldErasureId, laterErasureId := erase(oldMonth, oldId), erase(world.month, ids[0])
		store := &mailEraseUnopenedTestStore{mailEraseTestStore: world.eraseStore, unopened: []string{MailIndexPath(oldMonth, 0)}, err: readErr}
		eraser := newMailEraser(world.repoId, store, world.repo, &MailEraserArgs{
			SidecarId: NewId(), Authority: world.authority, Purge: world.purge, Clock: world.clock,
		})
		resumed, err := eraser.Resume(ctx)
		if !errors.Is(err, readErr) || len(resumed) == 0 || resumed[0].ErasureId != oldErasureId || resumed[0].State != MailErasureRewriting {
			t.Fatalf("%v: the resume: %v, %v", readErr, testMailErasureStates(resumed), err)
		}
		if readErr == away {
			if len(resumed) != 1 {
				t.Errorf("a read that fails: %v", testMailErasureStates(resumed))
			}
			continue
		}
		if len(resumed) != 2 || resumed[1].ErasureId != laterErasureId || resumed[1].State != MailErasureDone || len(world.rowIds()) != 0 {
			t.Fatalf("%v: the later erasure is held back: %v, %d rows", readErr, testMailErasureStates(resumed), len(world.rowIds()))
		}
		resumed, err = world.eraser().Resume(ctx)
		if err != nil || len(resumed) != 1 || resumed[0].ErasureId != oldErasureId || resumed[0].State != MailErasureDone {
			t.Fatalf("%v: once the segment opens: %v, %v", readErr, testMailErasureStates(resumed), err)
		}
	}
}

// §11.13's bound at the floor: the ⌈bytes / floor⌉-th 00:00 UTC after the time to try again.
func TestMailEraseFinishIsTheFloorsBound(t *testing.T) {
	nextTry := time.Date(2026, time.November, 14, 9, 30, 0, 0, time.UTC)
	floor := int64(3008 * 1024)
	for bytesLeft, want := range map[int64]time.Time{
		1:          time.Date(2026, time.November, 15, 0, 0, 0, 0, time.UTC),
		floor:      time.Date(2026, time.November, 15, 0, 0, 0, 0, time.UTC),
		floor + 1:  time.Date(2026, time.November, 16, 0, 0, 0, 0, time.UTC),
		10 * floor: time.Date(2026, time.November, 24, 0, 0, 0, 0, time.UTC),
	} {
		if finish := mailEraseFinish(nextTry, bytesLeft, floor); !finish.Equal(want) {
			t.Errorf("%d bytes left: %s, want %s", bytesLeft, finish, want)
		}
	}
	if !mailEraseFinish(nextTry, 0, floor).IsZero() || !mailEraseFinish(nextTry, 1, 0).IsZero() {
		t.Error("no bytes or no floor gives an estimate")
	}
}

// QD-1132's mail case in a format-1 mailbox: an erasure whose i/ row another step took before its part ran has no
// part's ERASE left to say complete, and format 1 has no completion ERASE (COMPLETION is format 2's flag, QD-1137). Its
// resume finds nothing left, sends nothing and reads it done on this device, though evs's state still shows it
// incomplete, and so does every resume after (settleFormat1).
func TestMailEraseFormat1WithNoSegmentLeftReadsDoneOnThisDevice(t *testing.T) {
	world := newMailEraseTestWorld(t)
	ctx := context.Background()
	ids := world.ingestMessages("One")
	erasure := testMailEraseFormat1RowTaken(t, world, ids[:1])
	before := len(world.eraseStore.committedErasures())
	for range 2 {
		resumed, err := world.eraser().Resume(ctx)
		if err != nil || len(resumed) != 1 || resumed[0].State != MailErasureDone || resumed[0].ErasureId != erasure.ErasureId {
			t.Fatalf("the resume: %v, %v", testMailErasureStates(resumed), err)
		}
	}
	committed := world.eraseStore.committedErasures()
	if len(committed) != before || world.eraseStore.refusedCompletions != 0 {
		t.Fatalf("%d ERASEs committed after the row was taken, %d completions tried", len(committed)-before, world.eraseStore.refusedCompletions)
	}
	if mailErasureComplete(committed, erasure.ErasureId) {
		t.Fatal("evs's state shows complete an erasure no ERASE of it completed")
	}
}

// A format-1 erasure with nothing left no longer ends a resume at itself (QD-1137): read rewriting, it held back every
// erasure after it, so a later erasure killed between its part's CLOSURE and that CLOSURE's ERASE kept its replaced
// segment's keys. The resume reads the first done on this device and goes on to the second, whose orphaned CLOSURE's
// keys go by an ERASE that completes it at evs.
func TestMailEraseFormat1ResumeGoesPastAnErasureWithNothingLeft(t *testing.T) {
	world := newMailEraseTestWorld(t)
	ctx := context.Background()
	ids := world.ingestMessages("One", "Two")
	first := testMailEraseFormat1RowTaken(t, world, ids[:1])
	crash := errors.New("killed between the CLOSURE and its ERASE")
	world.eraseStore.eraseCount, world.eraseStore.failErase = 0, crash
	second, err := world.eraser().Erase(ctx, world.month, ids[1:])
	if !errors.Is(err, crash) || second == nil || second.State != MailErasureRewriting {
		t.Fatalf("the killed erasure: %+v, %v", second, err)
	}
	segmentPath := MailIndexPath(world.month, 0)
	if open := world.eraseStore.openableVersions(segmentPath); len(open) != 2 {
		t.Fatalf("the segment's versions a key opens before the resume: %v", open)
	}
	resumed, err := world.eraser().Resume(ctx)
	if err != nil || len(resumed) != 2 || resumed[0].ErasureId != first.ErasureId || resumed[0].State != MailErasureDone ||
		resumed[1].ErasureId != second.ErasureId || resumed[1].State != MailErasureDone {
		t.Fatalf("the resume: %v, %v", testMailErasureStates(resumed), err)
	}
	if open := world.eraseStore.openableVersions(segmentPath); len(open) != 1 {
		t.Fatalf("the segment's versions a key opens after the resume: %v", open)
	}
	committed := world.eraseStore.committedErasures()
	if mailErasureComplete(committed, first.ErasureId) || !mailErasureComplete(committed, second.ErasureId) {
		t.Fatal("the first erasure should stand incomplete at evs and the second complete by its orphan's ERASE")
	}
}

// Before a format-1 erasure reads done on this device its deposits' inventory is taken again (§15.14, FS-13): a deposit
// of its message standing since its first ERASE, as a receiver's retried deposit, has its slot taken by an ERASE that
// says complete, which evs then shows. An inventory a deposit ref does not answer reads nothing done and takes
// nothing.
func TestMailEraseFormat1TakesTheDepositsInventoryAgainBeforeDone(t *testing.T) {
	world := newMailEraseTestWorld(t)
	ctx := context.Background()
	ids := world.ingestMessages("One")
	erasure := testMailEraseFormat1RowTaken(t, world, ids[:1])
	retried := world.depositMessage(testMailIngestMessage("One", "body"))
	func() {
		world.repo.stateLock.Lock()
		defer world.repo.stateLock.Unlock()
		retried.id = ids[0]
	}()
	before := len(world.eraseStore.committedErasures())
	unanswered := errors.New("a deposit ref did not answer")
	resumer := world.eraser()
	resumer.deposits = &mailEraseUnansweredDeposits{mailEraseDeposits: resumer.deposits, err: unanswered}
	resumed, err := resumer.Resume(ctx)
	if !errors.Is(err, unanswered) || len(resumed) != 1 || resumed[0].State != MailErasureRewriting {
		t.Fatalf("the resume whose inventory a ref did not answer: %v, %v", testMailErasureStates(resumed), err)
	}
	if len(world.eraseStore.committedErasures()) != before || !world.eraseStore.slotHeld(retried.slotId) {
		t.Fatal("an inventory a ref did not answer took something")
	}
	resumed, err = world.eraser().Resume(ctx)
	if err != nil || len(resumed) != 1 || resumed[0].State != MailErasureDone {
		t.Fatalf("the resume: %v, %v", testMailErasureStates(resumed), err)
	}
	committed := world.eraseStore.committedErasures()
	if world.eraseStore.slotHeld(retried.slotId) || len(committed) != before+1 || !mailErasureComplete(committed, erasure.ErasureId) {
		t.Fatalf("the retried deposit's slot held %v, %d ERASEs committed", world.eraseStore.slotHeld(retried.slotId), len(committed)-before)
	}
	if erased := committed[len(committed)-1]; len(erased.Keys) != 1 || erased.Keys[0].SlotId != retried.slotId || !erased.Complete {
		t.Fatalf("the ERASE of the retried deposit: %+v", erased)
	}
}

// The states of erasures, in order, for a failure's message.
func testMailErasureStates(erasures []*MailErasure) []string {
	states := []string{}
	for _, erasure := range erasures {
		states = append(states, erasure.State)
	}
	return states
}

// The repo's deposit refs, every one of which fails to answer.
type mailEraseUnansweredDeposits struct {
	mailEraseDeposits
	err error
}

func (self *mailEraseUnansweredDeposits) depositWalks(ctx context.Context, depositorId Id, messageIds []Id, stretches func(ctx context.Context) ([]*evsErasedStretch, error)) ([]*mailDepositWalk, error) {
	return nil, self.err
}

// A format-1 erasure of messages stopped before its part's CLOSURE, whose rows another step of it then took, so no
// part's ERASE is left to say complete: it reads rewriting.
func testMailEraseFormat1RowTaken(t *testing.T, world *mailEraseTestWorld, messageIds []Id) *MailErasure {
	t.Helper()
	ctx := context.Background()
	stopped := errors.New("stopped before its part")
	world.eraseStore.failClosure = stopped
	eraser := world.eraser()
	erasure, err := eraser.Erase(ctx, world.month, messageIds)
	if !errors.Is(err, stopped) || erasure == nil || erasure.State != MailErasureRewriting {
		t.Fatalf("the stopped erasure: %+v, %v", erasure, err)
	}
	for _, messageId := range messageIds {
		testMailEraseTakeRow(t, world, eraser, erasure.ErasureId, messageId, erasure.ErasureId)
	}
	return erasure
}

// Takes messageId's row out of the month's first i/ segment by a CLOSURE under closureErasureId and an ERASE of the
// replaced chain's keys under eraseErasureId, as another erasure step does, leaving the erasure no segment.
func testMailEraseTakeRow(t *testing.T, world *mailEraseTestWorld, eraser *MailEraser, closureErasureId Id, messageId Id, eraseErasureId Id) {
	t.Helper()
	ctx := context.Background()
	segmentPath := MailIndexPath(world.month, 0)
	content, version, err := world.eraseStore.Read(ctx, segmentPath, mailIndexSegmentReadMaxByteCount)
	if err != nil {
		t.Fatal(err)
	}
	without, removedCount, err := mailSegmentWithout(content, world.month, []mailErasedMessage{{Month: world.month, MessageId: messageId}})
	if err != nil {
		t.Fatal(err)
	}
	if removedCount != 1 {
		t.Fatalf("the segment lost %d rows", removedCount)
	}
	keys := testMailEraseKeysOf(t, eraser, segmentPath)
	if err := world.eraseStore.Closure(ctx, closureErasureId, segmentPath, without, version, keys); err != nil {
		t.Fatal(err)
	}
	if err := world.eraseStore.mailVaultTestStore.Erase(ctx, &EvsEraseArgs{ErasureId: eraseErasureId, Keys: keys}); err != nil {
		t.Fatal(err)
	}
}

// An ingest pass leaves the trash alone, however old: what knows our server's time takes it (mail_component_trash.go), at
// the retention, on a device that administers the mailbox, with this device's own copies. What a failed erasure left goes
// at the next look.
func TestMailIngestLeavesTrashToTheEraserAtItsRetention(t *testing.T) {
	world := newMailEraseTestWorld(t)
	ctx := t.Context()
	ids := world.ingestMessages("Old trash", "New trash", "Kept")
	start, day := world.clock.Now(), 24*time.Hour
	stand := func(what string, want ...Id) {
		t.Helper()
		rows, want := world.rowIds(), slices.Clone(want)
		slices.SortFunc(rows, mailIdCompare)
		slices.SortFunc(want, mailIdCompare)
		if !slices.Equal(rows, want) {
			t.Fatalf("%s: %d messages stand, want %d", what, len(rows), len(want))
		}
	}
	eraser := func(administers bool) *MailEraser {
		return newMailEraser(world.repoId, world.eraseStore, world.repo, &MailEraserArgs{
			SidecarId: NewId(), Authority: &mailEraseTestAuthority{admin: administers}, Purge: world.purge, Clock: world.clock,
			ServerTime: world.serverTime, HostedStorage: world.hostedStorage, TrashDates: world.trashDates,
		})
	}
	look := func(what string, administers bool, wantErr error, want ...Id) {
		t.Helper()
		if _, err := eraser(administers).ShredTrash(ctx); !errors.Is(err, wantErr) {
			t.Fatalf("%s: %v", what, err)
		}
		stand(what, want...)
	}
	world.trash(true, ids[0])
	world.clock.now = start.Add(30*day - time.Minute)
	look("a minute before the retention", true, nil, ids...)
	world.clock.now = start.Add(30 * day)
	ingestor := world.slotIngestor()
	ingestor.eraser = eraser(true)
	if _, err := ingestor.Ingest(ctx); err != nil {
		t.Fatal(err)
	}
	stand("after an ingest pass at the retention", ids...)
	look("on a device that does not administer the mailbox", false, ErrMailNotEraser, ids...)
	failure := errors.New("a synthetic failure")
	func() {
		world.eraseStore.eraseLock.Lock()
		defer world.eraseStore.eraseLock.Unlock()
		world.eraseStore.failErase, world.eraseStore.eraseCount = failure, 1
	}()
	look("after a failed erasure", true, failure, ids...)
	look("at the next look", true, nil, ids[1:]...)
	world.clock.now = start.Add(31 * day)
	world.trash(true, ids[1])
	look("the day after, with a message just trashed", true, nil, ids[1:]...)
	world.clock.now = start.Add(61 * day)
	look("30 days after it", true, nil, ids[2])
	if !slices.Contains(world.purge.messageIds, ids[0]) || !slices.Contains(world.purge.messageIds, ids[1]) || slices.Contains(world.purge.messageIds, ids[2]) {
		t.Errorf("this device's own copies: %d purged", len(world.purge.messageIds))
	}
}
