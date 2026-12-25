//go:build !sidecar_http && !ios_extension

// record_merge_vouched.go and record_merge_compare.go on sidecartest's streams: the sessions of a second device's vault
// in the vault it is merged into, for a writer that the destination's log never admitted. Its entries read as vouched
// for by the device that merged them, in that one stream alone, and never start or allow anything. External, as
// record_merge_test.go.

package sidecar_test

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The driver's merge entry in the destination's log, vouching for writers by the keys the source holds. The position
// it stands at.
func (self *testRecordMerge) vouch(writers ...*testRecordDevice) uint64 {
	entry := sidecar.ConfigHostedMerge{
		SourceGenesisSha256: [32]byte(self.genesis),
		SidecarId:           self.driver.sidecarId,
		MigrationId:         self.migrationId,
		At:                  self.destination.auth.Tip().Pin().GetVersion() + 1,
	}
	for _, writer := range writers {
		entry.Writers = append(entry.Writers, sidecar.ConfigHostedMergeWriter{
			SidecarId: writer.sidecarId, IdentityKeySha256: bridge.SigningKeyHash(sidecartest.IdentityPublicKeyOf(writer.key)),
		})
	}
	slices.SortFunc(entry.Writers, func(a sidecar.ConfigHostedMergeWriter, b sidecar.ConfigHostedMergeWriter) int {
		return a.SidecarId.Cmp(b.SidecarId)
	})
	self.destination.fixture.Merges = append(self.destination.fixture.Merges, entry)
	self.destination.publish()
	return entry.At
}

// The merge as a second device's run asks for it.
func (self *testRecordMerge) leaveBehind(compare bool) (*sidecar.RecordVaultMergeResult, error) {
	args := self.transferArgs()
	args.LeaveBehind, args.Compare = true, compare
	return sidecar.RecordMergeVault(self.t.Context(), args)
}

// Notes in the source, each its writer's next entry.
func (self *testRecordMerge) notes(writer *testRecordDevice, texts ...string) {
	self.t.Helper()
	record := writer.open()
	for _, text := range texts {
		testRecordAppend(self.t, record, testRecordNote(nil, text))
	}
	if err := record.Flush(self.t.Context()); err != nil {
		self.t.Fatal(err)
	}
}

// The device with its key in another world, which knows nothing of it.
func (self *testRecordDevice) in(world *testRecordWorld) *testRecordDevice {
	return &testRecordDevice{t: self.t, world: world, sidecarId: self.sidecarId, key: self.key}
}

// The device's record over streams that know the merge streams, which a test device's own tap doesn't.
func (self *testRecordDevice) openMerged() *sidecar.SidecarRecord {
	self.t.Helper()
	record, err := sidecar.NewSidecarRecord(&sidecar.SidecarRecordArgs{
		SidecarId: self.sidecarId, IdentityPublicKey: sidecartest.IdentityPublicKeyOf(self.key), Store: self.store, Sign: self.sign,
		Spool: self.spool, Runs: self.world.runs, Streams: self.world.streams.For(self.sidecarId),
		Auth: func() sidecar.RecordAuthView { return self.world.auth.Tip() }, Clock: self.world.clock, Settings: self.settings,
	})
	if err != nil {
		self.t.Fatal(err)
	}
	return record
}

// Takes a device's rights in the world's vault, its key and its member kept as a removed device's row keeps them.
func (self *testRecordWorld) removeDevice(sidecarId sidecar.Id) {
	repo := self.fixture.Repos[self.vaultId]
	for _, listed := range []*[]sidecar.Id{&repo.Readers, &repo.Writers, &repo.Admins, &repo.Consented, &repo.Depositors} {
		*listed = slices.DeleteFunc(*listed, func(id sidecar.Id) bool { return id == sidecarId })
	}
	self.publish()
}

// The texts of the notes that a fresh reader of the destination holds apart, each held to be vouched for by the driver
// and to come from the source's log, and how many entries it judged.
func (self *testRecordMerge) readVouched(reader *testRecordReader) (texts []string, judgedCount int) {
	self.t.Helper()
	judged := reader.sync(self.t, self.destination)
	texts = []string{}
	for _, entry := range reader.reader.EntriesApart(self.destination.vaultId) {
		if entry.Right != sidecar.RecordEntryRightVouched || entry.VouchedBy != self.driver.sidecarId {
			self.t.Fatalf("an entry apart is %s, vouched for by %s", entry.Right, entry.VouchedBy)
		}
		if logId, other := entry.SourceLogId(); !other || logId != self.source.vaultId {
			self.t.Fatalf("a vouched entry's log_id names %s", logId)
		}
		texts = append(texts, testRecordMergeText(self.t, entry))
	}
	return texts, len(judged)
}

// A writer that the destination never admitted goes over where the driver's merge entry names it, and its entries read
// apart as vouched for. In a stream of its own the same key counts for nothing. Without the entry the merge refuses.
func TestVouchedWriterCountsOnlyInItsMergeStream(t *testing.T) {
	merge := newTestRecordMerge(t)
	destination := merge.destination
	writer := merge.source.device(true)
	merge.notes(writer, "one", "two")
	if _, err := merge.run(nil); !errors.Is(err, sidecar.ErrStorageMergeRefused) {
		t.Fatalf("a writer nobody vouches for: %v", err)
	}
	if merge.standing() != 0 || merge.head() != nil {
		t.Fatal("a refused merge wrote")
	}
	merge.vouch(writer)
	if result, err := merge.run(nil); err != nil || result.Filed != 2 || result.Refused != 0 || len(result.Behind) != 0 {
		t.Fatalf("the merge did %+v, %v", result, err)
	}
	reader := destination.newReader(nil, nil)
	if texts, judgedCount := merge.readVouched(reader); !slices.Equal(texts, []string{"one", "two"}) || judgedCount != 0 {
		t.Fatalf("read %v apart and %d judged", texts, judgedCount)
	}
	if reasons := append(reader.reasons(), merge.reasons()...); len(reasons) != 0 {
		t.Fatalf("alarms %v", reasons)
	}

	if err := destination.streams.Grant(destination.vaultId, writer.sidecarId, sidecartest.RecordStreamsScope{Read: true, Write: true}); err != nil {
		t.Fatal(err)
	}
	testRecordPushTo(t, destination, writer, []uint64{1}, []*sidecar.RecordSealedEntry{writer.in(destination).handChain().seal("in a stream of its own")})
	if texts, judgedCount := merge.readVouched(reader); len(texts) != 2 || judgedCount != 0 {
		t.Fatalf("read %v apart and %d judged after the writer's own push", texts, judgedCount)
	}
	if reasons := reader.reasons(); !slices.Contains(reasons, sidecar.SidecarRecordAlarmBadEntry) {
		t.Fatalf("the writer's own push raised %v", reasons)
	}
}

// In the merge stream too, an entry that names the destination's own log needs that log's own word for its writer.
func TestVouchedWriterOfAnEntryOfOurOwnLogIsRefused(t *testing.T) {
	ctx := t.Context()
	merge := newTestRecordMerge(t)
	destination, driver := merge.destination, merge.driver
	writer := merge.source.device(true)
	merge.vouch(writer)
	push := &sidecar.RecordStreamPush{
		PushId: sidecar.NewId(), WriterSidecarId: driver.sidecarId, SlotId: sidecar.NewId(), AuthPin: destination.auth.Tip().Pin(),
	}
	for index, sealed := range []*sidecar.RecordSealedEntry{writer.handChain().seal("of the source"), writer.in(destination).handChain().seal("of our own log")} {
		path, err := sidecar.RecordStreamPath(uint64(index + 1))
		if err != nil {
			t.Fatal(err)
		}
		push.SlotRows = append(push.SlotRows, sealed.SlotRow(uint32(index)))
		push.Entries = append(push.Entries, &sidecar.RecordStreamEntry{Path: path, Entry: sidecar.BlobOf(sealed.EntryBytes(&push.SlotId, uint32(index)))})
	}
	streams := destination.streams.For(driver.sidecarId).(sidecar.RecordMergeStreams)
	if _, err := streams.AppendMerged(ctx, destination.vaultId, merge.migrationId, push); err != nil {
		t.Fatal(err)
	}
	head := merge.head()
	moved, err := sidecar.SignEvsMoved(driver.sign, &sidecar.EvsMovedArgs{
		RepoId: destination.vaultId, RefId: head.RefId, Version: head.Version, Chain: [32]byte(head.Chain),
		MigrationId: merge.migrationId, SourceGenesisSha256: merge.genesis, Auth: destination.auth.Tip().Pin(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := streams.CloseMerged(ctx, destination.vaultId, merge.migrationId, moved, [][]byte{sidecartest.IdentityPublicKeyOf(writer.key)}); err != nil {
		t.Fatal(err)
	}
	reader := destination.newReader(nil, nil)
	if texts, judgedCount := merge.readVouched(reader); !slices.Equal(texts, []string{"of the source"}) || judgedCount != 0 {
		t.Fatalf("read %v apart and %d judged", texts, judgedCount)
	}
	if reasons := reader.reasons(); !slices.Contains(reasons, sidecar.SidecarRecordAlarmBadEntry) {
		t.Fatalf("an entry of our own log raised %v", reasons)
	}
}

// What the destination's log says of a vouched writer's id later, under its key or another, moves no entry.
func TestVouchedWritersIdLetInLaterChangesNothing(t *testing.T) {
	for _, sameKey := range []bool{true, false} {
		merge := newTestRecordMerge(t)
		writer := merge.source.device(true)
		merge.notes(writer, "one", "two")
		merge.vouch(writer)
		if _, err := merge.run(nil); err != nil {
			t.Fatal(err)
		}
		before := merge.destination.newReader(nil, nil)
		merge.readVouched(before)
		key := writer.key
		if !sameKey {
			var err error
			if _, key, err = ed25519.GenerateKey(nil); err != nil {
				t.Fatal(err)
			}
		}
		merge.destination.fixture.IdentityKeys[writer.sidecarId] = sidecartest.IdentityPublicKeyOf(key)
		merge.destination.fixture.Members[writer.sidecarId] = merge.destination.memberId
		merge.destination.publish()
		for _, reader := range []*testRecordReader{before, merge.destination.newReader(nil, nil)} {
			texts, judgedCount := merge.readVouched(reader)
			if !slices.Equal(texts, []string{"one", "two"}) || judgedCount != 0 {
				t.Errorf("same key %t: read %v apart and %d judged", sameKey, texts, judgedCount)
			}
			if reasons := reader.reasons(); len(reasons) != 0 {
				t.Errorf("same key %t: alarms %v", sameKey, reasons)
			}
		}
	}
}

// The merge stream outlives its device, except where the device was compromised by the time of its entry.
func TestMergedSessionsStayReadableAfterTheirDeviceIsRemoved(t *testing.T) {
	for _, test := range []struct {
		name        string
		compromised bool
		// from the entry's position
		sinceOffset int
		read        bool
	}{
		{name: "removed", read: true},
		{name: "compromised after the entry", compromised: true, sinceOffset: 1, read: true},
		{name: "compromised at the entry", compromised: true},
		{name: "compromised before the entry", compromised: true, sinceOffset: -1},
	} {
		merge := newTestRecordMerge(t)
		writer := merge.source.device(true)
		merge.notes(writer, "one")
		at := merge.vouch(writer)
		if _, err := merge.run(nil); err != nil {
			t.Fatal(err)
		}
		if test.compromised {
			merge.destination.fixture.CompromisedSince = map[sidecar.Id]uint64{merge.driver.sidecarId: uint64(int(at) + test.sinceOffset)}
		}
		merge.destination.removeDevice(merge.driver.sidecarId)
		reader := merge.destination.newReader(nil, nil)
		texts, _ := merge.readVouched(reader)
		if read := slices.Equal(texts, []string{"one"}); read != test.read || !read && len(texts) != 0 {
			t.Errorf("%s: read %v", test.name, texts)
		}
		if alarmed := len(reader.reasons()) != 0; alarmed == test.read {
			t.Errorf("%s: alarms %v", test.name, reader.reasons())
		}
	}
}

// A request that still waits in the source waits for nobody in the destination.
func TestVouchedApprovalNeverWaits(t *testing.T) {
	ctx := t.Context()
	merge := newTestRecordMerge(t)
	source, destination := merge.source, merge.destination
	requester, sourceApprover := source.device(true), source.device(true)
	request := testRecordParsedRequest(t, source.approvalRequest(requester, testRecordDnsSet(t, "198.51.100.7").Bytes, "set it", nil))
	requesterRecord := requester.open()
	if _, err := requesterRecord.Approvals().FileRequest(request); err != nil {
		t.Fatal(err)
	}
	if err := requesterRecord.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if pending, err := sourceApprover.open().Approvals().Pending(ctx); err != nil || len(pending) != 1 {
		t.Fatalf("%d requests wait in the source, %v", len(pending), err)
	}
	merge.vouch(requester)
	if _, err := merge.run(nil); err != nil {
		t.Fatal(err)
	}
	record := destination.device(true).openMerged()
	if pending, err := record.Approvals().Pending(ctx); err != nil || len(pending) != 0 {
		t.Fatalf("%d requests wait in the destination, %v", len(pending), err)
	}
	apart := record.Reader().EntriesApart(destination.vaultId)
	if len(apart) != 1 || apart[0].Kind() != sidecar.RecordKindApproval || apart[0].Right != sidecar.RecordEntryRightVouched {
		t.Fatalf("%d entries read apart", len(apart))
	}
}

// A session of a vouched writer's shows with the device that vouches for it, its text untrusted, also once the log lets
// that writer's id in under another key. Nothing opens it to go on from.
func TestVouchedSessionIsNamedAndUntrusted(t *testing.T) {
	ctx := t.Context()
	merge := newTestRecordMerge(t)
	destination := merge.destination
	writer := merge.source.device(true)
	record := writer.open()
	runId := sidecar.NewId()
	testRecordAppend(t, record, testSessionDraft(&runId, "from the second device"))
	if err := record.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	merge.vouch(writer)
	if _, err := merge.run(nil); err != nil {
		t.Fatal(err)
	}
	reader := destination.device(true).openMerged().SessionReader()
	for _, letIn := range []bool{false, true} {
		if letIn {
			destination.fixture.IdentityKeys[writer.sidecarId] = sidecartest.IdentityPublicKeyOf(destination.device(true).key)
			destination.fixture.Members[writer.sidecarId] = destination.memberId
			destination.publish()
		}
		page, err := reader.Page(ctx, &sidecar.SessionPageArgs{RunId: runId, NodeCount: 4})
		if err != nil {
			t.Fatal(err)
		}
		if page.VouchedBy == nil || *page.VouchedBy != merge.driver.sidecarId || len(page.Nodes) != 1 || !page.Nodes[0].Untrusted {
			t.Fatalf("let in %t: the page reads %+v", letIn, page)
		}
		if _, err := reader.Open(ctx, destination.vaultId, runId); !errors.Is(err, sidecar.ErrSessionRunUnchecked) {
			t.Fatalf("let in %t: opened to go on from it: %v", letIn, err)
		}
	}
}

// Entries that a compromise revocation in the destination reaches stay behind, named by their writer, while the rest
// goes over, and the comparing pass keeps saying so.
func TestCompromisedWritersEntriesStayBehind(t *testing.T) {
	merge := newTestRecordMerge(t)
	compromised, unknown := merge.source.device(true), merge.source.device(true)
	merge.notes(compromised, "one", "two")
	merge.notes(unknown, "three")
	merge.know(compromised)
	merge.destination.fixture.CompromisedSince = map[sidecar.Id]uint64{compromised.sidecarId: 1}
	merge.vouch(unknown)
	if _, err := merge.run(nil); !errors.Is(err, sidecar.ErrStorageMergeRefused) {
		t.Fatalf("a merge that leaves nothing behind: %v", err)
	}
	isBehind := func(result *sidecar.RecordVaultMergeResult) bool {
		return len(result.Behind) == 1 && result.Behind[0].WriterSidecarId == compromised.sidecarId && result.Behind[0].EntryCount == 2
	}
	result, err := merge.leaveBehind(false)
	if err != nil || result.Filed != 1 || !isBehind(result) {
		t.Fatalf("the merge did %+v, %v", result, err)
	}
	if texts, judgedCount := merge.readVouched(merge.destination.newReader(nil, nil)); !slices.Equal(texts, []string{"three"}) || judgedCount != 0 {
		t.Fatalf("read %v apart and %d judged", texts, judgedCount)
	}
	if result, err := merge.leaveBehind(true); err != nil || result.Missing != 0 || result.Held != 1 || !isBehind(result) {
		t.Fatalf("the comparing pass says %+v, %v", result, err)
	}
}

// The comparing pass writes nothing, before the merge as after it, and counts what the destination's readers lack. A
// stream that isn't closed counts for nothing.
func TestVaultMergeCompareWritesNothing(t *testing.T) {
	merge := newTestRecordMerge(t)
	writer := merge.source.device(true)
	merge.notes(writer, "one", "two", "three")
	merge.vouch(writer)
	if result, err := merge.leaveBehind(true); err != nil || result.Missing != 3 || result.Held != 0 || len(result.Behind) != 0 {
		t.Fatalf("before the merge: %+v, %v", result, err)
	}
	if merge.standing() != 0 || merge.head() != nil {
		t.Fatal("a comparing pass wrote")
	}
	tap := newTestRecordMergeTap(merge.destination.streams.For(merge.driver.sidecarId))
	tap.failClose = 1
	if _, err := merge.run(tap); !errors.Is(err, errTestRecordMergeKilled) {
		t.Fatalf("the merge killed before its close: %v", err)
	}
	if result, err := merge.leaveBehind(true); err != nil || result.Missing != 3 {
		t.Fatalf("before the close: %+v, %v", result, err)
	}
	if _, err := merge.leaveBehind(false); err != nil {
		t.Fatal(err)
	}
	closed := merge.head()
	if result, err := merge.leaveBehind(true); err != nil || result.Missing != 0 || result.Held != 3 || len(result.Behind) != 0 {
		t.Fatalf("after the merge: %+v, %v", result, err)
	}
	if head := merge.head(); head.Version != closed.Version || !bytes.Equal(head.Moved, closed.Moved) {
		t.Fatal("a comparing pass moved the closed stream")
	}
	merge.notes(writer, "four")
	if result, err := merge.leaveBehind(true); err != nil || result.Missing != 1 || result.Held != 3 {
		t.Fatalf("after one more entry at home: %+v, %v", result, err)
	}
}

// Closed before its device's entry stands, the stream would go without the writers it needs. So the merge waits and
// writes nothing, and its error isn't the refusal that ends a merge.
func TestVaultMergeThatLeavesBehindWaitsForItsEntry(t *testing.T) {
	merge := newTestRecordMerge(t)
	writer := merge.source.device(true)
	merge.notes(writer, "one")
	if _, err := merge.leaveBehind(false); err == nil || errors.Is(err, sidecar.ErrStorageMergeRefused) {
		t.Fatalf("a merge without its entry: %v", err)
	}
	merge.vouch(writer)
	merge.destination.fixture.Merges[0].MigrationId = sidecar.NewId()
	merge.destination.publish()
	if _, err := merge.leaveBehind(false); err == nil || errors.Is(err, sidecar.ErrStorageMergeRefused) {
		t.Fatalf("a merge under another move's entry: %v", err)
	}
	if merge.standing() != 0 || merge.head() != nil {
		t.Fatal("a merge that waits wrote")
	}
}

// Whom the entry has to name: the writers that the destination has no row for, by the keys the source holds. One the
// destination knows isn't listed, and one it knows as compromised stays behind.
func TestVaultMergeWritersNamesWhomTheEntryNeeds(t *testing.T) {
	merge := newTestRecordMerge(t)
	source := merge.source
	few, many, known, compromised := source.device(true), source.device(true), source.device(true), source.device(true)
	merge.notes(few, "one")
	merge.notes(many, "two", "three")
	merge.notes(known, "four")
	merge.notes(compromised, "five")
	merge.know(known, compromised)
	merge.destination.fixture.CompromisedSince = map[sidecar.Id]uint64{compromised.sidecarId: 1}
	merge.destination.publish()
	writers, err := sidecar.RecordVaultMergeWriters(t.Context(), merge.transferArgs())
	if err != nil {
		t.Fatal(err)
	}
	listed := []string{}
	for _, writer := range writers {
		listed = append(listed, fmt.Sprintf("%s %d %d", writer.SidecarId, writer.EntryCount, writer.BehindCount))
	}
	want := []string{
		fmt.Sprintf("%s 2 0", many.sidecarId), fmt.Sprintf("%s 1 0", few.sidecarId), fmt.Sprintf("%s 0 1", compromised.sidecarId),
	}
	if !slices.Equal(listed, want) {
		t.Fatalf("the writers are %v, not %v", listed, want)
	}
	if merge.standing() != 0 || merge.head() != nil {
		t.Fatal("listing the writers wrote")
	}
	named, behind := sidecar.RecordMergeEntryWriters(writers)
	if len(behind) != 1 || behind[0].WriterSidecarId != compromised.sidecarId || behind[0].EntryCount != 1 {
		t.Fatalf("behind the entry: %+v", behind)
	}
	merge.vouch(few, many)
	if entry := merge.destination.fixture.Merges[0]; !slices.Equal(named, entry.Writers) {
		t.Fatalf("the entry would name %v, not %v", named, entry.Writers)
	}
}

// An entry takes so many writers and no more, those of the most entries. The rest is counted as staying behind.
func TestRecordMergeEntryWritersPastTheMost(t *testing.T) {
	writers := []*sidecar.RecordMergeWriter{}
	for i := range sidecar.ConfigHostedMergeWriterMaxCount + 2 {
		writers = append(writers, &sidecar.RecordMergeWriter{SidecarId: sidecar.NewId(), EntryCount: 1000 - i})
	}
	writers[0].BehindCount = 3
	named, behind := sidecar.RecordMergeEntryWriters(writers)
	if len(named) != sidecar.ConfigHostedMergeWriterMaxCount ||
		!slices.IsSortedFunc(named, func(a sidecar.ConfigHostedMergeWriter, b sidecar.ConfigHostedMergeWriter) int {
			return a.SidecarId.Cmp(b.SidecarId)
		}) {
		t.Fatalf("the entry names %d writers, or not in their order", len(named))
	}
	behindIdCounts := map[sidecar.Id]int{}
	for _, writer := range behind {
		behindIdCounts[writer.WriterSidecarId] = writer.EntryCount
	}
	last := writers[len(writers)-2:]
	if len(behind) != 3 || behindIdCounts[writers[0].SidecarId] != 3 ||
		behindIdCounts[last[0].SidecarId] != last[0].EntryCount || behindIdCounts[last[1].SidecarId] != last[1].EntryCount {
		t.Fatalf("behind the entry: %v", behindIdCounts)
	}
	for _, writer := range last {
		if slices.ContainsFunc(named, func(name sidecar.ConfigHostedMergeWriter) bool { return name.SidecarId == writer.SidecarId }) {
			t.Error("a writer that stays behind is named")
		}
	}
}
