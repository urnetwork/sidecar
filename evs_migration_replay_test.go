//go:build !ios_extension

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A copy that stops goes on where it stopped, in a process of its own: past the log it verified, the records it checked
// and the versions it holds whole.
func TestStorageMigrationColdReplayResumes(t *testing.T) {
	world := newEvsTestWorld(t)
	for version := 1; version <= 5; version++ {
		// the third version's content lies in a segment
		world.push(&evsTestChange{path: "a.txt", content: []byte(fmt.Sprint(version)), segment: version == 3, introduced: version == 3})
	}
	store := newEvsTestStore(t)
	missingRecord := false
	omitCopiedRef := false
	handler := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if omitCopiedRef && request.Method == http.MethodGet && strings.HasSuffix(request.URL.Path, "/refs") {
			writer.Header().Set(EvsMigrationRefsNextHeader, EvsMigrationRefsEnd)
			empty, _ := proto.Marshal(&protocol.EvsRefsReply{Format: EvsRepoFormat1, All: true})
			writer.Write(empty)
			return
		}
		if missingRecord && request.Method == http.MethodPost && strings.HasSuffix(request.URL.Path, "/read") {
			body, _ := io.ReadAll(request.Body)
			request.Body = io.NopCloser(bytes.NewReader(body))
			read := &protocol.EvsReadRequest{}
			if proto.Unmarshal(body, read) == nil && len(read.GetPushes()) != 0 && read.GetPushes()[0].GetVersion() == 3 {
				world.stateLock.Lock()
				head := world.headSummaryWithLock()
				world.stateLock.Unlock()
				for _, frame := range []*protocol.EvsReadFrame{{Head: head}, {End: true}} {
					encoded, err := EncodeEvsReadFrame(frame)
					if err != nil {
						t.Error(err)
						return
					}
					writer.Write(encoded)
				}
				return
			}
		}
		world.ServeHTTP(writer, request)
	})
	open := func() *EvsMirror {
		t.Helper()
		reader := evsTestReaderThrough(t, world, handler, store, world.gkm, evsTestId("migration reader"))
		reader.client.settings.MovedFoldPageCount = 2
		mirror, err := newEvsMigrationMirror(reader.client, world.repoId, evsTestId("migration"), DefaultEvsMirrorSettings())
		if err != nil {
			t.Fatal(err)
		}
		return mirror
	}
	mirror := open()
	world.omitVersion = 4
	if _, err := mirror.syncMigration(t.Context()); !errors.Is(err, ErrEvsChainBroken) {
		t.Fatalf("accepted a log with a gap: %v", err)
	}
	if held, ok, err := mirror.store.Ref(world.refId); err != nil || ok {
		t.Fatalf("a rejected head made mirror progress: %+v, %v", held, err)
	}

	world.omitVersion = 0
	missingRecord = true
	if _, err := mirror.syncMigration(t.Context()); !errors.Is(err, ErrEvsReseedMirrorPartial) {
		t.Fatalf("accepted a missing record: %v", err)
	}
	// every record is checked before an object is copied, since a later one shows what was replaced
	if held, ok, err := mirror.store.Ref(world.refId); err != nil || ok {
		t.Fatalf("a ref copied with a record missing: %+v, %v", held, err)
	}
	log := &evsMigrationLog{store: mirror.store.store, repoId: world.repoId, refId: world.refId}
	if indexed, err := evsMigrationReadVersion(log.store, log.name("indexed-epochs")); err != nil || indexed != 2 {
		t.Fatalf("the records checked below the missing one: %d, %v", indexed, err)
	}
	logPagesAfterVerification := world.logPageCount

	missingRecord = false
	world.missingObjects = true
	mirror = open()
	if _, err := mirror.syncMigration(t.Context()); !errors.Is(err, ErrEvsReseedMirrorPartial) {
		t.Fatalf("accepted a missing segment: %v", err)
	}
	if held, ok, err := mirror.store.Ref(world.refId); err != nil || !ok || held.Version != 2 {
		t.Fatalf("completed prefix: %+v, %v", held, err)
	}

	world.missingObjects = false
	omitCopiedRef = true
	mirror = open()
	if _, err := mirror.syncMigration(t.Context()); !errors.Is(err, ErrEvsMirrorHeadLower) {
		t.Fatalf("a restart lost a partly copied ref before publishing its first inventory: %v", err)
	}
	if published, err := mirror.store.store.Open(evsMigrationCopiedRefs); !errors.Is(err, ErrSidecarStoreAbsent) {
		if published != nil {
			published.Close()
		}
		t.Fatalf("a failed restart published an inventory: %v", err)
	}
	omitCopiedRef = false
	mirror = open()
	result, err := mirror.syncMigration(t.Context())
	if err != nil || result.VersionCount != 3 || world.logPageCount != logPagesAfterVerification {
		t.Fatalf("restart replayed more than the incomplete versions: %+v, %v", result, err)
	}
	version, chain := world.head()
	if held, ok, err := mirror.store.Ref(world.refId); err != nil || !ok || held.Version != version || held.Chain != chain {
		t.Fatalf("mirror did not reach the source: %+v, %v", held, err)
	}
}

// Both passes over a migration record check the tail without keeping its items. The ordinary
// reader still returns them, and the arrival still sends the original payload.
func TestStorageMigrationChecksPathTailWithoutKeepingMoves(t *testing.T) {
	signer := newEvsTestSigner("migration mapper")
	root, err := proto.Marshal(&protocol.EvsPathMove{Sources: []*protocol.EvsSourcePath{{Epoch: 1}}})
	if err != nil {
		t.Fatal(err)
	}
	// The generated decoder skips large field numbers inside an unknown group.
	group := protowire.AppendTag(nil, 17, protowire.StartGroupType)
	group = protowire.AppendVarint(protowire.AppendTag(group, protowire.MaxValidNumber+1, protowire.VarintType), 1)
	group = protowire.AppendTag(group, 17, protowire.EndGroupType)
	invalid, err := proto.Marshal(&protocol.EvsPathMove{Sources: []*protocol.EvsSourcePath{{Epoch: 2}}})
	if err != nil {
		t.Fatal(err)
	}
	marked, err := EncodeEvsPurgeList(&protocol.EvsPurgeList{Marked: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name       string
		format2    bool
		grouped    bool
		badSource  bool
		badHash    bool
		extraStage bool
	}{
		{name: "legacy"},
		{name: "format 2", format2: true},
		{name: "legacy with ignored group", grouped: true},
		{name: "format 2 with ignored group", format2: true, grouped: true},
		{name: "signed invalid last source", badSource: true},
		{name: "changed tail", format2: true, badHash: true},
		{name: "unlisted staged segment", format2: true, extraStage: true},
	} {
		func(t *testing.T) {
			plan := evsTestPlan(t, signer, test.name, 0)
			plan.NewObjects = nil
			plan.Flags = uint32(protocol.EvsPushFlag_EVS_PUSH_PATH_EPOCH)
			plan.PathMapSha256 = evsTestBytes("map", sha256.Size)
			plan.MapSourceVersion, plan.MapSourceChain = plan.BaseVersion, plan.BaseChain[:]
			plan.TailMoves = [][]byte{root, nil, root}
			if test.grouped {
				plan.TailMoves[1] = group
			}
			if test.badSource {
				plan.TailMoves[2] = invalid
			}
			built, err := NewEvsStatementBuilder(signer.sign).Build(plan)
			if err != nil {
				t.Fatal(err)
			}
			defer built.Close()
			if err := built.Statement.Verify(signer.publicKey()); err != nil {
				t.Fatal(err)
			}
			payload := bytes.Clone(built.Payload)
			if test.badHash {
				parsed, err := ParseEvsPayload(payload)
				if err != nil {
					t.Fatal(err)
				}
				parsed.SetSection(protocol.EvsPayloadSection_EVS_PAYLOAD_TAIL_MOVES, evsJoinItems(plan.TailMoves[:2]))
				payload = parsed.Encode()
			}
			record := &EvsBatchRecord{
				Type: protocol.EvsBatchRecordType_EVS_BATCH_PUSH, RepoId: plan.RepoId, RefId: plan.RefId,
				PushId: plan.PushId, SignerSidecarId: signer.sidecarId, TimeMs: plan.TimeMs,
				Body: EvsPushRecordBody(built.Statement.Bytes, payload),
			}
			client := newEvsTestClient(t, http.NotFoundHandler(), newEvsTestStore(t)).client
			var tail *EvsBatchRecordTail
			if test.format2 {
				tail = &EvsBatchRecordTail{PurgeList: marked}
				if test.extraStage {
					tail.Staged = EvsEncodeStaged([][]byte{{1}})
				}
			} else {
				record.Type = protocol.EvsBatchRecordType_EVS_BATCH_RESEED
			}
			raw := record.Bytes(tail)
			ordinary, ordinaryErr := evsMirrorCheckRecordsOf(built.Statement, [][]byte{raw}, test.format2)
			mirror, err := newEvsMigrationMirror(client, plan.RepoId, evsTestId("migration"), DefaultEvsMirrorSettings())
			if err != nil {
				t.Fatal(err)
			}
			version := plan.BaseVersion + 1
			if err := mirror.store.Put(EvsMirrorStatementKey(plan.RefId, version), bytes.NewReader(built.Statement.Bytes)); err != nil {
				t.Fatal(err)
			}
			if err := mirror.store.Put(EvsMirrorRecordKey(plan.PushId, 0), bytes.NewReader(raw)); err != nil {
				t.Fatal(err)
			}
			run := &evsMirrorRun{mirror: mirror, result: &EvsMirrorSyncResult{}}
			head := &EvsVerifiedHead{RepoId: plan.RepoId, RefId: plan.RefId, Version: version}
			content, copyErr := run.migrationRecords(t.Context(), &evsMigrationLog{store: mirror.store.store, repoId: plan.RepoId, refId: plan.RefId}, head, &EvsVerifiedStatement{Statement: built.Statement, Version: version})
			defer content.Close()
			reseed := &evsReseedRun{repo: client.Repo(plan.RepoId), store: mirror.store, format2: test.format2}
			held, replayErr := reseed.heldVersionWithin(&EvsReseedRef{RefId: plan.RefId}, version, nil)
			if test.badSource || test.badHash || test.extraStage {
				if !errors.Is(ordinaryErr, ErrEvsPushInvalid) || !errors.Is(copyErr, ErrEvsPushInvalid) || !errors.Is(replayErr, ErrEvsPushInvalid) {
					t.Fatalf("ordinary %v, copy %v, replay %v", ordinaryErr, copyErr, replayErr)
				}
				return
			}
			if ordinaryErr != nil || copyErr != nil || replayErr != nil {
				t.Fatalf("ordinary %v, copy %v, replay %v", ordinaryErr, copyErr, replayErr)
			}
			if !slices.EqualFunc(ordinary.TailMoves, plan.TailMoves, bytes.Equal) {
				t.Fatal("ordinary reader lost the tail moves")
			}
			if content.Payload.TailMoves != nil || held.checked.TailMoves != nil {
				t.Fatalf("migration kept %d moves during copy and %d during replay", len(content.Payload.TailMoves), len(held.checked.TailMoves))
			}
			if !bytes.Equal(held.payload, built.Payload) {
				t.Fatal("replay changed the payload")
			}
		}(t)
	}
}

func TestStorageMigrationCopiesSlotBytesOnlyAfterTheFinalRound(t *testing.T) {
	world := newEvsTestWorld(t)
	slotId := evsTestId("slot to replay")
	world.push(&evsTestChange{path: "a.txt", content: []byte("slot-keyed content"), slotId: &slotId})
	reader := world.reader(t, evsTestId("migration reader"))
	migrationId := evsTestId("migration")
	mirror, err := newEvsMigrationMirror(reader.client, world.repoId, migrationId, DefaultEvsMirrorSettings())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mirror.syncMigration(t.Context()); err != nil {
		t.Fatal(err)
	}
	slots, versions := 0, 0
	destination := newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch {
		case request.Method == http.MethodPost && strings.HasSuffix(request.URL.Path, "/migrate"):
			body, _ := io.ReadAll(request.Body)
			call := &protocol.EvsMigrateRequest{}
			if err := proto.Unmarshal(body, call); err != nil {
				t.Error(err)
				writer.WriteHeader(http.StatusBadRequest)
				return
			}
			reply := &protocol.EvsPushReply{}
			if len(call.GetSlot()) == 0 {
				payload, err := EvsRecordPayload(call.GetPayload())
				if err != nil || !bytes.Equal(payload, call.GetPayload()) {
					t.Error("slot bytes were sent in the history round")
				}
				versions++
				reply.Version = 1
			} else {
				slots++
				if versions != 1 || !bytes.Equal(slotId.Bytes(), call.GetSlotId()) || !bytes.Equal(world.slots[string(slotId.Bytes())], call.GetSlot()) {
					t.Error("the copied slot or its replay order changed")
				}
			}
			encoded, _ := proto.Marshal(reply)
			writer.Write(encoded)
		default:
			writer.WriteHeader(http.StatusNotFound)
		}
	}), newEvsTestStore(t))
	repo := destination.client.Repo(world.repoId)
	if result, err := repo.reseedMigration(t.Context(), mirror.store, migrationId, false); err != nil || !result.Whole() || slots != 0 || versions != 1 {
		t.Fatalf("before cutover: slots %d, versions %d: %v", slots, versions, err)
	}
	for range 2 {
		if result, err := repo.reseedMigration(t.Context(), mirror.store, migrationId, true); err != nil || !result.Whole() || slots != 1 || versions != 1 {
			t.Fatalf("after cutover: slots %d, versions %d: %v", slots, versions, err)
		}
	}
}

func TestStorageMigrationSlotIndexRepairsItsPendingRow(t *testing.T) {
	store := newEvsTestStore(t)
	slots, err := openEvsMigrationSlots(store)
	if err != nil {
		t.Fatal(err)
	}
	one, two := evsTestId("slot 1"), evsTestId("slot 2")
	refId := evsTestId("a ref")
	if err := slots.note(one.Bytes(), refId, 5); err != nil {
		t.Fatal(err)
	}
	// Simulate a process loss after the numbered row commits, before either of the other two writes.
	pending := evsMigrationSlotRow{id: two, refId: refId, version: 6}
	if err := slots.write("replay/slot-order/"+evsMirrorNumber(2), pending); err != nil {
		t.Fatal(err)
	}
	slots, err = openEvsMigrationSlots(store)
	if err != nil || slots.count != 2 {
		t.Fatalf("restart did not complete the pending row: want 2 slots, got %+v: %v", slots, err)
	}
	if row, ok, err := slots.point(two); err != nil || !ok || row != pending {
		t.Fatalf("the pending row's point lookup: %+v, %t, %v", row, ok, err)
	}
	if err := slots.note(two.Bytes(), refId, 6); err != nil || slots.count != 2 {
		t.Fatalf("retry appended a duplicate: count %d: %v", slots.count, err)
	}
}

func TestStorageMigrationSegmentRestartsAfterMissingRange(t *testing.T) {
	const rangeSize = 1024
	content := evsReadWorkingSetContent("migration ranges", rangeSize*5+23)
	digest := sha256.Sum256(content)
	key := EvsMirrorSegmentKey(digest[:])
	repoId, refId := evsTestId("migration repo"), evsTestId("migration ref")
	chain := EvsChainStart(repoId, refId)
	var offsets []uint32
	missing := true
	client := newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, err := io.ReadAll(request.Body)
		read := &protocol.EvsReadRequest{}
		if err != nil || proto.Unmarshal(body, read) != nil || len(read.GetRanges()) != 1 {
			t.Error("expected one segment range")
			writer.WriteHeader(http.StatusBadRequest)
			return
		}
		item := read.GetRanges()[0]
		start, length := item.GetOffset(), item.GetLength()
		end := int(start + length)
		if length == 0 || rangeSize < length || len(content) < end || !bytes.Equal(digest[:], item.GetSegmentId()) {
			t.Errorf("unexpected range %d + %d", start, length)
			writer.WriteHeader(http.StatusBadRequest)
			return
		}
		offsets = append(offsets, start)
		object := &protocol.EvsReadObject{Kind: protocol.EvsReadObjectKind_EVS_READ_OBJECT_SEGMENT, Id: digest[:], Offset: start}
		if missing && start == rangeSize {
			object.Missing = true
		} else {
			object.Body = content[start:end]
		}
		for _, frame := range []*protocol.EvsReadFrame{
			{Head: &protocol.EvsHeadSummary{RefId: refId.Bytes(), Version: 1, Chain: chain[:]}},
			{Object: object},
			{End: true},
		} {
			encoded, err := EncodeEvsReadFrame(frame)
			if err != nil {
				t.Error(err)
				return
			}
			writer.Write(encoded)
		}
	}), newEvsTestStore(t))
	settings := DefaultEvsMirrorSettings()
	settings.ReadRangeByteCount = rangeSize
	mirror, err := newEvsMigrationMirror(client.client, repoId, evsTestId("migration"), settings)
	if err != nil {
		t.Fatal(err)
	}
	run := &evsMirrorRun{mirror: mirror, result: &EvsMirrorSyncResult{}}
	head := &EvsVerifiedHead{RepoId: repoId, RefId: refId, Version: 1}
	found, err := run.migrationObject(t.Context(), head, key, uint32(len(content)))
	if err != nil || found || !slices.Equal(offsets, []uint32{0, rangeSize}) {
		t.Fatalf("missing range: found=%t, offsets=%v, err=%v", found, offsets, err)
	}
	if found, err := mirror.store.Has(key); err != nil || found {
		t.Fatalf("partial segment appeared in the mirror: found=%t: %v", found, err)
	}
	missing, offsets = false, nil
	found, err = run.migrationObject(t.Context(), head, key, uint32(len(content)))
	want := []uint32{0, rangeSize, 2 * rangeSize, 3 * rangeSize, 4 * rangeSize, 5 * rangeSize}
	if err != nil || !found || !slices.Equal(offsets, want) {
		t.Fatalf("range retry: found=%t, offsets=%v, err=%v", found, offsets, err)
	}
	reader, err := mirror.store.Open(key)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	copied, err := io.ReadAll(reader)
	if err != nil || !bytes.Equal(copied, content) {
		t.Fatalf("segment changed during replay: %v", err)
	}
}

// A mailbox moves with the letters it received long ago: each deposit's slot is gone since its reader's CONSUME, which
// the ref's own log proves (HOME-9). A slot another change replaced, one an entry still needs and one no entry names are
// missing as ever.
func TestStorageMigrationProvesAConsumedDepositsSlot(t *testing.T) {
	slotId, otherSlotId := evsTestId("consumed slot"), evsTestId("other slot")
	change := func(token byte, slotIds ...Id) *EvsCheckedChange {
		entry := &protocol.EvsEntryVersion{}
		for _, id := range slotIds {
			entry.SlotIds = append(entry.SlotIds, id.Bytes())
		}
		entryBytes, err := proto.Marshal(entry)
		if err != nil {
			t.Fatal(err)
		}
		return &EvsCheckedChange{Change: &protocol.EvsChange{EntrySha256: []byte{1}}, TokenPath: EvsTokenPath{{token}}, EntryVersion: entryBytes}
	}
	body, entry := change(1, slotId), change(2, slotId)
	for _, each := range []struct {
		name    string
		changes []*EvsCheckedChange
		// the newest change of each entry's path, and which versions are CONSUMEs
		newest   map[string]uint64
		consumes map[uint64]bool
		want     bool
	}{
		{name: "both entries consumed, one after the other", changes: []*EvsCheckedChange{body, entry}, newest: map[string]uint64{body.TokenPath.KeyString(): 2, entry.TokenPath.KeyString(): 3}, consumes: map[uint64]bool{2: true, 3: true}, want: true},
		{name: "one entry still stands", changes: []*EvsCheckedChange{body, entry}, newest: map[string]uint64{body.TokenPath.KeyString(): 2, entry.TokenPath.KeyString(): 1}, consumes: map[uint64]bool{2: true}, want: false},
		{name: "replaced by a write", changes: []*EvsCheckedChange{body}, newest: map[string]uint64{body.TokenPath.KeyString(): 2}, consumes: nil, want: false},
		{name: "named by no entry", changes: []*EvsCheckedChange{change(1, otherSlotId)}, newest: map[string]uint64{body.TokenPath.KeyString(): 2}, consumes: map[uint64]bool{2: true}, want: false},
	} {
		content := &evsPushContent{Payload: &EvsCheckedPayload{Changes: each.changes}}
		consumed, err := evsMigrationConsumed(content, 1, slotId.Bytes(),
			func(path string) (uint64, error) { return each.newest[path], nil },
			func(version uint64) (bool, error) { return each.consumes[version], nil })
		if err != nil || consumed != each.want {
			t.Errorf("%s: consumed %t, %v", each.name, consumed, err)
		}
	}
}

// The copy of such a mailbox passes a slot that its letter's CONSUME took, and keeps the letter's version; a slot that
// went with no CONSUME stops it.
func TestStorageMigrationPassesASlotItsReaderConsumed(t *testing.T) {
	for _, consumed := range []bool{true, false} {
		world := newEvsTestWorld(t)
		slotId := evsTestId("a letter's slot")
		version := world.push(&evsTestChange{path: "letter", content: []byte("read long ago"), slotId: &slotId})
		if consumed {
			world.nextFlags = uint32(protocol.EvsPushFlag_EVS_PUSH_CONSUME)
		}
		world.push(&evsTestChange{path: "letter"})
		delete(world.slots, string(slotId.Bytes()))
		reader := world.reader(t, evsTestId("migration reader"))
		mirror, err := newEvsMigrationMirror(reader.client, world.repoId, evsTestId("migration"), DefaultEvsMirrorSettings())
		if err != nil {
			t.Fatal(err)
		}
		_, err = mirror.syncMigration(t.Context())
		if !consumed {
			if !errors.Is(err, ErrEvsReseedMirrorPartial) {
				t.Errorf("a slot that went with no CONSUME: %v", err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("a slot that its reader consumed: %v", err)
		}
		if held, err := mirror.store.Has(EvsMirrorStatementKey(world.refId, version)); err != nil || !held {
			t.Errorf("the letter's version is copied %t, %v", held, err)
		}
	}
}

// The changes of a file whose versioning is off, in a repo that keeps its keys in slots: the first write draws the file's
// key in slotId, and each later one names that slot again (§11.7's keys row).
func evsTestSlottedVersionless(path string, slotId Id, draws bool, content string) *evsTestChange {
	versionless := evsTestVersionless(protocol.EvsVersioning_EVS_VERSIONING_VERSIONLESS, path+" "+content)
	change := &evsTestChange{path: path, content: []byte(content), format2: versionless}
	if draws {
		change.slotId = &slotId
		return change
	}
	change.format2 = func(entry *protocol.EvsEntryVersion) {
		versionless(entry)
		entry.SlotIds = [][]byte{slotId.Bytes()}
	}
	return change
}

// A history of files whose versioning is off, in a repo that keeps its keys in slots.
type evsTestSlotHistory struct {
	name   string
	pushes [][]*evsTestChange
	// the other slots that are left once evs lets the first one go, nil where a version still needs that one
	left []Id
}

// Histories in which a file's first version draws its key in slotId, and others draw freshSlotId.
func evsTestSlotHistories(slotId Id, freshSlotId Id) []*evsTestSlotHistory {
	write := func(path string, draws bool, content string) *evsTestChange {
		return evsTestSlottedVersionless(path, slotId, draws, content)
	}
	return []*evsTestSlotHistory{
		{name: "removed", pushes: [][]*evsTestChange{{write("a", true, "1")}, {write("a", false, "2")}, {{path: "a"}}}, left: []Id{}},
		{name: "its key drawn anew", pushes: [][]*evsTestChange{
			{write("a", true, "1")}, {evsTestSlottedVersionless("a", freshSlotId, true, "2")},
		}, left: []Id{freshSlotId}},
		{name: "renamed and removed", pushes: [][]*evsTestChange{{write("a", true, "1")}, {{path: "a"}, write("b", false, "1")}, {{path: "b"}}}, left: []Id{}},
		{name: "its directory removed", pushes: [][]*evsTestChange{
			{{path: "d", children: []string{"a"}}, write("d/a", true, "1")}, {write("d/a", false, "2")}, {{path: "d"}},
		}, left: []Id{}},
		{name: "a directory above its own removed", pushes: [][]*evsTestChange{
			{{path: "d", children: []string{"e/"}}, {path: "d/e", children: []string{"a"}}, write("d/e/a", true, "1")}, {{path: "d"}},
		}, left: []Id{}},
		{name: "written in the push that removes its directory", pushes: [][]*evsTestChange{
			{{path: "d", children: []string{"a"}}, write("d/a", true, "1")}, {{path: "d"}, write("d/a", false, "2")},
		}},
		{name: "another directory removed", pushes: [][]*evsTestChange{
			{{path: "d", children: []string{"a"}}, write("d/a", true, "1"), {path: "e", children: []string{"b"}}}, {{path: "e"}},
		}},
		{name: "written again", pushes: [][]*evsTestChange{{write("a", true, "1")}, {write("a", false, "2")}}},
		{name: "renamed", pushes: [][]*evsTestChange{{write("a", true, "1")}, {{path: "a"}, write("b", false, "1")}}},
		{name: "in a history that is kept", pushes: [][]*evsTestChange{
			{write("a", true, "1")},
			{{path: "a", content: []byte("2"), format2: func(entry *protocol.EvsEntryVersion) { entry.SlotIds = [][]byte{slotId.Bytes()} }}},
			{{path: "a"}},
		}},
	}
}

// evs deletes the slot of a file whose versioning is off a minute after no version names it any more, as when the file was
// removed (§11.13's purge row, I-EVS-9), and of one that went with its directory, which the removing push did not list, at
// its marker's collection (§11.7's removal row). The copy passes the slot and sends none for it, and has each of the
// file's versions. A slot that a version still needs stops it.
func TestStorageMigrationPassesTheSlotOfARemovedVersionlessFile(t *testing.T) {
	slotId, freshSlotId := evsTestId("the file's slot"), evsTestId("a fresh slot")
	for _, c := range evsTestSlotHistories(slotId, freshSlotId) {
		world := newEvsTestWorld(t)
		for _, changes := range c.pushes {
			world.push(changes...)
		}
		delete(world.slots, string(slotId.Bytes()))
		reader := world.reader(t, evsTestId("migration reader"))
		migrationId := evsTestId("migration")
		mirror, err := newEvsMigrationMirror(reader.client, world.repoId, migrationId, DefaultEvsMirrorSettings())
		if err != nil {
			t.Fatal(err)
		}
		result, err := mirror.syncMigration(t.Context())
		if c.left == nil {
			if !errors.Is(err, ErrEvsReseedMirrorPartial) {
				t.Errorf("%s: a slot that is still needed: %v", c.name, err)
			}
			continue
		}
		if err != nil || result.VersionCount != len(c.pushes) || result.ReplacedMissingCount != 1 {
			t.Errorf("%s: %+v, %v", c.name, result, err)
			continue
		}
		destination := newEvsTestMigrationArrival(t)
		if result, err := destination.client.Repo(world.repoId).reseedMigration(t.Context(), mirror.store, migrationId, true); err != nil || !result.Whole() {
			t.Errorf("%s: the replay: %+v, %v", c.name, result, err)
		}
		if destination.versionCount != len(c.pushes) || !slices.Equal(destination.slotIds, c.left) {
			t.Errorf("%s: %d versions and the slots %v arrived", c.name, destination.versionCount, destination.slotIds)
		}
	}
}

// The mirror a device keeps of a repo judges a slot that evs serves no more by the same histories: it lacks nothing with the
// slot of a removed file, and names one that a version still needs as missing. This world serves no content of a versionless
// file, so the slots alone are judged.
func TestEvsMirrorPassesTheSlotOfARemovedVersionlessFile(t *testing.T) {
	slotId, freshSlotId := evsTestId("the file's slot"), evsTestId("a fresh slot")
	for _, c := range evsTestSlotHistories(slotId, freshSlotId) {
		world := newEvsTestWorld(t)
		for _, changes := range c.pushes {
			world.push(changes...)
		}
		delete(world.slots, string(slotId.Bytes()))
		mirror, err := NewEvsMirror(world.reader(t, evsTestId("mirror reader")).client, world.repoId, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := mirror.Sync(t.Context()); err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		coverage, err := mirror.Coverage(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		var lacking, want []string
		for _, missing := range coverage.Missing {
			if missing.Family == EvsMirrorSlots {
				lacking = append(lacking, missing.Name)
			}
		}
		if c.left == nil {
			name, err := EvsMirrorSlotKey(slotId.Bytes()).Name()
			if err != nil {
				t.Fatal(err)
			}
			want = []string{name}
		}
		if !slices.Equal(lacking, want) {
			t.Errorf("%s: the slots %q are named as missing, want %q", c.name, lacking, want)
		}
		for _, leftId := range c.left {
			if held, err := mirror.Store().Has(EvsMirrorSlotKey(leftId.Bytes())); err != nil || !held {
				t.Errorf("%s: the slot that is left is held: %t, %v", c.name, held, err)
			}
		}
	}
}

// A versionless file whose second version goes on with a segment that its first one wrote (§11.7's cite and on rows).
type evsTestCitedAgain struct {
	name string
	// how the second version names the segment, and whether the file is removed then
	kind       protocol.EvsLocatorKind
	versioning protocol.EvsVersioning
	removed    bool
	// no version names the segment any more
	passes bool
}

func evsTestCitedAgainHistories() []*evsTestCitedAgain {
	return []*evsTestCitedAgain{
		{name: "it stands", kind: protocol.EvsLocatorKind_EVS_LOCATOR_VERSIONLESS_SEGMENT, versioning: protocol.EvsVersioning_EVS_VERSIONING_VERSIONLESS},
		{name: "it is removed", kind: protocol.EvsLocatorKind_EVS_LOCATOR_VERSIONLESS_SEGMENT, versioning: protocol.EvsVersioning_EVS_VERSIONING_VERSIONLESS, removed: true, passes: true},
		{name: "it is versioned", kind: protocol.EvsLocatorKind_EVS_LOCATOR_SEGMENT, versioning: protocol.EvsVersioning_EVS_VERSIONING_KEPT, removed: true},
	}
}

// A repo with that history, a mirror of it for a move, and the segment.
func (self *evsTestCitedAgain) mirror(t *testing.T, migrationId Id) (world *evsTestWorld, mirror *EvsMirror, segmentId []byte) {
	t.Helper()
	world = newEvsTestWorld(t)
	var first *protocol.EvsLocator
	world.push(&evsTestChange{path: "a", content: []byte("1"), segment: true, introduced: true, format2: func(entry *protocol.EvsEntryVersion) {
		entry.Versioning = uint32(protocol.EvsVersioning_EVS_VERSIONING_VERSIONLESS)
		first = entry.GetChain()[0]
		first.Kind = uint32(protocol.EvsLocatorKind_EVS_LOCATOR_VERSIONLESS_SEGMENT)
	}})
	world.push(&evsTestChange{path: "a", content: []byte("2"), segment: true, introduced: true, format2: func(entry *protocol.EvsEntryVersion) {
		entry.Versioning = uint32(self.versioning)
		entry.GetChain()[0].Kind = uint32(self.kind)
		next := proto.Clone(first).(*protocol.EvsLocator)
		next.Kind = uint32(self.kind)
		entry.Chain = append(entry.Chain, next)
	}})
	if self.removed {
		world.push(&evsTestChange{path: "a"})
	}
	mirror, err := newEvsMigrationMirror(world.reader(t, evsTestId("migration reader")).client, world.repoId, migrationId, DefaultEvsMirrorSettings())
	if err != nil {
		t.Fatal(err)
	}
	return world, mirror, first.GetId()
}

// A later version may go on with segments that an earlier one wrote. The copy passes one that its source lacks where no
// version names it any more, and stops where one does.
func TestStorageMigrationStopsAtASegmentThatALaterVersionStillNames(t *testing.T) {
	for _, c := range evsTestCitedAgainHistories() {
		world, mirror, segmentId := c.mirror(t, evsTestId("migration"))
		delete(world.segments, string(segmentId))
		result, err := mirror.syncMigration(t.Context())
		if c.passes && (err != nil || result.ReplacedMissingCount != 1) || !c.passes && !errors.Is(err, ErrEvsReseedMirrorPartial) {
			t.Errorf("%s: %+v, %v", c.name, result, err)
		}
	}
}

// The replay asks the same of a segment that the device's disk lost after the copy: no version arrives without content that a
// later one still names.
func TestStorageMigrationReplayStopsAtASegmentThatALaterVersionStillNames(t *testing.T) {
	for _, c := range evsTestCitedAgainHistories() {
		migrationId := evsTestId("migration")
		world, mirror, segmentId := c.mirror(t, migrationId)
		if _, err := mirror.syncMigration(t.Context()); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if err := mirror.store.Remove(EvsMirrorSegmentKey(segmentId)); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		destination := newEvsTestMigrationArrival(t)
		result, err := destination.client.Repo(world.repoId).reseedMigration(t.Context(), mirror.store, migrationId, true)
		if isWhole := err == nil && result.Whole(); isWhole != c.passes || c.passes != (destination.versionCount == 3) || !c.passes && destination.versionCount != 0 {
			t.Errorf("%s: %d versions arrived: %+v, %v", c.name, destination.versionCount, result, err)
		}
	}
}

// A file that is removed after a round has taken its slot: the last round doesn't send it, whether the source still has the
// slot, within its minute, or not. The destination would keep the key of deleted content for up to a day.
func TestStorageMigrationSendsNoSlotThatWasReplacedBetweenRounds(t *testing.T) {
	for _, purged := range []bool{false, true} {
		world := newEvsTestWorld(t)
		slotId, otherSlotId := evsTestId("the file's slot"), evsTestId("another file's slot")
		world.push(evsTestSlottedVersionless("a", slotId, true, "1"), evsTestSlottedVersionless("b", otherSlotId, true, "1"))
		reader := world.reader(t, evsTestId("migration reader"))
		migrationId := evsTestId("migration")
		mirror, err := newEvsMigrationMirror(reader.client, world.repoId, migrationId, DefaultEvsMirrorSettings())
		if err != nil {
			t.Fatal(err)
		}
		destination := newEvsTestMigrationArrival(t)
		repo := destination.client.Repo(world.repoId)
		for _, final := range []bool{false, true} {
			if final {
				world.push(&evsTestChange{path: "a"})
				if purged {
					delete(world.slots, string(slotId.Bytes()))
				}
			}
			if _, err := mirror.syncMigration(t.Context()); err != nil {
				t.Fatalf("purged %t, final %t: %v", purged, final, err)
			}
			if held, err := mirror.store.Has(EvsMirrorSlotKey(slotId.Bytes())); err != nil || !held {
				t.Fatalf("purged %t: the mirror holds the slot %t, %v", purged, held, err)
			}
			if result, err := repo.reseedMigration(t.Context(), mirror.store, migrationId, final); err != nil || !result.Whole() {
				t.Fatalf("purged %t, final %t: %+v, %v", purged, final, result, err)
			}
		}
		if destination.versionCount != 2 || !slices.Equal(destination.slotIds, []Id{otherSlotId}) {
			t.Errorf("purged %t: %d versions and the slots %v arrived", purged, destination.versionCount, destination.slotIds)
		}
	}
}

// A store that a move's replay arrives at, which takes what it is sent, any segment, and keeps the slots' ids.
type evsTestMigrationArrival struct {
	*evsTestClient
	versionCount int
	slotIds      []Id
}

func newEvsTestMigrationArrival(t *testing.T) *evsTestMigrationArrival {
	t.Helper()
	arrival := &evsTestMigrationArrival{slotIds: []Id{}}
	arrival.evsTestClient = newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method == http.MethodPut && strings.Contains(request.URL.Path, "/segments/") {
			io.Copy(io.Discard, request.Body)
			receipt, _ := proto.Marshal(&protocol.EvsUploadReceipt{})
			writer.Write(receipt)
			return
		}
		if request.Method != http.MethodPost || !strings.HasSuffix(request.URL.Path, "/migrate") {
			writer.WriteHeader(http.StatusNotFound)
			return
		}
		body, _ := io.ReadAll(request.Body)
		call := &protocol.EvsMigrateRequest{}
		if err := proto.Unmarshal(body, call); err != nil {
			t.Error(err)
			writer.WriteHeader(http.StatusBadRequest)
			return
		}
		reply := &protocol.EvsPushReply{}
		if len(call.GetSlot()) == 0 {
			arrival.versionCount += 1
			reply.Version = uint64(arrival.versionCount)
		} else {
			arrival.slotIds = append(arrival.slotIds, Id(call.GetSlotId()))
		}
		encoded, _ := proto.Marshal(reply)
		writer.Write(encoded)
	}), newEvsTestStore(t))
	return arrival
}

// A copy between refs: a file whose versioning was turned on goes on with the segment that its versionless version wrote, and
// a version of another ref takes that segment over from it (§11.8's 5h). A DROP then took the version between. The other ref's
// version needs the segment whichever ref is indexed first.
func TestStorageMigrationKeepsASegmentThatAnotherRefsVersionNames(t *testing.T) {
	const off, on = protocol.EvsVersioning_EVS_VERSIONING_VERSIONLESS, protocol.EvsVersioning_EVS_VERSIONING_KEPT
	written, taken := evsTestHistoryChange(t, "p", off, "k5:s"), evsTestHistoryChange(t, "p", on, "k1:s")
	copied := evsTestHistoryChange(t, "q", on, "k1:s")
	entryOf := func(change *EvsCheckedChange) *protocol.EvsEntryVersion {
		entry := &protocol.EvsEntryVersion{}
		if err := proto.Unmarshal(change.EntryVersion, entry); err != nil {
			t.Fatal(err)
		}
		return entry
	}
	from := func(change *EvsCheckedChange) error {
		return EvsCheckCitation([]*EvsCitation{{TokenPath: copied.TokenPath, Version: entryOf(copied)}}, &EvsCitationSources{
			RefId: evsTestId("other"), Reuse: []*EvsCitedVersion{{RefId: evsTestId("main"), TokenPath: change.TokenPath, Entry: entryOf(change)}},
		})
	}
	if err := from(written); !errors.Is(err, ErrEvsVersioning) {
		t.Fatalf("a copy takes a segment over from a versionless version: %v", err)
	}
	if err := from(taken); err != nil {
		t.Fatalf("a copy of the versioned version: %v", err)
	}
	taken.Elided, taken.EntryVersion = true, nil
	refs := map[string][][]*EvsCheckedChange{"main": {{written}, {taken}}, "other": {{copied}}}
	for _, c := range []struct {
		order    []string
		replaced bool
	}{{order: []string{"main"}, replaced: true}, {order: []string{"main", "other"}}, {order: []string{"other", "main"}}} {
		mirror, err := newEvsMirrorStore(newEvsTestStore(t), evsTestId("repo"))
		if err != nil {
			t.Fatal(err)
		}
		for _, ref := range c.order {
			log := &evsMigrationLog{store: mirror.store, repoId: mirror.repoId, refId: evsTestId(ref)}
			for i, changes := range refs[ref] {
				if err := log.index(uint64(i+1), &evsPushContent{Payload: &EvsCheckedPayload{Changes: changes}}); err != nil {
					t.Fatal(err)
				}
			}
		}
		if replaced, err := mirror.migrationReplaced(EvsMirrorSegmentKey(evsTestBytes("s", sha256.Size))); err != nil || replaced != c.replaced {
			t.Errorf("%v: replaced %t, %v", c.order, replaced, err)
		}
	}
}
