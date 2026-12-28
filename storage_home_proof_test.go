//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

package sidecar

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Answers a mover's proof as evs does: it folds what it lists, without the keys that the mover names beside the run.
func (self *testUpgradeStore) proveForTest(request *protocol.EvsMoveProofRequest) *protocol.EvsMoveProofReply {
	fold := NewEvsMoveProofFold(evsTestId("repo"), Id(request.GetMigrationId()), request.GetAfter())
	self.set(func() {
		for _, object := range self.objects {
			key := object.GetKey()
			if request.GetAfter() < key && (request.GetThrough() == "" || key <= request.GetThrough()) &&
				EvsMoveProofHasRow(key) && !slices.Contains(request.GetUnnamed(), key) {
				fold.AddObject(key, object.GetByteCount())
			}
		}
	})
	if digest := fold.Digest(); fold.Count() != request.GetObjectCount() || !bytes.Equal(digest[:], request.GetSha256()) {
		return &protocol.EvsMoveProofReply{Through: request.GetAfter(), Differs: true}
	}
	return &protocol.EvsMoveProofReply{Through: request.GetThrough(), Whole: request.GetThrough() == ""}
}

// Has the move's source answer proofs, and gives what it was sent.
func testProofSource(t *testing.T, run *storageSecondRun, source *testUpgradeStore) (sent func() [][]byte) {
	t.Helper()
	bodies := [][]byte{}
	run.move.source = evsTestPipeClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		var reply proto.Message
		switch {
		case strings.HasSuffix(request.URL.Path, "/refs"):
			writer.Header().Set(EvsMigrationRefsNextHeader, EvsMigrationRefsEnd)
			reply = &protocol.EvsRefsReply{Format: EvsRepoFormat1, All: true}
		case strings.HasSuffix(request.URL.Path, "/move/proof"):
			body, err := io.ReadAll(request.Body)
			asked := &protocol.EvsMoveProofRequest{}
			if err == nil {
				err = proto.Unmarshal(body, asked)
			}
			if err != nil {
				t.Error(err)
			}
			source.set(func() { bodies = append(bodies, body) })
			reply = source.proveForTest(asked)
		default:
			source.ServeHTTP(writer, request)
			return
		}
		body, err := proto.Marshal(reply)
		if err != nil {
			t.Error(err)
		}
		writer.Header().Set("Content-Type", evsHttpContentType)
		writer.Write(body)
	}), evsTestDiskStore(t), nil)
	return func() [][]byte {
		var all [][]byte
		source.set(func() { all = slices.Clone(bodies) })
		return all
	}
}

// The storage's way home, the source stopped: each store lets go of a versionless file's replaced content by itself, and the
// source evacuates small content whenever that is due, also between the comparison and its own fold. Neither is a difference.
// What a version still names is one where this device lacks it, small content that the source evacuated meanwhile too, since
// the source gives up its copy on the proof's word. That goes for small content that the source holds staged and lists nowhere.
func TestStorageHomeProvesPastWhatAStoreLetsGoOfByItself(t *testing.T) {
	run, repo, source, here := newTestSecondTogether(t)
	testProofSource(t, run, source)
	mirror, _ := testSecondReplay(t, run, repo)
	refId := evsTestId("a ref")
	// an object as a store lists it, which the mirror holds unless its push's record alone has it
	object := func(key EvsMirrorKey, content string, staged bool) *protocol.EvsListedObject {
		name, err := key.Name()
		if err == nil && !staged {
			err = mirror.store.Put(key, strings.NewReader(content))
		}
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256([]byte(content))
		return &protocol.EvsListedObject{Key: name, ByteCount: uint64(len(content)), Sha256: digest[:]}
	}
	segment := func(content string, staged bool) *protocol.EvsListedObject {
		digest := sha256.Sum256([]byte(content))
		return object(EvsMirrorSegmentKey(digest[:]), content, staged)
	}
	slot := func(content string) *protocol.EvsListedObject {
		return object(EvsMirrorSlotKey(evsTestId(content).Bytes()), content, false)
	}
	replaced, standing := segment("a removed file's", false), segment("a standing file's", false)
	small, smallReplaced := segment("small", true), segment("small and replaced", true)
	smallWithheld, smallUnheld := segment("small, replaced and withheld", true), segment("small and withheld", true)
	replacedSlot, standingSlot := slot("a removed file's key"), slot("a standing file's key")
	foreign := segment("of no version", true)
	otherSmall := &protocol.EvsListedObject{Key: small.GetKey(), ByteCount: small.GetByteCount(), Sha256: foreign.GetSha256()}

	removal := &EvsCheckedChange{Change: &protocol.EvsChange{}, TokenPath: EvsTokenPath{EvsToken(evsTestId("a removed file"))}}
	write := func(path string, slot *protocol.EvsListedObject, segments ...*protocol.EvsListedObject) *EvsCheckedChange {
		slotKey, err := ParseEvsMirrorName(slot.GetKey())
		if err != nil {
			t.Fatal(err)
		}
		entry := &protocol.EvsEntryVersion{
			Versioning: uint32(protocol.EvsVersioning_EVS_VERSIONING_VERSIONLESS), SlotIds: [][]byte{slotKey.ObjectId},
		}
		for _, segment := range segments {
			entry.Chain = append(entry.Chain, &protocol.EvsLocator{
				Kind: uint32(protocol.EvsLocatorKind_EVS_LOCATOR_VERSIONLESS_SEGMENT), Id: segment.GetSha256(),
			})
		}
		entryBytes, err := proto.Marshal(entry)
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(entryBytes)
		return &EvsCheckedChange{
			Change: &protocol.EvsChange{EntrySha256: digest[:]}, TokenPath: EvsTokenPath{EvsToken(evsTestId(path))}, EntryVersion: entryBytes,
		}
	}
	log := &evsMigrationLog{store: mirror.store.store, repoId: repo.RepoId, refId: refId}
	for i, changes := range [][]*EvsCheckedChange{
		{write("a removed file", replacedSlot, replaced, smallReplaced, smallWithheld), write("a standing file", standingSlot, standing, small, smallUnheld)},
		{removal},
	} {
		if err := log.index(uint64(i+1), &evsPushContent{Payload: &EvsCheckedPayload{Changes: changes}}); err != nil {
			t.Fatal(err)
		}
	}
	testNoteStaged(t, mirror, small, smallReplaced)
	// small content that the source served nothing of: it said so of what was replaced, and may still have it in a record
	staged, err := openEvsMigrationStaged(mirror.store.store)
	if err != nil {
		t.Fatal(err)
	}
	for _, segment := range []*protocol.EvsListedObject{smallWithheld, smallUnheld} {
		if err := staged.note(segment.GetSha256(), false); err != nil {
			t.Fatal(err)
		}
	}

	type objects = []*protocol.EvsListedObject
	for _, c := range []struct {
		name string
		// what the source lists as the two are compared and as it folds, and what this device lists, beside standing and its slot
		source, folded, here objects
		// the key that differs, "proof" where the source says so
		key string
	}{
		{name: "a replaced segment is gone here", source: objects{replaced}, folded: objects{replaced}, here: objects{small}},
		{name: "a replaced segment goes at the source", source: objects{replaced}, here: objects{small, replaced}},
		{name: "a replaced segment is with both", source: objects{replaced}, folded: objects{replaced}, here: objects{small, replaced}},
		{name: "a replaced segment is here alone", here: objects{small, replaced}},
		{name: "a replaced slot is gone here", source: objects{replacedSlot}, folded: objects{replacedSlot}, here: objects{small}},
		{name: "a replaced slot goes at the source", source: objects{replacedSlot}, here: objects{small, replacedSlot}},
		{name: "small replaced content is gone here", source: objects{smallReplaced}, folded: objects{smallReplaced}, here: objects{small}},
		{name: "small replaced content is evacuated before the source folds", folded: objects{smallReplaced}, here: objects{small}},
		{name: "small replaced content that the source withheld is evacuated before it folds", folded: objects{smallWithheld}, here: objects{small}},
		{name: "small replaced content is with both", source: objects{smallReplaced, smallWithheld}, folded: objects{smallReplaced}, here: objects{small, smallReplaced}},
		{name: "small standing content that this device never had", folded: objects{smallUnheld}, here: objects{small}, key: "proof"},
		{name: "a refused push's segment", source: objects{foreign}, folded: objects{foreign}, here: objects{small}},
		{name: "small content stays staged at the source", here: objects{small}},
		{name: "small content is evacuated before the source folds", folded: objects{small}, here: objects{small}},
		{name: "small content is evacuated at the source and gone here", source: objects{small}, folded: objects{small}, key: small.GetKey()},
		{name: "small content is staged at the source and gone here", key: small.GetKey()},
		{name: "small content has other bytes here", folded: objects{small}, here: objects{otherSmall}, key: small.GetKey()},
		{name: "something new at the source", folded: objects{foreign}, here: objects{small}, key: "proof"},
	} {
		listed := func(more objects, standings ...*protocol.EvsListedObject) objects {
			all := append(slices.Clone(more), standings...)
			slices.SortFunc(all, func(a *protocol.EvsListedObject, b *protocol.EvsListedObject) int {
				return cmp.Compare(a.GetKey(), b.GetKey())
			})
			return all
		}
		source.set(func() { source.objects = listed(c.source, standing, standingSlot) })
		here.set(func() { here.objects = listed(c.here, standing, standingSlot) })
		run.engine.args.Barrier = func(barrier StorageMigrateBarrier, migrationId Id, repoId Id) error {
			if barrier == StorageMigrateBarrierVerify {
				source.set(func() { source.objects = listed(c.folded, standing, standingSlot) })
			}
			return nil
		}
		if key, err := run.moveOf(repo).prove(t.Context(), repo.RepoId); err != nil || key != c.key {
			t.Errorf("%s: the difference %q, %v", c.name, key, err)
		}
	}
	// what a version names, lacking here
	for _, lost := range []*protocol.EvsListedObject{standing, standingSlot} {
		source.set(func() { source.objects = objects{standing, standingSlot} })
		here.set(func() {
			here.objects = slices.DeleteFunc(objects{standing, standingSlot}, func(object *protocol.EvsListedObject) bool { return object == lost })
		})
		if key, err := run.moveOf(repo).prove(t.Context(), repo.RepoId); err != nil || key != lost.GetKey() {
			t.Errorf("without %s: the difference %q, %v", lost.GetKey(), key, err)
		}
	}
}

// A repo of many objects is proven with its rows on disk past the bound that is set, and the source is sent the same as with
// all of them in memory: each request covers the next EvsMoveProofRunCount keys. Nothing of them is left on disk after.
func TestStorageHomeKeepsTheRowsOfALargeRepoOnDisk(t *testing.T) {
	run, repo, source, here := newTestSecondTogether(t)
	sent := testProofSource(t, run, source)
	mirror, _ := testSecondReplay(t, run, repo)
	run.move.engine.settings.ProofMemoryByteCount = blobChunkByteCount
	all := []*protocol.EvsListedObject{}
	for i := range 2*EvsMoveProofRunCount + 1 {
		digest := sha256.Sum256(fmt.Appendf(nil, "object %d", i))
		name, err := EvsMirrorSegmentKey(digest[:]).Name()
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, &protocol.EvsListedObject{Key: name, ByteCount: uint64(i), Sha256: digest[:]})
	}
	slices.SortFunc(all, func(a *protocol.EvsListedObject, b *protocol.EvsListedObject) int {
		return cmp.Compare(a.GetKey(), b.GetKey())
	})
	for _, store := range []*testUpgradeStore{source, here} {
		store.set(func() { store.objects = all })
	}
	onDisk := func() int {
		files, err := blobStoreOf(mirror.store.store).List(blobDirectory)
		if err != nil {
			t.Fatal(err)
		}
		return len(files)
	}
	before, compared := onDisk(), 0
	run.engine.args.Barrier = func(barrier StorageMigrateBarrier, migrationId Id, repoId Id) error {
		if barrier == StorageMigrateBarrierVerify {
			compared = onDisk()
		}
		return nil
	}
	if key, err := run.moveOf(repo).prove(t.Context(), repo.RepoId); err != nil || key != "" {
		t.Fatalf("the difference %q, %v", key, err)
	}
	// a row has more than its key's 68 bytes
	if chunkCount := len(all) * 68 / blobChunkByteCount; compared-before < chunkCount {
		t.Errorf("%d chunks of rows lie on disk once the repo is compared, want %d and more", compared-before, chunkCount)
	}
	if after := onDisk(); after != before {
		t.Errorf("%d files are left on disk", after-before)
	}
	want, last := [][]byte{}, ""
	for start := 0; start < len(all); start += EvsMoveProofRunCount {
		rows := all[start:min(len(all), start+EvsMoveProofRunCount)]
		fold := NewEvsMoveProofFold(repo.RepoId, run.migration.MigrationId, last)
		request := &protocol.EvsMoveProofRequest{MigrationId: run.migration.MigrationId.Bytes(), After: last, ObjectCount: uint64(len(rows))}
		for _, row := range rows {
			fold.AddObject(row.GetKey(), row.GetByteCount())
		}
		if start+len(rows) < len(all) {
			last = rows[len(rows)-1].GetKey()
			request.Through = last
		}
		digest := fold.Digest()
		request.Sha256 = digest[:]
		body, err := proto.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		want = append(want, body)
	}
	if got := sent(); !slices.EqualFunc(got, want, bytes.Equal) {
		t.Errorf("%d requests, not the same as the %d of the rows in memory", len(got), len(want))
	}
}
