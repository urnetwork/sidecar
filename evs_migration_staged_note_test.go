//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"io"
	"slices"
	"strings"
	"testing"
)

// Opens a move's mirror, as each run of the move does, of a repo with one file that was written twice with versioning off,
// whose small content lies in its pushes' records.
func newEvsTestStagedMigration(t *testing.T) (world *evsTestWorld, open func() *EvsMirror) {
	t.Helper()
	writer, _, _ := newEvsTestDropPusher(t)
	path := "notes/off.md"
	for version := range 2 {
		writer.server.know(path)
		content := []byte(strings.Repeat("kept off ", 100+version))
		if _, err := writer.repo.Write(t.Context(), &EvsWriteArgs{Path: path, Content: bytes.NewReader(content), Size: int64(len(content)), Versioning: EvsVersioningOff}); err != nil {
			t.Fatal(err)
		}
	}
	reader := writer.world.reader(t, evsTestId("migration reader"))
	reader.client.args.Gkm = writer.gkm
	return writer.world, func() *EvsMirror {
		t.Helper()
		mirror, err := newEvsMigrationMirror(reader.client, writer.world.repoId, evsTestId("migration"), DefaultEvsMirrorSettings())
		if err != nil {
			t.Fatal(err)
		}
		return mirror
	}
}

// The names of all that the mirror's store holds.
func evsTestMirrorNames(t *testing.T, mirror *EvsMirror) []string {
	t.Helper()
	entries, err := mirror.store.store.List("")
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, entry := range entries {
		names = append(names, entry.Name)
	}
	return names
}

// The one ref that the mirror holds.
func evsTestMirrorRefId(t *testing.T, mirror *EvsMirror) Id {
	t.Helper()
	refIds := []Id{}
	if err := mirror.store.visitMigrationRefsErasureFirst(t.Context(), evsMigrationListedRefs, func(ref EvsMirrorRef) error {
		if 0 < ref.Version {
			refIds = append(refIds, ref.RefId)
		}
		return nil
	}); err != nil || len(refIds) != 1 {
		t.Fatalf("the mirror's refs %v, %v", refIds, err)
	}
	return refIds[0]
}

// Moves a staged segment that the mirror holds as an object into its push's record, where evs keeps it until evacuation.
func evsTestStagedIntoRecord(t *testing.T, mirror *EvsMirror, pushId Id, segmentId []byte) {
	t.Helper()
	recordKey, segmentKey := EvsMirrorRecordKey(pushId, 0), EvsMirrorSegmentKey(segmentId)
	read := func(key EvsMirrorKey) []byte {
		t.Helper()
		reader, err := mirror.store.Open(key)
		if err != nil {
			t.Fatal(err)
		}
		defer reader.Close()
		content, err := io.ReadAll(reader)
		if err != nil {
			t.Fatal(err)
		}
		return content
	}
	record, _, err := ParseEvsBatchRecordFormat2(read(recordKey))
	if err != nil {
		t.Fatal(err)
	}
	recordName, err := recordKey.Name()
	if err != nil {
		t.Fatal(err)
	}
	tail := &EvsBatchRecordTail{Staged: EvsEncodeStaged([][]byte{read(segmentKey)})}
	if err := aclPrefixWriteStoreFile(mirror.store.store, recordName, record.encodeFormat2(tail)); err != nil {
		t.Fatal(err)
	}
	if err := mirror.store.Remove(segmentKey); err != nil {
		t.Fatal(err)
	}
}

// A move that was under way as its device's program was replaced: the versions that are copied already have their staged
// segments noted too, so that a copy that lacks one is found out (§11.13.1's verify row).
func TestStorageMigrationNotesTheStagedSegmentsOfAnEarlierProgramsCopy(t *testing.T) {
	_, open := newEvsTestStagedMigration(t)
	mirror := open()
	if result, err := mirror.syncMigration(t.Context()); err != nil || result.VersionCount != 2 {
		t.Fatalf("the copy: %+v, %v", result, err)
	}
	noted := func() [][]byte {
		t.Helper()
		staged, err := openEvsMigrationStaged(mirror.store.store)
		if err != nil {
			t.Fatal(err)
		}
		segmentIds := [][]byte{}
		for number := range staged.count {
			segmentId, found, err := staged.numbered(number + 1)
			if err != nil || !found {
				t.Fatalf("segment %d: %t, %v", number+1, found, err)
			}
			segmentIds = append(segmentIds, segmentId[:])
		}
		return segmentIds
	}
	segmentIds := noted()
	if len(segmentIds) != 2 {
		t.Fatalf("%d staged segments are noted", len(segmentIds))
	}
	// the source had evacuated the first version's record as it was copied. The second one's has its content in it still, and
	// the mirror has that nowhere else
	log := &evsMigrationLog{store: mirror.store.store, repoId: mirror.repoId, refId: evsTestMirrorRefId(t, mirror)}
	statement, err := log.checked(2)
	if err != nil {
		t.Fatal(err)
	}
	evsTestStagedIntoRecord(t, mirror, Id(statement.Statement.Push.GetPushId()), segmentIds[1])
	// what the earlier program kept no rows of
	for _, name := range evsTestMirrorNames(t, mirror) {
		if strings.HasPrefix(name, "replay/staged-") || strings.HasPrefix(name, "replay/naming/") || strings.HasSuffix(name, "/indexed-epochs") {
			if err := mirror.store.store.Remove(name); err != nil {
				t.Fatal(err)
			}
		}
	}
	if mayLack, err := mirror.store.migrationMayLack(EvsMirrorSegmentKey(segmentIds[1])); err != nil || !mayLack {
		t.Fatalf("without the rows the standing segment isn't taken for one of no version: %t, %v", mayLack, err)
	}
	mirror = open()
	if result, err := mirror.syncMigration(t.Context()); err != nil || result.VersionCount != 0 {
		t.Fatalf("the next round: %+v, %v", result, err)
	}
	if again := noted(); !slices.EqualFunc(again, segmentIds, bytes.Equal) {
		t.Errorf("the staged segments %x are noted, want %x", again, segmentIds)
	}
	for i, segmentId := range segmentIds {
		isReplaced := i == 0
		if stands, err := mirror.store.migrationStagedStands(segmentId); err != nil || stands == isReplaced {
			t.Errorf("version %d's segment has to be there: %t, %v", i+1, stands, err)
		}
		// as the source evacuated it since, and lists it
		if mayLack, err := mirror.store.migrationMayLack(EvsMirrorSegmentKey(segmentId)); err != nil || mayLack != isReplaced {
			t.Errorf("a copy may lack version %d's segment: %t, %v", i+1, mayLack, err)
		}
	}
}

// Small content that was replaced, and that the source serves nothing of any more, is noted too, as one that the mirror
// doesn't hold: the source may still have it in its push's record, and evacuate it later (§11.13.1's proof row).
func TestStorageMigrationNotesAReplacedStagedSegmentThatTheSourceWithheld(t *testing.T) {
	world, open := newEvsTestStagedMigration(t)
	segmentIds := [][]byte{}
	for _, commit := range world.commits {
		checked, err := EvsCheckStoredPayload(commit.parsed, commit.built.Payload)
		if err != nil || len(checked.NewObjects) != 1 {
			t.Fatalf("a push's new objects: %+v, %v", checked, err)
		}
		segmentIds = append(segmentIds, checked.NewObjects[0].Id)
	}
	world.collectedIds = map[string]bool{string(segmentIds[0]): true}
	mirror := open()
	if result, err := mirror.syncMigration(t.Context()); err != nil || result.VersionCount != 2 || result.MissingCount != 0 {
		t.Fatalf("the copy: %+v, %v", result, err)
	}
	staged, err := openEvsMigrationStaged(mirror.store.store)
	if err != nil {
		t.Fatal(err)
	}
	noted := [][]byte{}
	if err := staged.each(t.Context(), func(segmentId [sha256.Size]byte) error {
		noted = append(noted, segmentId[:])
		return nil
	}); err != nil || !slices.EqualFunc(noted, segmentIds, bytes.Equal) {
		t.Errorf("the staged segments %x are noted, want %x: %v", noted, segmentIds, err)
	}
	for i, segmentId := range segmentIds {
		isHeld := i == 1
		if held, err := mirror.store.migrationStaged(segmentId); err != nil || held != isHeld {
			t.Errorf("version %d's segment is held: %t, %v", i+1, held, err)
		}
		if replaced, err := mirror.store.migrationReplaced(EvsMirrorSegmentKey(segmentId)); err != nil || replaced == isHeld {
			t.Errorf("version %d's segment is replaced: %t, %v", i+1, replaced, err)
		}
	}
}
