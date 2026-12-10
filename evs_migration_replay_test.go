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

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

func TestStorageMigrationColdReplayResumes(t *testing.T) {
	world := newEvsTestWorld(t)
	for version := 1; version <= 5; version++ {
		world.push(&evsTestChange{path: "a.txt", content: []byte(fmt.Sprint(version))})
	}
	store := newEvsTestStore(t)
	missingRecord := false
	handler := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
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
	if held, ok, err := mirror.store.Ref(world.refId); err != nil || !ok || held.Version != 2 {
		t.Fatalf("completed prefix: %+v, %v", held, err)
	}
	logPagesAfterVerification := world.logPageCount

	missingRecord = false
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
