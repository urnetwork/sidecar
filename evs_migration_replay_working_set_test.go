//go:build !js && !ios_extension

package sidecar

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A native mirror checks a directory containing more records than one page, and refuses to count
// an unexpected subtree as a single ref.
func TestStorageMigrationRefInventoryOnDisk(t *testing.T) {
	held := newEvsWriteWorkingSetStore(t)
	client := newEvsTestClient(t, http.NotFoundHandler(), held.store).client
	client.settings.MigrationRefPageCount = 1
	mirror, err := newEvsMigrationMirror(client, evsTestId("disk refs"), evsTestId("disk move"), DefaultEvsMirrorSettings())
	if err != nil {
		t.Fatal(err)
	}
	if count, err := mirror.countMigrationRefs(t.Context()); err != nil || count != 0 {
		t.Fatalf("empty mirror: %d, %v", count, err)
	}
	for number := range 5 {
		ref := &EvsMirrorRef{RefId: Id{byte(number)}, Version: uint64(number + 1)}
		if err := mirror.store.RaiseRef(ref); err != nil {
			t.Fatal(err)
		}
	}
	writeStoreFile(t, mirror.store.store, "refs-other/file", nil)
	if count, err := mirror.countMigrationRefs(t.Context()); err != nil || count != 5 {
		t.Fatalf("five refs across pages: %d, %v", count, err)
	}
	writeStoreFile(t, mirror.store.store, evsMirrorRefDirectory+"/unexpected/child", nil)
	if _, err := mirror.countMigrationRefs(t.Context()); !errors.Is(err, ErrSidecarStoreFailed) {
		t.Fatalf("counted a nested directory as a ref: %v", err)
	}
}

// The earlier full local listing holds every name at once. Both children start with the same filenames
// in the backend, outside the measured interval. Counting the flat directory must not copy the names.
func TestStorageMigrationRefInventoryLocalWorkingSet(t *testing.T) {
	mode, parent := evsHeapProbeCaseInChild(t, []string{"count", "list"})
	if parent {
		return
	}
	const count = 200_000
	backend := NewSidecarMemoryBackend().(*memoryStoreBackend)
	for number := range count {
		var id Id
		binary.BigEndian.PutUint64(id[8:], uint64(number))
		backend.pathContents[evsMirrorRefName(id)] = nil
	}
	var listed []SidecarStoreEntry
	var records int
	var err error
	growth := evsHeapGrowthWhile(t, func() {
		if mode == "list" {
			listed, err = backend.List(evsMirrorRefDirectory + "/")
			records = len(listed)
		} else {
			records, err = backend.CountFlatFiles(t.Context(), evsMirrorRefDirectory, EvsMigrationRefsPageMaxCount)
		}
	})
	runtime.KeepAlive(backend)
	runtime.KeepAlive(listed)
	if err != nil || records != count || (growth > evsTestWorkingSetByteCount) != (mode == "list") {
		t.Fatalf("%s read %d refs with %d bytes of heap growth: %v", mode, records, growth, err)
	}
}

// Streams an inventory larger than the 4 MiB bound into the migration's sealed file. The complete-list control
// uses the same source and makes the working-set difference between the two consumers observable.
func TestStorageMigrationRefInventoryWorkingSet(t *testing.T) {
	mode, parent := evsHeapProbeCaseInChild(t, []string{"paged", "whole"})
	if parent {
		return
	}
	const count = 100_000
	store := newEvsWriteWorkingSetStore(t).store
	client := evsTestPipeClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		query := request.URL.Query()
		first, last := uint64(1), uint64(count)
		if query.Has(EvsMigrationRefsAfterParameter) {
			if after := query.Get(EvsMigrationRefsAfterParameter); after != "" {
				id, err := ParseId(after)
				if err != nil {
					t.Error(err)
					writer.WriteHeader(http.StatusBadRequest)
					return
				}
				first = binary.BigEndian.Uint64(id[8:]) + 1
			}
			limit, err := strconv.ParseUint(query.Get("limit"), 10, 64)
			if err != nil || limit == 0 || EvsMigrationRefsPageMaxCount < limit {
				t.Error("unbounded migration ref page")
				writer.WriteHeader(http.StatusBadRequest)
				return
			}
			last = min(last, first+limit-1)
			next := EvsMigrationRefsEnd
			if last < count {
				var cursor Id
				binary.BigEndian.PutUint64(cursor[8:], last)
				next = evsUrlId(cursor)
			}
			writer.Header().Set(EvsMigrationRefsNextHeader, next)
		}
		envelope, _ := proto.Marshal(&protocol.EvsRefsReply{Format: 1, All: first == 1 && last == count})
		if _, err := writer.Write(envelope); err != nil {
			t.Error(err)
			return
		}
		var scratch [96]byte
		var chain [sha256.Size]byte
		for number := first; number <= last; number++ {
			var id Id
			binary.BigEndian.PutUint64(id[8:], number)
			row, err := proto.Marshal(&protocol.EvsHeadSummary{RefId: id.Bytes(), Version: number, Chain: chain[:]})
			if err != nil {
				t.Error(err)
				return
			}
			field := protowire.AppendBytes(protowire.AppendTag(scratch[:0], 3, protowire.BytesType), row)
			if _, err := writer.Write(field); err != nil {
				t.Error(err)
				return
			}
		}
	}), store, nil)
	client.settings.ReplyMaxByteCount = 16 * 1024 * 1024
	mirror, err := newEvsMigrationMirror(client, evsTestId("large ref inventory"), evsTestId("inventory move"), DefaultEvsMirrorSettings())
	if err != nil {
		t.Fatal(err)
	}
	var whole []*protocol.EvsHeadSummary
	growth := evsHeapGrowthWhile(t, func() {
		if mode == "whole" {
			whole, err = mirror.listHeads(t.Context())
		} else {
			err = mirror.captureMigrationRefs(t.Context())
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if mode == "whole" {
		if len(whole) != count || growth <= evsTestWorkingSetByteCount {
			t.Fatalf("complete list held %d refs with %d bytes of heap growth", len(whole), growth)
		}
		return
	}
	visited := 0
	err = mirror.store.visitMigrationRefInventory(t.Context(), evsMigrationListedRefs, func(ref EvsMirrorRef) error {
		visited++
		if ref.Version != uint64(visited) {
			return fmt.Errorf("ref %d has version %d", visited, ref.Version)
		}
		return nil
	})
	if err != nil || visited != count || growth > evsTestWorkingSetByteCount {
		t.Fatalf("paged inventory held %d refs with %d bytes of heap growth: %v", visited, growth, err)
	}
}

// The transcript exceeds 4 MiB. This measures cold verification through the migration's production history
// cursor, on a sealed disk backend and with a source that keeps only one HTTP page live beyond the baseline.
func TestStorageMigrationColdReplayWorkingSet(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	const versionCount = 16_384
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "a.txt", content: []byte("template")})
	template := world.commits[0].parsed
	admin := evsMovedTestAdmin(world)
	// The signed EvsMoved vouches for a source-only signer whose key this store does not hold.
	delete(world.config.identityKeys, world.signer.sidecarId)
	transcript := make([][]byte, 0, versionCount)
	chain := EvsChainStart(world.repoId, world.refId)
	var byteCount int
	for index := range versionCount {
		version := uint64(index + 1)
		push := proto.Clone(template.Push).(*protocol.EvsPush)
		pushId := Id{0: 0x70}
		binary.BigEndian.PutUint64(pushId[8:], version)
		push.PushId, push.BaseVersion, push.BaseChain = pushId.Bytes(), version-1, chain[:]
		body, err := proto.Marshal(push)
		if err != nil {
			t.Fatal(err)
		}
		signed := proto.Clone(template.Signed).(*bridge.Signed)
		signed.Body = body
		wire, err := proto.Marshal(signed)
		if err != nil {
			t.Fatal(err)
		}
		byteCount += len(wire)
		transcript = append(transcript, wire)
		chain = EvsChainNext(chain, pushId, sha256.Sum256(wire))
	}
	if byteCount <= evsTestWorkingSetByteCount {
		t.Fatalf("the transcript holds %d bytes, want more than %d", byteCount, evsTestWorkingSetByteCount)
	}
	handler := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method == http.MethodPost && strings.HasSuffix(request.URL.Path, "/read") {
			// the verify's fresh read above the head (evsMigrationLog.verify): the listed head and nothing else
			for _, frame := range []*protocol.EvsReadFrame{
				{Head: &protocol.EvsHeadSummary{RefId: world.refId.Bytes(), Version: versionCount, Chain: chain[:]}},
				{End: true},
			} {
				encoded, err := EncodeEvsReadFrame(frame)
				if err == nil {
					_, err = writer.Write(encoded)
				}
				if err != nil {
					t.Error(err)
					return
				}
			}
			return
		}
		query := request.URL.Query()
		since, sinceErr := strconv.ParseUint(query.Get("since"), 10, 64)
		limit, limitErr := strconv.ParseUint(query.Get("limit"), 10, 64)
		if sinceErr != nil || limitErr != nil || since == 0 || since > versionCount || limit == 0 || limit > uint64(DefaultEvsSettings().MovedFoldPageCount) {
			t.Errorf("unexpected log request %s", request.URL.Redacted())
			writer.WriteHeader(http.StatusBadRequest)
			return
		}
		end := min(versionCount, since+limit-1)
		reply := &protocol.EvsLogReply{}
		for version := since; version <= end; version++ {
			reply.Statements = append(reply.Statements, &protocol.EvsReadStatement{Version: version, Statement: transcript[version-1]})
		}
		if end < versionCount {
			reply.NextVersion = end + 1
		}
		body, err := proto.Marshal(reply)
		if err != nil {
			t.Error(err)
			writer.WriteHeader(http.StatusInternalServerError)
			return
		}
		writer.Write(body)
	})
	store := newEvsWriteWorkingSetStore(t).store
	reader := evsTestReaderThrough(t, world, handler, store, world.gkm, evsTestId("migration reader"))
	marker, err := SignEvsMoved(admin.sign, evsMovedTestArgs(world, versionCount, chain))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reader.client.verifier.AcceptMoved(marker, world.repoId, world.refId); err != nil {
		t.Fatal(err)
	}
	mirror, err := newEvsMigrationMirror(reader.client, world.repoId, evsTestId("migration"), DefaultEvsMirrorSettings())
	if err != nil {
		t.Fatal(err)
	}
	log := &evsMigrationLog{store: mirror.store.store, repoId: world.repoId, refId: world.refId}
	ask, err := reader.client.pins.ask(world.repoId, world.refId)
	if err != nil {
		t.Fatal(err)
	}
	growth := evsHeapGrowthWhile(t, func() {
		err = log.verify(t.Context(), reader.client, ask, versionCount, chain)
	})
	runtime.KeepAlive(transcript)
	if err != nil {
		t.Fatal(err)
	}
	if held, heldChain, err := log.checkpoint(); err != nil || held != versionCount || heldChain != chain {
		t.Fatalf("verified checkpoint %d, %x: %v", held, heldChain, err)
	}
	if growth > evsTestWorkingSetByteCount {
		t.Fatalf("cold replay grew the heap by %d bytes", growth)
	}
	t.Logf("verified %d bytes of history with %d bytes of heap growth", byteCount, growth)
}

// A cold migration downloads and uploads several maximum-size encrypted segment bodies with one bounded reply
// frame and a sealed spill between the two sides. Neither test service keeps a complete request or reply.
func TestStorageMigrationColdSegmentsWorkingSet(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	repoId, refId := evsTestId("migration repo"), evsTestId("migration ref")
	chain := EvsChainStart(repoId, refId)
	store := newEvsWriteWorkingSetStore(t).store
	for caseNumber := range 3 {
		content := newEvsWriteWorkingSetContent(fmt.Sprint("migration segment ", caseNumber), EvsSegmentMaxByteCount)
		digest := content.sha256(t)
		key := EvsMirrorSegmentKey(digest[:])
		source := evsTestPipeClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			if request.Method != http.MethodPost || !strings.HasSuffix(request.URL.Path, "/read") {
				t.Error("unexpected segment read")
				writer.WriteHeader(http.StatusBadRequest)
				return
			}
			defer request.Body.Close()
			body, err := io.ReadAll(request.Body)
			read := &protocol.EvsReadRequest{}
			if err != nil || proto.Unmarshal(body, read) != nil || len(read.GetRanges()) != 1 {
				t.Error("a migration did not request exactly one range")
				writer.WriteHeader(http.StatusBadRequest)
				return
			}
			requested := read.GetRanges()[0]
			const maxRange = 1024 * 1024
			if requested.GetLength() == 0 || maxRange < requested.GetLength() {
				t.Errorf("requested %d bytes, want at most %d", requested.GetLength(), maxRange)
				writer.WriteHeader(http.StatusBadRequest)
				return
			}
			write := func(frame *protocol.EvsReadFrame) bool {
				encoded, err := EncodeEvsReadFrame(frame)
				if err == nil {
					_, err = writer.Write(encoded)
				}
				if err != nil {
					t.Error(err)
				}
				return err == nil
			}
			if !write(&protocol.EvsReadFrame{Head: &protocol.EvsHeadSummary{RefId: refId.Bytes(), Version: 1, Chain: chain[:]}}) {
				return
			}
			var frameBody [64 * 1024]byte
			end := int64(requested.GetOffset()) + int64(requested.GetLength())
			for offset := int64(requested.GetOffset()); offset < end; offset += int64(len(frameBody)) {
				length := min(int64(len(frameBody)), end-offset)
				n, err := content.ReadAt(frameBody[:length], offset)
				if err != nil {
					t.Error(err)
					return
				}
				if !write(&protocol.EvsReadFrame{Object: &protocol.EvsReadObject{
					Kind: protocol.EvsReadObjectKind_EVS_READ_OBJECT_SEGMENT, Id: digest[:], Offset: uint32(offset), Body: frameBody[:n],
				}}) {
					return
				}
			}
			write(&protocol.EvsReadFrame{End: true})
		}), store, nil)
		destination := evsTestPipeClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			hash := sha256.New()
			n, err := io.Copy(hash, request.Body)
			if request.Method != http.MethodPut || err != nil || n != content.Size() || [sha256.Size]byte(hash.Sum(nil)) != digest {
				t.Errorf("segment PUT transferred %d bytes: %v", n, err)
				writer.WriteHeader(http.StatusBadRequest)
				return
			}
			writer.WriteHeader(http.StatusOK)
		}), store, nil)
		settings := DefaultEvsMirrorSettings()
		settings.ReadRangeByteCount = 1024 * 1024
		mirror, err := newEvsMigrationMirror(source, repoId, evsTestId("migration"), settings)
		if err != nil {
			t.Fatal(err)
		}
		sync := &evsMirrorRun{mirror: mirror, result: &EvsMirrorSyncResult{}}
		reseed := &evsReseedRun{repo: destination.Repo(repoId), store: mirror.store, result: &EvsReseedResult{}}
		head := &EvsVerifiedHead{RepoId: repoId, RefId: refId, Version: 1}
		object := &EvsNewObject{Kind: protocol.EvsNewObjectKind_EVS_NEW_OBJECT_SEGMENT, Id: digest[:], PaddedSize: uint64(content.Size())}
		growth := evsHeapGrowthWhile(t, func() {
			found, copyErr := sync.migrationObject(t.Context(), head, key, uint32(content.Size()))
			if copyErr != nil || !found {
				err = fmt.Errorf("segment read found=%t: %v", found, copyErr)
				return
			}
			err = reseed.sendSegment(t.Context(), object, evsTestId("introducing push"))
		})
		if err != nil {
			t.Fatal(err)
		}
		if growth > evsTestWorkingSetByteCount {
			t.Fatalf("%d-byte segment replay grew the heap by %d bytes", content.Size(), growth)
		}
	}
}
