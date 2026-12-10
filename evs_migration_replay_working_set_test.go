//go:build !js && !ios_extension

package sidecar

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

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
