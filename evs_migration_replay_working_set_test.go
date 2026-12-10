//go:build !js && !ios_extension

package sidecar

import (
	"crypto/sha256"
	"encoding/binary"
	"net/http"
	"runtime"
	"strconv"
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
