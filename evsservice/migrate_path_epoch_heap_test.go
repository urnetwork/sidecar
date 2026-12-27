package evsservice

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"runtime"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest/heapprobe"
)

// The source-only mapper is vouched for by the moved boundary. This measures the private map proof
// and the epoch-copy index alone. A known mapper still requires a contiguous signature input.
func TestMigratePathMapSourceOnlyIndexWorkingSet(t *testing.T) {
	fixture := newCheckFixture(t)
	move := pathEpochTestMove("large name")
	move.SealedName = make([]byte, 6*1024*1024)
	part := &protocol.EvsPathMap{
		RepoId: fixture.repoId.Bytes(), RefId: fixture.refId.Bytes(), Part: 1, Parts: 1, PathEpoch: 2,
		SourceChain: make([]byte, sha256.Size), Moves: []*protocol.EvsPathMove{move},
	}
	body, err := proto.Marshal(part)
	if err != nil {
		t.Fatal(err)
	}
	kind := bridge.SignedType_SIGNED_EVS_PATH_MAP
	key := bridge.TestSigningKey("source only mapper")
	raw, err := proto.Marshal(&bridge.Signed{
		SignerId: testId("source only mapper").Bytes(), Type: uint32(kind), Body: body, Signature: key.Sign(evsPathMapPurpose, kind, body),
	})
	if err != nil {
		t.Fatal(err)
	}
	digest := bridge.SignedBytesSha256(evsPathMapPurpose, kind, body)
	cluster := &migrationTestMapCluster{raw: raw}
	push := &protocol.EvsPush{
		RepoId: part.RepoId, RefId: part.RefId, PathEpoch: 2, MapSourceChain: part.SourceChain,
		PathMapSha256: sidecar.EvsPathMapSha256([][]byte{raw}),
	}
	heapprobe.Run(t, "source-only path map and move index", func() {
		checked, err := readMigrationPathMap(t.Context(), spoolPlace{directory: t.TempDir()}, cluster, "private/", &sidecar.EvsStatement{Push: push}, testId("stage"), fixture.auth, true)
		if err != nil || len(checked.parts) != 1 || checked.parts[0].transcript != digest {
			t.Fatalf("map proof: %v", err)
		}
		index, err := newCopyMoveIndex(spoolPlace{directory: t.TempDir()})
		if err != nil {
			t.Fatal(err)
		}
		defer index.close()
		object, err := cluster.Get(t.Context(), "part")
		if err != nil {
			t.Fatal(err)
		}
		defer object.Body.Close()
		hasher := sidecar.NewEvsPathMapHasher()
		_, err = scanCopyMapPart(spoolPlace{directory: t.TempDir()}, object, hasher, func(item *sidecar.EvsScannedPathMove) error {
			if err := index.addScanned(t.Context(), item, []uint64{1}); err != nil {
				return err
			}
			heapprobe.Sample()
			return nil
		})
		if err != nil || !bytes.Equal(hasher.Sum(), push.PathMapSha256) || index.count != 1 || index.names.Size() != 6*1024*1024 {
			t.Fatalf("index: %v", err)
		}
		if err := index.names.finish(); err != nil {
			t.Fatal(err)
		}
		runtime.KeepAlive(checked)
	}, 4*1024*1024)
	runtime.KeepAlive(cluster)
}

// A small wire record can expand to many MiB of source structs or item headers. Epoch 1 is no
// longer active. The single epoch-2 source must still occupy the root's only row.
func TestEpochCopyMappedTailWorkingSet(t *testing.T) {
	source, err := proto.Marshal(migrationTestRootMove())
	if err != nil {
		t.Fatal(err)
	}
	active, err := proto.Marshal(&protocol.EvsPathMove{Sources: []*protocol.EvsSourcePath{{Epoch: 2}}})
	if err != nil {
		t.Fatal(err)
	}
	move := append(bytes.Repeat(source, 120_000), active...)
	section := binary.BigEndian.AppendUint32(nil, uint32(len(move)))
	section = append(section, move...)
	section = append(section, make([]byte, 4*120_000)...)
	hash := sha256.Sum256(section)
	statement := &sidecar.EvsStatement{Push: &protocol.EvsPush{
		Flags: uint32(protocol.EvsPushFlag_EVS_PUSH_PATH_EPOCH), PathEpoch: 3, PathTailSha256: hash[:],
	}}
	payload := &sidecar.EvsPayload{}
	payload.SetSection(protocol.EvsPayloadSection_EVS_PAYLOAD_TAIL_MOVES, section)
	raw := payload.Encode()
	heapprobe.Run(t, "mapped tail source expansion", func() {
		index, err := newCopyMoveIndex(spoolPlace{directory: t.TempDir()})
		if err != nil {
			t.Fatal(err)
		}
		defer index.close()
		_, tail, err := sidecar.EvsCheckMappedRecordPayload(statement, raw, true)
		if err != nil {
			t.Fatal(err)
		}
		if err := tail.Walk(func(item *sidecar.EvsScannedPathMove) error {
			_, added, err := index.addTail(t.Context(), item, []uint64{2})
			if added {
				heapprobe.Sample()
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		row, err := index.move(0, []uint64{2})
		if err != nil || index.count != 1 || len(row.sourcePaths) != 1 {
			t.Fatalf("tail row: %v", err)
		}
	}, 4*1024*1024)
	runtime.KeepAlive(raw)
}
