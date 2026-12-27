//go:build !js && !ios_extension && !sidecar_http && !sidecar_page

package gkmservice

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest/heapprobe"
)

type gkmMigrationProbeBody struct{}

func (gkmMigrationProbeBody) Read(buffer []byte) (int, error) {
	clear(buffer)
	return len(buffer), nil
}

// Exercises a large disk-backed copy and retry behind a form history larger than the 4 MiB working set.
func TestGkmMigrateStreamWorkingSet(t *testing.T) {
	const byteCount = 16 * 1024 * 1024
	world := newGkmMigrateWorld(t, protocol.EvsRepoState_EVS_REPO_ARRIVING)
	fixture := world.fixture
	migrationId := testId("working set move")
	world.setRepoState(protocol.EvsRepoState_EVS_REPO_ARRIVING, migrationId)
	fs, err := sidecar.NewStorageOsFs(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	backend, err := sidecar.OpenStorageBackend(fs, "network", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { backend.Close() })
	host := fixture.host.ServiceHost()
	host.Blobs = backend.BlobStore()
	cluster, err := host.Blobs.FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	place := &sidecar.EvsRepoPlace{ClusterId: cluster.ClusterId(), CreatorSidecarId: testId("creator")}
	placeBytes, err := place.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	form := world.sourceForm()
	keys := map[string][]byte{
		sidecar.EvsPlaceKey(world.repoId): placeBytes,
		GkmEvsRepoKey(world.repoId):       fixture.object("meta-2", GkmEvsRepoKey(world.repoId)),
		GkmFormKey(world.repoId, 1):       form,
		GkmGroupOwnerKey(world.groupId): fixture.marshal(&protocol.GkmGroupOwner{
			RepoId: world.repoId.Bytes(), NetworkId: sidecar.Id(fixture.networkId).Bytes(),
		}),
	}
	for key, data := range keys {
		if _, err := cluster.PutIfNoneMatch(t.Context(), key, data, nil); err != nil {
			t.Fatal(err)
		}
	}
	signer := fixture.newSidecar("historical form author", memberDeviceFacts(testId("historical form member")))
	padding := protowire.AppendBytes(protowire.AppendTag(nil, 100, protowire.BytesType), bytes.Repeat([]byte{'h'}, 12*1024))
	previous := world.groupId
	for seq := uint64(2); seq <= 512; seq++ {
		group := testId("history-" + strconv.FormatUint(seq, 10))
		history := &protocol.GroupForm{
			RepoId: world.repoId.Bytes(), GroupId: group.Bytes(), PreviousGroupId: previous.Bytes(),
			Generation: seq, Auth: fakeGkmPin(10),
		}
		history.ProtoReflect().SetUnknown(padding)
		signed, err := signer.sign(gkmGroupFormPurpose, bridge.SignedType_SIGNED_GROUP_FORM, fixture.marshal(history), nil)
		if err != nil {
			t.Fatal(err)
		}
		raw := fixture.marshal(signed)
		if int64(len(raw)) > fixture.settings.StatementMaxByteCount {
			t.Fatalf("fixture GroupForm past the statement bound: %d", len(raw))
		}
		if _, err := cluster.PutIfNoneMatch(t.Context(), GkmFormKey(world.repoId, seq), raw, nil); err != nil {
			t.Fatal(err)
		}
		if _, err := cluster.PutIfNoneMatch(t.Context(), GkmGroupOwnerKey(group), keys[GkmGroupOwnerKey(world.groupId)], nil); err != nil {
			t.Fatal(err)
		}
		previous = group
	}
	settings := *fixture.settings
	settings.ObjectMaxByteCount = byteCount
	settings.RequestBodyMaxByteCount = byteCount
	settings.ListPageCount = 97
	engine, err := NewGkmEngine(t.Context(), host, &settings, fixture.deps)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(engine.Close)
	hash := sha256.New()
	if _, err := io.CopyN(hash, gkmMigrationProbeBody{}, byteCount); err != nil {
		t.Fatal(err)
	}
	key := GkmGroupPrefix(world.groupId) + "snapshot"
	query := url.Values{
		"migration":  {sidecar.EvsKeyId(migrationId)},
		"stream_key": {key},
		"sha256":     {hex.EncodeToString(hash.Sum(nil))},
	}
	path := "/gkm/repos/" + sidecar.EvsKeyId(world.repoId) + "/migrate?" + query.Encode()
	heapprobe.Run(t, "GKM snapshot copy and retry", func() {
		for range 2 {
			request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, io.LimitReader(gkmMigrationProbeBody{}, byteCount))
			request.ContentLength = byteCount
			request.Header.Set("Authorization", "Bearer "+world.token)
			recorder := httptest.NewRecorder()
			engine.Handler().ServeHTTP(recorder, request)
			if recorder.Code != http.StatusOK {
				t.Fatalf("snapshot upload: %d", recorder.Code)
			}
			heapprobe.Sample()
		}
	}, 4*1024*1024)
	heapprobe.Run(t, "GKM source group inventory and shred", func() {
		groups, err := readGkmRepoGroups(t.Context(), cluster, world.repoId, &settings, false)
		if err != nil || len(groups) != 512 {
			t.Fatalf("source group inventory has %d groups: %v", len(groups), err)
		}
		heapprobe.Sample()
		for _, final := range []bool{false, true} {
			if err := ShredGroup(t.Context(), host, cluster, world.repoId, final, &settings); err != nil {
				t.Fatal(err)
			}
			heapprobe.Sample()
		}
	}, 4*1024*1024)
}
