//go:build !js && !ios_extension && !sidecar_http && !sidecar_page

package gkmservice

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest/heapprobe"
)

type gkmMigrationProbeBody struct{}

func (gkmMigrationProbeBody) Read(buffer []byte) (int, error) {
	clear(buffer)
	return len(buffer), nil
}

// A configured large-object destination reads a GKM copy and its retry from disk within the 4 MiB working set.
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
	settings := *fixture.settings
	settings.ObjectMaxByteCount = byteCount
	settings.RequestBodyMaxByteCount = byteCount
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
		}
	}, 4*1024*1024)
}
