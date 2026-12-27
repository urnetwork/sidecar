//go:build !ios_extension && !sidecar_http

package sidecartest

import (
	"bytes"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/evsservice"
	"github.com/urnetwork/sidecar/protocol"
)

// Format 2 is the format of every store from its first write, and nobody asks a server about it: our store with a
// sidecar.yml that says nothing of it, and a person's own store with the gates and the settings its service opens it with,
// each place a repo at format 2 and take a versionless file as its first write. The client is the one every device, a page
// and an enclave run, on its default settings and bound to no answer of core's.
func TestEveryStoreTakesFormat2FromItsFirstWrite(t *testing.T) {
	for name, store := range map[string]struct {
		settings *evsservice.EvsSettings
		gates    func(networkId sidecar.Id) sidecar.ServiceGates
	}{
		"our store": {settings: evsservice.DefaultEvsSettings(), gates: func(networkId sidecar.Id) sidecar.ServiceGates { return nil }},
		"a person's own store": {
			settings: evsservice.LocalEvsSettings(sidecar.DefaultStorageMemorySettings().MemoryByteCount).Engine,
			gates:    func(networkId sidecar.Id) sidecar.ServiceGates { return sidecar.NewStorageGates(networkId, nil) },
		},
	} {
		t.Run(name, func(t *testing.T) {
			world := newEpochWorldOf(t, protocol.RepoKind_REPO_KIND_GENERAL)
			world.returnGroups(world.loseSiteUnplacedTo(&depositAuthState{networkId: world.networkId, kind: world.kind}, store.settings, store.gates(world.networkId)))
			placeEpochRepo(t, world)
			if repo := epochRepoObject(t, world); repo.GetFormat() != sidecar.EvsRepoFormat2 {
				t.Fatalf("a repo placed at format %d", repo.GetFormat())
			}
			writer := world.device("w", nil)
			first, second := []byte("the first write"), []byte("the write over it")
			for i, content := range [][]byte{first, second} {
				if _, err := writer.writeSetting("settings/key", content, sidecar.EvsVersioningOff); err != nil {
					t.Fatalf("versionless write %d: %v", i+1, err)
				}
			}
			if content, _, err := world.device("r", nil).read("settings/key"); err != nil || !bytes.Equal(content, second) {
				t.Fatalf("another device reads %q, %v", content, err)
			}
			if versioning := writer.newestVersioning("settings/key"); versioning != uint32(protocol.EvsVersioning_EVS_VERSIONING_VERSIONLESS) {
				t.Fatalf("the file was written with versioning %d", versioning)
			}
		})
	}
}

// Places the world's repo on its newest site through evs's own route, as its creator, then sets it active, as its
// activation does once the group stands.
func placeEpochRepo(t *testing.T, world *epochWorld) {
	t.Helper()
	sidecarId := connect.Id(world.signers["w"].SidecarId)
	now := world.clock.Now()
	token := world.host.Authenticator.Issue(&sidecar.Principal{
		NetworkId: connect.Id(world.networkId), ClientId: connect.Id(world.clientId), SidecarId: &sidecarId, Audience: evsservice.EvsAudience,
		Scopes: []string{"repo:" + world.repoId.String() + ":admin"}, IssuedAt: now, ExpiresAt: now.Add(15 * time.Minute),
	})
	request := httptest.NewRequest(http.MethodPut, "https://evs.example/evs/v1/repos/"+hex.EncodeToString(world.repoId[:]), nil)
	request.Header.Set("Authorization", "Bearer "+token)
	recorder := httptest.NewRecorder()
	world.engine.Handler().ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("the placement answered %d: %s", recorder.Code, recorder.Body)
	}
	repo := epochRepoObject(t, world)
	repo.State = protocol.EvsRepoState_EVS_REPO_ACTIVE
	repoBytes, err := proto.Marshal(repo)
	if err != nil {
		t.Fatal(err)
	}
	object, err := world.cluster.Get(world.ctx, evsservice.RepoKey(world.repoId))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := world.cluster.PutIfMatch(world.ctx, evsservice.RepoKey(world.repoId), object.Etag, repoBytes, nil); err != nil {
		t.Fatal(err)
	}
}

// repo/ as the world's newest site holds it.
func epochRepoObject(t *testing.T, world *epochWorld) *protocol.EvsRepoObject {
	t.Helper()
	object, err := world.cluster.Get(world.ctx, evsservice.RepoKey(world.repoId))
	if err != nil {
		t.Fatal(err)
	}
	body, err := readAllAndClose(object)
	if err != nil {
		t.Fatal(err)
	}
	repo := &protocol.EvsRepoObject{}
	if err := proto.Unmarshal(body, repo); err != nil {
		t.Fatal(err)
	}
	return repo
}
