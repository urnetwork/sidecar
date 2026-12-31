//go:build sidecar_testhooks && !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar_test

import (
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A store whose disk still has a repo in use that is with the hosted store, as one from a backup does, serves that repo to
// nobody, and serves no other device before it asked.
func TestStorageUpgradeOldDiskServesNoMovedRepo(t *testing.T) {
	var asked int
	var moved sidecar.Id
	away := errors.New("no answer")
	world := newHostedServiceWorld(t, func(args *sidecar.StorageServiceArgs) {
		args.HostedRepos = func(ctx context.Context, configRepoId sidecar.Id, repoIds []sidecar.Id) (map[sidecar.Id]bool, error) {
			asked += 1
			moved = configRepoId
			if !slices.Contains(repoIds, configRepoId) {
				t.Errorf("the settings' repo was left out of %d", len(repoIds))
			}
			return map[sidecar.Id]bool{configRepoId: true}, away
		}
	})
	ctx, peer := t.Context(), world.peers[0]
	own := &sidecar.StoragePeer{NetworkId: world.world.networkId, ClientId: sidecar.NewId(), SidecarId: world.log.OwnerSidecarId(), InProcess: true}
	world.stop()
	world.adopt()
	if err := world.follow(ctx, world.atHosted(), world.tip); !errors.Is(err, away) {
		t.Fatalf("the store took the log without an answer about its repos: %v", err)
	}
	world.log.Clock().Advance(6 * time.Minute)
	world.served("before the hosted store said which repos it has", peer, http.StatusServiceUnavailable)
	world.served("this device", own, http.StatusOK)

	away = nil
	for range 2 {
		if err := world.follow(ctx, world.atHosted(), world.tip); err != nil {
			t.Fatal(err)
		}
	}
	if asked != 2 {
		t.Fatalf("asked %d times", asked)
	}
	const repos = "/evs/v1/repos/"
	digits := hex.EncodeToString(moved.Bytes())
	paths := []string{}
	for _, text := range []string{digits, strings.ToUpper(digits), moved.String(), strings.ToUpper(moved.String())} {
		paths = append(paths, repos+text, repos+text+"/refs")
	}
	other := sidecar.NewId()
	for _, caller := range []*sidecar.StoragePeer{peer, own} {
		client := storageServiceTestClient(world.service, caller)
		for _, at := range paths {
			if status, _ := storageServiceTestDo(t, client, "GET", at, nil, nil); status != http.StatusConflict {
				t.Fatalf("%s: %d", at, status)
			}
		}
		if status, _ := storageServiceTestDo(t, client, "GET", repos+hex.EncodeToString(other.Bytes()), nil, nil); status != http.StatusOK {
			t.Fatalf("another repo: %d", status)
		}
		for _, audience := range []string{"evs", "gkm"} {
			principal, err := world.service.Host().Authenticate(sidecar.WithStoragePeer(ctx, caller), audience, "")
			if err != nil {
				t.Fatal(err)
			}
			if slices.ContainsFunc(principal.Scopes, func(scope string) bool { return strings.Contains(scope, moved.String()) }) {
				t.Fatalf("%s still gives rights on the moved repo", audience)
			}
		}
	}
}
