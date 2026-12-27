//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The merge entry names every repo as its copy was filed, by its id, and the network's log takes it (decision 1439). A repo
// whose record doesn't hold what was filed, as one of an earlier version doesn't, is never left out: it's filed again, and
// where it can't be, nothing is sent.
func TestStorageMergeEntryNamesWhatWasFiled(t *testing.T) {
	run, repo, _, _ := newTestSecondTogether(t)
	genesis := sha256.Sum256([]byte("the laptop's Genesis"))
	run.migration.Source.GenesisSha256 = genesis[:]
	filed := &storageMigrateFiled{refsSha256: sha256.Sum256([]byte("its refs")), groupFormSha256: sha256.Sum256([]byte("its form"))}
	filed.activation = EvsMergeActivationDigest(repo.RepoId, run.migration.MigrationId, genesis, filed.refsSha256, filed.groupFormSha256)
	cutId := NewId()
	repo.Step, repo.SourceCutId = SidecarMigrationStepVerified, &cutId
	filed.keep(repo)

	repos, err := run.broughtRepos(t.Context())
	if err != nil || len(repos) != 1 || repos[0].RepoId != repo.RepoId || repos[0].RefsSha256 != filed.refsSha256 || repos[0].GroupFormSha256 != filed.groupFormSha256 {
		t.Fatalf("what was filed: %+v, %v", repos, err)
	}
	written, err := json.Marshal(repo)
	if err != nil {
		t.Fatal(err)
	}
	read := &SidecarMigrationRepo{}
	if err := json.Unmarshal(written, read); err != nil {
		t.Fatal(err)
	}
	if brought, ok := read.brought(run.migration.MigrationId, genesis[:]); !ok || brought != repos[0] {
		t.Fatalf("a record read again: %+v, %v", brought, ok)
	}
	if _, ok := repo.brought(NextHostedMergeArrivalId(run.migration.MigrationId), genesis[:]); ok {
		t.Fatal("what was filed counts for a later copy")
	}
	whole := *repo
	for name, change := range map[string]func(){
		"an earlier version's record": func() { repo.RefsSha256, repo.GroupFormSha256 = nil, nil },
		"other refs":                  func() { repo.RefsSha256 = genesis[:] },
		"another form":                func() { repo.GroupFormSha256 = genesis[:] },
		"nothing filed":               func() { repo.ActivationDigest = nil },
		"a copy that isn't compared":  func() { repo.Step = SidecarMigrationStepCopied },
	} {
		*repo = whole
		change()
		// this run has no keys to file with
		if repos, err := run.broughtRepos(t.Context()); !errors.Is(err, ErrStorageMigrationIncomplete) {
			t.Errorf("%s: %+v, %v", name, repos, err)
		}
	}

	world := newStorageMergeHomeWorld(t)
	look := &storageMergeLook{
		ownId: world.laptop.sidecarId, ownKey: world.laptop.publicKey(),
		sourceGenesisSha256: [sha256.Size]byte(world.home.chain0()), hosted: world.hosted.log.State(), trusted: true,
	}
	low, high := repos[0], repos[0]
	low.RepoId, high.RepoId = Id{1}, Id{2}
	entryOf := func(repos ...ConfigHostedMergeRepo) (*protocol.IndexerSet, error) {
		t.Helper()
		body, _, err := storageMergeEntry(look, world.moveId, nil, repos, world.hosted.timeMs+time.Hour.Milliseconds(), world.hosted.timeMs)
		entry := &protocol.IndexerSet{}
		if err == nil && proto.Unmarshal(body, entry) != nil {
			t.Fatal("the entry doesn't read")
		}
		return entry, err
	}
	if _, err := entryOf(low, high, low); err == nil {
		t.Fatal("an entry that names a repo twice would be sent")
	}
	entry, err := entryOf(high, low)
	if err != nil || len(entry.GetMerge().GetRepos()) != 2 || !bytes.Equal(entry.GetMerge().GetRepos()[0].GetRepoId(), low.RepoId.Bytes()) {
		t.Fatalf("the entry: %+v, %v", entry, err)
	}
	world.hosted.mustPost(world.laptop, bridge.SignedType_SIGNED_INDEXER_SET, entry)
	merge, given := world.hosted.log.State().HostedStoreMerge(world.laptop.sidecarId)
	if brought, named := merge.Repo(high.RepoId); !given || !named || brought != high {
		t.Fatalf("the log's entry names %+v, %v", brought, named)
	}
}
