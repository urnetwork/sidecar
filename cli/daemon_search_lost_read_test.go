// §5.9's delete row on a daemon's own search (search_member_host.go; D-CORE-16): when a grant is taken back, the device
// that lost the read deletes the repo's cached index files with nobody searching, keeps every other repo's, and does so
// too for a grant taken back while it was locked, once it starts again. The repo itself is untouched.

package cli

import (
	"bytes"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
)

func TestDaemonSearchDropsTheCacheOfARepoItNoLongerReads(t *testing.T) {
	world, engines, devices := newDaemonSearchReaderWorld(t, 1, true)
	pair := devices[0]
	writer, reader := pair.writer, pair.reader
	readTestReposByGrantsAlone(t, world, engines, writer, reader)
	keys, err := urDaemonGkmClient(writer)
	if err != nil {
		t.Fatal(err)
	}
	evs, err := urDaemonEvsClient(writer)
	if err != nil {
		t.Fatal(err)
	}
	const path = "survey.txt"
	const text = "The flyway survey recorded a whimbrel.\n"
	repoIds, refIds := []sidecar.Id{}, []sidecar.Id{}
	for range 2 {
		repoId, err := engines.CreateRepo(world.ctx, &enginenet.CreateRepoArgs{Sidecar: writer, Gkm: keys, Kind: protocol.RepoKind_REPO_KIND_GENERAL})
		if err != nil {
			t.Fatal(err)
		}
		waitDaemonSearchReaderFormat2(t, world, evs)
		repo := evs.Repo(repoId)
		if _, err := repo.Write(world.ctx, &sidecar.EvsWriteArgs{Path: path, Content: strings.NewReader(text), Size: int64(len(text))}); err != nil {
			t.Fatal(err)
		}
		refId, err := repo.RefIdOf(world.ctx, sidecar.EvsMainRefName)
		if err != nil {
			t.Fatal(err)
		}
		readerRepo := testDaemonGitReader(t, world, engines, writer, reader, repoId).Repo(repoId)
		if _, err := readerRepo.List(world.ctx, &sidecar.EvsReadArgs{RefName: sidecar.EvsMainRefName, Fresh: true}); err != nil {
			t.Fatal(err)
		}
		repoIds, refIds = append(repoIds, repoId), append(refIds, refId)
	}
	client := dialDaemonSearchReaders(t, world, devices)
	defer client.Close()
	for _, repoId := range repoIds {
		syncDaemonReaderRepo(t, world, client, pair.networkId, repoId)
	}
	// the cached files of one of the two repos, nil for none
	heldIn := func(running *sidecar.Sidecar, index int) *sidecar.SearchCacheRef {
		t.Helper()
		cache, err := running.SearchCache()
		if err != nil {
			t.Fatal(err)
		}
		held, err := cache.Ref(repoIds[index], refIds[index])
		if err != nil {
			t.Fatal(err)
		}
		return held
	}
	for index := range repoIds {
		if held := heldIn(reader, index); held == nil || len(held.Files) == 0 {
			t.Fatalf("the reader caches nothing of repo %d: %+v", index, held)
		}
	}
	takeBack := func(repoId sidecar.Id) *bridge.AuthPin {
		t.Helper()
		pin, err := engines.PostStatement(world.ctx, writer, bridge.SignedType_SIGNED_REPO_REVOKE, func(header *bridge.StatementHeader) proto.Message {
			return &protocol.RepoRevoke{Header: header, RepoId: repoId.Bytes(), Subject: reader.Identity().SidecarId.Bytes()}
		})
		if err != nil {
			t.Fatal(err)
		}
		return pin
	}
	// the reader's follower asks for the revocation itself: a hint of it reaches a follower only while time passes
	learns := func(running *sidecar.Sidecar, pin *bridge.AuthPin) {
		t.Helper()
		client, err := running.ConfigFollower().WaitStanding(world.ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.WaitFor(world.ctx, pin.GetVersion()); err != nil {
			t.Fatal(err)
		}
	}
	awaitGone := func(running *sidecar.Sidecar, index int) {
		t.Helper()
		for {
			cache, err := running.SearchCache()
			if err != nil {
				t.Fatal(err)
			}
			held, err := cache.RepoIds()
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Contains(held, repoIds[index]) {
				break
			}
			select {
			case <-world.ctx.Done():
				t.Fatalf("the index files of repo %d stay after the read was lost", index)
			case <-time.After(10 * time.Millisecond):
			}
		}
		if held := heldIn(running, index); held != nil {
			t.Fatalf("the lost repo's ref is still held: %+v", held)
		}
	}

	learns(reader, takeBack(repoIds[0]))
	awaitGone(reader, 0)
	if held := heldIn(reader, 1); held == nil || len(held.Files) == 0 {
		t.Fatalf("the other repo's cache went too: %+v", held)
	}
	request := &sidecar.SearchRequest{Text: "whimbrel", Scope: sidecar.SearchCached, Remote: sidecar.SearchRemoteOff}
	if hits := hostedSearchHits(t, world.ctx, reader, request); len(hits) != 1 || hits[0].Repo != repoIds[1] {
		t.Fatalf("a search after the read was lost: %+v", hits)
	}

	// a grant taken back while the device opens nothing: its next start finds the files by their names
	pair.readerInstance.Instance().Lock()
	pin := takeBack(repoIds[1])
	if err := pair.readerInstance.Restart(); err != nil {
		t.Fatal(err)
	}
	again := pair.readerInstance.Sidecar(pair.networkId)
	learns(again, pin)
	awaitGone(again, 1)

	for _, repoId := range repoIds {
		var content bytes.Buffer
		if _, err := evs.Repo(repoId).ReadHead(world.ctx, &sidecar.EvsReadArgs{Path: path, Fresh: true}, &content); err != nil || content.String() != text {
			t.Fatalf("the repo's own file after the drop: %q, %v", content.String(), err)
		}
	}
}
