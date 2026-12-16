//go:build sidecar_testhooks

// The granted reader's index status after its admin turns the index off, with evs's step 8 of the off push held: the
// push's hint and its head cache raise, which run after the push's reply (§11.9's cache row), as a loaded host meets
// them when the reader asks first. The status reads the index ref's head fresh itself and loads the index at that
// version, reading again when the index moves under it (indexReadStatus), so it verifies the off past the head cache
// before the reader reads anything fresh; daemon_search_index_off_test.go's reader still reads main's head fresh first.
// The barrier names are evsservice's (evsservice/barriers.go), written out since a client package imports no engine.

package main

import (
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
)

// With the off push's step 8 held, no hint of the off sent and evs's head cache still at the content commit, the
// reader's status already verifies the admin's off settings, its own head read being fresh; after the reader's fresh
// read it verifies them again with step 8 landing between the status's first read and its next, the order that failed
// the integration test.
func TestDaemonSearchReaderVerifiesIndexOffPastTheHeadCache(t *testing.T) {
	world, engines, devices := newDaemonSearchReaderWorld(t, 1, true)
	pair := devices[0]
	writer, reader := pair.writer, pair.reader
	keys, err := urDaemonGkmClient(writer)
	if err != nil {
		t.Fatal(err)
	}
	repoId, err := engines.CreateRepo(world.ctx, &enginenet.CreateRepoArgs{
		Sidecar: writer, Gkm: keys, Kind: protocol.RepoKind_REPO_KIND_GENERAL,
	})
	if err != nil {
		t.Fatal(err)
	}
	writerEvs, err := urDaemonEvsClient(writer)
	if err != nil {
		t.Fatal(err)
	}
	waitDaemonSearchReaderFormat2(t, world, writerEvs)
	writerRepo := writerEvs.Repo(repoId)
	refId, err := writerRepo.RefIdOf(world.ctx, sidecar.EvsMainRefName)
	if err != nil {
		t.Fatal(err)
	}

	barriers := world.net.Barriers()
	mainKey := sidecar.EvsKeyId(repoId) + ":" + sidecar.EvsKeyId(refId)
	step8Before := sidecartest.BarrierSite("evs.push.step8.before", mainKey)
	step8After := sidecartest.BarrierSite("evs.push.step8.after", mainKey)
	readHeadAfter := sidecartest.BarrierSite("evs.read.head.after", mainKey)
	t.Cleanup(func() {
		// a failure before a release leaves nothing held for the world's close to wait on
		for _, site := range []string{readHeadAfter, step8After, step8Before} {
			for slices.Contains(barriers.HeldSites(), site) {
				if err := barriers.Release(site); err != nil {
					t.Error(err)
					break
				}
			}
		}
	})
	release := func(site string) {
		t.Helper()
		if err := barriers.Release(site); err != nil {
			t.Fatal(err)
		}
	}
	awaitHeld := func(site string) {
		t.Helper()
		if err := barriers.AwaitHeld(world.ctx, site, ""); err != nil {
			t.Fatal(err)
		}
	}
	arm := func(site string) {
		t.Helper()
		if err := barriers.Arm(site, "", 0); err != nil {
			t.Fatal(err)
		}
	}

	// The content commit's step 8 ends before the reader reads, so evs's head cache stands at it.
	arm(step8After)
	const path, content = "sanderling-survey.txt", "Sandbar survey at the eastern bank.\n"
	commit, err := writerRepo.Write(world.ctx, &sidecar.EvsWriteArgs{
		Path: path, Content: strings.NewReader(content), Size: int64(len(content)),
	})
	if err != nil || commit == nil || commit.Version == 0 {
		t.Fatalf("ordinary file commit in repo %s: %+v, %v", repoId, commit, err)
	}
	awaitHeld(step8After)
	release(step8After)
	readerRepo := testDaemonGitReader(t, world, engines, writer, reader, repoId).Repo(repoId)
	listing, err := readerRepo.List(world.ctx, &sidecar.EvsReadArgs{RefName: sidecar.EvsMainRefName, Fresh: true})
	if err != nil || listing == nil || listing.RefId != refId || listing.HeadVersion != commit.Version {
		t.Fatalf("granted reader's listing for repo %s: %+v, %v", repoId, listing, err)
	}

	// The off, its step 8 held: no hint of it sent, and the head cache still at the content commit.
	arm(step8Before)
	off, err := writerRepo.IndexSettings(world.ctx, &sidecar.EvsIndexSettingsArgs{Action: sidecar.EvsIndexOff})
	if err != nil || off == nil || len(off.Roots) != 1 || off.Roots[0] == nil {
		t.Fatalf("admin turning off the repo index: %+v, %v", off, err)
	}
	root := off.Roots[0]
	if root.RefId != refId || root.Companion || !root.Off || root.Waiting || root.Version == 0 || root.RemovedCount == 0 {
		t.Fatalf("admin did not commit off and remove the populated index: %+v", root)
	}
	awaitHeld(step8Before)
	held, err := readerRepo.IndexStatus(world.ctx, nil)
	if err != nil || held == nil || !slices.ContainsFunc(held.Roots, func(s *sidecar.EvsIndexRootStatus) bool {
		return s != nil && s.RefId == refId && !s.Companion && s.RootNumber == root.RootNumber &&
			s.State == sidecar.EvsIndexStateOff && s.SettingsVersion == root.Version
	}) {
		t.Fatalf("granted reader's status with the off's step 8 held did not verify the off past the head cache: %+v, %v", held, err)
	}

	offListing, err := readerRepo.List(world.ctx, &sidecar.EvsReadArgs{RefName: sidecar.EvsMainRefName, Fresh: true})
	if err != nil || offListing == nil || offListing.RefId != refId || offListing.HeadVersion <= commit.Version ||
		!slices.ContainsFunc(offListing.Entries, func(entry *sidecar.EvsListEntry) bool { return string(entry.Name) == path }) {
		t.Fatalf("granted reader's fresh listing of repo %s after the off: %+v, %v", repoId, offListing, err)
	}
	// Step 8 runs whole between the status's first read and its next.
	arm(readHeadAfter)
	arm(step8After)
	type statusResult struct {
		status *sidecar.EvsIndexStatus
		err    error
	}
	statusDone := make(chan statusResult, 1)
	go func() {
		status, err := readerRepo.IndexStatus(world.ctx, nil)
		statusDone <- statusResult{status: status, err: err}
	}()
	awaitHeld(readHeadAfter)
	release(step8Before)
	awaitHeld(step8After)
	release(step8After)
	release(readHeadAfter)
	var verified statusResult
	select {
	case verified = <-statusDone:
	case <-world.ctx.Done():
		t.Fatalf("waiting for the granted reader's status: %v", world.ctx.Err())
	}
	if verified.err != nil || verified.status == nil || !slices.ContainsFunc(verified.status.Roots, func(s *sidecar.EvsIndexRootStatus) bool {
		return s != nil && s.RefId == refId && !s.Companion && s.RootNumber == root.RootNumber &&
			s.State == sidecar.EvsIndexStateOff && s.SettingsVersion == root.Version
	}) {
		t.Fatalf("granted reader did not verify the admin's off settings past the head cache: %+v, %v", verified.status, verified.err)
	}
}
