//go:build !ios_extension && !sidecar_http

// A device's index host over an evsgit world's client (repo_index_test.go), which that package may not reach.

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math"
	"testing"
	"time"
)

// One device's host, whose work the test does step by step.
type RepoIndexForTest struct {
	host   *repoIndexHost
	client *EvsClient
	repoId Id
}

// The host of the device sidecarId on client, a desktop's for upkeep: it hears each git push the client commits from now
// on. Backfills take each push at once.
func NewRepoIndexForTest(t *testing.T, client *EvsClient, sidecarId Id, repoId Id, desktop bool) *RepoIndexForTest {
	t.Helper()
	settings := DefaultRepoIndexSettings()
	settings.StartWait, settings.Backfill.BackfillAge = 0, 0
	no := func() bool { return false }
	host, err := newRepoIndexHost(&repoIndexArgs{
		client: client, self: func() Id { return sidecarId }, repos: func() ([]Id, bool) { return []Id{repoId}, true },
		admits: func() bool { return true }, mayMerge: func() bool { return desktop }, desktop: func() bool { return desktop }, indexer: no,
		indexerServes: func(Id) bool { return false }, search: DefaultSidecarSettings().Search, settings: settings, clock: client.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	client.setGitPublished(host.published)
	t.Cleanup(func() { client.setGitPublished(nil) })
	return &RepoIndexForTest{host: host, client: client, repoId: repoId}
}

// The repo as the host's device reads it.
func (self *RepoIndexForTest) Repo() *EvsRepo {
	return self.client.Repo(self.repoId)
}

// Forgets the pushes from now on, as a device whose process ended before it journaled them.
func (self *RepoIndexForTest) Deafen() {
	self.client.setGitPublished(nil)
}

// Hears them again.
func (self *RepoIndexForTest) Listen() {
	self.client.setGitPublished(self.host.published)
}

// One companion push of what the journal holds.
func (self *RepoIndexForTest) Companion(ctx context.Context) error {
	return self.host.pushCompanion(ctx, self.repoId)
}

// The same, once every push that no unit holds is past the time its process has to journal it.
func (self *RepoIndexForTest) CompanionPastTheWait(ctx context.Context) error {
	held := self.host.args.search
	past := *held
	past.CompanionJournalWait = -time.Hour
	self.host.args.search = &past
	defer func() { self.host.args.search = held }()
	return self.Companion(ctx)
}

// Whether a companion push left err because a push may still be at its journal.
func RepoIndexWaitsForTest(err error) bool {
	return errors.Is(err, errIndexCompanionJournaling)
}

// The units the journal holds.
func (self *RepoIndexForTest) UnitCount(t *testing.T) int {
	t.Helper()
	self.host.stateLock.Lock()
	defer self.host.stateLock.Unlock()
	repo, err := self.host.repoWithLock(self.repoId)
	if err != nil {
		t.Fatal(err)
	}
	units, err := repo.journal.units()
	if err != nil {
		t.Fatal(err)
	}
	return len(units)
}

// One pass of the schedule.
func (self *RepoIndexForTest) Upkeep(ctx context.Context) error {
	return self.host.upkeep(ctx, self.repoId)
}

// The horizon the index gives the ref, its names' own version for a file-mode one, and which of paths it holds text of.
func (self *RepoIndexForTest) Indexed(t *testing.T, refName []byte, git bool, paths ...string) (uint64, []string) {
	t.Helper()
	build, err := self.host.open(t.Context(), self.repoId, git)
	if err != nil {
		t.Fatal(err)
	}
	defer build.close()
	merger, err := build.merger(nil)
	if err != nil {
		t.Fatal(err)
	}
	view, err := merger.loadView(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	refId, err := build.repo.RefIdOf(t.Context(), refName)
	if err != nil {
		t.Fatal(err)
	}
	held, err := indexLoadHeldKeys(t.Context(), view, view.writeRoot())
	if err != nil {
		t.Fatal(err)
	}
	live := []string{}
	for _, path := range paths {
		key, err := indexDocKey(build.refKey, refId, []byte(path), 0)
		if err != nil {
			t.Fatal(err)
		}
		if held.live(key, math.MaxUint64) {
			live = append(live, path)
		}
	}
	horizon, _ := indexCoverageRows(view.writeRoot(), refId)
	if !git {
		horizon = view.namesThrough()
	}
	return horizon, live
}

// What a builder reads at each of paths, in their order, said ahead or not: its version, its push's, its marks and its
// bytes.
func (self *RepoIndexForTest) States(t *testing.T, refName []byte, ahead bool, paths ...string) []string {
	t.Helper()
	refId, err := self.Repo().RefIdOf(t.Context(), refName)
	if err != nil {
		t.Fatal(err)
	}
	content := newIndexEvsContent(self.Repo(), refId, nil)
	defer content.close()
	head, err := content.Head(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if ahead {
		indexReadAhead(content, paths)
	}
	states := []string{}
	for _, path := range paths {
		state, err := content.State(t.Context(), path, head.version)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		text := "none"
		if state.content != nil {
			held, err := io.ReadAll(io.NewSectionReader(state.content, 0, int64(state.byteCount)))
			if err != nil {
				t.Fatalf("%s: %v", path, err)
			}
			text = fmt.Sprintf("%d bytes, %x", len(held), sha256.Sum256(held))
		}
		states = append(states, fmt.Sprintf("%s: version %d of push %d, removed %t, unopenable %t, tainted %t, outside %t: %s", path,
			state.version, state.commitVersion, state.removed, state.unopenable, state.tainted, state.outside, text))
	}
	return states
}

// Installs the index writer of file-mode pushes on client, as BindSearchWrites does.
func (self *RepoIndexForTest) InstallWriter(t *testing.T) {
	t.Helper()
	writer, err := newIndexWriter(&indexWriterArgs{
		client: self.client, settings: DefaultIndexFormatSettings(), clock: self.client.clock,
		store: func(repo *EvsRepo, name []byte) indexRefStore { return newIndexEvsStore(repo, name, false) },
		isAdmin: func(repo Id) func(*indexFileVersion) bool {
			judge, _ := self.client.Repo(repo).indexAdmins()
			return judge
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	writer.Install()
}

// Keeps each push's documents from now on, as this device's own searches read them (searchLocalWrites), and answers
// what they hold of a git ref past version.
func (self *RepoIndexForTest) KeepLocal() func(t *testing.T, refName []byte, version uint64, paths ...string) []string {
	local := newSearchLocalWrites()
	self.host.args.committed = local.commit
	return self.localHeld(local)
}

// The same for the host that a Sidecar binds to the client itself, until the test ends: what its own searches read.
func (self *RepoIndexForTest) KeepLocalOfASidecar(t *testing.T) func(t *testing.T, refName []byte, version uint64, paths ...string) []string {
	t.Helper()
	running := newSearchTestSidecar(t, nil).sidecar
	running.searchOf().writes.Store(true)
	remove, err := running.bindRepoIndex(t.Context(), self.client)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(remove)
	return self.localHeld(running.searchOf().local)
}

// See KeepLocal.
func (self *RepoIndexForTest) localHeld(local *searchLocalWrites) func(t *testing.T, refName []byte, version uint64, paths ...string) []string {
	return func(t *testing.T, refName []byte, version uint64, paths ...string) []string {
		t.Helper()
		build, err := self.host.open(t.Context(), self.repoId, true)
		if err != nil {
			t.Fatal(err)
		}
		defer build.close()
		refId, err := build.repo.RefIdOf(t.Context(), refName)
		if err != nil {
			t.Fatal(err)
		}
		layer := local.layer(self.repoId, refId, version)
		if layer == nil {
			return nil
		}
		held := []string{}
		for _, path := range paths {
			key, err := indexDocKey(build.refKey, refId, []byte(path), 0)
			if err != nil {
				t.Fatal(err)
			}
			if entry := layer.entries[key]; entry != nil && entry.kind == indexEntryFull {
				if entry.row.locator != path || len(entry.keys) == 0 {
					t.Fatalf("%s is held with %d keys as %q", path, len(entry.keys), entry.row.locator)
				}
				held = append(held, path)
			} else if entry != nil && entry.kind == indexEntryTombstone {
				held = append(held, "-"+path)
			}
		}
		return held
	}
}
