// Versionless content that is replaced after a path epoch, end to end on T2 (§11.6's map and tail rows, §11.7's off and
// removal rows, §11.13's contents and purge rows): each path has another token path in the new epoch, by which the version
// that replaces its content names it. Once the purge took that content, a mirror, its check, a re-seed from it and a store's
// move find that nothing of it is needed. sidecar.EvsClient devices against an evsservice.EvsEngine and its purge over
// FakeHost's stores, on the path-epoch world (evs_epoch_world_test.go).

package sidecartest

import (
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"path"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A repo in path epoch 2 whose files were written before it, some of them replaced since and their content purged.
type epochReplacedWorld struct {
	*epochWorld
	admin *epochDevice
	// what stands
	contents map[string][]byte
	// the version that began epoch 2
	epochVersion uint64
	// a mirror that synced in epoch 1, and what the purge took of what it held
	early  *sidecar.EvsMirror
	purged []sidecar.EvsMirrorKey
}

// copiedFirst says whether evs has copied the paths into epoch 2 before the files are replaced, or does so after.
func newEpochReplacedWorld(t *testing.T, kind protocol.RepoKind, copiedFirst bool) *epochReplacedWorld {
	t.Helper()
	world := newEpochWorldOf(t, kind)
	mirrorWorldAdmin(world, "w")
	w, v := world.device("w", nil), world.device("v", nil)
	self := &epochReplacedWorld{epochWorld: world, admin: w, contents: map[string][]byte{}}
	write := func(device *epochDevice, name string, label string, setting string) {
		t.Helper()
		self.contents[name] = versionlessContent(label+" "+name, 40*1024)
		if _, err := device.writeSetting(name, self.contents[name], setting); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	remove := func(name string, below string) {
		t.Helper()
		delete(self.contents, below)
		if _, err := w.repo.Write(world.ctx, &sidecar.EvsWriteArgs{Path: name, Remove: true}); err != nil {
			t.Fatalf("the removal of %s: %v", name, err)
		}
	}
	for _, name := range []string{"docs/over", "docs/over", "docs/removed", "docs/stands", "docs/on", "old/deep/below"} {
		write(w, name, "first", sidecar.EvsVersioningOff)
	}
	self.early = newWorldMirror(t, world, w)
	if synced, err := self.early.Sync(world.ctx); err != nil || synced.MissingCount != 0 {
		t.Fatalf("the mirror of epoch 1: %+v, %v", synced, err)
	}

	// d leaves, and a creation lands after the mapper read the paths, so the push's own tail gives it its new token path
	world.advance([]string{"w", "v", "m", "r"}, 2, nil)
	write(w, "docs/new", "first", "")
	refId := world.mainRefId(w)
	landed := false
	world.setIntercept(func(device *epochDevice, request *http.Request) error {
		if device == w && !landed && epochIsPush(request) {
			landed = true
			write(v, "late/file", "first", sidecar.EvsVersioningOff)
		}
		return nil
	})
	if err := w.repo.TickMapper(world.ctx, refId); err != nil {
		t.Fatalf("the mapper: %v", err)
	}
	world.setIntercept(nil)
	if current := world.head(refId).GetPathEpoch().GetCurrent(); current != 2 || !landed {
		t.Fatalf("path epoch %d, the creation landed: %t", current, landed)
	}
	self.epochVersion = world.head(refId).GetVersion()
	copyPaths := func() {
		t.Helper()
		if copied := world.copyInto(refId, 2); !copied.SourcesDropped {
			t.Fatalf("the copy: %+v", copied)
		}
	}
	if copiedFirst {
		copyPaths()
	}

	before := mirrorKeys(t, self.early, sidecar.EvsMirrorSegments)
	purger := world.startPurger()
	write(w, "docs/over", "second", "")
	write(w, "late/file", "second", "")
	remove("docs/removed", "docs/removed")
	remove("old", "old/deep/below")
	// the same content with versioning on stays with the version that wrote it
	if _, err := w.writeSetting("docs/on", self.contents["docs/on"], sidecar.EvsVersioningOn); err != nil {
		t.Fatal(err)
	}
	if !copiedFirst {
		copyPaths()
	}
	world.purgeDue(purger)
	stored := map[string]bool{}
	for _, key := range world.segmentKeys() {
		stored[path.Base(key)] = true
	}
	for _, key := range before {
		if !stored[hex.EncodeToString(key.ObjectId)] {
			self.purged = append(self.purged, key)
		}
	}
	if len(self.purged) < 3 {
		t.Fatalf("the purge took %d of %d segments of epoch 1", len(self.purged), len(before))
	}
	return self
}

// Every file that stands reads on a fresh device.
func (self *epochReplacedWorld) requireStanding(when string) {
	self.t.Helper()
	for name, content := range self.contents {
		self.requireReads(when, name, content)
	}
}

// A mirror that a device makes after the purge has the whole history, its check finds nothing absent, and a new store takes
// the repo back from it.
func TestEvsMirrorPassesWhatALaterPathEpochReplacedEndToEnd(t *testing.T) {
	for _, kind := range []protocol.RepoKind{protocol.RepoKind_REPO_KIND_GENERAL, protocol.RepoKind_REPO_KIND_RECORD} {
		world := newEpochReplacedWorld(t, kind, true)
		device := world.device("w", nil)
		mirror := newWorldMirror(t, world.epochWorld, device)
		synced, err := mirror.Sync(world.ctx)
		if err != nil {
			t.Fatal(err)
		}
		refId := world.mainRefId(device)
		ref, held, err := mirror.Store().Ref(refId)
		if err != nil {
			t.Fatal(err)
		}
		if synced.MissingCount != 0 || !held || ref.Version != world.head(refId).GetVersion() {
			t.Errorf("%s: a mirror after the purge: %+v at %+v of %d", kind, synced, ref, world.head(refId).GetVersion())
			continue
		}
		if check, err := mirror.Check(world.ctx); err != nil || len(check.Failures) != 0 {
			t.Errorf("%s: its check: %+v, %v", kind, check, err)
		}
		lost := world.cluster
		world.loseSite()
		world.openReseed(world.host)
		// a re-seed sends no path map, and goes no further than the epoch where the store has none
		world.returnObjects(lost, "pmap/")
		args := &sidecar.EvsReseedArgs{IncidentId: []byte("incident epoch")}
		result, err := world.reseed(device, args)
		if err != nil || reseedRefOf(t, result, refId).Version < world.epochVersion || result.CollectedCount < len(world.purged) {
			t.Errorf("%s: the re-seed through version %d: %+v, %v", kind, world.epochVersion, result, err)
			continue
		}
		// what was written once the lost store had copied the paths needs them copied here too
		world.copyInto(refId, 2)
		if result, err = world.reseed(device, args); err != nil || !result.Whole() {
			t.Errorf("%s: the re-seed after the copy: %+v, %v", kind, result, err)
			continue
		}
		world.requireStanding("from the new store")
	}
}

// A mirror that lost a file's content in epoch 1 asks for it at its next sync, when the file was replaced in epoch 2 and the
// purge had taken that content: nothing is missing.
func TestEvsMirrorPassesALostSegmentThatALaterPathEpochReplacedEndToEnd(t *testing.T) {
	world := newEpochReplacedWorld(t, protocol.RepoKind_REPO_KIND_GENERAL, true)
	for _, key := range world.purged {
		if err := world.early.Store().Remove(key); err != nil {
			t.Fatal(err)
		}
	}
	// the mirror is still at its head of epoch 1, so its check finds that content absent and named
	if check, err := world.early.Check(world.ctx); err != nil || len(check.Failures) == 0 {
		t.Fatalf("the check in epoch 1: %+v, %v", check, err)
	}
	if synced, err := world.early.Sync(world.ctx); err != nil || synced.MissingCount != 0 {
		t.Errorf("the next sync: %+v, %v", synced, err)
	}
}

// A device's store whose files below a directory rotted on the disk: they are there and don't read.
type epochRottedStore struct {
	sidecar.SidecarStore
	directory string
	isRotted  *bool
}

func (self *epochRottedStore) Open(name string) (io.ReadCloser, error) {
	reader, err := self.SidecarStore.Open(name)
	if err != nil || !*self.isRotted || !strings.HasPrefix(name, self.directory) {
		return reader, err
	}
	return &epochRottedFile{ReadCloser: reader}, nil
}

func (self *epochRottedStore) Directory(name string, class string) (sidecar.SidecarStore, error) {
	store, err := self.SidecarStore.Directory(name, class)
	if err != nil {
		return nil, err
	}
	return &epochRottedStore{SidecarStore: store, directory: self.directory, isRotted: self.isRotted}, nil
}

// One file of an epochRottedStore, whose seal fails.
type epochRottedFile struct {
	io.ReadCloser
}

func (self *epochRottedFile) Read(p []byte) (int, error) {
	return 0, fmt.Errorf("%w: a rotted file", sidecar.ErrSidecarStoreFailed)
}

// A part of an epoch's path map that rotted on the mirror's disk says nothing of where the paths went, as one that the mirror
// lacks: the check ends and names it, and a sync brings back what else the mirror lost.
func TestEvsMirrorGoesOnPastARottedPathMapPartEndToEnd(t *testing.T) {
	world := newEpochReplacedWorld(t, protocol.RepoKind_REPO_KIND_GENERAL, true)
	isRotted, maps := false, string(sidecar.EvsMirrorMapParts)+"/"
	device := world.deviceOn("w", &epochRottedStore{SidecarStore: NewFakeStore().Root(), directory: maps, isRotted: &isRotted}, nil)
	mirror := newWorldMirror(t, world.epochWorld, device)
	if synced, err := mirror.Sync(world.ctx); err != nil || synced.MissingCount != 0 {
		t.Fatalf("the mirror: %+v, %v", synced, err)
	}
	stood := mirrorKeys(t, mirror, sidecar.EvsMirrorSegments)
	for _, key := range stood {
		if err := mirror.Store().Remove(key); err != nil {
			t.Fatal(err)
		}
	}

	isRotted = true
	check, err := mirror.Check(world.ctx)
	if err != nil {
		t.Fatalf("the check: %v", err)
	}
	named := map[string]bool{}
	for _, failure := range check.Failures {
		family, _, _ := strings.Cut(failure, "/")
		named[family+"/"] = true
	}
	if !named[maps] || !named[string(sidecar.EvsMirrorSegments)+"/"] {
		t.Errorf("the check names %q", check.Failures)
	}
	if coverage, err := mirror.Coverage(world.ctx); err != nil || coverage.Full {
		t.Errorf("the coverage: %+v, %v", coverage, err)
	}
	if _, err := mirror.Sync(world.ctx); err != nil {
		t.Errorf("the next sync: %v", err)
	}
	if held := mirrorKeys(t, mirror, sidecar.EvsMirrorSegments); len(stood) == 0 || len(held) != len(stood) {
		t.Errorf("the sync brought back %d of %d segments", len(held), len(stood))
	}
}

// A store's move copies the repo after the purge, and ends. The files were replaced before the source had copied the paths into
// epoch 2, so those versions name their paths in epoch 1 too, by which the destination finds them.
func TestStorageMigratePassesWhatALaterPathEpochReplacedEndToEnd(t *testing.T) {
	for _, kind := range []protocol.RepoKind{protocol.RepoKind_REPO_KIND_GENERAL, protocol.RepoKind_REPO_KIND_RECORD} {
		store := newEpochReplacedWorld(t, kind, false)
		world := newMigrateWorldOf(t, store.epochWorld, store.admin)
		world.openReseed(world.destination.host)
		engine := world.engine(nil)
		world.propose(engine)
		migration, err := engine.Start(world.ctx, world.migrationId, world.holderId, sidecar.SidecarActConfirmed)
		if err != nil {
			t.Fatalf("%s: the move: %v", kind, err)
		}
		world.checkMoved(migration, store.contents)
	}
}
