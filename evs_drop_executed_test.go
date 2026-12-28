//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// An executed DROP on a device with no full mirror (evs_drop_executed.go; §11.7's states row, §11.11's cache row and Drops;
// D-CORE-19, FI-27): the device reads from another device's store through its disk cache, as Community's do, and is
// bound to its host as an app's member replica and ur daemon bind theirs. Every wait is for a pass's own end.

package sidecar

import (
	"context"
	"encoding/hex"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A device that reads a dropped path's repo from its holder, caching what it read.
type evsTestFollowDevice struct {
	*evsTestDropDevice
	holder *storageCurrentRemoteTestHolder
}

// The first version of notes/kept.md in newEvsTestDropDevice's world: its creation is the ref's second push, and a file
// created there starts one past the push before it (§11.7's versions row), so it never had a version 1.
const evsTestFollowKeptVersion = 2

// The dropped world of newEvsTestDropDevice read by a device that caches: evs says nothing of the drop yet, and every
// version of both paths is read, so each is cached.
func newEvsTestFollowDevice(t *testing.T, now bool) *evsTestFollowDevice {
	t.Helper()
	device := &evsTestFollowDevice{evsTestDropDevice: newEvsTestDropDevice(t, now, nil)}
	device.report()
	device.holder = newStorageCurrentRemoteTestHolder(t, device.server)
	stores := newStorageCurrentRemoteTestDevice(t, device.holder, nil)
	storageCurrentRemoteTestUse(t, device.reader, stores)
	t.Cleanup(func() { runtime.KeepAlive(stores) })
	for version := uint64(1); version <= 5; version += 1 {
		device.read(t, "notes/plan.md", version)
	}
	device.read(t, "notes/kept.md", evsTestFollowKeptVersion)
	device.read(t, "notes/kept.md", 0)
	device.read(t, "notes/plan.md", 0)
	device.ended(t)
	device.caches(t, "before the drop", 4, 3)
	device.asked()
	return device
}

// Reads a version of a path, 0 the newest.
func (self *evsTestFollowDevice) read(t *testing.T, path string, version uint64) {
	t.Helper()
	args := &EvsReadArgs{Path: path, Version: version, NoWait: true}
	if _, _, err := evsReadOfflineTestRead(t.Context(), self.reader, self.writer.world.repoId, args); err != nil {
		t.Fatalf("%s at %d: %v", path, version, err)
	}
}

// The device's follower.
func (self *evsTestFollowDevice) follower() *evsExecutedDropFollower {
	return self.reader.client.dropFollower().(*evsExecutedDropFollower)
}

// Waits for the pass running, if one is.
func (self *evsTestFollowDevice) ended(t *testing.T) {
	t.Helper()
	follower := self.follower()
	follower.stateLock.Lock()
	running := follower.running
	follower.stateLock.Unlock()
	if running != nil {
		testSocketAwait(t, running, "the pass's end")
	}
}

// Another day of use: a read of an unrelated file, and the pass it began.
func (self *evsTestFollowDevice) nextRead(t *testing.T, after time.Duration) {
	t.Helper()
	self.host.clock.advance(after)
	self.read(t, "notes/kept.md", 0)
	self.ended(t)
}

// The routes the holder served since the last call that only the follower asks: evs's drop table, and a ref's log.
func (self *evsTestFollowDevice) asked() (tables int, logs int) {
	self.holder.stateLock.Lock()
	defer self.holder.stateLock.Unlock()
	for _, route := range self.holder.routes {
		if strings.HasSuffix(route, "/drops") {
			tables += 1
		}
		if strings.Contains(route, "/log") {
			logs += 1
		}
	}
	self.holder.routes = nil
	return tables, logs
}

// Holds the cache to how many of the listed versions and how many others it holds, each version with every file its
// chain used, and to no file of a listed segment beyond them.
func (self *evsTestFollowDevice) caches(t *testing.T, what string, listedCount int, otherCount int) {
	t.Helper()
	cache := self.reader.client.mirrorCache()
	repoId := self.writer.world.repoId
	listed, other := 0, 0
	if err := cache.eachVersion(t.Context(), repoId, func(cached *evsCachedVersion, name string, page int) error {
		if cached.path == "notes/plan.md" && cached.version <= 4 {
			listed += 1
		} else {
			other += 1
		}
		if len(cached.objects) == 0 {
			t.Errorf("%s: version %d of %s names no file", what, cached.version, cached.path)
		}
		for _, object := range cached.objects {
			cache.lock.Lock()
			held, err := cache.heldWithLock(repoId, object)
			cache.lock.Unlock()
			if err != nil || !held {
				t.Errorf("%s: version %d of %s lost a file: %v", what, cached.version, cached.path, err)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if listed != listedCount || other != otherCount {
		t.Errorf("%s: %d listed versions and %d others cached, want %d and %d", what, listed, other, listedCount, otherCount)
	}
	if listedCount == 0 {
		if names := self.filesOf(t, self.listedOnly); 0 < len(names) {
			t.Errorf("%s: files of the dropped content: %v", what, names)
		}
	}
	if len(self.filesOf(t, self.live)) == 0 {
		t.Errorf("%s: no file of a live version", what)
	}
}

// The files on disk that hold any of the segments.
func (self *evsTestFollowDevice) filesOf(t *testing.T, segmentIds [][]byte) []string {
	t.Helper()
	store, err := self.reader.client.mirrorCache().repoStore(self.writer.world.repoId)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := store.List("")
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, entry := range entries {
		for _, segmentId := range segmentIds {
			if strings.Contains(entry.Name, hex.EncodeToString(segmentId)) {
				names = append(names, entry.Name)
			}
		}
	}
	return names
}

// A drop its owner made reaches a device that only reads: at its next read a day later the versions it cached go, with
// what of them no other version names, and an offline read of one then answers dropped. It asks evs once, and once a
// day after, whatever it reads and whether it restarted. Nothing else it holds goes.
func TestFollowedDropLeavesTheDiskCache(t *testing.T) {
	device := newEvsTestFollowDevice(t, true)
	device.report(device.status)
	device.nextRead(t, time.Hour)
	if tables, _ := device.asked(); tables != 0 {
		t.Errorf("%d drop tables asked for an hour after the last", tables)
	}
	device.caches(t, "the same day", 4, 3)
	device.nextRead(t, 24*time.Hour)
	if tables, logs := device.asked(); tables != 1 || logs != 1 {
		t.Errorf("%d drop tables and %d logs asked for", tables, logs)
	}
	device.caches(t, "after the drop", 0, 3)
	device.nextRead(t, time.Hour)
	device.nextRead(t, 24*time.Hour)
	if tables, logs := device.asked(); tables != 1 || logs != 0 {
		t.Errorf("a drop already followed: %d drop tables and %d logs", tables, logs)
	}
	device.follower().stop()
	device.host.sidecar.followDrops(device.reader.client)
	device.nextRead(t, 24*time.Hour)
	if tables, logs := device.asked(); tables != 1 || logs != 0 {
		t.Errorf("after a restart: %d drop tables and %d logs", tables, logs)
	}
	device.holder.goAway()
	args := &EvsReadArgs{Path: "notes/plan.md", Version: 3, NoWait: true}
	content, _, err := evsReadOfflineTestRead(t.Context(), device.reader, device.writer.world.repoId, args)
	if err == nil || 0 < len(content) {
		t.Errorf("a dropped version read away from the holder: %d bytes, %v", len(content), err)
	}
	args.Version = 0
	if content, info, err := evsReadOfflineTestRead(t.Context(), device.reader, device.writer.world.repoId, args); err != nil || info.Offline == nil || len(content) == 0 {
		t.Errorf("the kept head away from the holder: %d bytes, %v", len(content), err)
	}
}

// Nothing begins a pass but the device's own reads: days pass on a device that reads nothing with nothing asked, and a
// paused app asks nothing until it runs again.
func TestFollowingDropsWaitsForWork(t *testing.T) {
	device := newEvsTestFollowDevice(t, true)
	device.report(device.status)
	device.host.clock.advance(20 * 24 * time.Hour)
	device.ended(t)
	if tables, logs := device.asked(); tables != 0 || logs != 0 {
		t.Errorf("a device that read nothing asked for %d drop tables and %d logs", tables, logs)
	}
	boundary := &evsTestFollowBoundary{}
	sidecar := device.host.sidecar
	sidecar.stateLock.Lock()
	sidecar.workBoundary = boundary
	sidecar.stateLock.Unlock()
	device.read(t, "notes/kept.md", 0)
	if tables, _ := device.asked(); tables != 0 {
		t.Errorf("a paused app asked for %d drop tables", tables)
	}
	device.caches(t, "paused", 4, 3)
	boundary.allow()
	sidecar.runningGenerationNumber.Set(1)
	device.ended(t)
	device.caches(t, "running again", 0, 3)
	if boundary.count() != 1 {
		t.Errorf("%d items admitted for one repo", boundary.count())
	}
}

// An app's boundary, closed until allowed.
type evsTestFollowBoundary struct {
	stateLock sync.Mutex
	allowed   bool
	itemCount int
}

func (self *evsTestFollowBoundary) allow() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.allowed = true
}

func (self *evsTestFollowBoundary) count() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.itemCount
}

func (self *evsTestFollowBoundary) allowsItem() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.allowed
}

func (self *evsTestFollowBoundary) beginItem() (func(), bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.allowed {
		return nil, false
	}
	self.itemCount += 1
	return func() {}, true
}

func (self *evsTestFollowBoundary) close() {}

// A pending drop is looked at again at its window's end, a device's slow clock waits its window out, and one cancelled
// or refused meanwhile takes nothing.
func TestFollowedDropWaitsForItsWindow(t *testing.T) {
	device := newEvsTestFollowDevice(t, false)
	pending := proto.Clone(device.status).(*protocol.EvsDropStatus)
	pending.State = protocol.EvsDropState_EVS_DROP_PENDING
	device.report(pending)
	device.nextRead(t, 24*time.Hour)
	device.caches(t, "pending", 4, 3)
	notBefore := evsTime(device.status.GetNotBeforeMs())
	device.report(device.status)
	device.nextRead(t, 24*time.Hour)
	device.caches(t, "done by evs's clock, its window not passed by this device's", 4, 3)
	void := &protocol.EvsDropStatus{DropId: device.status.GetDropId()}
	for _, state := range []protocol.EvsDropState{protocol.EvsDropState_EVS_DROP_CANCELLED, protocol.EvsDropState_EVS_DROP_REFUSED} {
		void.State = state
		device.report(void)
		device.nextRead(t, notBefore.Sub(device.host.clock.Now())+24*time.Hour)
		device.caches(t, state.String(), 4, 3)
		notBefore = device.host.clock.Now()
	}
	for _, state := range []protocol.EvsDropState{protocol.EvsDropState_EVS_DROP_EXECUTING, protocol.EvsDropState_EVS_DROP_OBSERVED} {
		undone := proto.Clone(device.status).(*protocol.EvsDropStatus)
		undone.State, undone.Phase = state, protocol.EvsDropPhase_EVS_DROP_DELETE
		device.report(undone)
		device.nextRead(t, 24*time.Hour)
		device.caches(t, state.String(), 4, 3)
	}
	device.report(device.status)
	device.nextRead(t, 24*time.Hour)
	device.caches(t, "done", 0, 3)
}

// The follower looks again at the end of a pending drop's window, not a day after it.
func TestFollowedDropIsAskedForAtItsWindowsEnd(t *testing.T) {
	device := newEvsTestFollowDevice(t, false)
	pending := proto.Clone(device.status).(*protocol.EvsDropStatus)
	pending.State = protocol.EvsDropState_EVS_DROP_PENDING
	device.report(pending)
	notBefore := evsTime(device.status.GetNotBeforeMs())
	device.nextRead(t, notBefore.Sub(device.host.clock.Now())-2*time.Hour)
	device.asked()
	device.report(device.status)
	device.nextRead(t, time.Hour)
	if tables, _ := device.asked(); tables != 0 {
		t.Errorf("%d drop tables asked for inside the window", tables)
	}
	device.nextRead(t, time.Hour)
	device.caches(t, "at the window's end", 0, 3)
}

// A clock months fast takes nothing of a drop evs still counts as pending, and one set back asks again at the next read
// rather than when the fast one said, waiting the window out by its own time.
func TestFollowedDropOnAWrongClock(t *testing.T) {
	device := newEvsTestFollowDevice(t, false)
	pending := proto.Clone(device.status).(*protocol.EvsDropStatus)
	pending.State = protocol.EvsDropState_EVS_DROP_PENDING
	device.report(pending)
	device.nextRead(t, 60*24*time.Hour)
	device.caches(t, "on a clock two months fast", 4, 3)
	device.report(device.status)
	device.asked()
	device.nextRead(t, -58*24*time.Hour)
	if tables, _ := device.asked(); tables != 1 {
		t.Errorf("%d drop tables asked for once the clock was set back", tables)
	}
	device.caches(t, "the clock set back, in the window", 4, 3)
	device.nextRead(t, 6*24*time.Hour)
	device.caches(t, "after the window", 0, 3)
}

// In a repo the person has left this device cannot say who might drop, so nothing goes until the repo is theirs again.
func TestFollowedDropInARepoThePersonLeftTakesNothing(t *testing.T) {
	device := newEvsTestFollowDevice(t, true)
	device.report(device.status)
	config := device.writer.world.config
	config.stateLock.Lock()
	repo := config.repo
	config.repo = nil
	config.stateLock.Unlock()
	device.host.clock.advance(24 * time.Hour)
	// as a read of another repo tells it
	device.follower().read()
	device.ended(t)
	device.caches(t, "a repo left", 4, 3)
	if states := device.states(); len(states) != 0 {
		t.Errorf("history_drop raised %v", states)
	}
	config.stateLock.Lock()
	config.repo = repo
	config.stateLock.Unlock()
	device.nextRead(t, 24*time.Hour)
	device.caches(t, "the repo joined again", 0, 3)
}

// A drop whose signer may not drop is raised invalid and takes nothing; one whose signer this device cannot judge takes
// nothing until it can.
func TestFollowedDropTakesNothingUnproved(t *testing.T) {
	device := newEvsTestFollowDevice(t, true)
	device.report(device.status)
	config := device.writer.world.config
	set := func(admins []*protocol.AclRepoAdminRow, atErr error) {
		config.stateLock.Lock()
		defer config.stateLock.Unlock()
		config.repo.Admins, config.atErr = admins, atErr
	}
	config.stateLock.Lock()
	admins := config.repo.GetAdmins()
	config.stateLock.Unlock()
	set(nil, ErrGkmAuthNotRetained)
	device.nextRead(t, 24*time.Hour)
	device.caches(t, "a signer this device cannot judge", 4, 3)
	if states := device.states(); len(states) != 0 {
		t.Errorf("history_drop raised %v", states)
	}
	set(admins, ErrGkmAuthNotRetained)
	device.nextRead(t, 24*time.Hour)
	device.caches(t, "a signer who may drop now", 0, 3)

	device = newEvsTestFollowDevice(t, true)
	config = device.writer.world.config
	set(nil, nil)
	device.report(device.status)
	device.nextRead(t, 24*time.Hour)
	device.caches(t, "a non-admin's drop", 4, 3)
	if states := device.states(); len(states) != 1 || states[0] != SidecarDropInvalid {
		t.Errorf("history_drop raised %v", states)
	}
}

// A file a queued write pins stays, and one another cached version names; a sweep that stopped part way, its first
// file gone and its versions not, is finished by the next.
func TestFollowedDropLeavesSharedAndQueuedFiles(t *testing.T) {
	device := newEvsTestFollowDevice(t, true)
	cache := device.reader.client.mirrorCache()
	repoId, refId := device.writer.world.repoId, device.writer.world.refId
	objectOf := func(version uint64) string {
		cache.lock.Lock()
		defer cache.lock.Unlock()
		cached, _, err := cache.versionWithLock(repoId, refId, "notes/plan.md", version)
		if err != nil || cached == nil {
			t.Fatalf("version %d: %v", version, err)
		}
		for _, object := range cached.objects {
			if slices.ContainsFunc(device.listedOnly, func(id []byte) bool { return strings.Contains(object, hex.EncodeToString(id)) }) {
				return object
			}
		}
		t.Fatalf("version %d names no segment of its own", version)
		return ""
	}
	queued, shared, gone := objectOf(1), objectOf(2), objectOf(3)
	func() {
		cache.lock.Lock()
		defer cache.lock.Unlock()
		if err := cache.pinWithLock(repoId, []string{queued}, EvsCachePinQueued); err != nil {
			t.Fatal(err)
		}
		other, _, err := cache.versionWithLock(repoId, refId, "notes/kept.md", evsTestFollowKeptVersion)
		if err != nil || other == nil {
			t.Fatalf("another path's version: %v", err)
		}
		other.objects = append(slices.Clone(other.objects), shared)
		if _, _, err := cache.putVersionWithLock(repoId, other, 0, device.host.clock.Now()); err != nil {
			t.Fatal(err)
		}
		if err := cache.removeWithLock(repoId, gone, cache.objectPage(repoId, gone)); err != nil {
			t.Fatal(err)
		}
	}()
	device.report(device.status)
	device.nextRead(t, 24*time.Hour)
	names := device.filesOf(t, device.listedOnly)
	for _, name := range names {
		if name != queued && name != shared {
			t.Errorf("a file of the dropped content stayed: %s", name)
		}
	}
	if !slices.Contains(names, queued) || !slices.Contains(names, shared) {
		t.Errorf("the queued write's file or the other version's went: %v", names)
	}
}

// Another repo's cache is not the drop's, whatever its files hold.
func TestFollowedDropLeavesAnotherRepo(t *testing.T) {
	device := newEvsTestFollowDevice(t, true)
	other := evsTestId("another repo of the network")
	segmentId, content := evsMirrorCacheTestSegment("another repo's", 4096)
	evsMirrorCacheTestPut(t, device.reader, other, segmentId, content, 0)
	device.report(device.status)
	device.nextRead(t, 24*time.Hour)
	device.caches(t, "after the drop", 0, 3)
	if held, _ := evsMirrorCacheTestHeld(t, device.reader, other, segmentId); !held {
		t.Error("another repo's file went")
	}
}

// A pass follows at most its count of drops, the rest an hour of use later, and one it could not follow does not stand
// before the others again.
func TestFollowingDropsIsBounded(t *testing.T) {
	device := newEvsTestFollowDevice(t, true)
	device.reader.client.settings.DropFollowCount = 1
	absent := proto.Clone(device.status).(*protocol.EvsDropStatus)
	absent.DropId = evsTestId("a drop evs's log does not hold").Bytes()
	device.report(absent, device.status)
	device.nextRead(t, 24*time.Hour)
	device.caches(t, "the first pass", 4, 3)
	device.nextRead(t, time.Hour)
	device.caches(t, "an hour later", 0, 3)
}

// The index files this device caches that a DROP's own push replaced are the ones named to the search cache: at or
// below the version its rewrite was made on, and no other file.
func TestFollowedDropNamesTheIndexFilesItReplaced(t *testing.T) {
	device := newEvsTestDropDevice(t, true, nil)
	repoId, refId := device.writer.world.repoId, device.writer.world.refId
	cache, err := device.host.sidecar.SearchCache()
	if err != nil {
		t.Fatal(err)
	}
	keys := []SearchCacheKey{}
	for i, version := range []uint64{3, 5, 3} {
		key := SearchCacheKey{RepoId: repoId, RefId: refId, Path: fmt.Sprintf(".ur-index/i1/b/20080/w/aa/%d", i), Version: version}
		record := newTestSearchRecord(t, key, SearchCachePartition{StartDay: 20080}, testSearchPlaintext("a head", 1200))
		if err := cache.PutRecord(t.Context(), record.record); err != nil {
			t.Fatal(err)
		}
		keys = append(keys, key)
	}
	repo := device.reader.client.Repo(repoId)
	change := func(path string, base uint64) *EvsCheckedChange {
		return &EvsCheckedChange{Change: &protocol.EvsChange{BaseEntryVersion: base}, TokenPath: device.writer.world.tokens(path)}
	}
	content := &evsPushContent{Payload: &EvsCheckedPayload{
		Changes: []*EvsCheckedChange{change(keys[0].Path, 3), change(keys[1].Path, 4), change("notes/plan.md", 9)},
	}}
	replaced, err := device.reader.client.dropFollower().(*evsExecutedDropFollower).replacedIndex(t.Context(), repo, refId,
		&EvsStatement{Push: &protocol.EvsPush{}}, content)
	if err != nil {
		t.Fatal(err)
	}
	if len(replaced) != 1 || replaced[0] != keys[0] {
		t.Errorf("replaced index files %+v", replaced)
	}
}

// Closing the client waits for the pass that runs, which writes what it followed as it ends.
func TestClosingWaitsForTheFollowingPass(t *testing.T) {
	follower := &evsExecutedDropFollower{running: make(chan struct{})}
	follower.ctx, follower.cancel = context.WithCancel(t.Context())
	running := follower.running
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		follower.stop()
	}()
	<-follower.ctx.Done()
	select {
	case <-stopped:
		t.Error("the follower stopped with its pass running")
	default:
	}
	close(running)
	testSocketAwait(t, stopped, "the follower's stop")
}
