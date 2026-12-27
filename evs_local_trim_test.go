//go:build !sidecar_http && !sidecar_page && !ios_extension && !js && !ios && !android && !sdk_mobile_bind && !windows

// JJ-13, "a trimmed mirror loses nothing" (evs_local_trim.go): a device that holds the store alone trims nothing; one
// whose store another device holds drops what the bare repository has once that holder showed it, and nothing else; a
// holder that is away, lacks a segment, answers other bytes or was changed for another drops nothing; what is pinned or
// kept for offline reads stays; a refused version is never listed; a cut at any step ends where no cut does; and with the
// bare repository deleted afterwards every object comes back from the holder. Synthetic values only.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A file too large for its entry and that no compression shrinks, so its push introduces a segment.
func evsTrimTestContent(label string) string {
	content := []byte{}
	for sum := sha256.Sum256([]byte(label)); len(content) < 200*1024; sum = sha256.Sum256(sum[:]) {
		content = append(content, sum[:]...)
	}
	return string(content)
}

// Device b, whose store another device holds.
type evsTrimTestDevice struct {
	*evsTestDevice
	holder *evsQueueTestHolder
}

func newEvsTrimTestDevice(t *testing.T, publisher *evsTestPublisher) *evsTrimTestDevice {
	t.Helper()
	device := &evsTrimTestDevice{evsTestDevice: newEvsTestDevice(t, publisher, "device b")}
	device.hold(evsTestId("holder"), 1)
	return device
}

// The device's store is holderId's from here on, the store of genesis.
func (self *evsTrimTestDevice) hold(holderId Id, genesis byte) {
	self.t.Helper()
	client := self.test.client
	self.holder = &evsQueueTestHolder{next: client.args.Transport, holderId: holderId, genesis: [32]byte{genesis}}
	if err := client.SetStoreEndpoint(StorageEndpoint{Url: client.args.EvsUrl, Transport: self.holder, PeerAuthenticated: true}); err != nil {
		self.t.Fatal(err)
	}
}

// Keeps what a version of the ref of name introduced as this device's own upload would, answering the segments' ids.
func (self *evsTrimTestDevice) keep(name string, version uint64) []string {
	self.t.Helper()
	world := self.publisher.writer.world
	ids := []string{}
	for _, object := range self.publisher.payload(name, version).NewObjects {
		if object.Kind != protocol.EvsNewObjectKind_EVS_NEW_OBJECT_SEGMENT {
			continue
		}
		world.stateLock.Lock()
		segment := world.segments[string(object.Id)]
		world.stateLock.Unlock()
		if uint64(len(segment)) != object.PaddedSize {
			self.t.Fatalf("a segment of %d bytes padded to %d", len(segment), object.PaddedSize)
		}
		if err := self.test.client.cacheSegment(world.repoId, object.Id, bytes.NewReader(segment), int64(len(segment)), 0); err != nil {
			self.t.Fatal(err)
		}
		ids = append(ids, hex.EncodeToString(object.Id))
	}
	if len(ids) == 0 {
		self.t.Fatalf("version %d of %s introduced no segment", version, name)
	}
	return ids
}

// The whole segments the cache of client holds of repoId, sorted.
func evsTrimTestCached(t *testing.T, client *EvsClient, repoId Id) []string {
	t.Helper()
	cache := client.mirrorCache()
	cache.lock.Lock()
	defer cache.lock.Unlock()
	made, err := cache.loadIfMadeWithLock()
	if err != nil {
		t.Fatal(err)
	}
	ids := []string{}
	if !made {
		return ids
	}
	for page := range cache.pages {
		entries, err := cache.readPage(page)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			if entry.kind == evsCacheSegment && entry.repoId == repoId {
				ids = append(ids, strings.TrimPrefix(entry.name, evsCacheSegmentDirectory))
			}
		}
	}
	slices.Sort(ids)
	return ids
}

// Fails unless the cache holds exactly these whole segments.
func (self *evsTrimTestDevice) requireCached(what string, lists ...[]string) {
	self.t.Helper()
	want := slices.Concat(lists...)
	slices.Sort(want)
	if got := evsTrimTestCached(self.t, self.test.client, self.mount.RepoId); !slices.Equal(got, want) {
		self.t.Fatalf("%s: the cache holds %v, want %v", what, got, want)
	}
}

// The list of the ref of name.
func (self *evsTrimTestDevice) listed(name string) []*evsLocalTrim {
	self.t.Helper()
	trims, err := self.engine.state.trims(self.publisher.ref(name).refId)
	if err != nil {
		self.t.Fatal(err)
	}
	return trims
}

// Fails unless the list of the ref of name names exactly these segments.
func (self *evsTrimTestDevice) requireListed(what string, name string, lists ...[]string) {
	self.t.Helper()
	want, got := slices.Concat(lists...), []string{}
	for _, trim := range self.listed(name) {
		got = append(got, trim.SegmentId)
	}
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		self.t.Fatalf("%s: listed %v, want %v", what, got, want)
	}
}

func (self *evsTrimTestDevice) trim() {
	self.t.Helper()
	if err := self.engine.maybeTrim(self.t.Context()); err != nil {
		self.t.Fatal(err)
	}
}

// The SHA-256 of every file of the evs component's store but the cache's whole segments, its index and the trim's lists.
func (self *evsTrimTestDevice) everythingElse() map[string][32]byte {
	self.t.Helper()
	store := self.test.client.args.Store
	entries, err := store.List("")
	if err != nil {
		self.t.Fatal(err)
	}
	files := map[string][32]byte{}
	for _, entry := range entries {
		if strings.Contains(entry.Name, "/"+evsMirrorCacheDirectory+"/"+evsCacheSegmentDirectory) || strings.Contains(entry.Name, "/"+evsMirrorCacheDirectory+"/"+evsCacheIndexDirectory) ||
			strings.HasPrefix(entry.Name, evsLocalStatePrefix(self.mount.RepoId)+string(EvsLocalTrims)+"/") {
			continue
		}
		reader, err := store.Open(entry.Name)
		if err != nil {
			self.t.Fatal(err)
		}
		data, err := io.ReadAll(reader)
		reader.Close()
		if err != nil {
			self.t.Fatal(err)
		}
		files[entry.Name] = sha256.Sum256(data)
	}
	return files
}

// Every object the bare repository's evs tips reach, by git.
func (self *evsTrimTestDevice) objects() string {
	self.t.Helper()
	lines := strings.Split(strings.TrimSpace(evsTestGit(self.t, self.mount.BareDir, "rev-list", "--objects", "--glob="+evsLocalEvsRefPrefix+"*")), "\n")
	slices.Sort(lines)
	return strings.Join(lines, "\n")
}

// The daemon stopped and started again on the same state, its store the same holder's.
func (self *evsTrimTestDevice) restart() {
	self.t.Helper()
	args := *self.test.client.args
	client, err := NewEvsClient(&args)
	if err != nil {
		self.t.Fatal(err)
	}
	self.t.Cleanup(client.Close)
	state := filepath.Dir(filepath.Dir(filepath.Dir(self.mounts.GitTree())))
	mounts, err := NewEvsMounts(client, state, evsTestGitRunner(self.t))
	if err != nil {
		self.t.Fatal(err)
	}
	test := *self.test
	test.client = client
	holder := self.holder
	self.evsTestDevice = &evsTestDevice{t: self.t, publisher: self.publisher, test: &test, mounts: mounts}
	self.hold(holder.holderId, holder.genesis[0])
	if err := mounts.Load(self.t.Context()); err != nil {
		self.t.Fatal(err)
	}
	mount, ok := mounts.Get(self.publisher.writer.world.repoId)
	if !ok {
		self.t.Fatal("no mount after the restart")
	}
	self.mount, self.engine = mount, mount.Sync()
	if err := self.engine.Start(self.t.Context()); err != nil {
		self.t.Fatal(err)
	}
}

// A publisher whose main has two versions, each with a segment of its own, and their commits.
func newEvsTrimTestPublisher(t *testing.T) (*evsTestPublisher, EvsGitOid, EvsGitOid) {
	t.Helper()
	publisher := newEvsTestPublisher(t)
	c1 := publisher.commit(map[string]string{"a.bin": evsTrimTestContent("a")})
	if _, err := publisher.publish("main", &c1); err != nil {
		t.Fatal(err)
	}
	c2 := publisher.commit(map[string]string{"a.bin": evsTrimTestContent("a"), "b.bin": evsTrimTestContent("b")}, c1)
	if _, err := publisher.publish("main", &c2); err != nil {
		t.Fatal(err)
	}
	return publisher, c1, c2
}

// Has the pass that f runs meet hook, and takes it away after.
func evsTrimTestKilledAt(hook func(point string) error, f func()) {
	evsLocalTrimKillHook = hook
	defer func() { evsLocalTrimKillHook = nil }()
	f()
}

// A device whose store is hosted, or its own, has nobody to ask: nothing is listed and nothing goes.
func TestEvsTrimADeviceThatHoldsTheStoreAloneTrimsNothing(t *testing.T) {
	for _, own := range []bool{false, true} {
		publisher, _, _ := newEvsTrimTestPublisher(t)
		device := &evsTrimTestDevice{evsTestDevice: newEvsTestDevice(t, publisher, "device b")}
		if own {
			device.hold(device.test.client.args.Identity().SidecarId, 1)
		}
		one, two := device.keep("main", 1), device.keep("main", 2)
		device.replay("main")
		device.trim()
		device.requireCached("alone", one, two)
		device.requireListed("alone", "main")
	}
}

// What the holder showed goes, by exactly its bytes, and nothing else does: another write's segment, the statements, the
// heads and every other file stay as they were.
func TestEvsTrimDropsWhatTheHolderShows(t *testing.T) {
	publisher, _, c2 := newEvsTrimTestPublisher(t)
	device := newEvsTrimTestDevice(t, publisher)
	one, two := device.keep("main", 1), device.keep("main", 2)
	otherId, other := evsMirrorCacheTestSegment("a file ref's write", 500)
	evsMirrorCacheTestPut(t, device.test, device.mount.RepoId, otherId, other, 0)
	others := []string{hex.EncodeToString(otherId)}
	device.replay("main")
	device.requireListed("after the replay", "main", one, two)
	device.requireCached("after the replay", one, two, others)
	byteCount := int64(0)
	for _, trim := range device.listed("main") {
		byteCount += trim.ByteCount
	}
	files, before := device.everythingElse(), evsMirrorCacheTestUsage(t, device.test)
	device.trim()
	device.requireCached("after the trim", others)
	device.requireListed("after the trim", "main")
	after := evsMirrorCacheTestUsage(t, device.test)
	if before.ByteCount-after.ByteCount != byteCount || byteCount == 0 {
		t.Fatalf("the cache fell from %d to %d for %d bytes listed", before.ByteCount, after.ByteCount, byteCount)
	}
	left := device.everythingElse()
	for name, sum := range files {
		if left[name] != sum {
			t.Errorf("%s is not as it was", name)
		}
	}
	if len(left) != len(files) {
		t.Errorf("%d other files, before %d", len(left), len(files))
	}
	if ref := device.ref("main"); !evsOidEqual(ref.Tip, &c2) {
		t.Fatalf("the record %+v", ref)
	}
}

// This device's own push over stock git: its uploads are cached, its replay lists them, and the pass drops them.
func TestEvsTrimDropsThisDevicesOwnPush(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	receiver := newEvsTestReceiver(t, publisher)
	client, repoId := publisher.writer.test.client, publisher.writer.world.repoId
	holder := &evsQueueTestHolder{next: client.args.Transport, holderId: evsTestId("holder"), genesis: [32]byte{1}}
	if err := client.SetStoreEndpoint(StorageEndpoint{Url: client.args.EvsUrl, Transport: holder, PeerAuthenticated: true}); err != nil {
		t.Fatal(err)
	}
	dir := receiver.clone()
	content := evsTrimTestContent("own")
	receiver.commit(dir, map[string]string{"own.bin": content})
	if out, ok := receiver.push(dir, "origin", "HEAD:refs/heads/main"); !ok {
		t.Fatalf("the push: %s", out)
	}
	engine := receiver.mount.Sync()
	trims, err := engine.state.trims(publisher.ref("main").refId)
	if err != nil || len(trims) == 0 || len(evsTrimTestCached(t, client, repoId)) != len(trims) {
		t.Fatalf("after the push %d listed, %v cached, %v", len(trims), evsTrimTestCached(t, client, repoId), err)
	}
	if err := engine.maybeTrim(t.Context()); err != nil {
		t.Fatal(err)
	}
	if cached := evsTrimTestCached(t, client, repoId); len(cached) != 0 {
		t.Fatalf("still cached %v", cached)
	}
	if evsTestGit(t, receiver.mount.BareDir, "cat-file", "blob", "refs/heads/main:own.bin") != content {
		t.Fatal("the plain store's file is not the one pushed")
	}
}

// A holder that is away is asked again as soon as it is back. One that lacks a segment, or has other bytes for it, keeps
// that one here, which holds up none behind it and is asked for again a day later.
func TestEvsTrimKeepsWhatTheHolderDoesNotShow(t *testing.T) {
	for _, fault := range []string{"away", "lacks", "other bytes"} {
		publisher, _, _ := newEvsTrimTestPublisher(t)
		device := newEvsTrimTestDevice(t, publisher)
		one, two := device.keep("main", 1), device.keep("main", 2)
		device.replay("main")
		world := publisher.writer.world
		first, err := hex.DecodeString(one[0])
		if err != nil {
			t.Fatal(err)
		}
		world.stateLock.Lock()
		held := world.segments[string(first)]
		switch fault {
		case "away":
			device.holder.goAway()
		case "lacks":
			world.collectedIds = map[string]bool{string(first): true}
		case "other bytes":
			other := bytes.Clone(held)
			other[len(other)-1] ^= 1
			world.segments[string(first)] = other
		}
		world.stateLock.Unlock()
		device.trim()
		if fault == "away" {
			device.requireCached(fault, one, two)
			for _, trim := range device.listed("main") {
				if trim.AskedMs != 0 {
					t.Fatalf("away: put off %+v", trim)
				}
			}
			device.holder.comeBack()
			device.trim()
			device.requireCached("back", nil)
			continue
		}
		device.requireCached(fault, one[:1])
		device.requireListed(fault, "main", one[:1])
		world.stateLock.Lock()
		world.collectedIds, world.segments[string(first)] = nil, held
		world.stateLock.Unlock()
		device.trim()
		device.requireCached(fault+", asked again at once", one[:1])
		device.test.clock.advance(device.test.client.settings.TrimRetryInterval + time.Second)
		device.trim()
		device.requireCached(fault+", a day later", nil)
		device.requireListed(fault+", a day later", "main")
	}
}

// Another holder, or another store of the same one, selected between the answer and the removal: nothing goes until the
// one selected has shown it.
func TestEvsTrimCountsOnlyTheStoreThatAnswered(t *testing.T) {
	for _, holder := range []string{"holder", "another holder"} {
		publisher, _, _ := newEvsTrimTestPublisher(t)
		device := newEvsTrimTestDevice(t, publisher)
		one, two := device.keep("main", 1), device.keep("main", 2)
		device.replay("main")
		evsTrimTestKilledAt(func(point string) error {
			if point == "confirmed" {
				device.hold(evsTestId(holder), 2)
			}
			return nil
		}, device.trim)
		device.requireCached(holder, one, two)
		device.requireListed(holder, "main", one, two)
		device.trim()
		device.requireCached(holder+", asked itself", nil)
	}
}

// A pinned segment stays until its pin goes. One a cached version names stays, and that version still reads with the
// holder away, also where the read came between the look and the removal.
func TestEvsTrimKeepsWhatIsPinnedOrReadOffline(t *testing.T) {
	for _, between := range []bool{false, true} {
		publisher, _, _ := newEvsTrimTestPublisher(t)
		device := newEvsTrimTestDevice(t, publisher)
		client, repoId := device.test.client, device.mount.RepoId
		one, two := device.keep("main", 1), device.keep("main", 2)
		device.replay("main")
		pinned, err := hex.DecodeString(one[0])
		if err != nil {
			t.Fatal(err)
		}
		world := publisher.writer.world
		world.stateLock.Lock()
		segment := world.segments[string(pinned)]
		world.stateLock.Unlock()
		if err := client.cacheQueuedSegment(repoId, pinned, bytes.NewReader(segment), int64(len(segment))); err != nil {
			t.Fatal(err)
		}
		read := func() *EvsFileInfo {
			out := &bytes.Buffer{}
			info, err := client.Repo(repoId).ReadHead(context.Background(), &EvsReadArgs{Path: "b.bin"}, out)
			if err != nil || out.String() != evsTrimTestContent("b") {
				t.Fatalf("b.bin reads %d bytes, %v", out.Len(), err)
			}
			return info
		}
		if between {
			evsTrimTestKilledAt(func(point string) error {
				if point == "confirmed" {
					read()
				}
				return nil
			}, device.trim)
		} else {
			read()
			device.trim()
		}
		// the pinned one, and the one of version 2 that holds b.bin, whatever else that push introduced
		listed, kept := device.listed("main"), []string{}
		states, err := client.cachedTrimStates(repoId, listed)
		if err != nil {
			t.Fatal(err)
		}
		for _, trim := range listed {
			if states[trim.SegmentId] != evsLocalTrimKept && states[trim.SegmentId] != evsLocalTrimRead {
				t.Fatalf("listed after the pass and kept by nothing: %+v", trim)
			}
			kept = append(kept, trim.SegmentId)
		}
		if !slices.Contains(kept, one[0]) || !slices.ContainsFunc(two, func(id string) bool { return slices.Contains(kept, id) }) {
			t.Fatalf("kept %v of %v and %v", kept, one, two)
		}
		device.requireCached("kept", kept)
		device.holder.goAway()
		if info := read(); info.Offline == nil {
			t.Fatalf("read with the holder away %+v", info)
		}
		device.holder.comeBack()
		if err := client.cacheDeliveredSegment(repoId, pinned); err != nil {
			t.Fatal(err)
		}
		device.trim()
		device.requireCached("unpinned", slices.DeleteFunc(kept, func(id string) bool { return id == one[0] }))
	}
}

// With the bare repository deleted after the trim, a start makes it again from the holder: every object of every
// followed ref, git fsck clean, every statement's signature checked by the replay, no alarm. A bare repository the
// bundled git made in its place, and a second mount while the daemon runs, are the same.
func TestEvsTrimmedAndThenDeletedPlainStoreComesBack(t *testing.T) {
	for _, how := range []string{"deleted", "made again by git", "mounted again"} {
		publisher, _, c2 := newEvsTrimTestPublisher(t)
		c3 := publisher.commit(map[string]string{"a.bin": evsTrimTestContent("a"), "topic.bin": evsTrimTestContent("topic")}, c2)
		if _, err := publisher.publish("topic", &c3); err != nil {
			t.Fatal(err)
		}
		device := newEvsTrimTestDevice(t, publisher)
		device.keep("main", 1)
		device.keep("main", 2)
		device.keep("topic", 1)
		device.replay("main")
		device.replay("topic")
		device.trim()
		device.requireCached(how+": trimmed", nil)
		objects := device.objects()
		if err := os.RemoveAll(device.mount.BareDir); err != nil {
			t.Fatal(err)
		}
		if how == "made again by git" {
			evsTestGit(t, filepath.Dir(device.mount.BareDir), "init", "--quiet", "--bare", device.mount.BareDir)
		}
		if how == "mounted again" {
			if _, err := device.mounts.Add(t.Context(), device.mount.RepoId, &EvsMountArgs{AgentLabel: "device b"}); err != nil {
				t.Fatal(err)
			}
		} else {
			device.restart()
		}
		followed, err := device.engine.followed(t.Context())
		if err != nil || !slices.Contains(followed, publisher.ref("topic").refId) {
			t.Fatalf("%s: follows %v, %v", how, followed, err)
		}
		if version := device.ref("main").Version; version != 0 {
			t.Fatalf("%s: main's record is at version %d over an empty repository", how, version)
		}
		device.replay("main")
		device.replay("topic")
		if again := device.objects(); again != objects {
			t.Fatalf("%s: the objects\n%s\nwere\n%s", how, again, objects)
		}
		if local := device.local("refs/heads/topic"); !evsOidEqual(local, &c3) {
			t.Fatalf("%s: topic is %v", how, local)
		}
		if fsck := evsTestFsck(t, device.mount.BareDir); strings.Join(fsck, "") != "" {
			t.Fatalf("%s: git fsck %v", how, fsck)
		}
		if alarms := device.alarms(); len(alarms) != 0 {
			t.Fatalf("%s: alarms %v", how, alarms)
		}
	}
}

// With the bare repository gone and its records still there, a pass drops nothing: what it would drop is only here and
// with the holder. The next start replays, and then the pass goes on.
func TestEvsTrimWaitsWhileThePlainStoreIsGone(t *testing.T) {
	publisher, _, _ := newEvsTrimTestPublisher(t)
	device := newEvsTrimTestDevice(t, publisher)
	one, two := device.keep("main", 1), device.keep("main", 2)
	device.replay("main")
	if err := os.RemoveAll(device.mount.BareDir); err != nil {
		t.Fatal(err)
	}
	device.trim()
	device.requireCached("gone", one, two)
	device.restart()
	device.trim()
	device.requireCached("before the replay", one, two)
	// the loop's round: the start that made the repository again asked for its refs, and a pass waits until they are replayed
	woken := device.engine.takeWakes()
	if !slices.Contains(woken, publisher.ref("main").refId) {
		t.Fatalf("the start asks a replay of %v", woken)
	}
	for _, refId := range woken {
		if err := device.engine.Replay(t.Context(), refId); err != nil {
			t.Fatal(err)
		}
	}
	device.requireListed("replayed", "main", one, two)
	device.trim()
	device.requireCached("replayed", nil)
}

// A cut at each step, then a start: nothing went before the holder showed it, and the end is the same.
func TestEvsTrimCutAtAnyStep(t *testing.T) {
	for _, point := range []string{"objects", "trims", "state", "confirmed", "file", "removed"} {
		publisher, _, c2 := newEvsTrimTestPublisher(t)
		device := newEvsTrimTestDevice(t, publisher)
		one, two := device.keep("main", 1), device.keep("main", 2)
		cut := errors.New("cut")
		hook := func(at string) error {
			if at == point {
				return cut
			}
			return nil
		}
		evsLocalApplyKillHook = hook
		err := device.engine.Replay(t.Context(), publisher.ref("main").refId)
		evsLocalApplyKillHook = nil
		switch point {
		case "objects", "trims", "state":
			if !errors.Is(err, cut) {
				t.Fatalf("%s: the replay %v", point, err)
			}
			device.requireCached(point, one, two)
		default:
			if err != nil {
				t.Fatalf("%s: the replay %v", point, err)
			}
			if point == "file" {
				// a removal cut between the file and its entry in the index
				store, err := device.test.client.mirrorCache().repoStore(device.mount.RepoId)
				if err != nil {
					t.Fatal(err)
				}
				if err := store.Remove(evsCacheSegmentDirectory + one[0]); err != nil {
					t.Fatal(err)
				}
				break
			}
			evsTrimTestKilledAt(hook, func() { err = device.engine.maybeTrim(t.Context()) })
			if !errors.Is(err, cut) {
				t.Fatalf("%s: the pass %v", point, err)
			}
			if point == "confirmed" {
				device.requireCached(point, one, two)
			}
			device.requireListed(point, "main", one, two)
		}
		device.restart()
		device.replay("main")
		device.trim()
		device.requireCached(point+": the end", nil)
		device.requireListed(point+": the end", "main")
		if local := device.local("refs/heads/main"); !evsOidEqual(local, &c2) {
			t.Fatalf("%s: main is %v", point, local)
		}
		if fsck := evsTestFsck(t, device.mount.BareDir); strings.Join(fsck, "") != "" {
			t.Fatalf("%s: git fsck %v", point, fsck)
		}
	}
}

// A version this device refused, one on top of it and the DELETE that ends the stop: the plain store need not have what
// they introduced, so their segments are never listed and never go.
func TestEvsTrimNeverListsARefusedVersion(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	c1 := publisher.commit(map[string]string{"a.bin": evsTrimTestContent("a")})
	if _, err := publisher.publish("main", &c1); err != nil {
		t.Fatal(err)
	}
	anyClient := func(args *EvsLocalPublishArgs) { args.OwnClient = func(Id) bool { return true } }
	forged, _ := publisher.mount.history.commit(publisher.tree(map[string]string{"a.bin": evsTrimTestContent("forged")}),
		evsTestId("another client").String()+evsCommitterDomain, c1)
	if _, err := publisher.publish("main", &forged, anyClient); err != nil {
		t.Fatal(err)
	}
	onTop := publisher.commit(map[string]string{"a.bin": evsTrimTestContent("forged"), "c.bin": evsTrimTestContent("c")}, forged)
	if _, err := publisher.publish("main", &onTop, anyClient); err != nil {
		t.Fatal(err)
	}
	device := newEvsTrimTestDevice(t, publisher)
	one, two, three := device.keep("main", 1), device.keep("main", 2), device.keep("main", 3)
	device.replay("main")
	if ref := device.ref("main"); ref.StuckAt != 2 || ref.Version != 3 {
		t.Fatalf("not stopped at the forged version: %+v", ref)
	}
	device.requireListed("stopped", "main", one)
	device.trim()
	device.requireCached("stopped", two, three)
	publisher.deleteStopped("main", c1)
	device.replay("main")
	if ref := device.ref("main"); !ref.Deleted || ref.StuckAt != 0 {
		t.Fatalf("after the DELETE %+v", ref)
	}
	device.trim()
	device.requireCached("after the DELETE", two, three)
	device.requireListed("after the DELETE", "main")
}

// A pass reads nothing back on a connection that costs by the byte or while a ref waits for a replay, and at most its
// share otherwise, then asks for the next.
func TestEvsTrimPassGivesWay(t *testing.T) {
	publisher, _, _ := newEvsTrimTestPublisher(t)
	device := newEvsTrimTestDevice(t, publisher)
	one, two := device.keep("main", 1), device.keep("main", 2)
	device.replay("main")
	metered := true
	device.test.client.args.Metered = func() bool { return metered }
	device.trim()
	device.requireCached("metered", one, two)
	metered = false
	device.engine.Wake(publisher.ref("main").refId)
	device.trim()
	device.requireCached("a ref waits", one, two)
	device.engine.takeWakes()
	<-device.engine.wakeup
	device.engine.settings.TrimPassByteCount = 1
	passes := len(one) + len(two)
	for i := range passes {
		device.trim()
		if left := evsTrimTestCached(t, device.test.client, device.mount.RepoId); len(left) != passes-i-1 {
			t.Fatalf("after pass %d %v", i, left)
		}
		if i == passes-1 {
			break
		}
		select {
		case <-device.engine.wakeup:
		default:
			t.Fatalf("pass %d did not ask for the next", i)
		}
	}
}

// A segment a kept version names is looked for once and put off: the look reads every kept version, and is not taken
// again until TrimRetryInterval passed.
func TestEvsTrimPutsOffWhatIsReadOffline(t *testing.T) {
	publisher, _, _ := newEvsTrimTestPublisher(t)
	device := newEvsTrimTestDevice(t, publisher)
	device.keep("main", 1)
	device.keep("main", 2)
	device.replay("main")
	if _, err := device.test.client.Repo(device.mount.RepoId).ReadHead(t.Context(), &EvsReadArgs{Path: "b.bin"}, io.Discard); err != nil {
		t.Fatal(err)
	}
	device.trim()
	listed := device.listed("main")
	if len(listed) == 0 {
		t.Fatal("nothing is kept for offline reads")
	}
	putOff := listed[0].AskedMs
	for _, trim := range listed {
		if trim.AskedMs == 0 || trim.AskedMs != putOff {
			t.Fatalf("not put off: %+v", trim)
		}
	}
	device.test.clock.advance(time.Hour)
	device.trim()
	if again := device.listed("main"); again[0].AskedMs != putOff {
		t.Fatalf("looked for again after an hour: %+v", again[0])
	}
	device.test.clock.advance(device.test.client.settings.TrimRetryInterval)
	device.trim()
	if again := device.listed("main"); len(again) != len(listed) || again[0].AskedMs == putOff {
		t.Fatalf("not looked for again a day later: %+v", again)
	}
}
