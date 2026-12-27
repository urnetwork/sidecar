//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// Reads away from the store's holder (evs_read_offline.go; §11.11's offline row, D-EVS-76, D-SDK-37, D-MCP-36; FS-130's
// cache cases, FI-32's read clause): a Community device whose network store another device holds reads what it read
// before from its cache while the holder is away, inline, segment- and slot-keyed alike, as verified when fetched and
// as of its pins; a caller that will not wait gets EVS_HOLDER_OFFLINE naming the holder for what it lacks, and any
// other waits, shown "on <holder>, offline", until the holder answers; and on a hosted store nothing is cached.
// The holder is storage_current_remote_test.go's stand-in. Synthetic values only.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A read of path through test's client, its content and info.
func evsReadOfflineTestRead(ctx context.Context, test *evsTestClient, repoId Id, args *EvsReadArgs) ([]byte, *EvsFileInfo, error) {
	out := &bytes.Buffer{}
	info, err := test.client.Repo(repoId).ReadHead(ctx, args, out)
	return out.Bytes(), info, err
}

type evsReadOfflineTestWriter func([]byte) (int, error)

func (self evsReadOfflineTestWriter) Write(p []byte) (int, error) {
	return self(p)
}

// Holds the evidence scan after reconstruction so a test can change release conditions.
type evsReadOfflineEvidenceBarrier struct {
	SidecarStore
	wait func(string)
}

// Fails the first legacy completion write while forwarding bounded directory reads.
type evsReadOfflineLegacyFault struct {
	SidecarStore
	fail *atomic.Bool
}

func (self *evsReadOfflineLegacyFault) Directory(name string, class string) (SidecarStore, error) {
	store, err := self.SidecarStore.Directory(name, class)
	if err != nil {
		return nil, err
	}
	return &evsReadOfflineLegacyFault{SidecarStore: store, fail: self.fail}, nil
}

func (self *evsReadOfflineLegacyFault) Create(name string) (SidecarStoreWriter, error) {
	if strings.HasSuffix(name, "/legacy-indexed") && self.fail.Swap(false) {
		return nil, ErrSidecarStoreFailed
	}
	return self.SidecarStore.Create(name)
}

func (self *evsReadOfflineLegacyFault) WalkDirectFiles(directory string, visit func(string) error) error {
	return self.SidecarStore.(SidecarStoreDirectFileWalker).WalkDirectFiles(directory, visit)
}

func (self *evsReadOfflineEvidenceBarrier) Directory(name string, class string) (SidecarStore, error) {
	store, err := self.SidecarStore.Directory(name, class)
	if err != nil {
		return nil, err
	}
	return &evsReadOfflineEvidenceBarrier{SidecarStore: store, wait: self.wait}, nil
}

func (self *evsReadOfflineEvidenceBarrier) Open(name string) (io.ReadCloser, error) {
	self.wait(name)
	return self.SidecarStore.Open(name)
}

func holdEvsReadOfflineEvidence(client *EvsClient, namespace string) (<-chan struct{}, func()) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var reconstructed atomic.Bool
	var once sync.Once
	client.SetPreDecrypt(func(context.Context, Id, Id, [][]byte) error {
		reconstructed.Store(true)
		return nil
	})
	cache := client.mirrorCache()
	cache.lock.Lock()
	defer cache.lock.Unlock()
	cache.component = &evsReadOfflineEvidenceBarrier{
		SidecarStore: cache.component,
		wait: func(name string) {
			if reconstructed.Load() && strings.HasPrefix(name, namespace) {
				once.Do(func() {
					close(entered)
					<-release
				})
			}
		},
	}
	return entered, sync.OnceFunc(func() { close(release) })
}

// err is EVS_HOLDER_OFFLINE naming holder.
func evsReadOfflineTestRequireOffline(t *testing.T, what string, err error, holder *storageCurrentRemoteTestHolder) {
	t.Helper()
	offline, ok := EvsHolderOfflineOf(err)
	if !ok || !errors.Is(err, ErrEvsHolderOffline) || offline.Code() != EvsHolderOfflineCode {
		t.Fatalf("%s: %v", what, err)
	}
	if offline.HolderId != holder.holderId || offline.Holder != "desk" {
		t.Fatalf("%s: the holder %s %q", what, offline.HolderId, offline.Holder)
	}
}

// FS-130: reads served from the cache with the holder away, an inline file, one in a segment and one keyed in a slot
// of its own, each the version this device read, named as the cache's with the holder and when it was fetched, and a
// caller that will not wait served from it alike; what the cache lacks, and a read that asks for the holder's head,
// answer EVS_HOLDER_OFFLINE at once to a caller that will not wait. Nothing reaches the holder while it is away.
func TestEvsReadOfflineServesTheCacheWhileTheHolderIsAway(t *testing.T) {
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "docs/a.txt", content: []byte("first")})
	large := evsTestContent("large", 300*1024)
	world.push(&evsTestChange{path: "docs/large.bin", content: large, segment: true})
	slotId := evsTestId("a slot of its own")
	world.push(&evsTestChange{path: "docs/keyed.txt", content: []byte("keyed in a slot"), segment: true, slotId: &slotId})
	version := world.push(&evsTestChange{path: "docs/a.txt", content: []byte("second")})
	world.push(&evsTestChange{path: "docs/unread.txt", content: []byte("never read")})
	holder := newStorageCurrentRemoteTestHolder(t, world)
	device := newStorageCurrentRemoteTestDevice(t, holder, nil)
	reader := world.reader(t, evsTestId("reader"))
	handle := storageCurrentRemoteTestUse(t, reader, device)
	ctx := t.Context()
	want := map[string][]byte{"docs/a.txt": []byte("second"), "docs/large.bin": large, "docs/keyed.txt": []byte("keyed in a slot")}
	online := map[string]*EvsFileInfo{}
	for path, content := range want {
		read, info, err := evsReadOfflineTestRead(ctx, reader, world.repoId, &EvsReadArgs{Path: path})
		if err != nil || !bytes.Equal(read, content) || info.Offline != nil {
			t.Fatalf("%s online: %d bytes, %+v, %v", path, len(read), info, err)
		}
		online[path] = info
	}
	usage, err := reader.client.CacheUsage()
	if err != nil || !usage.Active || usage.FileCount < 3 || usage.ByteCount < int64(len(large)) {
		t.Fatalf("the cache after the reads %+v, %v", usage, err)
	}
	// the cache's names show no path (I-13)
	store, err := reader.client.mirrorCache().repoStore(world.repoId)
	if err != nil {
		t.Fatal(err)
	}
	files, err := store.List("")
	if err != nil || len(files) == 0 {
		t.Fatalf("the cache's files %v, %v", files, err)
	}
	for _, file := range files {
		if bytes.Contains([]byte(file.Name), []byte("docs")) || bytes.Contains([]byte(file.Name), []byte(".txt")) {
			t.Fatalf("a cache file named %q", file.Name)
		}
	}

	holder.goAway()
	storageCurrentRemoteTestCloseIdle(handle)
	routes, _, _ := holder.seen()
	for path, content := range want {
		for _, noWait := range []bool{true, false} {
			read, info, err := evsReadOfflineTestRead(ctx, reader, world.repoId, &EvsReadArgs{Path: path, NoWait: noWait})
			if err != nil || !bytes.Equal(read, content) {
				t.Fatalf("%s away, no wait %v: %d bytes, %v", path, noWait, len(read), err)
			}
			held := online[path]
			if info.Version != held.Version || info.CommitVersion != held.CommitVersion || info.HeadVersion != held.HeadVersion ||
				info.PushId != held.PushId || info.SignerSidecarId != world.signer.sidecarId || info.GitOid != held.GitOid ||
				info.Size != uint64(len(content)) || info.Path != path {
				t.Fatalf("%s away: %+v, online %+v", path, info, held)
			}
			if info.Offline == nil || info.Offline.HolderId != holder.holderId || info.Offline.Holder != "desk" ||
				!info.Offline.CachedAt.Equal(reader.clock.Now()) || info.Offline.Since.IsZero() {
				t.Fatalf("%s away: offline %+v", path, info.Offline)
			}
		}
	}
	if read, info, err := evsReadOfflineTestRead(ctx, reader, world.repoId, &EvsReadArgs{Path: "docs/a.txt"}); err != nil || info.Version != 2 || info.CommitVersion != version || string(read) != "second" {
		t.Fatalf("a.txt away: %q %+v %v", read, info, err)
	}
	// a device that knows it is out shows nothing of it, waiting or not
	out := true
	reader.client.args.Out = func() bool { return out }
	for _, noWait := range []bool{true, false} {
		if read, _, err := evsReadOfflineTestRead(ctx, reader, world.repoId, &EvsReadArgs{Path: "docs/a.txt", NoWait: noWait}); !errors.Is(err, ErrSidecarServiceTokenNoClient) || len(read) != 0 {
			t.Fatalf("a removed device reads %q, no wait %t: %v", read, noWait, err)
		}
	}
	out = false
	// what the cache lacks, and the holder's head, answer at once to a caller that will not wait
	_, _, err = evsReadOfflineTestRead(ctx, reader, world.repoId, &EvsReadArgs{Path: "docs/unread.txt", NoWait: true})
	evsReadOfflineTestRequireOffline(t, "a path never read", err, holder)
	_, _, err = evsReadOfflineTestRead(ctx, reader, world.repoId, &EvsReadArgs{Path: "docs/a.txt", NoWait: true, Fresh: true})
	evsReadOfflineTestRequireOffline(t, "a fresh read", err, holder)
	// past the read's bound by its sealed size, as online
	if _, _, err := evsReadOfflineTestRead(ctx, reader, world.repoId, &EvsReadArgs{Path: "docs/large.bin", NoWait: true, MaxByteCount: 1024}); !errors.Is(err, ErrEvsReadTooLarge) {
		t.Fatalf("a bounded read away: %v", err)
	}
	if after, _, _ := holder.seen(); len(after) != len(routes) {
		t.Fatalf("the holder was asked %d times while away", len(after)-len(routes))
	}
	if alarms := reader.eventsOf(SidecarEventEvsAlarm); len(alarms) != 0 {
		t.Fatalf("alarms %+v", alarms)
	}
}

// FS-130: a read of content the cache lacks waits for the holder, counted waiting with the holder's name beside a
// storage status that shows it unreachable ("on desk, offline"); it asks again at its retry interval, and the
// person's retry, which brings the link back, wakes it at once, the read then answered by the holder. A read whose ctx
// ends while it waits answers ctx's error.
func TestEvsReadOfflineWaitsForTheHolderShowingItOffline(t *testing.T) {
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "a.txt", content: []byte("read before")})
	world.push(&evsTestChange{path: "b.txt", content: []byte("never read")})
	holder := newStorageCurrentRemoteTestHolder(t, world)
	device := newStorageCurrentRemoteTestDevice(t, holder, nil)
	states := storageCurrentRemoteTestStates(device)
	reader := world.reader(t, evsTestId("reader"))
	handle := storageCurrentRemoteTestUse(t, reader, device)
	ctx := t.Context()
	if _, _, err := evsReadOfflineTestRead(ctx, reader, world.repoId, &EvsReadArgs{Path: "a.txt"}); err != nil {
		t.Fatal(err)
	}
	storageCurrentRemoteTestAwaitReachable(t, states, true)
	loopClock := &evsSubscribeLoopClock{evsTestClock: reader.clock, armed: make(chan time.Duration, 64), fire: make(chan time.Time)}
	reader.client.clock = loopClock

	holder.goAway()
	storageCurrentRemoteTestCloseIdle(handle)
	type answer struct {
		content []byte
		info    *EvsFileInfo
		err     error
	}
	answers := make(chan answer, 1)
	go func() {
		content, info, err := evsReadOfflineTestRead(ctx, reader, world.repoId, &EvsReadArgs{Path: "b.txt"})
		answers <- answer{content: content, info: info, err: err}
	}()
	// it waits: its retry timer armed, and no answer
	if wait := testSocketAwait(t, loopClock.armed, "the read's wait"); wait != reader.client.settings.OfflineReadRetryInterval {
		t.Fatalf("the read waits %s", wait)
	}
	select {
	case got := <-answers:
		t.Fatalf("a read answered while the holder is away: %v", got.err)
	default:
	}
	// shown "on desk, offline": the read waiting for desk, and the status's holder unreachable
	waiting, count := reader.client.OfflineWaits()
	if count != 1 || waiting == nil || waiting.HolderId != holder.holderId || waiting.Holder != "desk" {
		t.Fatalf("the waits %d %+v", count, waiting)
	}
	if state := storageCurrentRemoteTestAwaitReachable(t, states, false); state.Holder != "desk" || state.HolderId == nil || *state.HolderId != holder.holderId {
		t.Fatalf("the status while away %+v", state)
	}
	// the interval passes with the holder still away: asked again, and waiting again
	dials := holder.dialCount()
	loopClock.fire <- loopClock.Now()
	if wait := testSocketAwait(t, loopClock.armed, "the read's second wait"); wait != reader.client.settings.OfflineReadRetryInterval {
		t.Fatalf("the read waits %s", wait)
	}
	select {
	case got := <-answers:
		t.Fatalf("a read answered while the holder is still away: %v", got.err)
	default:
	}
	// the link answers at once while offline: asking again dials nothing
	if after := holder.dialCount(); after != 0 {
		t.Fatalf("%d dials (%d before) of a holder the link holds offline", after, dials)
	}
	// the person's retry finds the holder: the link's change wakes the read, which the holder answers
	holder.comeBack()
	if err := device.RetryStoreHolder(ctx); err != nil {
		t.Fatal(err)
	}
	got := testSocketAwait(t, answers, "the read's answer")
	if got.err != nil || string(got.content) != "never read" || got.info.Offline != nil {
		t.Fatalf("the read once the holder answered: %q %+v %v", got.content, got.info, got.err)
	}
	if waiting, count := reader.client.OfflineWaits(); count != 0 || waiting != nil {
		t.Fatalf("waits after the answer %d %+v", count, waiting)
	}
	// now cached: away again, it reads from the cache
	holder.goAway()
	storageCurrentRemoteTestCloseIdle(handle)
	if content, info, err := evsReadOfflineTestRead(ctx, reader, world.repoId, &EvsReadArgs{Path: "b.txt"}); err != nil || string(content) != "never read" || info.Offline == nil {
		t.Fatalf("b.txt away once read: %q %+v %v", content, info, err)
	}
	// a read whose ctx ends while it waits
	world.push(&evsTestChange{path: "c.txt", content: []byte("later")})
	cancelled, cancel := context.WithCancel(ctx)
	go func() {
		content, info, err := evsReadOfflineTestRead(cancelled, reader, world.repoId, &EvsReadArgs{Path: "c.txt"})
		answers <- answer{content: content, info: info, err: err}
	}()
	testSocketAwait(t, loopClock.armed, "the cancelled read's wait")
	cancel()
	if got := testSocketAwait(t, answers, "the cancelled read's answer"); !errors.Is(got.err, context.Canceled) {
		t.Fatalf("a read whose ctx ended: %v", got.err)
	}
	if _, count := reader.client.OfflineWaits(); count != 0 {
		t.Fatalf("%d waits after the cancel", count)
	}
}

// FI-32's read clause: the cache serves no version below its reader's read record. A path whose newest read version
// the cache no longer holds is not read from an older one the cache does hold: a caller that will not wait gets
// EVS_HOLDER_OFFLINE, while the older version asked for by number reads. A version read before an ERASE this device
// has since learned of, its erasure ref's pin moved, is not read from the cache.
func TestEvsReadOfflineServesNoVersionBelowTheRecordOrPastAnErasure(t *testing.T) {
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "a.txt", content: []byte("one")})
	world.push(&evsTestChange{path: "b.txt", content: []byte("bee")})
	holder := newStorageCurrentRemoteTestHolder(t, world)
	device := newStorageCurrentRemoteTestDevice(t, holder, nil)
	reader := world.reader(t, evsTestId("reader"))
	handle := storageCurrentRemoteTestUse(t, reader, device)
	ctx := t.Context()
	for _, path := range []string{"a.txt", "b.txt"} {
		if _, _, err := evsReadOfflineTestRead(ctx, reader, world.repoId, &EvsReadArgs{Path: path}); err != nil {
			t.Fatal(err)
		}
	}
	world.push(&evsTestChange{path: "a.txt", content: []byte("two")})
	if content, info, err := evsReadOfflineTestRead(ctx, reader, world.repoId, &EvsReadArgs{Path: "a.txt"}); err != nil || string(content) != "two" || info.Version != 2 {
		t.Fatalf("a.txt's second version: %q %+v %v", content, info, err)
	}
	record, ok, err := reader.client.pins.ReadRecord(world.repoId, world.refId, "a.txt")
	if err != nil || !ok || record.EntryVersion != 2 {
		t.Fatalf("a.txt's record %+v %v %v", record, ok, err)
	}
	// the record's version gone from the cache, as a kill or a lost file leaves it; the first version still held
	cache := reader.client.mirrorCache()
	func() {
		cache.lock.Lock()
		defer cache.lock.Unlock()
		pathKey := cache.pathKeyOf(world.repoId, world.refId, "a.txt")
		if err := cache.removeWithLock(world.repoId, cache.versionName(pathKey, 2), cache.pathPage(pathKey)); err != nil {
			t.Fatal(err)
		}
		held, _, err := cache.versionWithLock(world.repoId, world.refId, "a.txt", 1)
		if err != nil || held == nil {
			t.Fatalf("the first version is gone: %v", err)
		}
	}()

	holder.goAway()
	storageCurrentRemoteTestCloseIdle(handle)
	_, _, err = evsReadOfflineTestRead(ctx, reader, world.repoId, &EvsReadArgs{Path: "a.txt", NoWait: true})
	evsReadOfflineTestRequireOffline(t, "a path whose record's version the cache lacks", err, holder)
	// by number, the older version reads
	content, info, err := evsReadOfflineTestRead(ctx, reader, world.repoId, &EvsReadArgs{Path: "a.txt", Version: 1, NoWait: true})
	if err != nil || string(content) != "one" || info.Version != 1 || info.Offline == nil {
		t.Fatalf("a.txt's first version by number: %q %+v %v", content, info, err)
	}
	// b.txt reads until this device learns of an ERASE: then the holder must say what it still holds
	if content, _, err := evsReadOfflineTestRead(ctx, reader, world.repoId, &EvsReadArgs{Path: "b.txt", NoWait: true}); err != nil || string(content) != "bee" {
		t.Fatalf("b.txt before the erasure pin moved: %q %v", content, err)
	}
	erasure := &EvsPin{RepoId: world.repoId, RefId: EvsErasureRefId(world.repoId), Version: 1, Chain: [32]byte{1}}
	if err := reader.client.pins.Raise(erasure); err != nil {
		t.Fatal(err)
	}
	_, _, err = evsReadOfflineTestRead(ctx, reader, world.repoId, &EvsReadArgs{Path: "b.txt", NoWait: true})
	evsReadOfflineTestRequireOffline(t, "a version read before an erasure this device learned of", err, holder)
}

// A mail body this device opened reads from the cache while the holder is away (B4's offline row), as it was checked
// against the erasures when it was kept, and not once the device learns of another. A raw index segment, which the
// mail view keeps with its rows still to be masked, waits for the holder.
func TestEvsReadOfflineServesAnOpenedMailBody(t *testing.T) {
	world := newEvsTestWorld(t)
	world.nothingErased = true
	body, segment := MailMessagePath(MailYearMonth(202612), evsTestId("a message")), MailIndexPath(MailYearMonth(202612), 0)
	unopened := MailMessagePath(MailYearMonth(202612), evsTestId("a message never opened"))
	for _, path := range []string{body, segment, unopened} {
		world.push(&evsTestChange{path: path, content: []byte("the bytes of " + path)})
	}
	holder := newStorageCurrentRemoteTestHolder(t, world)
	device := newStorageCurrentRemoteTestDevice(t, holder, nil)
	reader := world.reader(t, evsTestId("reader"))
	handle := storageCurrentRemoteTestUse(t, reader, device)
	read := func(path string) (string, *EvsFileInfo, error) {
		content, info, err := evsReadOfflineTestRead(t.Context(), reader, world.repoId, &EvsReadArgs{Path: path, NoWait: true})
		return string(content), info, err
	}
	for _, path := range []string{body, segment} {
		if content, _, err := read(path); err != nil || content != "the bytes of "+path {
			t.Fatalf("%s online: %q %v", path, content, err)
		}
	}

	holder.goAway()
	storageCurrentRemoteTestCloseIdle(handle)
	if content, info, err := read(body); err != nil || content != "the bytes of "+body || info.Offline == nil {
		t.Fatalf("an opened body away from the holder: %q %+v %v", content, info, err)
	}
	_, _, err := read(segment)
	evsReadOfflineTestRequireOffline(t, "a raw index segment", err, holder)
	_, _, err = read(unopened)
	evsReadOfflineTestRequireOffline(t, "a body never opened", err, holder)

	erasure := &EvsPin{RepoId: world.repoId, RefId: EvsErasureRefId(world.repoId), Version: 1, Chain: [32]byte{1}}
	if err := reader.client.pins.Raise(erasure); err != nil {
		t.Fatal(err)
	}
	_, _, err = read(body)
	evsReadOfflineTestRequireOffline(t, "a body read before an erasure this device learned of", err, holder)
}

// Learning an erasure after reconstruction cannot stamp the read with the newer pin.
func TestEvsReadOfflineKeepsTheErasurePinFromBeforeTheRead(t *testing.T) {
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "a.txt", content: []byte("previously verified")})
	holder := newStorageCurrentRemoteTestHolder(t, world)
	device := newStorageCurrentRemoteTestDevice(t, holder, nil)
	reader := world.reader(t, evsTestId("reader"))
	handle := storageCurrentRemoteTestUse(t, reader, device)
	ctx := t.Context()
	pin := &EvsPin{RepoId: world.repoId, RefId: EvsErasureRefId(world.repoId), Version: 1, Chain: [32]byte{1}}
	var out bytes.Buffer
	writer := evsReadOfflineTestWriter(func(p []byte) (int, error) {
		if err := reader.client.pins.Raise(pin); err != nil {
			return 0, err
		}
		return out.Write(p)
	})
	if _, err := reader.client.Repo(world.repoId).ReadHead(ctx, &EvsReadArgs{Path: "a.txt"}, writer); err != nil {
		t.Fatal(err)
	}
	if out.String() != "previously verified" {
		t.Fatalf("online read returned %q", out.String())
	}

	holder.goAway()
	storageCurrentRemoteTestCloseIdle(handle)
	content, _, err := evsReadOfflineTestRead(ctx, reader, world.repoId, &EvsReadArgs{Path: "a.txt", NoWait: true})
	evsReadOfflineTestRequireOffline(t, "an erasure learned before the read finished", err, holder)
	if len(content) != 0 {
		t.Fatalf("offline read returned %d bytes", len(content))
	}
	runtime.KeepAlive(device)
}

// A read that finishes after the selected holder changes cannot warm the replacement's cache.
func TestEvsReadOfflineDoesNotCacheAReadAcrossAStoreSwap(t *testing.T) {
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "a.txt", content: []byte("from the first store")})
	first := newStorageCurrentRemoteTestHolder(t, world)
	device := newStorageCurrentRemoteTestDevice(t, first, nil)
	reader := world.reader(t, evsTestId("reader"))
	storageCurrentRemoteTestUse(t, reader, device)
	second := newStorageCurrentRemoteTestHolder(t, world)
	second.holderId = evsTestId("another store indexer")
	second.genesis = storageCurrentTestGenesis("another network store")
	replacementDevice := newStorageCurrentRemoteTestDevice(t, second, nil)
	replacement := replacementDevice.CurrentStore()
	if err := replacement.Err(); err != nil {
		t.Fatal(err)
	}
	second.goAway()

	writer := evsReadOfflineTestWriter(func(p []byte) (int, error) {
		if err := reader.client.SetStoreEndpoint(replacement.Evs()); err != nil {
			return 0, err
		}
		return len(p), nil
	})
	ctx := t.Context()
	if _, err := reader.client.Repo(world.repoId).ReadHead(ctx, &EvsReadArgs{Path: "a.txt"}, writer); err != nil {
		t.Fatal(err)
	}
	content, _, err := evsReadOfflineTestRead(ctx, reader, world.repoId, &EvsReadArgs{Path: "a.txt", NoWait: true})
	evsReadOfflineTestRequireOffline(t, "a read that finished across a store swap", err, second)
	if len(content) != 0 {
		t.Fatalf("the replacement store's offline read returned %d bytes", len(content))
	}
	runtime.KeepAlive(device)
	runtime.KeepAlive(replacementDevice)
}

// A holder can serve a different store after a move. The same holder ID alone does not identify cached reads.
func TestEvsReadOfflineDoesNotServeCacheFromAnotherGenesis(t *testing.T) {
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "a.txt", content: []byte("from the first store")})
	first := newStorageCurrentRemoteTestHolder(t, world)
	device := newStorageCurrentRemoteTestDevice(t, first, nil)
	reader := world.reader(t, evsTestId("reader"))
	original := storageCurrentRemoteTestUse(t, reader, device)
	ctx := t.Context()
	args := &EvsReadArgs{Path: "a.txt", NoWait: true}
	if _, _, err := evsReadOfflineTestRead(ctx, reader, world.repoId, args); err != nil {
		t.Fatal(err)
	}

	second := newStorageCurrentRemoteTestHolder(t, world)
	second.genesis = storageCurrentTestGenesis("another network store")
	replacement := newStorageCurrentRemoteTestDevice(t, second, nil)
	second.goAway()
	storageCurrentRemoteTestUse(t, reader, replacement)
	content, _, err := evsReadOfflineTestRead(ctx, reader, world.repoId, args)
	evsReadOfflineTestRequireOffline(t, "a cache entry from the previous Genesis", err, second)
	if len(content) != 0 {
		t.Fatalf("new store's offline read returned %d bytes", len(content))
	}

	first.goAway()
	storageCurrentRemoteTestCloseIdle(original)
	storageCurrentRemoteTestUse(t, reader, device)
	content, info, err := evsReadOfflineTestRead(ctx, reader, world.repoId, args)
	if err != nil || info.Offline == nil || string(content) != "from the first store" {
		t.Fatalf("original store's offline read: %q %+v %v", content, info, err)
	}
	runtime.KeepAlive(device)
	runtime.KeepAlive(replacement)
}

// An older cache record without store provenance stays on disk and becomes usable after a verified refresh.
func TestEvsReadOfflineRefreshesACacheEntryWithoutStoreProvenance(t *testing.T) {
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "a.txt", content: []byte("cached content")})
	holder := newStorageCurrentRemoteTestHolder(t, world)
	device := newStorageCurrentRemoteTestDevice(t, holder, nil)
	reader := world.reader(t, evsTestId("reader"))
	handle := storageCurrentRemoteTestUse(t, reader, device)
	ctx := t.Context()
	args := &EvsReadArgs{Path: "a.txt", NoWait: true}
	_, info, err := evsReadOfflineTestRead(ctx, reader, world.repoId, args)
	if err != nil {
		t.Fatal(err)
	}
	cache := reader.client.mirrorCache()
	store, err := cache.repoStore(world.repoId)
	if err != nil {
		t.Fatal(err)
	}
	pathKey := cache.pathKeyOf(world.repoId, world.refId, args.Path)
	name := cache.versionName(pathKey, info.Version)
	record, err := evsCacheReadJson[map[string]json.RawMessage](store, name)
	if err != nil || record == nil {
		t.Fatalf("original cache record: %v", err)
	}
	delete(*record, "store")
	if err := evsCacheWriteJson(store, name, *record); err != nil {
		t.Fatal(err)
	}

	holder.goAway()
	storageCurrentRemoteTestCloseIdle(handle)
	_, _, err = evsReadOfflineTestRead(ctx, reader, world.repoId, args)
	evsReadOfflineTestRequireOffline(t, "a cached read with no recorded store", err, holder)
	if exists, err := cache.fileExists(world.repoId, name); err != nil || !exists {
		t.Fatalf("old cached record removed after the miss: %v", err)
	}

	holder.comeBack()
	if err := device.RetryStoreHolder(ctx); err != nil {
		t.Fatal(err)
	}
	if _, _, err := evsReadOfflineTestRead(ctx, reader, world.repoId, args); err != nil {
		t.Fatal(err)
	}
	holder.goAway()
	storageCurrentRemoteTestCloseIdle(handle)
	content, info, err := evsReadOfflineTestRead(ctx, reader, world.repoId, args)
	if err != nil || info.Offline == nil || string(content) != "cached content" {
		t.Fatalf("refreshed cached read: %q %+v %v", content, info, err)
	}
	runtime.KeepAlive(device)
}

// A discarded version stays unavailable after the reseeded ref grows past its former head.
func TestEvsReadOfflineRejectsACachedVersionAfterReseedAndRegrowth(t *testing.T) {
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "a.txt", content: []byte("retained")})
	holder := newStorageCurrentRemoteTestHolder(t, world)
	device := newStorageCurrentRemoteTestDevice(t, holder, nil)
	reader := world.reader(t, evsTestId("reader"))
	handle := storageCurrentRemoteTestUse(t, reader, device)
	ctx := t.Context()
	args := &EvsReadArgs{Path: "a.txt", NoWait: true}
	if _, _, err := evsReadOfflineTestRead(ctx, reader, world.repoId, args); err != nil {
		t.Fatal(err)
	}
	pins := reader.client.pins
	retained, ok, err := pins.Pin(world.repoId, world.refId)
	if err != nil || !ok {
		t.Fatalf("retained pin: %v, %v", ok, err)
	}
	world.push(&evsTestChange{path: "a.txt", content: []byte("discarded")})
	_, info, err := evsReadOfflineTestRead(ctx, reader, world.repoId, args)
	if err != nil {
		t.Fatal(err)
	}
	incidentId := evsTestId("reseed incident")
	if err := pins.lowerByReseed(retained, incidentId.Bytes(), reader.clock.Now(), 1); err != nil {
		t.Fatal(err)
	}
	regrown := &EvsPin{RepoId: world.repoId, RefId: world.refId, Version: info.HeadVersion + 1, Chain: [32]byte{2}}
	if err := pins.Raise(regrown); err != nil {
		t.Fatal(err)
	}

	holder.goAway()
	storageCurrentRemoteTestCloseIdle(handle)
	content, _, err := evsReadOfflineTestRead(ctx, reader, world.repoId, &EvsReadArgs{
		Path: args.Path, Version: info.Version, NoWait: true,
	})
	evsReadOfflineTestRequireOffline(t, "an explicit version lost in the reseed", err, holder)
	if len(content) != 0 {
		t.Fatalf("offline read returned the discarded version: %d bytes", len(content))
	}
	runtime.KeepAlive(device)
}

// The device can learn an erasure while reconstructing from sealed cache objects.
func TestEvsReadOfflineRechecksThePinBeforeReturningCachedBytes(t *testing.T) {
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "a.txt", content: []byte("previously verified")})
	holder := newStorageCurrentRemoteTestHolder(t, world)
	device := newStorageCurrentRemoteTestDevice(t, holder, nil)
	reader := world.reader(t, evsTestId("reader"))
	handle := storageCurrentRemoteTestUse(t, reader, device)
	ctx := t.Context()
	args := &EvsReadArgs{Path: "a.txt", NoWait: true}
	if _, _, err := evsReadOfflineTestRead(ctx, reader, world.repoId, args); err != nil {
		t.Fatal(err)
	}
	witness, err := NewEvsClient(reader.client.args)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(witness.Close)
	pin := &EvsPin{RepoId: world.repoId, RefId: EvsErasureRefId(world.repoId), Version: 1, Chain: [32]byte{1}}
	holder.goAway()
	storageCurrentRemoteTestCloseIdle(handle)
	entered, release := holdEvsReadOfflineEvidence(reader.client, "path-drop/")
	defer release()
	done := make(chan error, 1)
	var content []byte
	go func() {
		body, _, err := evsReadOfflineTestRead(ctx, reader, world.repoId, args)
		content = body
		done <- err
	}()
	testSocketAwait(t, entered, "the final cache evidence scan")
	err = witness.pins.Raise(pin)
	release()
	if err != nil {
		t.Fatal(err)
	}
	err = testSocketAwait(t, done, "the cache answer after an erasure")
	evsReadOfflineTestRequireOffline(t, "an erasure learned during the evidence scan", err, holder)
	if len(content) != 0 {
		t.Fatalf("offline read returned %d bytes", len(content))
	}
	runtime.KeepAlive(device)
}

// History has to suppress cached versions even if the holder withholds their entries, including after restart.
func TestEvsReadOfflineRemembersVerifiedDropAfterRestart(t *testing.T) {
	world := newEvsTestDropReadWorld(t, true)
	writer := world.writer
	writer.world.stateLock.Lock()
	dropReply := writer.world.mutatePath
	writer.world.mutatePath = nil
	writer.world.stateLock.Unlock()
	holder := newStorageCurrentRemoteTestHolder(t, writer.server)
	device := newStorageCurrentRemoteTestDevice(t, holder, nil)
	handle := storageCurrentRemoteTestUse(t, world.reader, device)
	ctx := t.Context()
	current := &EvsReadArgs{Path: "notes/plan.md", NoWait: true}
	historical := &EvsReadArgs{Path: current.Path, Version: 3, NoWait: true}
	read := func(client *EvsClient, args *EvsReadArgs) ([]byte, *EvsFileInfo, error) {
		var out bytes.Buffer
		info, err := client.Repo(writer.world.repoId).ReadHead(ctx, args, &out)
		return out.Bytes(), info, err
	}
	for _, args := range []*EvsReadArgs{current, historical} {
		if _, _, err := read(world.reader.client, args); err != nil {
			t.Fatal(err)
		}
	}
	holder.goAway()
	storageCurrentRemoteTestCloseIdle(handle)
	content, info, err := read(world.reader.client, historical)
	if err != nil || info.Offline == nil || len(content) == 0 {
		t.Fatalf("the historical version before the observed drop: %d bytes, %+v, %v", len(content), info, err)
	}

	holder.comeBack()
	if err := device.RetryStoreHolder(ctx); err != nil {
		t.Fatal(err)
	}
	writer.world.stateLock.Lock()
	writer.world.mutatePath = dropReply
	writer.world.stateLock.Unlock()
	world.stateLock.Lock()
	world.withhold = true
	world.serveBody = bytes.Clone(world.body)
	world.serveBody[0] ^= 1
	world.stateLock.Unlock()
	if content, _, err := read(world.reader.client, historical); !errors.Is(err, ErrEvsStatementRefused) || len(content) != 0 {
		t.Fatalf("the tampered DROP: %d bytes, %v", len(content), err)
	}
	holder.goAway()
	storageCurrentRemoteTestCloseIdle(handle)
	if content, info, err := read(world.reader.client, historical); err != nil || info.Offline == nil || len(content) == 0 {
		t.Fatalf("the original cache after a tampered DROP: %d bytes, %+v, %v", len(content), info, err)
	}
	holder.comeBack()
	if err := device.RetryStoreHolder(ctx); err != nil {
		t.Fatal(err)
	}
	world.stateLock.Lock()
	world.serveBody = world.body
	world.stateLock.Unlock()
	if history := world.history(t); len(history.Versions) < 4 || history.Versions[3].State != EvsVersionStateDropped {
		t.Fatalf("the historical version's state: %+v", history.Versions)
	}

	restarted, err := NewEvsClient(world.reader.client.args)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restarted.Close)
	restarted.EnableFormat2Reader()
	if err := restarted.SetStoreEndpoint(handle.Evs()); err != nil {
		t.Fatal(err)
	}
	holder.goAway()
	storageCurrentRemoteTestCloseIdle(handle)
	content, _, err = read(restarted, historical)
	var dropped *EvsDroppedError
	if !errors.As(err, &dropped) || dropped.Drop.DropId != world.dropId || len(content) != 0 {
		t.Fatalf("the historical version after restart: %d bytes, %v", len(content), err)
	}
	if content, info, err := read(restarted, current); err != nil || info.Offline == nil || len(content) == 0 {
		t.Fatalf("the retained head: %d bytes, %+v, %v", len(content), info, err)
	}
	runtime.KeepAlive(device)
}

// One verified history read covers its siblings below the boundary, even when the endpoint switches in flight.
func TestEvsReadOfflineKeepsDropWithTheAnsweringGenesis(t *testing.T) {
	world := newEvsTestDropReadWorld(t, true)
	writer := world.writer
	writer.world.stateLock.Lock()
	dropReply := writer.world.mutatePath
	writer.world.mutatePath = nil
	writer.world.stateLock.Unlock()
	first := newStorageCurrentRemoteTestHolder(t, writer.server)
	firstDevice := newStorageCurrentRemoteTestDevice(t, first, nil)
	firstHandle := storageCurrentRemoteTestUse(t, world.reader, firstDevice)
	second := newStorageCurrentRemoteTestHolder(t, writer.server)
	second.genesis = storageCurrentTestGenesis("another network store")
	secondDevice := newStorageCurrentRemoteTestDevice(t, second, nil)
	ctx := t.Context()
	path := "notes/plan.md"
	read := func(version uint64) ([]byte, *EvsFileInfo, error) {
		return evsReadOfflineTestRead(ctx, world.reader, writer.world.repoId, &EvsReadArgs{Path: path, Version: version, NoWait: true})
	}
	for _, version := range []uint64{2, 3} {
		if _, _, err := read(version); err != nil {
			t.Fatal(err)
		}
	}
	secondHandle := storageCurrentRemoteTestUse(t, world.reader, secondDevice)
	if _, _, err := read(4); err != nil {
		t.Fatal(err)
	}
	if err := world.reader.client.SetStoreEndpoint(firstHandle.Evs()); err != nil {
		t.Fatal(err)
	}

	swapped := make(chan error, 1)
	var swapOnce sync.Once
	writer.world.stateLock.Lock()
	beforeRead := writer.world.beforeRead
	writer.world.mutatePath = dropReply
	writer.world.beforeRead = func(read *protocol.EvsReadRequest) {
		beforeRead(read)
		if paths := read.GetPaths(); len(paths) == 1 && paths[0].GetVersion() == 3 {
			swapOnce.Do(func() { swapped <- world.reader.client.SetStoreEndpoint(secondHandle.Evs()) })
		}
	}
	writer.world.stateLock.Unlock()
	content, _, err := read(3)
	var dropped *EvsDroppedError
	if !errors.As(err, &dropped) || dropped.Drop.DropId != world.dropId || len(content) != 0 {
		t.Fatalf("the read answered by the first genesis: %d bytes, %v", len(content), err)
	}
	if err := testSocketAwait(t, swapped, "the answering holder switching endpoints"); err != nil {
		t.Fatal(err)
	}
	second.goAway()
	storageCurrentRemoteTestCloseIdle(secondHandle)
	if content, info, err := read(4); err != nil || info.Offline == nil || len(content) == 0 {
		t.Fatalf("the second genesis's cached version: %d bytes, %+v, %v", len(content), info, err)
	}
	if err := world.reader.client.SetStoreEndpoint(firstHandle.Evs()); err != nil {
		t.Fatal(err)
	}
	first.goAway()
	storageCurrentRemoteTestCloseIdle(firstHandle)
	content, _, err = read(2)
	if !errors.As(err, &dropped) || dropped.Drop.DropId != world.dropId || len(content) != 0 {
		t.Fatalf("the first genesis's sibling version: %d bytes, %v", len(content), err)
	}
	runtime.KeepAlive(firstDevice)
	runtime.KeepAlive(secondDevice)
}

// Reopens the first path proof in the old flat layout, keeping the authenticated evidence intact.
func evsReadOfflineArchivePathDrop(t *testing.T, world *evsTestDropReadWorld, path string) *evsCacheDropIndex[evsCachedPathDrop] {
	t.Helper()
	writer := world.writer
	source, active := world.reader.client.cacheReadStore()
	if !active {
		t.Fatal("no selected source for the old flat proof")
	}
	cache := world.reader.client.mirrorCache()
	store, err := cache.repoStore(writer.world.repoId)
	if err != nil {
		t.Fatal(err)
	}
	pathKey := cache.pathKeyOf(writer.world.repoId, writer.world.refId, path)
	prefix := cache.dropPrefix("path-drop", writer.world.refId, source, nil, pathKey[:])
	index := &evsCacheDropIndex[evsCachedPathDrop]{store: store, prefix: prefix}
	slot, err := evsCacheReadJson[evsCacheDropIndexEntry[evsCachedPathDrop]](store, index.name(1))
	if err != nil || slot == nil {
		t.Fatalf("the proof to archive in the legacy format: %+v, %v", slot, err)
	}
	if err := evsCacheWriteJson(store, prefix+slot.Key, &slot.Proof); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{prefix + "count", prefix + "key/" + slot.Key, index.name(1)} {
		if err := store.Remove(name); err != nil {
			t.Fatal(err)
		}
	}
	root, err := cache.root()
	if err != nil {
		t.Fatal(err)
	}
	key, err := evsCacheReadJson[evsCacheKeyRecord](root, evsCacheKeyName)
	if err != nil || key == nil {
		t.Fatalf("the existing cache key: %v", err)
	}
	key.IndexedDropLayout = false
	if err := evsCacheWriteJson(root, evsCacheKeyName, key); err != nil {
		t.Fatal(err)
	}
	return index
}

func TestEvsReadOfflineRestoresFlatDropEvidenceAfterInterruptedUpgrade(t *testing.T) {
	world := newEvsTestDropReadWorld(t, true)
	writer := world.writer
	writer.world.stateLock.Lock()
	reveal := writer.world.mutatePath
	writer.world.mutatePath = nil
	writer.world.stateLock.Unlock()
	holder := newStorageCurrentRemoteTestHolder(t, writer.server)
	device := newStorageCurrentRemoteTestDevice(t, holder, nil)
	handle := storageCurrentRemoteTestUse(t, world.reader, device)
	ctx := t.Context()
	path := "notes/plan.md"
	read := func(client *EvsClient, version uint64) ([]byte, error) {
		var out bytes.Buffer
		args := &EvsReadArgs{Path: path, Version: version, NoWait: true}
		_, err := client.Repo(writer.world.repoId).ReadHead(ctx, args, &out)
		return out.Bytes(), err
	}
	if _, err := read(world.reader.client, 2); err != nil {
		t.Fatal(err)
	}
	writer.world.stateLock.Lock()
	writer.world.mutatePath = reveal
	writer.world.stateLock.Unlock()
	if _, err := read(world.reader.client, 3); !errors.Is(err, ErrEvsDropped) {
		t.Fatalf("the observed DROP: %v", err)
	}
	index := evsReadOfflineArchivePathDrop(t, world, path)
	cache := world.reader.client.mirrorCache()
	restarted, err := NewEvsClient(world.reader.client.args)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restarted.Close)
	restarted.EnableFormat2Reader()
	if err := restarted.SetStoreEndpoint(handle.Evs()); err != nil {
		t.Fatal(err)
	}
	var fail atomic.Bool
	fail.Store(true)
	restarted.mirrorCache().component = &evsReadOfflineLegacyFault{SidecarStore: cache.component, fail: &fail}
	holder.goAway()
	storageCurrentRemoteTestCloseIdle(handle)
	content, err := read(restarted, 2)
	evsReadOfflineTestRequireOffline(t, "the interrupted legacy proof upgrade", err, holder)
	if len(content) != 0 || fail.Load() {
		t.Fatalf("the interrupted migration: %d bytes, outstanding fault %t", len(content), fail.Load())
	}
	content, err = read(restarted, 2)
	var dropped *EvsDroppedError
	if !errors.As(err, &dropped) || dropped.Drop.DropId != world.dropId || len(content) != 0 {
		t.Fatalf("the sibling after legacy proof upgrade: %d bytes, %v", len(content), err)
	}
	count, err := index.count()
	if err != nil || count != 1 {
		t.Fatalf("retry changed the proof count to %d: %v", count, err)
	}
	runtime.KeepAlive(device)
}

func TestEvsReadOfflineRechecksDropPublishedBetweenEvidenceScans(t *testing.T) {
	world := newEvsTestDropReadWorld(t, true)
	writer := world.writer
	writer.world.stateLock.Lock()
	dropReply := writer.world.mutatePath
	writer.world.mutatePath = nil
	writer.world.stateLock.Unlock()
	holder := newStorageCurrentRemoteTestHolder(t, writer.server)
	device := newStorageCurrentRemoteTestDevice(t, holder, nil)
	handle := storageCurrentRemoteTestUse(t, world.reader, device)
	ctx := t.Context()
	read := func(client *EvsClient, version uint64) ([]byte, error) {
		var out bytes.Buffer
		args := &EvsReadArgs{Path: "notes/plan.md", Version: version, NoWait: true}
		_, err := client.Repo(writer.world.repoId).ReadHead(ctx, args, &out)
		return out.Bytes(), err
	}
	if _, err := read(world.reader.client, 2); err != nil {
		t.Fatal(err)
	}
	witness, err := NewEvsClient(world.reader.client.args)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(witness.Close)
	witness.EnableFormat2Reader()
	second := newStorageCurrentRemoteTestHolder(t, writer.server)
	witnessDevice := newStorageCurrentRemoteTestDevice(t, second, nil)
	if err := witness.SetStoreEndpoint(witnessDevice.CurrentStore().Evs()); err != nil {
		t.Fatal(err)
	}
	writer.world.stateLock.Lock()
	writer.world.mutatePath = dropReply
	writer.world.stateLock.Unlock()
	holder.goAway()
	storageCurrentRemoteTestCloseIdle(handle)

	entered, release := holdEvsReadOfflineEvidence(world.reader.client, "mirror-drop/")
	defer release()
	done := make(chan error, 1)
	var content []byte
	go func() {
		body, err := read(world.reader.client, 2)
		content = body
		done <- err
	}()
	testSocketAwait(t, entered, "the mirror evidence scan after the path evidence scan")
	if content, err := read(witness, 3); !errors.Is(err, ErrEvsDropped) || len(content) != 0 {
		t.Fatalf("the witness's verified DROP: %d bytes, %v", len(content), err)
	}
	release()
	err = testSocketAwait(t, done, "the in-flight cached read after DROP publication")
	var dropped *EvsDroppedError
	if !errors.As(err, &dropped) || dropped.Drop.DropId != world.dropId || len(content) != 0 {
		t.Fatalf("the offline sibling after publication: %d bytes, %v", len(content), err)
	}
	runtime.KeepAlive(device)
	runtime.KeepAlive(witnessDevice)
}

func TestEvsReadOfflinePendingDropReachesItsCutoffAfterRestart(t *testing.T) {
	world := newEvsTestDropReadWorld(t, false)
	writer := world.writer
	writer.world.stateLock.Lock()
	dropReply := writer.world.mutatePath
	writer.world.mutatePath = nil
	writer.world.stateLock.Unlock()
	holder := newStorageCurrentRemoteTestHolder(t, writer.server)
	device := newStorageCurrentRemoteTestDevice(t, holder, nil)
	handle := storageCurrentRemoteTestUse(t, world.reader, device)
	ctx := t.Context()
	path := "notes/plan.md"
	read := func(client *EvsClient, version uint64) ([]byte, *EvsFileInfo, error) {
		var out bytes.Buffer
		args := &EvsReadArgs{Path: path, Version: version, NoWait: true}
		info, err := client.Repo(writer.world.repoId).ReadHead(ctx, args, &out)
		return out.Bytes(), info, err
	}
	for _, version := range []uint64{2, 3, 6} {
		if _, _, err := read(world.reader.client, version); err != nil {
			t.Fatal(err)
		}
	}
	writer.world.stateLock.Lock()
	writer.world.mutatePath = dropReply
	writer.world.stateLock.Unlock()
	if content, _, err := read(world.reader.client, 3); err != nil || len(content) == 0 {
		t.Fatalf("the observed pending version: %d bytes, %v", len(content), err)
	}

	restarted, err := NewEvsClient(world.reader.client.args)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restarted.Close)
	restarted.EnableFormat2Reader()
	if err := restarted.SetStoreEndpoint(handle.Evs()); err != nil {
		t.Fatal(err)
	}
	holder.goAway()
	storageCurrentRemoteTestCloseIdle(handle)
	history := &protocol.EvsDropHistory{}
	if err := proto.Unmarshal(world.body, history); err != nil {
		t.Fatal(err)
	}
	until := evsTime(history.GetNotBeforeMs()).Sub(world.reader.clock.Now())
	if until <= time.Millisecond {
		t.Fatalf("the pending window ends in %v", until)
	}
	world.reader.clock.advance(until - time.Millisecond)
	if content, info, err := read(restarted, 2); err != nil || info.Offline == nil || len(content) == 0 {
		t.Fatalf("the sibling before cutoff: %d bytes, %+v, %v", len(content), info, err)
	}
	entered, release := holdEvsReadOfflineEvidence(restarted, "path-drop/")
	defer release()
	done := make(chan error, 1)
	var content []byte
	go func() {
		body, _, err := read(restarted, 2)
		content = body
		done <- err
	}()
	testSocketAwait(t, entered, "the sibling's final cache evidence scan")
	world.reader.clock.advance(time.Millisecond)
	release()
	err = testSocketAwait(t, done, "the cache answer at cutoff")
	var dropped *EvsDroppedError
	if !errors.As(err, &dropped) || dropped.Drop.DropId != world.dropId || len(content) != 0 {
		t.Fatalf("the sibling at cutoff: %d bytes, %v", len(content), err)
	}
	if content, info, err := read(restarted, 6); err != nil || info.Offline == nil || len(content) == 0 {
		t.Fatalf("the retained version: %d bytes, %+v, %v", len(content), info, err)
	}
	runtime.KeepAlive(device)
}

// An already verified mirror DROP covers matching offline cache entries even without a dropped-path reply.
func TestEvsReadOfflineAppliesMirrorDropToCacheOnlyVersion(t *testing.T) {
	world := newEvsTestDropReadWorld(t, true)
	writer := world.writer
	writer.world.stateLock.Lock()
	writer.world.mutatePath = nil
	writer.world.stateLock.Unlock()
	if _, err := writer.write(t, "notes/kept.md", []byte("unrelated content")); err != nil {
		t.Fatal(err)
	}
	holder := newStorageCurrentRemoteTestHolder(t, writer.server)
	device := newStorageCurrentRemoteTestDevice(t, holder, nil)
	handle := storageCurrentRemoteTestUse(t, world.reader, device)
	ctx := t.Context()
	historical := &EvsReadArgs{Path: "notes/plan.md", Version: 3, NoWait: true}
	current := &EvsReadArgs{Path: historical.Path, NoWait: true}
	unrelated := &EvsReadArgs{Path: "notes/kept.md", NoWait: true}
	for _, args := range []*EvsReadArgs{historical, current, unrelated} {
		if _, _, err := evsReadOfflineTestRead(ctx, world.reader, writer.world.repoId, args); err != nil {
			t.Fatal(err)
		}
	}
	mirror, err := NewEvsMirror(world.reader.client, writer.world.repoId, DefaultEvsMirrorSettings())
	if err != nil {
		t.Fatal(err)
	}
	if result, err := mirror.Sync(ctx); err != nil || result.MissingCount != 0 {
		t.Fatalf("the verified mirror sync: %+v, %v", result, err)
	}
	// The mirror DROP needs no copy of the older version's bytes in the full mirror.
	records, err := mirror.Store().List(EvsMirrorRecords, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, record := range records {
		if err := mirror.Store().Remove(record); err != nil {
			t.Fatal(err)
		}
	}

	holder.goAway()
	storageCurrentRemoteTestCloseIdle(handle)
	content, _, err := evsReadOfflineTestRead(ctx, world.reader, writer.world.repoId, historical)
	var dropped *EvsDroppedError
	if !errors.As(err, &dropped) || dropped.Drop.DropId != world.dropId || len(content) != 0 {
		t.Fatalf("the cache-only historical version after mirror DROP: %d bytes, %v", len(content), err)
	}
	content, info, err := evsReadOfflineTestRead(ctx, world.reader, writer.world.repoId, current)
	if err != nil || info.Offline == nil || len(content) == 0 {
		t.Fatalf("the retained head: %d bytes, %+v, %v", len(content), info, err)
	}
	content, info, err = evsReadOfflineTestRead(ctx, world.reader, writer.world.repoId, unrelated)
	if err != nil || info.Offline == nil || string(content) != "unrelated content" {
		t.Fatalf("the unrelated file after mirror DROP: %q, %+v, %v", content, info, err)
	}
	runtime.KeepAlive(device)
}

func TestEvsReadOfflineKeepsMirrorDropBeforeAMissingTrailingSegment(t *testing.T) {
	world := newEvsTestDropReadWorld(t, true)
	writer := world.writer
	writer.world.stateLock.Lock()
	writer.world.mutatePath = nil
	writer.world.stateLock.Unlock()
	missingPath := "notes/missing.bin"
	write, err := writer.write(t, missingPath, evsReadWorkingSetContent("trailing mirror segment", 96*1024))
	if err != nil {
		t.Fatal(err)
	}
	missing := evsReadOfflineTestWithholdSegment(t, writer.world, missingPath, write)
	if missing.Version != world.version+1 {
		t.Fatalf("missing segment at %d, want immediately after DROP at %d", missing.Version, world.version)
	}
	holder := newStorageCurrentRemoteTestHolder(t, writer.server)
	device := newStorageCurrentRemoteTestDevice(t, holder, nil)
	handle := storageCurrentRemoteTestUse(t, world.reader, device)
	ctx := t.Context()
	args := &EvsReadArgs{Path: "notes/plan.md", Version: 3, NoWait: true}
	read := func() ([]byte, *EvsFileInfo, error) {
		return evsReadOfflineTestRead(ctx, world.reader, writer.world.repoId, args)
	}
	if _, _, err := read(); err != nil {
		t.Fatal(err)
	}
	mirror, err := NewEvsMirror(world.reader.client, writer.world.repoId, DefaultEvsMirrorSettings())
	if err != nil {
		t.Fatal(err)
	}
	if result, err := mirror.Sync(ctx); err != nil || result.MissingCount == 0 {
		t.Fatalf("the mirror sync with a missing later segment: %+v, %v", result, err)
	}
	evsReadOfflineTestCheckMissingSegment(t, mirror, missing, world.version)
	holder.goAway()
	storageCurrentRemoteTestCloseIdle(handle)
	content, _, err := read()
	var dropped *EvsDroppedError
	if !errors.As(err, &dropped) || dropped.Drop.DropId != world.dropId || len(content) != 0 {
		t.Fatalf("the cached version covered by the completed prefix: %d bytes, %v", len(content), err)
	}

	replacement := newStorageCurrentRemoteTestHolder(t, writer.server)
	replacement.genesis = storageCurrentTestGenesis("compatible mirror history")
	replacementDevice := newStorageCurrentRemoteTestDevice(t, replacement, nil)
	replacementHandle := storageCurrentRemoteTestUse(t, world.reader, replacementDevice)
	if _, _, err := read(); err != nil {
		t.Fatal(err)
	}
	replacement.goAway()
	storageCurrentRemoteTestCloseIdle(replacementHandle)
	// the DROP stands in the new Genesis's history too, and the read through it took what the version held out of the cache;
	// nothing calls the version dropped, since what the mirror proved of the first Genesis is no word of this one's
	if content, info, err := read(); !errors.Is(err, ErrEvsHolderOffline) || errors.Is(err, ErrEvsDropped) || len(content) != 0 {
		t.Fatalf("the version whose DROP a read through the new Genesis applied: %d bytes, %+v, %v", len(content), info, err)
	}
	replacement.comeBack()
	if err := replacementDevice.RetryStoreHolder(ctx); err != nil {
		t.Fatal(err)
	}
	if _, _, err := read(); err != nil {
		t.Fatal(err)
	}
	replacement.goAway()
	storageCurrentRemoteTestCloseIdle(replacementHandle)
	if content, info, err := read(); err != nil || info.Offline == nil || len(content) == 0 {
		t.Fatalf("the newly selected Genesis before mirror proof: %d bytes, %+v, %v", len(content), info, err)
	}
	replacement.comeBack()
	if err := replacementDevice.RetryStoreHolder(ctx); err != nil {
		t.Fatal(err)
	}
	if result, err := mirror.Sync(ctx); err != nil || result.MissingCount == 0 {
		t.Fatalf("the new Genesis attesting the held prefix: %+v, %v", result, err)
	}
	evsReadOfflineTestCheckMissingSegment(t, mirror, missing, world.version)
	replacement.goAway()
	storageCurrentRemoteTestCloseIdle(replacementHandle)
	content, _, err = read()
	if !errors.As(err, &dropped) || dropped.Drop.DropId != world.dropId || len(content) != 0 {
		t.Fatalf("the new Genesis after its own mirror proof: %d bytes, %v", len(content), err)
	}
	runtime.KeepAlive(device)
	runtime.KeepAlive(replacementDevice)
}

// Leaves the signed record readable and withholds one uploaded segment from the exact committed write.
func evsReadOfflineTestWithholdSegment(t *testing.T, world *evsTestWorld, path string, write *EvsWriteResult) EvsMirrorMissing {
	t.Helper()
	world.stateLock.Lock()
	defer world.stateLock.Unlock()
	state := world.paths[path]
	if write == nil || state == nil || state.newest != write.PathVersion {
		t.Fatalf("no matching write for %q: %+v", path, write)
	}
	// A new path on a nonempty ref starts above the ref's base version.
	version := state.versions[write.PathVersion]
	if version == nil || version.commitVersion != write.Version || !bytes.Equal(version.pushId, write.PushId.Bytes()) {
		t.Fatalf("no matching committed version of %q: %+v", path, write)
	}
	entry := &protocol.EvsEntryVersion{}
	if err := proto.Unmarshal(version.entryBytes, entry); err != nil {
		t.Fatal(err)
	}
	if entry.GetVersion() != write.PathVersion || !bytes.Equal(entry.GetPushId(), write.PushId.Bytes()) {
		t.Fatalf("entry for %q disagrees with its write: %+v", path, write)
	}
	for _, locator := range entry.GetChain() {
		if protocol.EvsLocatorKind(locator.GetKind()) != protocol.EvsLocatorKind_EVS_LOCATOR_SEGMENT || locator.GetStaged() {
			continue
		}
		id := string(locator.GetId())
		if len(world.segments[id]) == 0 || world.collectedIds[id] {
			t.Fatalf("the segment of %q was unavailable before the fault", path)
		}
		name, err := EvsMirrorSegmentKey(locator.GetId()).Name()
		if err != nil {
			t.Fatal(err)
		}
		if world.collectedIds == nil {
			world.collectedIds = map[string]bool{}
		}
		world.collectedIds[id] = true
		return EvsMirrorMissing{Family: EvsMirrorSegments, Name: name, RefId: world.refId, Version: write.Version}
	}
	t.Fatal("the push introduced no unstaged segment")
	return EvsMirrorMissing{}
}

// Checks the persisted hole and the complete content prefix separately from the verified DROP evidence.
func evsReadOfflineTestCheckMissingSegment(t *testing.T, mirror *EvsMirror, missing EvsMirrorMissing, prefix uint64) {
	t.Helper()
	state, err := mirror.loadState()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(state.Missing, func(item *EvsMirrorMissing) bool { return item != nil && *item == missing }) {
		t.Fatalf("the mirror did not record the withheld segment: %+v", missing)
	}
	if ref, ok, err := mirror.Store().Ref(missing.RefId); err != nil || !ok || ref.Version != prefix {
		t.Fatalf("the completed mirror prefix before the missing segment: %+v, %v, %v, want %d", ref, ok, err, prefix)
	}
}

func TestEvsReadOfflineKeepsMirrorDropAfterAMissingEarlierSegment(t *testing.T) {
	missingPath := "notes/missing.bin"
	var write *EvsWriteResult
	world := newEvsTestDropReadWorldWithEarlierWrite(t, true, func(writer *evsTestWriter) {
		var err error
		write, err = writer.write(t, missingPath, evsReadWorkingSetContent("earlier mirror segment", 96*1024))
		if err != nil {
			t.Fatal(err)
		}
	})
	writer := world.writer
	writer.world.stateLock.Lock()
	writer.world.mutatePath = nil
	writer.world.stateLock.Unlock()
	missing := evsReadOfflineTestWithholdSegment(t, writer.world, missingPath, write)
	if missing.Version+1 != world.version {
		t.Fatalf("missing segment at %d, want immediately before DROP at %d", missing.Version, world.version)
	}
	holder := newStorageCurrentRemoteTestHolder(t, writer.server)
	device := newStorageCurrentRemoteTestDevice(t, holder, nil)
	handle := storageCurrentRemoteTestUse(t, world.reader, device)
	ctx := t.Context()
	args := &EvsReadArgs{Path: "notes/plan.md", Version: 3, NoWait: true}
	read := func() ([]byte, *EvsFileInfo, error) {
		return evsReadOfflineTestRead(ctx, world.reader, writer.world.repoId, args)
	}
	if _, _, err := read(); err != nil {
		t.Fatal(err)
	}
	mirror, err := NewEvsMirror(world.reader.client, writer.world.repoId, DefaultEvsMirrorSettings())
	if err != nil {
		t.Fatal(err)
	}
	if result, err := mirror.Sync(ctx); err != nil || result.MissingCount == 0 {
		t.Fatalf("the mirror sync with a missing earlier segment: %+v, %v", result, err)
	}
	evsReadOfflineTestCheckMissingSegment(t, mirror, missing, missing.Version-1)
	holder.goAway()
	storageCurrentRemoteTestCloseIdle(handle)
	content, _, err := read()
	var dropped *EvsDroppedError
	if !errors.As(err, &dropped) || dropped.Drop.DropId != world.dropId || len(content) != 0 {
		t.Fatalf("the DROP independent of the earlier segment: %d bytes, %v", len(content), err)
	}
	runtime.KeepAlive(device)
}

func TestEvsReadOfflineKeepsAHistoryDropCancelledByTheVerifiedMirror(t *testing.T) {
	world := newEvsTestDropReadWorld(t, false)
	writer := world.writer
	writer.world.stateLock.Lock()
	dropReply := writer.world.mutatePath
	writer.world.mutatePath = nil
	writer.world.stateLock.Unlock()
	var omit atomic.Uint64
	holder := newStorageCurrentRemoteTestHolder(t, evsReadOfflineTestWithoutRecord(writer.server, &omit))
	device := newStorageCurrentRemoteTestDevice(t, holder, nil)
	handle := storageCurrentRemoteTestUse(t, world.reader, device)
	ctx := t.Context()
	args := &EvsReadArgs{Path: "notes/plan.md", Version: 3, NoWait: true}
	read := func() ([]byte, *EvsFileInfo, error) {
		return evsReadOfflineTestRead(ctx, world.reader, writer.world.repoId, args)
	}
	if _, _, err := read(); err != nil {
		t.Fatal(err)
	}
	writer.world.stateLock.Lock()
	writer.world.mutatePath = dropReply
	writer.world.stateLock.Unlock()
	if _, _, err := read(); err != nil {
		t.Fatal(err)
	}
	statement, err := ParseEvsStatementFormat2(world.statement)
	if err != nil {
		t.Fatal(err)
	}
	history := &protocol.EvsDropHistory{}
	if err := proto.Unmarshal(world.body, history); err != nil {
		t.Fatal(err)
	}
	world.server.stateLock.Lock()
	world.server.drops = []*protocol.EvsDropStatus{{
		DropId: world.dropId.Bytes(), RefId: writer.world.refId.Bytes(), PushId: statement.Push.GetPushId(), Version: world.version,
		NotBeforeMs: history.GetNotBeforeMs(), State: protocol.EvsDropState_EVS_DROP_PENDING,
	}}
	world.server.stateLock.Unlock()
	gap, err := writer.write(t, "notes/gap.txt", []byte("unrelated signed record"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.repo.CancelDrop(ctx, &EvsCancelDropArgs{DropId: world.dropId}); err != nil {
		t.Fatal(err)
	}
	omit.Store(gap.Version)
	mirror, err := NewEvsMirror(world.reader.client, writer.world.repoId, DefaultEvsMirrorSettings())
	if err != nil {
		t.Fatal(err)
	}
	if result, err := mirror.Sync(ctx); err != nil || result.MissingCount == 0 {
		t.Fatalf("the verified mirror sync of the cancel: %+v, %v", result, err)
	}
	if ref, ok, err := mirror.Store().Ref(writer.world.refId); err != nil || !ok || ref.Version != gap.Version-1 {
		t.Fatalf("the physical mirror before the missing record: %+v, %v, %v", ref, ok, err)
	}
	holder.goAway()
	storageCurrentRemoteTestCloseIdle(handle)
	world.reader.clock.advance(evsTime(history.GetNotBeforeMs()).Sub(world.reader.clock.Now()))
	if content, info, err := read(); err != nil || info.Offline == nil || len(content) == 0 {
		t.Fatalf("the cancelled history DROP at its former cutoff: %d bytes, %+v, %v", len(content), info, err)
	}
	cache := world.reader.client.mirrorCache()
	source, active := world.reader.client.cacheReadStore()
	if !active {
		t.Fatal("no source for the verified cancel")
	}
	store, err := cache.repoStore(writer.world.repoId)
	if err != nil {
		t.Fatal(err)
	}
	prefix := cache.dropPrefix("drop-cancel", writer.world.refId, source, nil, nil)
	name := prefix + world.dropId.String() + "/" + strconv.FormatUint(world.version, 10)
	cancel, err := evsCacheReadJson[evsCachedMirrorCancel](store, name)
	if err != nil || cancel == nil {
		t.Fatalf("the verified cancel: %+v, %v", cancel, err)
	}
	cached := &evsCachedVersion{refId: writer.world.refId, store: source}
	wrongTarget := world.version - 1
	wrongName := prefix + world.dropId.String() + "/" + strconv.FormatUint(wrongTarget, 10)
	if err := evsCacheWriteJson(store, wrongName, cancel); err != nil {
		t.Fatal(err)
	}
	wrong := &EvsDropState{DropId: world.dropId, DropVersion: wrongTarget}
	if cancelled, err := cache.cacheDropCancelled(ctx, store, writer.world.repoId, cached, wrong, world.reader.client, cancel.TargetSha256); cancelled || err != nil {
		t.Fatalf("the authenticated cancel under another target's version: %v, %v", cancelled, err)
	}
	sealed := store.(*sealedStore)
	path, err := sealed.networkPath(name)
	if err != nil {
		t.Fatal(err)
	}
	backend := sealed.instance.backend
	path = networkFilePath(*sealed.networkId, path)
	raw := readBackend(t, backend, path)
	raw[len(raw)-1] ^= 1
	putBackendFile(t, backend, path, raw)
	for _, version := range []uint64{0, world.version} {
		drop := &EvsDropState{DropId: world.dropId, DropVersion: version}
		if cancelled, err := cache.cacheDropCancelled(ctx, store, writer.world.repoId, cached, drop, world.reader.client, cancel.TargetSha256); cancelled || err == nil {
			t.Fatalf("damaged cancel of DROP at version %d: %v, %v", version, cancelled, err)
		}
	}
	content, _, err := read()
	evsReadOfflineTestRequireOffline(t, "a cancel whose sealed body was damaged", err, holder)
	if len(content) != 0 {
		t.Fatalf("the damaged cancel reopened %d bytes", len(content))
	}
	cancel.Source.GenesisSha256[0] ^= 1
	if err := evsCacheWriteJson(store, name, cancel); err != nil {
		t.Fatal(err)
	}
	content, _, err = read()
	if !errors.Is(err, ErrEvsDropped) || len(content) != 0 {
		t.Fatalf("the cancel bound to another Genesis: %d bytes, %v", len(content), err)
	}
	runtime.KeepAlive(device)
}

// Drops one request for a batch record while leaving the signed log and all other records intact.
func evsReadOfflineTestWithoutRecord(handler http.Handler, omit *atomic.Uint64) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if version := omit.Load(); version != 0 && r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/read") {
			body, err := io.ReadAll(r.Body)
			ask := &protocol.EvsReadRequest{}
			if err != nil || proto.Unmarshal(body, ask) != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			ask.Pushes = slices.DeleteFunc(ask.Pushes, func(push *protocol.EvsReadPush) bool {
				return push.GetVersion() == version
			})
			body, err = proto.Marshal(ask)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			r.ContentLength = int64(len(body))
		}
		handler.ServeHTTP(w, r)
	})
}

func TestEvsCacheDropIndexKeepsInterruptedSlots(t *testing.T) {
	index := &evsCacheDropIndex[uint64]{store: newEvsTestStore(t), prefix: "test-drop-index/"}
	if err := index.keep("first", func(*uint64) uint64 { return 1 }); err != nil {
		t.Fatal(err)
	}
	orphan := &evsCacheDropIndexEntry[uint64]{Key: "interrupted", Proof: 2}
	if err := evsCacheWriteJson(index.store, index.name(2), orphan); err != nil {
		t.Fatal(err)
	}
	check := func(want ...uint64) {
		t.Helper()
		var got []uint64
		for entry, err := range index.entries {
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, entry.Proof)
		}
		if !slices.Equal(got, want) {
			t.Fatalf("the indexed proofs: %v, expected %v", got, want)
		}
	}
	check(1, 2)
	if err := index.keep("later", func(*uint64) uint64 { return 3 }); err != nil {
		t.Fatal(err)
	}
	if err := index.keep("first", func(previous *uint64) uint64 { return *previous + 3 }); err != nil {
		t.Fatal(err)
	}
	check(4, 2, 3)
	if err := index.store.Remove(index.prefix + "count"); err != nil {
		t.Fatal(err)
	}
	check(4, 2, 3)
	if err := index.keep("interrupted", func(previous *uint64) uint64 { return *previous + 5 }); err != nil {
		t.Fatal(err)
	}
	check(4, 7, 3)
	if err := index.store.Remove(index.name(2)); err != nil {
		t.Fatal(err)
	}
	for _, err := range index.entries {
		if errors.Is(err, ErrSidecarStoreFailed) {
			return
		}
	}
	t.Fatal("the cache dropped an indexed proof without reporting a missing slot")
}

func TestEvsCacheDropUsesOneKeyAcrossConcurrentClients(t *testing.T) {
	component := newEvsTestStore(t)
	first := &evsMirrorCache{component: component, settings: DefaultEvsSettings()}
	second := &evsMirrorCache{component: component, settings: DefaultEvsSettings()}
	start := make(chan struct{})
	done := make(chan error, 2)
	for _, cache := range []*evsMirrorCache{first, second} {
		go func() {
			<-start
			cache.lock.Lock()
			defer cache.lock.Unlock()
			done <- cache.loadWithLock()
		}()
	}
	close(start)
	for range 2 {
		if err := testSocketAwait(t, done, "the concurrently opened cache"); err != nil {
			t.Fatal(err)
		}
	}
	if len(first.key) != 32 || !bytes.Equal(first.key, second.key) {
		t.Fatal("the clients retained different cache evidence keys")
	}
}

// Written segments stay cached: a version this device wrote and read back reads away from the holder from the
// segment it uploaded, held whole, with no range of it copied again.
func TestEvsReadOfflineServesAWrittenSegmentWhole(t *testing.T) {
	writer := newEvsTestWriter(t)
	holder := newStorageCurrentRemoteTestHolder(t, writer.server)
	device := newStorageCurrentRemoteTestDevice(t, holder, nil)
	handle := storageCurrentRemoteTestUse(t, writer.test, device)
	large := evsTestEdited("large", 256*1024)
	if _, err := writer.write(t, "docs/large.bin", large); err != nil {
		t.Fatal(err)
	}
	store, err := writer.test.client.mirrorCache().repoStore(writer.world.repoId)
	if err != nil {
		t.Fatal(err)
	}
	segments, err := store.List(evsCacheSegmentDirectory)
	if err != nil || len(segments) == 0 {
		t.Fatalf("the written segments cached %v, %v", segments, err)
	}
	usage, err := writer.test.client.CacheUsage()
	if err != nil || usage.PinnedByteCount != 0 || usage.FileCount != len(segments) {
		t.Fatalf("written segments are clean: %+v %v", usage, err)
	}
	ctx := t.Context()
	content, _, err := evsReadOfflineTestRead(ctx, writer.test, writer.world.repoId, &EvsReadArgs{Path: "docs/large.bin"})
	if err != nil || !bytes.Equal(content, large) {
		t.Fatalf("read back: %d bytes, %v", len(content), err)
	}
	if ranges, err := store.List(evsCacheRangeDirectory); err != nil || len(ranges) != 0 {
		t.Fatalf("a range of a segment held whole was copied: %v %v", ranges, err)
	}
	holder.goAway()
	storageCurrentRemoteTestCloseIdle(handle)
	content, info, err := evsReadOfflineTestRead(ctx, writer.test, writer.world.repoId, &EvsReadArgs{Path: "docs/large.bin", NoWait: true})
	if err != nil || !bytes.Equal(content, large) || info.Offline == nil {
		t.Fatalf("away: %d bytes, %+v, %v", len(content), info, err)
	}
}

// An inline record is content the cache evicts as any, cut from its version's entry, whose statement and entry the read
// record pins: past the cap the record goes and its version stays, and the read, the cache lacking the record, answers
// EVS_HOLDER_OFFLINE to a caller that will not wait; read again from the holder, the version is cached whole again.
func TestEvsReadOfflineEvictsAnInlineRecordAndKeepsItsStatement(t *testing.T) {
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "a.txt", content: []byte("inline content")})
	holder := newStorageCurrentRemoteTestHolder(t, world)
	device := newStorageCurrentRemoteTestDevice(t, holder, nil)
	reader := world.reader(t, evsTestId("reader"))
	handle := storageCurrentRemoteTestUse(t, reader, device)
	ctx := t.Context()
	if _, _, err := evsReadOfflineTestRead(ctx, reader, world.repoId, &EvsReadArgs{Path: "a.txt"}); err != nil {
		t.Fatal(err)
	}
	store, err := reader.client.mirrorCache().repoStore(world.repoId)
	if err != nil {
		t.Fatal(err)
	}
	files := func(directory string) []SidecarStoreEntry {
		t.Helper()
		listed, err := store.List(directory)
		if err != nil {
			t.Fatal(err)
		}
		return listed
	}
	read := func(name string) []byte {
		t.Helper()
		reader, err := store.Open(name)
		if err != nil {
			t.Fatal(err)
		}
		defer reader.Close()
		data, err := io.ReadAll(reader)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	inline, versions := files(evsCacheInlineDirectory), files(evsCacheVersionDirectory)
	if len(inline) != 1 || len(versions) != 1 {
		t.Fatalf("the cache holds inline records %v and versions %v", inline, versions)
	}
	// the version's stored entry holds no inline body, and says where it lay
	body := read(inline[0].Name)
	record := &evsCachedVersionRecord{}
	if err := json.Unmarshal(read(versions[0].Name), record); err != nil {
		t.Fatal(err)
	}
	if len(record.Inline) != 1 || record.Inline[0].Name != inline[0].Name || record.Inline[0].Length != len(body) ||
		bytes.Contains(record.Entry, body) {
		t.Fatalf("the stored version %+v", record.Inline)
	}

	holder.goAway()
	storageCurrentRemoteTestCloseIdle(handle)
	if content, info, err := evsReadOfflineTestRead(ctx, reader, world.repoId, &EvsReadArgs{Path: "a.txt", NoWait: true}); err != nil || string(content) != "inline content" || info.Offline == nil {
		t.Fatalf("away: %q %+v %v", content, info, err)
	}
	// the smallest cap: the inline record goes, the version's statement and entry stay
	if err := reader.client.SetCacheCap(1); err != nil {
		t.Fatal(err)
	}
	if inline, versions := files(evsCacheInlineDirectory), files(evsCacheVersionDirectory); len(inline) != 0 || len(versions) != 1 {
		t.Fatalf("past the cap: inline records %v, versions %v", inline, versions)
	}
	usage, err := reader.client.CacheUsage()
	if err != nil || usage.FileCount != 1 || usage.PinnedByteCount != usage.ByteCount {
		t.Fatalf("past the cap %+v, %v", usage, err)
	}
	_, _, err = evsReadOfflineTestRead(ctx, reader, world.repoId, &EvsReadArgs{Path: "a.txt", NoWait: true})
	evsReadOfflineTestRequireOffline(t, "a version whose inline record was evicted", err, holder)
	// the holder back: read from it, and cached whole again
	if err := reader.client.SetCacheCap(0); err != nil {
		t.Fatal(err)
	}
	holder.comeBack()
	if err := device.RetryStoreHolder(ctx); err != nil {
		t.Fatal(err)
	}
	if content, info, err := evsReadOfflineTestRead(ctx, reader, world.repoId, &EvsReadArgs{Path: "a.txt"}); err != nil || string(content) != "inline content" || info.Offline != nil {
		t.Fatalf("from the holder again: %q %+v %v", content, info, err)
	}
	if inline := files(evsCacheInlineDirectory); len(inline) != 1 {
		t.Fatalf("read again, inline records %v", inline)
	}
}

// Pro and Team unchanged: a client of the hosted store caches nothing and reads nothing from a cache.
func TestEvsReadOfflineLeavesTheHostedStoreAlone(t *testing.T) {
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "a.txt", content: []byte("hosted"), segment: true})
	reader := world.reader(t, evsTestId("reader"))
	content, info, err := evsReadOfflineTestRead(t.Context(), reader, world.repoId, &EvsReadArgs{Path: "a.txt"})
	if err != nil || string(content) != "hosted" || info.Offline != nil {
		t.Fatalf("a hosted read: %q %+v %v", content, info, err)
	}
	usage, err := reader.client.CacheUsage()
	if err != nil || usage.Active || usage.FileCount != 0 || usage.ByteCount != 0 {
		t.Fatalf("a hosted client's cache %+v %v", usage, err)
	}
	if _, ok := reader.client.cacheHolder(); ok {
		t.Fatal("a hosted client caches")
	}
	// a mirror sync's look in the cache, a cap and the person's questions make nothing on the hosted store
	if err := reader.client.SetCacheCap(1); err != nil {
		t.Fatal(err)
	}
	if moved, err := reader.client.cacheMoveSegment(world.repoId, bytes.Repeat([]byte{1}, 32), func(io.Reader) error {
		return errors.New("nothing to move")
	}); moved || err != nil {
		t.Fatalf("a hosted sync's move: %v %v", moved, err)
	}
	if kept, err := reader.client.CacheKeptOffline(world.repoId); kept || err != nil {
		t.Fatalf("kept offline on the hosted store: %v %v", kept, err)
	}
	if err := reader.client.cacheDeliveredSegment(world.repoId, bytes.Repeat([]byte{1}, 32)); err != nil {
		t.Fatal(err)
	}
	if usage, err := reader.client.CacheUsage(); err != nil || usage.CapByteCount != 1 || usage.FileCount != 0 {
		t.Fatalf("a hosted client's cache %+v %v", usage, err)
	}
	mirrors, err := reader.client.args.Store.Directory(evsMirrorDirectory, "")
	if err != nil {
		t.Fatal(err)
	}
	if files, err := mirrors.List(""); err != nil || len(files) != 0 {
		t.Fatalf("the hosted store's mirror directory holds %v, %v", files, err)
	}
}

// An adapter that exposes only the ordinary SidecarStore contract, even under Directory.
type evsReadOfflineAdapter struct {
	SidecarStore
}

func (self *evsReadOfflineAdapter) Directory(name, class string) (SidecarStore, error) {
	store, err := self.SidecarStore.Directory(name, class)
	if err != nil {
		return nil, err
	}
	return &evsReadOfflineAdapter{SidecarStore: store}, nil
}

// A client with an independent adapter handle to the same physical store.
func evsReadOfflineAdapterClient(t *testing.T, source *EvsClient) *EvsClient {
	t.Helper()
	args := *source.args
	args.Store = &evsReadOfflineAdapter{SidecarStore: args.Store}
	client, err := NewEvsClient(&args)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	return client
}

// Identity may run arbitrary application code. Replacing the endpoint with the same store or a
// sibling handle's ERASE from that callback must take effect before any plaintext is released.
func TestEvsReadOfflineRevalidatesAfterIdentity(t *testing.T) {
	for _, change := range []string{"endpoint", "erasure"} {
		func(t *testing.T) {
			ctx := t.Context()
			world := newEvsTestWorld(t)
			world.push(&evsTestChange{path: "a.txt", content: []byte("private")})
			holder := newStorageCurrentRemoteTestHolder(t, world)
			device := newStorageCurrentRemoteTestDevice(t, holder, nil)
			reader := world.reader(t, evsTestId("reader"))
			witness := evsReadOfflineAdapterClient(t, reader.client)
			reader.client = evsReadOfflineAdapterClient(t, reader.client)
			handle := storageCurrentRemoteTestUse(t, reader, device)
			args := &EvsReadArgs{Path: "a.txt", NoWait: true}
			if _, _, err := evsReadOfflineTestRead(ctx, reader, world.repoId, args); err != nil {
				t.Fatal(err)
			}
			holder.goAway()
			storageCurrentRemoteTestCloseIdle(handle)
			entered, release := holdEvsReadOfflineEvidence(reader.client, "mirror-drop/")
			defer release()
			var armed atomic.Bool
			var callbackErr error
			identity := reader.client.args.Identity
			reader.client.args.Identity = func() *SidecarIdentity {
				if armed.Swap(false) {
					switch change {
					case "endpoint":
						callbackErr = reader.client.SetStoreEndpoint(handle.Evs())
					case "erasure":
						callbackErr = witness.pins.Raise(&EvsPin{
							RepoId: world.repoId, RefId: EvsErasureRefId(world.repoId), Version: 1, Chain: [32]byte{1},
						})
					}
				}
				return identity()
			}
			var content []byte
			done := make(chan error, 1)
			go func() {
				body, _, err := evsReadOfflineTestRead(ctx, reader, world.repoId, args)
				content = body
				done <- err
			}()
			testSocketAwait(t, entered, "the final DROP scan")
			armed.Store(true)
			release()
			err := testSocketAwait(t, done, "a reentrant identity callback")
			if armed.Load() || callbackErr != nil {
				t.Fatalf("identity callback outstanding %t, error %v", armed.Load(), callbackErr)
			}
			evsReadOfflineTestRequireOffline(t, "a change during the identity callback", err, holder)
			if len(content) != 0 {
				t.Fatalf("the offline reader released %d bytes", len(content))
			}
			runtime.KeepAlive(device)
		}(t)
	}
}

// A legacy guard named the content statement but had no reseed scope. The replacement
// history can retain that very statement while losing the later, unplaced DROP.
func TestEvsReadOfflineRewarmsExactGuardAfterReseed(t *testing.T) {
	ctx := t.Context()
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "a.txt", content: []byte("retained")})
	holder := newStorageCurrentRemoteTestHolder(t, world)
	device := newStorageCurrentRemoteTestDevice(t, holder, nil)
	reader := world.reader(t, evsTestId("reader"))
	handle := storageCurrentRemoteTestUse(t, reader, device)
	args := &EvsReadArgs{Path: "a.txt", NoWait: true}
	read := func() ([]byte, *EvsFileInfo, error) {
		return evsReadOfflineTestRead(ctx, reader, world.repoId, args)
	}
	if _, _, err := read(); err != nil {
		t.Fatal(err)
	}
	pins := reader.client.pins
	original, ok, err := pins.Pin(world.repoId, world.refId)
	if err != nil || !ok {
		t.Fatalf("the first pin: %v, %v", ok, err)
	}
	world.push(&evsTestChange{path: "other.txt", content: []byte("lost")})
	if _, info, err := read(); err != nil || info.HeadVersion <= original.Version {
		t.Fatalf("the later read: %+v, %v", info, err)
	}
	cache := reader.client.mirrorCache()
	cached, _, err := cache.versionWithLock(world.repoId, world.refId, args.Path, 1)
	if err != nil || cached == nil {
		t.Fatalf("the retained version: %v", err)
	}
	store, err := cache.repoStore(world.repoId)
	if err != nil {
		t.Fatal(err)
	}
	name := cache.dropName(world.repoId, world.refId, args.Path, 1, EvsStatementSha256(cached.statement), cached.store)
	if err := evsCacheWriteJson(store, name, &EvsDropState{DropId: evsTestId("lost DROP")}); err != nil {
		t.Fatal(err)
	}
	holder.goAway()
	storageCurrentRemoteTestCloseIdle(handle)
	if content, _, err := read(); !errors.Is(err, ErrEvsDropped) || len(content) != 0 {
		t.Fatalf("the original history: %d bytes, %v", len(content), err)
	}
	incident := evsTestId("replacement")
	if err := pins.lowerByReseed(original, incident.Bytes(), reader.clock.Now(), 1); err != nil {
		t.Fatal(err)
	}
	if content, _, err := read(); !errors.Is(err, ErrEvsHolderOffline) || len(content) != 0 {
		t.Fatalf("before re-verification: %d bytes, %v", len(content), err)
	}
	holder.comeBack()
	if err := device.RetryStoreHolder(ctx); err != nil {
		t.Fatal(err)
	}
	if _, _, err := read(); err != nil {
		t.Fatal(err)
	}
	holder.goAway()
	storageCurrentRemoteTestCloseIdle(handle)
	if content, info, err := read(); err != nil || info.Offline == nil || string(content) != "retained" {
		t.Fatalf("the new verified history: %d bytes, %+v, %v", len(content), info, err)
	}
	runtime.KeepAlive(device)
}

// The same content and unmarked historical reply occur on both sides of a real DROP.
// Only a complete signed prefix can distinguish losing the DROP from retaining it.
func TestEvsReadOfflineChecksReseedPrefixForLegacyExactGuard(t *testing.T) {
	for _, scenario := range []string{"retained", "discarded"} {
		func(t *testing.T) {
			ctx := t.Context()
			var prefix *evsTestWorldSnapshot
			world := newEvsTestDropReadWorldWithEarlierWrite(t, true, func(writer *evsTestWriter) {
				prefix = writer.world.snapshot()
			})
			writer, reader := world.writer, world.reader
			repoId, refId := writer.world.repoId, writer.world.refId
			if scenario == "retained" {
				prefix = writer.world.snapshot()
			}
			writer.world.stateLock.Lock()
			reply := writer.world.mutatePath
			writer.world.mutatePath = nil
			writer.world.stateLock.Unlock()
			if _, err := writer.write(t, "tail.txt", []byte("lost in either reseed")); err != nil {
				t.Fatal(err)
			}
			holder := newStorageCurrentRemoteTestHolder(t, writer.server)
			device := newStorageCurrentRemoteTestDevice(t, holder, nil)
			handle := storageCurrentRemoteTestUse(t, reader, device)
			args := &EvsReadArgs{Path: "notes/plan.md", Version: 3, NoWait: true}
			read := func() ([]byte, *EvsFileInfo, error) {
				return evsReadOfflineTestRead(ctx, reader, repoId, args)
			}
			original, info, err := read()
			if err != nil || len(original) == 0 || info.HeadVersion <= world.version {
				t.Fatalf("the original history: %d bytes, %+v, %v", len(original), info, err)
			}
			writer.world.stateLock.Lock()
			writer.world.mutatePath = reply
			writer.world.stateLock.Unlock()
			var dropped *EvsDroppedError
			if content, _, err := read(); !errors.As(err, &dropped) || dropped.Drop.DropId != world.dropId || len(content) != 0 {
				t.Fatalf("the original DROP: %d bytes, %v", len(content), err)
			}
			cache := reader.client.mirrorCache()
			cached, _, err := cache.versionWithLock(repoId, refId, args.Path, 3)
			if err != nil || cached == nil {
				t.Fatalf("the original cached version: %v", err)
			}
			store, err := cache.repoStore(repoId)
			if err != nil {
				t.Fatal(err)
			}
			name := cache.dropName(repoId, refId, args.Path, 3, EvsStatementSha256(cached.statement), cached.store)
			if err := evsCacheWriteJson(store, name, &dropped.Drop); err != nil {
				t.Fatal(err)
			}
			writer.world.stateLock.Lock()
			writer.world.mutatePath = nil
			writer.world.stateLock.Unlock()
			writer.world.restore(prefix)
			version, chain := writer.world.head()
			reseed, err := SignEvsReseed(writer.world.signer.sign, repoId, refId, version, chain, []byte("replacement"))
			if err != nil {
				t.Fatal(err)
			}
			if err := reader.client.verifier.AcceptReseed(reseed, repoId, refId, writer.world.headSummaryNow()); err != nil {
				t.Fatal(err)
			}
			// The reply hides the DROP even in the retained case. Do not let this read rewarm
			// the cache until the prefix between the content and the new pin has been proven.
			if content, _, err := read(); err != nil || !bytes.Equal(content, original) {
				t.Fatalf("the ordinary historical reply: %d bytes, %v", len(content), err)
			}
			holder.goAway()
			storageCurrentRemoteTestCloseIdle(handle)
			if content, _, err := read(); !errors.Is(err, ErrEvsHolderOffline) || len(content) != 0 {
				t.Fatalf("the unproven prefix: %d bytes, %v", len(content), err)
			}
			holder.comeBack()
			if err := device.RetryStoreHolder(ctx); err != nil {
				t.Fatal(err)
			}
			mirror, err := NewEvsMirror(reader.client, repoId, nil)
			if err != nil {
				t.Fatal(err)
			}
			if result, err := mirror.Sync(ctx); err != nil || result.MissingCount != 0 {
				t.Fatalf("the replacement prefix: %+v, %v", result, err)
			}
			if _, _, err := read(); err != nil {
				t.Fatal(err)
			}
			holder.goAway()
			storageCurrentRemoteTestCloseIdle(handle)
			content, info, err := read()
			if scenario == "retained" {
				if len(content) != 0 || (!errors.Is(err, ErrEvsHolderOffline) && !errors.Is(err, ErrEvsDropped)) {
					t.Fatalf("the surviving DROP: %d bytes, %v", len(content), err)
				}
			} else if err != nil || info.Offline == nil || !bytes.Equal(content, original) {
				t.Fatalf("the proven loss: %d bytes, %+v, %v", len(content), info, err)
			}
			runtime.KeepAlive(device)
		}(t)
	}
}

// What an earlier build's drop notes need of the held history is read through a mirror over the cache's own store. The
// store stays a cache: it goes on evicting, and a drop applied to it takes its copies.
func TestEvsReadOfflineKeepsTheCacheACacheOverOldDropNotes(t *testing.T) {
	type reading struct {
		cache  *evsMirrorCache
		store  SidecarStore
		client *EvsClient
		repoId Id
		dropId Id
		cached *evsCachedVersion
	}
	for what, read := range map[string]func(ctx context.Context, on *reading) error{
		"a guard without its drop's digest": func(ctx context.Context, on *reading) error {
			replaced := *on.cached
			replaced.reseedId = evsTestId("replacement").Bytes()
			statement, err := ParseEvsStatementFormat2(replaced.statement)
			if err != nil {
				return err
			}
			head := &EvsVerifiedHead{RepoId: on.repoId, RefId: replaced.refId, Version: replaced.headVersion, Chain: replaced.headChain}
			absent, err := on.cache.excludesLegacyDrop(ctx, on.store, on.client, head, &replaced, statement, on.dropId)
			if absent {
				t.Error("a history the store lacks proved the drop gone")
			}
			return err
		},
		"a cancel's empty marker": func(ctx context.Context, on *reading) error {
			cancel, err := on.cache.upgradeCacheCancel(ctx, on.store, on.repoId, on.cached, on.client, on.dropId, on.cached.headVersion-1, &evsCachedMirrorCancel{})
			if cancel != nil || !errors.Is(err, ErrEvsMirrorRecordInvalid) {
				t.Errorf("a cancel out of a history the store lacks: %+v, %v", cancel, err)
			}
			return nil
		},
	} {
		func() {
			world := newEvsTestDropReadWorld(t, false)
			// a version read before its drop was known, since one read while a drop waits is not cached
			world.writer.world.stateLock.Lock()
			world.writer.world.mutatePath = nil
			world.writer.world.stateLock.Unlock()
			repoId, client := world.writer.world.repoId, world.reader.client
			holder := newStorageCurrentRemoteTestHolder(t, world.writer.server)
			device := newStorageCurrentRemoteTestDevice(t, holder, nil)
			storageCurrentRemoteTestUse(t, world.reader, device)
			args := &EvsReadArgs{Path: "notes/plan.md", Version: 3, NoWait: true}
			if _, _, err := evsReadOfflineTestRead(t.Context(), world.reader, repoId, args); err != nil {
				t.Fatal(err)
			}
			cache := client.mirrorCache()
			cached, _, err := cache.versionWithLock(repoId, world.writer.world.refId, args.Path, args.Version)
			if err != nil || cached == nil {
				t.Fatalf("%s: the cached version: %v", what, err)
			}
			store, err := cache.repoStore(repoId)
			if err != nil {
				t.Fatal(err)
			}
			if err := read(t.Context(), &reading{cache: cache, store: store, client: client, repoId: repoId, dropId: world.dropId, cached: cached}); err != nil {
				t.Fatalf("%s: %v", what, err)
			}

			mirror, err := client.Mirror(repoId)
			if err != nil {
				t.Fatal(err)
			}
			body, id := testDropSegment("listed")
			key := EvsMirrorSegmentKey(id)
			if err := mirror.Put(key, bytes.NewReader(body)); err != nil {
				t.Fatal(err)
			}
			if removed, err := mirror.RemoveDropped(key); err != nil || !removed || testDropHeld(t, mirror, key) {
				t.Errorf("%s: a drop took the copy %t, %v", what, removed, err)
			}
			runtime.KeepAlive(device)
		}()
	}
}

// A full mirror replay has no way to recover early withholding seen only in a path reply.
// An ordinary adapter can reuse a bounded import by a capable handle to the same store.
func TestEvsReadOfflineRequiresLegacyPathImportAfterMirrorReplay(t *testing.T) {
	ctx := t.Context()
	world := newEvsTestDropReadWorld(t, false)
	writer, reader := world.writer, world.reader
	writer.world.stateLock.Lock()
	reveal := writer.world.mutatePath
	writer.world.mutatePath = nil
	writer.world.stateLock.Unlock()
	holder := newStorageCurrentRemoteTestHolder(t, writer.server)
	device := newStorageCurrentRemoteTestDevice(t, holder, nil)
	handle := storageCurrentRemoteTestUse(t, reader, device)
	path := "notes/plan.md"
	read := func(version uint64) ([]byte, *EvsFileInfo, error) {
		args := &EvsReadArgs{Path: path, Version: version, NoWait: true}
		return evsReadOfflineTestRead(ctx, reader, writer.world.repoId, args)
	}
	for _, version := range []uint64{2, 3} {
		if _, _, err := read(version); err != nil {
			t.Fatal(err)
		}
	}
	world.stateLock.Lock()
	world.state, world.withhold = protocol.EvsReadPathState_EVS_READ_PATH_DROPPED, true
	world.stateLock.Unlock()
	writer.world.stateLock.Lock()
	writer.world.mutatePath = reveal
	writer.world.stateLock.Unlock()
	if _, _, err := read(3); !errors.Is(err, ErrEvsDropped) {
		t.Fatalf("the early withholding: %v", err)
	}
	writer.world.stateLock.Lock()
	writer.world.mutatePath = nil
	writer.world.stateLock.Unlock()
	evsReadOfflineArchivePathDrop(t, world, path)
	base := reader.client
	adapter := evsReadOfflineAdapterClient(t, base)
	reader.client = adapter
	adapter.EnableFormat2Reader()
	if err := adapter.SetStoreEndpoint(handle.Evs()); err != nil {
		t.Fatal(err)
	}
	mirror, err := NewEvsMirror(adapter, writer.world.repoId, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mirror.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if _, _, err := read(3); err != nil {
		t.Fatal(err)
	}
	holder.goAway()
	storageCurrentRemoteTestCloseIdle(handle)
	if content, _, err := read(3); !errors.Is(err, ErrEvsHolderOffline) || len(content) != 0 {
		t.Fatalf("the replay without an import: %d bytes, %v", len(content), err)
	}
	importer, err := NewEvsClient(base.args)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(importer.Close)
	importer.EnableFormat2Reader()
	if err := importer.SetStoreEndpoint(handle.Evs()); err != nil {
		t.Fatal(err)
	}
	for _, client := range []*EvsClient{importer, adapter} {
		reader.client = client
		if content, info, err := read(2); err != nil || info.Offline == nil || len(content) == 0 {
			t.Fatalf("the sibling before its cutoff: %d bytes, %+v, %v", len(content), info, err)
		}
		var dropped *EvsDroppedError
		if content, _, err := read(3); !errors.As(err, &dropped) || !dropped.Drop.Withheld || len(content) != 0 {
			t.Fatalf("the withheld version after import: %d bytes, %v", len(content), err)
		}
	}
	runtime.KeepAlive(device)
}

// A reader one config position behind when it encounters an old cancellation.
type evsReadOfflineBehind struct {
	GkmAuthView
}

func (self *evsReadOfflineBehind) At(*bridge.AuthPin) (GkmAuthView, error) {
	return nil, ErrGkmAuthAhead
}

// Make only the legacy upgrade await the config log. A real callback can inspect the cache
// and change its offline pins. TryLock turns a lock regression into a deterministic failure.
func evsReadOfflineReenterOnUpgrade(t *testing.T, client *EvsClient, repoId Id, name string) func() {
	t.Helper()
	cache := client.mirrorCache()
	var seen, ahead, waited atomic.Bool
	cache.lock.Lock()
	cache.component = &evsReadOfflineEvidenceBarrier{
		SidecarStore: cache.component,
		wait: func(file string) {
			if file == name && !seen.Swap(true) {
				ahead.Store(true)
			}
		},
	}
	cache.lock.Unlock()
	config := client.args.Config
	client.args.Config = func() GkmAuthView {
		state := config()
		if ahead.Swap(false) {
			return &evsReadOfflineBehind{GkmAuthView: state}
		}
		return state
	}
	client.args.ConfigWait = func(context.Context, uint64) error {
		waited.Store(true)
		if !cache.lock.TryLock() {
			t.Error("the config wait ran under the cache lock")
			return ErrGkmAuthAhead
		}
		cache.lock.Unlock()
		if _, err := client.CacheUsage(); err != nil {
			t.Error(err)
			return err
		}
		return client.SetCacheKeepOffline(repoId, true)
	}
	return func() {
		t.Helper()
		if keep, err := client.CacheKeptOffline(repoId); err != nil || !keep || !waited.Load() {
			t.Fatalf("the reentrant config wait: %v, %v, %v", waited.Load(), keep, err)
		}
	}
}

// Both the complete mirror walk and the upgrade of a legacy marker must place the
// signed cancel and the exact DROP it names in one authenticated history.
func TestEvsReadOfflineVerifiesCancelTargetsThroughTheFullMirror(t *testing.T) {
	for _, scenario := range []string{
		"wrong version", "wrong digest", "empty marker", "old proof", "lost statement",
		"exact guard", "unplaced exact guard", "reentrant upgrade", "moved history",
	} {
		func(t *testing.T) {
			ctx := t.Context()
			world := newEvsTestDropReadWorld(t, false)
			writer := world.writer
			repoId, refId := writer.world.repoId, writer.world.refId
			writer.world.stateLock.Lock()
			reply := writer.world.mutatePath
			writer.world.mutatePath = nil
			writer.world.stateLock.Unlock()
			holder := newStorageCurrentRemoteTestHolder(t, writer.server)
			device := newStorageCurrentRemoteTestDevice(t, holder, nil)
			handle := storageCurrentRemoteTestUse(t, world.reader, device)
			client := world.reader.client
			read := func() ([]byte, *EvsFileInfo, error) {
				args := &EvsReadArgs{Path: "notes/plan.md", Version: 3, NoWait: true}
				return evsReadOfflineTestRead(ctx, world.reader, repoId, args)
			}
			if _, _, err := read(); err != nil {
				t.Fatal(err)
			}
			writer.world.stateLock.Lock()
			writer.world.mutatePath = reply
			writer.world.stateLock.Unlock()
			_, info, err := read()
			if err != nil || info.Drop == nil {
				t.Fatalf("the pending path DROP: %+v, %v", info, err)
			}
			target := world.version
			if scenario == "wrong version" {
				target--
			}
			// Use a real signature but bypass the honest writer's check of the holder's table.
			spec := newEvsDropCancelSpec(world.dropId, target)
			if _, _, err := writer.repo.dropChangeless(ctx, EvsMainRefName, spec); err != nil {
				t.Fatal(err)
			}
			mirror, err := NewEvsMirror(client, repoId, nil)
			if err != nil {
				t.Fatal(err)
			}
			if result, err := mirror.Sync(ctx); err != nil || result.MissingCount != 0 {
				t.Fatalf("the complete mirror: %+v, %v", result, err)
			}
			cache := client.mirrorCache()
			source, ok := client.cacheReadStore()
			if !ok {
				t.Fatal("no cache source")
			}
			store, err := cache.repoStore(repoId)
			if err != nil {
				t.Fatal(err)
			}
			prefix := cache.dropPrefix("drop-cancel", refId, source, nil, nil)
			name := prefix + world.dropId.String() + "/" + strconv.FormatUint(target, 10)
			cancel, err := evsCacheReadJson[evsCachedMirrorCancel](store, name)
			if err != nil {
				t.Fatal(err)
			}
			if scenario == "wrong version" {
				if cancel != nil {
					t.Fatal("the mirror accepted a signed cancel of an unrelated file update")
				}
			} else if cancel == nil || !evsCacheDropDigest(cancel.TargetSha256) {
				t.Fatal("the mirror did not bind the signed target")
			}
			switch scenario {
			case "exact guard", "unplaced exact guard":
				cached, _, err := cache.versionWithLock(repoId, refId, "notes/plan.md", 3)
				if err != nil || cached == nil {
					t.Fatalf("the cached version: %v", err)
				}
				guard := *info.Drop
				guard.DropVersion = target
				if scenario == "unplaced exact guard" {
					guard.DropVersion = 0
				}
				key := cache.dropName(repoId, refId, cached.path, cached.version, EvsStatementSha256(cached.statement), source)
				if err := evsCacheWriteJson(store, key, &guard); err != nil {
					t.Fatal(err)
				}
			case "empty marker", "lost statement", "reentrant upgrade", "moved history":
				if err := evsCacheWriteBytes(store, name, nil); err != nil {
					t.Fatal(err)
				}
				if scenario == "moved history" {
					// a merge moved the ref here since, to a store that admits the source's writer nowhere
					headVersion, _ := writer.world.head()
					admin := evsMovedTestAdmin(writer.world)
					evsMovedTestUnadmit(writer.world)
					evsMovedTestAccept(t, writer.world, admin, world.reader, headVersion)
				}
				if scenario == "lost statement" {
					if err := mirror.Store().Remove(EvsMirrorStatementKey(refId, target)); err != nil {
						t.Fatal(err)
					}
				}
			case "old proof", "wrong digest":
				cancel.TargetSha256 = ""
				if scenario == "wrong digest" {
					cancel.TargetSha256 = strings.Repeat("f", 64)
				}
				if err := evsCacheWriteJson(store, name, cancel); err != nil {
					t.Fatal(err)
				}
			}
			world.reader.clock.advance(info.Drop.NotBefore.Sub(world.reader.clock.Now()))
			if scenario == "reentrant upgrade" {
				writer.world.stateLock.Lock()
				writer.world.mutatePath = nil
				writer.world.stateLock.Unlock()
				check := evsReadOfflineReenterOnUpgrade(t, client, repoId, name)
				if _, _, err := read(); err != nil {
					t.Fatal(err)
				}
				check()
				upgraded, err := evsCacheReadJson[evsCachedMirrorCancel](store, name)
				if err != nil || upgraded == nil || upgraded.TargetSha256 != cancel.TargetSha256 {
					t.Fatalf("the online upgrade: %+v, %v", upgraded, err)
				}
			}
			holder.goAway()
			storageCurrentRemoteTestCloseIdle(handle)
			content, got, err := read()
			switch scenario {
			case "wrong version", "wrong digest", "exact guard", "unplaced exact guard":
				if !errors.Is(err, ErrEvsDropped) || len(content) != 0 {
					t.Fatalf("the invalid cancellation: %d bytes, %v", len(content), err)
				}
			case "lost statement":
				if !errors.Is(err, ErrEvsHolderOffline) || len(content) != 0 {
					t.Fatalf("a marker without a verifiable chain: %d bytes, %v", len(content), err)
				}
			default:
				if err != nil || got.Offline == nil || len(content) == 0 {
					t.Fatalf("the verified cancel: %d bytes, %+v, %v", len(content), got, err)
				}
				upgraded, err := evsCacheReadJson[evsCachedMirrorCancel](store, name)
				if err != nil || upgraded == nil || !evsCacheDropDigest(upgraded.TargetSha256) {
					t.Fatalf("the durable upgraded proof: %+v, %v", upgraded, err)
				}
			}
			runtime.KeepAlive(device)
		}(t)
	}
}
