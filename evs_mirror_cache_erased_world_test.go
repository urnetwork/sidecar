//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// What a person erases leaves the cache of their other devices (evs_mirror_cache_erased.go), over the real engine: a
// device whose store another device holds reads entries of a vault, somebody erases one, and the copy goes when the
// device next connects, or at once where it is connected. Synthetic values only.

package sidecar_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/evsservice"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A stand-in for the way to a store another device holds: the world's evs with the reader's rights, or nobody there.
type testErasedCacheHolder struct {
	world    *recordEvsWorld
	repoId   sidecar.Id
	readerId sidecar.Id
	holderId sidecar.Id

	stateLock sync.Mutex
	away      bool
	sentCount int
}

func (self *testErasedCacheHolder) HintHolderId() sidecar.Id {
	return self.holderId
}

func (self *testErasedCacheHolder) HintStoreGenesis() [32]byte {
	return [32]byte{1}
}

func (self *testErasedCacheHolder) FeedHints(ctx context.Context, lane *sidecar.PushHolderLane, opened func()) (func(), error) {
	return func() {}, nil
}

func (self *testErasedCacheHolder) RoundTrip(request *http.Request) (*http.Response, error) {
	away := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.sentCount += 1
		return self.away
	}()
	if away {
		return nil, &sidecar.EvsHolderOfflineError{HolderId: self.holderId, Holder: "desk", Since: self.world.clock.Now(), Err: errors.New("nobody there")}
	}
	readerId, now := connect.Id(self.readerId), self.world.clock.Now()
	request.Header.Set("Authorization", "Bearer "+self.world.host.Authenticator.Issue(&sidecar.Principal{
		NetworkId: connect.Id(self.world.networkId), ClientId: connect.Id(self.world.clientId), SidecarId: &readerId, Audience: evsservice.EvsAudience,
		Scopes: []string{"repo:" + self.repoId.String() + ":r"}, IssuedAt: now, ExpiresAt: now.Add(15 * time.Minute),
	}))
	return self.world.RoundTrip(request)
}

// Takes the holder away, or brings it back.
func (self *testErasedCacheHolder) setAway(away bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.away = away
}

// How many requests were sent to the holder.
func (self *testErasedCacheHolder) sent() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.sentCount
}

// A device of the vault's member whose store another device holds, and its files.
type testErasedCacheDevice struct {
	t      *testing.T
	repoId sidecar.Id
	holder *testErasedCacheHolder
	store  *sidecartest.FakeStore
	client *sidecar.EvsClient
}

func newTestErasedCacheDevice(t *testing.T, world *recordEvsWorld, repoId sidecar.Id, adjust ...func(args *sidecar.EvsClientArgs)) *testErasedCacheDevice {
	t.Helper()
	readerId := sidecar.NewId()
	if err := world.Grant(repoId, readerId, sidecartest.RecordStreamsScope{Read: true, Write: true}); err != nil {
		t.Fatal(err)
	}
	device := &testErasedCacheDevice{
		t: t, repoId: repoId, store: sidecartest.NewFakeStore(),
		holder: &testErasedCacheHolder{world: world, repoId: repoId, readerId: readerId, holderId: sidecar.NewId()},
	}
	device.client = world.newClient(readerId, device.store.Root(), adjust...)
	if err := device.client.SetStoreEndpoint(sidecar.StorageEndpoint{Url: "https://evs.example", Transport: device.holder, PeerAuthenticated: true}); err != nil {
		t.Fatal(err)
	}
	return device
}

// Reads path of writer's stream and wants its content.
func (self *testErasedCacheDevice) read(writer sidecar.Id, path string) {
	self.t.Helper()
	out := &bytes.Buffer{}
	args := &sidecar.EvsReadArgs{RefName: sidecar.RecordStreamRefName(writer), Path: path}
	if _, err := self.client.Repo(self.repoId).ReadHead(self.t.Context(), args, out); err != nil || out.String() != "entry "+path {
		self.t.Fatalf("%s reads %q: %v", path, out.String(), err)
	}
}

// Reads path of writer's stream with the holder away, and wants its content where held says the cache has it, else the
// holder's absence.
func (self *testErasedCacheDevice) readAway(when string, writer sidecar.Id, path string, held bool) {
	self.t.Helper()
	self.holder.setAway(true)
	defer self.holder.setAway(false)
	out := &bytes.Buffer{}
	args := &sidecar.EvsReadArgs{RefName: sidecar.RecordStreamRefName(writer), Path: path, NoWait: true}
	_, err := self.client.Repo(self.repoId).ReadHead(self.t.Context(), args, out)
	if held && (err != nil || out.String() != "entry "+path) || !held && (!errors.Is(err, sidecar.ErrEvsHolderOffline) || out.Len() != 0) {
		self.t.Errorf("%s: with the holder away %s reads %q: %v", when, path, out.String(), err)
	}
}

// Whether the cache holds each slot's copy, and how many versions.
func (self *testErasedCacheDevice) want(when string, versionCount int, slotHeld map[sidecar.Id]bool) {
	self.t.Helper()
	for slotId, want := range slotHeld {
		if held, err := sidecar.CacheHoldsSlotForTest(self.client, self.repoId, slotId); err != nil || held != want {
			self.t.Errorf("%s: slot %s in the cache %v, not %v: %v", when, slotId, held, want, err)
		}
	}
	if count := self.fileCount("/cache/ver/"); count != versionCount {
		self.t.Errorf("%s: %d cached versions, not %d", when, count, versionCount)
	}
}

// How many files of the device's hold part in their path.
func (self *testErasedCacheDevice) fileCount(part string) int {
	count := 0
	for _, path := range self.store.Paths() {
		if strings.Contains(path, part) {
			count += 1
		}
	}
	return count
}

// A vault with one entry of each of two of its member's devices, and the slot each entry's key is in.
type testErasedCacheWorld struct {
	*evsStreamsWorld
	path    string
	keys    [][]*sidecar.EvsErasedKey
	slotIds []sidecar.Id
}

func newTestErasedCacheWorld(t *testing.T) *testErasedCacheWorld {
	t.Helper()
	world := &testErasedCacheWorld{evsStreamsWorld: newEvsStreamsWorld(t, 2)}
	var err error
	if world.path, err = sidecar.RecordStreamPath(1); err != nil {
		t.Fatal(err)
	}
	for _, writer := range world.writers {
		world.append(t, writer, 1, 1)
		keys := evsReadErasedEntryKeys(t, world.evsStreamsWorld, writer, 1)
		world.keys = append(world.keys, keys)
		world.slotIds = append(world.slotIds, keys[0].SlotId)
	}
	return world
}

// Erases the entry of the first writer, as the vault's owner on another device does.
func (self *testErasedCacheWorld) erase(ctx context.Context) error {
	owner := self.world.newClient(self.world.ownerId, sidecartest.NewFakeStore().Root())
	_, err := owner.Repo(self.repoId).Erase(ctx, &sidecar.EvsEraseArgs{ErasureId: sidecar.NewId(), Keys: self.keys[0], Complete: true})
	return err
}

// A device that was away while another erased an entry drops its copy when it next connects, and nothing of the other
// entry, which still reads away from the holder, as both did after a pass that found no ERASE; a later pass asks for
// the erasure ref's head alone, and a client started anew on the same files does too.
func TestEvsErasedEntryLeavesTheCacheOfADeviceThatWasAway(t *testing.T) {
	world := newTestErasedCacheWorld(t)
	device := newTestErasedCacheDevice(t, world.world, world.repoId)
	ctx := t.Context()
	for _, writer := range world.writers {
		device.read(writer, world.path)
	}
	both := map[sidecar.Id]bool{world.slotIds[0]: true, world.slotIds[1]: true}
	device.want("after the reads", 2, both)
	if err := sidecar.PassCacheErasuresForTest(ctx, device.client); err != nil {
		t.Fatal(err)
	}
	for _, writer := range world.writers {
		device.readAway("after a pass with no ERASE", writer, world.path, true)
	}
	device.holder.setAway(true)
	if err := world.erase(ctx); err != nil {
		t.Fatal(err)
	}
	if err := sidecar.PassCacheErasuresForTest(ctx, device.client); !errors.Is(err, sidecar.ErrEvsHolderOffline) {
		t.Fatalf("a pass with the holder away: %v", err)
	}
	device.want("with the holder away", 2, both)

	device.holder.setAway(false)
	if err := sidecar.PassCacheErasuresForTest(ctx, device.client); err != nil {
		t.Fatal(err)
	}
	other := map[sidecar.Id]bool{world.slotIds[0]: false, world.slotIds[1]: true}
	device.want("connected again", 1, other)
	for _, client := range []*sidecar.EvsClient{device.client, world.world.newClient(device.holder.readerId, device.store.Root())} {
		if err := client.SetStoreEndpoint(sidecar.StorageEndpoint{Url: "https://evs.example", Transport: device.holder, PeerAuthenticated: true}); err != nil {
			t.Fatal(err)
		}
		before := device.holder.sent()
		if err := sidecar.PassCacheErasuresForTest(ctx, client); err != nil {
			t.Fatal(err)
		}
		if sent := device.holder.sent() - before; sent != 1 {
			t.Errorf("a pass with nothing new sent %d requests", sent)
		}
	}
	device.want("after a restart", 1, other)
	device.readAway("after the pass", world.writers[0], world.path, false)
	device.readAway("after the pass", world.writers[1], world.path, true)
	// the erased entry reads as erased, and the other one as before
	args := &sidecar.EvsReadArgs{RefName: sidecar.RecordStreamRefName(world.writers[0]), Path: world.path}
	if _, err := device.client.Repo(world.repoId).ReadHead(ctx, args, io.Discard); !errors.Is(err, sidecar.ErrEvsErased) {
		t.Errorf("the erased entry: %v", err)
	}
	device.read(world.writers[1], world.path)
}

type testErasedCacheWriter func([]byte) (int, error)

func (self testErasedCacheWriter) Write(content []byte) (int, error) {
	return self(content)
}

// A read that began before the ERASE and ends after the pass that took what it names puts nothing back.
func TestEvsErasedEntryStaysOutOfTheCacheAfterAnEarlierRead(t *testing.T) {
	world := newTestErasedCacheWorld(t)
	device := newTestErasedCacheDevice(t, world.world, world.repoId)
	ctx := t.Context()
	for _, writer := range world.writers {
		device.read(writer, world.path)
	}
	out := &bytes.Buffer{}
	erased := false
	args := &sidecar.EvsReadArgs{RefName: sidecar.RecordStreamRefName(world.writers[0]), Path: world.path}
	if _, err := device.client.Repo(world.repoId).ReadHead(ctx, args, testErasedCacheWriter(func(content []byte) (int, error) {
		if !erased {
			erased = true
			if err := errors.Join(world.erase(ctx), sidecar.PassCacheErasuresForTest(ctx, device.client)); err != nil {
				return 0, err
			}
			device.want("while the read is open", 1, map[sidecar.Id]bool{world.slotIds[0]: false})
		}
		return out.Write(content)
	})); err != nil || out.String() != "entry "+world.path {
		t.Fatalf("the read that began before: %q, %v", out.String(), err)
	}
	device.want("after the read", 1, map[sidecar.Id]bool{world.slotIds[0]: false, world.slotIds[1]: true})
}

// A clock whose waits for the next hourly pass are reported, and end when the test fires them.
type testErasedCacheClock struct {
	recordEvsWorldClock
	// a longer wait is an hourly pass's
	retry time.Duration
	armed chan struct{}
	hour  chan time.Time
}

func (self *testErasedCacheClock) After(timeout time.Duration) <-chan time.Time {
	if timeout <= self.retry {
		return self.recordEvsWorldClock.After(timeout)
	}
	self.armed <- struct{}{}
	return self.hour
}

// A connected device of the vault with that clock, and the start of its passes, which end with the test.
func newTestErasedCacheConnected(t *testing.T, world *testErasedCacheWorld) (*testErasedCacheDevice, *testErasedCacheClock, func()) {
	t.Helper()
	clock := &testErasedCacheClock{
		recordEvsWorldClock: recordEvsWorldClock{clock: world.world.clock},
		retry:               sidecar.DefaultEvsSettings().SubscribeRetryMaxWait, armed: make(chan struct{}, 16), hour: make(chan time.Time),
	}
	device := newTestErasedCacheDevice(t, world.world, world.repoId, func(args *sidecar.EvsClientArgs) { args.Clock = clock })
	return device, clock, func() {
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			defer close(done)
			sidecar.RunCacheErasuresForTest(ctx, device.client)
		}()
		t.Cleanup(func() {
			cancel()
			<-done
		})
	}
}

// A connected device drops its copy as soon as anything it does learns of the ERASE, with no timer and no reconnect.
func TestEvsErasedEntryLeavesTheCacheOfAConnectedDevice(t *testing.T) {
	world := newTestErasedCacheWorld(t)
	device, clock, start := newTestErasedCacheConnected(t, world)
	for _, writer := range world.writers {
		device.read(writer, world.path)
	}
	start()
	<-clock.armed
	device.want("before the ERASE", 2, map[sidecar.Id]bool{world.slotIds[0]: true, world.slotIds[1]: true})
	if err := world.erase(t.Context()); err != nil {
		t.Fatal(err)
	}
	if erasures, err := device.client.Repo(world.repoId).ReadErasures(t.Context(), 0); err != nil || len(erasures) != 1 {
		t.Fatalf("the device reads %d ERASEs: %v", len(erasures), err)
	}
	<-clock.armed
	device.want("after it", 1, map[sidecar.Id]bool{world.slotIds[0]: false, world.slotIds[1]: true})
}

// A device whose cache was empty when it connected asks nothing until it reads, and drops its copy within the hour even
// where nothing it does learns of the ERASE.
func TestEvsErasedEntryLeavesTheCacheOfADeviceThatStayedConnected(t *testing.T) {
	world := newTestErasedCacheWorld(t)
	device, clock, start := newTestErasedCacheConnected(t, world)
	start()
	sidecar.AwaitCacheErasuresPassForTest(device.client)
	if sent := device.holder.sent(); sent != 0 {
		t.Errorf("an empty cache's pass sent %d requests", sent)
	}
	for _, writer := range world.writers {
		device.read(writer, world.path)
	}
	// the first slot copy began a pass, and the wait for the next
	<-clock.armed
	if err := world.erase(t.Context()); err != nil {
		t.Fatal(err)
	}
	clock.hour <- world.world.clock.Now()
	<-clock.armed
	device.want("an hour later", 1, map[sidecar.Id]bool{world.slotIds[0]: false, world.slotIds[1]: true})
}

// What an ERASE names that nothing shows was an admin's stays, and the pass holds its record back, so the slot goes once
// an ERASE that counts names it.
func TestEvsErasedEntryStaysInTheCacheUntilItsErasureCounts(t *testing.T) {
	world := newTestErasureJudgedWorld(t)
	device := newTestErasedCacheDevice(t, world.recordEvsWorld, world.repoId)
	ctx := t.Context()
	// the slot that the entry's own key is in: the push's holds the record's rows, which no read of a file fetches
	owner := world.newClient(world.ownerId, sidecartest.NewFakeStore().Root())
	keys, err := owner.Repo(world.repoId).SlotKeysOf(ctx, sidecar.RecordStreamRefName(world.ownerId), []string{"e/3"})
	if err != nil || len(keys) == 0 {
		t.Fatalf("the entry's slot keys %v: %v", keys, err)
	}
	entryKey := &sidecar.RecordSlotKey{SlotId: keys[0].SlotId, KeyIndex: uint32(keys[0].KeyIndex)}
	device.read(world.ownerId, "e/3")
	device.want("after the read", 1, map[sidecar.Id]bool{entryKey.SlotId: true})
	world.eraseKeys(world.phoneId, entryKey)
	world.removeCompromised(1)
	if unchecked := testEvsErasuresUnchecked(t, device.client, world.repoId); !slices.Equal(unchecked, []bool{true}) {
		t.Fatalf("the phone's ERASE reads unchecked %v", unchecked)
	}
	if err := sidecar.PassCacheErasuresForTest(ctx, device.client); err != nil {
		t.Fatal(err)
	}
	device.want("with the phone's ERASE", 1, map[sidecar.Id]bool{entryKey.SlotId: true})
	if count := device.fileCount("/cache/erased"); count != 0 {
		t.Errorf("the pass recorded an ERASE it did not apply")
	}
	// evs takes an ERASE that names a key still held, here one of the rows', beside the one the phone's took
	world.eraseKeys(world.ownerId, entryKey, &sidecar.RecordSlotKey{SlotId: world.slotId, KeyIndex: 1})
	if err := sidecar.PassCacheErasuresForTest(ctx, device.client); err != nil {
		t.Fatal(err)
	}
	device.want("with the owner's", 0, map[sidecar.Id]bool{entryKey.SlotId: false})
}
