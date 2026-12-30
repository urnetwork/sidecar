//go:build !ios_extension && !sidecar_http

// The shared redaction key over the seals and secret repos of a member's several devices, all in memory: no keychain,
// daemon or account takes part, and every value is made up.
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"
)

// One device of a member with its own list and the key store under test.
type testRedactionKeyDevice struct {
	*testConnectionDevice
	list *RedactionList
	keys *redactionKeyStore
}

// The redaction key's host of a test device in the page's build, as every other program's build makes it. The page's own
// takes the key on its enrolled Sidecar alone, which is no device of a test world (TestRedactionKeyOnlyOnThePagesOwnSidecar).
type testRedactionKeyDeviceHost struct{ *redactionKeySealHost }

func (self *testRedactionKeyDeviceHost) self() (*deviceSealSelf, error) {
	return self.deviceSealHost.self()
}

// sealer with what a page, or another device, has for the redaction key in its own build, whichever build the test runs
// in. A sealer that isn't the key's own stays as it is.
func testRedactionKeyDeviceSealer(sealer *DeviceSealer, page bool) *DeviceSealer {
	host, scoped := sealer.host.(*redactionKeySealHost)
	if !scoped {
		return sealer
	}
	device := *sealer
	device.pagePurpose = nil
	if page {
		device.pagePurpose = redactionKeyPagePurpose
	}
	if sidecarEnrolledPageLeg {
		device.host = &testRedactionKeyDeviceHost{redactionKeySealHost: host}
	}
	return &device
}

// A device whose own first key is drawn from seed, its keeper keeping every registered kind. One of the page's platform
// has the seals of the page's build: the connected services' own beside the key's.
func newTestRedactionKeyDevice(t *testing.T, world *testDeviceSealWorld, args *testDeviceSealDeviceArgs, seed uint64) *testRedactionKeyDevice {
	t.Helper()
	device := &testRedactionKeyDevice{testConnectionDevice: newTestConnectionDevice(t, world, args, newTestConnectionDefinitions(t), nil)}
	page := args.platform == DeviceSealPlatformPage
	if page {
		// what the page's build does in servicePageSealer
		device.sealer.pagePurpose = servicePagePurpose
	}
	kinds := []*DeviceSealRecordKind{}
	for _, registered := range deviceSealRecordKinds {
		kind := *registered
		if kind.FileName == redactionKeyFile && (page || kind.Scope != nil) {
			kind.Scope = func(base *DeviceSealer) *DeviceSealer {
				return testRedactionKeyDeviceSealer(redactionKeySealer(base), page)
			}
		}
		kinds = append(kinds, &kind)
	}
	keeper, err := newDeviceSealKeeper(&deviceSealKeeperArgs{
		Sealer: device.sealer, Store: device.testDeviceSealDevice, Kinds: kinds, Clock: world.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	device.keeper = keeper
	device.list = newTestRedactionList(t, &testRedactionListStore{}, seed)
	device.keys = newRedactionKeyStore(device.store, device.list, func(ctx context.Context, memberId Id) (Id, error) {
		return device.repos.createRepo(ctx, memberId, true)
	})
	device.keys.sealer = testRedactionKeyDeviceSealer(device.keys.sealer, page)
	return device
}

// One sync, which must not fail, and whether the list's epochs are shared.
func (self *testRedactionKeyDevice) share(t *testing.T, confirmed bool) bool {
	t.Helper()
	shared, err := self.keys.sync(context.Background(), confirmed)
	if err != nil {
		t.Fatalf("%s shares its key: %v", self.id, err)
	}
	return shared
}

// The list's epochs, the current one last.
func (self *testRedactionKeyDevice) epochs(t *testing.T) []*redactionEpoch {
	t.Helper()
	self.list.stateLock.Lock()
	defer self.list.stateLock.Unlock()
	if err := self.list.loadWithLock(); err != nil {
		t.Fatal(err)
	}
	return bytesCloneEpochs(self.list.file.Epochs)
}

// Copies of epochs a test may compare after the list goes on.
func bytesCloneEpochs(epochs []*redactionEpoch) []*redactionEpoch {
	copied := []*redactionEpoch{}
	for _, epoch := range epochs {
		copied = append(copied, &redactionEpoch{Epoch: epoch.Epoch, Key: bytes.Clone(epoch.Key), Shared: epoch.Shared, Rotated: epoch.Rotated})
	}
	return copied
}

// The one place a value is decided: only the person's confirmed act files the repo, every device of theirs then makes
// entries under one key and matches the ones made before, and no file, other member or unconsented device holds K_r.
func TestRedactionKeyReachesEveryDevice(t *testing.T) {
	world := newTestDeviceSealWorld(t)
	member, other := NewId(), NewId()
	laptop := newTestRedactionKeyDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true}, 1)
	desktop := newTestRedactionKeyDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true}, 2)
	phone := newTestRedactionKeyDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true, platform: DeviceSealPlatformIos}, 3)
	stranger := newTestRedactionKeyDevice(t, world, &testDeviceSealDeviceArgs{member: &other, consented: true}, 4)
	if _, err := laptop.list.Redact([]byte("violet-lantern")); err != nil {
		t.Fatal(err)
	}
	if _, err := desktop.list.Redact([]byte("amber-lantern")); err != nil {
		t.Fatal(err)
	}
	if laptop.share(t, false) || len(laptop.repos.created) != 0 {
		t.Fatal("a repo was filed with no act of the person's")
	}
	if !laptop.share(t, true) || len(laptop.repos.created) != 1 {
		t.Fatal("the person's act did not share the key")
	}
	repoId := laptop.repos.created[0]
	if !desktop.share(t, true) || !phone.share(t, false) || len(desktop.repos.created)+len(phone.repos.created) != 0 {
		t.Fatal("another device did not join the standing record")
	}
	if !laptop.share(t, false) {
		t.Fatal("the laptop did not read the desktop's epoch")
	}
	first := laptop.epochs(t)
	if len(first) != 2 || !first[0].Shared || !first[1].Shared {
		t.Fatalf("%d epochs of two devices that listed a value", len(first))
	}
	for _, device := range []*testRedactionKeyDevice{desktop, phone} {
		epochs := device.epochs(t)
		if len(epochs) != 2 || !bytes.Equal(epochs[1].Key, first[1].Key) || epochs[1].Epoch != first[1].Epoch ||
			!bytes.Equal(epochs[0].Key, first[0].Key) {
			t.Fatal("two devices of one person make entries under different keys")
		}
	}
	content := world.file(repoId, redactionKeyFile)
	for _, epoch := range first {
		if bytes.Contains(content, epoch.Key) {
			t.Fatal("the record holds a key in the clear")
		}
	}
	if stranger.share(t, false) || len(stranger.epochs(t)) != 1 {
		t.Fatal("another member's device joined")
	}
	// the phone loses consent: it holds no seal of the next epoch
	world.withdraw(member, phone.id)
	if err := laptop.list.Rotate(); err != nil {
		t.Fatal(err)
	}
	if !laptop.share(t, false) || !desktop.share(t, false) {
		t.Fatal("a rotated epoch was not shared")
	}
	rotated := laptop.epochs(t)
	if last := desktop.epochs(t); len(rotated) != 3 || rotated[2].Rotated || !bytes.Equal(last[2].Key, rotated[2].Key) {
		t.Fatal("the rotation did not become every device's newest epoch")
	}
	if _, err := phone.keys.sync(context.Background(), false); err == nil {
		t.Fatal("a device with no consent read the record")
	}
	record, err := parseRedactionKeyRecord(world.file(repoId, redactionKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	for _, epoch := range record.Epochs {
		if epoch.Epoch == rotated[2].Epoch && epoch.Value.Entry(phone.id) != nil {
			t.Fatal("a removed device holds the new epoch")
		}
	}
}

// A device enrolled after the key was sealed asks for its own seal, opens nothing until a holder answers, and then
// matches what was decided before it came.
func TestRedactionKeyNewDeviceAsks(t *testing.T) {
	world := newTestDeviceSealWorld(t)
	ctx := context.Background()
	member := NewId()
	laptop := newTestRedactionKeyDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true}, 1)
	phone := newTestRedactionKeyDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true}, 2)
	world.unseen(phone.id)
	if _, err := laptop.list.Redact([]byte("violet-lantern")); err != nil {
		t.Fatal(err)
	}
	laptop.share(t, true)
	repoId := laptop.repos.created[0]
	for range 2 {
		phone.share(t, false)
	}
	if epochs := phone.epochs(t); len(epochs) != 1 || epochs[0].Shared {
		t.Fatal("a device with no seal took an epoch")
	}
	if phone.pokes != 1 {
		t.Fatalf("the new device had its keeper ask %d times, want once, when it first read the record", phone.pokes)
	}
	if result, err := phone.keeper.SyncRepo(ctx, repoId); err != nil || !result.Asked {
		t.Fatalf("the new device asked: %v", err)
	}
	if result, err := laptop.keeper.SyncRepo(ctx, repoId); err != nil || len(result.Sealed) != 1 || result.Sealed[0] != phone.id {
		t.Fatalf("the holder answered: %v", err)
	}
	phone.share(t, false)
	want := laptop.epochs(t)
	if epochs := phone.epochs(t); len(epochs) != 1 || !epochs[0].Shared || !bytes.Equal(epochs[0].Key, want[0].Key) {
		t.Fatal("the answered device does not hold the person's key, or kept a key it made nothing under")
	}
}

// Two devices that file a repo at once end with one record, the lower id's, and both match each other's entries.
func TestRedactionKeyRacingRepos(t *testing.T) {
	world := newTestDeviceSealWorld(t)
	member := NewId()
	laptop := newTestRedactionKeyDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true}, 1)
	desktop := newTestRedactionKeyDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true}, 2)
	for _, device := range []*testRedactionKeyDevice{laptop, desktop} {
		if _, err := device.list.Redact([]byte("violet-lantern")); err != nil {
			t.Fatal(err)
		}
	}
	create := desktop.keys.create
	desktop.keys.create = func(ctx context.Context, memberId Id) (Id, error) {
		// the laptop's whole act lands between the desktop's read and its own creation
		if !laptop.share(t, true) {
			t.Fatal("the laptop's act")
		}
		return create(ctx, memberId)
	}
	if !desktop.share(t, true) || len(laptop.repos.created) != 1 || len(desktop.repos.created) != 1 {
		t.Fatal("the race did not make two repos")
	}
	canonical, stray := laptop.repos.created[0], desktop.repos.created[0]
	if stray.Cmp(canonical) < 0 {
		canonical, stray = stray, canonical
	}
	for range 2 {
		laptop.share(t, false)
		desktop.share(t, false)
	}
	record, err := parseRedactionKeyRecord(world.file(canonical, redactionKeyFile))
	if err != nil || len(record.Epochs) != 2 {
		t.Fatalf("the record holds both devices' epochs: %v", err)
	}
	a, b := laptop.epochs(t), desktop.epochs(t)
	if len(a) != 2 || len(b) != 2 || a[1].Epoch != record.Current || b[1].Epoch != record.Current || !bytes.Equal(a[1].Key, b[1].Key) {
		t.Fatal("the devices went on under different keys")
	}
	if len(world.file(stray, redactionKeyFile)) == 0 || len(laptop.repos.deleted)+len(desktop.repos.deleted) != 0 {
		t.Fatal("a device deleted a repo no one asked it to")
	}
	// a third sync has nothing to write
	writes := world.writes()
	laptop.share(t, false)
	desktop.share(t, false)
	if world.writes() != writes {
		t.Fatal("a settled record was written again")
	}
}

// evs goes away between the filing of the key's repo and its placement: the syncs that follow fail while the repo does
// not read, and once it does the key goes into that one, with no second repo filed.
func TestRedactionKeyRepoHalfMade(t *testing.T) {
	world := newTestDeviceSealWorld(t)
	member := NewId()
	laptop := newTestRedactionKeyDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true}, 1)
	if _, err := laptop.list.Redact([]byte("violet-lantern")); err != nil {
		t.Fatal(err)
	}
	away, unplaced := errors.New("evs is away"), fmt.Errorf("%w: gkm has no placement of the repo yet: %w", ErrGkmKeyMissing, &GkmError{Status: http.StatusNotFound})
	create := laptop.keys.create
	laptop.keys.create = func(ctx context.Context, memberId Id) (Id, error) {
		repoId, err := create(ctx, memberId)
		if err != nil {
			return repoId, err
		}
		laptop.repos.failReads(func(Id) error { return unplaced })
		return repoId, away
	}
	if _, err := laptop.keys.sync(t.Context(), true); !errors.Is(err, away) {
		t.Fatalf("the sync that filed the repo: %v", err)
	}
	if shared, err := laptop.keys.sync(t.Context(), true); shared || !errors.Is(err, ErrRedactionKeyUnavailable) {
		t.Fatalf("a sync over the half-made repo: %t, %v", shared, err)
	}
	laptop.repos.failReads(nil)
	if !laptop.share(t, true) || len(laptop.repos.created) != 1 {
		t.Fatalf("%d repos were filed for one key", len(laptop.repos.created))
	}
	if len(world.file(laptop.repos.created[0], redactionKeyFile)) == 0 {
		t.Fatal("the finished repo holds no key")
	}
}

// A record whose epoch opens to another key than its number's, or that a later build wrote, is refused whole.
func TestRedactionKeyRecordRefusals(t *testing.T) {
	world := newTestDeviceSealWorld(t)
	ctx := context.Background()
	member := NewId()
	laptop := newTestRedactionKeyDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true}, 1)
	desktop := newTestRedactionKeyDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true}, 2)
	laptop.share(t, true)
	repoId := laptop.repos.created[0]
	content := world.file(repoId, redactionKeyFile)
	if _, err := parseRedactionKeyRecord(append(bytes.Clone(content[:len(content)-1]), []byte(`,"new":true}`)...)); err == nil {
		t.Fatal("a field this build would drop was read")
	}
	record, err := parseRedactionKeyRecord(content)
	if err != nil {
		t.Fatal(err)
	}
	if err := record.Epochs[0].Value.Seal(ctx, laptop.sealer, repoId, bytes.Repeat([]byte{7}, redactionKeyByteCount)); err != nil {
		t.Fatal(err)
	}
	forged, err := record.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	world.put(repoId, redactionKeyFile, forged)
	if _, err := desktop.keys.sync(ctx, false); err == nil || len(desktop.epochs(t)) != 1 {
		t.Fatal("a key that is not its number's was taken")
	}
	world.put(repoId, redactionKeyFile, content)
	desktop.share(t, false)
	if epochs := desktop.epochs(t); len(epochs) != 1 || !epochs[0].Shared {
		t.Fatal("the standing record did not read again")
	}
}

// A value kept on one device and asked about on another before they shared a key is decided once: the decision holds
// under both keys, the question closes, and a redaction under either wins over a value kept. A session's secret-named
// variables stay matched when the newest key changes.
func TestRedactionKeyJoinSettlesOneValue(t *testing.T) {
	world := newTestDeviceSealWorld(t)
	member := NewId()
	laptop := newTestRedactionKeyDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true}, 1)
	desktop := newTestRedactionKeyDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true}, 2)
	token := testScrubToken("ghp_", testScrubAlnum, 36, 9)
	runId := NewId()
	seen := func(list *RedactionList) *RedactionEntry {
		t.Helper()
		if _, _, err := list.redactText([]byte("the token is "+token+" here"), false, &RedactWhere{RunId: &runId, Place: "prompt"}, false, nil, nil); err != nil {
			t.Fatal(err)
		}
		view, err := list.List()
		if err != nil {
			t.Fatal(err)
		}
		list.stateLock.Lock()
		defer list.stateLock.Unlock()
		if entry := list.lookupWithLock([]byte(token)); entry != nil && 0 < len(view.Entries) {
			copied := *entry
			return &copied
		}
		t.Fatal("the token was not listed")
		return nil
	}
	if err := desktop.list.NoteVariables([]string{"DEMO_API_KEY=plain-words-of-a-key"}); err != nil {
		t.Fatal(err)
	}
	kept, asked := seen(laptop.list), seen(desktop.list)
	if kept.Id == asked.Id || asked.State != RedactionStateAsked {
		t.Fatal("two devices listed the token alike before they shared a key")
	}
	if _, err := laptop.list.Decide([]*RedactionDecision{{EntryId: kept.Id, Answer: RedactionAnswerKeep}}); err != nil {
		t.Fatal(err)
	}
	laptop.share(t, true)
	desktop.share(t, false)
	laptop.share(t, false)
	// what the desktop will read of the laptop's list: the entry under the laptop's epoch, kept
	desktop.list.stateLock.Lock()
	desktop.list.indexWithLock(&RedactionEntry{Id: kept.Id, Epoch: kept.Epoch, Rule: kept.Rule, Class: kept.Class, FirstSeenMs: kept.FirstSeenMs,
		State: RedactionStateKept, DecidedBy: RedactionDeciderYou, DecidedHow: RedactionDecidedCard, DecidedMs: kept.FirstSeenMs})
	desktop.list.stateLock.Unlock()
	if entry := seen(desktop.list); entry.State != RedactionStateKept {
		t.Fatalf("the token reads %s on the desktop", entry.State)
	}
	view, err := desktop.list.List()
	if err != nil || len(view.Asks) != 1 || view.Asks[0].Open() {
		t.Fatal("the desktop still asks about a value the person kept")
	}
	if _, err := desktop.list.Redact([]byte(token)); err != nil {
		t.Fatal(err)
	}
	desktop.list.stateLock.Lock()
	for _, entry := range desktop.list.entriesOfWithLock([]byte(token)) {
		if entry.State != RedactionStateRedact {
			t.Error("the redaction left an entry of the same value as written")
		}
	}
	desktop.list.stateLock.Unlock()
	masked, _, err := desktop.list.redactText([]byte("then plain-words-of-a-key again"), false, &RedactWhere{RunId: &runId, Place: "prompt", Masked: true}, false, nil, nil)
	if err != nil || bytes.Contains(masked, []byte("plain-words-of-a-key")) {
		t.Fatal("a session's variable was no longer matched under the shared key")
	}
}
