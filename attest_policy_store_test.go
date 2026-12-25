//go:build !ios_extension && !sidecar_http && !js

// The store (ATTEST-M11-01): only higher versions, never one older than the release's copy, across restarts; the
// highest version seen, persisted; the release's copy alone while the file cannot be read; and the component on a
// Sidecar, which in a build from this tree pins no root.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"
)

// A clock a test sets, which never fires: the store and gate read it and wait on nothing.
type testAttestClock struct {
	stateLock sync.Mutex
	now       time.Time
}

func newTestAttestClock(at time.Time) *testAttestClock {
	return &testAttestClock{now: at}
}

func (self *testAttestClock) Now() time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.now
}

func (self *testAttestClock) Set(at time.Time) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.now = at
}

func (self *testAttestClock) After(timeout time.Duration) <-chan time.Time {
	return make(chan time.Time)
}

func (self *testAttestClock) AfterFunc(timeout time.Duration, function func()) (stop func() bool) {
	return func() bool { return true }
}

// A test's world for the store: the keys, a verifier over them, a clock and a sealed attest directory.
type testAttestStoreWorld struct {
	keys     *testAttestKeys
	verifier *ComputePolicyVerifier
	clock    *testAttestClock
	store    SidecarStore
}

func newTestAttestStoreWorld(t *testing.T) *testAttestStoreWorld {
	t.Helper()
	instance, _, _ := enrolledInstance(t)
	keys := newTestAttestKeys(t)
	return &testAttestStoreWorld{
		keys:     keys,
		verifier: keys.verifier(false),
		clock:    newTestAttestClock(testAttestNow),
		store:    storeOf(t, instance, testNetworkId, computePolicyStoreClass),
	}
}

// The vector at version, signed.
func (self *testAttestStoreWorld) policy(t *testing.T, version int) (document []byte, signature []byte) {
	t.Helper()
	document = testAttestPolicyVersion(t, version)
	return document, testAttestSign(t, self.keys.release, ComputePolicyNamespace, document)
}

// A store over the world's directory, its release's copy the vector at releaseVersion, or none at 0.
func (self *testAttestStoreWorld) open(t *testing.T, releaseVersion int) *ComputePolicyStore {
	t.Helper()
	args := &ComputePolicyStoreArgs{
		Store:        self.store,
		Verifier:     self.verifier,
		Settings:     DefaultAttestSettings(),
		Clock:        self.clock,
		releaseGiven: true,
	}
	if 0 < releaseVersion {
		args.releaseDocument, args.releaseSignature = self.policy(t, releaseVersion)
	}
	store, err := NewComputePolicyStore(args)
	if err != nil {
		t.Fatal(err)
	}
	return store
}

// The newest's version, 0 for none.
func testAttestNewestVersion(store *ComputePolicyStore) uint64 {
	if newest := store.Newest(); newest != nil {
		return newest.Version
	}
	return 0
}

// Signs a fixture policy after editing only its local disclosure.
func (self *testAttestStoreWorld) policyWithLocalDisclosure(t *testing.T, version int, edit func(*ComputePolicyDisclosure)) ([]byte, []byte) {
	t.Helper()
	var document map[string]json.RawMessage
	if err := json.Unmarshal(testAttestPolicyVersion(t, version), &document); err != nil {
		t.Fatal(err)
	}
	var disclosures []json.RawMessage
	if err := json.Unmarshal(document["disclosures"], &disclosures); err != nil {
		t.Fatal(err)
	}
	if len(disclosures) == 0 {
		t.Fatal("the fixture has no disclosures")
	}
	var local ComputePolicyDisclosure
	if err := json.Unmarshal(disclosures[0], &local); err != nil {
		t.Fatal(err)
	}
	if local.Id != "inference:local" {
		t.Fatal("the fixture has no first local disclosure")
	}
	edit(&local)
	localJSON, err := json.Marshal(&local)
	if err != nil {
		t.Fatal(err)
	}
	disclosures[0] = localJSON
	disclosureJSON, err := json.Marshal(disclosures)
	if err != nil {
		t.Fatal(err)
	}
	document["disclosures"] = disclosureJSON
	data, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	return data, testAttestSign(t, self.keys.release, ComputePolicyNamespace, data)
}

// A core with the test policy verifier and the counted member vault and marks store.
type testShownDisclosureWorld struct {
	core   *Sidecar
	attest *testAttestStoreWorld
	store  *ComputePolicyStore
	world  *testDisclosureAckWorld
}

// Assembles a core whose disclosure service renders and acts on the same signed policies.
func newTestShownDisclosureWorld(t *testing.T) *testShownDisclosureWorld {
	t.Helper()
	attest := newTestAttestStoreWorld(t)
	store := attest.open(t, 0)
	world := newTestDisclosureAckWorld(t)
	world.registry = newTestDisclosureRegistry(t, store)
	world.acks = world.acksOf(t, world.config.store)
	check, err := NewComputeDisclosureCheck(&ComputeDisclosureCheckArgs{
		Registry: world.registry, Acks: world.acks, marks: world.marks, Now: world.clock.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	core := &Sidecar{log: NewNoopLogger()}
	core.compute.Store(&sidecarComputeComponents{entries: []*sidecarComputeEntry{
		{
			registration: &sidecarComputeRegistration{name: computeDisclosureComponentName},
			component:    &computeDisclosureComponent{sidecar: core, registry: world.registry, acks: world.acks, marks: world.marks, check: check},
		},
		{
			registration: &sidecarComputeRegistration{name: computeAttestComponentName},
			component:    &ComputeAttest{store: store},
		},
	}})
	return &testShownDisclosureWorld{core: core, attest: attest, store: store, world: world}
}

// The local disclosure as an app reads it.
func (self *testShownDisclosureWorld) localView(t *testing.T, locale string) *ComputeDisclosureView {
	t.Helper()
	list, err := self.core.ComputeDisclosures(t.Context(), locale)
	if err != nil {
		t.Fatal(err)
	}
	for _, view := range list.Disclosures {
		if view.Id == "inference:local" {
			return view
		}
	}
	t.Fatal("the verified list has no local disclosure")
	return nil
}

// The tuple an app acting on the displayed view would send.
func testShownFromView(view *ComputeDisclosureView) ComputeDisclosureShown {
	return ComputeDisclosureShown{Id: view.Id, Version: view.Version, Revision: view.Revision, Locale: view.Locale}
}

// The native acts compare the rendered text again, including when a competing vault write forces a retry.
func TestComputeDisclosureShownActsOnVerifiedText(t *testing.T) {
	fixture := newTestShownDisclosureWorld(t)
	core, store, world := fixture.core, fixture.store, fixture.world
	ctx := t.Context()
	candidate, signature := fixture.attest.policy(t, 3)
	if _, err := store.Offer(candidate, []byte("unverified fixture signature")); !errors.Is(err, ErrComputePolicyRefused) {
		t.Fatalf("offering the unverified policy: %v", err)
	}
	unverified := ComputeDisclosureShown{Id: "inference:local", Version: 1, Locale: "en"}
	for _, act := range []func(context.Context, ComputeDisclosureShown, SidecarActOrigin) error{
		core.AckComputeDisclosureShown, core.OpenedComputeDisclosureShown,
	} {
		if err := act(ctx, unverified, SidecarActConfirmed); !errors.Is(err, ErrDisclosureChanged) {
			t.Fatalf("acting with no verified policy: %v", err)
		}
	}
	if marks, _, err := world.marks.readWithLock(); err != nil || len(marks.Marks) != 0 || world.config.vault.writeCount != 0 {
		t.Fatalf("the unverified acts left marks or acknowledgments: %+v, %v", marks, err)
	}
	if _, err := store.Offer(candidate, signature); err != nil {
		t.Fatal(err)
	}
	first := fixture.localView(t, "en")
	if _, err := store.Offer(fixture.attest.policyWithLocalDisclosure(t, 4, func(disclosure *ComputePolicyDisclosure) {
		disclosure.Version = first.Version + 1
		disclosure.Locales[0].Summary = "The test service keeps the receipt in the vault."
	})); err != nil {
		t.Fatal(err)
	}
	previous := fixture.localView(t, "en")
	previousTranslation := fixture.localView(t, "de")
	if _, err := store.Offer(fixture.attest.policyWithLocalDisclosure(t, 5, func(disclosure *ComputePolicyDisclosure) {
		disclosure.Version, disclosure.Revision = previous.Version, previous.Revision+1
		disclosure.Locales[0].Summary = "The test service saves a receipt to your vault."
		disclosure.Locales = disclosure.Locales[:1]
	})); err != nil {
		t.Fatal(err)
	}
	revised := fixture.localView(t, "en")
	if revised.Version != previous.Version || revised.Revision != previous.Revision+1 || revised.Summary == previous.Summary {
		t.Fatalf("the signed revision did not change the displayed wording: %+v and %+v", previous, revised)
	}
	current := testShownFromView(revised)
	olderVersion := current
	olderVersion.Version = first.Version
	removedTranslation := current
	removedTranslation.Locale = previousTranslation.Locale
	if removedTranslation.Locale != "de" || fixture.localView(t, "de").Locale != current.Locale {
		t.Fatal("the fixture did not remove the German translation")
	}
	for _, shown := range []ComputeDisclosureShown{
		olderVersion,
		testShownFromView(previous),
		removedTranslation,
		{Id: current.Id, Version: current.Version, Revision: current.Revision, Locale: "en-US"},
		{Id: "inference:removed", Version: current.Version, Revision: current.Revision, Locale: current.Locale},
	} {
		if err := core.AckComputeDisclosureShown(ctx, shown, SidecarActConfirmed); !errors.Is(err, ErrDisclosureChanged) {
			t.Errorf("acknowledging %+v: %v", shown, err)
		}
		if err := core.OpenedComputeDisclosureShown(ctx, shown, SidecarActConfirmed); !errors.Is(err, ErrDisclosureChanged) {
			t.Errorf("opening %+v: %v", shown, err)
		}
	}
	if world.config.vault.writeCount != 0 || !fixture.localView(t, "en").Changed {
		t.Fatal("a stale act wrote an acknowledgment or cleared the changed mark")
	}
	if err := core.OpenedComputeDisclosureShown(ctx, current, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	if fixture.localView(t, "en").Changed || world.config.vault.writeCount != 0 {
		t.Fatal("opening did not clear the mark by itself")
	}

	// A competing write makes the config retry, after another verified policy changed the wording.
	document, signature := fixture.attest.policyWithLocalDisclosure(t, 6, func(disclosure *ComputePolicyDisclosure) {
		disclosure.Version, disclosure.Revision = current.Version, current.Revision+1
		disclosure.Locales[0].Summary = "The test service saves your receipt in the vault."
		disclosure.Locales = disclosure.Locales[:1]
	})
	world.config.vault.beforeWrite = func() {
		world.config.vault.put(world.config.laptop, []byte(`{"version":1}`))
		if _, err := store.Offer(document, signature); err != nil {
			t.Fatal(err)
		}
	}
	if err := core.AckComputeDisclosureShown(ctx, current, SidecarActConfirmed); !errors.Is(err, ErrDisclosureChanged) {
		t.Fatalf("a stale acknowledgment after retry: %v", err)
	}
	if world.config.vault.writeCount != 0 {
		t.Fatal("a stale acknowledgment landed")
	}
	afterRetry := fixture.localView(t, "en")
	if afterRetry.Version != revised.Version || afterRetry.Revision != revised.Revision+1 || afterRetry.Summary == revised.Summary {
		t.Fatalf("the retry did not see the newer wording: %+v and %+v", revised, afterRetry)
	}
	current = testShownFromView(afterRetry)
	if err := core.AckComputeDisclosureShown(ctx, current, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	read, err := world.acks.Read(ctx)
	if err != nil || read.Versions[current.Id] != current.Version || world.config.vault.writeCount != 1 {
		t.Fatalf("acknowledgment after showing the current text: %+v, %v", read, err)
	}
}

// A signed revision accepted during the marks read requires the person to open the revised text.
func TestComputeDisclosureShownOpenRechecksAfterMarksRead(t *testing.T) {
	fixture := newTestShownDisclosureWorld(t)
	instance, _, _ := enrolledInstance(t)
	marks := fixture.world.marks
	sealedMarks := storeOf(t, instance, testNetworkId, computeDisclosureMarksClass)
	readMarks := func() (SidecarStore, error) { return sealedMarks, nil }
	marks.store = readMarks
	if _, err := fixture.store.Offer(fixture.attest.policy(t, 3)); err != nil {
		t.Fatal(err)
	}
	first := fixture.localView(t, "en")
	if _, err := fixture.store.Offer(fixture.attest.policyWithLocalDisclosure(t, 4, func(disclosure *ComputePolicyDisclosure) {
		disclosure.Version = first.Version + 1
	})); err != nil {
		t.Fatal(err)
	}
	shown := fixture.localView(t, "en")
	if !shown.Changed {
		t.Fatal("the raised version has no changed mark")
	}
	document, signature := fixture.attest.policyWithLocalDisclosure(t, 5, func(disclosure *ComputePolicyDisclosure) {
		disclosure.Version, disclosure.Revision = shown.Version, shown.Revision+1
		disclosure.Locales[0].Summary = "The test service saves a receipt to your vault."
	})
	marks.store = func() (SidecarStore, error) {
		if _, err := fixture.store.Offer(document, signature); err != nil {
			t.Fatal(err)
		}
		return readMarks()
	}
	err := fixture.core.OpenedComputeDisclosureShown(t.Context(), testShownFromView(shown), SidecarActConfirmed)
	marks.store = readMarks
	if !errors.Is(err, ErrDisclosureChanged) {
		t.Fatalf("opening the superseded wording: %v", err)
	}
	current := fixture.localView(t, "en")
	if !current.Changed || current.Revision != shown.Revision+1 || current.Summary == shown.Summary {
		t.Fatalf("the revised text lost its changed mark: %+v", current)
	}
	if err := fixture.core.OpenedComputeDisclosureShown(t.Context(), testShownFromView(current), SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	if fixture.localView(t, "en").Changed {
		t.Fatal("opening the current wording did not clear the mark")
	}
}

func TestComputePolicyAcceptanceNotifiesDisclosures(t *testing.T) {
	world := newTestAttestStoreWorld(t)
	core := &Sidecar{
		settings:       DefaultSidecarSettings(),
		clock:          world.clock,
		log:            NewNoopLogger(),
		eventCallbacks: NewCallbackList[func(sidecarQueuedEvent)](),
	}
	core.settings.Attest.FetchBaseUrls = nil
	attest, err := newComputeAttest(core)
	if err != nil {
		t.Fatal(err)
	}
	// Use the component's publisher with the fixture's trust and store.
	store := attest.store
	locked := &testAttestLockedStore{open: world.store}
	store.store = locked
	store.verifier = world.verifier
	store.release = nil
	store.state = computePolicyState{}
	store.loaded = false

	seen := []uint64{}
	remove := core.AddEventCallback(func(event SidecarEvent) {
		if event.Kind != SidecarEventComputePolicyChanged || event.DisclosureId != "" || event.Version != 0 {
			t.Errorf("unexpected policy notice: %+v", event)
		}
		if !store.writeLock.TryLock() {
			t.Error("the notice ran under the policy write lock")
		} else {
			store.writeLock.Unlock()
		}
		latest := testAttestNewestVersion(store)
		if persisted := testAttestNewestVersion(world.open(t, 0)); persisted != latest {
			t.Errorf("the notice saw version %d before it persisted, holding %d", latest, persisted)
		}
		seen = append(seen, latest)
	})
	defer remove()
	if _, err := store.Offer(world.policy(t, 3)); err != nil {
		t.Fatal(err)
	}
	raised, signature := world.policyWithLocalDisclosure(t, 4, func(disclosure *ComputePolicyDisclosure) {
		disclosure.Version = 2
	})
	if _, err := store.Offer(raised, signature); err != nil {
		t.Fatal(err)
	}
	if newest := store.Newest().Disclosure("inference:local"); newest == nil || newest.Version != 2 {
		t.Fatalf("the newly accepted disclosure: %+v", newest)
	}
	if _, err := store.Offer(raised, signature); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Offer(world.policy(t, 3)); !errors.Is(err, ErrComputePolicyStale) {
		t.Errorf("older policy: %v", err)
	}
	if _, err := store.Offer(world.policy(t, 4)); !errors.Is(err, ErrComputePolicyConflict) {
		t.Errorf("same version with different bytes: %v", err)
	}
	document, nextSignature := world.policy(t, 5)
	if _, err := store.Offer(document, signature); !errors.Is(err, ErrComputePolicyRefused) {
		t.Errorf("wrong signature: %v", err)
	}
	locked.unlock(nil)
	if _, err := store.Offer(document, nextSignature); !errors.Is(err, ErrSidecarStoreLocked) {
		t.Errorf("the saved policy cannot be replaced while locked: %v", err)
	}
	if !slices.Equal(seen, []uint64{3, 4}) || testAttestNewestVersion(store) != 4 {
		t.Fatalf("policy notices before a successful retry: %v", seen)
	}
	locked.unlock(world.store)
	if _, err := store.Offer(document, nextSignature); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(seen, []uint64{3, 4, 5}) {
		t.Fatalf("policy notices: %v", seen)
	}

	// Cold construction and reads start at the sealed verified version, then notify on a later accept.
	coldNotices := 0
	releaseDocument, releaseSignature := world.policy(t, 3)
	cold, err := NewComputePolicyStore(&ComputePolicyStoreArgs{
		Store: world.store, Verifier: world.verifier, Settings: DefaultAttestSettings(), Clock: world.clock,
		onAccepted:   func() { coldNotices++ },
		releaseGiven: true, releaseDocument: releaseDocument, releaseSignature: releaseSignature,
	})
	if err != nil {
		t.Fatal(err)
	}
	held := cold.Newest()
	if release := cold.Release(); held == nil || held.Version != 5 || release == nil || release.Version != 3 || coldNotices != 0 {
		t.Fatalf("cold policy read: %v, %d notices", held, coldNotices)
	}
	if _, err := cold.Offer(document, nextSignature); err != nil || coldNotices != 0 {
		t.Fatalf("offering the held policy: %v, %d notices", err, coldNotices)
	}
	if _, err := cold.Offer(world.policy(t, 6)); err != nil || coldNotices != 1 {
		t.Fatalf("offering a newer policy: %v, %d notices", err, coldNotices)
	}
}

// An observation follows only the sealed namespace and open keychain that supplied its verified policy.
func TestCurrentDisclosurePolicyUsesEnrolledDirectory(t *testing.T) {
	clock := newTestClock()
	instance := openTestInstance(t, NewSidecarMemoryBackend(), newFakeKeyStore(), cheapKeychainSettings(), clock)
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	enrollTestNetwork(t, instance, testNetworkId)
	enrollTestNetwork(t, instance, otherTestNetworkId)
	first := &SidecarIdentity{NetworkId: testNetworkId, SidecarId: NewId(), ClientId: NewId(), Generation: 1}
	second := &SidecarIdentity{NetworkId: otherTestNetworkId, SidecarId: NewId(), ClientId: NewId(), Generation: 1}
	core := &Sidecar{ctx: t.Context(), instance: instance, log: NewNoopLogger()}
	attach := func(identity *SidecarIdentity) {
		core.stateLock.Lock()
		defer core.stateLock.Unlock()
		networkId := identity.NetworkId
		core.networkId = &networkId
		core.identity = identity
		core.lifecycle = sidecarLifecycle{state: SidecarStateOffline, generation: identity.Generation}
	}
	attach(first)
	world := newTestAttestStoreWorld(t)
	world.clock.Set(testAttestSitting.Add(time.Hour))
	core.clock = world.clock
	secondStore := storeOf(t, instance, second.NetworkId, computePolicyStoreClass)
	world.store = secondStore
	readSecondFile := func() *computePolicyStateFile {
		t.Helper()
		data, err := computePolicyReadStoreFile(func() (io.ReadCloser, error) {
			return secondStore.Open(computePolicyStateName)
		}, DefaultAttestSettings().StateMaxByteCount)
		if err != nil {
			t.Fatal(err)
		}
		file, err := decodeComputePolicyStateFile(data)
		if err != nil {
			t.Fatal(err)
		}
		return file
	}
	legacy := world.open(t, 3)
	if _, err := legacy.Offer(world.policy(t, 5)); err != nil {
		t.Fatal(err)
	}
	kept := func(version uint64, signedAt time.Time, store *ComputePolicyStore) *ComputePolicyTicket {
		t.Helper()
		batch := testAttestBatch(t, world.keys.release, ComputePolicyNamespace, signedAt, version, true)
		made := testAttestTicketAt(t, batch, signedAt)
		ticket, err := world.verifier.VerifyTicket(made.file, world.clock.Now())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.keepTicket(ticket); err != nil {
			t.Fatal(err)
		}
		return ticket
	}
	secondTicket := kept(5, testAttestSitting, legacy)
	secondFloor := testAttestSitting.Add(2 * time.Hour)
	if err := legacy.raiseClockFloor(secondFloor); err != nil {
		t.Fatal(err)
	}
	originalSecond := readSecondFile()
	world.store = &computeAttestSidecarStore{sidecar: core}
	held := world.open(t, 3)
	attest := &ComputeAttest{store: held, disclosureSettings: defaultComputeAttestDisclosureSettings()}
	registrations := []*sidecarComputeRegistration{
		newSidecarComputeRegistration(computeAttestComponentName, func(*Sidecar) (*ComputeAttest, error) { return attest, nil }, nil),
	}
	core.compute.Store(newSidecarComputeComponents(core, registrations))
	check := func(identity *SidecarIdentity, version uint64) {
		t.Helper()
		got, err := core.CurrentDisclosurePolicy()
		want := &ComputeDisclosurePolicySnapshot{
			NetworkId: identity.NetworkId, SidecarId: identity.SidecarId, Generation: identity.Generation, PolicyVersion: version,
		}
		if err != nil || got == nil || *got != *want {
			t.Fatalf("policy observation for enrollment %v: got %+v, %v, want %+v", identity.Generation, got, err, want)
		}
	}
	check(first, 3)
	if _, err := held.Offer(world.policy(t, 7)); err != nil {
		t.Fatal(err)
	}
	check(first, 7)
	firstTicket := kept(7, testAttestSitting.Add(30*time.Minute), held)
	if err := held.noteVersionSeen(20); err != nil {
		t.Fatal(err)
	}

	attach(second)
	attest.refreshDisclosureScope(core, core.currentDisclosureScope())
	if got, err := core.CurrentDisclosurePolicy(); got != nil || !errors.Is(err, errDisclosurePolicySelection) {
		t.Fatalf("the second enrollment accepted an unproven legacy observation: %+v, %v", got, err)
	}
	if got := testAttestNewestVersion(held); got != 7 {
		t.Fatalf("reading the second enrollment changed the gate's held policy to %d", got)
	}
	// The first namespace has already persisted 20. The second must write its own floor without copying its content.
	if err := held.noteVersionSeen(13); err != nil {
		t.Fatal(err)
	}
	file := readSecondFile()
	gateTicket := held.heldTicket()
	if !bytes.Equal(file.Document, originalSecond.Document) || !bytes.Equal(file.Signature, originalSecond.Signature) ||
		file.AcceptedMs != originalSecond.AcceptedMs || !bytes.Equal(file.Ticket, secondTicket.file) ||
		file.TicketAcceptedMs != originalSecond.TicketAcceptedMs || file.HighestSeen != 20 ||
		file.ClockFloorMs != secondFloor.UnixMilli() || gateTicket == nil || !bytes.Equal(gateTicket.file, firstTicket.file) {
		t.Fatal("the second file did not preserve its document and ticket alongside the conservative floors")
	}
	if _, err := held.Offer(world.policy(t, 8)); err != nil {
		t.Fatal(err)
	}
	check(second, 8)
	if file := held.persistedState().state; file.ticket == nil || !bytes.Equal(file.ticket.file, secondTicket.file) ||
		file.highestSeen != 20 || !file.clockFloor.Equal(secondFloor) {
		t.Fatalf("the new policy changed the second namespace's ticket or floors: %+v", file)
	}

	rebound := second.clone()
	rebound.Generation++
	rebound.ClientId = NewId()
	core.setIdentity(nil, rebound)
	core.lifecycle.generation = rebound.Generation
	lastUse := instance.lastUseMillis.Load()
	clock.advance(time.Second)
	check(rebound, 8)
	if got := instance.lastUseMillis.Load(); got != lastUse {
		t.Fatalf("observing policy moved the instance's last use from %d to %d", lastUse, got)
	}

	instance.Lock()
	if policy, err := held.Offer(world.policy(t, 8)); err != nil || policy == nil || policy.Version != 8 {
		t.Fatalf("the duplicate policy needed a writable keychain: %v, %v", policy, err)
	}
	if _, err := held.Offer(world.policy(t, 7)); !errors.Is(err, ErrComputePolicyStale) {
		t.Fatalf("the stale policy needed a writable keychain to be refused: %v", err)
	}
	if ticket, err := held.keepTicket(firstTicket); err != nil || ticket != gateTicket {
		t.Fatalf("the duplicate ticket needed a writable keychain: %v, %v", ticket, err)
	}
	if got, err := core.CurrentDisclosurePolicy(); got != nil || !errors.Is(err, ErrSidecarStoreLocked) {
		t.Fatalf("observing policy while its sealed store was locked: %+v, %v", got, err)
	}
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := instance.keychainFor(second.NetworkId); err != nil {
		t.Fatal(err)
	}
	if got, err := core.CurrentDisclosurePolicy(); got != nil || !errors.Is(err, errDisclosurePolicySelection) {
		t.Fatalf("the reopened keychain reused an observation before authenticating its current file: %+v, %v", got, err)
	}
	attest.refreshDisclosureScope(core, core.currentDisclosureScope())
	check(rebound, 8)
}

// A lifecycle read of a newer scoped file can raise the floor without adopting its policy or freshness ticket.
func TestDisclosureScopeRefreshDoesNotGrantRemoteWork(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	enrollTestNetwork(t, instance, otherTestNetworkId)
	world := newTestAttestStoreWorld(t)
	rawNow := testAttestSitting.Add(2 * time.Hour)
	world.clock.Set(rawNow)
	otherDirectory := storeOf(t, instance, otherTestNetworkId, computePolicyStoreClass)
	world.store = otherDirectory
	readOther := func() []byte {
		t.Helper()
		file, err := computePolicyReadStoreFile(func() (io.ReadCloser, error) {
			return otherDirectory.Open(computePolicyStateName)
		}, DefaultAttestSettings().StateMaxByteCount)
		if err != nil {
			t.Fatal(err)
		}
		return file
	}
	other := world.open(t, 3)
	if _, err := other.Offer(world.policy(t, 9)); err != nil {
		t.Fatal(err)
	}
	batch := testAttestBatch(t, world.keys.release, ComputePolicyNamespace, testAttestSitting, 9, true)
	made := testAttestTicketAt(t, batch, testAttestSitting)
	scoped := *made.ticket
	scoped.NotAfter = testAttestSitting.Add(4 * time.Hour)
	scopedTicketFile := testAttestSignTicket(t, world.keys.release, ComputePolicyNamespace, &scoped)
	ticket, err := world.verifier.VerifyTicket(scopedTicketFile, rawNow)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.keepTicket(ticket); err != nil {
		t.Fatal(err)
	}
	floor := testAttestSitting.Add(3 * time.Hour)
	if err := other.raiseClockFloor(floor); err != nil {
		t.Fatal(err)
	}
	makeGate := func(store *ComputePolicyStore) *ComputePolicyGate {
		t.Helper()
		gate, err := NewComputePolicyGate(&ComputePolicyGateArgs{
			Store: store, Verifier: world.verifier, Settings: DefaultAttestSettings(),
		})
		if err != nil {
			t.Fatal(err)
		}
		return gate
	}
	if lapsed := makeGate(other).check(ComputeRemoteModelCallTee); lapsed != nil {
		t.Fatalf("the selected fixture file must be able to grant work if mistakenly adopted: %v", lapsed)
	}

	core := &Sidecar{ctx: t.Context(), instance: instance, clock: world.clock, log: NewNoopLogger(),
		lifecycle: sidecarLifecycle{state: SidecarStateOffline, generation: 1}}
	attach := func(networkId Id) {
		core.networkId = &networkId
		core.identity = &SidecarIdentity{NetworkId: networkId, SidecarId: NewId(), ClientId: NewId(), Generation: 1}
	}
	attach(testNetworkId)
	world.store = &computeAttestSidecarStore{sidecar: core}
	held := world.open(t, 3)
	if _, err := held.Offer(world.policy(t, 5)); err != nil {
		t.Fatal(err)
	}
	gate := makeGate(held)
	acceptances := 0
	held.onAccepted = func() { acceptances++ }
	if lapsed := gate.check(ComputeRemoteModelCallTee); lapsed == nil {
		t.Fatal("the original gate has no admitted ticket")
	}

	// This ticket is current at the old clock, but expires before the newly selected file's floor.
	short := *made.ticket
	short.NotBefore = rawNow.Add(-time.Hour)
	short.NotAfter = rawNow.Add(30 * time.Minute)
	shortFile := testAttestSignTicket(t, world.keys.release, ComputePolicyNamespace, &short)
	shortTicket, err := world.verifier.VerifyTicket(shortFile, rawNow)
	if err != nil || !shortTicket.Current(rawNow, DefaultAttestSettings()) {
		t.Fatalf("the short ticket must be valid before the scoped floor is read: %v", err)
	}
	attach(otherTestNetworkId)
	attest := &ComputeAttest{store: held, disclosureSettings: defaultComputeAttestDisclosureSettings()}
	registration := newSidecarComputeRegistration(computeAttestComponentName, func(*Sidecar) (*ComputeAttest, error) {
		return attest, nil
	}, nil)
	core.compute.Store(newSidecarComputeComponents(core, []*sidecarComputeRegistration{registration}))
	attest.refreshDisclosureScope(core, core.currentDisclosureScope())
	state := held.snapshot()
	if state.newest == nil || state.newest.Version != 5 || state.ticket != nil || state.highestSeen != 9 || !state.clockFloor.Equal(floor) {
		t.Fatalf("scope refresh granted new authorization or lost a restrictive floor: %+v", state)
	}
	if lapsed := gate.check(ComputeRemoteModelCallTee); lapsed == nil {
		t.Fatal("observer refresh granted remote work")
	}
	if _, err := held.Offer(world.policy(t, 8)); !errors.Is(err, ErrComputePolicyStale) {
		t.Fatalf("the lower offer could replace the selected file's version 9: %v", err)
	}
	if _, err := held.keepTicket(shortTicket); !errors.Is(err, ErrComputePolicyTicketLapsed) {
		t.Fatalf("the expired ticket was accepted against the old clock: %v", err)
	}
	file := held.persistedState().state
	if file.newest == nil || file.newest.Version != 9 || file.ticket == nil || !bytes.Equal(file.ticket.file, ticket.file) {
		t.Fatal("the refusals changed the independently loaded policy or ticket")
	}
	priorBytes := readOther()
	adopted, err := held.Offer(world.policy(t, 9))
	if err != nil || adopted == nil || adopted.Version != 9 || held.Newest() != adopted ||
		held.snapshot().acceptedMs != file.acceptedMs || acceptances != 0 {
		t.Fatalf("the explicit offer did not adopt the existing durable policy without a new acceptance: %v, %v", adopted, err)
	}
	adoptedTicket, err := gate.OfferTicket(ticket.file)
	if err != nil || adoptedTicket == nil || held.heldTicket() != adoptedTicket ||
		held.snapshot().ticketAcceptedMs != file.ticketAcceptedMs || !bytes.Equal(readOther(), priorBytes) {
		t.Fatalf("the explicit offer did not adopt the existing durable ticket without rewriting it: %v, %v", adoptedTicket, err)
	}
	if lapsed := gate.check(ComputeRemoteModelCallTee); lapsed != nil {
		t.Fatalf("explicitly validating both durable artifacts did not update the ordinary gate: %v", lapsed)
	}
	if observed, err := core.CurrentDisclosurePolicy(); observed != nil || !errors.Is(err, errDisclosurePolicySelection) {
		t.Fatalf("adoption proved a legacy acceptance that was never witnessed: %+v, %v", observed, err)
	}

	// A separate ordinary gate will discover the scoped floor while offering that exact same stored ticket.
	if err := other.raiseClockFloor(ticket.NotAfter); err != nil {
		t.Fatal(err)
	}
	attach(testNetworkId)
	expired := world.open(t, 3)
	attach(otherTestNetworkId)
	beforeExpired := readOther()
	if adopted, err := makeGate(expired).OfferTicket(ticket.file); adopted != nil || !errors.Is(err, ErrComputePolicyTicketLapsed) {
		t.Fatalf("the matching stored ticket ignored the newly discovered clock floor: %v, %v", adopted, err)
	}
	if expired.heldTicket() != nil || !bytes.Equal(readOther(), beforeExpired) {
		t.Fatal("refusing the expired ticket changed the gate or the selected file")
	}
}

// A scoped policy offered while its signature is still young enough must still verify after reading that scope.
func TestDisclosureScopedOfferChecksDecisionTime(t *testing.T) {
	world := newTestAttestStoreWorld(t)
	// a policy that outlives its signature, which the default settings' 90 days never allow
	settings := DefaultAttestSettings()
	settings.PolicyMaxLifetime = 2 * settings.SignatureMaxAge
	world.verifier = newComputePolicyVerifier(settings, world.keys.release.Public(), ComputePolicyNamespace, false)
	offeredAt := testAttestNow.Add(time.Hour)
	floor := offeredAt.Add(time.Minute)
	expires := offeredAt.Add(2 * time.Minute)
	decisionTime := offeredAt.Add(3 * time.Minute)
	world.clock.Set(offeredAt)
	backend := &testDisclosureRetryBackend{
		SidecarStoreBackend: NewSidecarMemoryBackend(),
		beforePolicyOpen:    func() { world.clock.Set(decisionTime) },
	}
	instance := newInstanceOn(t, backend, newFakeKeyStore())
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	enrollTestNetwork(t, instance, testNetworkId)
	enrollTestNetwork(t, instance, otherTestNetworkId)
	otherDirectory := storeOf(t, instance, otherTestNetworkId, computePolicyStoreClass)
	world.store = otherDirectory
	other := world.open(t, 3)
	document := testAttestPolicyVersion(t, 9)
	signature := testAttestSignAt(t, world.keys.release, ComputePolicyNamespace, document, expires.Add(-settings.SignatureMaxAge))
	if _, err := other.Offer(document, signature); err != nil {
		t.Fatal(err)
	}
	if err := other.raiseClockFloor(floor); err != nil {
		t.Fatal(err)
	}
	if _, err := world.verifier.Verify(document, signature, floor); err != nil {
		t.Fatalf("the signature must be good at the previously used floor: %v", err)
	}
	readOther := func() []byte {
		t.Helper()
		data, err := computePolicyReadStoreFile(func() (io.ReadCloser, error) {
			return otherDirectory.Open(computePolicyStateName)
		}, DefaultAttestSettings().StateMaxByteCount)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	before := readOther()

	core := &Sidecar{instance: instance, log: NewNoopLogger()}
	attach := func(networkId Id) {
		core.networkId = &networkId
		core.identity = &SidecarIdentity{NetworkId: networkId, SidecarId: NewId(), ClientId: NewId(), Generation: 1}
	}
	attach(testNetworkId)
	world.store = &computeAttestSidecarStore{sidecar: core}
	store := world.open(t, 3)
	if _, err := store.Offer(world.policy(t, 5)); err != nil {
		t.Fatal(err)
	}
	acceptances := 0
	store.onAccepted = func() { acceptances++ }
	attach(otherTestNetworkId)
	backend.armed.Store(true)
	adopted, err := store.Offer(document, signature)
	backend.armed.Store(false)
	if adopted != nil || !errors.Is(err, errComputePolicyValidity) || !world.clock.Now().Equal(decisionTime) ||
		backend.attempts.Load() != 1 {
		t.Fatalf("the offered signature grew too old during the scoped read: %v, %v, %d reads", adopted, err, backend.attempts.Load())
	}
	held := store.snapshot()
	if held.newest == nil || held.newest.Version != 5 || held.highestSeen != 9 || !held.clockFloor.Equal(floor) ||
		acceptances != 0 || !bytes.Equal(readOther(), before) {
		t.Fatal("refusing the old signature changed the held policy or selected file")
	}
}

// A sealed-file backend that can fail exactly one policy open and report subsequent successful opens.
type testDisclosureRetryBackend struct {
	SidecarStoreBackend
	armed            atomic.Bool
	fail             atomic.Bool
	attempts         atomic.Int64
	opened           chan struct{}
	beforePolicyOpen func()
}

// Fails a policy read without changing the rest of the keychain's storage.
func (self *testDisclosureRetryBackend) Open(path string) (io.ReadCloser, error) {
	if !self.armed.Load() || !strings.HasSuffix(path, "/"+computePolicyStoreDirectory+"/"+computePolicyStateName) {
		return self.SidecarStoreBackend.Open(path)
	}
	self.attempts.Add(1)
	if self.beforePolicyOpen != nil {
		self.beforePolicyOpen()
	}
	if self.fail.Swap(false) {
		return nil, errors.New("the test's first scoped policy read failed")
	}
	reader, err := self.SidecarStoreBackend.Open(path)
	if err == nil {
		select {
		case self.opened <- struct{}{}:
		default:
		}
	}
	return reader, err
}

// Delivers the policy recovery worker's retry only when the test releases it.
type testDisclosureRetryClock struct {
	*testAttestClock
	armed chan time.Duration
	fire  chan time.Time
}

// Exposes the requested retry interval without sleeping.
func (self *testDisclosureRetryClock) After(delay time.Duration) <-chan time.Time {
	select {
	case self.armed <- delay:
	default:
	}
	return self.fire
}

// One transient scoped read after unlock is retried without a second enrollment event or an active app observer.
func TestDisclosureScopeWorkerRetriesOneFailedReopen(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	backend := &testDisclosureRetryBackend{SidecarStoreBackend: NewSidecarMemoryBackend(), opened: make(chan struct{}, 1)}
	instance := newInstanceOn(t, backend, newFakeKeyStore())
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	enrollTestNetwork(t, instance, testNetworkId)
	world := newTestAttestStoreWorld(t)
	clock := &testDisclosureRetryClock{
		testAttestClock: world.clock, armed: make(chan time.Duration, 1), fire: make(chan time.Time, 1),
	}
	networkId := testNetworkId
	core := &Sidecar{
		ctx: ctx, instance: instance, clock: clock, networkId: &networkId, log: NewNoopLogger(),
		identity:       &SidecarIdentity{NetworkId: networkId, SidecarId: NewId(), ClientId: NewId(), Generation: 1},
		lifecycle:      sidecarLifecycle{state: SidecarStateOffline, generation: 1},
		eventCallbacks: NewCallbackList[func(sidecarQueuedEvent)](),
	}
	world.store = &computeAttestSidecarStore{sidecar: core}
	store := world.open(t, 0)
	settings := defaultComputeAttestDisclosureSettings()
	attest := &ComputeAttest{store: store, disclosureSettings: settings}
	registration := newSidecarComputeRegistration(computeAttestComponentName, func(*Sidecar) (*ComputeAttest, error) {
		return attest, nil
	}, nil)
	core.compute.Store(newSidecarComputeComponents(core, []*sidecarComputeRegistration{registration}))
	if _, err := store.Offer(world.policy(t, 3)); err != nil {
		t.Fatal(err)
	}

	instance.Lock()
	backend.armed.Store(true)
	backend.fail.Store(true)
	done := attest.followDisclosureScopes(core)
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	select {
	case delay := <-clock.armed:
		if delay != settings.ReadRetryDelay {
			t.Fatalf("worker retry delay %s, want %s", delay, settings.ReadRetryDelay)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the reopened scope did not retry its failed policy read")
	}
	clock.fire <- clock.Now()
	select {
	case <-backend.opened:
	case <-time.After(5 * time.Second):
		t.Fatal("the retry did not reopen the policy file")
	}
	loaded := make(chan struct{})
	go func() {
		store.writeLock.Lock()
		store.writeLock.Unlock()
		close(loaded)
	}()
	select {
	case <-loaded:
	case <-time.After(5 * time.Second):
		t.Fatal("the retried policy load did not complete")
	}
	if got, err := core.CurrentDisclosurePolicy(); err != nil || got == nil || got.PolicyVersion != 3 {
		t.Fatalf("the warm witness did not recover after the retry: %+v, %v", got, err)
	}
	if attempts := backend.attempts.Load(); attempts != 2 {
		t.Fatalf("the worker opened the policy %d times, want two attempts", attempts)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the policy scope worker did not stop")
	}
}

// A higher version is taken, an older one or one under the release's copy refused, the same document again is the
// newest, the same version with other bytes a conflict; a restart keeps what was taken, and a newer release's copy
// outranks it.
func TestComputePolicyStoreTakesOnlyHigher(t *testing.T) {
	world := newTestAttestStoreWorld(t)
	store := world.open(t, 3)
	if testAttestNewestVersion(store) != 3 || store.HighestSeen() != 3 || store.Release() == nil || store.Release().Version != 3 {
		t.Fatalf("from the release's copy: newest %d, highest %d", testAttestNewestVersion(store), store.HighestSeen())
	}
	if _, err := store.Offer(world.policy(t, 2)); !errors.Is(err, ErrComputePolicyStale) {
		t.Errorf("a policy older than the release's copy: %v", err)
	}
	taken, err := store.Offer(world.policy(t, 4))
	if err != nil || taken.Version != 4 || testAttestNewestVersion(store) != 4 || store.HighestSeen() != 4 {
		t.Fatalf("version 4: %v, %v, newest %d", taken, err, testAttestNewestVersion(store))
	}
	if _, err := store.Offer(world.policy(t, 3)); !errors.Is(err, ErrComputePolicyStale) {
		t.Errorf("an older version after a newer: %v", err)
	}
	again, err := store.Offer(world.policy(t, 4))
	if err != nil || again != store.Newest() {
		t.Errorf("the same document again: %v, %v", again, err)
	}
	other := testAttestPolicyEdit(t, `"version": 3,`, `"version": 4,`)
	other = []byte(string(other)[:len(other)-2] + " \n}\n")
	if _, err := store.Offer(other, testAttestSign(t, world.keys.release, ComputePolicyNamespace, other)); !errors.Is(err, ErrComputePolicyConflict) {
		t.Errorf("version 4 with other bytes: %v", err)
	}
	if _, err := store.Offer(testAttestPolicyVersion(t, 5), testAttestVector(t, "policy.json.sig")); !errors.Is(err, ErrComputePolicyRefused) {
		t.Errorf("version 5 under another document's signature: %v", err)
	}
	if testAttestNewestVersion(store) != 4 {
		t.Errorf("a refusal moved the newest to %d", testAttestNewestVersion(store))
	}

	restarted := world.open(t, 3)
	if testAttestNewestVersion(restarted) != 4 || restarted.HighestSeen() != 4 {
		t.Errorf("after a restart: newest %d, highest %d", testAttestNewestVersion(restarted), restarted.HighestSeen())
	}
	if _, err := restarted.Offer(world.policy(t, 3)); !errors.Is(err, ErrComputePolicyStale) {
		t.Errorf("after a restart, an older version: %v", err)
	}

	upgraded := world.open(t, 6)
	if testAttestNewestVersion(upgraded) != 6 || upgraded.HighestSeen() != 6 {
		t.Errorf("a newer release's copy: newest %d, highest %d", testAttestNewestVersion(upgraded), upgraded.HighestSeen())
	}
	if _, err := upgraded.Offer(world.policy(t, 5)); !errors.Is(err, ErrComputePolicyStale) {
		t.Errorf("a version under the newer release's copy: %v", err)
	}
}

// The highest version anything verified named survives a restart, and only rises.
func TestComputePolicyHighestSeenPersists(t *testing.T) {
	world := newTestAttestStoreWorld(t)
	store := world.open(t, 0)
	if store.Newest() != nil || store.HighestSeen() != 0 {
		t.Fatalf("a store with no copy: %v, %d", store.Newest(), store.HighestSeen())
	}
	if _, err := store.Offer(world.policy(t, 4)); err != nil {
		t.Fatal(err)
	}
	if err := store.noteVersionSeen(7); err != nil || store.HighestSeen() != 7 {
		t.Fatalf("noting version 7: %v, %d", err, store.HighestSeen())
	}
	if err := store.noteVersionSeen(5); err != nil || store.HighestSeen() != 7 {
		t.Errorf("a lower version moved it: %v, %d", err, store.HighestSeen())
	}
	restarted := world.open(t, 0)
	if restarted.HighestSeen() != 7 || testAttestNewestVersion(restarted) != 4 {
		t.Errorf("after a restart: highest %d, newest %d", restarted.HighestSeen(), testAttestNewestVersion(restarted))
	}
	if _, err := restarted.Offer(world.policy(t, 7)); err != nil || restarted.HighestSeen() != 7 || testAttestNewestVersion(restarted) != 7 {
		t.Errorf("the version seen, taken: %v, highest %d", err, restarted.HighestSeen())
	}
}

// A policy past its not_after stays the newest and answers not current; the gate decides what that stops.
func TestComputePolicyStoreKeepsAPolicyPastItsNotAfter(t *testing.T) {
	world := newTestAttestStoreWorld(t)
	store := world.open(t, 3)
	past := time.Date(2027, time.March, 1, 0, 0, 0, 0, time.UTC)
	world.clock.Set(past)
	taken, err := store.Offer(world.policy(t, 4))
	if err != nil || store.Newest() != taken || taken.Current(past) || !taken.Current(testAttestNow) {
		t.Errorf("a policy past its not_after: %v, current %t", err, taken != nil && taken.Current(past))
	}
}

// A store that cannot read its file, before enrollment or while its keychain is locked: unlockable at will.
type testAttestLockedStore struct {
	stateLock sync.Mutex
	open      SidecarStore
}

func (self *testAttestLockedStore) unlock(store SidecarStore) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.open = store
}

func (self *testAttestLockedStore) current() (SidecarStore, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.open == nil {
		return nil, ErrSidecarStoreLocked
	}
	return self.open, nil
}

func (self *testAttestLockedStore) Open(name string) (io.ReadCloser, error) {
	store, err := self.current()
	if err != nil {
		return nil, err
	}
	return store.Open(name)
}

func (self *testAttestLockedStore) Create(name string) (SidecarStoreWriter, error) {
	store, err := self.current()
	if err != nil {
		return nil, err
	}
	return store.Create(name)
}

func (self *testAttestLockedStore) Remove(name string) error {
	store, err := self.current()
	if err != nil {
		return err
	}
	return store.Remove(name)
}

func (self *testAttestLockedStore) List(prefix string) ([]SidecarStoreEntry, error) {
	store, err := self.current()
	if err != nil {
		return nil, err
	}
	return store.List(prefix)
}

func (self *testAttestLockedStore) Directory(name string, class string) (SidecarStore, error) {
	store, err := self.current()
	if err != nil {
		return nil, err
	}
	return store.Directory(name, class)
}

// While the file cannot be read, the release's copy serves alone and nothing new is taken, though what an offer named
// raises the highest seen in memory; once it can, the file is read and offers are taken.
func TestComputePolicyStoreServesTheReleaseCopyWhileLocked(t *testing.T) {
	world := newTestAttestStoreWorld(t)
	locked := &testAttestLockedStore{}
	unlocked := world.store
	world.store = locked
	store := world.open(t, 3)
	if testAttestNewestVersion(store) != 3 {
		t.Fatalf("locked: newest %d", testAttestNewestVersion(store))
	}
	if _, err := store.Offer(world.policy(t, 4)); !errors.Is(err, ErrSidecarStoreLocked) {
		t.Errorf("an offer while locked: %v", err)
	}
	if testAttestNewestVersion(store) != 3 || store.HighestSeen() != 4 {
		t.Errorf("after a locked offer: newest %d, highest %d", testAttestNewestVersion(store), store.HighestSeen())
	}
	locked.unlock(unlocked)
	if _, err := store.Offer(world.policy(t, 4)); err != nil || testAttestNewestVersion(store) != 4 {
		t.Errorf("unlocked: %v, newest %d", err, testAttestNewestVersion(store))
	}
}

// A state file whose policy this build refuses, its pins changed, is dropped as it is read, keeping what it named.
func TestComputePolicyStoreDropsWhatThisBuildRefuses(t *testing.T) {
	world := newTestAttestStoreWorld(t)
	if _, err := world.open(t, 0).Offer(world.policy(t, 4)); err != nil {
		t.Fatal(err)
	}
	world.verifier = newComputePolicyVerifier(DefaultAttestSettings(), world.keys.otherRelease.Public(), ComputePolicyNamespace, false)
	reopened := world.open(t, 0)
	if reopened.Newest() != nil || reopened.HighestSeen() != 4 {
		t.Errorf("a refused state: newest %v, highest %d", reopened.Newest(), reopened.HighestSeen())
	}
}

// The release's copy is both files or none; half a copy is an error.
func TestComputePolicyReleaseCopyIsWholeOrAbsent(t *testing.T) {
	directory := "release"
	both := fstest.MapFS{
		directory + "/" + computePolicyReleaseDocumentName:  {Data: []byte("document")},
		directory + "/" + computePolicyReleaseSignatureName: {Data: []byte("signature")},
		directory + "/README.md":                            {Data: []byte("readme")},
	}
	document, signature, err := computePolicyReleaseCopyFrom(both, directory)
	if err != nil || string(document) != "document" || string(signature) != "signature" {
		t.Errorf("both: %q, %q, %v", document, signature, err)
	}
	none := fstest.MapFS{directory + "/README.md": {Data: []byte("readme")}}
	if document, signature, err := computePolicyReleaseCopyFrom(none, directory); document != nil || signature != nil || err != nil {
		t.Errorf("none: %q, %q, %v", document, signature, err)
	}
	half := fstest.MapFS{directory + "/" + computePolicyReleaseDocumentName: {Data: []byte("document")}}
	if _, _, err := computePolicyReleaseCopyFrom(half, directory); err == nil {
		t.Error("half a copy was taken")
	}
}

// A source build embeds no copy, only the directory's README.
func TestComputePolicySourceBuildCarriesNoReleaseCopy(t *testing.T) {
	document, signature, err := computePolicyReleaseCopy()
	if document != nil || signature != nil || err != nil {
		t.Errorf("a source build's copy: %d bytes, %d bytes, %v", len(document), len(signature), err)
	}
}

// On a Sidecar the component is constructed with it, serves no policy in a build from this tree, and refuses a policy
// signed by keys other than the app releases' own, which every build pins.
func TestSidecarComputePolicyStoreRefusesOtherKeys(t *testing.T) {
	instance, enrollment := newTestEnrolledInstance(t)
	settings := testSidecarSettings(newTestSidecarPlatform())
	settings.Attest = DefaultAttestSettings()
	// no serving path, so nothing here reaches past the test
	settings.Attest.FetchBaseUrls = []string{}
	sidecar := newTestRunningSidecar(t, instance, &enrollment.networkId, settings)
	store, err := sidecar.ComputePolicyStore()
	if err != nil {
		t.Fatal(err)
	}
	if store.Newest() != nil || store.HighestSeen() != 0 {
		t.Errorf("a source build's store: %v, %d", store.Newest(), store.HighestSeen())
	}
	document := testAttestPolicyDocument(t)
	name := "policy.json.sig"
	if computePolicyStagingBuild {
		name = "policy.json.staging.sig"
	}
	if _, err := store.Offer(document, testAttestVector(t, name)); !errors.Is(err, errComputePolicySignature) {
		t.Errorf("an offer by the test keys: %v", err)
	}
}
