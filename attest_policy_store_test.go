//go:build !ios_extension && !sidecar_http && !js

// The store (ATTEST-M11-01): only higher versions, never one older than the release's copy, across restarts; the
// highest version seen, persisted; the release's copy alone while the file cannot be read; and the component on a
// Sidecar, which in a build from this tree pins no root.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"sync"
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
	return document, testAttestSign(t, self.keys.policy, ComputePolicyNamespace, document)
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
	return data, testAttestSign(t, self.keys.policy, ComputePolicyNamespace, data)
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
	core.compute.Store(&sidecarComputeComponents{entries: []*sidecarComputeEntry{{
		registration: &sidecarComputeRegistration{name: computeDisclosureComponentName},
		component:    &computeDisclosureComponent{sidecar: core, registry: world.registry, acks: world.acks, marks: world.marks, check: check},
	}}})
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
	if _, err := store.Offer(other, testAttestSign(t, world.keys.policy, ComputePolicyNamespace, other)); !errors.Is(err, ErrComputePolicyConflict) {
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
	world.verifier = newComputePolicyVerifier(DefaultAttestSettings(), nil, ComputePolicyNamespace, false)
	world.verifier.roots = append(world.verifier.roots, world.keys.otherRelease.PublicKey())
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

// On a Sidecar the component is constructed with it, serves no policy in a build from this tree, and refuses every
// offer, since the build pins no release key.
func TestSidecarComputePolicyStoreRefusesWithNoRoot(t *testing.T) {
	if computePolicyReleaseKeys != "" {
		t.Skip("this build pins a release key")
	}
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
	if _, err := store.Offer(document, testAttestVector(t, "policy.json.sig")); !errors.Is(err, errComputePolicyNoRoot) {
		t.Errorf("an offer to a build with no root: %v", err)
	}
}
