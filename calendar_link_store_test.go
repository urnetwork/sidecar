//go:build !ios_extension && !sidecar_http

// The member's calendar links (DESIGN-COMPUTE §23.6; MAILCAL-M13-01): save, list, open, replace, remove, the default,
// the member's count, writes held to the version read, and who opens nothing, on the seal's test world
// (oauth_seal_test.go): real HPKE-XWing seals to ReaderKeys signed by each device's identity key, secret repos held to
// the version each write read, and each device's keeper keeping link.json by the kind calendar_link.go registers.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// The store's repos over a device of the seal's world: its store, and the creation and deletion of a link's repo.
type testCalendarLinkRepos struct {
	*testDeviceSealDevice
	// whether the world's evs takes versionless files; true unless a test says otherwise
	versionless bool
	// what a wait for that answer gives in its place, nil for the answer
	awaitVersionless func(ctx context.Context, timeout time.Duration) (bool, error)
	// the repos this device created
	created []Id
}

func (self *testCalendarLinkRepos) createRepo(ctx context.Context, memberId Id, confirmed bool) (Id, error) {
	if !confirmed {
		return Id{}, errors.New("an unconfirmed creation")
	}
	repoId := self.world.newRepo(memberId)
	self.created = append(self.created, repoId)
	return repoId, nil
}

func (self *testCalendarLinkRepos) deleteRepo(ctx context.Context, repoId Id) error {
	self.world.stateLock.Lock()
	defer self.world.stateLock.Unlock()
	repo := self.world.repos[repoId]
	if repo == nil {
		return errors.New("no such repo")
	}
	repo.deleted = true
	repo.files = map[string]*testDeviceSealFile{}
	return nil
}

func (self *testCalendarLinkRepos) versionlessAdmitted() bool {
	return self.versionless
}

// The test's answer where it set one, else whether versionless forms are admitted.
func (self *testCalendarLinkRepos) awaitVersionlessAdmitted(ctx context.Context, timeout time.Duration) (bool, error) {
	if self.awaitVersionless != nil {
		return self.awaitVersionless(ctx, timeout)
	}
	return self.versionless, nil
}

// Records which member's repos were scanned and lets a test supersede a read after it has fetched a record.
type testCalendarLinkReadRepos struct {
	calendarLinkRepos
	members   []Id
	readErr   error
	afterRead func()
}

func (self *testCalendarLinkReadRepos) secretRepos(memberId Id) ([]Id, error) {
	self.members = append(self.members, memberId)
	return self.calendarLinkRepos.secretRepos(memberId)
}

func (self *testCalendarLinkReadRepos) readFile(ctx context.Context, repoId Id, path string, maxByteCount int) (*deviceSealFile, error) {
	file, err := self.calendarLinkRepos.readFile(ctx, repoId, path, maxByteCount)
	if self.afterRead != nil {
		self.afterRead()
	}
	if self.readErr != nil {
		return nil, self.readErr
	}
	return file, err
}

// A device whose verified admission lookup can fail before the link store enumerates any repos.
type testCalendarLinkReadHost struct {
	deviceSealHost
	admissionErr error
}

func (self *testCalendarLinkReadHost) self() (*deviceSealSelf, error) {
	if self.admissionErr != nil {
		return nil, self.admissionErr
	}
	return self.deviceSealHost.self()
}

// A logger that keeps every line, for the scan of what a store logged. Safe for concurrent use.
type testCalendarLinkLogger struct {
	stateLock sync.Mutex
	lines     []string
}

func (self *testCalendarLinkLogger) add(line string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.lines = append(self.lines, line)
}

func (self *testCalendarLinkLogger) Info(args ...any) { self.add(fmt.Sprint(args...)) }
func (self *testCalendarLinkLogger) Infof(format string, args ...any) {
	self.add(fmt.Sprintf(format, args...))
}
func (self *testCalendarLinkLogger) Warningf(format string, args ...any) {
	self.add(fmt.Sprintf(format, args...))
}
func (self *testCalendarLinkLogger) Errorf(format string, args ...any) {
	self.add(fmt.Sprintf(format, args...))
}
func (self *testCalendarLinkLogger) V(level int32) Verbose { return testCalendarLinkVerbose{log: self} }

func (self *testCalendarLinkLogger) text() string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return strings.Join(self.lines, "\n")
}

// Every level enabled, so every guarded line is scanned too.
type testCalendarLinkVerbose struct {
	log *testCalendarLinkLogger
}

func (self testCalendarLinkVerbose) Enabled() bool    { return true }
func (self testCalendarLinkVerbose) Info(args ...any) { self.log.Info(args...) }
func (self testCalendarLinkVerbose) Infof(format string, args ...any) {
	self.log.Infof(format, args...)
}

// One device's links: its store, its repos, and a keeper that keeps link.json.
type testCalendarLinkDevice struct {
	*testDeviceSealDevice
	repos  *testCalendarLinkRepos
	store  *CalendarLinkStore
	keeper *DeviceSealKeeper
	log    *testCalendarLinkLogger
	pokes  int
}

// The kind calendar_link.go registers.
func testCalendarLinkKind(t testing.TB) *DeviceSealRecordKind {
	for _, kind := range deviceSealRecordKinds {
		if kind.FileName == calendarLinkFileName {
			return kind
		}
	}
	t.Fatal("link.json is no registered sealed record kind")
	return nil
}

// A device of the world with its link store and keeper, the store under settings, nil for the defaults.
func newTestCalendarLinkDevice(t testing.TB, world *testDeviceSealWorld, args *testDeviceSealDeviceArgs, settings *CalendarSettings) *testCalendarLinkDevice {
	device := &testCalendarLinkDevice{testDeviceSealDevice: world.device(args), log: &testCalendarLinkLogger{}}
	device.repos = &testCalendarLinkRepos{testDeviceSealDevice: device.testDeviceSealDevice, versionless: true}
	keeper, err := newDeviceSealKeeper(&deviceSealKeeperArgs{
		Sealer: device.sealer,
		Store:  device.testDeviceSealDevice,
		Kinds:  []*DeviceSealRecordKind{testCalendarLinkKind(t)},
		Clock:  world.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	device.keeper = keeper
	store, err := newCalendarLinkStore(&calendarLinkStoreArgs{
		Sealer:   device.sealer,
		Repos:    device.repos,
		Settings: settings,
		Clock:    world.clock,
		Log:      device.log,
		Poke:     func() { device.pokes += 1 },
	})
	if err != nil {
		t.Fatal(err)
	}
	device.store = store
	return device
}

// The keeper's sync of repoId, which must not fail.
func (self *testCalendarLinkDevice) syncLinks(t testing.TB, repoId Id) *DeviceSealRepoSync {
	t.Helper()
	result, err := self.keeper.SyncRepo(context.Background(), repoId)
	if err != nil {
		t.Fatalf("a keeper's sync of %s: %v", repoId, err)
	}
	return result
}

// A caldav link's save, confirmed.
func testCalendarLinkCaldavArgs(label string, password string) *CalendarLinkSaveArgs {
	return &CalendarLinkSaveArgs{
		Confirmed: true,
		Label:     label,
		Form:      CalendarLinkFormCaldav,
		Url:       "https://caldav.calendar.example/dav/calendars/user/person@mail.example/" + label + "/",
		Username:  "person@mail.example",
		Secret:    []byte(password),
		Calendar:  &CalendarLinkCalendar{Name: "Calendar " + label},
		Account:   "https://caldav.calendar.example/dav/principals/user/person@mail.example/",
		Writable:  true,
		TimeZone:  "Europe/Amsterdam",
	}
}

// An ics link's save, confirmed, the address its secret.
func testCalendarLinkIcsArgs(label string, address string) *CalendarLinkSaveArgs {
	return &CalendarLinkSaveArgs{
		Confirmed: true,
		Label:     label,
		Form:      CalendarLinkFormIcs,
		Secret:    []byte(address),
		Calendar:  &CalendarLinkCalendar{Name: "Feed " + label},
	}
}

// A member-bound list uses its admitted member for enumeration, refuses an unproven admission, and preserves an I/O
// error only while the read's authority still holds.
func TestCalendarLinksForMemberUsesAdmission(t *testing.T) {
	ctx := t.Context()
	world := newTestDeviceSealWorld(t)
	member, other := NewId(), NewId()
	owner := newTestCalendarLinkDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true}, nil)
	viewer := newTestCalendarLinkDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true, readOnly: true}, nil)
	link, err := owner.store.Save(ctx, testCalendarLinkCaldavArgs("personal", "a synthetic app password"))
	if err != nil {
		t.Fatal(err)
	}
	repos := &testCalendarLinkReadRepos{calendarLinkRepos: viewer.repos}
	viewer.store.repos = repos
	host := &testCalendarLinkReadHost{deviceSealHost: viewer.store.sealer.host}
	viewer.store.sealer.host = host
	core, _ := newTestCalendarLinkReadCore(t, viewer)
	if views, err := core.CalendarLinksForMember(ctx, other); views != nil || !errors.Is(err, ErrCalendarLinkRefused) {
		t.Fatalf("a different member's read returned %d views and %v", len(views), err)
	}
	if len(repos.members) != 0 {
		t.Fatal("a mismatched member enumerated repos")
	}
	if views, err := core.CalendarLinksForMember(ctx, member); err != nil || len(views) != 1 || views[0].RepoId != link.RepoId {
		t.Fatalf("a matching read-only device returned %d views and %v", len(views), err)
	}
	for _, missing := range []string{"no verified authorization state", "the admission is absent"} {
		host.admissionErr = errors.New(missing)
		if views, err := core.CalendarLinksForMember(ctx, member); views != nil || !errors.Is(err, ErrCalendarLinkRefused) {
			t.Fatalf("an unproven read returned %d views and %v", len(views), err)
		}
	}
	host.admissionErr = nil
	if len(repos.members) != 1 {
		t.Fatal("a refresh without verified authority enumerated repos")
	}
	storageErr := errors.New("a temporary calendar read failure")
	repos.readErr = storageErr
	if views, err := core.CalendarLinksForMember(ctx, member); views != nil || !errors.Is(err, storageErr) {
		t.Fatalf("a storage failure with current authority returned %d views and %v", len(views), err)
	}
	repos.afterRead = func() {
		world.stateLock.Lock()
		defer world.stateLock.Unlock()
		world.consentIds[member] = []Id{owner.id}
	}
	for _, scanErr := range []error{nil, storageErr} {
		world.stateLock.Lock()
		world.consentIds[member] = []Id{owner.id, viewer.id}
		world.stateLock.Unlock()
		repos.readErr = scanErr
		if views, err := core.CalendarLinksForMember(ctx, member); views != nil || !errors.Is(err, ErrCalendarLinkRefused) {
			t.Fatalf("a read whose consent ended returned %d views and %v with storage failure %v", len(views), err, scanErr)
		}
	}
	if !slices.Equal(repos.members, []Id{member, member, member, member}) {
		t.Fatal("a scan did not use the admitted member")
	}
}

// Another of the member's devices makes or deletes a secret repo at this moment, or stopped halfway: it can hold no link,
// so the person's links are listed and a new one is saved beside it. A repo that is still settling is read again, and one
// that may hold a link and stays unreadable ends the list after its waits.
func TestCalendarLinksBesideAHalfMadeRepo(t *testing.T) {
	unformed, unkeyed, _, deleted := testPlanRepoErrors()
	for _, row := range []struct {
		err error
		// the reads that answer err before the repo's file is served; 0 for every read
		count int
		// the waits of the list and of the save after it
		listWaits int
		saveWaits int
		lists     bool
	}{
		{err: unformed, lists: true},
		{err: deleted, lists: true},
		{err: unkeyed, count: 2, listWaits: 2, lists: true},
		{err: unkeyed, listWaits: 3, saveWaits: 3},
	} {
		world, member := newTestDeviceSealWorld(t), NewId()
		device := newTestCalendarLinkDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true}, nil)
		if _, err := device.store.Save(t.Context(), testCalendarLinkCaldavArgs("personal", "a synthetic app password")); err != nil {
			t.Fatal(err)
		}
		device.store.settings.LinkListRepoWaitCount = 3
		world.clock.firesWaits = true
		device.store.repos = &testCalendarLinkBrokenRepo{calendarLinkRepos: device.repos, repoId: world.newRepo(member), err: row.err, count: row.count}
		// runs act, firing the waits it is due
		during := func(waits int, act func()) {
			waited := world.clock.waitCount.Value()
			done := make(chan struct{})
			go func() {
				defer close(done)
				act()
			}()
			for wait := range waits {
				world.clock.awaitWaitCount(waited + wait + 1)
				world.clock.Advance(device.store.settings.LinkListRepoWait)
			}
			<-done
			if waitCount := world.clock.waitCount.Value() - waited; waitCount != waits {
				t.Errorf("beside a repo that answers %v: %d waits, want %d", row.err, waitCount, waits)
			}
		}
		var links []*CalendarLinkEntry
		var err error
		during(row.listWaits, func() {
			links, err = device.store.List(t.Context())
		})
		if (err == nil) != row.lists || row.lists && len(links) != 1 || !row.lists && !errors.Is(err, row.err) {
			t.Errorf("beside a repo that answers %v: %d links, %v", row.err, len(links), err)
		}
		during(row.saveWaits, func() {
			_, err = device.store.Save(t.Context(), testCalendarLinkCaldavArgs("work", "another synthetic app password"))
		})
		if (err == nil) != row.lists {
			t.Errorf("a link saved beside a repo that answers %v: %v", row.err, err)
		}
	}
}

// Repos of which one answers err to each read, or to its first count.
type testCalendarLinkBrokenRepo struct {
	calendarLinkRepos
	repoId Id
	err    error
	// 0 for every read
	count int
	reads int
}

// Fails for the one repo.
func (self *testCalendarLinkBrokenRepo) readFile(ctx context.Context, repoId Id, path string, maxByteCount int) (*deviceSealFile, error) {
	if repoId == self.repoId {
		self.reads += 1
		if self.count == 0 || self.reads <= self.count {
			return nil, self.err
		}
	}
	return self.calendarLinkRepos.readFile(ctx, repoId, path, maxByteCount)
}

// A native core and its calendar store with a locally committed identity and no running network calls. The test
// advances the binding and starts its successor independently, as pairing and the run loop do.
func newTestCalendarLinkReadCore(t *testing.T, device *testCalendarLinkDevice) (*Sidecar, func(generation int64, start bool)) {
	t.Helper()
	binding := testBindingFields()
	binding.SidecarId = device.id
	instance, secrets := newIdentityTestSecrets(t, binding.NetworkId)
	identitySeed, clientKeySeed := testBindingSeeds()
	keys := &sidecarIdentityKeys{identitySeed: identitySeed, clientKeySeed: clientKeySeed}
	t.Cleanup(keys.erase)
	networkId, connectInstanceId := binding.NetworkId, NewId()
	core := &Sidecar{ctx: t.Context(), instance: instance, networkId: &networkId}
	core.compute.Store(&sidecarComputeComponents{entries: []*sidecarComputeEntry{{
		registration: &sidecarComputeRegistration{name: calendarLinkComponentName},
		component:    device.store,
	}}})
	bind := func(generation int64, start bool) {
		t.Helper()
		binding.Generation, binding.ClientId = generation, NewId()
		signed, err := NewSidecarIdentityBinding(binding, keys.identitySeed, keys.clientKeySeed)
		if err != nil {
			t.Fatal(err)
		}
		identity, err := persistSidecarIdentity(secrets, keys, signed)
		if err != nil {
			t.Fatal(err)
		}
		if err := instance.RecordNetwork(SidecarNetworkRecord{
			NetworkId: networkId, SidecarId: identity.SidecarId, ClientId: identity.ClientId,
			ConnectInstanceId: connectInstanceId, Generation: generation,
		}); err != nil {
			t.Fatal(err)
		}
		if !start {
			return
		}
		if core.generation != nil {
			core.generation.cancel()
		}
		ctx, cancel := context.WithCancel(t.Context())
		t.Cleanup(cancel)
		core.setIdentity(secrets, identity)
		core.generation = &sidecarGeneration{identity: identity, networkId: networkId, generation: generation, ctx: ctx, cancel: cancel}
	}
	bind(1, true)
	return core, bind
}

func TestCalendarLinksForMemberFencesGenerationOnCommittedReplacement(t *testing.T) {
	testCalendarLinksForMemberFencesGeneration(t, "committed replacement")
}

func TestCalendarLinksForMemberFencesGenerationWhenMemberReturnsOnNewGeneration(t *testing.T) {
	testCalendarLinksForMemberFencesGeneration(t, "member returns on a new generation")
}

func TestCalendarLinksForMemberFencesGenerationOnOwnerCancellation(t *testing.T) {
	testCalendarLinksForMemberFencesGeneration(t, "generation canceled")
}

func TestCalendarLinksForMemberFencesGenerationOnCallerCancellation(t *testing.T) {
	testCalendarLinksForMemberFencesGeneration(t, "caller canceled")
}

// Views use the native store and are discarded if the read's owner or caller ends during the scan.
func testCalendarLinksForMemberFencesGeneration(t *testing.T, change string) {
	t.Helper()
	world := newTestDeviceSealWorld(t)
	member, other := NewId(), NewId()
	device := newTestCalendarLinkDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true}, nil)
	entry, err := device.store.Save(t.Context(), testCalendarLinkCaldavArgs("personal", "a synthetic app password"))
	if err != nil {
		t.Fatal(err)
	}
	core, bind := newTestCalendarLinkReadCore(t, device)
	if views, err := core.CalendarLinksForMember(t.Context(), member); err != nil || len(views) != 1 ||
		views[0].RepoId != entry.RepoId || views[0].Host != "caldav.calendar.example" || views[0].Calendar != "Calendar personal" {
		t.Fatalf("a matching read returned %d views and %v", len(views), err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	expected := ErrCalendarLinkRefused
	if change == "caller canceled" {
		expected = context.Canceled
	}
	device.store.repos = &testCalendarLinkReadRepos{calendarLinkRepos: device.repos, afterRead: func() {
		switch change {
		case "committed replacement":
			bind(2, false)
		case "member returns on a new generation":
			device.member = &other
			bind(2, true)
			device.member = &member
			bind(3, true)
		case "generation canceled":
			core.generation.cancel()
		case "caller canceled":
			cancel()
		}
	}}
	if views, err := core.CalendarLinksForMember(ctx, member); views != nil || !errors.Is(err, expected) {
		t.Fatalf("a superseded or canceled read returned %d views and %v", len(views), err)
	}
}

// A saved link is listed with its clear fields, opens to its secret on each of the member's devices at once, and on one
// that joined meanwhile once that device asked and the first device's keeper sealed it an entry; a save under a label that
// stands replaces the link in place, its repo and salt kept, its secret sealed anew for both; an ics link keeps its
// scheme and host in the clear and opens to its whole address; an OAuth link opens to no secret of its own.
func TestCalendarLinkStoreSaveListOpen(t *testing.T) {
	world := newTestDeviceSealWorld(t)
	ctx := context.Background()
	member := NewId()
	desktop := newTestCalendarLinkDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true}, nil)
	phone := newTestCalendarLinkDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true, platform: DeviceSealPlatformIos}, nil)
	laptop := newTestCalendarLinkDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true}, nil)
	// the phone joins as the links are saved
	world.unseen(phone.id)

	saved, err := desktop.store.Save(ctx, func() *CalendarLinkSaveArgs {
		args := testCalendarLinkCaldavArgs("personal", "first app password")
		args.Default = true
		return args
	}())
	if err != nil {
		t.Fatal(err)
	}
	if saved.Link.Label != "personal" || !saved.Link.Default || saved.Link.Egress != AclComputeEgressAuto || len(saved.Link.Salt) != calendarLinkSaltByteCount ||
		saved.Link.Saved.SidecarId != desktop.id || saved.Version == 0 || desktop.pokes != 1 {
		t.Fatalf("saved %+v at version %d after %d pokes", saved.Link, saved.Version, desktop.pokes)
	}
	if holders := saved.Link.Secret.Holders(); len(holders) != 2 || !slices.Contains(holders, desktop.id) || !slices.Contains(holders, laptop.id) {
		t.Fatalf("a new link's secret sealed for %v", holders)
	}
	// the member's other device opens it at once
	laptopOpened, err := laptop.store.Open(ctx, saved.RepoId)
	if err != nil || string(laptopOpened.Secret()) != "first app password" {
		t.Fatalf("the laptop opened the new link: %v", err)
	}
	laptopOpened.Clear()
	if !bytes.Contains(world.file(saved.RepoId, calendarLinkFileName), []byte(`"label":"personal"`)) {
		t.Fatal("link.json does not stand in the link's repo")
	}

	icsAddress := "webcal://feeds.calendar.example/private-feed-0123/basic.ics"
	holidays, err := desktop.store.Save(ctx, testCalendarLinkIcsArgs("holidays", icsAddress))
	if err != nil {
		t.Fatal(err)
	}
	if holidays.Link.Url != "https://feeds.calendar.example" || holidays.Link.Writable || holidays.Link.Host() != "feeds.calendar.example" {
		t.Fatalf("an ics link kept %q in the clear, writable %v", holidays.Link.Url, holidays.Link.Writable)
	}

	listed, err := desktop.store.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) != 2 || listed[0].Link.Label != "holidays" || listed[1].Link.Label != "personal" || listed[1].RepoId != saved.RepoId {
		t.Fatalf("listed %d links", len(listed))
	}
	if CalendarLinkDefault(listed).RepoId != saved.RepoId {
		t.Fatal("the default is not the link saved as default")
	}

	opened, err := desktop.store.Open(ctx, saved.RepoId)
	if err != nil {
		t.Fatal(err)
	}
	if string(opened.Secret()) != "first app password" || opened.Link.Label != "personal" {
		t.Fatalf("opened %q", opened.Secret())
	}
	secretBytes := opened.Secret()
	opened.Clear()
	if opened.Secret() != nil || !bytes.Equal(secretBytes, make([]byte, len(secretBytes))) {
		t.Fatal("Clear left the secret")
	}
	openedIcs, err := desktop.store.Open(ctx, holidays.RepoId)
	if err != nil {
		t.Fatal(err)
	}
	if string(openedIcs.Secret()) != "https://feeds.calendar.example/private-feed-0123/basic.ics" {
		t.Fatalf("the ics link opened to %q", openedIcs.Secret())
	}
	openedIcs.Clear()

	// the phone lists the links but holds no entry until it asks and a device that holds one seals it one
	phoneListed, err := phone.store.List(ctx)
	if err != nil || len(phoneListed) != 2 {
		t.Fatalf("the phone listed %d links: %v", len(phoneListed), err)
	}
	if _, err := phone.store.Open(ctx, saved.RepoId); !errors.Is(err, ErrDeviceSealNoEntry) || phone.pokes != 1 {
		t.Fatalf("the phone opened a link sealed to no entry of its own: %v, %d pokes", err, phone.pokes)
	}
	if result := phone.syncLinks(t, saved.RepoId); !result.Asked {
		t.Fatalf("the phone's keeper did not ask: %+v", result)
	}
	if result := desktop.syncLinks(t, saved.RepoId); !slices.Contains(result.Sealed, phone.id) {
		t.Fatalf("the desktop's keeper did not seal the phone an entry: %+v", result)
	}
	phoneOpened, err := phone.store.Open(ctx, saved.RepoId)
	if err != nil || string(phoneOpened.Secret()) != "first app password" {
		t.Fatalf("the phone opened %q: %v", phoneOpened.Secret(), err)
	}
	phoneOpened.Clear()

	// a save under the label replaces the link in place, sealed anew for the phone too
	replaced, err := desktop.store.Save(ctx, testCalendarLinkCaldavArgs("personal", "second app password"))
	if err != nil {
		t.Fatal(err)
	}
	if replaced.RepoId != saved.RepoId || !bytes.Equal(replaced.Link.Salt, saved.Link.Salt) || !replaced.Link.Default {
		t.Fatalf("a replaced link moved repo %v, kept its salt %v, its default %v",
			replaced.RepoId != saved.RepoId, bytes.Equal(replaced.Link.Salt, saved.Link.Salt), replaced.Link.Default)
	}
	for _, device := range []*testCalendarLinkDevice{desktop, phone} {
		opened, err := device.store.Open(ctx, saved.RepoId)
		if err != nil || string(opened.Secret()) != "second app password" {
			t.Fatalf("%s opened %q after the replacement: %v", device.id, opened.Secret(), err)
		}
		opened.Clear()
	}

	// an OAuth link keeps no secret of its own
	connection := NewId()
	work, err := desktop.store.Save(ctx, &CalendarLinkSaveArgs{
		Confirmed:  true,
		Label:      "work",
		Form:       CalendarLinkFormGoogle,
		Connection: &connection,
		Calendar:   &CalendarLinkCalendar{Id: "primary", Name: "Work", Account: "person@work.example"},
		Writable:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	openedWork, err := desktop.store.Open(ctx, work.RepoId)
	if err != nil || openedWork.Secret() != nil || *openedWork.Link.Connection != connection {
		t.Fatalf("an OAuth link opened to %q: %v", openedWork.Secret(), err)
	}
}

// A removal deletes the link's repo, so no listing finds it; an unconfirmed one, one by a read_only device, one of a
// repo that holds no link, and one of another member's link are refused.
func TestCalendarLinkStoreRemove(t *testing.T) {
	world := newTestDeviceSealWorld(t)
	ctx := context.Background()
	member := NewId()
	desktop := newTestCalendarLinkDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true}, nil)
	viewer := newTestCalendarLinkDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true, readOnly: true}, nil)
	otherMember := NewId()
	other := newTestCalendarLinkDevice(t, world, &testDeviceSealDeviceArgs{member: &otherMember, consented: true}, nil)

	personal, err := desktop.store.Save(ctx, testCalendarLinkCaldavArgs("personal", "an app password"))
	if err != nil {
		t.Fatal(err)
	}
	theirs, err := other.store.Save(ctx, testCalendarLinkCaldavArgs("theirs", "their app password"))
	if err != nil {
		t.Fatal(err)
	}
	connectionRepo := world.newRepo(member)
	world.put(connectionRepo, "connection.json", []byte(`{"format":1}`))

	if err := desktop.store.Remove(ctx, personal.RepoId, false); !errors.Is(err, ErrCalendarLinkUnconfirmed) {
		t.Fatalf("an unconfirmed removal: %v", err)
	}
	if err := viewer.store.Remove(ctx, personal.RepoId, true); !errors.Is(err, ErrCalendarLinkRefused) {
		t.Fatalf("a read_only device's removal: %v", err)
	}
	if err := desktop.store.Remove(ctx, connectionRepo, true); !errors.Is(err, ErrCalendarLinkNotFound) {
		t.Fatalf("a connection's repo removed as a link: %v", err)
	}
	if err := desktop.store.Remove(ctx, theirs.RepoId, true); !errors.Is(err, ErrCalendarLinkNotFound) {
		t.Fatalf("another member's link removed: %v", err)
	}
	if err := desktop.store.Remove(ctx, personal.RepoId, true); err != nil {
		t.Fatal(err)
	}
	listed, err := desktop.store.List(ctx)
	if err != nil || len(listed) != 0 {
		t.Fatalf("listed %d links after the removal: %v", len(listed), err)
	}
	if world.file(personal.RepoId, calendarLinkFileName) != nil {
		t.Fatal("the removed link's file stands")
	}
	if _, err := desktop.store.Open(ctx, personal.RepoId); !errors.Is(err, ErrCalendarLinkNotFound) {
		t.Fatalf("a removed link opened: %v", err)
	}
	// saved again under its label, it is another repo id: nothing keys on the label
	again, err := desktop.store.Save(ctx, testCalendarLinkCaldavArgs("personal", "a new app password"))
	if err != nil || again.RepoId == personal.RepoId {
		t.Fatalf("saved again into %v: %v", again, err)
	}
}

// A member keeps MemberLinkMaxCount links: a ninth is refused and makes no repo, while a save under a label that stands
// still replaces it.
func TestCalendarLinkStoreMaxCount(t *testing.T) {
	world := newTestDeviceSealWorld(t)
	ctx := context.Background()
	member := NewId()
	desktop := newTestCalendarLinkDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true}, nil)
	settings := DefaultCalendarSettings()
	for index := 0; index < settings.MemberLinkMaxCount; index += 1 {
		if _, err := desktop.store.Save(ctx, testCalendarLinkCaldavArgs(fmt.Sprintf("calendar-%d", index), "an app password")); err != nil {
			t.Fatalf("link %d: %v", index, err)
		}
	}
	created := len(desktop.repos.created)
	if _, err := desktop.store.Save(ctx, testCalendarLinkCaldavArgs("one-too-many", "an app password")); !errors.Is(err, ErrCalendarLinkMaxCount) {
		t.Fatalf("a ninth link: %v", err)
	}
	if len(desktop.repos.created) != created {
		t.Fatal("a refused link made a repo")
	}
	if _, err := desktop.store.Save(ctx, testCalendarLinkCaldavArgs("calendar-3", "another app password")); err != nil {
		t.Fatalf("a replacement at the count: %v", err)
	}
	listed, err := desktop.store.List(ctx)
	if err != nil || len(listed) != settings.MemberLinkMaxCount {
		t.Fatalf("listed %d links: %v", len(listed), err)
	}
}

// Two writers of one link: the laptop's save lands between the desktop's read and its write, so the desktop's write,
// held to the version it read, loses, reads again and applies its change to the laptop's record, and neither change is
// lost.
func TestCalendarLinkStoreConditionalWrite(t *testing.T) {
	world := newTestDeviceSealWorld(t)
	ctx := context.Background()
	member := NewId()
	desktop := newTestCalendarLinkDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true}, nil)
	laptop := newTestCalendarLinkDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true}, nil)
	personal, err := desktop.store.Save(ctx, testCalendarLinkCaldavArgs("personal", "the desktop's app password"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := laptop.store.Save(ctx, testCalendarLinkCaldavArgs("work", "another app password")); err != nil {
		t.Fatal(err)
	}

	var raced bool
	var raceErr error
	world.stateLock.Lock()
	world.beforeWrite = func(repoId Id, writer Id) {
		if raced || writer != desktop.id || repoId != personal.RepoId {
			return
		}
		raced = true
		// the laptop's save of the same label lands first
		_, raceErr = laptop.store.Save(ctx, testCalendarLinkCaldavArgs("personal", "the laptop's app password"))
	}
	world.stateLock.Unlock()
	writesBefore := world.writes()
	defaulted, err := desktop.store.SetDefault(ctx, personal.RepoId, true)
	if err != nil || raceErr != nil || !raced {
		t.Fatalf("the default: %v; the laptop's save: %v; raced %v", err, raceErr, raced)
	}
	if !defaulted.Link.Default || defaulted.Link.Saved.SidecarId != desktop.id {
		t.Fatalf("the desktop's change was lost: %+v", defaulted.Link)
	}
	// the laptop's save and the desktop's retried write landed: the losing write never did
	if world.writes() != writesBefore+2 {
		t.Fatalf("%d writes landed", world.writes()-writesBefore)
	}
	opened, err := desktop.store.Open(ctx, personal.RepoId)
	if err != nil {
		t.Fatal(err)
	}
	if string(opened.Secret()) != "the laptop's app password" {
		t.Fatalf("the laptop's change was lost: %q", opened.Secret())
	}
	opened.Clear()
}

// One default a member: a link saved as default clears the one before, SetDefault writes the new default before it
// clears the old, so a reader between the two sees two and takes the newest saved, and a save without default keeps a
// link's default.
func TestCalendarLinkDefaultOne(t *testing.T) {
	world := newTestDeviceSealWorld(t)
	ctx := context.Background()
	member := NewId()
	desktop := newTestCalendarLinkDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true}, nil)
	defaults := func() []string {
		t.Helper()
		listed, err := desktop.store.List(ctx)
		if err != nil {
			t.Fatal(err)
		}
		labels := []string{}
		for _, entry := range listed {
			if entry.Link.Default {
				labels = append(labels, entry.Link.Label)
			}
		}
		return labels
	}
	personalArgs := testCalendarLinkCaldavArgs("personal", "an app password")
	personalArgs.Default = true
	personal, err := desktop.store.Save(ctx, personalArgs)
	if err != nil {
		t.Fatal(err)
	}
	workArgs := testCalendarLinkCaldavArgs("work", "an app password")
	workArgs.Default = true
	work, err := desktop.store.Save(ctx, workArgs)
	if err != nil {
		t.Fatal(err)
	}
	if got := defaults(); !slices.Equal(got, []string{"work"}) {
		t.Fatalf("defaults %v", got)
	}

	// SetDefault's writes, in order, and a reader's answer between them
	order := []Id{}
	var between *CalendarLinkEntry
	world.stateLock.Lock()
	world.beforeWrite = func(repoId Id, writer Id) {
		order = append(order, repoId)
		if len(order) == 2 {
			listed, err := desktop.store.List(ctx)
			if err != nil {
				t.Error(err)
				return
			}
			between = CalendarLinkDefault(listed)
		}
	}
	world.stateLock.Unlock()
	world.clock.Advance(time.Millisecond)
	if _, err := desktop.store.SetDefault(ctx, personal.RepoId, true); err != nil {
		t.Fatal(err)
	}
	if len(order) != 2 || order[0] != personal.RepoId || order[1] != work.RepoId {
		t.Fatalf("SetDefault wrote %v, not the new default before the old", order)
	}
	if between == nil || between.RepoId != personal.RepoId {
		t.Fatal("a reader between the writes did not take the newest saved")
	}
	if got := defaults(); !slices.Equal(got, []string{"personal"}) {
		t.Fatalf("defaults %v", got)
	}
	world.stateLock.Lock()
	world.beforeWrite = nil
	world.stateLock.Unlock()

	// a save of the default's label without default keeps it the default
	if _, err := desktop.store.Save(ctx, testCalendarLinkCaldavArgs("personal", "a new app password")); err != nil {
		t.Fatal(err)
	}
	if got := defaults(); !slices.Equal(got, []string{"personal"}) {
		t.Fatalf("defaults after a save %v", got)
	}

	// the reader's rule alone: of two marked default, the newest saved
	older := &CalendarLinkEntry{RepoId: NewId(), Link: &CalendarLink{Label: "a", Default: true, Saved: &CalendarLinkSaved{SidecarId: desktop.id, AtMs: 10}}}
	newer := &CalendarLinkEntry{RepoId: NewId(), Link: &CalendarLink{Label: "b", Default: true, Saved: &CalendarLinkSaved{SidecarId: desktop.id, AtMs: 20}}}
	plain := &CalendarLinkEntry{RepoId: NewId(), Link: &CalendarLink{Label: "c", Saved: &CalendarLinkSaved{SidecarId: desktop.id, AtMs: 30}}}
	if CalendarLinkDefault([]*CalendarLinkEntry{newer, older, plain}) != newer || CalendarLinkDefault([]*CalendarLinkEntry{plain}) != nil {
		t.Fatal("the reader did not take the newest saved default")
	}
}

// A Team's audit reader that holds a link's repo reads the label and the calendar, and opens neither the app password
// nor the ics address, which are in no clear byte of link.json; a tagged sidecar of the member keeps no links at all.
func TestCalendarLinkAuditReaderOpensNothing(t *testing.T) {
	world := newTestDeviceSealWorld(t)
	ctx := context.Background()
	member := NewId()
	desktop := newTestCalendarLinkDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true}, nil)
	auditMember := NewId()
	auditor := newTestCalendarLinkDevice(t, world, &testDeviceSealDeviceArgs{member: &auditMember, consented: true}, nil)
	tagged := newTestCalendarLinkDevice(t, world, &testDeviceSealDeviceArgs{member: &member}, nil)

	password := "audit-test-app-password"
	icsToken := "audit-test-ics-token"
	personal, err := desktop.store.Save(ctx, testCalendarLinkCaldavArgs("personal", password))
	if err != nil {
		t.Fatal(err)
	}
	holidays, err := desktop.store.Save(ctx, testCalendarLinkIcsArgs("holidays", "https://feeds.calendar.example/"+icsToken+"/basic.ics"))
	if err != nil {
		t.Fatal(err)
	}
	// the audit reader's keeper takes no part in the owner's repos: it neither seals nor opens their values
	if _, err := auditor.keeper.SyncRepo(ctx, personal.RepoId); !errors.Is(err, ErrDeviceSealRefused) {
		t.Fatalf("the audit reader's keeper synced the owner's link: %v", err)
	}

	for _, entry := range []*CalendarLinkEntry{personal, holidays} {
		content := world.file(entry.RepoId, calendarLinkFileName)
		if bytes.Contains(content, []byte(password)) || bytes.Contains(content, []byte(icsToken)) {
			t.Fatalf("%s's clear bytes hold its secret", entry.Link.Label)
		}
		// what the audit reader holds: the record, whose label and calendar it reads
		read, err := parseCalendarLinkRecord(content)
		if err != nil || read.Label != entry.Link.Label || read.Calendar.Name != entry.Link.Calendar.Name {
			t.Fatalf("the audit reader read %+v: %v", read, err)
		}
		if _, _, err := read.Secret.Open(ctx, auditor.sealer, entry.RepoId); !errors.Is(err, ErrDeviceSealRefused) {
			t.Fatalf("the audit reader opened %s's secret: %v", entry.Link.Label, err)
		}
		if _, err := auditor.store.Open(ctx, entry.RepoId); !errors.Is(err, ErrDeviceSealRefused) {
			t.Fatalf("the audit reader's store opened %s: %v", entry.Link.Label, err)
		}
		if holders := read.Secret.Holders(); slices.Contains(holders, auditor.id) || slices.Contains(holders, tagged.id) {
			t.Fatalf("%s is sealed to %v", entry.Link.Label, holders)
		}
	}
	if listed, err := auditor.store.List(ctx); err != nil || len(listed) != 0 {
		t.Fatalf("the audit reader listed %d links of its own: %v", len(listed), err)
	}
	if _, err := tagged.store.List(ctx); !errors.Is(err, ErrCalendarLinkRefused) {
		t.Fatalf("a tagged sidecar listed the member's links: %v", err)
	}
	if _, err := tagged.store.Open(ctx, personal.RepoId); !errors.Is(err, ErrCalendarLinkRefused) {
		t.Fatalf("a tagged sidecar opened a link: %v", err)
	}
	if _, err := tagged.store.Save(ctx, testCalendarLinkCaldavArgs("tagged", password)); !errors.Is(err, ErrCalendarLinkRefused) {
		t.Fatalf("a tagged sidecar saved a link: %v", err)
	}
}

// A canary app password and ics address reach no error, no log line and no clear byte, on the paths that succeed and
// on those that refuse: an unconfirmed save, a label outside the grammar, an http ics address, a device with no entry,
// a write that loses and retries, and a record that does not hold to the format.
func TestCalendarLinkSecretNeverLogged(t *testing.T) {
	world := newTestDeviceSealWorld(t)
	ctx := context.Background()
	member := NewId()
	desktop := newTestCalendarLinkDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true}, nil)
	laptop := newTestCalendarLinkDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true}, nil)
	// the laptop joins as the links are saved, so it holds no entry
	world.unseen(laptop.id)
	canaryPassword := "canary-password-7f3a9c"
	canaryToken := "canary-ics-token-91b2"
	canaryAddress := "https://feeds.calendar.example/" + canaryToken + "/basic.ics"
	errs := []error{}
	keep := func(err error) {
		if err != nil {
			errs = append(errs, err)
		}
	}

	personal, err := desktop.store.Save(ctx, testCalendarLinkCaldavArgs("personal", canaryPassword))
	keep(err)
	_, err = desktop.store.Save(ctx, testCalendarLinkIcsArgs("holidays", canaryAddress))
	keep(err)
	unconfirmed := testCalendarLinkCaldavArgs("other", canaryPassword)
	unconfirmed.Confirmed = false
	_, err = desktop.store.Save(ctx, unconfirmed)
	keep(err)
	_, err = desktop.store.Save(ctx, testCalendarLinkCaldavArgs("Bad Label "+canaryPassword, canaryPassword))
	keep(err)
	_, err = desktop.store.Save(ctx, testCalendarLinkIcsArgs("plain", strings.Replace(canaryAddress, "https", "http", 1)))
	keep(err)
	_, err = laptop.store.Open(ctx, personal.RepoId)
	keep(err)

	// a write that loses once, and a record that does not hold to the format
	var raced bool
	world.stateLock.Lock()
	world.beforeWrite = func(repoId Id, writer Id) {
		if !raced && writer == desktop.id && repoId == personal.RepoId {
			raced = true
			_, err := laptop.store.Save(ctx, testCalendarLinkCaldavArgs("personal", canaryPassword+"-laptop"))
			keep(err)
		}
	}
	world.stateLock.Unlock()
	_, err = desktop.store.SetDefault(ctx, personal.RepoId, true)
	keep(err)
	broken := world.newRepo(member)
	world.put(broken, calendarLinkFileName, []byte(`{"format":1,"label":"`+canaryPassword+`","form":"caldav"}`))
	listed, err := desktop.store.List(ctx)
	keep(err)
	opened, err := desktop.store.Open(ctx, personal.RepoId)
	keep(err)
	if err == nil {
		opened.Clear()
	}
	_, err = desktop.store.Open(ctx, broken)
	keep(err)

	if len(listed) != 2 || !raced {
		t.Fatalf("listed %d links, raced %v", len(listed), raced)
	}
	if len(errs) < 5 {
		t.Fatalf("only %d of the refusals refused", len(errs))
	}
	for _, err := range errs {
		if strings.Contains(err.Error(), canaryPassword) || strings.Contains(err.Error(), canaryToken) {
			t.Errorf("an error names a secret: %v", err)
		}
	}
	for _, device := range []*testCalendarLinkDevice{desktop, laptop} {
		if text := device.log.text(); strings.Contains(text, canaryPassword) || strings.Contains(text, canaryToken) {
			t.Errorf("%s logged a secret: %s", device.id, text)
		}
	}
	for _, entry := range listed {
		content := world.file(entry.RepoId, calendarLinkFileName)
		if bytes.Contains(content, []byte(canaryPassword)) || bytes.Contains(content, []byte(canaryToken)) {
			t.Errorf("%s's clear bytes hold a secret", entry.Link.Label)
		}
		if strings.Contains(fmt.Sprintf("%+v", entry.Link), canaryPassword) || strings.Contains(fmt.Sprintf("%+v", entry.Link), canaryToken) {
			t.Errorf("%s's record prints a secret", entry.Link.Label)
		}
	}
}

// A read_only device lists and opens but changes nothing; a network whose evs takes no versionless file saves no link,
// so no repo is made.
func TestCalendarLinkStoreRefusals(t *testing.T) {
	world := newTestDeviceSealWorld(t)
	ctx := context.Background()
	member := NewId()
	desktop := newTestCalendarLinkDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true}, nil)
	viewer := newTestCalendarLinkDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true, readOnly: true}, nil)
	personal, err := desktop.store.Save(ctx, testCalendarLinkCaldavArgs("personal", "an app password"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := viewer.store.Save(ctx, testCalendarLinkCaldavArgs("viewer", "an app password")); !errors.Is(err, ErrCalendarLinkRefused) {
		t.Fatalf("a read_only device saved: %v", err)
	}
	if _, err := viewer.store.SetDefault(ctx, personal.RepoId, true); !errors.Is(err, ErrCalendarLinkRefused) {
		t.Fatalf("a read_only device set the default: %v", err)
	}
	if listed, err := viewer.store.List(ctx); err != nil || len(listed) != 1 {
		t.Fatalf("a read_only device listed %d: %v", len(listed), err)
	}
	if _, err := desktop.store.SetDefault(ctx, personal.RepoId, false); !errors.Is(err, ErrCalendarLinkUnconfirmed) {
		t.Fatalf("an unconfirmed default: %v", err)
	}
	desktop.repos.versionless = false
	created := len(desktop.repos.created)
	if _, err := desktop.store.Save(ctx, testCalendarLinkCaldavArgs("work", "an app password")); !errors.Is(err, errCalendarLinkVersionless) {
		t.Fatalf("a save on a network without versionless files: %v", err)
	}
	if len(desktop.repos.created) != created {
		t.Fatal("a refused save made a repo")
	}
	desktop.repos.awaitVersionless = func(context.Context, time.Duration) (bool, error) { return false, ErrEvsFormat2GateUnknown }
	if _, err := desktop.store.Save(ctx, testCalendarLinkCaldavArgs("work", "an app password")); !errors.Is(err, ErrEvsFormat2GateUnknown) || errors.Is(err, errCalendarLinkVersionless) {
		t.Fatalf("a save where the network's answer never came: %v", err)
	}
	if len(desktop.repos.created) != created {
		t.Fatal("a save with no answer made a repo")
	}
	// an answer that comes meanwhile keeps the link, though asking once would have refused it
	desktop.repos.awaitVersionless = func(_ context.Context, timeout time.Duration) (bool, error) {
		if timeout != DefaultCalendarSettings().LinkGateWaitMax || timeout <= 0 {
			t.Errorf("a save waits %v for the answer", timeout)
		}
		return true, nil
	}
	if _, err := desktop.store.Save(ctx, testCalendarLinkCaldavArgs("late", "an app password")); err != nil {
		t.Fatalf("a save whose answer came late: %v", err)
	}
	created = len(desktop.repos.created)
	desktop.repos.versionless, desktop.repos.awaitVersionless = true, nil
	if _, err := desktop.store.Save(ctx, &CalendarLinkSaveArgs{Confirmed: true, Label: "feed", Form: CalendarLinkFormIcs, Url: "https://feeds.calendar.example", Calendar: &CalendarLinkCalendar{Name: "Feed"}}); !errors.Is(err, ErrCalendarLinkInvalid) {
		t.Fatalf("an ics address in the URL: %v", err)
	}
	if len(desktop.repos.created) != created {
		t.Fatal("a refused save made a repo")
	}
}

// A link's secret is in the matcher's source while a call holds it opened, and out of it once the call clears it: two
// opened at once are both held, and a link with no secret of its own adds none.
func TestCalendarLinkOpenedSecretsInCustody(t *testing.T) {
	world := newTestDeviceSealWorld(t)
	ctx := context.Background()
	member := NewId()
	desktop := newTestCalendarLinkDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true}, nil)
	held := func() []string {
		t.Helper()
		credentials, err := desktop.store.CustodyCredentials(ctx)
		if err != nil {
			t.Fatal(err)
		}
		texts := []string{}
		for _, credential := range credentials {
			texts = append(texts, string(credential))
		}
		slices.Sort(texts)
		return texts
	}
	personal, err := desktop.store.Save(ctx, testCalendarLinkCaldavArgs("personal", "custody app password"))
	if err != nil {
		t.Fatal(err)
	}
	holidays, err := desktop.store.Save(ctx, testCalendarLinkIcsArgs("holidays", "https://feeds.calendar.example/custody-feed/basic.ics"))
	if err != nil {
		t.Fatal(err)
	}
	if got := held(); len(got) != 0 {
		t.Fatalf("held %q before any open", got)
	}
	first, err := desktop.store.Open(ctx, personal.RepoId)
	if err != nil {
		t.Fatal(err)
	}
	second, err := desktop.store.Open(ctx, holidays.RepoId)
	if err != nil {
		t.Fatal(err)
	}
	if got := held(); !slices.Equal(got, []string{"custody app password", "https://feeds.calendar.example/custody-feed/basic.ics"}) {
		t.Fatalf("held %q while two calls hold their links", got)
	}
	// the source answers copies: clearing one does not blank what the matcher was handed
	credentials, _ := desktop.store.CustodyCredentials(ctx)
	first.Clear()
	if got := held(); !slices.Equal(got, []string{"https://feeds.calendar.example/custody-feed/basic.ics"}) {
		t.Fatalf("held %q after the first call cleared its link", got)
	}
	for _, credential := range credentials {
		if len(credential) == 0 || credential[0] == 0 {
			t.Fatal("a credential handed to the matcher was cleared under it")
		}
	}
	second.Clear()
	second.Clear()
	connection := NewId()
	work, err := desktop.store.Save(ctx, &CalendarLinkSaveArgs{
		Confirmed: true, Label: "work", Form: CalendarLinkFormGoogle, Connection: &connection,
		Calendar: &CalendarLinkCalendar{Id: "primary", Name: "Work", Account: "person@work.example"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := desktop.store.Open(ctx, work.RepoId); err != nil {
		t.Fatal(err)
	}
	if got := held(); len(got) != 0 {
		t.Fatalf("held %q after every call cleared its link", got)
	}
}
