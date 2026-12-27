//go:build !ios_extension && !sidecar_http

// The member's connections (DESIGN-COMPUTE §25.6; CONN-M13-04): save, list, read and open, the member's count, a token
// written before its first use, the write-back rule by rotation (a rotating token written only once 7 days old, a
// strict one only under its attempt), two devices refreshing at once keeping the newer token, a Google connection an
// Android phone made with no token, a Team's audit reader that reads the record and opens no token, a feature on per
// token entry, and no access token anywhere, on the seal's test world (oauth_seal_test.go): real HPKE-XWing seals to
// ReaderKeys signed by each device's identity key, secret repos held to the version each write read, and each
// device's keeper keeping connection.json by the kind oauth_connection.go registers.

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

// The store's repos over a device of the seal's world: its store, and the creation and deletion of a connection's
// repo, with a write that fails where a test says.
type testConnectionRepos struct {
	*testDeviceSealDevice
	// whether the world's evs takes versionless files; true unless a test says otherwise
	versionless bool
	// what a wait for that answer gives in its place, nil for the answer
	awaitVersionless func(ctx context.Context, timeout time.Duration) (bool, error)
	// the repos this device created, and those it deleted
	created []Id
	deleted []Id
	// what each write answers in place of landing, nil to land; guarded by the world's stateLock
	writeErr error
	// runs before a write answers writeErr; nil for none
	beforeFailure func()
	// what each read of a repo answers in place of its file, nil for the file; guarded by the world's stateLock
	readErr func(repoId Id) error
}

// Fails where the test says, else the world's own read.
func (self *testConnectionRepos) readFile(ctx context.Context, repoId Id, path string, maxByteCount int) (*deviceSealFile, error) {
	readErr := func() func(repoId Id) error {
		self.world.stateLock.Lock()
		defer self.world.stateLock.Unlock()
		return self.readErr
	}()
	if readErr != nil {
		if err := readErr(repoId); err != nil {
			return nil, err
		}
	}
	return self.testDeviceSealDevice.readFile(ctx, repoId, path, maxByteCount)
}

// Answers every read of the device by readErr, nil to read the files again.
func (self *testConnectionRepos) failReads(readErr func(repoId Id) error) {
	self.world.stateLock.Lock()
	defer self.world.stateLock.Unlock()
	self.readErr = readErr
}

func (self *testConnectionRepos) createRepo(ctx context.Context, memberId Id, confirmed bool) (Id, error) {
	if !confirmed {
		return Id{}, errors.New("an unconfirmed creation")
	}
	repoId := self.world.newRepo(memberId)
	self.created = append(self.created, repoId)
	return repoId, nil
}

func (self *testConnectionRepos) deleteRepo(ctx context.Context, repoId Id) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	self.world.stateLock.Lock()
	defer self.world.stateLock.Unlock()
	repo := self.world.repos[repoId]
	if repo == nil {
		return errors.New("no such repo")
	}
	repo.deleted = true
	repo.files = map[string]*testDeviceSealFile{}
	self.deleted = append(self.deleted, repoId)
	return nil
}

func (self *testConnectionRepos) versionlessAdmitted() bool {
	return self.versionless
}

// The test's answer where it set one, else whether versionless forms are admitted.
func (self *testConnectionRepos) awaitVersionlessAdmitted(ctx context.Context, timeout time.Duration) (bool, error) {
	if self.awaitVersionless != nil {
		return self.awaitVersionless(ctx, timeout)
	}
	return self.versionless, nil
}

func (self *testConnectionRepos) write(ctx context.Context, repoId Id, writes []*deviceSealWrite, head *evsSecretWriteHead) error {
	writeErr := func() error {
		self.world.stateLock.Lock()
		defer self.world.stateLock.Unlock()
		return self.writeErr
	}()
	if writeErr != nil {
		if self.beforeFailure != nil {
			self.beforeFailure()
		}
		return writeErr
	}
	return self.testDeviceSealDevice.write(ctx, repoId, writes, head)
}

// Fails every write of the device with err, nil to land them again.
func (self *testConnectionRepos) failWrites(err error) {
	self.world.stateLock.Lock()
	defer self.world.stateLock.Unlock()
	self.writeErr = err
}

// The services a test's store connects: a services line of the definitions given, at a policy version.
type testConnectionDefinitions struct {
	definitions *ServiceDefinitions
}

func (self *testConnectionDefinitions) ServiceDefinitions() (*ServiceDefinitions, error) {
	return self.definitions, nil
}

// The test policy's version.
const testConnectionPolicyVersion = 7

// A source listing Google's and Microsoft's fixtures at testConnectionPolicyVersion.
func newTestConnectionDefinitions(t testing.TB) *testConnectionDefinitions {
	t.Helper()
	line := []byte("[")
	for index, id := range []string{"google", "microsoft"} {
		definition, err := testConnectionDefinition(t, id).Json()
		if err != nil {
			t.Fatal(err)
		}
		if 0 < index {
			line = append(line, ',')
		}
		line = append(line, definition...)
	}
	line = append(line, ']')
	definitions, err := ParseServiceDefinitions(line, testConnectionPolicyVersion, nil)
	if err != nil {
		t.Fatal(err)
	}
	return &testConnectionDefinitions{definitions: definitions}
}

// The kind oauth_connection.go registers.
func testConnectionKind(t testing.TB) *DeviceSealRecordKind {
	for _, kind := range deviceSealRecordKinds {
		if kind.FileName == connectionFileName {
			return kind
		}
	}
	t.Fatal("connection.json is no registered sealed record kind")
	return nil
}

// One device's connections: its store, its repos, and a keeper that keeps connection.json.
type testConnectionDevice struct {
	*testDeviceSealDevice
	repos  *testConnectionRepos
	store  *ConnectionStore
	keeper *DeviceSealKeeper
	pokes  int
}

// A device of the world with its connection store and keeper over definitions, the store under settings, nil for
// the defaults.
func newTestConnectionDevice(t testing.TB, world *testDeviceSealWorld, args *testDeviceSealDeviceArgs, definitions ServiceDefinitionSource, settings *OauthSettings) *testConnectionDevice {
	device := &testConnectionDevice{testDeviceSealDevice: world.device(args)}
	device.repos = &testConnectionRepos{testDeviceSealDevice: device.testDeviceSealDevice, versionless: true}
	keeper, err := newDeviceSealKeeper(&deviceSealKeeperArgs{
		Sealer: device.sealer,
		Store:  device.testDeviceSealDevice,
		Kinds:  []*DeviceSealRecordKind{testConnectionKind(t)},
		Clock:  world.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	device.keeper = keeper
	store, err := newConnectionStore(&connectionStoreArgs{
		Sealer:      device.sealer,
		Repos:       device.repos,
		Definitions: definitions,
		Settings:    settings,
		Clock:       world.clock,
		Poke:        func() { device.pokes += 1 },
	})
	if err != nil {
		t.Fatal(err)
	}
	device.store = store
	return device
}

// One sync of repoId by this device's connection keeper.
func (self *testConnectionDevice) syncConnection(t testing.TB, repoId Id) *DeviceSealRepoSync {
	t.Helper()
	result, err := self.keeper.SyncRepo(context.Background(), repoId)
	if err != nil {
		t.Fatalf("a sync by %s: %v", self.id, err)
	}
	return result
}

// This device's refresh token of repoId's connection, opened and cleared from the matcher at once.
func (self *testConnectionDevice) openToken(t testing.TB, repoId Id) []byte {
	t.Helper()
	opened, err := self.store.Open(context.Background(), repoId)
	if err != nil {
		t.Fatalf("%s opens %s: %v", self.id, repoId, err)
	}
	token := bytes.Clone(opened.RefreshToken())
	opened.Clear()
	return token
}

// The save of a Google connection on device with token, its calendar feature asked for and granted in full.
func testConnectionGoogleSave(t testing.TB, label string, token []byte) *ConnectionSaveArgs {
	t.Helper()
	google := testConnectionDefinition(t, "google")
	scopes := append(slices.Clone(google.Identity.Scopes), google.Feature("calendar").Scopes...)
	return &ConnectionSaveArgs{
		Confirmed: true,
		Label:     label,
		ServiceId: google.Id,
		Iss:       google.Issuer.Url,
		Account:   &ConnectionAccount{Name: "person@example.com"},
		Subject:   "109876543210987654321",
		Features:  []string{"calendar"},
		Scopes:    scopes,
		Exit:      &ServiceExit{ClientId: NewId(), Country: "NZ", ChosenMs: 1_790_000_000_000},
		// a desktop's sign-in returns its refresh token
		RefreshToken: token,
	}
}

// The save of a Microsoft connection with token, rotating.
func testConnectionMicrosoftSave(t testing.TB, label string, token []byte) *ConnectionSaveArgs {
	t.Helper()
	microsoft := testConnectionDefinition(t, "microsoft")
	scopes := append(slices.Clone(microsoft.Identity.Scopes), microsoft.Offline.Scope)
	scopes = append(scopes, microsoft.Feature("calendar").Scopes...)
	return &ConnectionSaveArgs{
		Confirmed:    true,
		Label:        label,
		ServiceId:    microsoft.Id,
		Iss:          strings.ReplaceAll(microsoft.Issuer.IssTemplate, serviceTenantPlaceholder, "11111111-2222-3333-4444-555555555555"),
		Account:      &ConnectionAccount{Name: "person@work.example", Tenant: "11111111-2222-3333-4444-555555555555"},
		Subject:      "AAAAAAAAAAAAAAAAAAAAAIkzqFVrSaSaFHy782bbtaQ",
		Features:     []string{"calendar"},
		Scopes:       scopes,
		RefreshToken: token,
	}
}

// A member's world with a consented desktop that keeps connections.
func newTestConnectionWorld(t *testing.T) (*testDeviceSealWorld, Id, *testConnectionDefinitions, *testConnectionDevice) {
	t.Helper()
	world := newTestDeviceSealWorld(t)
	member := NewId()
	definitions := newTestConnectionDefinitions(t)
	desktop := newTestConnectionDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true}, definitions, nil)
	return world, member, definitions, desktop
}

// Another of the person's devices makes or deletes a secret repo while this one lists the connections and saves a new
// one: a repo that can hold none is passed over, one that is settling is read again, and the sign-in stands. A repo that
// stays unreadable ends both after the waits, since it may hold a connection, and no repo is made.
func TestConnectionSaveBesideAnotherDevicesHalfMadeRepo(t *testing.T) {
	unformed, unkeyed, keying, deleted := testPlanRepoErrors()
	for _, c := range []struct {
		name string
		// what each read of the other repo answers in turn, the last from then on
		answers []error
		// the waits a listing spends on it
		waits int
		fails bool
	}{
		{name: "no group yet", answers: []error{unformed}},
		{name: "deleted", answers: []error{deleted}},
		{name: "a repo the key client has not heard of", answers: []error{fmt.Errorf("%w: repo", ErrGkmNoRepo), unformed}, waits: 1},
		{name: "a group whose key is on its way", answers: []error{unkeyed, unkeyed, nil}, waits: 2},
		{name: "not activated yet", answers: []error{keying, nil}, waits: 1},
		{name: "a key that never comes", answers: []error{unkeyed}, waits: 3, fails: true},
	} {
		world, member, _, desktop := newTestConnectionWorld(t)
		world.clock.firesWaits = true
		desktop.store.settings.ListRepoWaitCount = 3
		if _, err := desktop.store.Save(t.Context(), testConnectionGoogleSave(t, "standing", []byte("renewal-1"))); err != nil {
			t.Fatal(err)
		}
		created := len(desktop.repos.created)
		other := world.newRepo(member)
		// runs act while the other repo answers in turn, and checks the waits it spent
		beside := func(act func() error) error {
			reads := 0
			desktop.repos.failReads(func(repoId Id) error {
				if repoId != other {
					return nil
				}
				answer := c.answers[min(reads, len(c.answers)-1)]
				reads += 1
				return answer
			})
			defer desktop.repos.failReads(nil)
			waited := world.clock.waitCount.Value()
			done := make(chan error, 1)
			go func() {
				done <- act()
			}()
			for wait := range c.waits {
				world.clock.awaitWaitCount(waited + wait + 1)
				world.clock.Advance(desktop.store.settings.ListRepoWait)
			}
			err := <-done
			if waitCount := world.clock.waitCount.Value() - waited; waitCount != c.waits {
				t.Fatalf("%s: %d waits, want %d", c.name, waitCount, c.waits)
			}
			return err
		}

		listed := 0
		listErr := beside(func() error {
			entries, err := desktop.store.List(t.Context())
			listed = len(entries)
			return err
		})
		saveErr := beside(func() error {
			_, err := desktop.store.Save(t.Context(), testConnectionGoogleSave(t, "new", []byte("renewal-2")))
			return err
		})
		if c.fails {
			if !errors.Is(listErr, ErrGkmKeyMissing) || !errors.Is(saveErr, ErrGkmKeyMissing) || len(desktop.repos.created) != created {
				t.Fatalf("%s: listed %v, saved %v, with %d repos made", c.name, listErr, saveErr, len(desktop.repos.created)-created)
			}
			continue
		}
		if listErr != nil || listed != 1 || saveErr != nil {
			t.Fatalf("%s: %d connections listed, %v, then saved %v", c.name, listed, listErr, saveErr)
		}
		if entries, err := desktop.store.List(t.Context()); err != nil || len(entries) != 2 {
			t.Fatalf("%s: %d connections stand, %v", c.name, len(entries), err)
		}
	}
}

// A member keeps at most ConnectionMaxCount connections, 16 by default: the 17th is refused before any repo is made,
// and a label is the member's once.
func TestConnectionStoreMaxCount(t *testing.T) {
	_, _, _, desktop := newTestConnectionWorld(t)
	ctx := context.Background()
	settings := DefaultOauthSettings()
	if settings.ConnectionMaxCount != 16 {
		t.Fatalf("connections a member: %d", settings.ConnectionMaxCount)
	}
	for index := range settings.ConnectionMaxCount {
		if _, err := desktop.store.Save(ctx, testConnectionGoogleSave(t, fmt.Sprintf("account-%d", index), []byte("a refresh token"))); err != nil {
			t.Fatalf("connection %d: %v", index, err)
		}
	}
	created := len(desktop.repos.created)
	if _, err := desktop.store.Save(ctx, testConnectionGoogleSave(t, "one-too-many", []byte("a refresh token"))); !errors.Is(err, ErrConnectionMaxCount) {
		t.Fatalf("the 17th connection: %v", err)
	}
	if _, err := desktop.store.Save(ctx, testConnectionGoogleSave(t, "account-3", []byte("a refresh token"))); !errors.Is(err, ErrConnectionLabelTaken) {
		t.Fatalf("a label that stands: %v", err)
	}
	if len(desktop.repos.created) != created {
		t.Error("a refused connection made a repo")
	}
	entries, err := desktop.store.List(ctx)
	if err != nil || len(entries) != settings.ConnectionMaxCount {
		t.Fatalf("%d connections listed: %v", len(entries), err)
	}
	if entries[0].Connection.Label != "account-0" || entries[1].Connection.Label != "account-1" {
		t.Errorf("listed out of label order: %s, %s", entries[0].Connection.Label, entries[1].Connection.Label)
	}
}

// Save returns only once the record and its sealed token stand in EVS, and a save whose write fails answers its error,
// leaves no repo and nothing to use; a refresh's new token is the same: WriteToken answers written only once the next
// generation stands, and a failed write leaves the stored one.
func TestConnectionTokenWrittenBeforeUse(t *testing.T) {
	world, _, _, desktop := newTestConnectionWorld(t)
	ctx := context.Background()
	token := []byte("the desktop's first refresh token")

	// the save's first write waits, the record unwritten, until the test releases it
	arrived := make(chan struct{})
	release := make(chan struct{})
	var first sync.Once
	world.beforeWrite = func(repoId Id, writer Id) {
		first.Do(func() {
			close(arrived)
			<-release
		})
	}
	saved := make(chan error, 1)
	var entry *ConnectionEntry
	go func() {
		var err error
		entry, err = desktop.store.Save(ctx, testConnectionGoogleSave(t, "personal", token))
		saved <- err
	}()
	guard := time.After(time.Minute)
	select {
	case <-arrived:
	case <-guard:
		t.Fatal("the save did not reach its write")
	}
	select {
	case err := <-saved:
		t.Fatalf("the save answered before its write landed: %v", err)
	default:
	}
	repoId := desktop.repos.created[0]
	if world.file(repoId, connectionFileName) != nil {
		t.Fatal("the record stands before its write")
	}
	close(release)
	select {
	case err := <-saved:
		if err != nil {
			t.Fatal(err)
		}
	case <-guard:
		t.Fatal("the save did not end")
	}
	if entry.RepoId != repoId || world.file(repoId, connectionFileName) == nil {
		t.Fatal("the saved entry is not the one in EVS")
	}
	if opened := desktop.openToken(t, repoId); !bytes.Equal(opened, token) {
		t.Fatalf("the stored token opened to %q", opened)
	}

	// a save whose write fails answers it, and deletes the repo it made
	refused := errors.New("evs refused the push")
	desktop.repos.failWrites(refused)
	if _, err := desktop.store.Save(ctx, testConnectionGoogleSave(t, "work", []byte("a token never used"))); !errors.Is(err, refused) {
		t.Fatalf("a save whose write failed: %v", err)
	}
	failedRepo := desktop.repos.created[len(desktop.repos.created)-1]
	if !slices.Contains(desktop.repos.deleted, failedRepo) || world.file(failedRepo, connectionFileName) != nil {
		t.Error("a failed save left its repo")
	}

	// a sign-in's new token that does not land is no token to use: the stored one stands
	google := testConnectionDefinition(t, "google")
	_, err := desktop.store.WriteToken(ctx, &ConnectionWriteTokenArgs{
		RepoId: repoId, ClientId: google.Client(ServicePlatformDesktop).ClientId, Generation: 1,
		Source: ConnectionTokenSignedIn, RefreshToken: []byte("a second token never written"),
	})
	if !errors.Is(err, refused) {
		t.Fatalf("a token write that failed: %v", err)
	}
	desktop.repos.failWrites(nil)
	if opened := desktop.openToken(t, repoId); !bytes.Equal(opened, token) {
		t.Fatalf("a failed write moved the token to %q", opened)
	}
	result, err := desktop.store.WriteToken(ctx, &ConnectionWriteTokenArgs{
		RepoId: repoId, ClientId: google.Client(ServicePlatformDesktop).ClientId, Generation: 1,
		Source: ConnectionTokenSignedIn, RefreshToken: []byte("a second token"),
	})
	if err != nil || result.Outcome != ConnectionTokenWritten || result.Entry.Connection.Tokens[0].Generation != 2 {
		t.Fatalf("the sign-in's token: %+v %v", result, err)
	}
	if opened := desktop.openToken(t, repoId); string(opened) != "a second token" {
		t.Fatalf("the new token opened to %q", opened)
	}
}

// A rotating definition's new refresh token (Microsoft's) is written back only once the stored one is 7 days old: an
// hour of refreshes writes nothing, the stored token still valid; past 7 days the next generation is written, and the
// refresh after it writes nothing again.
func TestConnectionRotatingWriteBackAfterSevenDays(t *testing.T) {
	world, _, _, desktop := newTestConnectionWorld(t)
	ctx := context.Background()
	first := []byte("microsoft's first refresh token")
	entry, err := desktop.store.Save(ctx, testConnectionMicrosoftSave(t, "work", first))
	if err != nil {
		t.Fatal(err)
	}
	stored := entry.Connection.Tokens[0]
	if stored.Platform != DeviceSealPlatformAny || stored.Generation != 1 {
		t.Fatalf("Microsoft's entry: %+v", stored)
	}
	refresh := func(token string) *ConnectionWriteTokenResult {
		t.Helper()
		standing, err := desktop.store.Read(ctx, entry.RepoId)
		if err != nil {
			t.Fatal(err)
		}
		result, err := desktop.store.WriteToken(ctx, &ConnectionWriteTokenArgs{
			RepoId: entry.RepoId, ClientId: stored.ClientId, Generation: standing.Connection.Tokens[0].Generation,
			Source: ConnectionTokenRefreshed, RefreshToken: []byte(token),
		})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	writes := world.writes()
	for minute := 0; minute < 60; minute += 5 {
		world.clock.Advance(5 * time.Minute)
		if result := refresh("a rotated token of the hour"); result.Outcome != ConnectionTokenKept {
			t.Fatalf("a refresh %d minutes in: %s", minute, result.Outcome)
		}
	}
	if world.writes() != writes {
		t.Fatalf("an hour of refreshes wrote %d times", world.writes()-writes)
	}
	if opened := desktop.openToken(t, entry.RepoId); !bytes.Equal(opened, first) {
		t.Fatalf("the stored token moved to %q", opened)
	}
	world.clock.Advance(7 * 24 * time.Hour)
	// the week ends the ReaderKey it was sealed to, and the device's upkeep signs the next
	desktop.newReaderKey()
	result := refresh("the token of the eighth day")
	if result.Outcome != ConnectionTokenWritten || result.Entry.Connection.Tokens[0].Generation != 2 {
		t.Fatalf("a refresh past 7 days: %+v", result)
	}
	if opened := desktop.openToken(t, entry.RepoId); string(opened) != "the token of the eighth day" {
		t.Fatalf("the written token opened to %q", opened)
	}
	world.clock.Advance(time.Hour)
	if result := refresh("a token an hour later"); result.Outcome != ConnectionTokenKept {
		t.Fatalf("the refresh after the write-back: %s", result.Outcome)
	}
}

// A rotating token stored while the clock ran ahead is written back at the first refresh once the clock is right, not a
// week past the date it showed, by which its service may have ended it for every device; the next refresh keeps that one.
func TestConnectionWritesBackATokenOfAClockThatRanAhead(t *testing.T) {
	world, _, _, desktop := newTestConnectionWorld(t)
	ctx := context.Background()
	const ahead = 400 * 24 * time.Hour
	world.clock.Advance(ahead)
	desktop.newReaderKey()
	entry, err := desktop.store.Save(ctx, testConnectionMicrosoftSave(t, "work", []byte("the token of a wrong clock")))
	if err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(-ahead)
	desktop.newReaderKey()
	for _, c := range []struct {
		token string
		want  ConnectionWriteTokenOutcome
	}{
		{token: "the token of the right clock", want: ConnectionTokenWritten},
		{token: "a token an hour later", want: ConnectionTokenKept},
	} {
		standing, err := desktop.store.Read(ctx, entry.RepoId)
		if err != nil {
			t.Fatal(err)
		}
		token := standing.Connection.Tokens[0]
		result, err := desktop.store.WriteToken(ctx, &ConnectionWriteTokenArgs{
			RepoId: entry.RepoId, ClientId: token.ClientId, Generation: token.Generation, Source: ConnectionTokenRefreshed, RefreshToken: []byte(c.token),
		})
		if err != nil || result.Outcome != c.want {
			t.Fatalf("a refresh to %q: %+v, %v; want %s", c.token, result, err, c.want)
		}
		if opened := desktop.openToken(t, entry.RepoId); string(opened) != "the token of the right clock" {
			t.Fatalf("after %q the stored token is %q", c.token, opened)
		}
		world.clock.Advance(time.Hour)
	}
}

// Two devices refreshing a rotating token at once, each held between its read and its write: the first writes the
// next generation, the second's write loses, it reads the first's and keeps that newer token, its own dropped unused;
// both devices then open the first's.
func TestConnectionConcurrentWriteKeepsNewer(t *testing.T) {
	world, member, definitions, desktop := newTestConnectionWorld(t)
	laptop := newTestConnectionDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true}, definitions, nil)
	ctx := context.Background()
	entry, err := desktop.store.Save(ctx, testConnectionMicrosoftSave(t, "work", []byte("the stored token")))
	if err != nil {
		t.Fatal(err)
	}
	laptop.syncConnection(t, entry.RepoId)
	desktop.syncConnection(t, entry.RepoId)
	if opened := laptop.openToken(t, entry.RepoId); string(opened) != "the stored token" {
		t.Fatalf("the laptop's entry: %q", opened)
	}
	world.clock.Advance(8 * 24 * time.Hour)
	// the week ended the ReaderKeys the token was sealed to, and each device's upkeep signs its next
	desktop.newReaderKey()
	laptop.newReaderKey()
	clientId := entry.Connection.Tokens[0].ClientId

	// each device's first write waits until both have read, then goes when the test releases it
	arrived := make(chan Id, 2)
	releases := map[Id]chan struct{}{desktop.id: make(chan struct{}), laptop.id: make(chan struct{})}
	held := map[Id]bool{}
	heldLock := sync.Mutex{}
	world.beforeWrite = func(repoId Id, writer Id) {
		first := func() bool {
			heldLock.Lock()
			defer heldLock.Unlock()
			if held[writer] {
				return false
			}
			held[writer] = true
			return true
		}()
		if first {
			arrived <- writer
			<-releases[writer]
		}
	}
	type outcome struct {
		result *ConnectionWriteTokenResult
		err    error
	}
	outcomes := map[Id]chan outcome{desktop.id: make(chan outcome, 1), laptop.id: make(chan outcome, 1)}
	tokens := map[Id]string{desktop.id: "the desktop's rotated token", laptop.id: "the laptop's rotated token"}
	for _, device := range []*testConnectionDevice{desktop, laptop} {
		go func() {
			result, err := device.store.WriteToken(ctx, &ConnectionWriteTokenArgs{
				RepoId: entry.RepoId, ClientId: clientId, Generation: 1, Source: ConnectionTokenRefreshed,
				RefreshToken: []byte(tokens[device.id]),
			})
			outcomes[device.id] <- outcome{result: result, err: err}
		}()
	}
	guard := time.After(time.Minute)
	for range 2 {
		select {
		case <-arrived:
		case done := <-outcomes[desktop.id]:
			t.Fatalf("the desktop's write ended before its barrier: %+v %v", done.result, done.err)
		case done := <-outcomes[laptop.id]:
			t.Fatalf("the laptop's write ended before its barrier: %+v %v", done.result, done.err)
		case <-guard:
			t.Fatal("the devices did not reach their writes")
		}
	}
	close(releases[desktop.id])
	var desktopOutcome, laptopOutcome outcome
	select {
	case desktopOutcome = <-outcomes[desktop.id]:
	case <-guard:
		t.Fatal("the desktop's write did not end")
	}
	close(releases[laptop.id])
	select {
	case laptopOutcome = <-outcomes[laptop.id]:
	case <-guard:
		t.Fatal("the laptop's write did not end")
	}
	world.beforeWrite = nil
	if desktopOutcome.err != nil || desktopOutcome.result.Outcome != ConnectionTokenWritten {
		t.Fatalf("the desktop's write: %+v %v", desktopOutcome.result, desktopOutcome.err)
	}
	if laptopOutcome.err != nil || laptopOutcome.result.Outcome != ConnectionTokenNewer ||
		laptopOutcome.result.Entry.Connection.Tokens[0].Generation != 2 {
		t.Fatalf("the laptop's write: %+v %v", laptopOutcome.result, laptopOutcome.err)
	}
	for _, device := range []*testConnectionDevice{desktop, laptop} {
		if opened := device.openToken(t, entry.RepoId); string(opened) != tokens[desktop.id] {
			t.Errorf("%s opens %q, want the newer token", device.id, opened)
		}
	}
}

// A Google connection an Android phone makes keeps the record, its account, subject and scopes, and no token, since
// Google issues the phone none (§25.6's Google on Android); a token there is refused, as is a desktop's save without
// its token. The phone's feature reads the record's scopes; a desktop's is off until its devices make it usable there.
func TestConnectionAndroidGoogleHasNoToken(t *testing.T) {
	world, member, definitions, desktop := newTestConnectionWorld(t)
	phone := newTestConnectionDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true, platform: DeviceSealPlatformAndroid}, definitions, nil)
	ctx := context.Background()
	google := testConnectionDefinition(t, "google")

	withToken := testConnectionGoogleSave(t, "phone", []byte("a token Google never gives a phone"))
	if _, err := phone.store.Save(ctx, withToken); !errors.Is(err, ErrConnectionInvalid) {
		t.Fatalf("a phone's Google save with a token: %v", err)
	}
	if _, err := desktop.store.Save(ctx, testConnectionGoogleSave(t, "desktop", nil)); !errors.Is(err, ErrConnectionInvalid) {
		t.Fatalf("a desktop's save without its token: %v", err)
	}
	args := testConnectionGoogleSave(t, "phone", nil)
	args.Exit = nil
	entry, err := phone.store.Save(ctx, args)
	if err != nil {
		t.Fatal(err)
	}
	connection := entry.Connection
	if len(connection.Tokens) != 0 || connection.ClientSecret != nil || connection.Account.Name != "person@example.com" ||
		connection.Subject != args.Subject || !slices.Equal(connection.Scopes, args.Scopes) {
		t.Fatalf("the phone's record: %+v", connection)
	}
	if !connection.FeatureOnFor(google, "calendar", DeviceSealPlatformAndroid) || connection.FeatureOnFor(google, "calendar", DeviceSealPlatformDesktop) {
		t.Error("the calendar is on for the desktop, or off for the phone")
	}
	opened, err := phone.store.Open(ctx, entry.RepoId)
	if err != nil || opened.Entry != nil || opened.RefreshToken() != nil {
		t.Fatalf("the phone opens %+v: %v", opened, err)
	}
	if desktopOpened, err := desktop.store.Open(ctx, entry.RepoId); err != nil || desktopOpened.Entry != nil {
		t.Fatalf("the desktop, which has made nothing usable, opens %+v: %v", desktopOpened, err)
	}
	if strings.Contains(string(world.file(entry.RepoId, connectionFileName)), "refresh_token") {
		t.Error("the phone's record names a refresh token")
	}
}

// A Team's audit reader that holds the repo reads the record, its service, account, features and scopes, and opens no
// token: it is no device of the member, so neither the store nor the seal opens anything for it, and the record's
// clear part holds no token.
func TestConnectionAuditReaderReadsRecordNotTokens(t *testing.T) {
	world, _, definitions, desktop := newTestConnectionWorld(t)
	auditor := NewId()
	audit := newTestConnectionDevice(t, world, &testDeviceSealDeviceArgs{member: &auditor, consented: true}, definitions, nil)
	ctx := context.Background()
	token := []byte("a refresh token the audit reader never opens")
	entry, err := desktop.store.Save(ctx, testConnectionGoogleSave(t, "personal", token))
	if err != nil {
		t.Fatal(err)
	}
	read, err := audit.store.Read(ctx, entry.RepoId)
	if err != nil {
		t.Fatalf("the audit reader's read: %v", err)
	}
	if read.Connection.Service.Id != "google" || read.Connection.Account.Name != "person@example.com" ||
		read.Connection.Feature("calendar") == nil || len(read.Connection.Scopes) == 0 {
		t.Errorf("the audit reader read %+v", read.Connection)
	}
	if _, err := audit.store.Open(ctx, entry.RepoId); !errors.Is(err, ErrConnectionRefused) {
		t.Errorf("the audit reader's open: %v", err)
	}
	if _, _, err := read.Connection.Tokens[0].RefreshToken.Open(ctx, audit.sealer, entry.RepoId); !errors.Is(err, ErrDeviceSealRefused) {
		t.Errorf("the audit reader's seal opened: %v", err)
	}
	if entries, err := audit.store.List(ctx); err != nil || len(entries) != 0 {
		t.Errorf("the audit reader's own member lists %d connections: %v", len(entries), err)
	}
	for _, content := range world.everything() {
		if bytes.Contains(content, token) {
			t.Fatal("a token stands in the clear")
		}
	}
	// the member's own device opens it
	if opened := desktop.openToken(t, entry.RepoId); !bytes.Equal(opened, token) {
		t.Errorf("the member's desktop opened %q", opened)
	}
}

// A feature is on for a platform only where that platform's token holds its scopes: Google's calendar on for desktops
// from the desktop's sign-in, off for iPhones while the iPhone's own sign-in granted the identity alone, and on there
// once a sign-in adding it holds its scopes.
func TestConnectionScopesPerTokenEntry(t *testing.T) {
	world, member, definitions, desktop := newTestConnectionWorld(t)
	phone := newTestConnectionDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true, platform: DeviceSealPlatformIos}, definitions, nil)
	ctx := context.Background()
	google := testConnectionDefinition(t, "google")
	entry, err := desktop.store.Save(ctx, testConnectionGoogleSave(t, "personal", []byte("the desktop's token")))
	if err != nil {
		t.Fatal(err)
	}
	if !entry.Connection.FeatureOnFor(google, "calendar", DeviceSealPlatformDesktop) ||
		entry.Connection.FeatureOnFor(google, "calendar", DeviceSealPlatformIos) {
		t.Fatal("the calendar on for iPhones before an iPhone's token, or off for desktops")
	}
	iosClient := google.Client(ServicePlatformIos).ClientId
	// Use on this device: the iPhone's sign-in, which granted the identity's scopes alone
	result, err := phone.store.WriteToken(ctx, &ConnectionWriteTokenArgs{
		RepoId: entry.RepoId, ClientId: iosClient, Generation: 0, Source: ConnectionTokenSignedIn,
		RefreshToken: []byte("the iPhone's token"), Scopes: slices.Clone(google.Identity.Scopes),
	})
	if err != nil || result.Outcome != ConnectionTokenWritten {
		t.Fatalf("the iPhone's first token: %+v %v", result, err)
	}
	connection := result.Entry.Connection
	ios := connection.Token(iosClient)
	if ios == nil || ios.Platform != DeviceSealPlatformIos || ios.Generation != 1 {
		t.Fatalf("the iPhone's entry: %+v", ios)
	}
	if !connection.FeatureOnFor(google, "calendar", DeviceSealPlatformDesktop) || connection.FeatureOnFor(google, "calendar", DeviceSealPlatformIos) {
		t.Fatal("the calendar off for desktops, or on for iPhones whose token lacks its scopes")
	}
	if opened := phone.openToken(t, entry.RepoId); string(opened) != "the iPhone's token" {
		t.Fatalf("the iPhone opened %q", opened)
	}
	if opened := desktop.openToken(t, entry.RepoId); string(opened) != "the desktop's token" {
		t.Fatalf("the desktop's token moved to %q", opened)
	}
	// each new token is sealed at its write for the member's other device too, whatever its platform (§25.6, QD-1659)
	if connection.Token(iosClient).RefreshToken.Entry(desktop.id) == nil || connection.Tokens[0].RefreshToken.Entry(phone.id) == nil {
		t.Error("a token sealed at its write for its writer alone")
	}
	scopes := append(slices.Clone(google.Identity.Scopes), google.Feature("calendar").Scopes...)
	added, err := phone.store.WriteToken(ctx, &ConnectionWriteTokenArgs{
		RepoId: entry.RepoId, ClientId: iosClient, Generation: 1, Source: ConnectionTokenSignedIn,
		RefreshToken: []byte("the iPhone's token with the calendar"), Scopes: scopes, Features: []string{"calendar"},
	})
	if err != nil || added.Outcome != ConnectionTokenWritten || !added.Entry.Connection.FeatureOnFor(google, "calendar", DeviceSealPlatformIos) {
		t.Fatalf("adding the calendar on the iPhone: %+v %v", added, err)
	}
}

// No access token reaches EVS, the local store or the record: the store takes none, and after a connection's save and
// a refresh's write-back with an access token in the caller's hands, no file in the world holds it, nor the refresh
// tokens in the clear.
func TestConnectionAccessTokenNeverPersisted(t *testing.T) {
	world, _, _, desktop := newTestConnectionWorld(t)
	ctx := context.Background()
	accessToken := []byte("ya29.an-access-token-canary-of-the-exchange")
	refreshToken := []byte("1//a-refresh-token-canary-of-the-exchange")
	entry, err := desktop.store.Save(ctx, testConnectionMicrosoftSave(t, "work", refreshToken))
	if err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(8 * 24 * time.Hour)
	desktop.newReaderKey()
	rotated := []byte("1//a-rotated-refresh-token-canary")
	rotatedAccess := []byte("ya29.a-refreshed-access-token-canary")
	result, err := desktop.store.WriteToken(ctx, &ConnectionWriteTokenArgs{
		RepoId: entry.RepoId, ClientId: entry.Connection.Tokens[0].ClientId, Generation: 1,
		Source: ConnectionTokenRefreshed, RefreshToken: rotated,
	})
	if err != nil || result.Outcome != ConnectionTokenWritten {
		t.Fatalf("the write-back: %+v %v", result, err)
	}
	for _, content := range world.everything() {
		for _, canary := range [][]byte{accessToken, rotatedAccess, refreshToken, rotated} {
			if bytes.Contains(content, canary) {
				t.Fatalf("%q stands in EVS", canary)
			}
		}
	}
	if !strings.Contains(string(world.file(entry.RepoId, connectionFileName)), "refresh_token") {
		t.Fatal("the record names no sealed refresh token")
	}
}

// A strict definition's refresh answer (a person's own definition, §25.7) is written only under its attempt: with no
// attempt, or another's, the answer is late and dropped; under its own it writes the next generation and clears the
// attempt; and a connection rejected for a lost refresh is restored by its attempt's own late answer.
func TestConnectionStrictWriteBackUnderItsAttempt(t *testing.T) {
	_, _, _, desktop := newTestConnectionWorld(t)
	ctx := context.Background()
	own := testConnectionOwnDefinition(t)
	entry, err := desktop.store.Save(ctx, &ConnectionSaveArgs{
		Confirmed: true, Label: "notes", OwnDefinition: own, Iss: own.Issuer.Url, Account: &ConnectionAccount{Name: "person"},
		Subject: "subject-of-the-person", Features: []string{own.Features[0].Name}, Scopes: slices.Clone(own.Features[0].Scopes),
		RefreshToken: []byte("the first strict token"), ClientSecret: []byte("the person's own client secret"),
	})
	if err != nil {
		t.Fatal(err)
	}
	clientId := own.Clients[0].ClientId
	if entry.Connection.Tokens[0].Platform != DeviceSealPlatformAny || entry.Connection.ClientSecret == nil {
		t.Fatalf("a person's own connection: %+v", entry.Connection)
	}
	write := func(attemptId []byte, token string) *ConnectionWriteTokenResult {
		t.Helper()
		result, err := desktop.store.WriteToken(ctx, &ConnectionWriteTokenArgs{
			RepoId: entry.RepoId, ClientId: clientId, Generation: 1, Source: ConnectionTokenRefreshed,
			AttemptId: attemptId, RefreshToken: []byte(token),
		})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	if result := write(nil, "an answer with no attempt"); result.Outcome != ConnectionTokenLate {
		t.Fatalf("an answer with no attempt written: %s", result.Outcome)
	}
	attemptId := bytes.Repeat([]byte{0x5a}, 16)
	if _, err := desktop.store.Update(ctx, entry.RepoId, func(connection *Connection) (*Connection, error) {
		connection.Refresh = &ConnectionRefresh{AttemptId: attemptId, SidecarId: desktop.id, ClientId: clientId, Generation: 1, AtMs: 1}
		connection.State, connection.Reason = ConnectionStateRejected, ConnectionReasonRefreshLost
		return connection, nil
	}); err != nil {
		t.Fatal(err)
	}
	if result := write(bytes.Repeat([]byte{0x11}, 16), "another attempt's answer"); result.Outcome != ConnectionTokenLate {
		t.Fatalf("another attempt's answer written: %s", result.Outcome)
	}
	result := write(attemptId, "the attempt's own answer")
	if result.Outcome != ConnectionTokenWritten || result.Entry.Connection.Refresh != nil ||
		result.Entry.Connection.State != ConnectionStateActive || result.Entry.Connection.Tokens[0].Generation != 2 {
		t.Fatalf("the attempt's own answer: %+v", result)
	}
	// the same answer again, its generation now past: late, never written over the new one
	if again := write(attemptId, "the attempt's answer a second time"); again.Outcome != ConnectionTokenLate {
		t.Fatalf("an answer for a generation the entry moved past: %s", again.Outcome)
	}
	opened, err := desktop.store.Open(ctx, entry.RepoId)
	if err != nil || string(opened.RefreshToken()) != "the attempt's own answer" || string(opened.ClientSecret()) != "the person's own client secret" {
		t.Fatalf("the opened connection: %v", err)
	}
	custody, err := desktop.store.CustodyCredentials(ctx)
	if err != nil || len(custody) != 2 {
		t.Fatalf("the matcher holds %d credentials while opened: %v", len(custody), err)
	}
	opened.Clear()
	if custody, _ := desktop.store.CustodyCredentials(ctx); len(custody) != 0 || opened.RefreshToken() != nil {
		t.Fatal("a cleared connection's credentials are still held")
	}
}

// The connection store binds each rewrite to the exact head from the read
// used for that decision. A conflict causes a new read and a new decision.
type testConnectionHeadRepos struct {
	connectionRepos
	reads int
	heads []evsSecretWriteHead
}

func (self *testConnectionHeadRepos) readFile(ctx context.Context, repoId Id, path string, maxByteCount int) (*deviceSealFile, error) {
	file, err := self.connectionRepos.readFile(ctx, repoId, path, maxByteCount)
	if err == nil && file != nil && path == connectionFileName {
		self.reads++
		file.head = evsSecretWriteHead{version: uint64(self.reads), chain: [32]byte{byte(self.reads)}}
	}
	return file, err
}

func (self *testConnectionHeadRepos) write(ctx context.Context, repoId Id, writes []*deviceSealWrite, head *evsSecretWriteHead) error {
	if head == nil {
		return errors.New("a connection rewrite omitted the verified head")
	}
	self.heads = append(self.heads, *head)
	if len(self.heads) == 1 {
		return errDeviceSealConflict
	}
	return self.connectionRepos.write(ctx, repoId, writes, head)
}

func TestConnectionUpdateUsesHeadFromEachRead(t *testing.T) {
	_, _, _, desktop := newTestConnectionWorld(t)
	ctx := t.Context()
	entry, err := desktop.store.Save(ctx, testConnectionGoogleSave(t, "personal", []byte("a refresh token")))
	if err != nil {
		t.Fatal(err)
	}

	repos := &testConnectionHeadRepos{connectionRepos: desktop.store.repos}
	desktop.store.repos = repos
	decisions := 0
	if _, err := desktop.store.Update(ctx, entry.RepoId, func(connection *Connection) (*Connection, error) {
		decisions++
		return connection, nil
	}); err != nil {
		t.Fatal(err)
	}
	want := []evsSecretWriteHead{
		{version: 1, chain: [32]byte{1}},
		{version: 2, chain: [32]byte{2}},
	}
	if decisions != 2 || !slices.Equal(repos.heads, want) {
		t.Fatalf("decisions %d, heads %+v, want 2 decisions at heads %+v", decisions, repos.heads, want)
	}
}

// Update changes everything but the tokens and the client secret, which only WriteToken writes; KeepExit writes a first
// exit and a replacement held to the exit read, and answers another device's where it landed first.
func TestConnectionUpdateAndKeepExit(t *testing.T) {
	_, _, _, desktop := newTestConnectionWorld(t)
	ctx := context.Background()
	args := testConnectionGoogleSave(t, "personal", []byte("a refresh token"))
	args.Exit = nil
	entry, err := desktop.store.Save(ctx, args)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := desktop.store.Update(ctx, entry.RepoId, func(connection *Connection) (*Connection, error) {
		connection.Tokens[0].Generation = 9
		return connection, nil
	}); !errors.Is(err, ErrConnectionInvalid) {
		t.Fatalf("a token's change through Update: %v", err)
	}
	updated, err := desktop.store.Update(ctx, entry.RepoId, func(connection *Connection) (*Connection, error) {
		connection.Generic = false
		return connection, nil
	})
	if err != nil || updated.Connection.Generic || updated.Connection.Saved.WrittenBy != desktop.id {
		t.Fatalf("the generic switch: %+v %v", updated, err)
	}
	keep := desktop.store.KeepExit(entry.RepoId)
	first := &ServiceExit{ClientId: NewId(), Country: "NZ", ChosenMs: 1_790_000_000_000}
	kept, err := keep(ctx, nil, first)
	if err != nil || !kept.same(first) {
		t.Fatalf("the first exit: %+v %v", kept, err)
	}
	second := first.next(NewId(), "AU", time.UnixMilli(1_790_000_100_000), ServiceExitReasonUnanswered, DefaultServiceEgressSettings())
	// another device replaced it first: this one's replacement of the first is not written, and the other's answered
	theirs := first.next(NewId(), "NZ", time.UnixMilli(1_790_000_050_000), ServiceExitReasonGone, DefaultServiceEgressSettings())
	if _, err := keep(ctx, first, theirs); err != nil {
		t.Fatal(err)
	}
	answered, err := keep(ctx, first, second)
	if err != nil || !answered.same(theirs) {
		t.Fatalf("a replacement after another device's: %+v %v", answered, err)
	}
	stands, err := desktop.store.Read(ctx, entry.RepoId)
	if err != nil || !stands.Connection.Exit.same(theirs) || len(stands.Connection.Exit.Changes) != 1 {
		t.Fatalf("the exit kept: %+v %v", stands, err)
	}
}

// A device that joined as the connection was saved asks for its entry and the first seals it one at its next sync, through the kind
// connection.json registers; a device of another platform asks for and holds a per_platform token too (QD-1659), though it
// uses none, and a removed connection opens nothing.
func TestConnectionKeeperSealsAnAsker(t *testing.T) {
	world, member, definitions, desktop := newTestConnectionWorld(t)
	laptop := newTestConnectionDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true}, definitions, nil)
	phone := newTestConnectionDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true, platform: DeviceSealPlatformIos}, definitions, nil)
	world.unseen(laptop.id, phone.id)
	ctx := context.Background()
	token := []byte("the desktops' token")
	entry, err := desktop.store.Save(ctx, testConnectionGoogleSave(t, "personal", token))
	if err != nil {
		t.Fatal(err)
	}
	if desktop.pokes == 0 {
		t.Error("a save did not poke the keeper")
	}
	if _, err := laptop.store.Open(ctx, entry.RepoId); !errors.Is(err, ErrDeviceSealNoEntry) || laptop.pokes == 0 {
		t.Fatalf("the laptop with no entry: %v, %d pokes", err, laptop.pokes)
	}
	if result := laptop.syncConnection(t, entry.RepoId); !result.Asked || result.FileName != connectionFileName {
		t.Fatalf("the laptop's sync: %+v", result)
	}
	if result := phone.syncConnection(t, entry.RepoId); !result.Asked {
		t.Fatal("an iPhone asked for no copy of its member's token")
	}
	sealedFor := []Id{laptop.id, phone.id}
	slices.SortFunc(sealedFor, Id.Cmp)
	if result := desktop.syncConnection(t, entry.RepoId); !slices.Equal(result.Sealed, sealedFor) {
		t.Fatalf("the desktop sealed for %v", result.Sealed)
	}
	if opened, err := phone.store.Open(ctx, entry.RepoId); err != nil || opened.Entry != nil || opened.RefreshToken() != nil {
		t.Fatalf("an iPhone used a desktop token: %v", err)
	}
	if opened := laptop.openToken(t, entry.RepoId); !bytes.Equal(opened, token) {
		t.Fatalf("the laptop opened %q", opened)
	}
	if _, err := desktop.store.Update(ctx, entry.RepoId, func(connection *Connection) (*Connection, error) {
		connection.State = ConnectionStateRemoved
		return connection, nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := laptop.store.Open(ctx, entry.RepoId); !errors.Is(err, ErrConnectionNotFound) {
		t.Errorf("a removed connection opened: %v", err)
	}
}

// Only the person's own act on their own device makes a connection: an unconfirmed save, a read_only device's, a
// tagged sidecar's, a service no verified policy lists, a person's own definition off a desktop, a network outside
// format 2's gate, and a feature or API host the definition does not name are each refused, and none makes a repo.
func TestConnectionSaveRefusals(t *testing.T) {
	world, member, definitions, desktop := newTestConnectionWorld(t)
	readOnly := newTestConnectionDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true, readOnly: true}, definitions, nil)
	tagged := newTestConnectionDevice(t, world, &testDeviceSealDeviceArgs{member: &member}, definitions, nil)
	empty := newTestConnectionDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true}, &testConnectionDefinitions{}, nil)
	phone := newTestConnectionDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true, platform: DeviceSealPlatformIos}, definitions, nil)
	ctx := context.Background()
	own := testConnectionOwnDefinition(t)
	unconfirmed := testConnectionGoogleSave(t, "personal", []byte("a token"))
	unconfirmed.Confirmed = false
	if _, err := desktop.store.Save(ctx, unconfirmed); !errors.Is(err, ErrConnectionUnconfirmed) {
		t.Errorf("an unconfirmed save: %v", err)
	}
	for _, device := range []*testConnectionDevice{readOnly, tagged} {
		if _, err := device.store.Save(ctx, testConnectionGoogleSave(t, "personal", []byte("a token"))); !errors.Is(err, ErrConnectionRefused) {
			t.Errorf("%s's save: %v", device.id, err)
		}
	}
	if _, err := empty.store.Save(ctx, testConnectionGoogleSave(t, "personal", []byte("a token"))); !errors.Is(err, ErrConnectionService) {
		t.Errorf("a service no policy lists: %v", err)
	}
	if _, err := phone.store.Save(ctx, &ConnectionSaveArgs{
		Confirmed: true, Label: "notes", OwnDefinition: own, Iss: own.Issuer.Url, Account: &ConnectionAccount{Name: "person"},
		Subject: "subject", Features: []string{own.Features[0].Name}, Scopes: own.Features[0].Scopes, RefreshToken: []byte("a token"),
	}); !errors.Is(err, ErrConnectionService) {
		t.Errorf("a person's own definition on an iPhone: %v", err)
	}
	unknownFeature := testConnectionGoogleSave(t, "personal", []byte("a token"))
	unknownFeature.Features = []string{"mail"}
	unknownHost := testConnectionGoogleSave(t, "personal", []byte("a token"))
	unknownHost.ApiHosts = []string{"api.other.example"}
	for _, args := range []*ConnectionSaveArgs{unknownFeature, unknownHost} {
		if _, err := desktop.store.Save(ctx, args); !errors.Is(err, ErrConnectionInvalid) {
			t.Errorf("a save naming what the definition does not: %v", err)
		}
	}
	desktop.repos.versionless = false
	if _, err := desktop.store.Save(ctx, testConnectionGoogleSave(t, "personal", []byte("a token"))); !errors.Is(err, errConnectionVersionless) {
		t.Errorf("outside format 2's gate: %v", err)
	}
	desktop.repos.awaitVersionless = func(context.Context, time.Duration) (bool, error) { return false, ErrEvsFormat2GateUnknown }
	if _, err := desktop.store.Save(ctx, testConnectionGoogleSave(t, "personal", []byte("a token"))); !errors.Is(err, ErrEvsFormat2GateUnknown) ||
		errors.Is(err, errConnectionVersionless) {
		t.Errorf("a save where the network's answer never came: %v", err)
	}
	for _, device := range []*testConnectionDevice{desktop, readOnly, tagged, empty, phone} {
		if len(device.repos.created) != 0 {
			t.Errorf("%s made a repo for a refused save", device.id)
		}
	}
}

// A save once begun is finished, or undone, whoever leaves: a person who cancels, or an app whose connection ends, while
// the record is written gets the whole connection; a write that fails then leaves no repo behind; and before the repo is
// made, nothing is.
func TestConnectionStoreSaveIsNeverHalf(t *testing.T) {
	world, _, _, desktop := newTestConnectionWorld(t)
	ctx, leave := context.WithCancel(t.Context())
	world.beforeWrite = func(repoId Id, writer Id) { leave() }
	entry, err := desktop.store.Save(ctx, testConnectionGoogleSave(t, "personal", []byte("a refresh token")))
	if err != nil || ctx.Err() == nil {
		t.Fatalf("a save its person left: %v", err)
	}
	if listed, err := desktop.store.List(t.Context()); err != nil || len(listed) != 1 || listed[0].RepoId != entry.RepoId {
		t.Fatalf("after the save: %v %v", listed, err)
	}

	ctx, leave = context.WithCancel(t.Context())
	failure := errors.New("the write failed")
	world.beforeWrite = nil
	desktop.repos.failWrites(failure)
	desktop.repos.beforeFailure = leave
	if _, err := desktop.store.Save(ctx, testConnectionGoogleSave(t, "work", []byte("a refresh token"))); !errors.Is(err, failure) || ctx.Err() == nil {
		t.Fatalf("a save whose write failed after its person left: %v", err)
	}
	if created, deleted := desktop.repos.created, desktop.repos.deleted; len(created) != 2 || len(deleted) != 1 || deleted[0] != created[1] {
		t.Fatalf("created %v, undone %v", created, deleted)
	}

	// left before it began
	if _, err := desktop.store.Save(ctx, testConnectionGoogleSave(t, "late", []byte("a refresh token"))); !errors.Is(err, context.Canceled) {
		t.Fatalf("a save of a person who had left: %v", err)
	}
	if len(desktop.repos.created) != 2 {
		t.Fatalf("a repo was made: %v", desktop.repos.created)
	}
}

// A sign-in begun for one member is not saved for another: the device was signed in again while its page stood open.
func TestConnectionStoreSaveHoldsToItsMember(t *testing.T) {
	_, member, _, desktop := newTestConnectionWorld(t)
	args := testConnectionGoogleSave(t, "personal", []byte("a refresh token"))
	other := NewId()
	args.MemberId = &other
	if _, err := desktop.store.Save(t.Context(), args); !errors.Is(err, ErrSidecarOtherMember) {
		t.Fatalf("a sign-in another member began: %v", err)
	}
	if len(desktop.repos.created) != 0 {
		t.Fatal("a repo was made for it")
	}
	args.MemberId = &member
	if _, err := desktop.store.Save(t.Context(), args); err != nil {
		t.Fatal(err)
	}
}

// A login a service gave is not lost because this device has not heard yet whether its network can keep it: the save
// waits for the answer, within its bound, where asking once would have refused it.
func TestConnectionSaveWaitsToHearWhetherTheLoginCanBeKept(t *testing.T) {
	_, _, _, desktop := newTestConnectionWorld(t)
	waits := 0
	desktop.repos.versionless = false
	desktop.repos.awaitVersionless = func(_ context.Context, timeout time.Duration) (bool, error) {
		waits += 1
		if timeout != DefaultOauthSettings().ConnectionGateWaitMax || timeout <= 0 {
			t.Errorf("a save waits %v for the answer", timeout)
		}
		return true, nil
	}
	entry, err := desktop.store.Save(t.Context(), testConnectionGoogleSave(t, "personal", []byte("a token")))
	if err != nil {
		t.Fatal(err)
	}
	if waits != 1 {
		t.Errorf("the save waited for the answer %d times", waits)
	}
	if opened := desktop.openToken(t, entry.RepoId); string(opened) != "a token" {
		t.Errorf("the saved login opened as %q", opened)
	}
}

// An attempt is given up its wait after its time, and where its device's clock runs ahead, its wait after the reader's
// own: a day ahead held a connection up for a day.
func TestConnectionRefreshIsGivenUpWithinItsWait(t *testing.T) {
	now, wait := time.UnixMilli(1_800_000_000_000), 30*time.Second
	for _, row := range []struct {
		what     string
		at       time.Duration
		lost     time.Duration
		underWay bool
	}{
		{what: "just written", lost: wait, underWay: true},
		{what: "a while ago", at: -10 * time.Second, lost: 20 * time.Second, underWay: true},
		{what: "its wait ago", at: -wait},
		{what: "long ago", at: -time.Hour, lost: wait - time.Hour},
		{what: "by a clock a little ahead", at: 5 * time.Second, lost: wait, underWay: true},
		{what: "by a clock a day ahead", at: 24 * time.Hour, lost: wait},
	} {
		refresh := &ConnectionRefresh{AtMs: now.Add(row.at).UnixMilli()}
		if lost := refresh.lostAt(now, wait).Sub(now); lost != row.lost {
			t.Errorf("written %s, given up after %v and not %v", row.what, lost, row.lost)
		}
		if underWay := refresh.underWay(now, wait); underWay != row.underWay {
			t.Errorf("written %s, under way: %t", row.what, underWay)
		}
	}
}
