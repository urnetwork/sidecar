//go:build !sidecar_http && !ios_extension && !js

package sidecar

// Mail acts of a device that enrolled a moment ago (mail_seat.go).

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// The key client of a device enrolled a moment ago: the repos' keys land when a test gives them, and that wakes who
// waits for them, as a taken generation does.
type mailSeatTestKeys struct {
	*mailReposTestGkm

	stateLock sync.Mutex
	taken     map[Id]chan struct{}
}

// The channel that repoId's key closes as it lands. Called with the lock.
func (self *mailSeatTestKeys) takenWithLock(repoId Id) chan struct{} {
	if self.taken[repoId] == nil {
		self.taken[repoId] = make(chan struct{})
	}
	return self.taken[repoId]
}

// Whether the key landed, and its landing.
func (self *mailSeatTestKeys) RepoKeyHeld(repoId Id) (bool, <-chan struct{}) {
	_, err := self.CurrentRepoKey(context.Background(), repoId)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return err == nil, self.takenWithLock(repoId)
}

// Lands repoId's key and wakes who waits for it.
func (self *mailSeatTestKeys) take(repoId Id) {
	self.world.setKeyed(self.sidecarId, repoId, true)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	close(self.takenWithLock(repoId))
	self.taken[repoId] = nil
}

// A member's device just enrolled in a network whose mail another device set up: it stands in the log, with an address,
// a group and a burner to act on, and holds no key yet.
type mailSeatTestWorld struct {
	*mailBurnerTestWorld
	keys      *mailSeatTestKeys
	clock     *testConfigClock
	configId  Id
	mailboxId Id
	groupId   Id
	burner    *MailBurnerCreated
}

// That device, enrolled after a burner, a group and an address were made.
func newMailSeatTestWorld(t *testing.T) *mailSeatTestWorld {
	t.Helper()
	world := newMailBurnerTestWorld(t)
	if _, err := world.client.CreateAlias(t.Context(), &MailAliasCreateArgs{LocalPart: "old"}); err != nil {
		t.Fatal(err)
	}
	group, err := world.client.CreateGroup(t.Context(), &MailCreateGroupArgs{LocalPart: "team", Confirmed: true})
	if err != nil {
		t.Fatal(err)
	}
	world.configAuthority.own(group.RepoId(), world.device)
	burner, err := world.client.CreateBurner(t.Context(), &MailBurnerCreateArgs{Site: "https://shop.example.org"})
	if err != nil {
		t.Fatal(err)
	}
	self := &mailSeatTestWorld{
		mailBurnerTestWorld: world,
		keys:                &mailSeatTestKeys{mailReposTestGkm: &mailReposTestGkm{world: world.repos, sidecarId: world.device}, taken: map[Id]chan struct{}{}},
		clock:               newTestConfigClock(),
		groupId:             group.RepoId(),
		burner:              burner,
	}
	if self.mailboxId, err = world.client.mailboxId(); err != nil {
		t.Fatal(err)
	}
	world.client = self.enroll(world.newClient())
	repos, _, err := world.client.mailRepos()
	if err != nil {
		t.Fatal(err)
	}
	configId, ok := repos.MailConfigRepo()
	if !ok {
		t.Fatal("the network has no mailcfg")
	}
	self.configId = configId
	world.repos.setKeyed(world.device, self.configId, false)
	world.repos.setKeyed(world.device, self.mailboxId, false)
	self.failReads(fmt.Errorf("%w: no generation of the repo is held", ErrGkmUnavailable))
	return self
}

// Binds client as the new device's component does, with its own key client and a bound of the test's.
func (self *mailSeatTestWorld) enroll(client *MailClient) *MailClient {
	self.t.Helper()
	binding, _, err := client.bound()
	if err != nil {
		self.t.Fatal(err)
	}
	bound := *binding
	bound.Api, bound.Gkm = self.api, self.keys
	client.clock = self.clock
	settings := *client.settings
	settings.SeatTimeout = 17 * time.Second
	client.settings = &settings
	client.Bind(&bound)
	client.stateLock.Lock()
	defer client.stateLock.Unlock()
	client.partsOverride = self.parts
	return client
}

// Has each read of mailcfg fail with err, nil for none.
func (self *mailSeatTestWorld) failReads(err error) {
	self.configRepo.stateLock.Lock()
	defer self.configRepo.stateLock.Unlock()
	self.configRepo.failReads = err
}

// The key of mailcfg reaches the device, and with it the records it seals.
func (self *mailSeatTestWorld) seat() {
	self.failReads(nil)
	self.keys.take(self.configId)
}

// Starts act, and answers its result's channel once it waits for its bound.
func (self *mailSeatTestWorld) start(act func(ctx context.Context, client *MailClient) error) <-chan error {
	self.t.Helper()
	done := make(chan error, 1)
	go func() { done <- act(self.t.Context(), self.client) }()
	select {
	case timeout := <-self.clock.armed:
		if timeout != self.client.settings.SeatTimeout {
			self.t.Fatalf("the act waits %s, not %s", timeout, self.client.settings.SeatTimeout)
		}
	case err := <-done:
		self.t.Fatalf("the act did not wait for the device's key: %v", err)
	case <-time.After(testScaled(30 * time.Second)):
		self.t.Fatal("the act neither waits nor answers")
	}
	return done
}

// What act answered.
func (self *mailSeatTestWorld) end(done <-chan error) error {
	self.t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(testScaled(30 * time.Second)):
		self.t.Fatal("the act did not end")
	}
	return nil
}

// MAIL-5: a person who joins a network and at once makes an address is ahead of the device that will give hers the key
// of the network's mailcfg. Each act on mail waits for the key and then does what was asked, once, no clock moving.
func TestMailActsWaitForAJustEnrolledDevicesKey(t *testing.T) {
	displayName := "Orders"
	for name, act := range map[string]func(ctx context.Context, world *mailSeatTestWorld, client *MailClient) error{
		"make an address": func(ctx context.Context, world *mailSeatTestWorld, client *MailClient) error {
			made, err := client.CreateAlias(ctx, &MailAliasCreateArgs{LocalPart: "dana"})
			if err == nil && !made.Known {
				err = fmt.Errorf("the address answered %+v", made)
			}
			return err
		},
		"remove an address": func(ctx context.Context, world *mailSeatTestWorld, client *MailClient) error {
			return client.DeleteAlias(ctx, "old", MailConfigActionArgs{})
		},
		"make a group": func(ctx context.Context, world *mailSeatTestWorld, client *MailClient) error {
			_, err := client.CreateGroup(ctx, &MailCreateGroupArgs{LocalPart: "crew", Confirmed: true})
			return err
		},
		"add to a group": func(ctx context.Context, world *mailSeatTestWorld, client *MailClient) error {
			return client.AddGroupMember(ctx, "team", world.member)
		},
		"pause a burner": func(ctx context.Context, world *mailSeatTestWorld, client *MailClient) error {
			return client.PauseBurner(ctx, world.burner.Address, true)
		},
		"burn a burner": func(ctx context.Context, world *mailSeatTestWorld, client *MailClient) error {
			return client.Burn(ctx, world.burner.Address)
		},
		"take from a group": func(ctx context.Context, world *mailSeatTestWorld, client *MailClient) error {
			return client.RemoveGroupMember(ctx, "team", world.member)
		},
		"remove a group's address": func(ctx context.Context, world *mailSeatTestWorld, client *MailClient) error {
			return client.DeleteGroupAddress(ctx, "team", world.groupId, MailConfigActionArgs{})
		},
	} {
		world := newMailSeatTestWorld(t)
		// the vault opens at once here: this is mailcfg's wait
		world.repos.setKeyed(world.device, world.mailboxId, true)
		done := world.start(func(ctx context.Context, client *MailClient) error { return act(ctx, world, client) })
		world.seat()
		if err := world.end(done); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, act := range map[string]func(ctx context.Context, client *MailClient) error{
		"make a burner": func(ctx context.Context, client *MailClient) error {
			made, err := client.CreateBurner(ctx, &MailBurnerCreateArgs{Site: "https://books.example.org"})
			if err == nil && made.EntryId == (Id{}) {
				err = errors.New("the burner has no vault entry")
			}
			return err
		},
		"name an inbox": func(ctx context.Context, client *MailClient) error {
			return client.SetInboxSettings(ctx, &MailInboxPreferenceUpdate{Address: "old@acme." + testMailIngestRoot, DisplayName: &displayName})
		},
		"keep a login": func(ctx context.Context, client *MailClient) error {
			_, err := client.PutVaultEntry(ctx, testMailVaultEntry("old@acme."+testMailIngestRoot, "synthetic password"))
			return err
		},
		"see the spam notice": func(ctx context.Context, client *MailClient) error {
			return client.SetSpamReportPreference(ctx, &MailSpamReportPreferenceUpdate{NoticeSeen: true})
		},
	} {
		// these write the member's mailbox too, whose key may come second
		world := newMailSeatTestWorld(t)
		world.seat()
		done := world.start(act)
		world.keys.take(world.mailboxId)
		if err := world.end(done); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// MAIL-6: an app that opens with its person's phone, let in a moment ago, lists the mail before the phone holds its keys,
// and is refused. The hint that has it list again comes with the last key, no clock moving: no message that this device
// writes would raise one, and the app's own look is half a minute away.
func TestMailListsLookAgainOnceAJustEnrolledDevicesKeysAreHere(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		world := newMailSeatTestSendWorld(t)
		client := world.client
		ctx, cancel := context.WithCancel(t.Context())
		ended := make(chan struct{})
		go func() {
			defer close(ended)
			client.runGeneration(&mailComponentRun{ctx: ctx, cancel: cancel})
		}()
		defer func() {
			cancel()
			<-ended
		}()
		list := func() error {
			_, err := client.ListSelected(ctx, &MailInboxSelect{Inboxes: true}, nil)
			return err
		}
		synctest.Wait()
		revision, looksAgain := client.ImapHints()
		if err := list(); !errors.Is(err, ErrGkmUnavailable) {
			t.Fatalf("before the keys the inboxes list with %v", err)
		}

		world.seat()
		synctest.Wait()
		if now, _ := client.ImapHints(); now != revision {
			t.Errorf("with the key of mailcfg alone the lists are told to look again, at %d after %d", now, revision)
		}
		world.keys.take(world.mailboxId)
		synctest.Wait()
		select {
		case <-looksAgain:
		default:
			t.Error("the keys are here, and nothing tells the lists to look again")
		}
		if err := list(); err != nil {
			t.Errorf("with the keys the inboxes list with %v", err)
		}
	})
}

// A device that holds its keys as its app opens tells its lists nothing.
func TestMailListsAreToldNothingWhereTheKeysAreHeld(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		world := newMailSeatTestWorld(t)
		world.seat()
		world.keys.take(world.mailboxId)
		revision, _ := world.client.ImapHints()
		ctx, cancel := context.WithCancel(t.Context())
		stop := world.client.startSeatHint(&mailComponentRun{ctx: ctx, cancel: cancel})
		synctest.Wait()
		stop()
		cancel()
		if now, _ := world.client.ImapHints(); now != revision {
			t.Errorf("the lists are told to look again, at %d after %d", now, revision)
		}
	})
}

// Past its bound the act says that mail is being set up, having asked nobody for a yes and written nothing.
func TestMailActPastItsBoundSaysMailIsBeingSetUp(t *testing.T) {
	world := newMailSeatTestWorld(t)
	actions := func() int {
		world.gate.stateLock.Lock()
		defer world.gate.stateLock.Unlock()
		return len(world.gate.actions)
	}
	asked := actions()
	done := world.start(func(ctx context.Context, client *MailClient) error {
		_, err := client.CreateAlias(ctx, &MailAliasCreateArgs{LocalPart: "dana"})
		return err
	})
	world.clock.Advance(world.client.settings.SeatTimeout)
	err := world.end(done)
	if !errors.Is(err, ErrMailConfigUnseated) || !errors.Is(err, ErrGkmUnavailable) || !strings.HasPrefix(err.Error(), "mail is still being set up on this device") {
		t.Fatalf("an address with no key answered %v", err)
	}
	if actions() != asked {
		t.Fatal("a person was asked to approve an address this device cannot write")
	}
	// the same call again, once the key is here, makes it
	world.seat()
	if _, err := world.client.CreateAlias(t.Context(), &MailAliasCreateArgs{LocalPart: "dana"}); err != nil {
		t.Fatal(err)
	}
}

// A device that policy lets not read mailcfg is given no key of it, so nothing waits for one.
func TestMailActWithNoRightToTheKeyDoesNotWait(t *testing.T) {
	world := newMailSeatTestWorld(t)
	// an agent the member sponsors, which no rule lets read the network's addresses
	agentId := world.repos.fixture.agent(world.member, world.repos.fixture.tag(world.member))
	world.repos.rebuild()
	world.device, world.keys.sidecarId = agentId, agentId
	agent := world.enroll(world.newClient())
	if access := world.repos.state().EvsAccess(AclSidecarSubject(agentId), world.configId, AclTokenAudienceEvs, world.clock.Now()); access.Rights != 0 {
		t.Fatalf("the agent holds %v on mailcfg", access.Rights)
	}
	if _, err := agent.CreateAgentAddress(t.Context(), &MailAgentAddressArgs{Agent: "helper", SponsorMemberId: world.member}); !errors.Is(err, ErrMailConfigUnseated) {
		t.Fatalf("a device with no right to mailcfg answered %v", err)
	}
	select {
	case timeout := <-world.clock.armed:
		t.Fatalf("it waited %s for a key that is not coming", timeout)
	default:
	}
}

// The new device's mailbox while a send looks at it: it opens nothing until its key is here, as a real one answers.
type mailSeatTestStore struct {
	mailStore
	parts  *mailSeatTestSendParts
	repoId Id
}

func (self *mailSeatTestStore) Read(ctx context.Context, path string, maxByteCount int) ([]byte, uint64, error) {
	if err := self.parts.opens(ctx, self.repoId); err != nil {
		return nil, 0, err
	}
	return self.mailStore.Read(ctx, path, maxByteCount)
}

func (self *mailSeatTestStore) ReadBlob(ctx context.Context, path string, maxByteCount int64) (*Blob, uint64, error) {
	if err := self.parts.opens(ctx, self.repoId); err != nil {
		return nil, 0, err
	}
	return self.mailStore.ReadBlob(ctx, path, maxByteCount)
}

func (self *mailSeatTestStore) List(ctx context.Context, directory string) ([]string, error) {
	if err := self.parts.opens(ctx, self.repoId); err != nil {
		return nil, err
	}
	return self.mailStore.List(ctx, directory)
}

func (self *mailSeatTestStore) Write(ctx context.Context, writes []*mailStoreWrite) ([]uint64, error) {
	if err := self.parts.opens(ctx, self.repoId); err != nil {
		return nil, err
	}
	return self.mailStore.Write(ctx, writes)
}

// The send's parts over that mailbox.
type mailSeatTestSendParts struct {
	*mailSendTestParts
	keys *mailSeatTestKeys
}

func (self *mailSeatTestSendParts) store(repoId Id) mailStore {
	return &mailSeatTestStore{mailStore: self.mailSendTestParts.store(repoId), parts: self, repoId: repoId}
}

// Nil where the repo's key is here, else what a read of it answers.
func (self *mailSeatTestSendParts) opens(ctx context.Context, repoId Id) error {
	if _, err := self.keys.CurrentRepoKey(ctx, repoId); err != nil {
		return fmt.Errorf("%w: no generation of the repo is held: %w", ErrGkmUnavailable, err)
	}
	return nil
}

// The world of a new device that sends as ann, whose internet mail queues in the mailbox that it can't open yet.
func newMailSeatTestSendWorld(t *testing.T) *mailSeatTestWorld {
	t.Helper()
	world := newMailSeatTestWorld(t)
	parts := &mailSeatTestSendParts{
		mailSendTestParts: &mailSendTestParts{
			mailClientTestParts: &mailClientTestParts{world: world.mailClientTestWorld},
			maySend:             map[string]bool{world.device.String() + " " + testMailSendFrom: true},
			repoOutcomes:        map[Id]MailSendOutcome{},
			failing:             map[Id]bool{},
		},
		keys: world.keys,
	}
	func() {
		world.client.stateLock.Lock()
		defer world.client.stateLock.Unlock()
		world.client.partsOverride = parts
	}()
	testMailSendBindOutbox(world.mailClientTestWorld, newTestMailOutboxSigner(world.device), testMailOutboxStanding(AbuseStandingStandard, true))
	return world
}

// A mail to one address outside the network.
func testMailSeatDraft() *MailSendArgs {
	return &MailSendArgs{From: testMailSendFrom, To: []string{"shop@outside.example"}, Subject: "A table for two", Text: "At eight, please."}
}

// Whether result is one mail queued, and the mailbox holds just that one.
func (self *mailSeatTestWorld) queuedOne(result *MailSendResult) bool {
	self.t.Helper()
	return result != nil && len(result.Recipients) == 1 && result.Recipients[0].Outcome == MailSendQueued &&
		len(testMailSendOutbox(self.t, self.mailClientTestWorld)) == 1
}

// A person whose phone was let in a moment ago and who sends a mail at once is ahead of the device that gives the phone the
// keys: the mailbox's, which seals the sent copy and the queue, and mailcfg's, which names the envelope's sender. The send
// waits for both, asks the person once they are here, and goes once. Without the wait it spent the person's yes and
// answered that nobody knows whether the mail went, though none had.
func TestMailSendWaitsForAJustEnrolledDevicesKey(t *testing.T) {
	testMailSendWaitsForTheKeys(t, func(ctx context.Context, client *MailClient) (*MailSendResult, error) {
		return client.Send(ctx, testMailSeatDraft())
	})
}

// The same for the message that a mail program hands in.
func TestMailSubmitWaitsForAJustEnrolledDevicesKey(t *testing.T) {
	message := []byte("From: " + testMailSendFrom + "\r\nTo: shop@outside.example\r\nSubject: A table for two\r\n" +
		"Message-ID: <synthetic@mail.example>\r\n\r\nAt eight, please.\r\n")
	testMailSendWaitsForTheKeys(t, func(ctx context.Context, client *MailClient) (*MailSendResult, error) {
		return client.SubmitMessage(ctx, &MailSubmitArgs{Message: message, Recipients: []string{"shop@outside.example"}})
	})
}

func testMailSendWaitsForTheKeys(t *testing.T, send func(ctx context.Context, client *MailClient) (*MailSendResult, error)) {
	t.Helper()
	world := newMailSeatTestSendWorld(t)
	asked, ran := world.gate.counts()
	var result *MailSendResult
	done := world.start(func(ctx context.Context, client *MailClient) error {
		var err error
		result, err = send(ctx, client)
		return err
	})
	world.keys.take(world.mailboxId)
	select {
	case err := <-done:
		t.Fatalf("the send did not wait for mailcfg's key: %v", err)
	default:
	}
	if actions, _ := world.gate.counts(); actions != asked {
		t.Fatal("the person was asked for a mail that this device can't write yet")
	}
	world.seat()
	if err := world.end(done); err != nil {
		t.Fatalf("the send once the keys came: %v", err)
	}
	if actions, runs := world.gate.counts(); actions != asked+1 || runs != ran+1 {
		t.Errorf("the person was asked %d times and the mail went %d times", actions-asked, runs-ran)
	}
	if !world.queuedOne(result) {
		t.Errorf("the send answered %+v", result)
	}
}

// Past its bound a send says that mail is being set up here, and not that the mail may have gone. Nobody was asked for a
// yes, and the same mail goes once the key is here.
func TestMailSendPastItsBoundSaysMailIsBeingSetUp(t *testing.T) {
	world := newMailSeatTestSendWorld(t)
	asked, _ := world.gate.counts()
	done := world.start(func(ctx context.Context, client *MailClient) error {
		_, err := client.Send(ctx, testMailSeatDraft())
		return err
	})
	world.clock.Advance(world.client.settings.SeatTimeout)
	err := world.end(done)
	if !errors.Is(err, ErrMailUnbound) || !EvsKeyWaits(err) || errors.Is(err, ErrMailSendUncertain) ||
		!strings.HasPrefix(err.Error(), "mail is still being set up on this device") {
		t.Fatalf("a send with no key answered %v", err)
	}
	if actions, _ := world.gate.counts(); actions != asked || len(testMailSendOutbox(t, world.mailClientTestWorld)) != 0 {
		t.Fatalf("a send with no key asked the person %d times", actions-asked)
	}
	world.keys.take(world.mailboxId)
	world.seat()
	if result, err := world.client.Send(t.Context(), testMailSeatDraft()); err != nil || !world.queuedOne(result) {
		t.Fatalf("the same mail once the keys are here: %+v, %v", result, err)
	}
}

// A send waits for no key where it would keep nothing in the mailbox, as in a grace that holds it read-only, nor for one
// that a store which is away can't give, of which the gate tells.
func TestMailSendWaitsForNoKeyThatChangesNothing(t *testing.T) {
	waited := func(world *mailSeatTestWorld) bool {
		select {
		case <-world.clock.armed:
			return true
		default:
			return false
		}
	}
	world := newMailSeatTestSendWorld(t)
	binding, _, err := world.client.bound()
	if err != nil {
		t.Fatal(err)
	}
	grace := *binding
	grace.Grace = func() *MailGrace { return &MailGrace{Kind: StorageGraceKindChosen, Hosted: true} }
	world.client.Bind(&grace)
	result, err := world.client.Send(t.Context(), testMailSeatDraft())
	if err != nil || len(result.Recipients) != 1 || result.Recipients[0].Outcome != MailSendInternetWaits || waited(world) {
		t.Errorf("a send in a grace: %+v, %v", result, err)
	}

	world = newMailSeatTestSendWorld(t)
	func() {
		world.repos.stateLock.Lock()
		defer world.repos.stateLock.Unlock()
		world.repos.failKey = fmt.Errorf("%w: %w", ErrGkmUnavailable, &EvsHolderOfflineError{Holder: "nas", Err: ErrStorageHolderOffline})
	}()
	if result, err := world.client.Send(t.Context(), testMailSeatDraft()); waited(world) {
		t.Errorf("a send waited for a key from a store that is away: %+v, %v", result, err)
	}
}
