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
