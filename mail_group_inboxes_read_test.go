//go:build !sidecar_http && !js && !ios_extension

// Sidecar.MailGroupInboxes while the mail component binds the client again, or the log moves, under it: read again at
// the newest state, and refused as ever where that state can't say.
package sidecar

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The context key of what a test does at each of its own reads of mailcfg, a func() error.
type groupInboxesTestRead struct{}

// The client world's parts, whose mailcfg store calls the hook of the context it is read under. A Sync of the reader's
// own follower runs under another context, so none counts or moves anything.
type groupInboxesTestParts struct {
	*mailClientTestParts
}

func (self *groupInboxesTestParts) config(repoId Id, args *MailConfigArgs) (*MailConfig, error) {
	args.Authority = self.world.configAuthority
	store := &mailConfigTestStore{repo: self.world.configRepo, sidecarId: self.world.device}
	config := newMailConfig(&groupInboxesTestStore{mailConfigTestStore: store}, args)
	self.world.t.Cleanup(config.Close)
	return config, nil
}

type groupInboxesTestStore struct {
	*mailConfigTestStore
}

func (self *groupInboxesTestStore) Refresh(ctx context.Context) error {
	if onRead, ok := ctx.Value(groupInboxesTestRead{}).(func() error); ok {
		if err := onRead(); err != nil {
			return err
		}
	}
	return self.mailConfigTestStore.Refresh(ctx)
}

// A device with mail on, whose network has one group and one ordinary file repo.
type groupInboxesTestWorld struct {
	*mailClientTestWorld
	sidecar *Sidecar
	mail    *MailClient
	engine  *AclEngine
	clock   *testConfigClock
	groupId Id
	fileId  Id
	// the test's own reads of mailcfg so far
	readCount int
}

func newGroupInboxesTestWorld(t *testing.T) *groupInboxesTestWorld {
	t.Helper()
	world := &groupInboxesTestWorld{mailClientTestWorld: newMailClientTestWorld(t), sidecar: &Sidecar{}, clock: newTestConfigClock()}
	world.enable()
	world.groupId = world.create(protocol.RepoInbox_REPO_INBOX_GROUP)
	world.fileId = world.create(protocol.RepoInbox_REPO_INBOX_NONE)
	world.configAuthority.own(world.groupId, world.device)
	config, err := world.client.mailConfig()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := config.CreateAddress(t.Context(), &MailCreateAddressArgs{LocalPart: "team", Kind: protocol.MailAddressKind_MAIL_ADDRESS_GROUP, MailboxRepoId: world.groupId}); err != nil {
		t.Fatal(err)
	}
	world.mail, err = NewMailClient(&MailClientArgs{
		NetworkId: testNetworkId,
		SidecarId: world.device,
		Store:     world.store,
		Clock:     world.clock,
		Log:       world.log,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(world.mail.Close)
	world.mail.partsOverride = &groupInboxesTestParts{mailClientTestParts: &mailClientTestParts{world: world.mailClientTestWorld}}
	world.sidecar.mail.Store(world.mail)
	world.follow()
	world.pass()
	return world
}

// The log takes a general repo with inbox, which no engine holds before install.
func (self *groupInboxesTestWorld) create(inbox protocol.RepoInbox) Id {
	self.t.Helper()
	repoId := NewId()
	if err := self.repos.file(self.device, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL, Inbox: inbox,
	}); err != nil {
		self.t.Fatal(err)
	}
	return repoId
}

// A config follower that stands on an engine of its own at the log's newest state.
func (self *groupInboxesTestWorld) follow() {
	self.t.Helper()
	self.engine = NewAclEngine(self.device, nil, nil, nil)
	self.install()
	self.sidecar.configFollower.Store(&SidecarConfigFollower{state: NewMonitorValue(SidecarConfigFollowerStanding), aclEngine: self.engine})
}

// The standing engine takes the log's newest state, as at a newer configuration.
func (self *groupInboxesTestWorld) install() {
	self.t.Helper()
	if err := self.engine.Install(self.repos.state(), nil); err != nil {
		self.t.Fatal(err)
	}
}

// What a pass of the mail component does first, whether or not anything changed.
func (self *groupInboxesTestWorld) pass() {
	self.mail.Bind(&MailBinding{Engine: self.engine, Network: testMailIngestNetwork, Gate: self.gate, Api: self.api})
}

// The group's record no longer opens.
func (self *groupInboxesTestWorld) unopen() {
	self.t.Helper()
	path := testMailConfigAddressPath(self.t, "team@acme.root.example")
	self.configRepo.stateLock.Lock()
	defer self.configRepo.stateLock.Unlock()
	self.configRepo.unopened = map[string]bool{path: true}
}

// A context under which each read of mailcfg counts and then calls onRead with its number, from 1.
func (self *groupInboxesTestWorld) reading(ctx context.Context, onRead func(read int) error) context.Context {
	self.readCount = 0
	return context.WithValue(ctx, groupInboxesTestRead{}, func() error {
		self.readCount += 1
		return onRead(self.readCount)
	})
}

// Whether the guard takes repoId for an ordinary file repo, whose rcpt directory an agent may read.
func (self *groupInboxesTestWorld) ordinary(ctx context.Context, repoId Id) bool {
	target := harnessEvsTarget(ctx, &harnessSidecarNetwork{sidecar: self.sidecar}, repoId, harnessRepoRead, harnessGuardRecipientFamily+"/someone")
	return target.OrdinaryFileRepo
}

// A pass binds the client again over the same repos and state while mailcfg is read, as every CheckInterval brings one.
// Nothing of the groups is unknown, so they are answered; so too where the pass brought other repos or another engine
// and closed the reader in use.
func TestMailGroupInboxesReadsAgainAfterAPass(t *testing.T) {
	for name, move := range map[string]func(world *groupInboxesTestWorld) error{
		"the same repos and state": func(world *groupInboxesTestWorld) error {
			world.pass()
			return nil
		},
		"the reader ends": func(world *groupInboxesTestWorld) error {
			world.pass()
			return errors.New("the reader was closed")
		},
		"another engine": func(world *groupInboxesTestWorld) error {
			world.follow()
			world.pass()
			return nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			world := newGroupInboxesTestWorld(t)
			ctx := world.reading(t.Context(), func(read int) error {
				if read == 1 {
					return move(world)
				}
				return nil
			})
			groups, err := world.sidecar.MailGroupInboxes(ctx)
			if err != nil || world.readCount != 2 || len(groups) != 1 || !groups[world.groupId] {
				t.Fatalf("the groups after %d reads: %v, %v", world.readCount, groups, err)
			}
		})
	}
}

// A group made while mailcfg is read is in the answer, which is the newest state's, and the guard never takes it for an
// ordinary file repo on the word of the state before it.
func TestMailGroupInboxesHoldsAGroupMadeWhileItReads(t *testing.T) {
	world := newGroupInboxesTestWorld(t)
	laterId := Id{}
	reading := func() context.Context {
		return world.reading(t.Context(), func(read int) error {
			if read == 1 {
				laterId = world.create(protocol.RepoInbox_REPO_INBOX_GROUP)
				world.install()
			}
			return nil
		})
	}
	groups, err := world.sidecar.MailGroupInboxes(reading())
	if err != nil || world.readCount != 2 || len(groups) != 2 || !groups[world.groupId] || !groups[laterId] {
		t.Fatalf("the groups after %d reads: %v, %v", world.readCount, groups, err)
	}
	if !world.ordinary(reading(), world.fileId) || world.readCount != 2 {
		t.Fatalf("an ordinary file repo is refused for a group made meanwhile, after %d reads", world.readCount)
	}
	if world.ordinary(t.Context(), laterId) || world.ordinary(t.Context(), world.groupId) {
		t.Fatal("a group's inbox passes for an ordinary file repo")
	}
}

// A state that moves under every read answers nothing once EnableBindTimeout is over, and one look is all where the
// setting is not positive. The guard refuses an ordinary file repo for as long.
func TestMailGroupInboxesEndsWhereTheStateNeverStands(t *testing.T) {
	world := newGroupInboxesTestWorld(t)
	moving := func() context.Context {
		return world.reading(t.Context(), func(int) error {
			world.pass()
			world.clock.Advance(5 * time.Second)
			return nil
		})
	}
	for timeout, reads := range map[time.Duration]int{20 * time.Second: 4, 0: 1} {
		world.mail.settings.EnableBindTimeout = timeout
		if groups, err := world.sidecar.MailGroupInboxes(moving()); !errors.Is(err, ErrMailConfigNotSynced) || groups != nil || world.readCount != reads {
			t.Fatalf("within %v, after %d reads: %v, %v", timeout, world.readCount, groups, err)
		}
		if world.ordinary(moving(), world.fileId) || world.readCount != reads {
			t.Fatalf("within %v, after %d reads: a repo no state could judge passes for an ordinary one", timeout, world.readCount)
		}
	}
}

// What the standing state can't say is refused by the first read under it, however long a wait is allowed, and an ended
// context ends the reading.
func TestMailGroupInboxesRefusesTheUnknownAtOnce(t *testing.T) {
	away := errors.New("the repo is away")
	for name, test := range map[string]struct {
		set    func(world *groupInboxesTestWorld)
		onRead func(world *groupInboxesTestWorld, read int) error
		reads  int
		want   error
	}{
		"a record that does not open": {
			set:   (*groupInboxesTestWorld).unopen,
			reads: 1, want: ErrMailConfigNotSynced,
		},
		"a record that does not open, and a pass": {
			set: (*groupInboxesTestWorld).unopen,
			onRead: func(world *groupInboxesTestWorld, read int) error {
				if read == 1 {
					world.pass()
				}
				return nil
			},
			reads: 2, want: ErrMailConfigNotSynced,
		},
		"mailcfg can't be read": {
			onRead: func(*groupInboxesTestWorld, int) error { return away },
			reads:  1, want: away,
		},
		"another engine stands than mail is bound to": {
			set:  (*groupInboxesTestWorld).follow,
			want: ErrMailConfigNotSynced,
		},
		"no follower stands": {
			set: func(world *groupInboxesTestWorld) {
				world.sidecar.ConfigFollower().state.Set(SidecarConfigFollowerCatchingUp)
			},
			want: ErrMailConfigNotSynced,
		},
	} {
		t.Run(name, func(t *testing.T) {
			world := newGroupInboxesTestWorld(t)
			if test.set != nil {
				test.set(world)
			}
			ctx := world.reading(t.Context(), func(read int) error {
				if test.onRead == nil {
					return nil
				}
				return test.onRead(world, read)
			})
			if groups, err := world.sidecar.MailGroupInboxes(ctx); !errors.Is(err, test.want) || groups != nil || world.readCount != test.reads {
				t.Fatalf("after %d reads: %v, %v", world.readCount, groups, err)
			}
			if world.ordinary(ctx, world.fileId) {
				t.Fatal("the guard takes a repo for an ordinary one that nothing could judge")
			}
		})
	}

	world := newGroupInboxesTestWorld(t)
	ended, end := context.WithCancel(t.Context())
	ctx := world.reading(ended, func(int) error {
		world.pass()
		end()
		return nil
	})
	if groups, err := world.sidecar.MailGroupInboxes(ctx); !errors.Is(err, context.Canceled) || groups != nil || world.readCount != 1 {
		t.Fatalf("an ended context, after %d reads: %v, %v", world.readCount, groups, err)
	}
}
