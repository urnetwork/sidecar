//go:build !ios_extension && !sidecar_http && !js

// A member's vault as the apps and the daemon make it, on the stock replica over the real evs, gkm and access rules
// (record_vault_member.go). No helper here creates a vault.
package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
)

// One network of one member, whose devices each run the app's replica.
type testMemberVaultWorld struct {
	t         *testing.T
	ctx       context.Context
	net       *sidecartest.Net
	engines   *enginenet.Engines
	networkId sidecar.Id
	memberId  sidecar.Id
	anchor    *sidecar.SidecarEnrollAnchor
	instances map[string]*sidecartest.TestInstance
	// how many times as fast as time await lets the clock go, zero for a second at each look, and the longest that may take by it, zero for
	// no limit
	pace  int
	limit time.Duration
	// how long await waits between two looks where that is longer than its 5 ms, by which the clock then goes slower
	pause time.Duration
	// what the services tell the devices, which await hands on
	hints *testMemberHints
	// what the act that runs beside the clock still waits for
	waitsFor atomic.Value
}

// The network, and its first device's replica standing.
func newTestMemberVaultWorld(t *testing.T) (*testMemberVaultWorld, *sidecar.Sidecar) {
	t.Helper()
	return newTestMemberVaultWorldBy(t, (*sidecar.Sidecar).OpenMemberReplica)
}

// newTestMemberVaultWorld, whose first device opens its replica with open, as the host it stands for does.
func newTestMemberVaultWorldBy(t *testing.T, open func(*sidecar.Sidecar, context.Context) (*sidecar.MemberReplica, error)) (*testMemberVaultWorld, *sidecar.Sidecar) {
	t.Helper()
	world, first := newTestMemberVaultNetwork(t)
	world.openBy(first, open)
	return world, first
}

// The network, and its first device, whose replica isn't open yet.
func newTestMemberVaultNetwork(t *testing.T) (*testMemberVaultWorld, *sidecar.Sidecar) {
	t.Helper()
	return newTestMemberVaultNetworkWithin(t, 5*urTestTimeout)
}

// newTestMemberVaultNetwork for a test that may take timeout.
func newTestMemberVaultNetworkWithin(t *testing.T, timeout time.Duration) (*testMemberVaultWorld, *sidecar.Sidecar) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	t.Cleanup(cancel)
	net := sidecartest.NewNet(ctx, nil)
	t.Cleanup(net.Close)
	world := &testMemberVaultWorld{t: t, ctx: ctx, net: net, engines: enginenet.NewEngines(t, net, nil), networkId: sidecar.NewId(), memberId: sidecar.NewId(),
		instances: map[string]*sidecartest.TestInstance{}}
	world.engines.Api().SetPersonalOwner(world.networkId, world.memberId)
	// what api says of a Pro network with its storage with us: the store is the engines' and no device's own, and it has room.
	// With no storage named, a device that has looked at the limits holds every chat's text back
	hosted := true
	net.Fakes().Quota.SetLimits(connect.Id(world.networkId), &sidecar.QuotaLimits{Tier: "pro", Limits: map[string]int64{"storage": 10_000_000_000}, StorageHosted: &hosted})
	instance, first := world.device("first", nil)
	keys, err := urDaemonGkmClient(first)
	if err != nil {
		t.Fatal(err)
	}
	provisioned, err := world.engines.Bootstrap(ctx, &enginenet.BootstrapArgs{Sidecar: first, Gkm: keys, OwnerMemberId: world.memberId}, nil)
	if err != nil {
		t.Fatal(err)
	}
	world.anchor = &sidecar.SidecarEnrollAnchor{GenesisSha256: provisioned.Bootstrap.GenesisChain[:]}
	// the app starts on the network the bootstrap left, with none of the bootstrap's clients
	if err := instance.Restart(); err != nil {
		t.Fatal(err)
	}
	return world, instance.Sidecar(world.networkId)
}

// A device with a store of its own, enrolled in the network and not admitted yet.
func (self *testMemberVaultWorld) device(name string, anchor *sidecar.SidecarEnrollAnchor) (*sidecartest.TestInstance, *sidecar.Sidecar) {
	self.t.Helper()
	instance, err := self.net.StartInstance(name, &sidecartest.TestInstanceArgs{})
	if err != nil {
		self.t.Fatal(err)
	}
	self.t.Cleanup(instance.Close)
	self.instances[name] = instance
	running, err := instance.AddSidecarIn(self.networkId, anchor)
	if err != nil {
		self.t.Fatal(err)
	}
	return instance, running
}

// Opens the app's replica and waits until its config stands.
func (self *testMemberVaultWorld) open(running *sidecar.Sidecar) {
	self.t.Helper()
	self.openBy(running, (*sidecar.Sidecar).OpenMemberReplica)
}

// open, with the host's own way to open its replica.
func (self *testMemberVaultWorld) openBy(running *sidecar.Sidecar, open func(*sidecar.Sidecar, context.Context) (*sidecar.MemberReplica, error)) {
	self.t.Helper()
	if _, err := open(running, self.ctx); err != nil {
		self.t.Fatal(err)
	}
	self.await("the replica stands", func() (bool, string) {
		return running.MemberReplica().Config() != nil, fmt.Sprintf("%+v", running.ConfigFollower().Status())
	})
}

// A further device of the member, which by admits and whose replica then stands.
func (self *testMemberVaultWorld) join(name string, by *sidecar.Sidecar, capabilities uint32) *sidecar.Sidecar {
	self.t.Helper()
	running := self.admit(name, by, capabilities)
	self.open(running)
	return running
}

// A further device of the member, which by admits and whose replica isn't open yet, so that nothing reached it.
func (self *testMemberVaultWorld) admit(name string, by *sidecar.Sidecar, capabilities uint32) *sidecar.Sidecar {
	self.t.Helper()
	_, running := self.device(name, self.anchor)
	identity := running.Identity()
	if _, err := self.engines.PostStatement(self.ctx, by, bridge.SignedType_SIGNED_SIDECAR_ADMIT, func(header *bridge.StatementHeader) proto.Message {
		return &protocol.SidecarAdmit{
			Header: header, NetworkId: self.networkId.Bytes(), SidecarId: identity.SidecarId.Bytes(), MemberId: self.memberId.Bytes(),
			IdentityPublicKey: identity.IdentityPublicKey, IdentityAlg: "mldsa65-ed25519", Capabilities: capabilities,
		}
	}); err != nil {
		self.t.Fatal(err)
	}
	return running
}

// Moves the network's clock and the services' view of its log on until done, which says what it still sees when not.
func (self *testMemberVaultWorld) await(what string, done func() (bool, string)) {
	self.t.Helper()
	began := self.net.Clock().Now()
	seen, looked := "", time.Now()
	for {
		ok, sees := done()
		if ok {
			return
		}
		if self.ctx.Err() == nil {
			// what a look finds after the end says nothing of the wait
			seen, looked = sees, time.Now()
		}
		if took := self.net.Clock().Now().Sub(began); 0 < self.limit && self.limit < took {
			self.t.Fatalf("%s takes longer than %s; %s", what, self.limit, seen)
		}
		if err := self.engines.Sync(self.ctx, self.networkId); err != nil {
			self.t.Fatalf("%s: %v; %s, %s ago", what, err, seen, time.Since(looked))
		}
		self.carryHints()
		step := 5 * time.Millisecond
		if self.pace == 0 {
			self.net.Clock().Advance(time.Second)
		} else {
			self.net.Clock().Advance(time.Duration(self.pace) * step)
		}
		select {
		case <-self.ctx.Done():
			self.t.Fatalf("%s: %v; %s, %s ago", what, self.ctx.Err(), seen, time.Since(looked))
		case <-time.After(max(step, self.pause)):
		}
	}
}

// Runs act, which may wait on the network's clock, while that clock goes on.
func (self *testMemberVaultWorld) during(what string, act func() error) {
	self.t.Helper()
	self.waitsFor.Store("under way")
	done := make(chan error, 1)
	go func() { done <- act() }()
	self.await(what, func() (bool, string) {
		select {
		case err := <-done:
			if err != nil {
				self.t.Fatalf("%s: %v", what, err)
			}
			return true, ""
		default:
			return false, self.waitsFor.Load().(string)
		}
	})
}

// Closes running as its daemon does, time going on: what it still tries to send then has a limit on the network's clock.
func (self *testMemberVaultWorld) close(running *sidecar.Sidecar) {
	self.t.Helper()
	stopTime := passTestTime(self.ctx, self.net)
	err := running.CloseAndWait(self.ctx)
	stopTime()
	if err != nil {
		self.t.Fatal(err)
	}
}

// Sets the member's recovery code on running, which holds the vault's key; its words once gkm keeps the copies for it.
// A device that has no key of the network's config yet waits for it, and the copies follow the code by themselves.
func (self *testMemberVaultWorld) setCode(running *sidecar.Sidecar) string {
	self.t.Helper()
	apiArgs, err := running.GkmApiArgs()
	if err != nil {
		self.t.Fatal(err)
	}
	api, err := sidecar.NewGkmApi(apiArgs)
	if err != nil {
		self.t.Fatal(err)
	}
	// what the device's own client presents: a read of the network's config, which each of its devices has
	configRepoId, err := sidecar.IdFromBytes(running.ConfigFollower().VerifiedState().Genesis().GetConfigRepoId())
	if err != nil {
		self.t.Fatal(err)
	}
	api.SetRepoScopes([]sidecar.GkmRepoScope{{RepoId: configRepoId, Role: sidecar.GkmScopeRoleRead}})
	var rotation *sidecar.RecoveryRotation
	self.during("the recovery code", func() error {
		return self.again(func() (bool, error) {
			var err error
			rotation, err = running.RotateRecovery(self.ctx, false, sidecar.SidecarActConfirmed, nil)
			return errors.Is(err, sidecar.ErrRecoveryBindingNotReady), err
		})
	})
	self.during("the code's copies", func() error {
		return self.again(func() (bool, error) {
			return true, api.CheckRecoveryCoverage(self.ctx, self.memberId, rotation.KeySha256)
		})
	})
	return strings.Join(rotation.Words, " ")
}

// Runs act until it answers no error, or one that waits for nothing: act says whether. For during, since what act asks
// may wait on the network's clock itself.
func (self *testMemberVaultWorld) again(act func() (waits bool, err error)) error {
	for {
		waits, err := act()
		if err == nil || !waits {
			return err
		}
		self.waitsFor.Store(err.Error())
		select {
		case <-self.ctx.Done():
			return fmt.Errorf("%w; %w", self.ctx.Err(), err)
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// Opens the vault on running with the code of words, which each act erases.
func (self *testMemberVaultWorld) openWithCode(running *sidecar.Sidecar, words string) error {
	code, err := sidecar.ParseRecoveryCode(words)
	if err != nil {
		return err
	}
	return running.OpenVaultWithCode(self.ctx, code, sidecar.SidecarActConfirmed)
}

// The member's live vaults and the admins that stand in them, as running's config says.
func (self *testMemberVaultWorld) vaults(running *sidecar.Sidecar) map[sidecar.Id][]sidecar.Id {
	self.t.Helper()
	vaults := map[sidecar.Id][]sidecar.Id{}
	// a device of ur daemon opens no replica
	follower := running.ConfigFollower()
	if follower == nil {
		return vaults
	}
	state := follower.VerifiedState()
	if state == nil {
		return vaults
	}
	acl, err := state.Acl()
	if err != nil {
		self.t.Fatal(err)
	}
	for _, repoId := range acl.RepoIds() {
		repo := acl.Repo(repoId)
		if repo.GetKind() != protocol.RepoKind_REPO_KIND_VAULT || sidecar.Id(repo.GetOwnerMemberId()) != self.memberId ||
			repo.GetDeletion().GetDeletedAt() != 0 && repo.GetDeletion().GetRestoredAt() == 0 {
			continue
		}
		adminIds := []sidecar.Id{}
		for _, admin := range repo.GetAdmins() {
			if sidecar.AclRepoAdminStands(admin) {
				adminIds = append(adminIds, sidecar.Id(admin.GetSidecarId()))
			}
		}
		vaults[repoId] = adminIds
	}
	return vaults
}

// Waits until the member has one vault and devices administer it, as each of them sees it; the vault.
func (self *testMemberVaultWorld) awaitVault(devices ...*sidecar.Sidecar) sidecar.Id {
	self.t.Helper()
	var vaultId sidecar.Id
	self.await("one vault its member's devices administer", func() (bool, string) {
		for _, running := range devices {
			if self.instances == nil {
				// no hint tells another world's devices that the log grew, so each looks here
				if err := running.ConfigFollower().Client().CatchUp(self.ctx); err != nil {
					return false, err.Error()
				}
			}
			vaults := self.vaults(running)
			if len(vaults) != 1 {
				return false, fmt.Sprintf("%v", vaults)
			}
			for repoId, adminIds := range vaults {
				vaultId = repoId
				for _, admin := range devices {
					if !slices.Contains(adminIds, admin.Identity().SidecarId) {
						return false, fmt.Sprintf("%v", vaults)
					}
				}
			}
		}
		return true, ""
	})
	return vaultId
}

// The first network's owner and their devices, whose clock goes pace times as fast as time does while something is awaited, which may take
// limit by that clock.
func (self *testUrFollowWorld) member(engines *enginenet.Engines, pace int, limit time.Duration) *testMemberVaultWorld {
	network := self.networks[0]
	return &testMemberVaultWorld{t: self.t, ctx: self.ctx, net: self.net, engines: engines, networkId: network.NetworkId(), memberId: network.Owner().MemberId,
		pace: pace, limit: limit}
}

// The vault that the first network's owner has once devices of theirs stand, which make it and become its admins by themselves. A test that
// made one of its own would have a second, whose writer files to the other. It takes writes.
func (self *testUrFollowWorld) awaitVault(engines *enginenet.Engines, devices ...*sidecar.Sidecar) sidecar.Id {
	self.t.Helper()
	// a device without the key looks again after 5 minutes at most
	member := self.member(engines, 5, 15*time.Minute)
	var vaultId sidecar.Id
	var maker *sidecar.Sidecar
	member.await("one vault, which one of the devices made", func() (bool, string) {
		vaults := member.vaults(devices[0])
		for repoId, adminIds := range vaults {
			vaultId = repoId
			for _, running := range devices {
				if slices.Contains(adminIds, running.Identity().SidecarId) {
					maker = running
				}
			}
		}
		return len(vaults) == 1 && maker != nil, fmt.Sprintf("%v", vaults)
	})
	evs, err := urDaemonEvsClient(maker)
	if err != nil {
		self.t.Fatal(err)
	}
	// its maker is its admin from the first statement on, before it has a key and takes a write
	member.await("the vault takes writes", func() (bool, string) {
		active, err := evs.Repo(vaultId).Activated(self.ctx)
		return active, fmt.Sprint(err)
	})
	// the maker hears that from evs too, a look later, and what it writes before then waits in its spool
	record, err := maker.Record()
	if err != nil {
		self.t.Fatal(err)
	}
	member.await("the vault takes the maker's own captures", func() (bool, string) {
		err := record.VaultReady()
		return err == nil, fmt.Sprint(err)
	})
	// no hint reaches the devices of this world, by which the maker would hear that another waits for the key
	for _, running := range devices {
		if running != maker {
			member.during("the vault's key for the other device", func() error { return self.handKey(maker, running, vaultId) })
		}
	}
	if again := member.awaitVault(devices...); again != vaultId {
		self.t.Fatalf("the member's vault was %s and is %s", vaultId, again)
	}
	return vaultId
}

// The vault that the daemon's one device of a network makes for its owner by itself once it stands, finished, with evs
// and gkm at the end of the network's log. A test whose clock stands still waits for it here: filed later, it moves the
// log under whatever the test does, and nothing tells the services.
func awaitTestUrOwnVault(t *testing.T, ctx context.Context, net *sidecartest.Net, engines *enginenet.Engines, running *sidecar.Sidecar) sidecar.Id {
	t.Helper()
	ownerId, err := sidecar.IdFromBytes(running.ConfigFollower().VerifiedState().Genesis().GetOwnerMemberId())
	if err != nil {
		t.Fatal(err)
	}
	owner := &testMemberVaultWorld{t: t, ctx: ctx, net: net, engines: engines, networkId: running.Identity().NetworkId, memberId: ownerId, pace: 5,
		limit: 15 * time.Minute}
	vaultId := owner.awaitVault(running)
	evs, err := urDaemonEvsClient(running)
	if err != nil {
		t.Fatal(err)
	}
	// its maker is its admin from the first statement on, before evs takes a write of it
	owner.during("the vault takes writes", func() error {
		return owner.again(func() (bool, error) {
			active, err := evs.Repo(vaultId).Activated(ctx)
			if err == nil && !active {
				err = errors.New("it is not finished")
			}
			return true, err
		})
	})
	if err := engines.Sync(ctx, owner.networkId); err != nil {
		t.Fatal(err)
	}
	return vaultId
}

// Has holder give other the vault's key, as gkm's hint of other's ask has it do.
func (self *testUrFollowWorld) handKey(holder *sidecar.Sidecar, other *sidecar.Sidecar, vaultId sidecar.Id) error {
	for _, running := range []*sidecar.Sidecar{holder, other} {
		for _, known := range []*sidecar.Sidecar{holder, other} {
			if _, err := running.ConfigFollower().Client().WaitFor(self.ctx, known.ConfigFollower().Client().Pin().GetVersion()); err != nil {
				return err
			}
		}
	}
	clients := testUrClientsOf(other)
	keys, err := clients.groupClient()
	if err != nil {
		return err
	}
	if key, err := keys.CurrentRepoKey(self.ctx, vaultId); err == nil && key != nil {
		return nil
	}
	clients.stateLock.Lock()
	upkeep := clients.upkeep
	clients.stateLock.Unlock()
	if upkeep == nil {
		return errors.New("the other device has no key upkeep")
	}
	// a key goes to a device that published its own
	passes, _ := upkeep.Passes()
	upkeep.Refresh()
	for {
		count, changed := upkeep.Passes()
		if passes < count {
			break
		}
		select {
		case <-changed:
		case <-self.ctx.Done():
			return self.ctx.Err()
		}
	}
	holderKeys, err := testUrClientsOf(holder).groupClient()
	if err != nil {
		return err
	}
	if err := holderKeys.SyncRepo(self.ctx, vaultId); err != nil {
		return err
	}
	if err := holderKeys.DeliverLate(self.ctx, vaultId, "s:"+sidecar.EvsKeyId(other.Identity().SidecarId)); err != nil {
		return err
	}
	_, err = keys.CurrentRepoKey(self.ctx, vaultId)
	return err
}

// How many refs the vault has, through clients of the store opened for this alone; none while its maker is still placing it.
func (self *testMemberVaultWorld) vaultRefCount(running *sidecar.Sidecar, vaultId sidecar.Id) int {
	self.t.Helper()
	return len(self.vaultRefs(running, vaultId))
}

// How often running wrote to the vault, as the store says. A device keeps all of its chats in the one stream it has
// there, so a second chat brings no other ref.
func (self *testMemberVaultWorld) vaultWrites(running *sidecar.Sidecar, vaultId sidecar.Id) uint64 {
	self.t.Helper()
	sidecarId, writes := running.Identity().SidecarId, uint64(0)
	for _, ref := range self.vaultRefs(running, vaultId) {
		if bytes.Equal(ref.GetOwnerSidecarId(), sidecarId.Bytes()) {
			writes += ref.GetVersion()
		}
	}
	return writes
}

// The heads of the vault's refs, as the store lists them to running.
func (self *testMemberVaultWorld) vaultRefs(running *sidecar.Sidecar, vaultId sidecar.Id) []*protocol.EvsHeadSummary {
	self.t.Helper()
	store, err := running.OpenStorageMigrationStore(self.ctx, sidecar.StorageStoreRef{Mode: sidecar.StorageModeHosted, GenesisSha256: self.anchor.GenesisSha256})
	if err != nil {
		self.t.Fatal(err)
	}
	defer store.Close()
	if state, err := store.Refresh(self.ctx); err != nil || state.Repo(vaultId) == nil {
		self.t.Fatalf("the store's own state doesn't hold the vault: %v", err)
	}
	// the exchange gives a token for the vault once its gate read the vault's statement too
	if err := self.engines.Sync(self.ctx, self.networkId); err != nil {
		self.t.Fatal(err)
	}
	listing, err := store.Evs.Repo(vaultId).ListRefs(self.ctx, nil)
	if sidecar.IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND) {
		// its maker files it in the network's log before it places it, so for a moment the log names a vault its store doesn't have
		return nil
	}
	if err != nil || !listing.All {
		self.t.Fatalf("the vault's refs: %+v %v", listing, err)
	}
	return listing.Refs
}

// Writes text into running's session journal, a chat's message.
func (self *testMemberVaultWorld) say(running *sidecar.Sidecar, run *sidecar.SessionRun, key string, parentKey string, text string) {
	self.t.Helper()
	journal, err := running.SessionJournal()
	if err != nil {
		self.t.Fatal(err)
	}
	parent := "null"
	if parentKey != "" {
		parent = `"` + parentKey + `"`
	}
	item := `{"type":"message","id":"` + key + `","parentId":` + parent + `,"timestamp":"2026-11-06T00:00:00.000Z",` +
		`"message":{"role":"user","content":[{"type":"text","text":"` + text + `"}],"timestamp":1762387200000}}`
	node := &sidecar.SessionNode{Key: key, ParentKey: parentKey, Type: sidecar.SessionNodeMessage, Item: []byte(item)}
	if _, err := journal.Journal(self.ctx, run, node); err != nil {
		self.t.Fatal(err)
	}
	if err := journal.TurnEnd(self.ctx, run.RunId); err != nil {
		self.t.Fatal(err)
	}
}

// Waits until running shows a run whose messages hold texts, in order.
func (self *testMemberVaultWorld) awaitChat(running *sidecar.Sidecar, runId sidecar.Id, texts ...string) {
	self.t.Helper()
	self.during("the chat on the other device", func() error {
		return self.again(func() (bool, error) { return true, self.lookForChat(running, runId, texts) })
	})
}

// awaitChat's one look, which reads the vault first.
func (self *testMemberVaultWorld) lookForChat(running *sidecar.Sidecar, runId sidecar.Id, texts []string) error {
	record, err := running.Record()
	if err != nil {
		return err
	}
	vaultId, err := record.SessionReader().VaultId()
	if err != nil {
		return err
	}
	if err := record.Reader().Sync(self.ctx, vaultId); err != nil {
		return err
	}
	page, err := running.SessionPage(self.ctx, &sidecar.SessionPageArgs{RunId: runId})
	if err != nil {
		return err
	}
	if len(page.Nodes) != len(texts) {
		return fmt.Errorf("%d nodes", len(page.Nodes))
	}
	for i, node := range page.Nodes {
		if node.Invalid != "" || !strings.Contains(string(node.Item), texts[i]) {
			holds := []string{}
			for name, instance := range self.instances {
				if other := instance.Sidecar(self.networkId); other != nil {
					holds = append(holds, name+" "+testVaultTextHold(other, vaultId))
				}
			}
			return fmt.Errorf("node %d, %s: %s %q; %s", i, node.State, node.Item, node.Invalid, strings.Join(holds, "; "))
		}
	}
	return nil
}

// A new member's first device makes the vault with nothing waiting, and a chat written there arrives on the member's
// second device, which answers back; then the second device erases from the vault it did not make.
func TestMemberChatArrivesOnTheOtherDevice(t *testing.T) {
	world, first := newTestMemberVaultWorld(t)
	vaultId := world.awaitVault(first)
	// made with nothing written to it; the network's log names it a moment before its store has it
	world.await("the new vault at its store", func() (bool, string) {
		listing, err := first.MemberReplica().Evs().Repo(vaultId).ListRefs(world.ctx, nil)
		if err != nil {
			return false, err.Error()
		}
		if !listing.All || len(listing.Refs) != 0 {
			t.Fatalf("the new vault's refs: %+v", listing)
		}
		return true, ""
	})
	// as a join's own clients of the store it leaves see it (storage_migrate_designate.go)
	if world.vaultRefCount(first, vaultId) != 0 {
		t.Fatal("the new vault holds something")
	}
	run := &sidecar.SessionRun{RunId: sidecar.NewId()}
	world.say(first, run, "0000000a", "", "the delivery comes on Tuesday")
	world.await("the chat in the vault", func() (bool, string) { return 0 < world.vaultRefCount(first, vaultId), "no ref" })

	second := world.join("second", first, 0)
	if again := world.awaitVault(first, second); again != vaultId {
		t.Fatalf("the member's vault was %s and is %s", vaultId, again)
	}
	world.awaitChat(second, run.RunId, "the delivery comes on Tuesday")

	// the other way, a chat of the second device's own
	reply := &sidecar.SessionRun{RunId: sidecar.NewId()}
	world.say(second, reply, "0000000b", "", "I will be home on Tuesday")
	world.awaitChat(first, reply.RunId, "I will be home on Tuesday")

	record, err := second.Record()
	if err != nil {
		t.Fatal(err)
	}
	entryIds := []sidecar.Id{}
	for _, entry := range record.Reader().Entries(vaultId) {
		if entry.Header.Kind() == sidecar.RecordKindSessionEntry && sidecar.Id(entry.Header.Header.GetWriterSidecarId()) == first.Identity().SidecarId {
			entryIds = append(entryIds, entry.EntryId)
		}
	}
	if len(entryIds) != 1 {
		t.Fatalf("the second device holds %d entries of the first's chat", len(entryIds))
	}
	if _, err := record.Eraser().Erase(world.ctx, &sidecar.RecordEraseArgs{
		LogId: vaultId, EntryIds: entryIds, Reason: sidecar.RecordErasureReasonPerson, Confirmed: true,
	}); err != nil {
		t.Fatalf("the member's second device can't erase from the vault: %v", err)
	}
}

// ur.io's page alone is a member's first device: its Worker's replica makes the vault, and a device that joins later
// reads the page's chat.
func TestMemberPageAloneMakesTheVault(t *testing.T) {
	world, page := newTestMemberVaultWorldBy(t, (*sidecar.Sidecar).OpenFullPageMemberReplica)
	vaultId := world.awaitVault(page)
	run := &sidecar.SessionRun{RunId: sidecar.NewId()}
	world.say(page, run, "0000000a", "", "started in the browser")
	second := world.join("second", page, 0)
	if again := world.awaitVault(page, second); again != vaultId {
		t.Fatalf("the member's vault was %s and is %s", vaultId, again)
	}
	world.awaitChat(second, run.RunId, "started in the browser")
}

// Owner decision 1180, end to end: the member's one other device lets a phone in and is gone before the phone ever ran,
// so nothing gives the phone the vault's key. Their recovery code opens the vault there, and the chat is read, through
// the clients the app opens and gkm's own service.
func TestMemberVaultOpensByTheRecoveryCodeOnADeviceLetIn(t *testing.T) {
	world, first := newTestMemberVaultWorld(t)
	vaultId := world.awaitVault(first)
	run := &sidecar.SessionRun{RunId: sidecar.NewId()}
	world.say(first, run, "0000000a", "", "the delivery comes on Tuesday")
	world.await("the chat in the vault", func() (bool, string) { return 0 < world.vaultRefCount(first, vaultId), "no ref" })
	words := world.setCode(first)

	phone := world.admit("phone", first, 0)
	world.instances["first"].Close()
	delete(world.instances, "first")
	if _, err := phone.OpenMemberReplica(world.ctx); err != nil {
		t.Fatal(err)
	}
	world.during("the code opens the vault", func() error {
		return world.again(func() (bool, error) { return true, world.openWithCode(phone, words) })
	})
	world.awaitChat(phone, run.RunId, "the delivery comes on Tuesday")
}

// Each of a member's devices finds the vault gone at the same entry and makes one; one vault is left, and an entry
// written meanwhile is in it.
func TestMemberDevicesMakingAVaultAtOnceLeaveOne(t *testing.T) {
	world, first := newTestMemberVaultWorld(t)
	vaultId := world.awaitVault(first)
	second := world.join("second", first, 0)
	if again := world.awaitVault(first, second); again != vaultId {
		t.Fatalf("the member's vault was %s and is %s", vaultId, again)
	}
	world.during("the vault's deletion", func() error { return first.MemberReplica().Evs().Repo(vaultId).Delete(world.ctx, true) })
	run := &sidecar.SessionRun{RunId: sidecar.NewId()}
	world.say(first, run, "0000000a", "", "written with no vault")
	made := world.awaitVault(first, second)
	if made == vaultId {
		t.Fatal("the deleted vault is the member's again")
	}
	world.awaitChat(second, run.RunId, "written with no vault")
	if again := world.awaitVault(first, second); again != made {
		t.Fatalf("the member's vault was %s and is %s", made, again)
	}
}

// The device that made the vault and was then removed as its admin stays out: at the next entries of the network's log,
// and after its restart. The member's other device goes on as its admin.
func TestMemberDeviceRemovedAsTheVaultsAdminStaysOut(t *testing.T) {
	testMemberRemovedAdminStaysOut(t, "first")
}

// The same of a device that added itself as an admin.
func TestMemberDeviceThatAddedItselfRemovedAsTheVaultsAdminStaysOut(t *testing.T) {
	testMemberRemovedAdminStaysOut(t, "second")
}

func testMemberRemovedAdminStaysOut(t *testing.T, removed string) {
	t.Helper()
	world, first := newTestMemberVaultWorld(t)
	vaultId := world.awaitVault(first)
	devices := map[string]*sidecar.Sidecar{"first": first, "second": world.join("second", first, 0)}
	if again := world.awaitVault(first, devices["second"]); again != vaultId {
		t.Fatalf("the member's vault was %s and is %s", vaultId, again)
	}
	other := map[string]string{"first": "second", "second": "first"}[removed]
	removedId := devices[removed].Identity().SidecarId
	if _, err := world.engines.PostStatement(world.ctx, devices[other], bridge.SignedType_SIGNED_REPO_ADMIN, func(header *bridge.StatementHeader) proto.Message {
		return &protocol.RepoAdmin{
			Header: header, RepoId: vaultId.Bytes(), SidecarId: removedId.Bytes(), Change: protocol.RepoAdminChange_REPO_ADMIN_CHANGE_REMOVE,
		}
	}); err != nil {
		t.Fatal(err)
	}
	staysOut := func(when string) {
		world.await("the removal at both devices", func() (bool, string) {
			seen := fmt.Sprintf("%v and %v", world.vaults(devices[removed]), world.vaults(devices[other]))
			return !slices.Contains(world.vaults(devices[removed])[vaultId], removedId) && !slices.Contains(world.vaults(devices[other])[vaultId], removedId), seen
		})
		tip, err := world.engines.Api().Tip(world.ctx, world.networkId)
		if err != nil {
			t.Fatal(err)
		}
		passes := 0
		world.await("the removed admin's looks", func() (bool, string) {
			passes += 1
			return 20 <= passes, ""
		})
		after, err := world.engines.Api().Tip(world.ctx, world.networkId)
		if err != nil {
			t.Fatal(err)
		}
		if after.GetVersion() != tip.GetVersion() {
			t.Fatalf("%s, %s: the network's log went from %d to %d after its removal as the vault's admin", removed, when, tip.GetVersion(), after.GetVersion())
		}
		if adminIds := world.vaults(devices[other])[vaultId]; slices.Contains(adminIds, removedId) || !slices.Contains(adminIds, devices[other].Identity().SidecarId) {
			t.Fatalf("%s, %s: the vault's admins are %v", removed, when, adminIds)
		}
	}
	staysOut("running")
	if err := world.instances[removed].Restart(); err != nil {
		t.Fatal(err)
	}
	devices[removed] = world.instances[removed].Sidecar(world.networkId)
	world.open(devices[removed])
	staysOut("after its restart")
}

// A read_only device files nothing: not the vault, and not itself as its admin.
func TestMemberReadOnlyDeviceMakesNoVault(t *testing.T) {
	world, first := newTestMemberVaultWorld(t)
	reader := world.join("reader", first, uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY))
	vaultId := world.awaitVault(first)
	world.close(first)
	tip, err := world.engines.Api().Tip(world.ctx, world.networkId)
	if err != nil {
		t.Fatal(err)
	}
	passes := 0
	world.await("the read_only device's looks", func() (bool, string) {
		passes += 1
		return 20 <= passes, ""
	})
	if adminIds := world.vaults(reader)[vaultId]; slices.Contains(adminIds, reader.Identity().SidecarId) {
		t.Fatal("a read_only device made itself the vault's admin")
	}
	after, err := world.engines.Api().Tip(world.ctx, world.networkId)
	if err != nil {
		t.Fatal(err)
	}
	if after.GetVersion() != tip.GetVersion() {
		t.Fatalf("the network's log went from %d to %d with only a read_only device running", tip.GetVersion(), after.GetVersion())
	}
}

// What the refusal of a device that only an admin let in tells the person to do, end to end in a Team: a member's laptop
// is gone and the admin let their phone in, so the code opens nothing on it and says why. They sign out there, sign in
// again and enter the 12 words, which lets the phone in as theirs and opens their vault with the chat in it.
func TestMemberWhosePhoneAnAdminLetInSignsInAgainWithTheirCode(t *testing.T) {
	world, admin := newTestMemberVaultWorld(t)
	world.memberId = sidecar.NewId()
	// the devices from here on are the member's
	world.engines.Api().SetTeamOwner(world.networkId, sidecar.NewId(), world.memberId)
	_, laptop := world.device("laptop", world.anchor)
	world.during("the invited member's first device", func() error {
		return testLetFirstDeviceIn(world.ctx, world.net, admin, laptop, world.memberId)
	})
	world.open(laptop)
	vaultId := world.awaitVault(laptop)
	run := &sidecar.SessionRun{RunId: sidecar.NewId()}
	world.say(laptop, run, "0000000a", "", "the delivery comes on Tuesday")
	world.await("the chat in the vault", func() (bool, string) { return 0 < world.vaultRefCount(laptop, vaultId), "no ref" })
	words := world.setCode(laptop)

	phone := world.admit("phone", admin, 0)
	world.instances["laptop"].Close()
	delete(world.instances, "laptop")
	if _, err := phone.OpenMemberReplica(world.ctx); err != nil {
		t.Fatal(err)
	}
	world.during("the refusal that says what to do", func() error {
		return world.again(func() (bool, error) {
			err := world.openWithCode(phone, words)
			switch {
			case err == nil:
				return false, errors.New("the code opened the vault on a device that only an admin let in")
			case sidecar.VaultCodeRefusal(err) == sidecar.VaultCodeNotApproved:
				return false, nil
			}
			return true, err
		})
	})
	world.during("signing out", func() error { return phone.Logout(world.ctx) })

	_, again := world.device("phone signed in again", world.anchor)
	if _, err := again.OpenMemberReplica(world.ctx); err != nil {
		t.Fatal(err)
	}
	world.during("the code lets the phone in", func() error {
		return world.again(func() (bool, error) {
			code, err := sidecar.ParseRecoveryCode(words)
			if err != nil {
				return false, err
			}
			progress, err := again.RecoverWithCode(world.ctx, code, sidecar.SidecarActConfirmed)
			switch {
			case err != nil:
				return true, err
			case progress.Phase == sidecar.SidecarRecoveryPending && !progress.ActivatesAfter.IsZero():
				return false, fmt.Errorf("a member who is no admin waits until %v", progress.ActivatesAfter)
			case progress.Phase != sidecar.SidecarRecoveryAnchored || !again.Admitted():
				return true, fmt.Errorf("%+v", progress)
			}
			return false, nil
		})
	})
	world.awaitChat(again, run.RunId, "the delivery comes on Tuesday")
}

// A device that has no key of the vault yet says that it waits for one when its person asks for their settings, and not
// that nothing is set; once it has the key it shows them.
func TestMemberSettingsWaitForTheVaultsKey(t *testing.T) {
	world, first := newTestMemberVaultWorld(t)
	vaultId := world.awaitVault(first)
	vault := first.MemberReplica().Evs().Repo(vaultId)
	const model = "chutes-qwen3.8-27b-tee-medium"
	world.during("the settings in the vault", func() error {
		return world.again(func() (bool, error) {
			_, err := vault.WritePaths(world.ctx, &sidecar.EvsWritePathsArgs{Writes: []*sidecar.EvsPathWrite{{
				Path: sidecar.MemberHarnessConfigPath, Content: strings.NewReader(`{"version":1,"models":{"default":"` + model + `"}}`),
			}}})
			return true, err
		})
	})
	words := world.setCode(first)

	// the phone gets the key of the network's config from the first device, and the vault's never reaches it
	keys, err := urDaemonGkmClient(first)
	if err != nil {
		t.Fatal(err)
	}
	var key *sidecar.EvsRepoKey
	world.during("the vault's key", func() error {
		var err error
		if key, err = keys.CurrentRepoKey(world.ctx, vaultId); err == nil && key == nil {
			err = errors.New("the first device has none")
		}
		return err
	})
	if _, err := world.net.Faults().Add(&sidecartest.FaultPlan{Op: sidecartest.FaultOpPut, KeyPrefix: "gkm/" + sidecar.EvsKeyId(key.GroupId()) + "/wrap/",
		Result: sidecartest.FailBeforeApply, Repeat: -1}); err != nil {
		t.Fatal(err)
	}
	phone := world.join("phone", first, 0)
	world.instances["first"].Close()
	delete(world.instances, "first")
	world.net.Faults().Clear()
	world.during("the settings without the key", func() error {
		settings, err := phone.InferModelsSettings(world.ctx)
		if sidecar.RecordVaultWaitingReason(err) == "" {
			return fmt.Errorf("read as %+v, %v", settings, err)
		}
		return nil
	})
	world.during("the code opens the vault", func() error {
		return world.again(func() (bool, error) { return true, world.openWithCode(phone, words) })
	})
	world.during("the settings with the key", func() error {
		return world.again(func() (bool, error) {
			settings, err := phone.InferModelsSettings(world.ctx)
			if err == nil && settings.Default != model {
				err = fmt.Errorf("read as %+v", settings)
			}
			return true, err
		})
	})
}
