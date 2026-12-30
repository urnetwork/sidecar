//go:build !ios_extension && !sidecar_http && !js

// A member's vault whose maker was lost before it finished it (record_vault_unfinished.go), on the app's replica over
// the real evs, gkm and access rules.
package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
)

// What stands of a vault when the device making it is lost.
const (
	// its RepoCreate alone
	testVaultFiled = "filed"
	// and its place at evs
	testVaultPlaced = "placed"
	// and its first key, which that device alone holds
	testVaultFormed = "formed"
)

var errTestVaultMakerLost = errors.New("the device that makes the vault is lost here")

// The key client of a device that is lost as it makes a repo's first key: before gkm has it, or once formed after.
type testLostKeyMaker struct {
	sidecar.GkmClient
	formed bool
}

func (self *testLostKeyMaker) CreateGroup(ctx context.Context, args *sidecar.GkmCreateGroupArgs) (*sidecar.EvsRepoKey, error) {
	if self.formed {
		if _, err := self.GkmClient.CreateGroup(ctx, args); err != nil {
			return nil, err
		}
	}
	return nil, errTestVaultMakerLost
}

// A network whose member's first device got as far as stands with the vault, let their others in, and is gone. Those
// aren't open yet. The vault it began comes with them.
func newTestUnfinishedVaultWorld(t *testing.T, stands string, others ...string) (*testMemberVaultWorld, sidecar.Id, []*sidecar.Sidecar) {
	t.Helper()
	world, first := newTestMemberVaultNetwork(t)
	keys := world.follow(first)
	if stands == testVaultFiled {
		if _, err := world.engines.PostStatement(world.ctx, first, bridge.SignedType_SIGNED_REPO_CREATE, func(header *bridge.StatementHeader) proto.Message {
			return &protocol.RepoCreate{Header: header, RepoId: sidecar.NewEvsRepoId().Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT}
		}); err != nil {
			t.Fatal(err)
		}
	} else {
		world.during("the vault's beginning", func() error {
			_, err := world.engines.CreateRepo(world.ctx, &enginenet.CreateRepoArgs{
				Sidecar: first, Gkm: &testLostKeyMaker{GkmClient: keys, formed: stands == testVaultFormed},
				Kind: protocol.RepoKind_REPO_KIND_VAULT, OwnerMemberId: &world.memberId,
			})
			if !errors.Is(err, errTestVaultMakerLost) {
				return fmt.Errorf("the first device wasn't lost as it made the key: %w", err)
			}
			return nil
		})
	}
	begun := world.oneVault(first)
	devices := []*sidecar.Sidecar{}
	for _, name := range others {
		devices = append(devices, world.admitStanding(name, first))
	}
	world.instances["first"].Close()
	delete(world.instances, "first")
	return world, begun, devices
}

// Has running follow the network with nothing that makes a vault by itself, until its config stands; its key client.
func (self *testMemberVaultWorld) follow(running *sidecar.Sidecar) sidecar.GkmClient {
	self.t.Helper()
	keys, err := urDaemonGkmClient(running)
	if err != nil {
		self.t.Fatal(err)
	}
	follower, err := running.FollowConfig(&sidecar.SidecarConfigFollowerArgs{Heads: urDaemonConfigHeads(running), Gkm: keys, Settings: urConfigFollowerSettings()})
	if err != nil {
		self.t.Fatal(err)
	}
	self.during("the device's config stands", func() error {
		_, err := follower.WaitStanding(self.ctx)
		return err
	})
	return keys
}

// A further device of the member, which by admits and which got the key of the network's config, as one that was there
// before the vault was. Its replica isn't open yet.
func (self *testMemberVaultWorld) admitStanding(name string, by *sidecar.Sidecar) *sidecar.Sidecar {
	self.t.Helper()
	running := self.admit(name, by, 0)
	keys := self.follow(running)
	configRepoId, err := sidecar.IdFromBytes(running.ConfigFollower().VerifiedState().Genesis().GetConfigRepoId())
	if err != nil {
		self.t.Fatal(err)
	}
	self.await("the "+name+" device has the config's key", func() (bool, string) {
		key, err := keys.CurrentRepoKey(self.ctx, configRepoId)
		return err == nil && key != nil, fmt.Sprint(err)
	})
	if err := self.instances[name].Restart(); err != nil {
		self.t.Fatal(err)
	}
	return self.instances[name].Sidecar(self.networkId)
}

// The member's one live vault as running sees it.
func (self *testMemberVaultWorld) oneVault(running *sidecar.Sidecar) sidecar.Id {
	self.t.Helper()
	vaults := self.vaults(running)
	if len(vaults) != 1 {
		self.t.Fatalf("the member's vaults are %v", vaults)
	}
	for vaultId := range vaults {
		return vaultId
	}
	return sidecar.Id{}
}

// Waits until the member has one vault, another than begun, which each of devices administers; that vault.
func (self *testMemberVaultWorld) awaitVaultAfter(begun sidecar.Id, devices ...*sidecar.Sidecar) sidecar.Id {
	self.t.Helper()
	self.await("another vault than the one nobody finished", func() (bool, string) {
		for _, running := range devices {
			vaults := self.vaults(running)
			if _, stands := vaults[begun]; stands || len(vaults) != 1 {
				return false, fmt.Sprintf("begun %s, now %v", begun, vaults)
			}
		}
		return true, ""
	})
	return self.awaitVault(devices...)
}

// A member's first device is lost between filing their vault and anybody having its key, however far it got. The next
// device of theirs has a vault that takes writes without a person doing anything, and a third reads what it holds.
func TestVaultOfALostMakerIsFinishedByTheNextDeviceFiled(t *testing.T) {
	testVaultOfALostMakerIsFinished(t, testVaultFiled)
}

func TestVaultOfALostMakerIsFinishedByTheNextDevicePlaced(t *testing.T) {
	testVaultOfALostMakerIsFinished(t, testVaultPlaced)
}

func TestVaultOfALostMakerIsFinishedByTheNextDeviceFormed(t *testing.T) {
	testVaultOfALostMakerIsFinished(t, testVaultFormed)
}

func testVaultOfALostMakerIsFinished(t *testing.T, stands string) {
	t.Helper()
	world, begun, devices := newTestUnfinishedVaultWorld(t, stands, "second")
	second := devices[0]
	world.open(second)
	// written while there is no key
	run := &sidecar.SessionRun{RunId: sidecar.NewId()}
	world.say(second, run, "0000000a", "", "the delivery comes on Tuesday")
	vaultId := world.awaitVaultAfter(begun, second)
	world.await("the chat in the vault", func() (bool, string) { return 0 < world.vaultRefCount(second, vaultId), "no ref" })

	third := world.join("third", second, 0)
	if again := world.awaitVault(second, third); again != vaultId {
		t.Fatalf("the member's vault was %s and is %s", vaultId, again)
	}
	world.awaitChat(third, run.RunId, "the delivery comes on Tuesday")
}

// Two devices of the member meet the unfinished vault at the same time, each with a chat waiting. One vault with one key
// is left, each reads the other's chat in it, and it stays the member's.
func TestVaultOfALostMakerReplacedByTwoDevicesAtOnceIsOneFiled(t *testing.T) {
	testVaultOfALostMakerReplacedByTwo(t, testVaultFiled)
}

func TestVaultOfALostMakerReplacedByTwoDevicesAtOnceIsOneFormed(t *testing.T) {
	testVaultOfALostMakerReplacedByTwo(t, testVaultFormed)
}

func testVaultOfALostMakerReplacedByTwo(t *testing.T, stands string) {
	t.Helper()
	world, begun, devices := newTestUnfinishedVaultWorld(t, stands, "second", "third")
	second, third := devices[0], devices[1]
	for _, running := range devices {
		if _, err := running.OpenMemberReplica(world.ctx); err != nil {
			t.Fatal(err)
		}
	}
	world.await("both devices stand", func() (bool, string) {
		return !slices.ContainsFunc(devices, func(running *sidecar.Sidecar) bool { return running.MemberReplica().Config() == nil }), ""
	})
	run, reply := &sidecar.SessionRun{RunId: sidecar.NewId()}, &sidecar.SessionRun{RunId: sidecar.NewId()}
	world.say(second, run, "0000000a", "", "the delivery comes on Tuesday")
	world.say(third, reply, "0000000b", "", "I will be home on Tuesday")
	vaultId := world.awaitVaultAfter(begun, devices...)
	world.awaitChat(third, run.RunId, "the delivery comes on Tuesday")
	world.awaitChat(second, reply.RunId, "I will be home on Tuesday")
	if again := world.awaitVaultAfter(begun, devices...); again != vaultId {
		t.Fatalf("the member's vault was %s and is %s", vaultId, again)
	}
}

// The device making the vault stops in between and starts again: it finishes the vault it began, and what was written
// meanwhile is in it.
func TestVaultOfARestartedMakerIsFinishedByItNotPlaced(t *testing.T) {
	testVaultOfARestartedMaker(t, testVaultStopNotPlaced)
}

func TestVaultOfARestartedMakerIsFinishedByItPlacedAlone(t *testing.T) {
	testVaultOfARestartedMaker(t, testVaultStopPlacedAlone)
}

func TestVaultOfARestartedMakerIsFinishedByItNoKey(t *testing.T) {
	testVaultOfARestartedMaker(t, testVaultStopNoKey)
}

func TestVaultOfARestartedMakerIsFinishedByItKeyed(t *testing.T) {
	testVaultOfARestartedMaker(t, testVaultStopKeyed)
}

func testVaultOfARestartedMaker(t *testing.T, plan sidecartest.FaultPlan) {
	t.Helper()
	world, first := newTestMemberVaultNetwork(t)
	begun := world.stopMaker(first, plan)
	run := &sidecar.SessionRun{RunId: sidecar.NewId()}
	world.say(first, run, "0000000a", "", "the delivery comes on Tuesday")
	if err := world.instances["first"].Restart(); err != nil {
		t.Fatal(err)
	}
	world.net.Faults().Clear()
	first = world.instances["first"].Sidecar(world.networkId)
	world.open(first)
	if vaultId := world.awaitVault(first); vaultId != begun {
		t.Fatalf("the vault begun was %s and is %s", begun, vaultId)
	}
	second := world.join("second", first, 0)
	if again := world.awaitVault(first, second); again != begun {
		t.Fatalf("the member's vault was %s and is %s", begun, again)
	}
	world.awaitChat(second, run.RunId, "the delivery comes on Tuesday")
}

// Where the making of a vault stops for as long as the store refuses a write: not placed, placed alone, with no key, and with one, at
// the vault's second write of repo/, by which evs takes it as active.
var (
	testVaultStopNotPlaced   = sidecartest.FaultPlan{KeyPrefix: sidecar.EvsPlaceKeyPrefix}
	testVaultStopPlacedAlone = sidecartest.FaultPlan{KeyPrefix: "repo/"}
	testVaultStopNoKey       = sidecartest.FaultPlan{KeyPrefix: "gkm/repo/"}
	testVaultStopKeyed       = sidecartest.FaultPlan{KeyPrefix: "repo/", Nth: 2}
)

// Opens first, whose store refuses the write plan names, and waits until its vault is filed and stuck there; that vault.
func (self *testMemberVaultWorld) stopMaker(first *sidecar.Sidecar, plan sidecartest.FaultPlan) sidecar.Id {
	self.t.Helper()
	plan.Op, plan.Result, plan.Repeat = sidecartest.FaultOpPut, sidecartest.FailBeforeApply, -1
	fired, err := self.net.Faults().Add(&plan)
	if err != nil {
		self.t.Fatal(err)
	}
	self.open(first)
	self.await("the vault's making stopped", func() (bool, string) {
		select {
		case <-fired:
			return len(self.vaults(first)) == 1, fmt.Sprintf("%v", self.vaults(first))
		default:
			return false, "nothing refused"
		}
	})
	return self.oneVault(first)
}

// The device that began the vault comes back after another put a new one in its place: it takes that one, and what it
// had written before it went is read on the other.
func TestVaultMakerBackAfterAnotherDeviceReplacedItsVaultNotPlaced(t *testing.T) {
	testVaultMakerBackAfterAnotherDevice(t, testVaultStopNotPlaced)
}

func TestVaultMakerBackAfterAnotherDeviceReplacedItsVaultPlacedAlone(t *testing.T) {
	testVaultMakerBackAfterAnotherDevice(t, testVaultStopPlacedAlone)
}

func TestVaultMakerBackAfterAnotherDeviceReplacedItsVaultNoKey(t *testing.T) {
	testVaultMakerBackAfterAnotherDevice(t, testVaultStopNoKey)
}

func TestVaultMakerBackAfterAnotherDeviceReplacedItsVaultKeyed(t *testing.T) {
	testVaultMakerBackAfterAnotherDevice(t, testVaultStopKeyed)
}

func testVaultMakerBackAfterAnotherDevice(t *testing.T, plan sidecartest.FaultPlan) {
	t.Helper()
	world, maker := newTestMemberVaultNetwork(t)
	first, second := world.admitStandingBy("second", maker)
	begun := world.stopMaker(first, plan)
	run := &sidecar.SessionRun{RunId: sidecar.NewId()}
	world.say(first, run, "0000000a", "", "the delivery comes on Tuesday")
	world.close(first)
	world.net.Faults().Clear()
	world.open(second)
	made := world.awaitVaultAfter(begun, second)
	// put in its place: filed, and finished too. While a test waits, 2 minutes of the network's clock pass in 0.6 s, so
	// a vault the machine takes longer to finish would be one more that nobody finished to the device coming back
	world.await("the new vault takes writes", func() (bool, string) {
		active, err := second.MemberReplica().Evs().Repo(made).Activated(world.ctx)
		return err == nil && active, fmt.Sprint(err)
	})

	if err := world.instances["first"].Restart(); err != nil {
		t.Fatal(err)
	}
	first = world.instances["first"].Sidecar(world.networkId)
	world.open(first)
	if again := world.awaitVaultAfter(begun, first, second); again != made {
		t.Fatalf("the member's vault was %s and is %s", made, again)
	}
	world.awaitChat(second, run.RunId, "the delivery comes on Tuesday")
}

// The device that began the vault comes back and finishes it, with a chat in it, just as another one's RepoDelete of it
// lands. The vault is restored with what it holds, and stays the member's one vault: also where the other device stops
// before it hears what it deleted, and goes on at its next start.
func TestVaultFinishedAsAnotherDevicePutsItAwayIsRestored(t *testing.T) {
	testVaultFinishedAsAnotherDevicePutsItAway(t, false)
}

func TestVaultFinishedAsAnotherDevicePutsItAwayIsRestoredAfterAStop(t *testing.T) {
	testVaultFinishedAsAnotherDevicePutsItAway(t, true)
}

func testVaultFinishedAsAnotherDevicePutsItAway(t *testing.T, stops bool) {
	t.Helper()
	world, maker := newTestMemberVaultNetwork(t)
	first, second := world.admitStandingBy("second", maker)
	begun := world.stopMaker(first, testVaultStopKeyed)
	world.close(first)
	world.net.Faults().Clear()

	held, release, landed := world.holdDeletion(begun, !stops)
	world.open(second)
	world.awaitClosed("the other device's RepoDelete", held)

	if err := world.instances["first"].Restart(); err != nil {
		t.Fatal(err)
	}
	first = world.instances["first"].Sidecar(world.networkId)
	world.open(first)
	run := &sidecar.SessionRun{RunId: sidecar.NewId()}
	world.say(first, run, "0000000a", "", "the delivery comes on Tuesday")
	world.await("the chat in the vault", func() (bool, string) {
		vaults := world.vaults(first)
		if _, stands := vaults[begun]; !stands {
			t.Fatalf("the member's vault was %s and is %v", begun, vaults)
		}
		active, err := first.MemberReplica().Evs().Repo(begun).Activated(world.ctx)
		if err != nil || !active {
			return false, fmt.Sprintf("%v", err)
		}
		return 0 < world.vaultRefCount(first, begun), "no ref"
	})
	release()
	world.awaitClosed("the RepoDelete in the log", landed)
	if stops {
		if err := world.instances["second"].Restart(); err != nil {
			t.Fatal(err)
		}
		second = world.instances["second"].Sidecar(world.networkId)
		world.open(second)
	}
	world.awaitRestored(begun, first, second)
	world.awaitChat(second, run.RunId, "the delivery comes on Tuesday")
}

// evs says that the vault another device deletes was never active, and only then the device that began it finishes it,
// at a host that hasn't heard of the deletion. The other device asks again before it takes the vault for empty, and
// restores it.
func TestVaultFinishedBetweenTheTwoLooksIsRestored(t *testing.T) {
	world, maker := newTestMemberVaultNetwork(t)
	first, second := world.admitStandingBy("second", maker)
	begun := world.stopMaker(first, testVaultStopKeyed)
	run := &sidecar.SessionRun{RunId: sidecar.NewId()}
	world.say(first, run, "0000000a", "", "the delivery comes on Tuesday")
	world.close(first)
	world.net.Faults().Clear()
	held, release, _ := world.holdDeletion(begun, true)
	world.open(second)
	world.awaitClosed("the other device's RepoDelete", held)
	// nothing moves the clock from here on, so the wait between the two looks shows by when it ends
	now := world.net.Clock().Now()
	again := now.Add(sidecar.DefaultEvsSettings().ExchangeScopeWaitTimeout)
	waits := func() (int, <-chan struct{}) {
		timers, added := world.net.Clock().WatchTimers()
		return len(timers) - len(slices.DeleteFunc(slices.Clone(timers), again.Equal)), added
	}
	others, _ := waits()
	release()
	timeout := time.After(urTestTimeout)
	for {
		count, added := waits()
		if others < count {
			break
		}
		select {
		case <-added:
		case <-timeout:
			t.Fatal("the other device doesn't look again")
		}
	}
	world.changeRepoObject(begun, func(object *protocol.EvsRepoObject) {
		if object.GetState() != protocol.EvsRepoState_EVS_REPO_KEYING {
			t.Errorf("the vault stood %s after the first look", object.GetState())
		}
		object.State, object.StateMs = protocol.EvsRepoState_EVS_REPO_ACTIVE, now.UnixMilli()
	})

	if err := world.instances["first"].Restart(); err != nil {
		t.Fatal(err)
	}
	first = world.instances["first"].Sidecar(world.networkId)
	world.open(first)
	world.awaitRestored(begun, first, second)
	world.awaitChat(second, run.RunId, "the delivery comes on Tuesday")
}

// Holds each RepoDelete of the vault begun on its way to the network's log until release: held closes at the first, and
// landed once one is in the log and evs knows of it. Where answers is false that one's sender never hears of it. Another
// repo's fails the test: a device that starts again on a log from before the vault made one of its own beside it.
func (self *testMemberVaultWorld) holdDeletion(begun sidecar.Id, answers bool) (held <-chan struct{}, release func(), landed <-chan struct{}) {
	api := self.engines.Api()
	reached, released, entered := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var holds, lands sync.Once
	api.RouteConfigDelta(self.networkId, func(ctx context.Context, signedBytes []byte) (*bridge.AuthPin, error) {
		signed := &bridge.Signed{}
		if err := proto.Unmarshal(signedBytes, signed); err != nil {
			return nil, err
		}
		if signed.GetType() != uint32(bridge.SignedType_SIGNED_REPO_DELETE) {
			return api.AppendStatement(ctx, self.networkId, signedBytes)
		}
		deletion := &protocol.RepoDelete{}
		if err := proto.Unmarshal(signed.GetBody(), deletion); err != nil {
			return nil, err
		}
		if repoId := deletion.GetRepoId(); !bytes.Equal(repoId, begun.Bytes()) {
			self.t.Errorf("repo %x is deleted, and the vault is %s", repoId, begun)
			return api.AppendStatement(ctx, self.networkId, signedBytes)
		}
		holds.Do(func() { close(reached) })
		select {
		case <-released:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		pin, err := api.AppendStatement(ctx, self.networkId, signedBytes)
		if err != nil {
			return nil, err
		}
		if err := self.engines.Sync(ctx, self.networkId); err != nil {
			return nil, err
		}
		lands.Do(func() {
			close(entered)
			if !answers {
				<-ctx.Done()
				err = ctx.Err()
			}
		})
		return pin, err
	})
	self.t.Cleanup(func() { api.RouteConfigDelta(self.networkId, nil) })
	return reached, sync.OnceFunc(func() { close(released) }), entered
}

// Waits until the vault begun, which was deleted, is restored, and is the one vault its member's devices administer.
func (self *testMemberVaultWorld) awaitRestored(begun sidecar.Id, devices ...*sidecar.Sidecar) {
	self.t.Helper()
	self.await("the vault restored", func() (bool, string) {
		for _, running := range devices {
			deletion := running.ConfigFollower().VerifiedState().Repo(begun).GetDeletion()
			if deletion.GetDeletedAt() == 0 || deletion.GetRestoredAt() == 0 {
				return false, fmt.Sprintf("%s: %v; it read the log to %v, %v", running.Identity().SidecarId, deletion, running.ConfigFollower().Status().Pin,
					running.ConfigFollower().Client().FollowError())
			}
		}
		return true, ""
	})
	if vaultId := self.awaitVault(devices...); vaultId != begun {
		self.t.Fatalf("the member's vault was %s and is %s", begun, vaultId)
	}
}

// Until a vault is finished another device may put it away, and an entry sealed for it could go to no other. So the
// device making it seals nothing for it, however long that takes, and what it wrote is in the vault once that is
// finished, in order.
func TestNothingIsSealedForAVaultNobodyFinishedNotPlaced(t *testing.T) {
	testNothingIsSealedForAVaultNobodyFinished(t, testVaultStopNotPlaced)
}

func TestNothingIsSealedForAVaultNobodyFinishedPlacedAlone(t *testing.T) {
	testNothingIsSealedForAVaultNobodyFinished(t, testVaultStopPlacedAlone)
}

func TestNothingIsSealedForAVaultNobodyFinishedNoKey(t *testing.T) {
	testNothingIsSealedForAVaultNobodyFinished(t, testVaultStopNoKey)
}

func TestNothingIsSealedForAVaultNobodyFinishedKeyed(t *testing.T) {
	testNothingIsSealedForAVaultNobodyFinished(t, testVaultStopKeyed)
}

func testNothingIsSealedForAVaultNobodyFinished(t *testing.T, plan sidecartest.FaultPlan) {
	t.Helper()
	world, first := newTestMemberVaultNetwork(t)
	begun := world.stopMaker(first, plan)
	record, err := first.Record()
	if err != nil {
		t.Fatal(err)
	}
	run := &sidecar.SessionRun{RunId: sidecar.NewId()}
	world.say(first, run, "0000000a", "", "the delivery comes on Tuesday")
	world.awaitNothingSealed(record)
	if err := record.VaultReady(); sidecar.RecordVaultWaitingReason(err) != sidecar.RecordVaultWaitingNotReady {
		t.Fatalf("an unfinished vault takes captures: %v", err)
	}
	world.say(first, run, "0000000b", "0000000a", "and somebody has to be there")
	// a thread can't wait in the spool, and says why
	_, err = record.Writer().Append(&sidecar.RecordDraft{Kind: sidecar.RecordKindThread, Source: sidecar.RecordSourceObserved, NoSession: true, LogId: &begun,
		Body: &protocol.ThreadBody{}})
	if reason := sidecar.RecordVaultWaitingReason(err); reason != sidecar.RecordVaultWaitingNotReady {
		t.Fatalf("a thread while the vault is unfinished: %q, %v", reason, err)
	}
	// nor can a message with a part that is kept beside it, as a chat's first one has, and its person reads why
	journal, err := first.SessionJournal()
	if err != nil {
		t.Fatal(err)
	}
	long := fmt.Sprintf(`{"type":"message","id":"0000000c","parentId":"0000000b","timestamp":"2026-11-06T00:00:00.000Z",`+
		`"message":{"role":"user","content":[{"type":"text","text":%q}],"timestamp":1762387200000}}`, strings.Repeat("a synthetic line. ", 16*1024))
	_, err = journal.Journal(world.ctx, run, &sidecar.SessionNode{Key: "0000000c", ParentKey: "0000000b", Type: sidecar.SessionNodeMessage, Item: []byte(long)})
	if reason := sidecar.RecordVaultWaitingReason(err); reason != sidecar.RecordVaultWaitingNotReady || !errors.Is(err, sidecar.ErrSessionJournalSpooled) {
		t.Fatalf("a long message while the vault is unfinished: %q, %v", reason, err)
	}
	world.net.Faults().Clear()
	if vaultId := world.awaitVault(first); vaultId != begun {
		t.Fatalf("the vault begun was %s and is %s", begun, vaultId)
	}
	world.awaitChat(first, run.RunId, "the delivery comes on Tuesday", "and somebody has to be there")
	if err := record.VaultReady(); err != nil {
		t.Fatalf("a finished vault takes no captures: %v", err)
	}
	refs, err := record.Writer().Append(&sidecar.RecordDraft{Kind: sidecar.RecordKindNote, Source: sidecar.RecordSourceAgent, NoSession: true,
		Body: &protocol.CoordinationBody{Text: "the last note"}})
	if err != nil || len(refs) != 1 || refs[0].Spooled || refs[0].LogId != begun {
		t.Fatalf("a note once the vault is finished: %+v %v", refs, err)
	}
}

// Has the device of record write for a while, and requires that all of it waits in the spool.
func (self *testMemberVaultWorld) awaitNothingSealed(record *sidecar.SidecarRecord) {
	self.t.Helper()
	looks := 0
	self.await("a while with the vault unfinished", func() (bool, string) {
		refs, err := record.Writer().Append(testVaultNote(looks))
		if err != nil {
			self.t.Fatal(err)
		}
		if len(refs) != 1 || !refs[0].Spooled {
			self.t.Fatalf("note %d was sealed for a vault nobody finished: %+v", looks, refs[0])
		}
		looks++
		return looks == 200, ""
	})
}

func testVaultNote(count int) *sidecar.RecordDraft {
	return &sidecar.RecordDraft{Kind: sidecar.RecordKindNote, Source: sidecar.RecordSourceAgent, NoSession: true,
		Body: &protocol.CoordinationBody{Text: fmt.Sprintf("note %d", count)}}
}

// The device that began the vault starts again and writes all the while: nothing of it is sealed for the vault at any
// moment of the start.
func TestNothingIsSealedAsTheMakerOfAnUnfinishedVaultStartsAgain(t *testing.T) {
	world, first := newTestMemberVaultNetwork(t)
	world.stopMaker(first, testVaultStopKeyed)
	if err := world.instances["first"].Restart(); err != nil {
		t.Fatal(err)
	}
	first = world.instances["first"].Sidecar(world.networkId)
	record, err := first.Record()
	if err != nil {
		t.Fatal(err)
	}
	opened := make(chan struct{})
	written := make(chan error, 1)
	go func() {
		written <- func() error {
			for count := 0; count < 3000; count++ {
				select {
				case <-opened:
					return nil
				default:
				}
				refs, err := record.Writer().Append(testVaultNote(count))
				if err != nil {
					return err
				}
				if len(refs) != 1 || !refs[0].Spooled {
					return fmt.Errorf("note %d was sealed for a vault nobody finished: %+v", count, refs[0])
				}
			}
			return nil
		}()
	}()
	world.open(first)
	close(opened)
	if err := <-written; err != nil {
		t.Fatal(err)
	}
	world.awaitNothingSealed(record)
}

// evs has the vault as deleted, and the network's log doesn't say so yet: the device seals nothing for it, and doesn't
// take it for finished.
func TestNothingIsSealedForAVaultDeletedJustNow(t *testing.T) {
	world, begun, others := newTestUnfinishedVaultWorld(t, testVaultFormed, "second")
	second := others[0]
	world.changeRepoObject(begun, func(object *protocol.EvsRepoObject) {
		object.State, object.StateMs = protocol.EvsRepoState_EVS_REPO_DELETED, world.net.Clock().Now().UnixMilli()
		object.DeletionId, object.StateSigner = sidecar.NewEvsRepoId().Bytes(), sidecar.NewId().Bytes()
	})
	record, err := second.Record()
	if err != nil {
		t.Fatal(err)
	}
	world.open(second)
	world.awaitNothingSealed(record)
	if left := world.oneVault(second); left != begun {
		t.Fatalf("the member's vault was %s and is %s", begun, left)
	}
}

// The device that began the vault is still at it when another one puts it away, and its store takes the vault's last
// step again just then. Either evs takes nothing into that vault any more, and what the device had written goes into
// the new one, or it had it as active already, and the vault is restored with that in it.
func TestVaultPutAwayWhileItsMakerIsAtItLosesNothing(t *testing.T) {
	world, maker := newTestMemberVaultNetwork(t)
	first, second := world.admitStandingBy("second", maker)
	begun := world.stopMaker(first, testVaultStopKeyed)
	// before the second device opens: it may put the vault away while its replica still opens
	api := world.engines.Api()
	landed := make(chan struct{})
	var lands sync.Once
	api.RouteConfigDelta(world.networkId, func(ctx context.Context, signedBytes []byte) (*bridge.AuthPin, error) {
		pin, err := api.AppendStatement(ctx, world.networkId, signedBytes)
		signed := &bridge.Signed{}
		if err == nil && proto.Unmarshal(signedBytes, signed) == nil && signed.GetType() == uint32(bridge.SignedType_SIGNED_REPO_DELETE) {
			lands.Do(func() {
				world.net.Faults().Clear()
				close(landed)
			})
		}
		return pin, err
	})
	t.Cleanup(func() { api.RouteConfigDelta(world.networkId, nil) })
	run := &sidecar.SessionRun{RunId: sidecar.NewId()}
	world.say(first, run, "0000000a", "", "the delivery comes on Tuesday")
	world.open(second)
	world.awaitClosed("the RepoDelete in the log", landed)
	world.awaitChat(second, run.RunId, "the delivery comes on Tuesday")
	made := world.awaitVault(first, second)
	if made == begun {
		world.awaitRestored(begun, first, second)
	}
	world.awaitChat(first, run.RunId, "the delivery comes on Tuesday")
	if again := world.awaitVault(first, second); again != made {
		t.Fatalf("the member's vault was %s and is %s", made, again)
	}
}

// Waits until closed is.
func (self *testMemberVaultWorld) awaitClosed(what string, closed <-chan struct{}) {
	self.t.Helper()
	self.await(what, func() (bool, string) {
		select {
		case <-closed:
			return true, ""
		default:
			return false, "not yet"
		}
	})
}

// admitStanding by the first device, whose replica isn't open yet; both, started again.
func (self *testMemberVaultWorld) admitStandingBy(name string, first *sidecar.Sidecar) (*sidecar.Sidecar, *sidecar.Sidecar) {
	self.t.Helper()
	self.follow(first)
	running := self.admitStanding(name, first)
	if err := self.instances["first"].Restart(); err != nil {
		self.t.Fatal(err)
	}
	return self.instances["first"].Sidecar(self.networkId), running
}

// A store that lost its repos and is given them back says of a vault in use what it says of one nobody finished. A
// device that comes to it later leaves it as it is, for as long as the store's config is younger than the vault.
func TestVaultInAStoreThatLostItsReposIsLeftAlone(t *testing.T) {
	world, first := newTestMemberVaultWorld(t)
	vaultId := world.awaitVault(first)
	run := &sidecar.SessionRun{RunId: sidecar.NewId()}
	world.say(first, run, "0000000a", "", "the delivery comes on Tuesday")
	world.await("the chat in the vault", func() (bool, string) { return 0 < world.vaultRefCount(first, vaultId), "no ref" })
	configRepoId, err := sidecar.IdFromBytes(first.ConfigFollower().VerifiedState().Genesis().GetConfigRepoId())
	if err != nil {
		t.Fatal(err)
	}
	second := world.admitStanding("second", first)
	world.instances["first"].Close()
	delete(world.instances, "first")

	// two days on, the store has the config back, and the vault placed again with nothing in it yet
	world.net.Clock().Advance(48 * time.Hour)
	now := world.net.Clock().Now()
	world.changeRepoObject(configRepoId, func(object *protocol.EvsRepoObject) { object.StateMs = now.UnixMilli() })
	world.changeRepoObject(vaultId, func(object *protocol.EvsRepoObject) {
		object.State, object.StateMs = protocol.EvsRepoState_EVS_REPO_KEYING, now.UnixMilli()
	})
	world.open(second)
	looksEnd := world.net.Clock().Now().Add(15 * time.Minute)
	world.await("the second device's looks", func() (bool, string) { return looksEnd.Before(world.net.Clock().Now()), "" })
	if left := world.oneVault(second); left != vaultId {
		t.Fatalf("the member's vault was %s and is %s", vaultId, left)
	}
	if admins := world.vaults(second)[vaultId]; slices.Contains(admins, second.Identity().SidecarId) {
		t.Fatalf("the second device made itself an admin of a vault it has to leave alone: %v", admins)
	}
}

// Rewrites repoId's repo/ at its store.
func (self *testMemberVaultWorld) changeRepoObject(repoId sidecar.Id, change func(object *protocol.EvsRepoObject)) {
	self.t.Helper()
	blobs := self.net.Fakes().Blobs
	placement, err := blobs.FirstCluster()
	if err != nil {
		self.t.Fatal(err)
	}
	place, err := sidecar.ReadEvsRepoPlace(self.ctx, placement, repoId)
	if err != nil {
		self.t.Fatal(err)
	}
	cluster, err := blobs.Cluster(place.ClusterId)
	if err != nil {
		self.t.Fatal(err)
	}
	stored, err := cluster.Get(self.ctx, sidecar.EvsRepoObjectKey(repoId))
	if err != nil {
		self.t.Fatal(err)
	}
	storedBytes, err := io.ReadAll(stored.Body)
	stored.Body.Close()
	if err != nil {
		self.t.Fatal(err)
	}
	object, err := sidecar.ParseEvsRepoObject(repoId, storedBytes)
	if err != nil {
		self.t.Fatal(err)
	}
	change(object)
	objectBytes, err := sidecar.MarshalEvsRepoObject(object)
	if err != nil {
		self.t.Fatal(err)
	}
	if _, err := cluster.PutIfMatch(self.ctx, sidecar.EvsRepoObjectKey(repoId), stored.Etag, objectBytes, nil); err != nil {
		self.t.Fatal(err)
	}
}
