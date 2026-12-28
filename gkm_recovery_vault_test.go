//go:build !ios_extension && !sidecar_http

package sidecar_test

import (
	"bytes"
	"encoding/hex"
	"errors"
	"maps"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The flow world as a member's vault at generation 2, whose key gkm keeps a copy of for the member's recovery code.
// The phone is a device of theirs that was let in and that nothing gave the key.
type gkmVaultCodeWorld struct {
	*gkmFlowWorld
	binding *sidecar.GkmRecoveryBinding
	phone   *gkmFlowDevice
}

func newGkmVaultCodeWorld(t *testing.T) *gkmVaultCodeWorld {
	t.Helper()
	world := &gkmVaultCodeWorld{gkmFlowWorld: newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_VAULT)}
	world.repo.OwnerMemberId = world.memberId.Bytes()
	world.bind("the member's code")
	if key, err := world.flows[world.a].client.RotateRepo(world.ctx, world.repoId); err != nil || key.Generation() != 2 {
		t.Fatalf("the rotation that wraps to the code: %v", err)
	}
	world.phone = world.letIn("phone")
	return world
}

// Binds a code to the member in place of any other, and answers it.
func (self *gkmVaultCodeWorld) bind(label string) *sidecar.GkmRecoveryBinding {
	self.t.Helper()
	privateKey, keySha256 := gkmTestRecoveryKey(self.t, label)
	self.members[0].RecoveryKeySha256 = keySha256
	self.members[0].Bindings = append([]*bridge.RecoveryBindingRow{{KeySha256: keySha256, Signer: self.a.id.Bytes(), At: self.nextPosition()}},
		self.members[0].Bindings...)
	self.recoveryKeys[self.memberId] = &sidecar.GkmRecoveryKey{XwingPublicKey: privateKey.PublicKey().Bytes(), BindingKeySha256: keySha256}
	self.binding = &sidecar.GkmRecoveryBinding{MemberId: self.memberId, PrivateKey: privateKey, KeySha256: keySha256}
	self.stateFor()
	return self.binding
}

// Another device of the member's, let in, that no delivery reaches.
func (self *gkmVaultCodeWorld) letIn(label string) *gkmFlowDevice {
	self.t.Helper()
	device := self.admitReader(label)
	self.grant(true, device)
	self.stateFor()
	return self.flows[device]
}

// Every device that holds the key is gone.
func (self *gkmVaultCodeWorld) loseOthers() {
	for _, device := range []*gkmWorldDevice{self.a, self.b, self.c, self.p, self.x} {
		self.revoke(device)
	}
	self.stateFor()
}

func (self *gkmVaultCodeWorld) keychain(device *gkmFlowDevice) map[string][]byte {
	device.secrets.stateLock.Lock()
	defer device.secrets.stateLock.Unlock()
	return maps.Clone(device.secrets.nameValues)
}

// Fails the test unless the device reads every generation up to the newest given.
func (self *gkmVaultCodeWorld) expectOpen(context string, device *gkmFlowDevice, newest uint64) {
	self.t.Helper()
	if key, err := device.client.CurrentRepoKey(self.ctx, self.repoId); err != nil || key.Generation() != newest {
		self.t.Fatalf("%s: the vault's key: %v", context, err)
	}
	for generation := uint64(1); generation <= newest; generation += 1 {
		if key, err := device.client.RepoKey(self.ctx, self.repoId, generation); err != nil || key.Generation() != generation {
			self.t.Fatalf("%s: generation %d: %v", context, generation, err)
		}
	}
}

// Owner decision 1180: with every other device of the person gone, their recovery code opens the vault on one that was
// let in and never got the key. The act files and rotates nothing and keeps nothing of the code's or of
// another repo's. Then the device writes, and gives the key to the person's next device as any holder does.
func TestARecoveryCodeOpensTheVaultWhereNoOtherDeviceIsLeft(t *testing.T) {
	world := newGkmVaultCodeWorld(t)
	world.loseOthers()
	phone := world.phone
	if _, err := phone.client.CurrentRepoKey(world.ctx, world.repoId); sidecar.RecordVaultWaitingReason(err) == "" {
		t.Fatalf("the phone before the code: %v", err)
	}
	before := len(world.store.callsOf("phone"))
	if err := phone.client.OpenVaultByRecovery(world.ctx, world.binding, world.repoId); err != nil {
		t.Fatal(err)
	}
	for _, route := range world.store.callsOf("phone")[before:] {
		for _, write := range []string{"Claim", "Create", "Delete", "Reform", "Upload"} {
			if strings.HasPrefix(route, write) {
				t.Errorf("the act called %s", route)
			}
		}
	}
	if world.store.newestGeneration(world.groupId) != 2 {
		t.Errorf("the act rotated the vault")
	}
	for name := range world.keychain(phone) {
		if strings.HasPrefix(name, "recovery/") {
			t.Errorf("the act kept %s", name)
		}
	}
	world.expectOpen("by the code", phone, 2)
	// again, as a second press does it: nothing is asked for the code
	asked := world.store.callCount("RecoveryWraps")
	if err := phone.client.OpenVaultByRecovery(world.ctx, world.binding, world.repoId); err != nil || world.store.callCount("RecoveryWraps") != asked {
		t.Errorf("a second time: %v", err)
	}
	phone.restart()
	world.expectOpen("after a restart", phone, 2)

	// the removed devices held generation 2, so its first write moves past it
	if key, err := phone.client.EnsureWritable(world.ctx, world.repoId); err != nil || key.Generation() != 3 {
		t.Fatalf("the phone's first write: %v", err)
	}
	tablet := world.letIn("tablet")
	if err := phone.client.DeliverLate(world.ctx, world.repoId, "s:"+hex.EncodeToString(tablet.id.Bytes())); err != nil {
		t.Fatalf("the phone answers for the tablet: %v", err)
	}
	world.expectOpen("the tablet, by the phone", tablet, 3)
}

// A device that waits for another to run needn't: the code opens the vault at once, and nothing changes for the others.
func TestARecoveryCodeOpensTheVaultWhileAnotherDeviceHoldsTheKey(t *testing.T) {
	world := newGkmVaultCodeWorld(t)
	if err := world.phone.client.OpenVaultByRecovery(world.ctx, world.binding, world.repoId); err != nil {
		t.Fatal(err)
	}
	world.expectOpen("the phone", world.phone, 2)
	world.expectOpen("the laptop", world.flows[world.a], 2)
	if key, err := world.flows[world.a].client.EnsureWritable(world.ctx, world.repoId); err != nil || key.Generation() != 2 {
		t.Errorf("the laptop's next write: %v", err)
	}
}

// The code opens the vault of its own person alone, on a device the log lets hold the key, while it is the code in
// effect, and with a copy that is the key the vault's record names. Every refusal keeps nothing.
func TestARecoveryCodeOpensNoVaultItIsNotFor(t *testing.T) {
	for _, c := range []struct {
		name string
		// what a refusal is
		err error
		// changes the world and answers the binding typed and the repo asked for
		change func(world *gkmVaultCodeWorld) (*sidecar.GkmRecoveryBinding, sidecar.Id)
	}{
		{name: "another code", err: sidecar.ErrSidecarRecoveryUnbound, change: func(world *gkmVaultCodeWorld) (*sidecar.GkmRecoveryBinding, sidecar.Id) {
			privateKey, keySha256 := gkmTestRecoveryKey(world.t, "a stranger's code")
			return &sidecar.GkmRecoveryBinding{MemberId: world.memberId, PrivateKey: privateKey, KeySha256: keySha256}, world.repoId
		}},
		{name: "a code that was replaced", err: sidecar.ErrSidecarRecoveryUnbound, change: func(world *gkmVaultCodeWorld) (*sidecar.GkmRecoveryBinding, sidecar.Id) {
			replaced := world.binding
			world.bind("the next code")
			return replaced, world.repoId
		}},
		{name: "another member's code", err: sidecar.ErrSidecarVaultCodeDevice, change: func(world *gkmVaultCodeWorld) (*sidecar.GkmRecoveryBinding, sidecar.Id) {
			other := &bridge.MemberRow{MemberId: sidecar.NewId().Bytes()}
			privateKey, keySha256 := gkmTestRecoveryKey(world.t, "a colleague's code")
			other.RecoveryKeySha256 = keySha256
			world.members = append(world.members, other)
			world.stateFor()
			return &sidecar.GkmRecoveryBinding{MemberId: sidecar.Id(other.MemberId), PrivateKey: privateKey, KeySha256: keySha256}, world.repoId
		}},
		{name: "a device of a colleague's", err: sidecar.ErrSidecarVaultCodeDevice, change: func(world *gkmVaultCodeWorld) (*sidecar.GkmRecoveryBinding, sidecar.Id) {
			world.phone.row.MemberId = sidecar.NewId().Bytes()
			world.stateFor()
			return world.binding, world.repoId
		}},
		{name: "a removed device", err: sidecar.ErrSidecarVaultCodeDevice, change: func(world *gkmVaultCodeWorld) (*sidecar.GkmRecoveryBinding, sidecar.Id) {
			world.revoke(world.phone.gkmWorldDevice)
			world.stateFor()
			return world.binding, world.repoId
		}},
		{name: "a device no device of the person's has let read", err: sidecar.ErrSidecarVaultCodeDevice, change: func(world *gkmVaultCodeWorld) (*sidecar.GkmRecoveryBinding, sidecar.Id) {
			world.drop(world.phone.gkmWorldDevice)
			world.stateFor()
			return world.binding, world.repoId
		}},
		{name: "a repo that is no vault", err: sidecar.ErrSidecarVaultCodeDevice, change: func(world *gkmVaultCodeWorld) (*sidecar.GkmRecoveryBinding, sidecar.Id) {
			world.repo.Kind = protocol.RepoKind_REPO_KIND_GENERAL
			world.stateFor()
			return world.binding, world.repoId
		}},
		{name: "no copy for the code", err: sidecar.ErrSidecarVaultCodeNoKey, change: func(world *gkmVaultCodeWorld) (*sidecar.GkmRecoveryBinding, sidecar.Id) {
			clear(world.store.pathRecoveryWraps)
			return world.binding, world.repoId
		}},
		{name: "a copy that isn't the vault's key", change: func(world *gkmVaultCodeWorld) (*sidecar.GkmRecoveryBinding, sidecar.Id) {
			for path, ciphertext := range world.store.pathRecoveryWraps {
				forged := bytes.Clone(ciphertext)
				forged[len(forged)-1] ^= 1
				world.store.pathRecoveryWraps[path] = forged
			}
			return world.binding, world.repoId
		}},
		{name: "gkm out of reach", change: func(world *gkmVaultCodeWorld) (*sidecar.GkmRecoveryBinding, sidecar.Id) {
			world.store.setDown(true)
			return world.binding, world.repoId
		}},
	} {
		world := newGkmVaultCodeWorld(t)
		// what the device keeps of the vault's own record, it keeps before the act
		if _, err := world.phone.client.CurrentRepoKey(world.ctx, world.repoId); err == nil {
			t.Fatalf("%s: the phone holds the key before the act", c.name)
		}
		binding, repoId := c.change(world)
		before := world.keychain(world.phone)
		err := world.phone.client.OpenVaultByRecovery(world.ctx, binding, repoId)
		if err == nil || c.err != nil && !errors.Is(err, c.err) || c.err == nil && sidecar.VaultCodeRefusal(err) != "" {
			t.Errorf("%s: %v", c.name, err)
		}
		if after := world.keychain(world.phone); !maps.EqualFunc(before, after, bytes.Equal) {
			t.Errorf("%s: the refused act changed the keychain", c.name)
		}
		if held, _ := world.phone.client.RepoKeyHeld(world.repoId); held {
			t.Errorf("%s: the phone holds the vault's key", c.name)
		}
	}
}

// A copy of an older key opens what was sealed up to it, and the act says that the newest is missing.
func TestARecoveryCodesOlderCopyOpensWhatItCan(t *testing.T) {
	world := newGkmVaultCodeWorld(t)
	// the phone's ReaderKey is not at gkm as the key turns, so generation 3 is delivered to every reader but the phone
	delete(world.store.readerKeys, world.phone.id)
	if _, err := world.flows[world.a].client.RotateRepo(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	for _, path := range world.store.recoveryWrapPaths(world.groupId, 3) {
		delete(world.store.pathRecoveryWraps, path)
	}
	if err := world.phone.client.OpenVaultByRecovery(world.ctx, world.binding, world.repoId); !errors.Is(err, sidecar.ErrSidecarVaultCodeNoKey) {
		t.Fatalf("the older copy: %v", err)
	}
	for generation := uint64(1); generation <= 2; generation += 1 {
		if _, err := world.phone.client.RepoKey(world.ctx, world.repoId, generation); err != nil {
			t.Errorf("generation %d: %v", generation, err)
		}
	}
	if _, err := world.phone.client.EnsureWritable(world.ctx, world.repoId); sidecar.RecordVaultWaitingReason(err) != sidecar.RecordVaultWaitingKey {
		t.Errorf("a write under the missing newest key: %v", err)
	}
}

// Killed at any write between the fetch and the last record, the act is done again from the start and ends the same.
func TestARecoveryCodesVaultSurvivesAKillAtEachWrite(t *testing.T) {
	errKilled := errors.New("killed")
	for kill := 1; ; kill += 1 {
		world := newGkmVaultCodeWorld(t)
		world.loseOthers()
		phone := world.phone
		writes := 0
		phone.secrets.beforePut = func(name string) error {
			writes += 1
			if kill <= writes {
				return errKilled
			}
			return nil
		}
		err := phone.client.OpenVaultByRecovery(world.ctx, world.binding, world.repoId)
		phone.secrets.beforePut = nil
		phone.restart()
		if err := phone.client.OpenVaultByRecovery(world.ctx, world.binding, world.repoId); err != nil {
			t.Fatalf("again after a kill at write %d: %v", kill, err)
		}
		world.expectOpen("after a kill", phone, 2)
		if key, err := phone.client.EnsureWritable(world.ctx, world.repoId); err != nil || key.Generation() != 3 {
			t.Fatalf("a write after a kill at write %d: %v", kill, err)
		}
		if writes < kill {
			if err != nil {
				t.Fatalf("with no kill: %v", err)
			}
			if kill < 3 {
				t.Fatalf("the act made %d writes, so no kill was tried within it", writes)
			}
			return
		}
	}
}

// Two devices of the person open the vault by the code at the same time.
func TestTwoDevicesOpenTheVaultByTheCodeAtOnce(t *testing.T) {
	world := newGkmVaultCodeWorld(t)
	tablet := world.letIn("tablet")
	world.loseOthers()
	devices := []*gkmFlowDevice{world.phone, tablet}
	errs := make([]error, len(devices))
	var opened sync.WaitGroup
	for i, device := range devices {
		opened.Go(func() {
			errs[i] = device.client.OpenVaultByRecovery(world.ctx, world.binding, world.repoId)
		})
	}
	opened.Wait()
	for i, device := range devices {
		if errs[i] != nil {
			t.Fatalf("%s: %v", device.label, errs[i])
		}
		world.expectOpen(device.label, device, 2)
	}
	for _, device := range devices {
		if key, err := device.client.EnsureWritable(world.ctx, world.repoId); err != nil || key.Generation() != 3 {
			t.Fatalf("%s writes: %v", device.label, err)
		}
	}
}
