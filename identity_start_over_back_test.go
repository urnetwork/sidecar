//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !ios_extension

// A start over taken back (identity_start_over_back.go, owner decision 1175): the old device returns whole for its own
// person and its own code or pass, never past the new device's admission, and a stop at any write leaves the start over or
// the old device, each complete.

package sidecar

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

const takeBackTestCodeFill = 0x22

// Two networks of one device whose key store lost its items: the first has a recovery copy, and the keys of both had the
// pass testPass.
type takeBackTestWorld struct {
	*startOverTestWorld
	// the first network's, as they were before the loss
	record SidecarNetworkRecord
	words  string
}

func newTakeBackTestWorld(t *testing.T) *takeBackTestWorld {
	t.Helper()
	world := &takeBackTestWorld{startOverTestWorld: newStartOverTestWorld(t), words: recoveryUnlockTestWords(t, takeBackTestCodeFill)}
	world.close(t)
	networkId := world.api.networkId
	if err := writeBackendFile(world.backend, keychainWrapPath(networkId), world.keychainWrap); err != nil {
		t.Fatal(err)
	}
	world.open(t, &networkId)
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOffline, 1))
	recoveryKeys := testRecoveryKeys(t, takeBackTestCodeFill)
	defer recoveryKeys.Erase()
	if err := world.instance.sealRecoveryCopy(networkId, recoveryKeys.KeySha256(), recoveryKeys.XwingPublicKey()); err != nil {
		t.Fatal(err)
	}
	var recorded bool
	if world.record, recorded = world.sidecar.networkRecordOf(networkId); !recorded {
		t.Fatal("the network is not recorded")
	}
	world.close(t)
	world.keyStore.lose()
	world.openWith(t, &networkId, nil, ErrSidecarKeystoreLost)
	awaitSidecarStatus(t, world.sidecar, startOverTestLost)
	return world
}

// The network started over, and its new device enrolled where login says so.
func newStartedOverTestWorld(t *testing.T, login bool) *takeBackTestWorld {
	t.Helper()
	world := newTakeBackTestWorld(t)
	world.confirm(t)
	if login {
		world.login(t)
	}
	return world
}

func (self *takeBackTestWorld) login(t *testing.T) {
	t.Helper()
	if err := self.enroll(); err != nil {
		t.Fatal(err)
	}
	awaitSidecarStatus(t, self.sidecar, atStatus(SidecarStateOffline, 1))
	if self.sidecar.Identity().SidecarId == self.oldSidecarId {
		t.Fatal("the old device came back by itself")
	}
}

func (self *takeBackTestWorld) restart(t *testing.T) {
	t.Helper()
	self.close(t)
	self.openWith(t, &self.api.networkId, nil, nil)
}

// Changes sidecar.json as another build or another machine left it, and opens the world on it.
func (self *takeBackTestWorld) restartOn(t *testing.T, edit func(document *sidecarStateDocument)) {
	t.Helper()
	self.close(t)
	document, err := decodeStateDocument(readBackend(t, self.backend, stateJsonPath))
	if err != nil {
		t.Fatal(err)
	}
	edit(document)
	encoded, err := document.encode()
	if err != nil {
		t.Fatal(err)
	}
	if err := writeBackendFile(self.backend, stateJsonPath, encoded); err != nil {
		t.Fatal(err)
	}
	self.openWith(t, &self.api.networkId, nil, nil)
}

func (self *takeBackTestWorld) code() *SidecarKeptDeviceSecret {
	return &SidecarKeptDeviceSecret{RecoveryWords: self.words}
}

func (self *takeBackTestWorld) pass() *SidecarKeptDeviceSecret {
	return &SidecarKeptDeviceSecret{Passphrase: bytes.Clone(testPass)}
}

// The act on the device before the start over.
func (self *takeBackTestWorld) takeBack(t *testing.T, secret *SidecarKeptDeviceSecret) error {
	t.Helper()
	return self.goBackTo(t, self.oldSidecarId, secret)
}

// The act, which should bring sidecarId back, with the host's part: another Sidecar in the place of one that closed.
func (self *takeBackTestWorld) goBackTo(t *testing.T, sidecarId Id, secret *SidecarKeptDeviceSecret) error {
	t.Helper()
	result, err := self.sidecar.TakeBackStartOver(context.Background(), secret, self.signIn(), SidecarActConfirmed, false)
	if err == nil && (result.NetworkId != self.api.networkId || result.OldSidecarId != sidecarId) {
		return errors.New("another device came back")
	}
	if self.sidecar.Closed() != (err == nil) {
		t.Fatalf("closed: %t, after %v", self.sidecar.Closed(), err)
	}
	if err == nil {
		closeStartOverTestSidecar(t, self.sidecar)
		self.sidecar = self.newSidecar(t, &self.api.networkId, self.api)
	}
	return err
}

// Waits until the device in place is sidecarId.
func (self *takeBackTestWorld) awaitDevice(t *testing.T, sidecarId Id) {
	t.Helper()
	awaitSidecarStatus(t, self.sidecar, func(status SidecarStatus) bool {
		identity := self.sidecar.Identity()
		return status.State == SidecarStateOffline && identity != nil && identity.SidecarId == sidecarId
	})
}

// The device is the one before the start over: its record, its identity and its files, with nothing kept beside them, and
// the other network as it was.
func (self *takeBackTestWorld) requireBack(t *testing.T) {
	t.Helper()
	self.requireInPlaceAgain(t)
	self.requireRemoved(t)
	if kept := self.sidecar.KeptDevices(); len(kept) != 0 {
		t.Errorf("kept: %+v", kept)
	}
}

// The same with the device newSidecarId kept beside it, which its person's word alone brings back, and with its client.
func (self *takeBackTestWorld) requireBackBeside(t *testing.T, newSidecarId Id) {
	t.Helper()
	self.requireInPlaceAgain(t)
	if entries, err := self.backend.List(self.retainedPath + "/"); err != nil || len(entries) != 0 {
		t.Fatalf("the old device's files stand at two places: %v, %v", entries, err)
	}
	kept := self.sidecar.KeptDevices()
	if len(kept) != 1 || kept[0].OldSidecarId != newSidecarId || !kept[0].Opens || !kept[0].SetAside || kept[0].CodeOpens || kept[0].PassOpens || kept[0].RetainedAtMillis == 0 {
		t.Fatalf("kept: %+v", kept)
	}
	self.requireClientsRemoved(t)
}

// The device before the start over is in place as it was, whatever is kept.
func (self *takeBackTestWorld) requireInPlaceAgain(t *testing.T) {
	t.Helper()
	self.awaitDevice(t, self.oldSidecarId)
	networkId := self.api.networkId
	if record, recorded := self.sidecar.networkRecordOf(networkId); !recorded || record != self.record {
		t.Fatalf("the record %+v, want %+v", record, self.record)
	}
	if identity := self.sidecar.Identity(); identity.ClientId != self.record.ClientId || identity.Generation != self.record.Generation {
		t.Fatalf("the identity %+v, want %+v", identity, self.record)
	}
	requireStoreFile(t, storeOf(t, self.instance, networkId, "evs"), startOverTestFileName, []byte("first synthetic network"))
	if got := readBackend(t, self.backend, networkFilePath(networkId, startOverTestFilePath)); !bytes.Equal(got, self.sealedFile) {
		t.Error("the old device's file changed")
	}
}

func (self *takeBackTestWorld) requireClientsRemoved(t *testing.T, clientIds ...Id) {
	t.Helper()
	self.api.stateLock.Lock()
	defer self.api.stateLock.Unlock()
	if !slices.Equal(self.api.removed, clientIds) {
		t.Fatalf("removed clients %v, want %v", self.api.removed, clientIds)
	}
}

// The client of the login numbered i, the old device's own being 0.
func (self *takeBackTestWorld) clientId(i int) Id {
	self.api.stateLock.Lock()
	defer self.api.stateLock.Unlock()
	return self.api.clients[i]
}

// The new device stands as before the act, with its client and its files, and the old one's files beside it.
func (self *takeBackTestWorld) requireStillReplaced(t *testing.T, newSidecarId Id) {
	t.Helper()
	record, recorded := self.sidecar.networkRecordOf(self.api.networkId)
	if !recorded || record.SidecarId != newSidecarId {
		t.Fatalf("the record %+v, want the new device %s", record, newSidecarId)
	}
	retained, kept := self.instance.retainedStartOverNetwork(self.api.networkId)
	if !kept || !retained.ReplacementCommitted || retained.Returning || retained.OldSidecarId != self.oldSidecarId {
		t.Fatalf("the receipt %+v", retained)
	}
	self.requireRetained(t)
	self.requireClientsRemoved(t)
	if _, err := loadSidecarByJwt(self.instance.secrets(self.api.networkId, sidecarCoreSecretsNamespace)); err != nil {
		t.Fatal(err)
	}
}

// Before the new device's login and after it, with the recovery code and with the pass, the old device comes back as it
// was, and stays through a restart. The new device's client goes, and the other network keeps its own loss until its act.
func TestAStartOverIsTakenBack(t *testing.T) {
	for name, c := range map[string]struct {
		login  bool
		secret func(world *takeBackTestWorld) *SidecarKeptDeviceSecret
	}{
		"before the login, the code": {secret: (*takeBackTestWorld).code},
		"before the login, the pass": {secret: (*takeBackTestWorld).pass},
		"after the login, the code":  {login: true, secret: (*takeBackTestWorld).code},
		"after the login, the pass":  {login: true, secret: (*takeBackTestWorld).pass},
	} {
		t.Log(name)
		func() {
			world := newStartedOverTestWorld(t, c.login)
			world.restart(t)
			if c.login {
				awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOffline, 1))
				world.install(t)
			} else {
				awaitSidecarStatus(t, world.sidecar, startOverTestWaiting)
			}
			kept := world.sidecar.KeptDevices()
			if len(kept) != 1 || kept[0].OldSidecarId != world.oldSidecarId || kept[0].RetainedAtMillis == 0 || !kept[0].CodeOpens || !kept[0].PassOpens {
				t.Fatalf("kept: %+v", kept)
			}
			if err := world.takeBack(t, c.secret(world)); err != nil {
				t.Fatal(err)
			}
			world.requireBack(t)
			if c.login {
				world.requireClientsRemoved(t, world.clientId(1))
			} else {
				world.requireClientsRemoved(t)
			}
			requireError(t, world.takeBack(t, c.secret(world)), ErrSidecarStartOverNothingKept)
			_, err := world.sidecar.StartOverAsNewDevice(t.Context(), world.signIn(), SidecarActConfirmed, false)
			requireError(t, err, ErrSidecarStartOverNothingLost)

			world.restart(t)
			world.requireBack(t)
			_, err = world.instance.keychainFor(otherTestNetworkId)
			requireError(t, err, ErrSidecarKeystoreLost)
			if err := world.instance.UnlockLostNetworks(testPass); err != nil {
				t.Fatal(err)
			}
			requireStoreFile(t, storeOf(t, world.instance, otherTestNetworkId, "evs"), startOverTestFileName, []byte("second synthetic network"))
			requireNoLostKey(t, world.instance)
			world.requireBack(t)
		}()
	}
}

// Whoever is not the person, and whatever does not open the old device's keys, changes nothing. A wrong code or pass counts
// as any other wrong one, and past the limit the right one waits too.
func TestTakingAStartOverBackRefuses(t *testing.T) {
	world := newStartedOverTestWorld(t, false)
	before := backendSnapshot(t, world.backend)
	act := func(secret *SidecarKeptDeviceSecret, signIn SidecarSignIn, origin SidecarActOrigin, harnessAncestor bool) error {
		_, err := world.sidecar.TakeBackStartOver(t.Context(), secret, signIn, origin, harnessAncestor)
		return err
	}
	for _, origin := range []SidecarActOrigin{SidecarActMcp, SidecarActHook, SidecarActUnconfirmed} {
		requireError(t, act(world.code(), world.signIn(), origin, false), ErrSidecarActMode)
	}
	requireError(t, act(world.code(), world.signIn(), SidecarActConfirmed, true), ErrSidecarActMode)
	for _, signIn := range []SidecarSignIn{{MemberId: NewId(), ClientId: NewId()}, {ClientId: world.record.ClientId}, {}} {
		requireError(t, act(world.code(), signIn, SidecarActConfirmed, false), ErrSidecarOtherMember)
		requireError(t, act(world.pass(), signIn, SidecarActConfirmed, false), ErrSidecarOtherMember)
	}
	requireError(t, world.takeBack(t, &SidecarKeptDeviceSecret{RecoveryWords: "sausage " + world.words}), ErrRecoveryCodeWords)
	for _, secret := range []*SidecarKeptDeviceSecret{nil, {}, {RecoveryWords: world.words, Passphrase: testPass}} {
		if err := world.takeBack(t, secret); err == nil {
			t.Error("neither or both of the code and the pass were taken")
		}
	}
	requireSameBackend(t, before, world.backend)

	requireError(t, world.takeBack(t, &SidecarKeptDeviceSecret{RecoveryWords: recoveryUnlockTestWords(t, 0x55)}), ErrRecoveryCopyKey)
	requireOneTryCounted(t, before, world.backend)
	for range world.instance.settings.PassAttemptCount - 1 {
		requireError(t, world.takeBack(t, &SidecarKeptDeviceSecret{Passphrase: []byte("another pass")}), ErrSidecarPassRefused)
	}
	requireError(t, world.takeBack(t, world.pass()), ErrSidecarPassLimited)
	requireError(t, world.takeBack(t, world.code()), ErrSidecarPassLimited)
	awaitSidecarStatus(t, world.sidecar, startOverTestWaiting)
	world.requireRetained(t)
	world.requireClientsRemoved(t)
}

// The new device goes only while the network's log, read to its tip, names it admitted by nobody. The old one comes back
// only while that log doesn't name it revoked.
func TestTakingAStartOverBackAsksTheLog(t *testing.T) {
	world := newStartedOverTestWorld(t, true)
	newSidecarId := world.sidecar.Identity().SidecarId
	requireError(t, world.takeBack(t, world.code()), ErrSidecarStartOverUnchecked)
	world.requireStillReplaced(t, newSidecarId)

	authority := world.install(t)
	fault := errors.New("the log is not reachable")
	authority.fault.Store(&fault)
	requireError(t, world.takeBack(t, world.code()), ErrSidecarStartOverUnchecked)
	world.requireStillReplaced(t, newSidecarId)
	authority.fault.Store(nil)

	authority.admit(world.oldSidecarId, 42)
	requireError(t, world.takeBack(t, world.code()), ErrSidecarStartOverRevoked)
	world.requireStillReplaced(t, newSidecarId)
	authority.admit(world.oldSidecarId, 0)

	// the admission is in the log, and this device learns it by the act's own reading. One revoked since was admitted too
	for _, revokedAt := range []uint64{42, 0} {
		admit := func() { authority.admit(newSidecarId, revokedAt) }
		authority.atRefresh.Store(&admit)
		requireError(t, world.takeBack(t, world.code()), ErrSidecarStartOverAdmitted)
	}
	world.requireClientsRemoved(t)
	awaitSearchState(t, "the old device's files to go", func() bool {
		return world.instance.currentDocument().retainedNetworkIndex(world.api.networkId) < 0
	})
	world.requireRemoved(t)
	requireError(t, world.takeBack(t, world.code()), ErrSidecarStartOverNothingKept)
	if identity := world.sidecar.Identity(); identity == nil || identity.SidecarId != newSidecarId {
		t.Fatalf("the admitted device: %+v", identity)
	}
}

// The world's network on Community, whose store api names holderId's, or where that is nil this device's own.
func (self *takeBackTestWorld) onCommunity(holderId *Id) {
	limits := &self.sidecar.storage
	limits.stateLock.Lock()
	defer limits.stateLock.Unlock()
	limits.limits.limits = &QuotaLimits{Tier: storageTierCommunity}
	limits.limits.networkId = &self.api.networkId
	limits.limits.holderSource = func() (*Id, string, bool) { return holderId, "", holderId != nil }
}

// A new device on Community with a storage of its own and a log that names it alone from the first entry, and a file in it.
func newOwnLogTestWorld(t *testing.T) (world *takeBackTestWorld, authority *startOverTestAuthority, newSidecarId Id) {
	t.Helper()
	world = newStartedOverTestWorld(t, true)
	newSidecarId = world.sidecar.Identity().SidecarId
	if err := world.instance.setStorePlace(world.api.networkId, newSidecarId, newSidecarId); err != nil {
		t.Fatal(err)
	}
	writeStoreFile(t, storeOf(t, world.instance, world.api.networkId, "evs"), "since", []byte("stored since the start over"))
	return world, world.installOwnLog(t, newSidecarId), newSidecarId
}

func (self *takeBackTestWorld) installOwnLog(t *testing.T, sidecarId Id) *startOverTestAuthority {
	t.Helper()
	authority := self.install(t)
	authority.founderId.Store(&sidecarId)
	self.onCommunity(nil)
	authority.admit(sidecarId, 0)
	return authority
}

// installOwnLog for the device before the start over, whose log names its member's recovery code: a device keeps no copy of
// its keys for a code that its log doesn't name.
func (self *takeBackTestWorld) installOldLog(t *testing.T) {
	t.Helper()
	recoveryKeys := testRecoveryKeys(t, takeBackTestCodeFill)
	defer recoveryKeys.Erase()
	if err := self.sidecar.keepRecoveryPublicKey(recoveryKeys.KeySha256(), recoveryKeys.XwingPublicKey()); err != nil {
		t.Fatal(err)
	}
	authority := self.installOwnLog(t, self.oldSidecarId)
	authority.binding.Store(&bridge.RecoveryBindingRow{KeySha256: recoveryKeys.KeySha256()})
	authority.admit(self.oldSidecarId, 0)
}

// Takes the sealed bytes of the device in place as they are after a new U: the rotation seals every file of a network whose
// keys it has in place again, under a new root, with what is in it unchanged. The other network lost its keys with the old
// U, so its file stays as it is.
func (self *takeBackTestWorld) takeResealed(t *testing.T) {
	t.Helper()
	networkId := self.api.networkId
	requireStoreFile(t, storeOf(t, self.instance, networkId, "evs"), startOverTestFileName, []byte("first synthetic network"))
	resealed := readBackend(t, self.backend, networkFilePath(networkId, startOverTestFilePath))
	if bytes.Equal(resealed, self.sealedFile) {
		t.Fatal("a new U left the device's file under its old root")
	}
	self.sealedFile = resealed
	if got := readBackend(t, self.backend, networkFilePath(otherTestNetworkId, startOverTestFilePath)); !bytes.Equal(got, self.otherFile) {
		t.Fatal("a new U changed the file of a network whose keys are lost")
	}
}

// On Community a device that logs in starts a log of its own, which names it from the first entry. Nobody let it in, so the
// old device's files stay and it comes back, while nobody else uses that log. On a hosted store the log is the network's
// one, and a device that started it is not taken out of it. A storage beside the old one's leaves that one where it is,
// whoever joins (owner decision 1245).
func TestTakingAStartOverBackFromTheNewDevicesOwnLog(t *testing.T) {
	world := newStartedOverTestWorld(t, true)
	newSidecarId := world.sidecar.Identity().SidecarId
	authority := world.install(t)
	authority.founderId.Store(&newSidecarId)
	authority.admit(newSidecarId, 0)
	requireError(t, world.takeBack(t, world.code()), ErrSidecarStartOverAdmitted)
	if kept := world.sidecar.KeptDevices(); len(kept) != 0 {
		t.Errorf("offered on a hosted store: %+v", kept)
	}
	world.requireStillReplaced(t, newSidecarId)

	world, authority, newSidecarId = newOwnLogTestWorld(t)
	requireOffer := func(state string) {
		t.Helper()
		world.requireStillReplaced(t, newSidecarId)
		if kept := world.sidecar.KeptDevices(); len(kept) != 1 || kept[0].OldSidecarId != world.oldSidecarId || kept[0].Opens || kept[0].SetAside {
			t.Errorf("kept: %+v", kept)
		}
		if got := world.sidecar.DaemonTakeBackState(); got != state {
			t.Errorf("a status says %q, want %q", got, state)
		}
	}
	requireOffer("")
	// another one counts on that storage: neither its admission nor the act takes anything
	authority.shared.Store(true)
	authority.admit(NewId(), 0)
	requireError(t, world.takeBack(t, world.code()), ErrSidecarStartOverShared)
	requireOffer(SidecarTakeBackShared)
	authority.shared.Store(false)
	if err := world.takeBack(t, world.code()); err != nil {
		t.Fatal(err)
	}
	world.requireBackBeside(t, newSidecarId)

	// a new device that went on in the old one's storage takes what is left of that one with its admission, as ever
	world = newStartedOverTestWorld(t, true)
	newSidecarId = world.sidecar.Identity().SidecarId
	authority = world.installOwnLog(t, newSidecarId)
	world.requireStillReplaced(t, newSidecarId)
	authority.founderId.Store(nil)
	authority.admit(NewId(), 0)
	awaitSearchState(t, "the old device's files to go", func() bool {
		return world.instance.currentDocument().retainedNetworkIndex(world.api.networkId) < 0
	})
	world.requireRemoved(t)
}

// The two devices, each with what it stored: the person goes to the old one with its code or its pass, and from then on to
// the one or the other by their word alone, across restarts and a new U. Neither loses a file or its client, and nothing of
// one is in the other.
func TestGoingBackAndForthLosesNothing(t *testing.T) {
	for name, secret := range map[string]func(world *takeBackTestWorld) *SidecarKeptDeviceSecret{
		"the code": (*takeBackTestWorld).code, "the pass": (*takeBackTestWorld).pass,
	} {
		t.Log(name)
		world, _, newSidecarId := newOwnLogTestWorld(t)
		networkId := world.api.networkId
		newRecord, _ := world.sidecar.networkRecordOf(networkId)
		to := func(sidecarId Id) *SidecarKeptDeviceSecret { return &SidecarKeptDeviceSecret{OldSidecarId: sidecarId} }
		// its keys were lost, so the word alone does nothing yet
		requireError(t, world.takeBack(t, to(world.oldSidecarId)), ErrSidecarStartOverNeedsSecret)
		requireError(t, world.goBackTo(t, newSidecarId, to(newSidecarId)), ErrSidecarStartOverNothingKept)
		world.requireStillReplaced(t, newSidecarId)
		if err := world.takeBack(t, secret(world)); err != nil {
			t.Fatal(err)
		}
		for i := range 3 {
			world.requireBackBeside(t, newSidecarId)
			if _, err := readStoreFile(storeOf(t, world.instance, networkId, "evs"), "since"); !errors.Is(err, ErrSidecarStoreAbsent) {
				t.Fatalf("the old device has the new one's file: %v", err)
			}
			switch i {
			case 0:
				world.restart(t)
			case 1:
				if err := world.instance.RotateKeychain(t.Context(), nil); err != nil {
					t.Fatal(err)
				}
				world.takeResealed(t)
			}
			world.awaitDevice(t, world.oldSidecarId)
			world.installOldLog(t)

			_, err := world.sidecar.TakeBackStartOver(t.Context(), to(newSidecarId), SidecarSignIn{MemberId: NewId()}, SidecarActConfirmed, false)
			requireError(t, err, ErrSidecarOtherMember)
			if err := world.goBackTo(t, newSidecarId, to(newSidecarId)); err != nil {
				t.Fatal(err)
			}
			world.awaitDevice(t, newSidecarId)
			if record, _ := world.sidecar.networkRecordOf(networkId); record != newRecord {
				t.Fatalf("the record %+v, want %+v", record, newRecord)
			}
			evs := storeOf(t, world.instance, networkId, "evs")
			requireStoreFile(t, evs, "since", []byte("stored since the start over"))
			if _, err := readStoreFile(evs, startOverTestFileName); !errors.Is(err, ErrSidecarStoreAbsent) {
				t.Fatalf("the new device has the old one's file: %v", err)
			}
			world.requireRetained(t)
			// the old device is under the U in use by now, so its person's word is enough for it too
			kept := world.sidecar.KeptDevices()
			if len(kept) != 1 || kept[0].OldSidecarId != world.oldSidecarId || !kept[0].Opens || !kept[0].SetAside || !kept[0].CodeOpens {
				t.Fatalf("kept: %+v", kept)
			}
			world.installOwnLog(t, newSidecarId)
			if err := world.takeBack(t, to(world.oldSidecarId)); err != nil {
				t.Fatal(err)
			}
		}
		if tries := world.instance.currentDocument().PassAttemptMillis; len(tries) != 0 {
			t.Errorf("%d tries counted", len(tries))
		}
	}
}

// The cloud computers a new device made are listed and stopped with what its own keychain keeps, and its servers with its
// own log. The act waits until they are gone, and changes nothing before.
func TestTakingAStartOverBackLeavesNoMachineBehind(t *testing.T) {
	world := newStartedOverTestWorld(t, true)
	networkId, newSidecarId, stackId := world.api.networkId, world.sidecar.Identity().SidecarId, NewId()
	authority := world.installOwnLog(t, newSidecarId)
	credentials := NewCloudCredentialStore(world.instance.secrets(networkId, sidecarCoreSecretsNamespace))
	if err := credentials.Put(&CloudCredential{Cloud: CloudGcp, StackId: stackId, Account: "synthetic-project", Region: "synthetic-region"}); err != nil {
		t.Fatal(err)
	}
	before := readBackend(t, world.backend, stateJsonPath)
	refused := func() {
		t.Helper()
		requireError(t, world.takeBack(t, world.code()), ErrSidecarStartOverMachines)
		requireError(t, world.takeBack(t, &SidecarKeptDeviceSecret{Passphrase: []byte("another pass")}), ErrSidecarStartOverMachines)
		world.requireStillReplaced(t, newSidecarId)
		if !bytes.Equal(readBackend(t, world.backend, stateJsonPath), before) {
			t.Error("sidecar.json changed, or a try was counted")
		}
	}
	refused()
	if state := world.sidecar.DaemonTakeBackState(); state != SidecarTakeBackMachines {
		t.Errorf("a status says %q", state)
	}
	if err := credentials.Delete(stackId); err != nil {
		t.Fatal(err)
	}
	authority.tagged.Store(true)
	refused()
	// in the network's own log, which another device started, such a machine is still the old device's to stop
	func() {
		authority.stateLock.Lock()
		defer authority.stateLock.Unlock()
		delete(authority.sidecars, newSidecarId)
	}()
	authority.founderId.Store(nil)
	if err := world.takeBack(t, world.code()); err != nil {
		t.Fatal(err)
	}
	world.requireBack(t)
}

// A network that was started over has given its runs' keys up until its new device is there, so whoever asks for a person's
// own act meanwhile is told from an agent by the programs above it, as while a keychain is locked.
func TestTheRunsOfANetworkThatStartsOverDoNotRead(t *testing.T) {
	world := newStartedOverTestWorld(t, false)
	if !world.sidecar.RunsUnreadable(ErrSidecarStoreFailed) {
		t.Error("a person at a computer that starts over is an agent")
	}
	if world.sidecar.RunsUnreadable(ErrProcessUnknown) {
		t.Error("a caller whose process doesn't read is a person")
	}
	world.login(t)
	if world.sidecar.RunsUnreadable(ErrSidecarStoreFailed) {
		t.Error("a run file that doesn't open in an open keychain leaves the caller to the names")
	}
}

// The new device waits to be let in, so it has no key to verify the network's log with. It reads that log to its end, and
// what the log names is what counts: the old device comes back while nobody let the new one in, and not once it was revoked.
func TestTakingAStartOverBackWhileTheNewDeviceWaits(t *testing.T) {
	world := newStartedOverTestWorld(t, true)
	newSidecarId := world.sidecar.Identity().SidecarId
	net := newTestConfigNet(t)
	old := net.device("the old device", net.ownerMemberId)
	old.sidecarId = world.oldSidecarId
	net.admitDevice(net.owner, old, 0)
	projection := newTestConfigProjection(net)
	client := newTestJoiningClient(t, net, projection, newTestConfigClientStore(), &identityTestClock{current: time.UnixMilli(net.timeMs)})
	world.sidecar.configFollower.Store(&SidecarConfigFollower{state: NewMonitorValue(SidecarConfigFollowerCatchingUp), client: client})
	if err := world.sidecar.ReadNetworkLog(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := world.sidecar.TakeBackRefusal(); err != nil {
		t.Errorf("a page of a device that waits: %v", err)
	}

	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(old, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	client.ReceiveNotice(PushNotice{Topic: PushTopicTeam, Version: net.n})
	requireError(t, world.takeBack(t, world.code()), ErrSidecarStartOverUnchecked)
	world.requireStillReplaced(t, newSidecarId)
	projection.publish(net)
	requireError(t, world.takeBack(t, world.code()), ErrSidecarStartOverRevoked)
	world.requireStillReplaced(t, newSidecarId)

	added := net.device("the new device", net.ownerMemberId)
	added.sidecarId = newSidecarId
	net.admitDevice(net.owner, added, 0)
	projection.publish(net)
	requireError(t, world.takeBack(t, world.code()), ErrSidecarStartOverAdmitted)
	world.requireStillReplaced(t, newSidecarId)
}

// An authority of a later build that says whose log it reads, and nothing of the machines in it.
type takeBackUntellingAuthority struct {
	SidecarAuthority
	founderId Id
}

func (self *takeBackUntellingAuthority) foundedAlone(sidecarId Id) bool {
	return self.founderId == sidecarId
}

// Where nobody can say whether the new device's own log names a server, the act waits as it does for an unread log: a log
// not read, and an authority that doesn't answer at all.
func TestTakingAStartOverBackInDoubtOfMachines(t *testing.T) {
	world, authority, newSidecarId := newOwnLogTestWorld(t)
	authority.taggedUnread.Store(true)
	requireError(t, world.takeBack(t, world.code()), ErrSidecarStartOverUnchecked)
	world.requireStillReplaced(t, newSidecarId)
	if state := world.sidecar.DaemonTakeBackState(); state != SidecarTakeBackUnchecked {
		t.Errorf("a status says %q", state)
	}

	remove := world.sidecar.InstallAuthority(&takeBackUntellingAuthority{SidecarAuthority: authority.testActAuthority, founderId: newSidecarId})
	requireError(t, world.takeBack(t, world.code()), ErrSidecarStartOverUnchecked)
	world.requireStillReplaced(t, newSidecarId)
	remove()

	authority.taggedUnread.Store(false)
	defer world.sidecar.InstallAuthority(authority)()
	if err := world.takeBack(t, world.code()); err != nil {
		t.Fatal(err)
	}
	world.requireBackBeside(t, newSidecarId)
}

// Why the act waits: brought back past the new device's cloud computer, the old one lists none and holds no key that
// could stop it.
func TestTheOldDeviceKnowsNoCloudComputerOfTheNewOne(t *testing.T) {
	world := newStartedOverTestWorld(t, true)
	networkId, stackId := world.api.networkId, NewId()
	cloud := func() (*CloudCredentialStore, *CloudKeyring) {
		secrets := world.instance.secrets(networkId, sidecarCoreSecretsNamespace)
		keyring, err := NewCloudKeyring(&CloudKeyringArgs{Secrets: secrets, Now: world.instance.now})
		if err != nil {
			t.Fatal(err)
		}
		return NewCloudCredentialStore(secrets), keyring
	}
	credentials, keyring := cloud()
	if err := credentials.Put(&CloudCredential{Cloud: CloudGcp, StackId: stackId, Account: "synthetic-project", Region: "synthetic-region"}); err != nil {
		t.Fatal(err)
	}
	if _, err := keyring.Signer(stackId, true); err != nil {
		t.Fatal(err)
	}
	newSidecarId := world.sidecar.Identity().SidecarId
	closeStartOverTestSidecar(t, world.sidecar)
	kept, err := world.instance.openKeptDevice(networkId, world.code(), world.signIn())
	if err != nil {
		t.Fatal(err)
	}
	defer kept.opened.close()
	if _, err := world.instance.dropReplacement(networkId, newSidecarId, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := world.instance.returnKeptDevice(kept, nil, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	world.sidecar = world.newSidecar(t, &networkId, world.api)
	world.requireBack(t)
	credentials, keyring = cloud()
	if stackIds, err := credentials.StackIds(); err != nil || len(stackIds) != 0 {
		t.Errorf("the old device lists %v, %v", stackIds, err)
	}
	if _, err := keyring.Signer(stackId, false); !errors.Is(err, ErrCloudKeyAbsent) {
		t.Errorf("the old device's key for it: %v", err)
	}
}

// Where only the old device held the network's store, the log went with its keys: nobody can have let the new one in, and
// nothing is left to ask. With another holder it waits until that one answers.
func TestTakingAStartOverBackWhereTheLogWasTheOldDevices(t *testing.T) {
	world := newStartedOverTestWorld(t, true)
	newSidecarId, holderId := world.sidecar.Identity().SidecarId, NewId()
	world.onCommunity(&holderId)
	requireError(t, world.takeBack(t, world.code()), ErrSidecarStartOverUnchecked)
	world.requireStillReplaced(t, newSidecarId)
	world.onCommunity(&world.oldSidecarId)
	if err := world.takeBack(t, world.code()); err != nil {
		t.Fatal(err)
	}
	world.requireBack(t)
}

// Who is alone in a log that they started: agents and servers of theirs are no other device, and another device is, one
// revoked since included.
func TestADeviceIsAloneInItsOwnLog(t *testing.T) {
	net := newTestConfigNet(t)
	ownerId := net.owner.sidecarId
	other := net.device("another device", net.ownerMemberId)
	require := func(when string, want bool) {
		t.Helper()
		if got := net.log.State().foundedAlone(ownerId); got != want {
			t.Errorf("%s: %t, want %t", when, got, want)
		}
		if net.log.State().foundedAlone(other.sidecarId) {
			t.Errorf("%s: a device that did not start the log", when)
		}
	}
	// who counts on the storage now, which one that was revoked doesn't any more
	requireShared := func(when string, want bool) {
		t.Helper()
		if state := net.log.State(); state.usedByOthers(ownerId) != want || !state.founded(ownerId) || state.founded(other.sidecarId) {
			t.Errorf("%s: used by others %t, want %t, the starter's %t, the other's %t", when, state.usedByOthers(ownerId), want,
				state.founded(ownerId), state.founded(other.sidecarId))
		}
	}
	require("after the genesis", true)
	requireShared("after the genesis", false)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(other, nil, false, 0, 0))
	require("with another device", false)
	requireShared("with another device", true)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(other, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	require("with one revoked", false)
	requireShared("with one revoked", false)
	if none := (*ConfigState)(nil); none.foundedAlone(ownerId) || none.founded(ownerId) || none.usedByOthers(ownerId) {
		t.Error("alone in no log")
	}

	net = newTestConfigNet(t)
	program := net.device("a program of theirs", net.ownerMemberId)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(program, nil, true, net.timeMs+testConfigHourMs, 0))
	require("with an ephemeral one", true)
	requireShared("with an ephemeral one", false)
	requireTagged := func(when string, want bool) {
		t.Helper()
		if got, read := net.log.State().hasTaggedDevices(); got != want || !read {
			t.Errorf("%s: a tagged device: %t, read %t, want %t", when, got, read, want)
		}
	}
	requireTagged("with an ephemeral one", false)
	tagId := testConfigId("servers")
	net.withTagOwner(tagId, net.ownerMemberId)
	for _, label := range []string{"a server", "another server"} {
		server := net.device(label, Id{})
		net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(server, []Id{tagId}, false, net.timeMs+testConfigHourMs, 0))
		require("with "+label, true)
		requireTagged("with "+label, true)
		if label == "a server" {
			net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(server, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
			requireTagged("with one revoked", false)
		}
	}
	net.wait(2 * testConfigHourMs)
	later := net.device("a later program of theirs", net.ownerMemberId)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(later, nil, true, net.timeMs+testConfigHourMs, 0))
	requireTagged("with one past its end", false)
	if tagged, read := (*ConfigState)(nil).hasTaggedDevices(); tagged || read {
		t.Errorf("no log says %t, read %t", tagged, read)
	}
}

// A new device whose client api does not remove stays whole, so the next try begins again. One whose client is gone there
// is no reason to wait.
func TestTakingAStartOverBackWithoutTheApi(t *testing.T) {
	refuse := func(world *takeBackTestWorld, refusal *testApiRefusal) {
		world.api.stateLock.Lock()
		defer world.api.stateLock.Unlock()
		world.api.removeRefusal = refusal
	}
	world := newStartedOverTestWorld(t, true)
	world.install(t)
	newSidecarId := world.sidecar.Identity().SidecarId
	for _, status := range []int{http.StatusServiceUnavailable, http.StatusTooManyRequests} {
		refuse(world, &testApiRefusal{status: status, code: "synthetic"})
		if err := world.takeBack(t, world.code()); err == nil {
			t.Fatal("the old device came back beside the new one's client")
		}
		world.requireStillReplaced(t, newSidecarId)
		world.awaitDevice(t, newSidecarId)
	}
	refuse(world, nil)
	if err := world.takeBack(t, world.code()); err != nil {
		t.Fatal(err)
	}
	world.requireBack(t)
	world.requireClientsRemoved(t, world.clientId(1))

	world = newStartedOverTestWorld(t, true)
	world.install(t)
	refuse(world, &testApiRefusal{status: http.StatusForbidden, code: "synthetic"})
	if err := world.takeBack(t, world.pass()); err != nil {
		t.Fatal(err)
	}
	world.requireBack(t)
}

// The new device lost its keys too and was started over: what was kept of the first stays beside it. Its code brings the
// first back, and the second, which nothing opens, stays kept until the first one's own admission is read.
func TestTakingTheFirstOfTwoStartOversBack(t *testing.T) {
	world := newStartedOverTestWorld(t, true)
	networkId, secondSidecarId := world.api.networkId, world.sidecar.Identity().SidecarId
	secondRecord, _ := world.sidecar.networkRecordOf(networkId)
	world.close(t)
	world.keyStore.lose()
	world.openWith(t, &networkId, nil, ErrSidecarKeystoreLost)
	awaitSidecarStatus(t, world.sidecar, startOverTestLost)
	// a device whose keys are gone reads no log, so nobody can say whether it was let in
	requireError(t, world.takeBack(t, world.code()), ErrSidecarKeystoreLost)

	result, err := world.sidecar.StartOverAsNewDevice(t.Context(), world.signIn(), SidecarActConfirmed, false)
	if err != nil || result.OldSidecarId != secondSidecarId {
		t.Fatalf("the second start over: %+v, %v", result, err)
	}
	world.requireRetained(t)
	if pending := world.instance.PendingStartOverNetworks(); len(pending) != 1 || pending[0].OldSidecarId != secondSidecarId {
		t.Fatalf("pending = %+v", pending)
	}
	world.login(t)
	world.install(t)
	if kept := world.sidecar.KeptDevices(); len(kept) != 1 || kept[0].OldSidecarId != world.oldSidecarId {
		t.Fatalf("kept: %+v", kept)
	}
	if err := world.takeBack(t, world.code()); err != nil {
		t.Fatal(err)
	}
	secondPath := (sidecarRetainedNetwork{NetworkId: networkId, OldSidecarId: secondSidecarId}).path()
	for range 2 {
		world.awaitDevice(t, world.oldSidecarId)
		requireStoreFile(t, storeOf(t, world.instance, networkId, "evs"), startOverTestFileName, []byte("first synthetic network"))
		retained, ok := world.instance.retainedStartOverNetwork(networkId)
		if !ok || retained.OldSidecarId != secondSidecarId || !retained.ReplacementCommitted || retained.Record != secondRecord {
			t.Fatalf("the second one's receipt %+v", retained)
		}
		if entries, err := world.backend.List(secondPath + "/"); err != nil || len(entries) == 0 {
			t.Fatalf("the second device's files: %v, %v", entries, err)
		}
		world.restart(t)
	}
	world.awaitDevice(t, world.oldSidecarId)
	world.install(t).admit(world.oldSidecarId, 0)
	awaitSearchState(t, "the second device's files to go", func() bool {
		return world.instance.currentDocument().retainedNetworkIndex(networkId) < 0
	})
	if entries, err := world.backend.List(secondPath + "/"); err != nil || len(entries) != 0 {
		t.Fatalf("the second device's files: %v, %v", entries, err)
	}
	world.requireBack(t)
}

// A folder that an earlier build moved aside: its receipt holds no record of the old device, and at a login it was meant to
// go. It comes back as well, and it goes at the new device's admission with the sealed receipt that build left.
func TestTakingAStartOverOfAnEarlierBuildBack(t *testing.T) {
	newWorld := func(t *testing.T, login bool, named bool) *takeBackTestWorld {
		t.Helper()
		world := newStartedOverTestWorld(t, login)
		networkId := world.api.networkId
		if login {
			if err := world.instance.secrets(networkId, sidecarCoreSecretsNamespace).Put(startOverReceiptName, world.oldSidecarId[:]); err != nil {
				t.Fatal(err)
			}
		}
		world.restartOn(t, func(document *sidecarStateDocument) {
			retained := &document.RetainedNetworks[document.retainedNetworkIndex(networkId)]
			retained.Record = SidecarNetworkRecord{}
			if !named {
				retained.MemberId = Id{}
			}
		})
		if bytes.Contains(readBackend(t, world.backend, stateJsonPath), []byte(`"record"`)) {
			t.Fatal("the receipt still holds a record")
		}
		if login {
			awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOffline, 1))
		} else {
			awaitSidecarStatus(t, world.sidecar, startOverTestWaiting)
		}
		return world
	}
	for name, c := range map[string]struct {
		login bool
		// the receipt names its person
		named bool
	}{
		"before the login":            {named: true},
		"after the login":             {login: true, named: true},
		"a receipt that names nobody": {},
		"nobody, and after the login": {login: true},
	} {
		t.Log(name)
		func() {
			world := newWorld(t, c.login, c.named)
			world.install(t)
			// the old device's own token says whose it is
			_, err := world.sidecar.TakeBackStartOver(t.Context(), world.code(), SidecarSignIn{MemberId: NewId()}, SidecarActConfirmed, false)
			if !errors.Is(err, ErrSidecarOtherMember) && !errors.Is(err, ErrRecoveryCopyKey) {
				t.Fatalf("another member's try: %v", err)
			}
			if err := world.takeBack(t, world.code()); err != nil {
				t.Fatal(err)
			}
			record, _ := world.sidecar.networkRecordOf(world.api.networkId)
			if record.ConnectInstanceId == (Id{}) || record.ConnectInstanceId == world.record.ConnectInstanceId {
				t.Fatalf("the connect instance id %s", record.ConnectInstanceId)
			}
			want := world.record
			want.ConnectInstanceId = record.ConnectInstanceId
			if !c.named {
				want.MemberId = Id{}
			}
			if record != want {
				t.Fatalf("the record %+v, want %+v", record, want)
			}
			world.record = record
			world.requireBack(t)
			world.restart(t)
			world.requireBack(t)
		}()
	}

	world := newWorld(t, true, true)
	world.requireRetained(t)
	world.install(t).admit(world.sidecar.Identity().SidecarId, 0)
	awaitSearchState(t, "the sealed receipt to go", func() bool {
		_, err := world.instance.secrets(world.api.networkId, sidecarCoreSecretsNamespace).Get(startOverReceiptName)
		return errors.Is(err, ErrSidecarStoreAbsent)
	})
	world.requireRemoved(t)
}

// What cannot come back is not offered, and the act on it says why: a folder without its keys, and a copy on another
// machine, whose old device still runs where it was.
func TestAStartOverThatCannotBeTakenBack(t *testing.T) {
	world := &takeBackTestWorld{startOverTestWorld: newStartOverTestWorld(t), words: recoveryUnlockTestWords(t, takeBackTestCodeFill)}
	requireError(t, world.takeBack(t, world.code()), ErrSidecarStartOverNothingKept)
	world.confirm(t)
	if kept := world.sidecar.KeptDevices(); len(kept) != 0 {
		t.Errorf("a folder without its keychain.wrap is offered: %+v", kept)
	}
	requireError(t, world.takeBack(t, world.code()), ErrRecoveryCopyAbsent)
	requireError(t, world.takeBack(t, world.pass()), ErrSidecarStartOverNoPass)
	world.requireRetained(t)

	world = newStartedOverTestWorld(t, false)
	world.restartOn(t, func(document *sidecarStateDocument) { document.RetainedNetworks[0].Record.ReplaceRequired = true })
	awaitSidecarStatus(t, world.sidecar, startOverTestWaiting)
	requireError(t, world.takeBack(t, world.code()), ErrSidecarRestored)
	world.requireRetained(t)
}

// The person bought a plan that stores on the service, nothing was moved off this device yet, and then its keys were lost.
// The new device starts the service's log and lets another one in, which is an admission as any other: the old device's keys,
// its files and its storage stay all the same, through a restart too, and both are listed. With no storage here they go.
func TestAnAdmissionOnAHostedPlanLeavesAStorageThatWasNeverMoved(t *testing.T) {
	for _, stored := range []bool{true, false} {
		world := newStartedOverTestWorld(t, true)
		newSidecarId := world.sidecar.Identity().SidecarId
		storeName := storePlaceName(world.api.networkId, Id{})
		file := filepath.Join(world.backend.directory, storeTreeName, storeName, "seg", "object")
		if stored {
			if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(file, []byte("before the purchase"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if err := world.sidecar.updateStorageStateRecord(func(state *StorageStateRecord) {
			state.LastMode = string(StorageModeHosted)
		}); err != nil {
			t.Fatal(err)
		}
		authority := world.install(t)
		authority.founderId.Store(&newSidecarId)
		authority.admit(newSidecarId, 0)
		world.requireRetained(t)
		authority.shared.Store(true)
		authority.admit(newSidecarId, 0)
		if !stored {
			awaitSearchState(t, "the old device's files to go", func() bool {
				return world.instance.currentDocument().retainedNetworkIndex(world.api.networkId) < 0
			})
			world.requireRemoved(t)
			continue
		}
		awaitSearchState(t, "the old storage to be told apart", func() bool {
			record, _ := world.sidecar.networkRecordOf(world.api.networkId)
			return record.StorePlaceId == newSidecarId
		})
		requireKept := func() {
			t.Helper()
			world.requireRetained(t)
			if kept := world.sidecar.KeptDevices(); len(kept) != 1 || kept[0].OldSidecarId != world.oldSidecarId || !kept[0].CodeOpens || !kept[0].PassOpens {
				t.Fatalf("the devices kept: %+v", kept)
			}
			if kept := world.sidecar.KeptStorage(); len(kept) != 1 || kept[0].OldSidecarId != world.oldSidecarId || kept[0].ByteCount != int64(len("before the purchase")) {
				t.Fatalf("the storage kept: %+v", kept)
			}
			if content, err := os.ReadFile(file); err != nil || string(content) != "before the purchase" {
				t.Fatalf("the old storage holds %q, %v", content, err)
			}
		}
		requireKept()
		world.restart(t)
		world.awaitDevice(t, newSidecarId)
		authority = world.install(t)
		authority.shared.Store(true)
		authority.admit(newSidecarId, 0)
		requireKept()
	}
}

// A storage whose directory can't be read isn't one that is not there: an admission takes nothing then. Once it reads, the
// next wake tells it apart.
func TestAnAdmissionTakesNothingWhileTheStorageHereDoesNotRead(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every directory")
	}
	world := newStartedOverTestWorld(t, true)
	newSidecarId := world.sidecar.Identity().SidecarId
	directory := filepath.Join(world.backend.directory, storeTreeName, storePlaceName(world.api.networkId, Id{}))
	if err := os.MkdirAll(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "object"), []byte("before the purchase"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := world.sidecar.updateStorageStateRecord(func(state *StorageStateRecord) {
		state.LastMode = string(StorageModeHosted)
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(directory, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(directory, 0o700) })
	if there, err := world.instance.storeIsAt(world.api.networkId, Id{}); there || !errors.Is(err, ErrSidecarStoreFailed) {
		t.Fatalf("a directory that doesn't read is there: %t, %v", there, err)
	}
	authority := world.install(t)
	authority.admit(newSidecarId, 0)
	world.sidecar.dropAdmittedStartOver(world.api.networkId)
	world.requireRetained(t)
	if record, _ := world.sidecar.networkRecordOf(world.api.networkId); record.StorePlaceId != (Id{}) || !world.instance.keepsForAdmission(world.api.networkId) {
		t.Fatalf("a place was chosen without reading: %+v", record)
	}
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	world.sidecar.dropAdmittedStartOver(world.api.networkId)
	world.requireRetained(t)
	if record, _ := world.sidecar.networkRecordOf(world.api.networkId); record.StorePlaceId != newSidecarId || world.instance.keepsForAdmission(world.api.networkId) {
		t.Fatalf("the storage reads again and wasn't told apart: %+v", record)
	}
}

// The process stops after each of the act's steps, and the next one finds the new device or the old one, whole. Where the
// act was not done, the person takes the start over back again.
func TestTakingAStartOverBackStoppedAtAnyStep(t *testing.T) {
	for _, login := range []bool{false, true} {
		world := newStartedOverTestWorld(t, login)
		if login {
			world.install(t)
		}
		var imagesLock sync.Mutex
		images := []startOverTestImage{backendSnapshot(t, world.backend)}
		world.backend.afterStep = func() {
			imagesLock.Lock()
			defer imagesLock.Unlock()
			images = append(images, backendSnapshot(t, world.backend))
		}
		if err := world.takeBack(t, world.code()); err != nil {
			t.Fatal(err)
		}
		world.requireBack(t)
		world.close(t)
		seen := map[string]bool{}
		for i, image := range images {
			backend, err := newSidecarOsBackend(t.TempDir(), syncOsDirectory)
			if err != nil {
				t.Fatal(err)
			}
			for path, content := range image {
				if err := writeBackendFile(backend, path, content); err != nil {
					t.Fatal(err)
				}
			}
			stopped := &takeBackTestWorld{record: world.record, words: world.words, startOverTestWorld: &startOverTestWorld{
				backend: &startOverTestBackend{osStoreBackend: backend}, keyStore: world.keyStore, api: world.api,
				oldSidecarId: world.oldSidecarId, retainedPath: world.retainedPath, sealedFile: world.sealedFile, otherFile: world.otherFile,
			}}
			stopped.openWith(t, &world.api.networkId, nil, nil)
			record, recorded := stopped.sidecar.networkRecordOf(world.api.networkId)
			switch {
			case recorded && record.SidecarId == world.oldSidecarId:
				seen["back"] = true
			case recorded:
				seen["the new device"] = true
				stopped.awaitDevice(t, record.SidecarId)
				stopped.install(t)
			default:
				seen["waiting"] = true
				awaitSidecarStatus(t, stopped.sidecar, startOverTestWaiting)
			}
			if !recorded || record.SidecarId != world.oldSidecarId {
				stopped.requireRetained(t)
				if err := stopped.takeBack(t, stopped.code()); err != nil {
					t.Fatalf("after step %d: %v", i, err)
				}
			}
			stopped.requireBack(t)
			stopped.close(t)
		}
		if !seen["back"] || !seen["waiting"] || seen["the new device"] != login {
			t.Fatalf("after a login: %t, the images %v", login, seen)
		}
	}
}

// Once the act is done, files that do not move yet hold the network back and no longer the act: the next start finishes.
func TestTakingAStartOverBackFinishesAtTheNextStart(t *testing.T) {
	world := newStartedOverTestWorld(t, true)
	world.install(t)
	world.backend.failReturn.Store(true)
	if err := world.takeBack(t, world.code()); err != nil {
		t.Fatal(err)
	}
	_, err := world.instance.keychainFor(world.api.networkId)
	requireError(t, err, ErrSidecarStoreFailed)
	requireError(t, world.instance.RotateKeychain(t.Context(), nil), ErrSidecarStoreFailed)
	if kept := world.sidecar.KeptDevices(); len(kept) != 0 {
		t.Errorf("one that is on its way back is offered: %+v", kept)
	}
	world.close(t)
	world.backend.failReturn.Store(false)
	world.openWith(t, &world.api.networkId, nil, nil)
	world.requireBack(t)
}

// The new device of network i as a login commits it, on an instance alone.
func (self *lostKeyTestWorld) enrollNew(t *testing.T, instance *SidecarInstance, i int) {
	t.Helper()
	networkId := self.records[i].NetworkId
	if err := instance.resetStartOverCandidate(networkId); err != nil {
		t.Fatal(err)
	}
	opened, err := instance.createKeychain(networkId)
	if err != nil {
		t.Fatal(err)
	}
	record := SidecarNetworkRecord{
		NetworkId: networkId, ClientId: NewId(), SidecarId: NewId(), ConnectInstanceId: NewId(), Generation: 1, MemberId: testRecoveryMemberId,
	}
	keys, err := newSidecarIdentityKeys(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer keys.erase()
	binding, err := NewSidecarIdentityBinding(&SidecarIdentityBinding{
		NetworkId: networkId, SidecarId: record.SidecarId, ClientId: record.ClientId, Generation: 1, IssuedAt: instance.now(),
	}, keys.identitySeed, keys.clientKeySeed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := persistSidecarIdentity(opened.secrets(sidecarCoreSecretsNamespace), keys, binding); err != nil {
		t.Fatal(err)
	}
	if err := instance.commitNetworkRecord(record, false, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
}

// The act's own writes on an instance alone, with the client's removal between them left out.
func (self *lostKeyTestWorld) takeBack(instance *SidecarInstance, i int, secret *SidecarKeptDeviceSecret) error {
	networkId := self.records[i].NetworkId
	kept, err := instance.openKeptDevice(networkId, secret, SidecarSignIn{MemberId: testRecoveryMemberId})
	if err != nil {
		return err
	}
	defer kept.opened.close()
	for _, record := range instance.Networks() {
		if record.NetworkId == networkId && record.SidecarId != self.records[i].SidecarId {
			if _, err := instance.dropReplacement(networkId, record.SidecarId, func() error { return nil }); err != nil {
				return err
			}
		}
	}
	return instance.returnKeptDevice(kept, nil, func() error { return nil })
}

// A power cut at any step, in its worst case and its best: the next start reads the start over with everything that takes
// it back, or the old device, and nothing between them. The other network, whose loss waits for its own act, never notices.
func TestTakingAStartOverBackSurvivesAKillAtEveryStep(t *testing.T) {
	for _, c := range []struct {
		name   string
		login  bool
		rotate bool
	}{{name: "before the login"}, {name: "after the login", login: true}, {name: "after a rotation", login: true, rotate: true}} {
		t.Log(c.name)
		func() {
			machine := newCrashWorld(t)
			first := machine.open(machine.keyStore())
			if err := first.Unlock(nil); err != nil {
				t.Fatal(err)
			}
			world := newLostKeyTestWorld(t, first)
			instanceId := first.currentDocument().InstanceId
			first.Close()
			clear(machine.keyStoreItems)
			second := machine.open(machine.keyStore())
			requireError(t, second.Unlock(nil), ErrSidecarKeystoreLost)
			if err := world.startOver(second, 0); err != nil {
				t.Fatal(err)
			}
			if c.login {
				world.enrollNew(t, second, 0)
			}
			if c.rotate {
				if err := second.RotateKeychain(t.Context(), nil); err != nil {
					t.Fatal(err)
				}
			}
			newRecords := second.Networks()
			second.Close()
			machine.reboot(false)
			networkId := world.records[0].NetworkId
			code := &SidecarKeptDeviceSecret{RecoveryWords: world.words[0]}

			forEachKill(t, machine, func(machine *crashWorld) error {
				instance := machine.open(machine.keyStore())
				defer instance.Close()
				if err := instance.Unlock(nil); err != nil {
					return err
				}
				return world.takeBack(instance, 0, code)
			}, func(machine *crashWorld, trace []string, died bool) {
				instance := restartOpen(t, machine, trace)
				// what its agents hadn't saved is the old device's at every step
				requireWorkspaceKept(t, instance, instanceId, world.records[0])
				records := instance.Networks()
				i := slices.IndexFunc(records, func(record SidecarNetworkRecord) bool { return record.NetworkId == networkId })
				if i < 0 || records[i].SidecarId != world.records[0].SidecarId {
					if !died {
						t.Fatal("the unbroken act did not bring the old device back")
					}
					// the new device's record still stands, or the network waits for one as after the start over
					if 0 <= i && !slices.Contains(newRecords, records[i]) || i < 0 && !instance.startOverPending(networkId) {
						t.Fatalf("after %q: %+v", trace, records)
					}
					world.requireLostKeyKeptFor(t, instance, 0)
					if 0 <= i {
						if _, err := instance.keychainFor(networkId); err != nil {
							t.Fatalf("after %q, the new device: %v", trace, err)
						}
					}
					if err := world.takeBack(instance, 0, code); err != nil {
						t.Fatalf("after %q, the act again: %v", trace, err)
					}
				}
				world.requireOpens(t, instance, 0)
				instance.Close()
				instance = restartOpen(t, machine, trace)
				defer instance.Close()
				world.requireOpens(t, instance, 0)
				requireWorkspaceKept(t, instance, instanceId, world.records[0])
				if document := instance.currentDocument(); len(document.RetainedNetworks) != 0 {
					t.Fatalf("after %q, receipts %+v", trace, document.RetainedNetworks)
				}
				for path := range backendSnapshot(t, instance.backend) {
					if strings.HasPrefix(path, startOverTreeName+"/") {
						t.Fatalf("after %q, %s stayed", trace, path)
					}
				}
				world.requireLost(t, instance, 1)
				if err := world.typeCode(instance, 1); err != nil {
					t.Fatalf("after %q, the other network's code: %v", trace, err)
				}
				world.requireOpens(t, instance, 1)
				requireNoLostKey(t, instance)
			})
		}()
	}
}

// Two networks of one lost key. One starts over and the other opens by its code or by the pass: the lost key's file stays
// for the first, and its pass still brings that one back. The other network's files do not change through any of it.
func TestTakingBackOneOfTwoNetworksOfOneLostKey(t *testing.T) {
	for name, openOther := range map[string]func(world *lostKeyTestWorld, instance *SidecarInstance) error{
		"the code": func(world *lostKeyTestWorld, instance *SidecarInstance) error { return world.typeCode(instance, 1) },
		"the pass": func(world *lostKeyTestWorld, instance *SidecarInstance) error {
			return instance.UnlockLostNetworks(testPass)
		},
	} {
		t.Log(name)
		func() {
			world, backend, keyStore, _ := newLostKeyTestStore(t, testPass)
			instance := reopenLostKey(t, backend, keyStore, ErrSidecarKeystoreLost)
			if err := world.startOver(instance, 0); err != nil {
				t.Fatal(err)
			}
			if err := openOther(world, instance); err != nil {
				t.Fatal(err)
			}
			world.requireLostKeyKeptFor(t, instance, 0)
			// the pass that is kept for the start over opens no network by itself
			requireError(t, instance.UnlockLostNetworks(testPass), errNothingLost)
			if opens := instance.PassOpensLostNetworks(); len(opens) != 0 {
				t.Errorf("the pass opens %v", opens)
			}
			instance.Close()
			instance = reopenLostKey(t, backend, keyStore, nil)
			world.requireOpens(t, instance, 1)
			pass := &SidecarKeptDeviceSecret{Passphrase: testPass}
			requireError(t, world.takeBack(instance, 1, pass), ErrSidecarStartOverNothingKept)
			if kept := instance.KeptDevices(world.records[1].NetworkId); len(kept) != 0 {
				t.Errorf("kept for the other network: %+v", kept)
			}

			before := backendSnapshot(t, backend)
			if err := world.takeBack(instance, 0, pass); err != nil {
				t.Fatal(err)
			}
			prefix := networkDirectoryPath(world.records[1].NetworkId) + "/"
			for path, content := range backendSnapshot(t, backend) {
				if strings.HasPrefix(path, prefix) && !bytes.Equal(content, before[path]) {
					t.Errorf("%s changed", path)
				}
			}
			for range 2 {
				world.requireOpens(t, instance, 0)
				world.requireOpens(t, instance, 1)
				requireNoLostKey(t, instance)
				instance.Close()
				instance = reopenLostKey(t, backend, keyStore, nil)
			}
		}()
	}
}
