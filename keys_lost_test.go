//go:build !ios_extension && !js

// A lost U (keys_lost.go): each network waits for its own act, a wrong loss costs nothing, and a stop at any write leaves
// either the loss as it was or the finished new state.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"strings"
	"testing"
)

// Two networks of one person's, each with a recovery copy and a file, whose key store then lost every item.
type lostKeyTestWorld struct {
	records []SidecarNetworkRecord
	words   []string
	files   [][]byte
}

// Fills the unlocked instance, which its caller closes.
func newLostKeyTestWorld(t *testing.T, instance *SidecarInstance) *lostKeyTestWorld {
	t.Helper()
	world := &lostKeyTestWorld{}
	for i, networkId := range []Id{testNetworkId, otherTestNetworkId} {
		record, words := recordRecoveryUnlockTestNetwork(t, instance, networkId, byte(0x10+0x40*i))
		record.MemberId = testRecoveryMemberId
		if err := instance.RecordNetwork(record); err != nil {
			t.Fatal(err)
		}
		content := []byte("a file of " + networkId.String())
		writeStoreFile(t, storeOf(t, instance, networkId, "evs"), "file", content)
		world.records, world.words, world.files = append(world.records, record), append(world.words, words), append(world.files, content)
	}
	return world
}

// The same in memory, on a key store that answers what it lost once it is given back.
func newLostKeyTestStore(t *testing.T, passphrase []byte) (*lostKeyTestWorld, SidecarStoreBackend, *fakeKeyStore, func()) {
	t.Helper()
	backend, keyStore := NewSidecarMemoryBackend(), newFakeKeyStore()
	first := newInstanceOn(t, backend, keyStore)
	if err := first.Unlock(passphrase); err != nil {
		t.Fatal(err)
	}
	world := newLostKeyTestWorld(t, first)
	first.Close()
	items := keyStore.snapshot()
	keyStore.lose()
	return world, backend, keyStore, func() {
		for name, value := range items {
			keyStore.PutSecret(name, value)
		}
	}
}

func (self *lostKeyTestWorld) startOver(instance *SidecarInstance, i int) error {
	return instance.ConfirmNewNetworkDevice(self.records[i].NetworkId, SidecarSignIn{MemberId: testRecoveryMemberId, ClientId: NewId()})
}

func (self *lostKeyTestWorld) typeCode(instance *SidecarInstance, i int) error {
	return recoveryUnlockTestSidecar(instance, self.records[i].NetworkId).UnlockWithRecoveryCode(self.words[i], testRecoveryMemberId)
}

// The network opens as the device it was, with its file.
func (self *lostKeyTestWorld) requireOpens(t *testing.T, instance *SidecarInstance, i int) {
	t.Helper()
	identity, err := loadSidecarIdentity(instance.secrets(self.records[i].NetworkId, sidecarCoreSecretsNamespace))
	if err != nil {
		t.Fatalf("network %d: %v", i, err)
	}
	defer identity.keys.erase()
	if identity.identity.SidecarId != self.records[i].SidecarId {
		t.Fatalf("network %d opened as another device", i)
	}
	requireStoreFile(t, storeOf(t, instance, self.records[i].NetworkId, "evs"), "file", self.files[i])
}

func (self *lostKeyTestWorld) requireLost(t *testing.T, instance *SidecarInstance, i int) {
	t.Helper()
	if _, err := instance.keychainFor(self.records[i].NetworkId); !errors.Is(err, ErrSidecarKeystoreLost) {
		t.Fatalf("network %d reads %v", i, err)
	}
}

// No U is given up, and nothing of one is kept.
func requireNoLostKey(t *testing.T, instance *SidecarInstance) {
	t.Helper()
	if lost := instance.currentDocument().LostUnlockGeneration; lost != 0 {
		t.Errorf("every U up to %d still counts as given up", lost)
	}
	if entries, err := instance.backend.List(lostUnlockTreeName + "/"); err != nil || len(entries) != 0 {
		t.Errorf("kept: %v, %v", entries, err)
	}
}

// What the start over of network i moved aside still needs its lost U, which is kept for it whole until the network's log
// admits the new device.
func (self *lostKeyTestWorld) requireLostKeyKeptFor(t *testing.T, instance *SidecarInstance, i int) {
	t.Helper()
	networkId := self.records[i].NetworkId
	if document := instance.currentDocument(); document.LostUnlockGeneration != 1 || document.retainedNetworkIndex(networkId) < 0 {
		t.Errorf("every U up to %d counts as given up, the receipt at %d", document.LostUnlockGeneration, document.retainedNetworkIndex(networkId))
	}
	readBackend(t, instance.backend, lostUnlockPath(1))
	kept := instance.KeptDevices(networkId)
	if len(kept) != 1 || kept[0].OldSidecarId != self.records[i].SidecarId || !kept[0].CodeOpens {
		t.Errorf("kept: %+v", kept)
	}
}

// Opens the instance as a restart does, with want as its unlock's answer.
func reopenLostKey(t *testing.T, backend SidecarStoreBackend, keyStore SidecarKeyStore, want error) *SidecarInstance {
	t.Helper()
	instance := newInstanceOn(t, backend, keyStore)
	if err := instance.Unlock(nil); !errors.Is(err, want) {
		t.Fatalf("the unlock answered %v, want %v", err, want)
	}
	return instance
}

// Until the person acts nothing changes. Their act on one network brings the instance back and leaves the other's loss, its
// files byte for byte as they were, through restarts, until that one's own act.
func TestALostKeyIsMendedOneNetworkAtATime(t *testing.T) {
	for _, act := range []struct {
		name string
		do   func(world *lostKeyTestWorld, instance *SidecarInstance, i int) error
	}{
		{name: "start over", do: (*lostKeyTestWorld).startOver},
		{name: "recovery code", do: (*lostKeyTestWorld).typeCode},
	} {
		t.Log(act.name)
		func() {
			world, backend, keyStore, _ := newLostKeyTestStore(t, testPass)
			before := backendSnapshot(t, backend)
			instance := reopenLostKey(t, backend, keyStore, ErrSidecarKeystoreLost)
			requireState(t, instance, SidecarInstanceLost)
			requireSameBackend(t, before, backend)

			if err := act.do(world, instance, 0); err != nil {
				t.Fatal(err)
			}
			requireState(t, instance, SidecarInstanceOpen)
			wrap, err := instance.readUnlockWrap()
			if err != nil || wrap == nil || wrap.generation != 2 || wrap.store == nil || wrap.pass != nil {
				t.Fatalf("the new unlock.wrap %+v, %v", wrap, err)
			}
			if kept := readBackend(t, backend, lostUnlockPath(1)); !bytes.Equal(kept, before[unlockWrapPath]) {
				t.Error("the kept unlock.wrap is not the old one")
			}
			if len(keyStore.snapshot()) != 1 {
				t.Errorf("the key store holds %d items", len(keyStore.snapshot()))
			}
			for range 2 {
				world.requireLost(t, instance, 1)
				prefix := networkDirectoryPath(world.records[1].NetworkId) + "/"
				for path, content := range backendSnapshot(t, backend) {
					if strings.HasPrefix(path, prefix) && !bytes.Equal(content, before[path]) {
						t.Errorf("%s changed", path)
					}
				}
				if instance.startOverPending(world.records[0].NetworkId) {
					if len(instance.Networks()) != 1 {
						t.Errorf("networks %+v", instance.Networks())
					}
				} else {
					world.requireOpens(t, instance, 0)
				}
				instance.Close()
				instance = reopenLostKey(t, backend, keyStore, nil)
			}

			if err := world.typeCode(instance, 1); err != nil {
				t.Fatal(err)
			}
			world.requireOpens(t, instance, 1)
			if act.name == "start over" {
				world.requireLostKeyKeptFor(t, instance, 0)
			} else {
				requireNoLostKey(t, instance)
			}
			instance.Close()
			instance = reopenLostKey(t, backend, keyStore, nil)
			world.requireOpens(t, instance, 1)
			if err := instance.UnlockLostNetworks(testPass); !errors.Is(err, errNothingLost) {
				t.Errorf("the old pass, with nothing left for it: %v", err)
			}
		}()
	}
}

// A store that hands the item out again, as a key ring that came back does: what still names the old U opens as before with
// no press, now or after a restart, and is then under the new one.
func TestALostKeyThatComesBackOpensWhatItOpened(t *testing.T) {
	for _, restart := range []bool{false, true} {
		world, backend, keyStore, giveBack := newLostKeyTestStore(t, nil)
		instance := reopenLostKey(t, backend, keyStore, ErrSidecarKeystoreLost)
		if err := world.typeCode(instance, 0); err != nil {
			t.Fatal(err)
		}
		world.requireLost(t, instance, 1)
		giveBack()
		if restart {
			instance.Close()
			instance = reopenLostKey(t, backend, keyStore, nil)
		}
		world.requireOpens(t, instance, 1)
		world.requireOpens(t, instance, 0)
		requireNoLostKey(t, instance)
		if items := keyStore.snapshot(); len(items) != 1 {
			t.Errorf("restart %t: the key store holds %d items", restart, len(items))
		}
		instance.Close()
		instance = reopenLostKey(t, backend, keyStore, nil)
		world.requireOpens(t, instance, 0)
		world.requireOpens(t, instance, 1)
	}

	// back before anybody acted, it was never lost: the act is refused at its own moment, and all opens
	for _, act := range []func(world *lostKeyTestWorld, instance *SidecarInstance, i int) error{(*lostKeyTestWorld).startOver, (*lostKeyTestWorld).typeCode} {
		world, backend, keyStore, giveBack := newLostKeyTestStore(t, nil)
		instance := reopenLostKey(t, backend, keyStore, ErrSidecarKeystoreLost)
		giveBack()
		before := backendSnapshot(t, backend)
		if err := act(world, instance, 0); !errors.Is(err, errNothingLost) && !errors.Is(err, ErrSidecarRecoveryUnlockUnavailable) {
			t.Errorf("an act with the key back: %v", err)
		}
		requireSameBackend(t, before, backend)
		requireState(t, instance, SidecarInstanceOpen)
		world.requireOpens(t, instance, 0)
		world.requireOpens(t, instance, 1)
	}
}

// The pass that a lost U had still opens what was under it, at the pass's own count, after the new U is there.
func TestThePassOpensWhatItsLostKeyLeft(t *testing.T) {
	world, backend, keyStore, _ := newLostKeyTestStore(t, testPass)
	instance := reopenLostKey(t, backend, keyStore, ErrSidecarKeystoreLost)
	requireError(t, instance.UnlockLostNetworks(testPass), ErrSidecarKeystoreLost)
	if err := world.startOver(instance, 0); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		requireError(t, instance.UnlockLostNetworks([]byte("another pass")), ErrSidecarPassRefused)
	}
	if attempts := instance.currentDocument().PassAttemptMillis; len(attempts) != 2 {
		t.Errorf("%d tries counted", len(attempts))
	}
	world.requireLost(t, instance, 1)
	if err := instance.UnlockLostNetworks(testPass); err != nil {
		t.Fatal(err)
	}
	world.requireOpens(t, instance, 1)
	world.requireLostKeyKeptFor(t, instance, 0)
	if attempts := instance.currentDocument().PassAttemptMillis; len(attempts) != 0 {
		t.Errorf("the right pass left %d tries", len(attempts))
	}
	instance.Close()
	instance = reopenLostKey(t, backend, keyStore, nil)
	world.requireOpens(t, instance, 1)

	// past the limit the right one is refused too, and one that had no pass has no try
	world, backend, keyStore, _ = newLostKeyTestStore(t, testPass)
	instance = reopenLostKey(t, backend, keyStore, ErrSidecarKeystoreLost)
	if err := world.startOver(instance, 0); err != nil {
		t.Fatal(err)
	}
	for range instance.settings.PassAttemptCount {
		requireError(t, instance.UnlockLostNetworks([]byte("another pass")), ErrSidecarPassRefused)
	}
	requireError(t, instance.UnlockLostNetworks(testPass), ErrSidecarPassLimited)
	world.requireLost(t, instance, 1)

	world, backend, keyStore, _ = newLostKeyTestStore(t, nil)
	instance = reopenLostKey(t, backend, keyStore, ErrSidecarKeystoreLost)
	if err := world.startOver(instance, 0); err != nil {
		t.Fatal(err)
	}
	before := backendSnapshot(t, backend)
	requireError(t, instance.UnlockLostNetworks(testPass), errNothingLost)
	requireSameBackend(t, before, backend)
}

// A state directory made with no key store has its U under the pass alone. A key store that comes later, as a desktop with
// a keyring after `ur` without one, has nothing to lose: the pass is asked for, and no way back is taken.
func TestAPassAloneIsNotLostToAKeyStoreThatComesLater(t *testing.T) {
	for _, status := range []SidecarKeyStoreStatus{SidecarKeyStoreAbsent, SidecarKeyStoreUnsure} {
		backend := NewSidecarMemoryBackend()
		first := newInstanceOn(t, backend, nil)
		if err := first.Unlock(testPass); err != nil {
			t.Fatal(err)
		}
		world := newLostKeyTestWorld(t, first)
		first.Close()

		keyStore := newFakeKeyStore()
		keyStore.readStatus = &status
		before := backendSnapshot(t, backend)
		instance := reopenLostKey(t, backend, keyStore, ErrSidecarStoreLocked)
		requireState(t, instance, SidecarInstanceLocked)
		if !instance.PassOpens() {
			t.Errorf("%v: the pass is not asked for", status)
		}
		requireError(t, world.startOver(instance, 0), ErrSidecarStoreLocked)
		requireError(t, world.typeCode(instance, 0), ErrSidecarStoreLocked)
		requireState(t, instance, SidecarInstanceLocked)
		requireSameBackend(t, before, backend)
		if keyStore.writeCount != 0 {
			t.Errorf("%v: the key store was written", status)
		}
		if err := instance.Unlock(testPass); err != nil {
			t.Fatalf("%v: by the pass: %v", status, err)
		}
		world.requireOpens(t, instance, 0)
		world.requireOpens(t, instance, 1)
		requireNoLostKey(t, instance)
	}
}

// The new U is no exception: lost in its turn, it stays lost until the person acts again, and the first one's network waits
// through both.
func TestASecondLossNeedsThePersonAgain(t *testing.T) {
	world, backend, keyStore, giveBack := newLostKeyTestStore(t, nil)
	instance := reopenLostKey(t, backend, keyStore, ErrSidecarKeystoreLost)
	if err := world.typeCode(instance, 0); err != nil {
		t.Fatal(err)
	}
	instance.Close()
	keyStore.lose()
	before := backendSnapshot(t, backend)
	instance = reopenLostKey(t, backend, keyStore, ErrSidecarKeystoreLost)
	requireState(t, instance, SidecarInstanceLost)
	requireSameBackend(t, before, backend)
	if err := world.typeCode(instance, 0); err != nil {
		t.Fatal(err)
	}
	world.requireOpens(t, instance, 0)
	world.requireLost(t, instance, 1)
	giveBack()
	world.requireOpens(t, instance, 1)
	requireNoLostKey(t, instance)
}

// A rotation passes over a network that waits for its key, and that one opens as before if the key comes back.
func TestRotateLeavesANetworkThatWaitsForItsKey(t *testing.T) {
	world, backend, keyStore, giveBack := newLostKeyTestStore(t, nil)
	instance := reopenLostKey(t, backend, keyStore, ErrSidecarKeystoreLost)
	if err := world.typeCode(instance, 0); err != nil {
		t.Fatal(err)
	}
	waiting := readBackend(t, backend, keychainWrapPath(world.records[1].NetworkId))
	for range 2 {
		if err := instance.RotateKeychain(context.Background(), nil); err != nil {
			t.Fatal(err)
		}
	}
	requireRotationFinished(t, instance, backend, world.records[0].NetworkId)
	if !bytes.Equal(waiting, readBackend(t, backend, keychainWrapPath(world.records[1].NetworkId))) {
		t.Error("the rotation wrote the waiting network's keychain.wrap")
	}
	world.requireLost(t, instance, 1)
	instance.Close()
	giveBack()
	instance = reopenLostKey(t, backend, keyStore, nil)
	world.requireOpens(t, instance, 0)
	world.requireOpens(t, instance, 1)
	requireNoLostKey(t, instance)
}

// U is given up by the network's own person alone, for a loss that stands at that moment: every refusal comes before the
// first write, in the files and in the key store.
func TestALostKeyIsNotGivenUpForARefusedAct(t *testing.T) {
	for _, c := range []struct {
		name    string
		prepare func(t *testing.T, world *lostKeyTestWorld, backend SidecarStoreBackend, keyStore *fakeKeyStore)
		// the store the instance stands on, nil for backend itself
		on     func(backend SidecarStoreBackend) SidecarStoreBackend
		signIn SidecarSignIn
		check  error
		// the network asked for, zero for the first
		networkId Id
		want      error
	}{
		{name: "another member", signIn: SidecarSignIn{MemberId: NewId(), ClientId: NewId()}, want: ErrSidecarOtherMember},
		{name: "nobody", signIn: SidecarSignIn{ClientId: NewId()}, want: ErrSidecarOtherMember},
		{name: "a network that is not here", networkId: NewId(), want: errNothingLost},
		{name: "called off", check: context.Canceled, want: context.Canceled},
		{name: "a store that keeps no lost network", on: func(backend SidecarStoreBackend) SidecarStoreBackend {
			return struct{ SidecarStoreBackend }{SidecarStoreBackend: backend}
		}, want: ErrSidecarStartOverStore},
		{name: "a damaged keychain.wrap", prepare: func(t *testing.T, world *lostKeyTestWorld, backend SidecarStoreBackend, keyStore *fakeKeyStore) {
			if err := writeBackendFile(backend, keychainWrapPath(world.records[0].NetworkId), []byte("damaged")); err != nil {
				t.Fatal(err)
			}
		}, want: ErrSidecarStoreFailed},
		{name: "locked meanwhile", prepare: func(t *testing.T, world *lostKeyTestWorld, backend SidecarStoreBackend, keyStore *fakeKeyStore) {
			keyStore.answer(SidecarKeyStoreLocked)
		}, want: ErrSidecarStoreLocked},
		{name: "failed meanwhile", prepare: func(t *testing.T, world *lostKeyTestWorld, backend SidecarStoreBackend, keyStore *fakeKeyStore) {
			keyStore.answer(SidecarKeyStoreFailed)
		}, want: ErrSidecarStoreFailed},
	} {
		t.Log(c.name)
		func() {
			world, backend, keyStore, _ := newLostKeyTestStore(t, nil)
			on := backend
			if c.on != nil {
				on = c.on(backend)
			}
			instance := reopenLostKey(t, on, keyStore, ErrSidecarKeystoreLost)
			if c.prepare != nil {
				c.prepare(t, world, backend, keyStore)
			}
			before := backendSnapshot(t, backend)
			signIn := c.signIn
			if signIn == (SidecarSignIn{}) {
				signIn = SidecarSignIn{MemberId: testRecoveryMemberId}
			}
			networkId := c.networkId
			if networkId == (Id{}) {
				networkId = world.records[0].NetworkId
			}
			_, err := instance.confirmNewNetworkDevice(networkId, signIn, func() error { return c.check })
			requireError(t, err, c.want)
			requireSameBackend(t, before, backend)
			if len(keyStore.snapshot()) != 0 {
				t.Error("the key store was written")
			}
		}()
	}
}

// An enrollment that never finished stood under the lost U: the next one of that network starts from nothing.
func TestAnUnfinishedEnrollmentUnderALostKeyStartsAnew(t *testing.T) {
	backend, keyStore := NewSidecarMemoryBackend(), newFakeKeyStore()
	first := newInstanceOn(t, backend, keyStore)
	if err := first.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	world := newLostKeyTestWorld(t, first)
	thirdNetworkId := NewId()
	opened, err := first.createKeychain(thirdNetworkId)
	if err != nil {
		t.Fatal(err)
	}
	if err := opened.secrets("identity").Put("seed", []byte("unfinished")); err != nil {
		t.Fatal(err)
	}
	first.Close()
	keyStore.lose()
	instance := reopenLostKey(t, backend, keyStore, ErrSidecarKeystoreLost)
	if err := world.typeCode(instance, 0); err != nil {
		t.Fatal(err)
	}
	enrollTestNetwork(t, instance, thirdNetworkId)
	instance.Close()
	instance = reopenLostKey(t, backend, keyStore, nil)
	seed, err := instance.secrets(thirdNetworkId, "identity").Get("seed")
	if err != nil || string(seed) != "synthetic seed of "+thirdNetworkId.String() {
		t.Fatalf("the new enrollment's seed %q, %v", seed, err)
	}
	world.requireOpens(t, instance, 0)
	world.requireLost(t, instance, 1)
}

// Asking whose a directory is writes nothing, wherever a loss stands in it.
func TestWhoseALostKeysNetworkIsWritesNothing(t *testing.T) {
	world, backend, keyStore, giveBack := newLostKeyTestStore(t, nil)
	networkId := world.records[1].NetworkId
	requireStateMember(t, backend, keyStore, networkId, Id{}, ErrSidecarKeystoreLost)
	// stopped after the mark, before the new U
	instance := reopenLostKey(t, backend, keyStore, ErrSidecarKeystoreLost)
	instance.operationLock.Lock()
	err := instance.editDocumentWithLock(func(document *sidecarStateDocument) error {
		document.LostUnlockGeneration = 1
		return nil
	})
	instance.operationLock.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	instance.Close()
	requireStateMember(t, backend, keyStore, networkId, Id{}, ErrSidecarKeystoreLost)
	instance = reopenLostKey(t, backend, keyStore, nil)
	world.requireLost(t, instance, 0)
	instance.Close()
	requireStateMember(t, backend, keyStore, networkId, Id{}, ErrSidecarKeystoreLost)
	giveBack()
	requireStateMember(t, backend, keyStore, networkId, testRecoveryMemberId, nil)
}

// A power cut at any step of either act, in its worst case and its best: the next start reads the loss as it was or the new
// U, the act goes on from there, and the other network never notices. If the lost item comes back at that moment instead,
// everything that still names it opens.
func TestAnActOnALostKeySurvivesAKillAtEveryStep(t *testing.T) {
	for _, act := range []struct {
		name string
		do   func(world *lostKeyTestWorld, instance *SidecarInstance, i int) error
	}{
		{name: "start over", do: (*lostKeyTestWorld).startOver},
		{name: "recovery code", do: (*lostKeyTestWorld).typeCode},
	} {
		t.Log(act.name)
		func() {
			machine := newCrashWorld(t)
			first := machine.open(machine.keyStore())
			if err := first.Unlock(nil); err != nil {
				t.Fatal(err)
			}
			world := newLostKeyTestWorld(t, first)
			instanceId := first.currentDocument().InstanceId
			first.Close()
			lostItems := maps.Clone(machine.keyStoreItems)
			clear(machine.keyStoreItems)
			machine.reboot(false)
			networkId := world.records[0].NetworkId

			forEachKill(t, machine, func(machine *crashWorld) error {
				instance := machine.open(machine.keyStore())
				defer instance.Close()
				if err := instance.Unlock(nil); !errors.Is(err, ErrSidecarKeystoreLost) {
					return errors.Join(errors.New("the loss reads as something else"), err)
				}
				return act.do(world, instance, 0)
			}, func(machine *crashWorld, trace []string, died bool) {
				back := machine.clone()
				maps.Copy(back.keyStoreItems, lostItems)
				instance := restartOpen(t, back, trace)
				world.requireOpens(t, instance, 1)
				if _, err := instance.keychainFor(networkId); err != nil && !errors.Is(err, ErrSidecarKeystoreLost) && !errors.Is(err, ErrSidecarStoreAbsent) {
					t.Fatalf("after %q, with the key back: %v", trace, err)
				}
				if act.name == "recovery code" {
					world.requireOpens(t, instance, 0)
				}
				instance.Close()

				instance = machine.open(machine.keyStore())
				if err := instance.Unlock(nil); err != nil {
					if !errors.Is(err, ErrSidecarKeystoreLost) || !died || instance.currentDocument().LostUnlockGeneration != 0 {
						t.Fatalf("after %q: %v", trace, err)
					}
				}
				world.requireLost(t, instance, 1)
				// what its agents hadn't saved is the lost device's at every step
				requireWorkspaceKept(t, instance, instanceId, world.records[0])
				_, err := instance.keychainFor(networkId)
				if errors.Is(err, ErrSidecarKeystoreLost) && died {
					if err := act.do(world, instance, 0); err != nil {
						t.Fatalf("after %q, the act again: %v", trace, err)
					}
				} else if err != nil && !(errors.Is(err, ErrSidecarStoreAbsent) && instance.startOverPending(networkId)) {
					t.Fatalf("after %q: %v", trace, err)
				}
				requireState(t, instance, SidecarInstanceOpen)
				instance.Close()
				instance = restartOpen(t, machine, trace)
				defer instance.Close()
				if act.name == "recovery code" {
					world.requireOpens(t, instance, 0)
				} else if !instance.startOverPending(networkId) {
					t.Fatalf("after %q: the start over is not finished", trace)
				}
				world.requireLost(t, instance, 1)
				if err := world.typeCode(instance, 1); err != nil {
					t.Fatalf("after %q, the other network's code: %v", trace, err)
				}
				world.requireOpens(t, instance, 1)
				if act.name == "start over" {
					world.requireLostKeyKeptFor(t, instance, 0)
				} else {
					requireNoLostKey(t, instance)
				}
			})
		}()
	}
}
