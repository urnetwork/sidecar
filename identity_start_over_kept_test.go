//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !ios_extension

// Two devices of one network on one computer, one in place and one kept (owner decision 1245): the change from one to the
// other and a kept one's removal, each stopped at any write.

package sidecar

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// The device set aside in network i goes back to its place, or a lost one comes back by secret, and the one in place is
// kept, on an instance alone.
func (self *lostKeyTestWorld) change(instance *SidecarInstance, i int, secret *SidecarKeptDeviceSecret) error {
	networkId := self.records[i].NetworkId
	kept, err := instance.openKeptDevice(networkId, secret, SidecarSignIn{MemberId: testRecoveryMemberId})
	if err != nil {
		return err
	}
	defer kept.opened.close()
	inPlace, _ := instance.currentDocument().networkRecord(networkId)
	return instance.returnKeptDevice(kept, &sidecarLeavingDevice{sidecarId: inPlace.SidecarId, memberId: testRecoveryMemberId}, func() error { return nil })
}

// A crash world whose first network started over, with a new device in place that has a storage and a file of its own.
func newTwoDevicesTestMachine(t *testing.T) (machine *crashWorld, world *lostKeyTestWorld, newRecord SidecarNetworkRecord) {
	t.Helper()
	machine = newCrashWorld(t)
	first := machine.open(machine.keyStore())
	if err := first.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	world = newLostKeyTestWorld(t, first)
	first.Close()
	clear(machine.keyStoreItems)
	second := machine.open(machine.keyStore())
	defer second.Close()
	requireError(t, second.Unlock(nil), ErrSidecarKeystoreLost)
	if err := world.startOver(second, 0); err != nil {
		t.Fatal(err)
	}
	world.enrollNew(t, second, 0)
	networkId := world.records[0].NetworkId
	record, recorded := second.currentDocument().networkRecord(networkId)
	if !recorded {
		t.Fatal("no new device")
	}
	if err := second.setStorePlace(networkId, record.SidecarId, record.SidecarId); err != nil {
		t.Fatal(err)
	}
	record.StorePlaceId = record.SidecarId
	writeStoreFile(t, storeOf(t, second, networkId, "evs"), "since", []byte("stored since the start over"))
	return machine, world, record
}

// Which of the two is in place, with the other one kept and nothing of the one in the other's files.
func (self *lostKeyTestWorld) requireOneOfTwo(t *testing.T, instance *SidecarInstance, newRecord SidecarNetworkRecord, trace []string) (old bool) {
	t.Helper()
	networkId := newRecord.NetworkId
	record, recorded := instance.currentDocument().networkRecord(networkId)
	kept := instance.KeptDevices(networkId)
	if !recorded || len(kept) != 1 || record != newRecord && record != self.records[0] || kept[0].OldSidecarId == record.SidecarId {
		t.Fatalf("after %q: in place %+v, kept %+v", trace, record, kept)
	}
	identity, err := loadSidecarIdentity(instance.secrets(networkId, sidecarCoreSecretsNamespace))
	if err != nil {
		t.Fatalf("after %q: %v", trace, err)
	}
	identity.keys.erase()
	if identity.identity.SidecarId != record.SidecarId {
		t.Fatalf("after %q the files are not those of the device in place", trace)
	}
	old = record.SidecarId != newRecord.SidecarId
	name, other, content := "since", "file", []byte("stored since the start over")
	if old {
		name, other, content = other, name, self.files[0]
	}
	evs := storeOf(t, instance, networkId, "evs")
	requireStoreFile(t, evs, name, content)
	if _, err := readStoreFile(evs, other); !errors.Is(err, ErrSidecarStoreAbsent) {
		t.Fatalf("after %q the device in place has the other one's file: %v", trace, err)
	}
	return old
}

// A power cut at any step of the change, there and back, after a new U too: the next start reads the one device or the
// other in place, the other one kept beside it, and the person can go to either. The other network never notices.
func TestGoingBackAndForthSurvivesAKillAtEveryStep(t *testing.T) {
	for _, rotate := range []bool{false, true} {
		machine, world, newRecord := newTwoDevicesTestMachine(t)
		networkId := newRecord.NetworkId
		code := &SidecarKeptDeviceSecret{RecoveryWords: world.words[0]}
		toNew := &SidecarKeptDeviceSecret{OldSidecarId: newRecord.SidecarId}
		toOld := &SidecarKeptDeviceSecret{OldSidecarId: world.records[0].SidecarId}
		prepare := func(machine *crashWorld, act func(instance *SidecarInstance) error) {
			t.Helper()
			instance := restartOpen(t, machine, nil)
			defer instance.Close()
			if err := act(instance); err != nil {
				t.Fatal(err)
			}
		}
		if rotate {
			prepare(machine, func(instance *SidecarInstance) error { return instance.RotateKeychain(t.Context(), nil) })
		}
		for _, there := range []bool{true, false} {
			t.Logf("after a new U: %t, there: %t", rotate, there)
			secret := code
			if !there {
				prepare(machine, func(instance *SidecarInstance) error { return world.change(instance, 0, code) })
				if rotate {
					prepare(machine, func(instance *SidecarInstance) error { return instance.RotateKeychain(t.Context(), nil) })
				}
				secret = toNew
			}
			machine.reboot(false)
			seen := map[bool]bool{}
			forEachKill(t, machine, func(machine *crashWorld) error {
				instance := machine.open(machine.keyStore())
				defer instance.Close()
				if err := instance.Unlock(nil); err != nil {
					return err
				}
				return world.change(instance, 0, secret)
			}, func(machine *crashWorld, trace []string, died bool) {
				instance := restartOpen(t, machine, trace)
				changed := world.requireOneOfTwo(t, instance, newRecord, trace) == there
				seen[changed] = true
				if !changed {
					if !died {
						t.Fatal("the unbroken act changed nothing")
					}
					if err := world.change(instance, 0, secret); err != nil {
						t.Fatalf("after %q, the act again: %v", trace, err)
					}
				}
				// from here either is one act of the person's away
				for i, next := range []*SidecarKeptDeviceSecret{nil, toNew, toOld, toNew} {
					if next != nil && !(i == 1 && !there) {
						if err := world.change(instance, 0, next); err != nil {
							t.Fatalf("after %q, change %d: %v", trace, i, err)
						}
					}
					if old := world.requireOneOfTwo(t, instance, newRecord, trace); old != (i == 2 || i == 0 && there) {
						t.Fatalf("after %q, change %d: the old device in place: %t", trace, i, old)
					}
					instance.Close()
					instance = restartOpen(t, machine, trace)
				}
				defer instance.Close()
				document := instance.currentDocument()
				if retained := document.RetainedNetworks; len(retained) != 1 || !retained[0].rests() || !retained[0].SetAside {
					t.Fatalf("after %q, receipts %+v", trace, retained)
				}
				for path := range backendSnapshot(t, instance.backend) {
					if strings.HasPrefix(path, startOverTreeName+"/") && !strings.HasPrefix(path, document.RetainedNetworks[0].path()+"/") {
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
			if !seen[true] || !seen[false] {
				t.Fatalf("the stops left %v", seen)
			}
		}
		if _, recorded := restartDocument(t, machine).networkRecord(networkId); !recorded {
			t.Fatal("the machine that every run began from changed")
		}
	}
}

// sidecar.json as a start finds it.
func restartDocument(t *testing.T, machine *crashWorld) *sidecarStateDocument {
	t.Helper()
	document, err := decodeStateDocument(readBackend(t, &crashBackend{world: machine}, stateJsonPath))
	if err != nil {
		t.Fatal(err)
	}
	return document
}

// A removal that is cut short: the kept device stands whole, or nothing of it comes back and the next start takes what is
// left, its keys before its storage. The device in place, its storage and the other network stay.
func TestARemovedKeptDeviceIsGoneAfterAKillAtAnyStep(t *testing.T) {
	machine, world, newRecord := newTwoDevicesTestMachine(t)
	networkId, oldSidecarId := newRecord.NetworkId, world.records[0].SidecarId
	storePrefix := func(placeId Id) string { return storeTreeName + "/" + storePlaceName(networkId, placeId) + "/" }
	for _, placeId := range []Id{{}, newRecord.StorePlaceId} {
		if err := writeBackendFile(&crashBackend{world: machine}, storePrefix(placeId)+"object", []byte("a store's")); err != nil {
			t.Fatal(err)
		}
	}
	machine.reboot(false)
	// what the host does with its own store
	removeStoreAt := func(machine *crashWorld) func(networkId Id, placeId Id) error {
		return func(networkId Id, placeId Id) error {
			return (&crashBackend{world: machine}).removeStartOverNetwork(storeTreeName + "/" + storePlaceName(networkId, placeId))
		}
	}
	has := func(machine *crashWorld, prefix string) bool {
		entries, err := (&crashBackend{world: machine}).List(prefix)
		if err != nil {
			t.Fatal(err)
		}
		return len(entries) != 0
	}
	retainedPrefix := (sidecarRetainedNetwork{NetworkId: networkId, OldSidecarId: oldSidecarId}).path() + "/"
	seen := map[string]bool{}
	forEachKill(t, machine, func(machine *crashWorld) error {
		instance := machine.open(machine.keyStore())
		defer instance.Close()
		if err := instance.Unlock(nil); err != nil {
			return err
		}
		if err := instance.markKeptRemoval(networkId, oldSidecarId); err != nil {
			return err
		}
		return instance.finishKeptRemovals(removeStoreAt(machine))
	}, func(machine *crashWorld, trace []string, died bool) {
		document := restartDocument(t, machine)
		i := document.retainedDeviceIndex(networkId, oldSidecarId)
		if 0 <= i && !document.RetainedNetworks[i].Removing {
			if !died || !has(machine, retainedPrefix) || !has(machine, storePrefix(Id{})) {
				t.Fatalf("after %q files went with no mark, or the unbroken removal did nothing", trace)
			}
			seen["whole"] = true
			instance := restartOpen(t, machine, trace)
			defer instance.Close()
			if world.requireOneOfTwo(t, instance, newRecord, trace) {
				t.Fatalf("after %q the old device is in place", trace)
			}
			return
		}
		if has(machine, retainedPrefix) != has(machine, storePrefix(Id{})) {
			seen["the storage alone"] = true
			if has(machine, retainedPrefix) {
				t.Fatalf("after %q the storage went before its keys", trace)
			}
		}
		instance := restartOpen(t, machine, trace)
		defer instance.Close()
		if kept := instance.KeptDevices(networkId); len(kept) != 0 {
			t.Fatalf("after %q: %+v", trace, kept)
		}
		requireError(t, world.takeBack(instance, 0, &SidecarKeptDeviceSecret{RecoveryWords: world.words[0]}), ErrSidecarStartOverNothingKept)
		if slices.ContainsFunc(instance.KeptStorage(), func(kept SidecarKeptStorage) bool { return kept.NetworkId == networkId }) {
			t.Errorf("after %q the storage is still offered", trace)
		}
		instance.resumeKeptRemovals(removeStoreAt(machine))
		if 0 <= instance.currentDocument().retainedDeviceIndex(networkId, oldSidecarId) || has(machine, retainedPrefix) || has(machine, storePrefix(Id{})) {
			t.Fatalf("after %q and a start, something is left", trace)
		}
		seen["gone"] = true
		if record, _ := instance.currentDocument().networkRecord(networkId); record != newRecord || !has(machine, storePrefix(newRecord.StorePlaceId)) {
			t.Fatalf("after %q the device in place: %+v", trace, record)
		}
		requireStoreFile(t, storeOf(t, instance, networkId, "evs"), "since", []byte("stored since the start over"))
		world.requireLost(t, instance, 1)
		if err := world.typeCode(instance, 1); err != nil {
			t.Fatalf("after %q, the other network's code: %v", trace, err)
		}
		requireNoLostKey(t, instance)
	})
	if !seen["whole"] || !seen["gone"] || !seen["the storage alone"] {
		t.Fatalf("the stops left %v", seen)
	}
}

// Who can be removed: one that is kept, by its id, and never the device that a network waits to replace. A storage that the
// device in place uses too stays with it.
func TestAKeptDeviceIsRemovedAlone(t *testing.T) {
	world := newStartedOverTestWorld(t, false)
	networkId := world.api.networkId
	requireError(t, world.sidecar.removeKeptDevice(networkId, world.oldSidecarId), ErrSidecarStartOverPending)
	requireError(t, world.sidecar.removeKeptDevice(networkId, NewId()), ErrSidecarStartOverNothingKept)
	world.requireRetained(t)

	for _, own := range []bool{true, false} {
		world, _, newSidecarId := newOwnLogTestWorld(t)
		networkId := world.api.networkId
		record, _ := world.sidecar.networkRecordOf(networkId)
		if !own {
			// both in the first place, as where the new device went on in the old one's storage
			record.StorePlaceId = Id{}
			if err := world.instance.setStorePlace(networkId, newSidecarId, Id{}); err != nil {
				t.Fatal(err)
			}
		}
		store := func(placeId Id) string { return storeTreeName + "/" + storePlaceName(networkId, placeId) + "/object" }
		for _, placeId := range []Id{{}, newSidecarId} {
			if err := writeBackendFile(world.backend, store(placeId), []byte("a store's")); err != nil {
				t.Fatal(err)
			}
		}
		requireError(t, world.sidecar.removeKeptDevice(networkId, newSidecarId), ErrSidecarStartOverNothingKept)
		requireError(t, world.sidecar.removeKeptDevice(otherTestNetworkId, world.oldSidecarId), ErrSidecarStartOverNothingKept)
		world.requireStillReplaced(t, newSidecarId)
		if err := world.sidecar.removeKeptDevice(networkId, world.oldSidecarId); err != nil {
			t.Fatal(err)
		}
		world.requireRemoved(t)
		requireError(t, world.takeBack(t, world.code()), ErrSidecarStartOverNothingKept)
		if stands := backendHas(t, world.backend, store(Id{})); stands == own {
			t.Errorf("a storage of its own %t: the old one's place stands: %t", own, stands)
		}
		if !backendHas(t, world.backend, store(newSidecarId)) {
			t.Error("another place went")
		}
		world.restart(t)
		world.awaitDevice(t, newSidecarId)
		if again, _ := world.sidecar.networkRecordOf(networkId); again != record {
			t.Errorf("the record %+v, want %+v", again, record)
		}
		requireStoreFile(t, storeOf(t, world.instance, networkId, "evs"), "since", []byte("stored since the start over"))
	}
}

func backendHas(t *testing.T, backend SidecarStoreBackend, path string) bool {
	t.Helper()
	file, err := backend.Open(path)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return false
	}
	if err != nil {
		t.Fatal(err)
	}
	file.Close()
	return true
}

// What the new marks of a receipt may say together. A document that says anything else doesn't open.
func TestAReceiptOfADeviceSetAsideReads(t *testing.T) {
	record := SidecarNetworkRecord{NetworkId: NewId(), ClientId: NewId(), SidecarId: NewId(), ConnectInstanceId: NewId(), Generation: 1, MemberId: NewId()}
	inPlace := record
	inPlace.ClientId, inPlace.SidecarId, inPlace.ConnectInstanceId = NewId(), NewId(), NewId()
	aside := sidecarRetainedNetwork{
		NetworkId: record.NetworkId, OldSidecarId: record.SidecarId, RetainedAtMillis: 7, ReplacementCommitted: true,
		MemberId: record.MemberId, Record: record, SetAside: true,
	}
	returning := sidecarRetainedNetwork{NetworkId: record.NetworkId, OldSidecarId: inPlace.SidecarId, Record: inPlace, Returning: true, Wrap: []byte{1}}
	with := func(receipt sidecarRetainedNetwork, edit func(receipt *sidecarRetainedNetwork)) sidecarRetainedNetwork {
		edit(&receipt)
		return receipt
	}
	for name, c := range map[string]struct {
		receipts []sidecarRetainedNetwork
		reads    bool
	}{
		"set aside":               {receipts: []sidecarRetainedNetwork{aside}, reads: true},
		"on its way":              {receipts: []sidecarRetainedNetwork{returning, with(aside, func(r *sidecarRetainedNetwork) { r.Leaving = true })}, reads: true},
		"removed":                 {receipts: []sidecarRetainedNetwork{with(aside, func(r *sidecarRetainedNetwork) { r.Removing = true })}, reads: true},
		"on its way for nobody":   {receipts: []sidecarRetainedNetwork{with(aside, func(r *sidecarRetainedNetwork) { r.Leaving = true })}},
		"a lost one on its way":   {receipts: []sidecarRetainedNetwork{returning, with(aside, func(r *sidecarRetainedNetwork) { r.SetAside, r.Leaving = false, true })}},
		"with no record":          {receipts: []sidecarRetainedNetwork{with(aside, func(r *sidecarRetainedNetwork) { r.Record = SidecarNetworkRecord{} })}},
		"with nobody in place":    {receipts: []sidecarRetainedNetwork{with(aside, func(r *sidecarRetainedNetwork) { r.ReplacementCommitted = false })}},
		"removed on its way back": {receipts: []sidecarRetainedNetwork{with(returning, func(r *sidecarRetainedNetwork) { r.Removing = true })}},
	} {
		document := &sidecarStateDocument{Version: stateJsonVersion, InstanceId: NewId(), NetworkRecords: []SidecarNetworkRecord{inPlace}, RetainedNetworks: c.receipts}
		encoded, err := document.encode()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := decodeStateDocument(encoded); (err == nil) != c.reads {
			t.Errorf("%s: %v", name, err)
		}
	}

	// which receipts go once the device in place is admitted
	lost := with(aside, func(r *sidecarRetainedNetwork) { r.SetAside = false })
	elsewhere := inPlace
	elsewhere.StorePlaceId = inPlace.SidecarId
	for name, c := range map[string]struct {
		receipt sidecarRetainedNetwork
		record  SidecarNetworkRecord
		goes    bool
	}{
		"a lost device's":                       {receipt: lost, record: inPlace, goes: true},
		"beside a storage of the new one's own": {receipt: lost, record: elsewhere},
		"one that its person set aside":         {receipt: aside, record: inPlace},
		"one on its way back":                   {receipt: returning, record: inPlace},
		"one being removed":                     {receipt: with(lost, func(r *sidecarRetainedNetwork) { r.Removing = true }), record: inPlace},
	} {
		if got := c.receipt.goesWithAdmission(c.record); got != c.goes {
			t.Errorf("%s: goes %t, want %t", name, got, c.goes)
		}
	}
}
