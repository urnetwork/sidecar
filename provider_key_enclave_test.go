//go:build !ios_extension && !sidecar_http

// A person's own provider keys in their agents' enclaves (provider_key_enclave.go).

package sidecar

import (
	"errors"
	"slices"
	"testing"
)

// See providerKeyEnclaveHost.
func (self *testDeviceSealDevice) providerKeySponsor(device Id) (*Id, error) {
	return self.member, nil
}

// See providerKeyEnclaveHost: consented stands for the admission.
func (self *testDeviceSealDevice) providerKeyEnclave(device Id, memberId Id) (bool, error) {
	consented, err := self.consented(device, memberId)
	self.world.stateLock.Lock()
	defer self.world.stateLock.Unlock()
	return consented && slices.Contains(self.world.keyEnclaveIds, device), err
}

// See providerKeyEnclaveHost.
func (self *testDeviceSealDevice) providerKeyEnclaveLeft(device Id) (bool, error) {
	self.world.stateLock.Lock()
	defer self.world.stateLock.Unlock()
	return slices.Contains(self.world.enclaveIds, device) && !slices.Contains(self.world.brokenEnclaveIds, device), nil
}

// Turns the switch of an enclave.
func (self *testDeviceSealWorld) keyEnclave(device Id, on bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.keyEnclaveIds = slices.DeleteFunc(self.keyEnclaveIds, func(standing Id) bool { return standing == device })
	if on {
		self.keyEnclaveIds = append(self.keyEnclaveIds, device)
	}
}

// An enclave gets a copy only while its switch is on, uses the key as the person set it, and changes nothing of it. With
// the switch off it opens none and its copy goes, and nobody is told to make a new key.
func TestProviderKeyEnclaveSwitch(t *testing.T) {
	world, member, desktop, _ := newTestProviderKeyWorld(t, nil)
	ctx := t.Context()
	entry := desktop.save(t, testProviderKeySave(testProviderKeyCanary))
	enclave := newTestProviderKeyDevice(t, world, &testProviderKeyDeviceArgs{device: &testDeviceSealDeviceArgs{member: &member, consented: true}, enclave: true})
	if result := enclave.sync(t, entry.RepoId); result.Asked {
		t.Fatalf("an enclave asked with its switch off: %+v", result)
	}

	world.keyEnclave(enclave.id, true)
	testProviderKeyShare(t, entry.RepoId, desktop, enclave)
	if key, err := enclave.openKey(t, entry.RepoId); err != nil || key != testProviderKeyCanary {
		t.Fatalf("the enclave opened %q: %v", key, err)
	}
	if _, err := enclave.keys.Save(ctx, testProviderKeySave(testProviderKeyCanaryWork2)); !errors.Is(err, ErrProviderKeyDevice) {
		t.Errorf("an enclave replaced a key: %v", err)
	}
	if _, err := enclave.keys.SetChoices(ctx, entry.Slug, true, func(entry *ProviderKeyEntry, choices *ProviderKeyChoices) error {
		choices.NoLimit = true
		return nil
	}); !errors.Is(err, ErrProviderKeyDevice) {
		t.Errorf("an enclave took the limit away: %v", err)
	}
	if err := enclave.keys.Remove(ctx, entry.Slug, true); !errors.Is(err, ErrProviderKeyDevice) {
		t.Errorf("an enclave removed a key: %v", err)
	}
	if err := enclave.keys.shareSpend(ctx, entry.RepoId, "2026-12", 7, nil); err != nil {
		t.Errorf("an enclave can't say what it spent: %v", err)
	}

	world.keyEnclave(enclave.id, false)
	if _, err := enclave.openKey(t, entry.RepoId); !errors.Is(err, ErrProviderKeyDevice) {
		t.Errorf("an enclave opened a key after its switch went off: %v", err)
	}
	read, err := desktop.keys.Get(ctx, entry.Slug)
	if err != nil || len(read.FormerSidecarIds) != 0 {
		t.Errorf("a new key is asked for after the switch: %+v, %v", read, err)
	}
	// any device's next write takes the copy out
	if err := desktop.keys.Checked(ctx, entry.RepoId, entry.Generation, ProviderKeyCheckOpen); err != nil {
		t.Fatal(err)
	}
	laptop := newTestProviderKeyDevice(t, world, &testProviderKeyDeviceArgs{device: &testDeviceSealDeviceArgs{member: &member, consented: true}})
	testProviderKeyShare(t, entry.RepoId, desktop, laptop)
	record, err := parseProviderKeyRecord(world.file(entry.RepoId, providerKeyFileName))
	if err != nil || slices.Contains(record.Key.Holders(), enclave.id) || slices.Contains(record.FormerSidecarIds, enclave.id) {
		t.Errorf("the enclave's copy after the switch: %+v, %v", record, err)
	}
	spends, err := desktop.keys.readSpends(ctx, entry.RepoId)
	if err != nil || len(spends) != 1 || spends[0].nanoUsd != 7 {
		t.Errorf("what the enclave spent counts for the month: %+v, %v", spends, err)
	}
}

// What an enclave signed over the person's files of a key counts for nothing, though it stands and holds a copy.
func TestProviderKeyEnclaveDecidesNothing(t *testing.T) {
	world, member, desktop, _ := newTestProviderKeyWorld(t, nil)
	entry := desktop.save(t, testProviderKeySave(testProviderKeyCanary))
	enclave := newTestProviderKeyDevice(t, world, &testProviderKeyDeviceArgs{device: &testDeviceSealDeviceArgs{member: &member, consented: true}, enclave: true})
	world.keyEnclave(enclave.id, true)
	testProviderKeyShare(t, entry.RepoId, desktop, enclave)
	world.putAs(entry.RepoId, providerKeySourceFileName, world.file(entry.RepoId, providerKeySourceFileName), enclave.id)
	read, err := desktop.keys.Get(t.Context(), entry.Slug)
	if err != nil || !read.TypeAgain {
		t.Errorf("a source that an enclave signed: %+v, %v", read, err)
	}
}

// An enclave that simply ended leaves no warning. One revoked for a compromise does, as any device of the person's.
func TestProviderKeyEnclaveEnd(t *testing.T) {
	for _, broken := range []bool{false, true} {
		world, member, desktop, _ := newTestProviderKeyWorld(t, nil)
		entry := desktop.save(t, testProviderKeySave(testProviderKeyCanary))
		enclave := newTestProviderKeyDevice(t, world, &testProviderKeyDeviceArgs{device: &testDeviceSealDeviceArgs{member: &member, consented: true}, enclave: true})
		world.keyEnclave(enclave.id, true)
		testProviderKeyShare(t, entry.RepoId, desktop, enclave)
		world.withdraw(member, enclave.id)
		if broken {
			func() {
				world.stateLock.Lock()
				defer world.stateLock.Unlock()
				world.brokenEnclaveIds = append(world.brokenEnclaveIds, enclave.id)
			}()
		}
		read, err := desktop.keys.Get(t.Context(), entry.Slug)
		if err != nil || slices.Contains(read.FormerSidecarIds, enclave.id) != broken {
			t.Errorf("compromised %v: %+v, %v", broken, read, err)
		}
	}
}

// The switch is read from the running incarnation of an agents' enclave alone, and Cathedral's has its warning.
func TestProviderKeyEnclaveFile(t *testing.T) {
	device, other := NewId(), NewId()
	file, _, _ := testEnclaveSettingsFile(t, EnclaveStepRunning)
	file.Incarnations[0].SidecarId = &device
	tag := EnclaveIdTagAtom(file.EnclaveId)
	if providerKeyEnclaveCopy(file, tag, device) {
		t.Error("the switch is on at first")
	}
	file.ProviderKeys = true
	if !providerKeyEnclaveCopy(file, tag, device) || providerKeyEnclaveCopy(file, tag, other) || providerKeyEnclaveCopy(file, other, device) {
		t.Error("the switch isn't the running incarnation's alone")
	}
	provider := file.Provider
	file.Provider = "cathedral"
	if view := providerKeyEnclaveView(file); view == nil || !view.On || view.Warning != ProviderKeyCathedralWarning {
		t.Errorf("Cathedral's switch: %+v", view)
	}
	file.Provider = "somebody"
	if providerKeyEnclaveCopy(file, tag, device) || providerKeyEnclaveView(file) != nil {
		t.Error("a provider that isn't known has the switch")
	}
	file.Provider, file.Role = provider, "indexer"
	if providerKeyEnclaveCopy(file, tag, device) || providerKeyEnclaveView(file) != nil || file.check(file.EnclaveId, DefaultSidecarSettings().Enclave) == nil {
		t.Error("an indexer has the switch")
	}
}
