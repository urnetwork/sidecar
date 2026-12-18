//go:build !ios_extension && !sidecar_http

// The plan-copy boundary (§30.12). Exercise the real two-device key keeper
// on a synthetic vault, and the daemon's public controls independently.
package sidecar

import (
	"bytes"
	"errors"
	"testing"
)

// A fake enrolled agent gets the same encrypted copies as the laptop after
// the permit check. The daemon owns its private keys.
func testPlanEnclaveDevices(t *testing.T) (*testDeviceSealWorld, Id, *testPlanDevice, *testPlanDevice, Id) {
	t.Helper()
	world, member, definitions, desktop := newTestPlanWorld(t)
	entry, err := desktop.plans.Save(t.Context(), testPlanChatGptSave("synthetic-plan-refresh", "synthetic-plan-access", testPlanHostIdDesktop))
	if err != nil {
		t.Fatal(err)
	}
	daemon := newTestPlanDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true}, definitions, nil, false)
	file, _, _ := testEnclaveSettingsFile(t, EnclaveStepRunning)
	file.Incarnations[0].SidecarId = &daemon.id
	if !planEnclaveCopy(file, EnclaveIdTagAtom(file.EnclaveId), daemon.id) {
		t.Fatal("a running personal enclave was refused")
	}
	daemon.syncConnection(t, entry.RepoId)
	desktop.syncConnection(t, entry.RepoId)
	return world, member, desktop, daemon, entry.RepoId
}

// No cleartext reaches either replica or the inventory after a seal.
func TestPlanEnclaveCopyOutsideContainer(t *testing.T) {
	world, _, _, daemon, _ := testPlanEnclaveDevices(t)
	opened, err := daemon.plans.Open(t.Context(), PlanIdChatGpt)
	if err != nil {
		t.Fatal(err)
	}
	defer opened.Clear()
	if string(opened.RefreshToken()) != "synthetic-plan-refresh" || string(opened.AccessToken()) != "synthetic-plan-access" {
		t.Fatal("wrong copy")
	}
	for _, content := range world.everything() {
		if bytes.Contains(content, []byte("synthetic-plan-")) {
			t.Fatal("an unsealed credential escaped")
		}
	}
}

// A stopped incarnation cannot open the login and its entries disappear on
// the sponsor's next sync even with no other writes pending.
func TestPlanEnclaveStopEndsCopy(t *testing.T) {
	world, member, desktop, daemon, repo := testPlanEnclaveDevices(t)
	world.withdraw(member, daemon.id)
	if _, err := daemon.plans.Open(t.Context(), PlanIdChatGpt); err == nil {
		t.Fatal("opened a revoked seal")
	}
	desktop.syncConnection(t, repo)
	entry, err := desktop.plans.Get(t.Context(), PlanIdChatGpt)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range entry.Connection.SealedSecrets() {
		if secret != nil && secret.Entry(daemon.id) != nil {
			t.Fatal("kept the revoked copy")
		}
	}
	file, _, _ := testEnclaveSettingsFile(t, EnclaveStepRunning)
	file.Incarnations[0].SidecarId = &daemon.id
	file.Incarnations = append(file.Incarnations, &EnclaveProvisionState{Incarnation: 2, Step: EnclaveStepBootstrap})
	if planEnclaveCopy(file, EnclaveIdTagAtom(file.EnclaveId), daemon.id) {
		t.Fatal("old incarnation authorized after replacement")
	}
}

// The network's mail and search enclave never receives a plan login.
func TestPlanIndexerEnclaveHoldsNone(t *testing.T) {
	file, _, _ := testEnclaveSettingsFile(t, EnclaveStepRunning)
	device := NewId()
	file.Incarnations[0].SidecarId = &device
	file.Role = "indexer"
	file.CathedralPlanLogins = true
	for _, provider := range []string{"cathedral", "aws", "reference", ""} {
		file.Provider = provider
		if planEnclaveCopy(file, EnclaveIdTagAtom(file.EnclaveId), device) {
			t.Fatal("indexer authorized")
		}
	}
}

// The switch starts off and is per enclave. An agent's own edit cannot
// turn the switch on even if it has written to the vault.
func TestPlanCathedralEnclaveHoldsNone(t *testing.T) {
	world := newTestEnclaveStoreWorld()
	file, _, _ := testEnclaveSettingsFile(t, EnclaveStepRunning)
	file.Provider = "cathedral"
	file.Incarnations[0].SidecarId = &world.enclave
	tag := EnclaveIdTagAtom(file.EnclaveId)
	if planEnclaveCopy(file, tag, world.enclave) {
		t.Fatal("enabled at first use")
	}
	store := world.storeOf(t, world.phone)
	path := EnclaveSettingsPath(file.EnclaveId)
	data, err := MarshalEnclaveSettingsFile(file, world.settings)
	if err != nil {
		t.Fatal(err)
	}
	world.vault.put(path, world.phone, data)
	file.CathedralPlanLogins = true
	data, err = MarshalEnclaveSettingsFile(file, world.settings)
	if err != nil {
		t.Fatal(err)
	}
	world.vault.put(path, world.enclave, data)
	read, err := store.Read(t.Context(), file.EnclaveId)
	if err != nil || planEnclaveCopy(read.File, tag, world.enclave) {
		t.Fatal("enclave granted itself access")
	}
	world.vault.put(path, world.phone, data)
	read, err = store.Read(t.Context(), file.EnclaveId)
	if err != nil || !planEnclaveCopy(read.File, tag, world.enclave) || planEnclaveCopy(read.File, NewId(), world.enclave) || planEnclaveCopy(read.File, tag, world.laptop) {
		t.Fatal("choice was not scoped to one enclave")
	}
	method := &Sidecar{}
	for _, warning := range []string{"", "allow", PlanCathedralWarning + " "} {
		if err := method.SetPlanEnclaveCopy(t.Context(), SidecarActConfirmed, &DaemonPlanEnclaveParams{Id: file.EnclaveId.String(), On: true, Warning: warning}); !errors.Is(err, ErrPlanSigninRefused) {
			t.Fatal("missing disclosure")
		}
	}
}
