//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Exercise the daemon's enrolled settings store over a signed in-memory vault.
package sidecar

import (
	"errors"
	"strings"
	"testing"
)

// A change of authority withdraws the same store the classifier uses.
func TestSafetyEnclaveDaemonStore(t *testing.T) {
	registerTestConfigAclCompiler(t)
	world, _ := newTestDaemonApprovalSettingsWorld(t, `{"version":1}`)
	store, err := world.core.EnclaveSettingsStore()
	if err != nil || store == nil {
		t.Fatal("the daemon has no enclave settings", err)
	}
	file, _, _ := testEnclaveSettingsFile(t, EnclaveStepRunning)
	data, err := MarshalEnclaveSettingsFile(file, store.settings)
	if err != nil {
		t.Fatal(err)
	}
	path := EnclaveSettingsPath(file.EnclaveId)
	world.vault.push(
		&evsTestChange{path: strings.TrimSuffix(enclaveSettingsDirectory, "/"), children: []string{strings.TrimPrefix(path, enclaveSettingsDirectory)}},
		&evsTestChange{path: path, content: data},
	)
	read, err := store.Read(t.Context(), file.EnclaveId)
	if err != nil || read.File == nil || read.File.Name != file.Name || read.WriterSidecarId != world.config.owner.sidecarId || read.vaultId != world.vault.repoId {
		t.Fatal("the daemon did not read the sponsor's signed enclave file", err)
	}
	scope, err := world.core.daemonSafetyApprovalScope()
	if err != nil {
		t.Fatal(err)
	}
	place, err := store.place()
	if err != nil {
		t.Fatal(err)
	}
	// Only the store binding is under test. The actor never signs.
	actor := &approvalEnclaveActor{state: scope.state, daemon: place.sidecarId, member: place.memberId, vault: place.vaultId}
	models, err := world.core.models()
	if err != nil || models.enclaves != store || scope.enclaveModePlace(models.store, actor) == nil {
		t.Fatal("the classifier did not use this daemon's current settings", err)
	}
	other := *actor
	other.vault = NewId()
	if scope.enclaveModePlace(models.store, &other) != nil {
		t.Fatal("another vault satisfied the captured scope")
	}
	remove := world.core.InstallAuthority(nil)
	defer remove()
	if scope.enclaveModePlace(models.store, actor) != nil {
		t.Fatal("a withdrawn authority still selected a destination")
	}
	if read, err := store.Read(t.Context(), file.EnclaveId); read != nil || !errors.Is(err, ErrEnclaveSettingsUnavailable) {
		t.Fatal("the store kept a stale sponsor binding", err)
	}
}
