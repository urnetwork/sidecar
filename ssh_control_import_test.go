//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

// The name a person types for an import's enclave, in the review of their own terminal or command.

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
)

// A member's vault that counts how often the enclaves' folder is listed, and holds none.
type testListedEnclaveVault struct {
	MemberHarnessConfigVault
	lists *int
}

// An empty folder.
func (self testListedEnclaveVault) List(context.Context, *EvsReadArgs) (*EvsListing, error) {
	*self.lists++
	return &EvsListing{}, nil
}

// IMP-7. An import's enclave carries an opaque name, so the review of ur enclave ssh looks up which of the person's
// enclaves the typed name means before it asks for a route to one (DESIGN-COMPUTE 43.11). This device has no SSH key yet,
// so the route itself is refused before it reads any enclave: the one look is that for the name. What the name then opens
// is TestE2eUserImp7's, and which enclave it means TestRemoteHarnessNamesAnImportsEnclave's.
func TestSshControlReviewLooksUpTheTypedName(t *testing.T) {
	registerTestConfigAclCompiler(t)
	world, _ := newTestDaemonApprovalSettingsWorld(t, `{"version":1}`)
	store, err := world.core.EnclaveSettingsStore()
	if err != nil {
		t.Fatal(err)
	}
	vault, lists := store.args.Vault, 0
	store.args.Vault = func(id Id) MemberHarnessConfigVault {
		return testListedEnclaveVault{MemberHarnessConfigVault: vault(id), lists: &lists}
	}
	control := world.core.NewHarnessRemoteControl(t.Context())
	defer control.Close()
	body, err := json.Marshal(map[string]string{"host": "stackpack", "user": "agent", "command": "ls"})
	if err != nil {
		t.Fatal(err)
	}
	reply, err := control.Call(t.Context(), &HarnessRemoteParams{Operation: "ssh_preview", Body: body})
	if reply != nil || !errors.Is(err, ErrSshCommandRefused) {
		t.Fatalf("a device with no SSH key reviewed %+v, %v", reply, err)
	}
	if lists != 1 {
		t.Fatalf("the person's enclaves were looked through %d times for the name they typed", lists)
	}
}
