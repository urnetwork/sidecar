//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// The member's file of an agents' enclave in their own cloud, through the daemon's cloud.create over the first usable
// path's world (cloud_enclave_create_test.go): what an enclave reads before it serves an agent, and what the member's
// devices find it by.

package sidecar

import (
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Creates an agents' enclave of name to its last step, the network admitting it in between.
func (self *testCloudEnclaveDaemonWorld) createAgents(t *testing.T, name string) *CloudStackRecord {
	t.Helper()
	params := testCloudEnclaveCreateParams(CloudKindAgentsEnclave)
	params.Name = name
	created := &CloudCreateResult{}
	if rpcErr := self.rpc.call(t, DaemonModeControl, DaemonMethodCloudCreate, params, true, created); rpcErr != nil {
		t.Fatalf("cloud.create: %+v", rpcErr)
	}
	if read, err := self.files.Read(t.Context(), *created.Record.EnclaveId); err != nil || read.File != nil {
		t.Fatalf("a file before the admission took effect: %+v, %v", read, err)
	}
	self.logAdmission(t, self.posted(t)[0])
	resumed := &CloudCreateResult{}
	if rpcErr := self.rpc.call(t, DaemonModeControl, DaemonMethodCloudCreate, &DaemonCloudCreateParams{CloudCreateParams: CloudCreateParams{StackId: &created.Record.StackId}}, true, resumed); rpcErr != nil {
		t.Fatalf("the resumed cloud.create: %+v", rpcErr)
	}
	if resumed.Pending != "" || resumed.Record.Step != CloudStepDesignate {
		t.Fatalf("the resumed create: %+v", resumed)
	}
	return resumed.Record
}

// The vault's file and the settings the incarnation took are one: the person's name, the label and cloud its evidence
// verified for, and the admitted incarnation. The enclave's own check of its sponsor's settings takes the file, and the
// member's devices open it as their harness once its create is done.
func TestCloudEnclaveSettingsAreKeptInTheMembersVault(t *testing.T) {
	world := newTestCloudEnclaveDaemonWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS)
	record := world.createAgents(t, "build1")
	read, err := world.files.Read(t.Context(), *record.EnclaveId)
	if err != nil || read.File == nil {
		t.Fatalf("the member's file: %+v, %v", read, err)
	}
	file := read.File
	if file.Name != "build1" || record.Name != "build1" || file.Role != "agents" || file.Provider != CloudGcp || file.Shape != record.Shape ||
		file.Egress != string(EnclaveEgressAuto) || file.Label == "" || len(file.ChipIds) != 1 || len(file.Incarnations) != 1 {
		t.Fatalf("the member's file: %+v", file)
	}
	incarnation := file.Incarnations[0]
	if incarnation.Step != EnclaveStepRunning || incarnation.Tries != 1 || incarnation.EffectKey == "" ||
		incarnation.SidecarId == nil || *incarnation.SidecarId != world.enrolled.SidecarId {
		t.Fatalf("the incarnation: %+v", incarnation)
	}
	seen := world.takes.seen()
	if len(seen) != 1 {
		t.Fatalf("%d takes", len(seen))
	}
	taken, err := ParseEnclaveSettingsFile(seen[0].GetEnclaveSettings(), *record.EnclaveId, DefaultEnclaveSettings())
	if err != nil || len(taken.Incarnations) != 1 || taken.Incarnations[0].Step != EnclaveStepAdmitted {
		t.Fatalf("the taken settings: %+v, %v", taken, err)
	}
	taken.Incarnations[0].Step, taken.Incarnations[0].StepMs = incarnation.Step, incarnation.StepMs
	kept, err := MarshalEnclaveSettingsFile(file, DefaultEnclaveSettings())
	if err != nil {
		t.Fatal(err)
	}
	if same, err := MarshalEnclaveSettingsFile(taken, DefaultEnclaveSettings()); err != nil || string(same) != string(kept) {
		t.Fatalf("the incarnation took other settings than the vault holds: %v", err)
	}

	guest := &sshEnclaveInstance{id: *record.EnclaveId, device: *record.SidecarId, incarnation: 1, bootstrap: record.Bootstrap}
	harness := &MemberHarnessConfigRead{Source: MemberHarnessConfigSourceMissing}
	if err := guest.checkSponsorSettings(&EnclaveDaemonSponsorSettings{Enclave: file, Harness: harness}); err != nil {
		t.Fatalf("the enclave refuses its sponsor's settings: %v", err)
	}
	target := RemoteHarnessTarget{
		Name: "enclave:build1", EnclaveId: *record.EnclaveId, Incarnation: 1, NetworkId: world.admit.sidecar.currentIdentity().NetworkId,
		writer: *record.SidecarId,
	}
	if _, err := sshEnclaveFromSettings(file, target, DefaultEnclaveFormatSettings()); err != nil {
		t.Fatalf("a device cannot open the enclave as its harness: %v", err)
	}
	cards, err := world.files.summaries(t.Context(), "build1", "en", nil, nil, nil)
	if err != nil || len(cards) != 1 || cards[0].Label != file.Label || cards[0].Badge != "Google Cloud" {
		t.Fatalf("the enclave's card: %+v, %v", cards, err)
	}
}

// A second enclave cannot take the first one's name, a name of two words is none, and an indexer takes none: each is
// refused before anything is made. An enclave the person did not name gets one of its cloud's, and so does the next one
// made at the same moment.
func TestCloudEnclaveNameIsTheMembersOwn(t *testing.T) {
	world := newTestCloudEnclaveDaemonWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS)
	world.createAgents(t, "build1")
	made, invites := world.adapter.count("create"), world.minter.count()
	for _, refused := range []struct{ kind, name, code string }{
		{kind: CloudKindAgentsEnclave, name: "build1", code: CloudCodeConflict},
		{kind: CloudKindAgentsEnclave, name: "build 2", code: CloudCodeInvalid},
		{kind: CloudKindIndexerEnclave, name: "build2", code: CloudCodeInvalid},
	} {
		params := testCloudEnclaveCreateParams(refused.kind)
		params.Name = refused.name
		rpcErr := world.rpc.call(t, DaemonModeControl, DaemonMethodCloudCreate, params, true, nil)
		if rpcErr == nil || !strings.Contains(rpcErr.Message, refused.code) {
			t.Fatalf("%s named %q: %+v", refused.kind, refused.name, rpcErr)
		}
	}
	if world.adapter.count("create") != made || world.minter.count() != invites {
		t.Fatal("a refused name made something")
	}
	other := newTestCloudEnclaveDaemonWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS)
	record := other.createAgents(t, "")
	if want := CloudGcp + "-" + hex.EncodeToString(record.StackId[len(record.StackId)-4:]); record.Name != want {
		t.Fatalf("the unnamed enclave is %q, want %q", record.Name, want)
	}
	next := record.StackId
	next[len(next)-1] ^= 1
	name, err := other.currentWizard().enclaveName(t.Context(), &CloudPlan{Cloud: CloudGcp, Kind: CloudKindAgentsEnclave}, next, "")
	if err != nil || name == record.Name {
		t.Fatalf("the next unnamed enclave is %q, %v", name, err)
	}
}

// The enclave world's authority, whose admissions are the net's own too, so a revoke the net takes ends them.
type testCloudEnclaveAdmissions struct {
	*testCloudEnclaveAuthority
}

// The device's admission as the net's log has it now.
func (self *testCloudEnclaveAdmissions) Admission(sidecarId Id) *AclSidecar {
	return self.net.log.State().Sidecar(sidecarId)
}

// Deleting the stack takes the enclave off the member's list, whatever a device changed in its file meanwhile.
func TestCloudEnclaveDeleteRemovesItsSettings(t *testing.T) {
	world := newTestCloudEnclaveDaemonWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS)
	t.Cleanup(world.admit.sidecar.InstallAuthority(&testCloudEnclaveAdmissions{
		testCloudEnclaveAuthority: &testCloudEnclaveAuthority{testActAuthority: newTestActAuthority(), net: world.admit.net},
	}))
	record := world.createAgents(t, "build1")
	read, err := world.files.Read(t.Context(), *record.EnclaveId)
	if err != nil {
		t.Fatal(err)
	}
	read.File.Egress = string(EnclaveEgressNone)
	if _, err := world.files.Write(t.Context(), read, read.File); err != nil {
		t.Fatal(err)
	}
	wizard := world.currentWizard()
	if err := wizard.Delete(t.Context(), record.StackId, false); CloudErrorCode(err) != CloudCodeRevokeFirst {
		t.Fatalf("an admitted enclave's delete: %v", err)
	}
	if found, err := world.files.ResolveName(t.Context(), "build1"); err != nil || found != *record.EnclaveId {
		t.Fatalf("a refused delete took the enclave's name: %v", err)
	}
	world.admit.net.mustPost(world.admit.device, bridge.SignedType_SIGNED_SIDECAR_REVOKE, &bridge.SidecarRevoke{
		Header: world.admit.net.header(), SidecarId: record.SidecarId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED,
	})
	if err := wizard.Delete(t.Context(), record.StackId, false); err != nil {
		t.Fatal(err)
	}
	if _, err := world.files.ResolveName(t.Context(), "build1"); !errors.Is(err, ErrEnclaveNameMissing) {
		t.Fatalf("the deleted enclave still answers to its name: %v", err)
	}
}
