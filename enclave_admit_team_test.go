//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Where members may not admit enclaves themselves, a member's enclave waits among the changes that an Owner, an Admin or
// an IT admin signs (DESIGN-COMPUTE §11.4, QD-1533): the list says whose it is and what it is, and the daemon's own
// method, which ur and the desktop apps call and whose core call the phones and the page make, lets it in.

package sidecar_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

func TestAnAdminLetsAMembersEnclaveInWhereMembersMayNot(t *testing.T) {
	world := newTestTeamAccessWorld(t)
	network := world.network
	network.SetServiceSettings(&protocol.ServiceSettings{SelfAdmit: protocol.SelfAdmitMode_SELF_ADMIT_MODE_OFF, AuthFeatures: uint32(sidecar.AuthFeatureEnclaves)})
	machine := network.Device("sam's enclave", sidecar.Id{})
	enclaveTagId := sidecar.EnclaveIdTagAtom(network.Id("sam's enclave"))
	notAfter := network.Clock().Now().Add(24 * time.Hour).UnixMilli()
	admit := network.Admission(machine, []sidecar.Id{sidecar.EnclaveTagAtom(), enclaveTagId}, false, notAfter, uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_ENCLAVE))
	admit.MemberId = world.sam.Bytes()
	network.MustRefuse(network.Sign(world.samDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admit), sidecar.ErrConfigAuthority)
	idBytes, _ := network.Propose(world.samDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admit)
	proposalId := hex.EncodeToString(idBytes)

	// what each device is shown
	find := func(access *sidecar.TeamAccess) *sidecar.TeamAccessProposal {
		t.Helper()
		for _, proposal := range access.Proposals {
			if proposal.ProposalId == proposalId {
				return proposal
			}
		}
		t.Fatal("the enclave does not wait among the changes")
		return nil
	}
	for _, reader := range []struct {
		name    string
		device  sidecar.Id
		signed  bool
		maySign bool
	}{
		{name: "the Owner", device: network.Owner().SidecarId, maySign: true},
		{name: "an Admin", device: world.adaDevice.SidecarId, maySign: true},
		{name: "the IT admin", device: world.ivyDevice.SidecarId, maySign: true},
		{name: "its sponsor", device: world.samDevice.SidecarId, signed: true},
		{name: "another member", device: world.danaDevice.SidecarId},
		{name: "a tagged device", device: world.database.SidecarId},
		{name: "the enclave itself", device: machine.SidecarId},
	} {
		held := find(world.view(reader.device, network.Clock().Now()).Access())
		if held.Signed != reader.signed || held.MaySign != reader.maySign || held.Completes != reader.maySign {
			t.Errorf("%s: signed %t, may sign %t, completes %t", reader.name, held.Signed, held.MaySign, held.Completes)
		}
	}
	client := world.standing(world.running, network)
	access, err := world.running.TeamAccess()
	if err != nil {
		t.Fatal(err)
	}
	shown := find(access)
	if shown.Kind != sidecar.TeamAccessProposalEnclave || shown.Change != sidecar.TeamAccessChangeEnclaveAdmit || !shown.Shown || shown.Needed != 1 ||
		shown.MemberId == nil || *shown.MemberId != world.sam || shown.SidecarId == nil || *shown.SidecarId != machine.SidecarId || !slices.Equal(shown.Gaining, []sidecar.Id{world.sam}) {
		t.Fatalf("it is shown as %+v", shown)
	}
	identityKeySha256 := bridge.SigningKeyHash(admit.GetIdentityPublicKey())
	if want := (sidecar.TeamAccessEnclave{TagId: enclaveTagId, NotAfterMs: notAfter, IdentityKeySha256: hex.EncodeToString(identityKeySha256[:])}); shown.Enclave == nil || *shown.Enclave != want {
		t.Fatalf("its enclave is %+v, not %+v", shown.Enclave, want)
	}

	ask := func(params *sidecar.DaemonTeamChangeSignParams) (*sidecar.DaemonTeamRoleReply, error) {
		t.Helper()
		encoded, err := json.Marshal(params)
		if err != nil {
			t.Fatal(err)
		}
		methods := sidecar.DaemonTeamRoleMethods(new(sidecar.Daemon))
		i := slices.IndexFunc(methods, func(method *sidecar.DaemonMethod) bool { return method.Name == sidecar.DaemonMethodTeamChangesSign })
		if i < 0 || !methods[i].Confirm {
			t.Fatal("no method signs a change on a person's confirmation")
		}
		ctx, cancel := context.WithTimeout(world.ctx, configFollowTestTimeout)
		defer cancel()
		reply, err := methods[i].Handler(ctx, &sidecar.DaemonCall{Hello: &sidecar.DaemonHello{Mode: sidecar.DaemonModeControl}, Sidecar: world.running, Params: encoded})
		if err != nil {
			return nil, err
		}
		return reply.(*sidecar.DaemonTeamRoleReply), nil
	}
	sign := func(params *sidecar.DaemonTeamChangeSignParams) error {
		t.Helper()
		answer, err := ask(params)
		if err != nil {
			return err
		}
		if answer.Refusal != nil || answer.Pending || answer.Position == 0 {
			t.Fatalf("the answer %+v, refusal %+v", answer, answer.Refusal)
		}
		return nil
	}
	addresses := map[sidecar.Id]string{world.sam: "sam@team.example"}
	for _, refused := range []struct {
		name   string
		params *sidecar.DaemonTeamChangeSignParams
		want   error
	}{
		{name: "another change than the one shown", params: &sidecar.DaemonTeamChangeSignParams{ProposalId: proposalId, Addresses: addresses, Digest: "00"}, want: sidecar.ErrSidecarApprovalChanged},
		{name: "nobody named as its sponsor", params: &sidecar.DaemonTeamChangeSignParams{ProposalId: proposalId, Digest: shown.Digest}, want: sidecar.ErrSidecarAddressUnsaid},
		{name: "somebody else named", params: &sidecar.DaemonTeamChangeSignParams{ProposalId: proposalId, Addresses: map[sidecar.Id]string{world.sam: "dana@team.example"}, Digest: shown.Digest}, want: sidecar.ErrSidecarAddressDiffers},
	} {
		if err := sign(refused.params); !errors.Is(err, refused.want) {
			t.Errorf("%s: %v, not %v", refused.name, err, refused.want)
		}
	}
	if _, err := world.running.CosignTeamProposal(world.ctx, proposalId, addresses, shown.Digest, sidecar.SidecarActMcp, nil); !errors.Is(err, sidecar.ErrSidecarActMode) {
		t.Errorf("an agent's: %v", err)
	}
	// a browser asks for the person's own key, whatever the log asks
	said, until := "", int64(0)
	world.running.SetHarnessSavePresence(func(ctx context.Context, step *sidecar.HarnessSaveStep) sidecar.SidecarPresenceCheck {
		said = testSaveFactsText(step.Facts)
		for _, line := range step.Facts {
			if line.Id == sidecar.ApprovalLineUntil {
				until = line.Values[0].Number
			}
		}
		return nil
	})
	if answer, err := ask(&sidecar.DaemonTeamChangeSignParams{ProposalId: proposalId, Addresses: addresses, Digest: shown.Digest}); err != nil ||
		answer.Refusal == nil || answer.Refusal.Code != sidecar.DeviceRevokeCodeCancelled || answer.Position != 0 || answer.Pending {
		t.Errorf("without the person's key: %+v, %v", answer, err)
	}
	// and says whose machine it is, which one, until when and what it can do
	for _, text := range []string{"act=enclave_admitted", "device=" + machine.SidecarId.String(), "address=sam@team.example", "member=" + world.sam.String(),
		"tag=" + enclaveTagId.String(), "identity_key=" + hex.EncodeToString(identityKeySha256[:]), "details=enclave_reach"} {
		if !strings.Contains(said, text) {
			t.Errorf("the sheet doesn't say %q: %q", text, said)
		}
	}
	if until != notAfter {
		t.Errorf("the sheet says until %d, not %d", until, notAfter)
	}
	world.running.SetHarnessSavePresence(nil)
	network.Sync()
	if network.Admitted(machine) {
		t.Fatal("a refused signature let the enclave in")
	}

	if err := sign(&sidecar.DaemonTeamChangeSignParams{ProposalId: proposalId, Addresses: addresses, Digest: shown.Digest}); err != nil {
		t.Fatal(err)
	}
	network.Sync()
	world.standing(world.running, network)
	row := client.State().SidecarRow(machine.SidecarId)
	if row == nil || row.GetCapabilities()&uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_ENCLAVE) == 0 || !slices.Equal(row.GetMemberId(), world.sam.Bytes()) {
		t.Fatalf("the enclave after the signature: %v", row)
	}
	if access, err := world.running.TeamAccess(); err != nil || slices.ContainsFunc(access.Proposals, func(held *sidecar.TeamAccessProposal) bool { return held.ProposalId == proposalId }) {
		t.Errorf("it still waits: %v", err)
	}
}
