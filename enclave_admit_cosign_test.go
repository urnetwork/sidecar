//go:build !ios_extension && !sidecar_http

// The cosign of an agents' enclave's admission where self_admit is off (QD-1533) on a sidecar whose posts the test
// reads, its authority's open proposals the enclave net's: the card names the incarnation, its sponsor, its tag and
// what admitting it gives; the cosign the device signs is the one the log takes to complete it; and a call no person
// confirmed, a device that may not cosign and a proposal that is no open enclave admission sign nothing.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The act tests' authority, its open proposals the net's state's, or a row the test sets in their place.
type testEnclaveCosignAuthority struct {
	*testActAuthority
	net  *testConfigNet
	rows map[[sha256.Size]byte]*bridge.ProposalRow
}

func (self *testEnclaveCosignAuthority) PendingProposal(proposalId []byte) *bridge.ProposalRow {
	if len(proposalId) != sha256.Size {
		return nil
	}
	if row, found := self.rows[[sha256.Size]byte(proposalId)]; found {
		return proto.Clone(row).(*bridge.ProposalRow)
	}
	if row := testConfigProposalRow(self.net.log.State(), proposalId); row != nil {
		return proto.Clone(row).(*bridge.ProposalRow)
	}
	return nil
}

func (self *testEnclaveCosignAuthority) Settings() *bridge.ProjectionSettings {
	return self.net.log.State().Settings()
}

// A sidecar whose posts the test reads, an Admin's approval-capable device by its authority, beside the enclave net
// whose sponsor's device proposed an incarnation's admission.
type testEnclaveCosignWorld struct {
	net         *testEnclaveCosignNet
	sidecar     *Sidecar
	delta       *testDeltaApi
	authority   *testEnclaveCosignAuthority
	enclaveId   Id
	incarnation testConfigDevice
	admit       *protocol.SidecarAdmit
	proposalId  []byte
}

func newTestEnclaveCosignWorld(t *testing.T) *testEnclaveCosignWorld {
	t.Helper()
	net := newTestEnclaveCosignNet(t)
	sidecar, actAuthority, delta := newActTestSidecar(t)
	if !sidecar.applyTransition(sidecarTransition{to: SidecarStateOffline, generation: 1}) {
		t.Fatal("no move to offline")
	}
	identity := sidecar.currentIdentity()
	actAuthority.sidecars[identity.SidecarId] = &AclSidecar{
		Row:      &bridge.SidecarRow{SidecarId: identity.SidecarId.Bytes(), MemberId: net.admin.memberId.Bytes()},
		MemberId: net.admin.memberId,
	}
	// its person agreed to it
	actAuthority.consents[[2]Id{identity.SidecarId, net.admin.memberId}] = true
	authority := &testEnclaveCosignAuthority{testActAuthority: actAuthority, net: net.testConfigNet, rows: map[[sha256.Size]byte]*bridge.ProposalRow{}}
	t.Cleanup(sidecar.InstallAuthority(authority))
	world := &testEnclaveCosignWorld{
		net: net, sidecar: sidecar, delta: delta, authority: authority,
		enclaveId: testConfigId("cosign card enclave"), incarnation: net.incarnation("cosign card incarnation"),
	}
	world.admit = net.enclaveAdmission(world.incarnation, net.member, world.enclaveId)
	verdict, proposalId := net.propose(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, world.admit)
	if !verdict.Accepted() {
		t.Fatalf("the sponsor's proposal: %v", verdict.Refusal)
	}
	world.proposalId = proposalId
	return world
}

// The card names the incarnation, its identity key's hash, its sponsor, its tag, its not_after, its proposer and its
// expiry, and says what admitting it gives, from the log's ids alone.
func TestEnclaveAdmitProposalCard(t *testing.T) {
	world := newTestEnclaveCosignWorld(t)
	card, err := world.sidecar.PreviewEnclaveAdmitProposal(world.proposalId)
	if err != nil {
		t.Fatal(err)
	}
	identityKeySha256 := bridge.SigningKeyHash(world.incarnation.publicKey())
	row := testConfigProposalRow(world.net.log.State(), world.proposalId)
	if !bytes.Equal(card.ProposalId, world.proposalId) || card.SidecarId != world.incarnation.sidecarId ||
		!bytes.Equal(card.IdentityPublicKeySha256, identityKeySha256[:]) || card.SponsorMemberId != world.net.member ||
		card.EnclaveTagId != EnclaveIdTagAtom(world.enclaveId) || card.NotAfter.UnixMilli() != world.admit.GetNotAfter() ||
		len(card.Signers) != 1 || !bytes.Equal(card.Signers[0], world.net.sponsorDevice.sidecarId.Bytes()) ||
		card.ProposedAt != row.GetProposedAt() || card.ProposalNotAfter.UnixMilli() != row.GetNotAfterMs() || card.Presence {
		t.Fatalf("the card: %+v", card)
	}
	for _, want := range []string{
		hex.EncodeToString(world.incarnation.sidecarId.Bytes()), hex.EncodeToString(world.net.member.Bytes()),
		hex.EncodeToString(EnclaveIdTagAtom(world.enclaveId).Bytes()), hex.EncodeToString(identityKeySha256[:]),
		hex.EncodeToString(world.net.sponsorDevice.sidecarId.Bytes()), "an agents' enclave", "holds none of their authority",
		card.ProposalNotAfter.UTC().Format(time.RFC3339),
	} {
		if !strings.Contains(card.Text, want) {
			t.Errorf("the card's words %q do not name %q", card.Text, want)
		}
	}

	// any other id, or a row of another kind or statement, is no open enclave admission
	other := proto.Clone(row).(*bridge.ProposalRow)
	other.Kind = uint32(bridge.ProposalKind_PROPOSAL_KIND_AUTHORITY)
	otherId := sha256.Sum256([]byte("a k-of-n proposal"))
	world.authority.rows[otherId] = other
	revoke := proto.Clone(row).(*bridge.ProposalRow)
	revoke.StatementType = uint32(bridge.SignedType_SIGNED_SIDECAR_REVOKE)
	revokeId := sha256.Sum256([]byte("an enclave kind proposing a revocation"))
	world.authority.rows[revokeId] = revoke
	for _, proposalId := range [][]byte{otherId[:], revokeId[:], make([]byte, sha256.Size), world.proposalId[:16]} {
		if _, err := world.sidecar.PreviewEnclaveAdmitProposal(proposalId); !errors.Is(err, ErrEnclaveAdmitProposalUnknown) {
			t.Errorf("%x: %v", proposalId, err)
		}
	}
}

// An Admin's device signs the cosign on its person's confirmation, the AuthorityCosign the log takes to admit the
// incarnation; a call no person confirmed, a device that may not cosign, as one that its person never agreed to
// (DESIGN-COMPUTE §16.6), and a closed proposal sign nothing.
func TestEnclaveAdmitCosignSignsOnConfirmation(t *testing.T) {
	world := newTestEnclaveCosignWorld(t)
	if _, err := world.sidecar.CosignEnclaveAdmitProposal(context.Background(), world.proposalId, SidecarActMcp, nil); !errors.Is(err, ErrSidecarActMode) {
		t.Errorf("an MCP call: %v", err)
	}
	identity := world.sidecar.currentIdentity()
	signedAlready := proto.Clone(testConfigProposalRow(world.net.log.State(), world.proposalId)).(*bridge.ProposalRow)
	signedAlready.Signers = append(signedAlready.Signers, &bridge.ProposalSigner{Signer: identity.SidecarId.Bytes(), At: signedAlready.GetProposedAt() + 1})
	signedAlreadyId := sha256.Sum256([]byte("this device signed it already"))
	world.authority.rows[signedAlreadyId] = signedAlready
	if _, err := world.sidecar.CosignEnclaveAdmitProposal(context.Background(), signedAlreadyId[:], SidecarActConfirmed, nil); !errors.Is(err, ErrEnclaveAdmitCosigner) {
		t.Errorf("a signer already: %v", err)
	}
	consent := [2]Id{identity.SidecarId, world.net.admin.memberId}
	world.authority.consents[consent] = false
	if _, err := world.sidecar.CosignEnclaveAdmitProposal(context.Background(), world.proposalId, SidecarActConfirmed, nil); !errors.Is(err, ErrEnclaveAdmitCosigner) {
		t.Errorf("a device that its person never agreed to: %v", err)
	}
	world.authority.consents[consent] = true
	if len(world.delta.postsSoFar()) != 0 {
		t.Fatal("a refused cosign was posted")
	}

	_, err := world.sidecar.CosignEnclaveAdmitProposal(context.Background(), world.proposalId, SidecarActConfirmed, nil)
	signedCount := 1
	if harnessSavesInBrowser {
		// a browser has the person's key confirm a sheet that says whose machine it is, from the network's policy. This
		// world holds none, so nobody can be asked and nothing is signed
		// (TestAnAdminLetsAMembersEnclaveInWhereMembersMayNot has the sheet)
		signedCount = 0
		if !errors.Is(err, ErrHarnessConfigRefused) {
			t.Fatalf("a browser signs what no sheet says: %v", err)
		}
	} else if err != nil {
		t.Fatal(err)
	}
	posts := world.delta.postsSoFar()
	if len(posts) != signedCount {
		t.Fatalf("%d posts", len(posts))
	}
	for _, post := range posts {
		signed := &bridge.Signed{}
		cosign := &protocol.AuthorityCosign{}
		if err := proto.Unmarshal(post, signed); err != nil || bridge.SignedType(signed.GetType()) != bridge.SignedType_SIGNED_AUTHORITY_COSIGN ||
			proto.Unmarshal(signed.GetBody(), cosign) != nil || !bytes.Equal(cosign.GetProposalId(), world.proposalId) {
			t.Fatalf("posted a %s naming %x", bridge.SignedType(signed.GetType()), cosign.GetProposalId())
		}
	}
	// the same cosign, as the log takes it from the Admin's device in the test's network
	if verdict := world.net.cosign(world.net.admin, world.proposalId); !verdict.Accepted() || !bytes.Equal(verdict.CompletedProposalId, world.proposalId) {
		t.Fatalf("the cosign in the log: %v", verdict.Refusal)
	}
	if world.net.log.State().SidecarRow(world.incarnation.sidecarId) == nil {
		t.Fatal("the incarnation was not admitted")
	}
	if _, err := world.sidecar.CosignEnclaveAdmitProposal(context.Background(), world.proposalId, SidecarActConfirmed, nil); !errors.Is(err, ErrEnclaveAdmitProposalUnknown) {
		t.Errorf("the closed proposal: %v", err)
	}

	// a tagged device, an incarnation among them, is no approval-capable one
	world.authority.testActAuthority.sidecars[identity.SidecarId] = &AclSidecar{
		Row:    &bridge.SidecarRow{SidecarId: identity.SidecarId.Bytes(), TagIds: [][]byte{EnclaveTagAtom().Bytes()}},
		TagIds: []Id{EnclaveTagAtom()},
	}
	next := world.net.incarnation("cosign card incarnation 2")
	_, nextId := world.net.propose(world.net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, world.net.enclaveAdmission(next, world.net.member, world.enclaveId))
	if _, err := world.sidecar.CosignEnclaveAdmitProposal(context.Background(), nextId, SidecarActConfirmed, nil); !errors.Is(err, ErrEnclaveAdmitCosigner) {
		t.Errorf("a tagged device: %v", err)
	}
	if len(world.delta.postsSoFar()) != signedCount {
		t.Error("a refused cosign was posted")
	}
}
