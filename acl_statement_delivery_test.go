package sidecar

// An approver's device filing an approval in the log for a requester that does not read it (acl_statement_delivery.go).

import (
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An ApprovalDelivery to requesterId whose sealed answer is blockCount blocks of what no key opens.
func aclTestDelivery(requesterId Id, blockCount int) *protocol.ApprovalDelivery {
	return &protocol.ApprovalDelivery{
		RequesterSidecarId: requesterId.Bytes(),
		Sealed:             make([]byte, DefaultAclApprovalDeliverySettings().SealedByteCount(blockCount)),
	}
}

// §8.8's ApprovalDelivery row: an approval-capable, consented device files one to another sidecar the rows admit, a tagged
// or a suspended one among them, sealed within the format's lengths. Nobody else's is taken, and one that is moves no row.
func TestAclApprovalDeliverySignersAndShape(t *testing.T) {
	cast := newAclStatementCast()
	fixture := cast.fixture
	enclave := fixture.device(cast.member, cast.laptop.Bytes())
	fixture.admission(enclave).Ephemeral = true
	unconsented := fixture.device(cast.admin, nil)
	state := fixture.state(t)
	state, _ = fixture.apply(t, state, fixture.statement(bridge.SignedType_SIGNED_SUSPEND,
		&bridge.Suspend{Subject: cast.phone.Bytes(), SuspendId: aclTestSuspendId("requester")}, cast.adminDevice))
	settings := DefaultAclApprovalDeliverySettings()
	most := (settings.SealedMaxByteCount - settings.SealedByteCount(0)) / settings.SealedPadByteCount
	sealed := func(byteCount int) *protocol.ApprovalDelivery {
		return &protocol.ApprovalDelivery{RequesterSidecarId: cast.agent.Bytes(), Sealed: make([]byte, byteCount)}
	}
	file := func(delivery *protocol.ApprovalDelivery, signer Id) *AclStatement {
		return fixture.statement(bridge.SignedType_SIGNED_APPROVAL_DELIVERY, delivery, signer)
	}
	cases := []struct {
		name      string
		statement *AclStatement
		refusal   error
	}{
		{name: "an admin's to a member's device", statement: file(aclTestDelivery(cast.laptop, 4), cast.adminDevice)},
		{name: "a sponsor's to its tagged agent", statement: file(aclTestDelivery(cast.agent, 4), cast.laptop)},
		{name: "to an ephemeral device", statement: file(aclTestDelivery(enclave, 4), cast.adminDevice)},
		{name: "to a suspended device", statement: file(aclTestDelivery(cast.phone, 4), cast.adminDevice)},
		{name: "of the most blocks", statement: file(aclTestDelivery(cast.agent, most), cast.adminDevice)},
		{name: "from a tagged agent", statement: file(aclTestDelivery(cast.laptop, 4), cast.agent), refusal: ErrConfigAuthority},
		{name: "from an ephemeral device", statement: file(aclTestDelivery(cast.laptop, 4), enclave), refusal: ErrConfigAuthority},
		{name: "from a device nobody consented to", statement: file(aclTestDelivery(cast.laptop, 4), unconsented), refusal: ErrConfigAuthority},
		{name: "from a suspended device", statement: file(aclTestDelivery(cast.laptop, 4), cast.phone), refusal: ErrConfigAuthority},
		{name: "from a revoked device", statement: file(aclTestDelivery(cast.laptop, 4), cast.revoked), refusal: ErrConfigAuthority},
		{name: "from a read_only device", statement: file(aclTestDelivery(cast.laptop, 4), cast.pageWorker), refusal: ErrConfigReadOnly},
		{name: "from a sidecar nobody admitted", statement: file(aclTestDelivery(cast.laptop, 4), NewId()), refusal: ErrConfigSigner},
		{name: "by k of n", statement: fixture.authorityStatement(bridge.SignedType_SIGNED_APPROVAL_DELIVERY, aclTestDelivery(cast.laptop, 4), cast.ownerDevice, cast.adminDevice),
			refusal: ErrConfigRule},
		{name: "to its own signer", statement: file(aclTestDelivery(cast.adminDevice, 4), cast.adminDevice), refusal: ErrConfigRule},
		{name: "to a revoked device", statement: file(aclTestDelivery(cast.revoked, 4), cast.adminDevice), refusal: ErrConfigRule},
		{name: "to a sidecar nobody admitted", statement: file(aclTestDelivery(NewId(), 4), cast.adminDevice), refusal: ErrConfigRule},
		{name: "to a short id", statement: file(&protocol.ApprovalDelivery{RequesterSidecarId: []byte{1}, Sealed: aclTestDelivery(cast.agent, 4).GetSealed()}, cast.adminDevice), refusal: ErrConfigRule},
		{name: "with nothing sealed", statement: file(sealed(0), cast.adminDevice), refusal: ErrConfigRule},
		{name: "with no block", statement: file(aclTestDelivery(cast.agent, 0), cast.adminDevice), refusal: ErrConfigRule},
		{name: "a byte short of a block", statement: file(sealed(settings.SealedByteCount(4)-1), cast.adminDevice), refusal: ErrConfigRule},
		{name: "past the most blocks", statement: file(aclTestDelivery(cast.agent, most+1), cast.adminDevice), refusal: ErrConfigRule},
	}
	for _, c := range cases {
		verdict, err := state.CheckStatement(c.statement, nil)
		if c.refusal != nil {
			if !errors.Is(err, c.refusal) {
				t.Errorf("%s: %v, want %v", c.name, err, c.refusal)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		rows, effect, err := state.ApplyStatement(c.statement, verdict)
		if err != nil || !proto.Equal(rows, state.Rows()) || effect.OwnerConfirmed != nil || len(effect.SuspendedSubjectIds) != 0 || len(effect.UnsuspendedSubjectIds) != 0 {
			t.Errorf("%s: it moved the rows: %v, %+v", c.name, err, effect)
		}
	}
}

// The log takes one from an admin's device as every reader judges it, and the same statement a second time is refused as
// any repeat is, so nobody files another's again.
func TestApprovalDeliveryThroughTheLog(t *testing.T) {
	net := newTestConfigNet(t)
	member := net.admitMemberDevice("requester")
	delivery := aclTestDelivery(member.sidecarId, 4)
	delivery.Header = net.header()
	signed := net.sign(net.owner, bridge.SignedType_SIGNED_APPROVAL_DELIVERY, delivery)
	if verdict := net.log.Check(signed, net.timeMs+1000); !verdict.Accepted() {
		t.Fatalf("an owner's: %v", verdict.Refusal)
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_APPROVAL_DELIVERY, delivery)
	net.everyReaderAgrees()
}

// What an api or a device from before a statement kind does with one, as a build from before ApprovalDelivery does with
// 0x1110: api refuses it, so nothing is sequenced and its device files it again later. A device that reads one refuses it
// at its own position, keeps its rows and reads on, past every base that folds it. A base whose tail says that it took
// effect, as a newer writer's says of one filed while it wrote, stops that device's log as a fork does.
func TestStatementKindABuildDoesNotName(t *testing.T) {
	unnamed := bridge.SignedType(0x12FF)
	net := newTestConfigNet(t)
	member := net.admitMemberDevice("requester")
	delivery := aclTestDelivery(member.sidecarId, 4)
	delivery.Header = net.header()
	body := testConfigMarshal(t, delivery)
	signed := testConfigMarshal(t, &bridge.Signed{
		Body:      body,
		SignerId:  net.owner.sidecarId.Bytes(),
		Signature: net.owner.signingKey().Sign(bridge.SignedPurposeAcl, unnamed, body),
		Type:      uint32(unnamed),
	})
	if verdict := net.apiAtTip().Check(signed, net.timeMs+1000); !errors.Is(verdict.Refusal, ErrConfigRule) {
		t.Fatalf("at api: %v", verdict.Refusal)
	}
	before := net.log.State()
	if verdict := net.push(net.makeEntry(bridge.AuthEntryKindStatement, signed)); !errors.Is(verdict.Refusal, ErrConfigRule) {
		t.Fatalf("in the log: %v", verdict.Refusal)
	}
	at := net.n
	if !proto.Equal(before.Rows(), net.log.State().Rows()) {
		t.Error("it moved the rows")
	}
	next := aclTestDelivery(member.sidecarId, 4)
	next.Header = net.header()
	net.mustPost(net.owner, bridge.SignedType_SIGNED_APPROVAL_DELIVERY, next)
	net.everyReaderAgrees()

	// the entry in the tail, with the statement after it, which this build took
	rows, threshold := net.statesAt[at-1].Rows(), net.statesAt[at-1].threshold
	newer := net.makeBaseWithVerdicts(net.owner, rows, at-1, 2, threshold, configEncodeTailVerdicts([]uint8{configTailEffect, configTailEffect}))
	if _, err := net.newReader().Apply(newer, net.source); !errors.Is(err, ErrConfigFork) {
		t.Errorf("a base that says it took effect: %v", err)
	}
	if verdict := net.fold(net.owner, net.n, 2); !verdict.Accepted() {
		t.Fatalf("a base that folds it: %v", verdict.Refusal)
	}
	net.everyReaderAgrees()
}
