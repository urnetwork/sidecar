//go:build !sidecar_http && !ios_extension && !js

package sidecar_test

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The Owner admits a tagged server under an explicit grant. Removing the document keeps the server's
// implicit listener rule, subject to the network acknowledgment. Until activation, even this Owner
// cannot admit another tagged server or delegate that authority at the new tip.
func TestAclImplicitTagOwnerAfterDocumentRemoval(t *testing.T) {
	ctx := t.Context()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	faults := sidecartest.NewFaultQueue()
	blobs := sidecartest.NewFakeBlobs(clock, faults, nil, sidecartest.DefaultFakeBlobsSettings())
	cluster, err := blobs.FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	admission := sidecartest.NewAdmissionNet(t, &sidecartest.AdmissionTier{
		Context:    ctx,
		Cluster:    cluster,
		Clock:      clock,
		AclCompile: sidecartest.AclAdmissionCompile,
		NewApi: func(clock sidecar.Clock, cluster sidecar.BlobCluster) sidecartest.AdmissionApi {
			return sidecartest.FakeApiAdmission(sidecartest.NewFakeApi(ctx, clock, faults, nil, cluster, nil))
		},
	})
	t.Cleanup(admission.Close)
	owner := admission.Owner()
	memberId, signerId, publicKey := owner.MemberId, owner.SidecarId, bytes.Clone(owner.PublicKey())
	// A lost role or an ineligible signing device could also cause an authority refusal.
	// Keep the original Owner and signing key fixed across the edit and each restore.
	checkOwner := func(state *sidecar.ConfigState, acl *sidecar.AclState) error {
		member := state.Member(memberId)
		if !bytes.Equal(member.GetMemberId(), memberId.Bytes()) || member.GetRole() != bridge.MemberRole_MEMBER_ROLE_OWNER {
			return fmt.Errorf("the original member no longer has the Owner role")
		}
		device := state.SidecarRow(signerId)
		if owner.MemberId != memberId || owner.SidecarId != signerId || !bytes.Equal(owner.PublicKey(), publicKey) ||
			!bytes.Equal(device.GetSidecarId(), signerId.Bytes()) || !bytes.Equal(device.GetMemberId(), memberId.Bytes()) ||
			!bytes.Equal(state.IdentityKey(signerId), publicKey) {
			return fmt.Errorf("the signing device, its member or its key changed")
		}
		if device.GetNotAfter() != 0 || !state.IsConfigWriter(signerId) || !acl.ConfigSigner(signerId, memberId) {
			return fmt.Errorf("the original Owner device no longer stands as a writer and signer")
		}
		return nil
	}
	server := admission.Device("existing server", sidecar.Id{})
	tagId := admission.Id("server tag")
	tags, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.ConfigAtomTable{Atoms: []*protocol.ConfigAtomName{
		{Name: "server", AtomId: tagId.Bytes()},
	}})
	if err != nil {
		t.Fatal(err)
	}
	admission.SaveHead(func(head *sidecar.ConfigHead) (*sidecar.ConfigHead, error) {
		return head.WithFile(sidecar.ConfigHeadTagsPath, tags)
	})
	if !admission.State().AuthFeatureOn(sidecar.AuthFeatureListeners) {
		admission.SetServiceSettings(&protocol.ServiceSettings{AuthFeatures: uint32(sidecar.AuthFeatureListeners)})
	}
	plan, _ := admission.SaveAclPolicy([]byte(`{
		"tagOwners": {"tag:server": ["autogroup:member"]},
		"grants": [{"src": ["tag:server"], "dst": ["listener:*"], "allow": ["dial"]}]
	}`), nil)
	if id, ok := sidecartest.AclTagAtom(plan, "server"); !ok || id != tagId {
		t.Fatal("saving the document changed the server tag's identity")
	}
	notAfter := clock.Now().Add(sidecartest.DefaultListenersNetSettings().TaggedLifetime).UnixMilli()
	signAdmission := func(device *sidecartest.AdmissionDevice) []byte {
		body := admission.Admission(device, []sidecar.Id{tagId}, false, notAfter, 0)
		return admission.Sign(owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, body)
	}
	admission.EveryAcl(checkOwner)
	admission.MustLand(signAdmission(server))

	// Check both statements before the edit without adding a second server or leaving a delegation.
	next := admission.Device("second server", sidecar.Id{})
	signDelegation := func() []byte {
		body, _ := admission.DelegationStatement("server delegate", []sidecar.Id{tagId}, 1, notAfter)
		return admission.Sign(owner, bridge.SignedType_SIGNED_DELEGATION, body)
	}
	before := admission.ForkedReader(false)
	beforeAcl, err := before.State().Acl()
	if err != nil {
		t.Fatal(err)
	}
	if err := checkOwner(before.State(), beforeAcl); err != nil {
		t.Fatalf("before removal: %v", err)
	}
	for _, signed := range [][]byte{signAdmission(next), signDelegation()} {
		if verdict := before.Check(signed, clock.Now().UnixMilli()); !verdict.Accepted() {
			t.Fatalf("the explicit owner lacks authority before removal: %v", verdict.Refusal)
		}
	}

	pin := admission.SaveHead(func(head *sidecar.ConfigHead) (*sidecar.ConfigHead, error) {
		return head.WithFile(sidecar.ConfigHeadPolicyPath, nil)
	})
	state := admission.State()
	base := state.Base()
	head, err := admission.Heads().ReadConfigHead(ctx, base.GetConfigVersion(), base.GetConfigHeadSha256())
	if err != nil {
		t.Fatal(err)
	}
	if head.HasFile(sidecar.ConfigHeadPolicyPath) || !bytes.Equal(head.File(sidecar.ConfigHeadTagsPath), plan.Head.File(sidecar.ConfigHeadTagsPath)) {
		t.Fatal("expected the same tag inventory with the document removed")
	}

	check := func(state *sidecar.ConfigState, acl *sidecar.AclState) error {
		if err := checkOwner(state, acl); err != nil {
			return err
		}
		if !proto.Equal(state.Pin(), pin) || !state.AuthFeatureOn(sidecar.AuthFeatureListeners) || state.AuthFeatureOn(sidecar.AuthFeature(16)) {
			return fmt.Errorf("unexpected tip or features after removal")
		}
		if acl.HasDocument() || acl.CanApplyTag(owner.SidecarId, tagId) {
			return fmt.Errorf("tag ownership survived document removal")
		}
		tags := state.SidecarRow(server.SidecarId).GetTagIds()
		if len(tags) != 1 || !bytes.Equal(tags[0], tagId.Bytes()) || state.SidecarRow(next.SidecarId) != nil {
			return fmt.Errorf("expected only the original tagged server")
		}
		host := sidecar.AclSidecarSubject(owner.SidecarId)
		reach := acl.ListenerReach(sidecar.AclSidecarSubject(server.SidecarId), host, clock.Now())
		if len(reach) != 1 || !bytes.Equal(reach[0].RuleId, sidecar.ListenersImplicitRuleId().Bytes()) {
			return fmt.Errorf("expected the implicit listener rule, got %v", reach)
		}
		if len(acl.ListenerReach(sidecar.AclSidecarSubject(next.SidecarId), host, clock.Now())) != 0 {
			return fmt.Errorf("the refused server reached the host")
		}
		return nil
	}
	admission.EveryAcl(check)

	// Sign again at the new tip so a stale header cannot account for a refusal.
	statements := [][]byte{signAdmission(next), signDelegation()}
	for _, signed := range statements {
		admission.MustRefuse(signed, sidecar.ErrConfigAuthority)
		admission.EveryAcl(check)
	}
	for _, rowsOnly := range []bool{false, true} {
		reader := admission.ForkedReader(rowsOnly)
		acl, err := reader.State().Acl()
		if err != nil {
			t.Fatal(err)
		}
		if err := check(reader.State(), acl); err != nil {
			t.Fatalf("restored reader with rowsOnly=%t: %v", rowsOnly, err)
		}
		for _, signed := range statements {
			verdict := reader.Check(signed, clock.Now().UnixMilli())
			if verdict.Accepted() || !errors.Is(verdict.Refusal, sidecar.ErrConfigAuthority) {
				t.Fatalf("restored reader with rowsOnly=%t should refuse for lack of authority, got %v", rowsOnly, verdict.Refusal)
			}
		}
	}

	// Compile the same host and source at the same pin with absent and current acknowledgment inputs.
	view, err := sidecar.NewBridgeConfigView(state, head, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, ack := range []*sidecar.BridgeListenersNetworkAck{nil, {}} {
		local := &sidecar.BridgeCompileLocal{SidecarId: owner.SidecarId, Sources: []sidecar.Id{server.SidecarId}, ListenersNetworkAck: ack}
		compiled, err := sidecar.CompileBridgeState(view, local, nil)
		if err != nil {
			t.Fatal(err)
		}
		if compiled.State.GetHasDocument() || !proto.Equal(compiled.State.GetAuth(), pin) {
			t.Fatal("the host compiled a different policy")
		}
		rules := &bridge.BridgeRules{}
		if err := proto.Unmarshal(compiled.State.GetRules(), rules); err != nil {
			t.Fatal(err)
		}
		var listener []*bridge.BridgeRuleReach
		for _, subject := range rules.GetSubjects() {
			if bytes.Equal(subject.GetSidecarId(), server.SidecarId.Bytes()) {
				if !subject.GetTagged() {
					t.Fatal("the server lost its tag during bridge compilation")
				}
				listener = append(listener, subject.GetListener()...)
			}
		}
		if (ack == nil && len(listener) != 0) || (ack != nil && len(listener) != 1) {
			t.Fatalf("network acknowledgment present %t, listener rows %v", ack != nil, listener)
		}
	}
}
