//go:build !sidecar_http && !ios_extension && !js

package sidecar_test

import (
	"bytes"
	"fmt"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// QD-1587's direct admission (QD-1754, QD-1801) on ACL's own compile, at api and every reader: with implicit_tag_owners
// on and the reviewed inventory listing a tag, an Owner's or Admin's own standing untagged device admits a sidecar
// tagged with it alone, the tag taking no owner. Refused: the same admission before the activation, a member's device
// outside the AdminSet, a tag the inventory does not list (alone or beside a listed one), a Delegation over a listed
// tag, a demoted Admin's device, and, once a document replaces the implicit one, the list it suppresses, until that
// document names the tag's owners (second-pass DEC-5).
func TestConfigAdmitImplicitTagDirectly(t *testing.T) {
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
	listed, unlisted := admission.Id("directly admitted server tag"), admission.Id("unreviewed server tag")
	tags, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.ConfigAtomTable{Atoms: []*protocol.ConfigAtomName{
		{Name: "server", AtomId: listed.Bytes()},
	}})
	if err != nil {
		t.Fatal(err)
	}
	admission.SaveHead(func(head *sidecar.ConfigHead) (*sidecar.ConfigHead, error) {
		return head.WithFile(sidecar.ConfigHeadTagsPath, tags)
	})
	notAfter := clock.Now().Add(sidecartest.DefaultListenersNetSettings().TaggedLifetime).UnixMilli()
	admit := func(signer *sidecartest.AdmissionDevice, device *sidecartest.AdmissionDevice, tagIds ...sidecar.Id) []byte {
		return admission.Sign(signer, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admission.Admission(device, tagIds, false, notAfter, 0))
	}
	// whether every reader holds the feature on, the list naming listed, and no tag owner
	listedEverywhere := func(on bool) {
		t.Helper()
		admission.EveryAcl(func(state *sidecar.ConfigState, acl *sidecar.AclState) error {
			aclRows := &protocol.AclRows{}
			if err := proto.Unmarshal(state.Rows().GetAcl(), aclRows); err != nil {
				return err
			}
			names := slices.ContainsFunc(aclRows.GetImplicitAdmissionTagIds(), func(id []byte) bool { return bytes.Equal(id, listed.Bytes()) })
			if state.AuthFeatureOn(sidecar.AuthFeatureImplicitTagOwners) != on || names != on || acl.CanApplyTag(owner.SidecarId, listed) {
				return fmt.Errorf("feature %t, listed %t, owned %t, want %t, %t, false", state.AuthFeatureOn(sidecar.AuthFeatureImplicitTagOwners),
					names, acl.CanApplyTag(owner.SidecarId, listed), on, on)
			}
			return nil
		})
	}

	early := admission.Device("server before the activation", sidecar.Id{})
	admission.MustRefuse(admit(owner, early, listed), sidecar.ErrConfigAuthority)
	listedEverywhere(false)

	admission.ActivateImplicitTagOwners()
	listedEverywhere(true)
	_, member := admission.ConsentedMember("implicit tag member")
	admission.MustRefuse(admit(member, admission.Device("member's server", sidecar.Id{}), listed), sidecar.ErrConfigAuthority)
	admission.MustRefuse(admit(owner, admission.Device("unreviewed server", sidecar.Id{}), unlisted), sidecar.ErrConfigAuthority)
	admission.MustRefuse(admit(owner, admission.Device("half reviewed server", sidecar.Id{}), listed, unlisted), sidecar.ErrConfigAuthority)

	server := admission.Device("directly admitted server", sidecar.Id{})
	admission.MustLand(admit(owner, server, listed))
	admission.MustLand(admit(owner, early, listed))
	if !admission.Admitted(server) || !admission.Admitted(early) {
		t.Fatal("the Owner's direct admissions did not stand")
	}
	listedEverywhere(true)

	adminMember := admission.AdmitMember(owner, "implicit tag admin", bridge.MemberRole_MEMBER_ROLE_MEMBER)
	adminDevice := admission.Device("implicit tag admin laptop", adminMember)
	admission.AdmitDevice(owner, adminDevice, uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_INVITED))
	admission.MustLand(admission.Sign(owner, bridge.SignedType_SIGNED_ADMIN_SET,
		admission.AdminSet([]sidecar.Id{owner.MemberId}, []sidecar.Id{adminMember}, 1)))
	adminServer := admission.Device("admin's directly admitted server", sidecar.Id{})
	admission.MustLand(admit(adminDevice, adminServer, listed))

	// the list gives the tag no owner, so no Delegation over it stands, and no Delegation's key admits by it
	delegation, _ := admission.DelegationStatement("implicit tag delegation", []sidecar.Id{listed}, 1, notAfter)
	admission.MustRefuse(admission.Sign(owner, bridge.SignedType_SIGNED_DELEGATION, delegation), sidecar.ErrConfigAuthority)
	// a demotion ends the path: the Admin's member leaves the AdminSet, and its device's direct admission is refused
	admission.MustLand(admission.Sign(owner, bridge.SignedType_SIGNED_ADMIN_SET,
		admission.AdminSet([]sidecar.Id{owner.MemberId}, nil, 1)))
	admission.MustRefuse(admit(adminDevice, admission.Device("demoted admin's server", sidecar.Id{}), listed), sidecar.ErrConfigAuthority)

	// a document replaces the implicit one: its list goes, and the tag admits only by the owners it names
	admission.SaveAclPolicy([]byte(`{"grants":[]}`), sidecartest.AclSaveMembers{})
	later := admission.Device("server under a document", sidecar.Id{})
	admission.MustRefuse(admit(owner, later, listed), sidecar.ErrConfigAuthority)
	admission.EveryAcl(func(state *sidecar.ConfigState, acl *sidecar.AclState) error {
		aclRows := &protocol.AclRows{}
		if err := proto.Unmarshal(state.Rows().GetAcl(), aclRows); err != nil {
			return err
		}
		if !acl.HasDocument() || len(aclRows.GetImplicitAdmissionTagIds()) != 0 {
			return fmt.Errorf("a document's rows list %x", aclRows.GetImplicitAdmissionTagIds())
		}
		return nil
	})
}
