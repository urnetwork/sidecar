//go:build !sidecar_http && !ios_extension && !js

package sidecar_test

import (
	"fmt"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A canonical tags file gives a tag its identity. Until activation, its presence alone gives the Owner
// no authority to admit a tagged sidecar (QD-1587, QD-1754). Compare the same signer, tag and server
// after the writer saves a document that grants that authority. Check each reader without starting any listener.
func TestAclImplicitTagAdmissionRequiresExplicitOwnerUntilActivation(t *testing.T) {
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
	server := admission.Device("unowned tag server", sidecar.Id{})
	tagId := admission.Id("unowned server tag")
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
	notAfter := clock.Now().Add(sidecartest.DefaultListenersNetSettings().TaggedLifetime).UnixMilli()
	sign := func() []byte {
		return admission.Sign(owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT,
			admission.Admission(server, []sidecar.Id{tagId}, false, notAfter, 0))
	}
	check := func(document, admitted bool) {
		t.Helper()
		admission.EveryAcl(func(state *sidecar.ConfigState, acl *sidecar.AclState) error {
			if !state.AuthFeatureOn(sidecar.AuthFeatureListeners) || state.AuthFeatureOn(sidecar.AuthFeature(16)) {
				return fmt.Errorf("unexpected features %s", state.AuthFeatures())
			}
			if acl.HasDocument() != document || acl.CanApplyTag(owner.SidecarId, tagId) != document {
				return fmt.Errorf("document and tag ownership should both be %t", document)
			}
			if (state.SidecarRow(server.SidecarId) != nil) != admitted {
				return fmt.Errorf("the server's admission row should be present %t", admitted)
			}
			reach := acl.ListenerReach(sidecar.AclSidecarSubject(server.SidecarId), sidecar.AclSidecarSubject(owner.SidecarId), clock.Now())
			if (len(reach) != 0) != admitted {
				return fmt.Errorf("admitted %t, listener rules %v", admitted, reach)
			}
			return nil
		})
	}

	check(false, false)
	admission.MustRefuse(sign(), sidecar.ErrConfigAuthority)
	check(false, false)

	plan, _ := admission.SaveAclPolicy([]byte(`{
		"tagOwners": {"tag:server": ["autogroup:member"]},
		"grants": [{"src": ["tag:server"], "dst": ["listener:*"], "allow": ["dial"]}]
	}`), nil)
	if id, ok := sidecartest.AclTagAtom(plan, "server"); !ok || id != tagId {
		t.Fatal("saving the document changed the server tag's identity")
	}
	check(true, false)
	admission.MustLand(sign())
	check(true, true)
}
