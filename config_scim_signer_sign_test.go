//go:build !ios_extension && !sidecar_http

// The queue that ConfigScimSigner signs (config_scim_signer.go), on config_scim_signer_test.go's network. An indexer is a
// computer that is always on (DESIGN, owner decision 150), so the iPhone's extension and the page's small part sign none.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// ConfigScimSigner on the indexer scim_signer names: of the queue, a member outside the AdminSet gets its MemberRevoke,
// an AdminSet member is left to admin devices, a member already gone is passed; on a sidecar the setting does not
// name, a pass signs nothing; and where the log covers the act with a presence countersignature, the pass stops.
func TestTheScimSignerSignsTheQueueItMay(t *testing.T) {
	net := newTestConfigNet(t)
	leaver, _ := net.consentedMember("queued leaver")
	admin := net.admitAdmin("queued admin")
	sidecar, authority, deltaApi, _ := newTestMemberRemoveSidecar(t, net)
	identity := sidecar.currentIdentity()
	gone := testConfigId("already gone")
	source := &testScimChangeSource{memberIds: []Id{gone, admin.memberId, leaver}}
	signer := NewConfigScimSigner(context.Background(), sidecar, source, &ConfigScimSignerSettings{PassMaxCount: 64})
	defer signer.Close()

	pass, err := signer.Pass(context.Background())
	if err != nil || pass.Designated || len(deltaApi.postsSoFar()) != 0 {
		t.Fatalf("a pass on a sidecar the setting does not name: %+v %v", pass, err)
	}

	net.designateScimSigner(identity.SidecarId, 2)
	authority.setState(net.log.State())
	pass, err = signer.Pass(context.Background())
	if err != nil || !pass.Designated {
		t.Fatalf("the pass: %+v %v", pass, err)
	}
	if !slices.Equal(pass.Signed, []Id{leaver}) || !slices.Equal(pass.AdminSet, []Id{admin.memberId}) || !slices.Equal(pass.Gone, []Id{gone}) {
		t.Errorf("signed %v, admin set %v, gone %v", pass.Signed, pass.AdminSet, pass.Gone)
	}
	posts := deltaApi.postsSoFar()
	signed := &bridge.Signed{}
	if len(posts) != 1 || proto.Unmarshal(posts[0], signed) != nil || bridge.SignedType(signed.GetType()) != bridge.SignedType_SIGNED_MEMBER_REVOKE {
		t.Fatalf("posted %d statements", len(posts))
	}

	// a live presence key the log covers the MemberRevoke by: the headless indexer stops rather than sign
	addTestPresenceKey(t, authority.testActAuthority)
	authority.edit(func() {
		authority.covered[bridge.SignedType_SIGNED_MEMBER_REVOKE] = true
	})
	pass, err = signer.Pass(context.Background())
	if err != nil || !pass.PresenceNeeded || len(pass.Signed) != 0 || len(deltaApi.postsSoFar()) != 1 {
		t.Errorf("a covered pass: %+v %v, %d posts", pass, err, len(deltaApi.postsSoFar()))
	}

	source.err = errors.New("the queue is unreachable")
	if _, err := signer.Pass(context.Background()); err == nil {
		t.Error("a queue that answers no list passed")
	}
}
