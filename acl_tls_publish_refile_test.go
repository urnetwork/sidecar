//go:build !ios_extension

// The publication eligible for BR5 re-filing, read from a verified ACL state.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A re-file pins the current, unexpired grant to its publisher and socket.
func TestAclTlsPublishRefileRequiresTheOwnersActiveGrant(t *testing.T) {
	world := newAclGrantFileWorld(t)
	state := world.cast.fixture.state(t)
	grantId := world.publishActivate.GetGrantId()
	grant, err := state.tlsPublishRefilePredecessor(world.cast.laptop, aclGrantFileSocket, grantId, aclTestNow.UnixMilli())
	if err != nil || grant == nil || !bytes.Equal(grant.row.GetRuleId(), grantId) {
		t.Fatalf("the active requested grant was not selected: %v", err)
	}

	for _, refusal := range []struct {
		label     string
		subjectId Id
		name      string
		grantId   []byte
		nowMs     int64
	}{
		{"another device", world.cast.phone, aclGrantFileSocket, grantId, aclTestNow.UnixMilli()},
		{"another port", world.cast.laptop, "tls/8443/" + aclGrantFileHost, grantId, aclTestNow.UnixMilli()},
		{"a stale grant", world.cast.laptop, aclGrantFileSocket, make([]byte, sha256.Size), aclTestNow.UnixMilli()},
		{"the expiry", world.cast.laptop, aclGrantFileSocket, grantId, grant.expiresMs},
	} {
		if _, err := state.tlsPublishRefilePredecessor(refusal.subjectId, refusal.name, refusal.grantId, refusal.nowMs); !errors.Is(err, ErrConfigAuthority) {
			t.Errorf("%s was not refused: %v", refusal.label, err)
		}
	}
}

// Another device can publish through a host-only rule and separate listen grant.
func TestAclTlsPublishRefileRefusesAnAdditionalEffectiveGrant(t *testing.T) {
	world := newAclGrantFileWorld(t)
	fixture := world.cast.fixture
	grantId := world.publishActivate.GetGrantId()
	nowMs := aclTestNow.UnixMilli()
	publish, listen := protocol.AclAction_ACL_ACTION_PUBLISH, protocol.AclAction_ACL_ACTION_LISTEN
	publisherAtom := fixture.sidecarAtom(world.cast.laptop)
	otherAtom := fixture.sidecarAtom(world.cast.ownerDevice)
	host := &protocol.AclTarget{PublicName: aclGrantFileHost}
	socket := &protocol.AclTarget{PublicName: aclGrantFileSocket}
	otherSocket := &protocol.AclTarget{PublicName: "tls/8443/" + aclGrantFileHost}

	fixture.rule([]Id{otherAtom}, []*protocol.AclTarget{host, otherSocket}, publish, listen)
	// A host-only rule for this publisher is shadowed by its exact publish-and-listen grant.
	fixture.rule([]Id{publisherAtom}, []*protocol.AclTarget{host}, publish)
	if _, err := fixture.state(t).tlsPublishRefilePredecessor(world.cast.laptop, aclGrantFileSocket, grantId, nowMs); err != nil {
		t.Fatalf("another port or a shadowed rule refused the grant: %v", err)
	}

	fixture.rule([]Id{otherAtom}, []*protocol.AclTarget{host}, publish)
	fixture.rule([]Id{otherAtom}, []*protocol.AclTarget{socket}, listen)
	if _, err := fixture.state(t).tlsPublishRefilePredecessor(world.cast.laptop, aclGrantFileSocket, grantId, nowMs); !errors.Is(err, ErrConfigAuthority) {
		t.Fatalf("the additional publisher was not refused: %v", err)
	}
}
