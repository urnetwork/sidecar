//go:build !sidecar_http && !ios_extension

// ActiveGrant's last test of a publish, acl_grant_publish.go's agreement, on a publish's sign-in fields (owner decisions
// 811, 812; QD-1510): a grant covers a publish only where it gives the open routes and visitors-pay mode the action
// asks, so a kept action never passes on a grant that serves its endpoint otherwise than its approver saw.

package sidecar

import (
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A standing grant covers a publish asking exactly its open routes and visitors-pay mode, an action that sets neither
// matching only a grant with neither, off written as unspecified or as off alike on either side; any other ask is not
// covered, in either direction.
func TestAclActiveGrantPublishAgreesOnTheSignInFields(t *testing.T) {
	fixture := newAclTestFixture()
	owner := fixture.member(bridge.MemberRole_MEMBER_ROLE_OWNER)
	device := fixture.device(owner)
	members, accounts := protocol.AclAudience_ACL_AUDIENCE_MEMBERS, protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS
	unspecified, off := protocol.AclVisitorPays_ACL_VISITOR_PAYS_UNSPECIFIED, protocol.AclVisitorPays_ACL_VISITOR_PAYS_OFF
	ask, required := protocol.AclVisitorPays_ACL_VISITOR_PAYS_ASK, protocol.AclVisitorPays_ACL_VISITOR_PAYS_REQUIRED
	rule := func(host string, audience protocol.AclAudience, openRoutes bool, visitorPays protocol.AclVisitorPays) {
		standing := fixture.rule([]Id{fixture.sidecarAtom(device)}, []*protocol.AclTarget{{PublicName: host}, {PublicName: "tls/443/" + host}},
			protocol.AclAction_ACL_ACTION_PUBLISH, protocol.AclAction_ACL_ACTION_LISTEN)
		standing.Audience, standing.OpenRoutes, standing.VisitorPays = audience, openRoutes, visitorPays
	}
	rule("shop", accounts, true, ask)
	rule("plain", members, false, unspecified)
	rule("written-off", members, false, off)
	engine := NewAclEngine(device, nil, nil, &AclEngineSettings{ClockSkew: 0})
	if err := engine.Install(fixture.state(t), nil); err != nil {
		t.Fatal(err)
	}
	publish := func(host string, audience protocol.AclAudience, openRoutes bool, visitorPays protocol.AclVisitorPays) *StoredCanonicalAction {
		stored, err := NewCanonicalAction(&protocol.CanonicalAction{
			Kind: uint32(SidecarActionPublish), Host: host, Port: 443, Audience: uint32(audience),
			AppMode: uint32(protocol.AclAppMode_ACL_APP_MODE_HTTP), Subject: device.Bytes(),
			GrantDst: []string{"dns:" + host, "sock:tls/443/" + host}, GrantAllow: []string{"publish", "listen"},
			OpenRoutes: openRoutes, VisitorPays: uint32(visitorPays),
		})
		if err != nil {
			t.Fatal(err)
		}
		return stored
	}
	cases := []struct {
		name    string
		action  *StoredCanonicalAction
		covered bool
	}{
		{name: "the grant's own fields", action: publish("shop", accounts, true, ask), covered: true},
		{name: "another visitors-pay mode", action: publish("shop", accounts, true, required)},
		{name: "no open routes, where the grant opens some", action: publish("shop", accounts, false, ask)},
		{name: "visitors' pay off, where the grant asks them", action: publish("shop", accounts, true, unspecified)},
		{name: "neither, on a grant with neither", action: publish("plain", members, false, unspecified), covered: true},
		{name: "off written, on a grant with neither", action: publish("plain", members, false, off), covered: true},
		{name: "neither, on a grant writing off", action: publish("written-off", members, false, unspecified), covered: true},
		{name: "open routes, on a grant with none", action: publish("plain", members, true, unspecified)},
		{name: "visitors asked, on a grant with them off", action: publish("plain", members, false, ask)},
	}
	for _, c := range cases {
		if covered := engine.ActiveGrant(c.action, device, aclTestNow); covered != c.covered {
			t.Errorf("%s: covered %t", c.name, covered)
		}
	}
}
