//go:build !ios_extension && !sidecar_http

// What a person is told of mail in a network whose policy gives them no address (mail_rules.go): something on a person's
// device to which no rule gives one, nothing once a rule does.

package sidecar

import (
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

func TestMailRulesHeldByWhoHasAnAddress(t *testing.T) {
	for _, c := range []struct {
		name     string
		features AuthFeature
		policy   string
		dana     bool
		amir     bool
	}{
		{name: "no rules"},
		{name: "one with them", features: AuthFeatureMailRules, dana: true, amir: true},
		{name: "a document that says nothing of mail", features: AuthFeatureMailRules, policy: `{ "grants": [
			{ "src": ["autogroup:member"], "dst": ["*"], "allow": ["*"] } ] }`},
		{name: "a document that gives dana one name", policy: `{ "grants": [
			{ "src": ["user:dana@team.example"], "dst": ["mail:hello"], "allow": ["send", "listen"] } ] }`, dana: true},
		{name: "a document that lets all send as a name and dana alone have it", policy: `{ "grants": [
			{ "src": ["autogroup:member"], "dst": ["mail:hello"], "allow": ["send"] },
			{ "src": ["user:dana@team.example"], "dst": ["mail:hello"], "allow": ["listen"] } ] }`, dana: true},
	} {
		world := newAclCompileWorld("who has an address")
		world.authFeatures = c.features
		dana := world.device("dana laptop", world.member("dana@team.example", bridge.MemberRole_MEMBER_ROLE_MEMBER))
		amir := world.device("amir laptop", world.member("amir@team.example", bridge.MemberRole_MEMBER_ROLE_ADMIN))
		if c.policy != "" {
			world.setPolicy(t, c.policy)
		}
		if held := testAclMailEngine(t, world, dana).holdsMailRule(dana, aclTestNow); held != c.dana {
			t.Errorf("%s: dana holds a rule: %t", c.name, held)
		}
		if held := testAclMailEngine(t, world, amir).holdsMailRule(amir, aclTestNow); held != c.amir {
			t.Errorf("%s: amir holds a rule: %t", c.name, held)
		}
	}
	if NewAclEngine(NewId(), nil, nil, nil).holdsMailRule(NewId(), aclTestNow) {
		t.Error("an engine with no state holds a rule")
	}
}

func TestMailRulesStatusSaysWhoChangesIt(t *testing.T) {
	owner, dana := NewId(), NewId()
	admins := []Id{owner}
	for memberId, admin := range map[Id]bool{owner: true, dana: false} {
		if status := mailRulesStatusOf(admins, memberId); status.Admin != admin || !slices.Equal(status.AdminMemberIds, admins) {
			t.Errorf("an Owner or Admin %t: %+v", admin, status)
		}
	}
	if (&MailClient{}).rulesStatus() != nil {
		t.Error("a client that is bound to nothing speaks of rules")
	}
}
