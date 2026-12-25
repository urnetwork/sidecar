//go:build !ios_extension && !sidecar_http

// What a person is told of mail in a network made before its default rules (mail_rules.go): something on a person's
// device to which no rule gives an address, nothing once a rule does.

package sidecar

import (
	"errors"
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
		{name: "a network made before the rules"},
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
	admins, pausing := []Id{owner}, []Id{NewId()}
	for _, c := range []struct {
		name     string
		feature  AuthFeatureStatus
		memberId Id
		document bool
		want     *MailRulesStatus
	}{
		{name: "an Owner's device in an older network", feature: AuthFeatureStatus{Implemented: true, Supported: true, SupportKnown: true, MayTurnOn: true, PausingKnown: true, PausingMore: true}, memberId: owner,
			want: &MailRulesStatus{Admin: true, MayTurnOn: true, PausingMore: true}},
		{name: "a Member's", feature: AuthFeatureStatus{Implemented: true, Supported: true, SupportKnown: true}, memberId: dana, want: &MailRulesStatus{}},
		{name: "services that lack it", feature: AuthFeatureStatus{Implemented: true, SupportKnown: true}, memberId: dana, want: &MailRulesStatus{ServicesLack: true}},
		{name: "an Owner's offline", feature: AuthFeatureStatus{Implemented: true}, memberId: owner, want: &MailRulesStatus{Admin: true}},
		{name: "on, and not installed here yet", feature: AuthFeatureStatus{On: true, Implemented: true, Supported: true, SupportKnown: true}, memberId: dana},
		{name: "on, and a document that gives nothing", feature: AuthFeatureStatus{On: true, Implemented: true}, memberId: dana, document: true, want: &MailRulesStatus{On: true}},
	} {
		c.feature.AdminMemberIds, c.feature.PausingSidecarIds = admins, pausing
		got := mailRulesStatusOf(&c.feature, c.memberId, c.document)
		if (got == nil) != (c.want == nil) {
			t.Errorf("%s: %+v", c.name, got)
			continue
		}
		if got != nil && (got.On != c.want.On || got.Admin != c.want.Admin || got.MayTurnOn != c.want.MayTurnOn || got.ServicesLack != c.want.ServicesLack || got.PausingMore != c.want.PausingMore ||
			!slices.Equal(got.AdminMemberIds, admins) || !slices.Equal(got.PausingSidecarIds, pausing)) {
			t.Errorf("%s: %+v", c.name, got)
		}
	}
	// a client with no Sidecar can neither tell nor turn it on
	client := &MailClient{}
	if client.rulesStatus() != nil || client.TurnOnRules(t.Context()) == nil || client.rulesRefusal(ErrMailConfigNoGrant) != ErrMailConfigNoGrant {
		t.Error("a client that is bound to nothing speaks of rules")
	}
}

// An address refused in an older network names who can change that; one the network's own policy refuses doesn't.
func TestMailRulesRefusalNamesWhoTurnsThemOn(t *testing.T) {
	required := &AuthFeatureRequiredError{Feature: AuthFeatureMailRules, AdminMemberIds: []Id{NewId()}, Err: ErrAuthFeatureOff}
	err := mailRulesRefusalOf(ErrMailConfigNoGrant, &MailRulesStatus{}, required)
	named := &AuthFeatureRequiredError{}
	if !errors.Is(err, ErrMailConfigNoGrant) || !errors.Is(err, ErrAuthFeatureOff) || !errors.As(err, &named) || named != required {
		t.Errorf("an older network's refusal is %v", err)
	}
	if err := mailRulesRefusalOf(ErrMailConfigNoGrant, &MailRulesStatus{On: true}, required); err != ErrMailConfigNoGrant {
		t.Errorf("a policy's refusal is %v", err)
	}
	if err := mailRulesRefusalOf(ErrMailConfigNoGrant, &MailRulesStatus{}, nil); err != ErrMailConfigNoGrant {
		t.Errorf("a refusal once they are on is %v", err)
	}
}
