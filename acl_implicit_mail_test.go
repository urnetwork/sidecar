//go:build !sidecar_http && !ios_extension

// What the default policies' mail rules give a person's mail (acl_mail_rules.go), in a network that saved no document
// and by Team's starting document: a member's device holds no standing listen on smtp/25/mx and may ask for it, an admin
// approving, for good (§15.5; owner decision 1152).

package sidecar

import (
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

func TestAclDefaultPoliciesLetADeviceAskToReceiveMail(t *testing.T) {
	personal := newAclCompileWorld("implicit mail")
	personal.authFeatures = AuthFeatureMailRules
	phone := personal.device("phone", personal.member("owner@acme.example", bridge.MemberRole_MEMBER_ROLE_OWNER))
	team := newAclTeamWorld(t, string(AclTeamStartDocumentFor(AuthFeatureMailRules)))
	team.world.authFeatures = AuthFeatureMailRules
	for _, c := range []struct {
		name   string
		state  *AclState
		device Id
	}{
		{name: "a network with no document", state: personal.state(t), device: phone},
		{name: "Team's starting document", state: team.world.state(t), device: team.danaFirst},
	} {
		if c.state.MayListen(AclSidecarSubject(c.device), AclSocketName{PublicName: aclMailReceiverName}, aclTestNow).Allowed {
			t.Errorf("%s: a standing listen on %s", c.name, aclMailReceiverName)
		}
		ask := func(name string, end time.Time) (*AclRequestMatch, error) {
			return MatchAclRequest(c.state, &AclGrantAsk{
				Subject: c.device, Dst: []*protocol.AclTarget{{PublicName: name}},
				Allow: []protocol.AclAction{protocol.AclAction_ACL_ACTION_LISTEN}, ExpiresMs: end.UnixMilli(),
			}, aclTestNow)
		}
		match, err := ask(aclMailReceiverName, AclGrantNoEnd(aclTestNow))
		if err != nil {
			t.Errorf("%s: a receiver cannot ask with no end: %v", c.name, err)
			continue
		}
		if !AclGrantHasNoEnd(match.ExpiresMs) {
			t.Errorf("%s: a receiver's grant ends at %d", c.name, match.ExpiresMs)
		}
		admin := AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_ADMIN).Bytes()
		if atoms := match.Rule.GetApproverAtoms(); len(atoms) != 1 || string(atoms[0]) != string(admin) {
			t.Errorf("%s: the receiver's approvers: %x", c.name, atoms)
		}
		// nothing else is given for good: a site's listen is a week's at most
		if _, err := ask("tls/443/blog", AclGrantNoEnd(aclTestNow)); err == nil {
			t.Errorf("%s: a tls/ listen may be asked with no end", c.name)
		}
	}
}

func TestAclMaxExpiryNoneOutlastsEveryDayOfTheCentury(t *testing.T) {
	for _, now := range []time.Time{aclTestNow, time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC), time.Date(2099, 12, 31, 0, 0, 0, 0, time.UTC)} {
		end := AclGrantNoEnd(now)
		if now.Add(AclMaxExpiryNone).Before(end) || !AclGrantHasNoEnd(end.UnixMilli()) || end.Year() != 2200 {
			t.Errorf("asked at %v: %v", now, end)
		}
		if end.Equal(AclGrantNoEnd(now.Add(time.Millisecond))) {
			t.Errorf("two asks at %v are one", now)
		}
		// what a reader counts from now to the end fits a time.Duration
		if until := end.Sub(now); until <= 0 || time.Duration(end.UnixMilli())*time.Millisecond <= 0 {
			t.Errorf("the end from %v is %v away", now, until)
		}
	}
	if !AclGrantHasNoEnd(0) || AclGrantHasNoEnd(aclTestNow.Add(100*365*24*time.Hour).UnixMilli()) {
		t.Error("an end is read as none, or none as an end")
	}
}
