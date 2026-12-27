//go:build !ios_extension

// The default policy's rule for a public name with no end (acl_publish_rules.go): it compiles only once a base turns
// publish_until_ended on, beside every rule that stood before, and a grant asked for an hour still ends after an hour.

package sidecar

import (
	"bytes"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

func TestAclPublishUntilEndedCompilesOnlyWithTheFeature(t *testing.T) {
	feature := AuthFeaturePublishUntilEnded
	if feature != 512 || feature.String() != "publish_until_ended" || AuthFeaturesImplemented()&feature == 0 {
		t.Fatalf("publish_until_ended is %d, %q, implemented %t", feature, feature, AuthFeaturesImplemented()&feature != 0)
	}
	admin := AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_ADMIN).Bytes()
	for _, others := range []AuthFeature{0, AuthFeaturesImplemented() &^ (feature | AuthFeatureImplicitTagOwners)} {
		world := newAclCompileWorld("a public name with no end")
		world.device("phone", world.member("owner@acme.example", bridge.MemberRole_MEMBER_ROLE_OWNER))
		world.authFeatures = others
		off := world.compile(t)
		world.authFeatures |= feature
		on := world.compile(t)
		rules := testAclAddedRows(t, off.GetRules(), on.GetRules())
		requests := testAclAddedRows(t, off.GetRequests(), on.GetRequests())
		if len(rules) != 0 || len(requests) != 1 {
			t.Fatalf("beside %s: %d rules and %d requests are new", others, len(rules), len(requests))
		}
		if request := requests[0]; !bytes.Equal(request.GetRuleId(), aclImplicitFeatureRuleId(feature, 0).Bytes()) ||
			request.GetMaxExpirySeconds() != int64(AclMaxExpiryNone/time.Second) || request.GetApprovers() != 1 ||
			len(request.GetApproverAtoms()) != 1 || !bytes.Equal(request.GetApproverAtoms()[0], admin) {
			t.Errorf("beside %s, the request: %+v", others, request)
		}
	}
}

// Before the feature a public name is the implicit document's first request's, a week at most. With it a name may be asked
// for with no end, and nothing else may: the network's mail, another port's socket and what the rule doesn't name stay as
// they were. A grant ends when it was asked to.
func TestAclPublishUntilEndedTakesAPublicName(t *testing.T) {
	world := newAclCompileWorld("a public name is asked for")
	phone := world.device("phone", world.member("owner@acme.example", bridge.MemberRole_MEMBER_ROLE_OWNER))
	hour, week, month := aclTestNow.Add(time.Hour), aclTestNow.Add(7*24*time.Hour), aclTestNow.Add(30*24*time.Hour)
	noEnd := AclGrantNoEnd(aclTestNow)
	first, endless := aclImplicitRuleId(4), aclImplicitFeatureRuleId(AuthFeaturePublishUntilEnded, 0)
	// a grant's destinations, as a publish asks them
	dst := func(entries ...string) []*protocol.AclTarget {
		targets := []*protocol.AclTarget{}
		for _, entry := range entries {
			target, _, err := ParseAclGrantDst(entry)
			if err != nil {
				t.Fatal(err)
			}
			targets = append(targets, target)
		}
		return targets
	}
	blog, mail := dst("dns:blog", "sock:tls/443/blog"), dst("sock:"+aclMailReceiverName)
	publish := []protocol.AclAction{protocol.AclAction_ACL_ACTION_PUBLISH, protocol.AclAction_ACL_ACTION_LISTEN}
	listen := []protocol.AclAction{protocol.AclAction_ACL_ACTION_LISTEN}
	for _, c := range []struct {
		features AuthFeature
		dst      []*protocol.AclTarget
		allow    []protocol.AclAction
		end      time.Time
		ruleId   Id
		want     []Id
	}{
		{dst: blog, allow: publish, end: noEnd},
		{dst: blog, allow: publish, end: month},
		{dst: blog, allow: publish, end: week, want: []Id{first}},
		{features: AuthFeaturePublishUntilEnded, dst: blog, allow: publish, end: noEnd, want: []Id{endless}},
		{features: AuthFeaturePublishUntilEnded, dst: blog, allow: publish, end: month, want: []Id{endless}},
		{features: AuthFeaturePublishUntilEnded, dst: blog, allow: publish, end: hour, want: []Id{first, endless}},
		{features: AuthFeaturePublishUntilEnded, dst: blog, allow: publish, end: hour, ruleId: endless, want: []Id{endless}},
		{features: AuthFeaturePublishUntilEnded, dst: blog, allow: publish, end: noEnd, ruleId: first},
		{features: AuthFeaturePublishUntilEnded, dst: mail, allow: listen, end: noEnd},
		{features: AuthFeaturePublishUntilEnded, dst: append(slices.Clone(blog), mail...), allow: listen, end: noEnd},
	} {
		world.authFeatures = c.features
		state := world.state(t)
		ask := &AclGrantAsk{Subject: phone, Dst: c.dst, Allow: c.allow, ExpiresMs: c.end.UnixMilli()}
		if c.ruleId != (Id{}) {
			ask.RuleId = c.ruleId.Bytes()
		}
		match, err := MatchAclRequest(state, ask, aclTestNow)
		if len(c.want) == 0 {
			if !errors.Is(err, ErrAclRequestNoMatch) {
				t.Errorf("features %s, %v until %v under %s: %+v, %v", c.features, c.dst, c.end, c.ruleId, match, err)
			}
			continue
		}
		if err != nil || match.ExpiresMs != c.end.UnixMilli() || !slices.ContainsFunc(c.want, func(ruleId Id) bool {
			return bytes.Equal(match.Rule.GetRuleId(), ruleId.Bytes())
		}) {
			t.Errorf("features %s, %v until %v under %s: %+v, %v", c.features, c.dst, c.end, c.ruleId, match, err)
		}
	}

	// the same people say yes to it, in the same ways
	world.authFeatures = AuthFeaturePublishUntilEnded
	local, err := CompileAclLocal(world.input())
	if err != nil {
		t.Fatal(err)
	}
	if local.EvidenceAdmitsUnlock(first.Bytes()) != local.EvidenceAdmitsUnlock(endless.Bytes()) {
		t.Errorf("a computer's unlock counts for a week's name %t, for one with no end %t", local.EvidenceAdmitsUnlock(first.Bytes()), local.EvidenceAdmitsUnlock(endless.Bytes()))
	}

	// the longest a name may be asked for, whichever rule gives it, and whatever end the ask names
	for _, c := range []struct {
		features AuthFeature
		want     time.Duration
		ruleId   Id
	}{
		{want: 7 * 24 * time.Hour, ruleId: first},
		{features: AuthFeaturePublishUntilEnded, want: AclMaxExpiryNone, ruleId: endless},
	} {
		world.authFeatures = c.features
		ask := &AclGrantAsk{Subject: phone, Dst: blog, Allow: publish, ExpiresMs: noEnd.UnixMilli()}
		rule, longest, err := longestAclRequest(world.state(t), ask, aclTestNow)
		if err != nil || longest != c.want || !bytes.Equal(rule.GetRuleId(), c.ruleId.Bytes()) || ask.ExpiresMs != noEnd.UnixMilli() || ask.RuleId != nil {
			t.Errorf("features %s: %s under %x, %v", c.features, longest, rule.GetRuleId(), err)
		}
	}
	world.authFeatures = 0
	if _, _, err := longestAclRequest(world.state(t), &AclGrantAsk{Subject: NewId(), Dst: blog, Allow: publish}, aclTestNow); !errors.Is(err, ErrAclRequestNoMatch) {
		t.Errorf("a device that isn't the network's: %v", err)
	}
	if _, _, err := longestAclRequest(nil, nil, aclTestNow); !errors.Is(err, ErrAclRequestNoMatch) {
		t.Errorf("no ask: %v", err)
	}
}
