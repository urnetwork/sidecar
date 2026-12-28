//go:build !ios_extension

// The default policies' mail rules as an authorization feature (acl_mail_rules.go): the implicit document stays as it
// always was, the rules compile only once a base turns mail_rules on, and beside every rule that stood before.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// acl_implicit.hujson never changes, not by a byte. Each reader compiles every base's rows again from it, and stops at a
// base whose rows it compiles otherwise, as at a fork (CheckConfigHead). A network with no document whose last base an
// earlier release wrote would then stand still on each device that updates, and one an updated device wrote would stop
// each device that did not. A new default rule is an authorization feature's fragment (acl_compute_features.go), which a
// network turns on at a base of its own. If this test fails, put the file back; do not write the new hash here.
func TestAclImplicitDocumentNeverChanges(t *testing.T) {
	const frozen = "f43eec2b44820279a9f825dabb038d13192925583e27b7255e1f572a37d60873"
	digest := sha256.Sum256(AclImplicitPolicySource())
	if got := hex.EncodeToString(digest[:]); got != frozen {
		t.Fatalf("acl_implicit.hujson changed: its SHA-256 is %s, and every network that saved no document needs %s", got, frozen)
	}
}

// The rows of rules or requests of after that before does not hold, every one of before standing in after unchanged.
func testAclAddedRows[T interface {
	proto.Message
	GetRuleId() []byte
}](t *testing.T, before []T, after []T) []T {
	t.Helper()
	for _, row := range before {
		if !slices.ContainsFunc(after, func(other T) bool { return proto.Equal(row, other) }) {
			t.Errorf("rule %x is gone or changed", row.GetRuleId())
		}
	}
	return slices.DeleteFunc(slices.Clone(after), func(row T) bool {
		return slices.ContainsFunc(before, func(other T) bool { return bytes.Equal(row.GetRuleId(), other.GetRuleId()) })
	})
}

func TestAclMailRulesCompileOnlyWithTheFeature(t *testing.T) {
	if AuthFeatureMailRules != 1024 || AuthFeatureMailRules.String() != "mail_rules" || AuthFeaturesImplemented()&AuthFeatureMailRules == 0 {
		t.Fatalf("mail_rules is %d, %q, implemented %t", AuthFeatureMailRules, AuthFeatureMailRules, AuthFeaturesImplemented()&AuthFeatureMailRules != 0)
	}
	mailSend := func(rule *protocol.AclRule) bool {
		return len(rule.GetTargets()) == 1 && rule.GetTargets()[0].GetMailSend()
	}
	admin := AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_ADMIN).Bytes()
	for _, others := range []AuthFeature{0, AuthFeatureAgentRepos | AuthFeatureComputePolicy | AuthFeatureListeners | AuthFeatureEnclaves} {
		world := newAclCompileWorld("mail rules")
		world.device("phone", world.member("owner@acme.example", bridge.MemberRole_MEMBER_ROLE_OWNER))
		world.authFeatures = others
		off := world.compile(t)
		world.authFeatures |= AuthFeatureMailRules
		on := world.compile(t)
		rules := testAclAddedRows(t, off.GetRules(), on.GetRules())
		for i, rule := range rules {
			if !mailSend(rule) || !slices.ContainsFunc([]uint32{0, 1}, func(index uint32) bool {
				return bytes.Equal(rule.GetRuleId(), aclImplicitFeatureRuleId(AuthFeatureMailRules, index).Bytes())
			}) {
				t.Errorf("beside %s, rules[%d]: %+v", others, i, rule)
			}
		}
		requests := testAclAddedRows(t, off.GetRequests(), on.GetRequests())
		if len(rules) != 2 || len(requests) != 1 || slices.ContainsFunc(off.GetRules(), mailSend) {
			t.Fatalf("beside %s: %d rules and %d requests are new", others, len(rules), len(requests))
		}
		if request := requests[0]; !bytes.Equal(request.GetRuleId(), aclImplicitFeatureRuleId(AuthFeatureMailRules, 2).Bytes()) ||
			len(request.GetApproverAtoms()) != 1 || !bytes.Equal(request.GetApproverAtoms()[0], admin) || request.GetApprovers() != 1 ||
			!slices.Equal(request.GetEvidence(), []uint32{uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE), uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE), uint32(ApprovalChannelUnlock)}) {
			t.Errorf("beside %s, the receiver's request: %+v", others, request)
		}
	}

	// Team's starting document holds the rules where its head turns the feature on, and no word of them elsewhere
	for _, form := range []string{"mail:autogroup:self", "mail:autogroup:groups", "sock:smtp/*"} {
		if strings.Contains(string(AclTeamStartDocument()), form) || !strings.Contains(string(AclTeamStartDocumentFor(AuthFeatureMailRules)), form) {
			t.Errorf("Team's starting document and %s", form)
		}
	}
	// and a document of a Team's own names the two forms only then
	for _, form := range []string{"mail:autogroup:self", "mail:autogroup:groups"} {
		world := newAclCompileWorld("a mail form")
		world.member("owner@acme.example", bridge.MemberRole_MEMBER_ROLE_OWNER)
		world.setPolicy(t, `{ "grants": [ { "src": ["autogroup:member"], "dst": ["`+form+`"], "allow": ["send"] } ] }`)
		if rows := func() error { _, err := CompileAcl(world.input()); return err }(); !errors.Is(rows, ErrAclCompile) || !strings.Contains(rows.Error(), "mail_rules") {
			t.Errorf("%s with the feature off: %v", form, rows)
		}
		world.authFeatures = AuthFeatureMailRules
		if rows := world.compile(t); len(rows.GetRules()) != 1 || !mailSend(rows.GetRules()[0]) {
			t.Errorf("%s with the feature on: %+v", form, rows.GetRules())
		}
	}
}

// In a network with no policy a person with one computer says yes to receiving there by its unlock. Not under Team's
// starting policy: its receiver takes every member's mail, so an admin says yes on another device or by a presence key.
// The rows a server reads and the document the computer reads agree.
func TestAclMailRulesReceivingTakesAnUnlock(t *testing.T) {
	for _, c := range []struct {
		name   string
		source string
		takes  bool
	}{
		{name: "no policy", takes: true},
		{name: "Team's starting document", source: string(AclTeamStartDocumentFor(AuthFeatureMailRules))},
	} {
		world := newAclCompileWorld("receiving takes an unlock")
		// the tag a Team's starting document names
		world.tag("sidecar")
		world.authFeatures = AuthFeatureMailRules
		if c.source != "" {
			world.setPolicy(t, c.source)
		}
		local, err := CompileAclLocal(world.input())
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		rows := world.compile(t)
		requests := slices.DeleteFunc(slices.Clone(rows.GetRequests()), func(request *protocol.AclRequestRule) bool {
			return request.GetMaxExpirySeconds() != int64(AclMaxExpiryNone/time.Second)
		})
		if len(requests) != 1 {
			t.Fatalf("%s: %d requests with no end", c.name, len(requests))
		}
		evidence, ruleId := requests[0].GetEvidence(), requests[0].GetRuleId()
		if slices.Contains(evidence, uint32(ApprovalChannelUnlock)) != c.takes || local.EvidenceAdmitsUnlock(ruleId) != c.takes {
			t.Errorf("%s: the rows name %v, the document takes an unlock %t", c.name, evidence, local.EvidenceAdmitsUnlock(ruleId))
		}
	}
}

// Before the feature a receiver's listen is the implicit document's first request's, a week at most; with it the same ask
// may have no end, though that first request still stands beside. A grant is judged by the rule it names alone.
func TestAclMailRulesReceiverAsksForGood(t *testing.T) {
	world := newAclCompileWorld("a receiver asks")
	phone := world.device("phone", world.member("owner@acme.example", bridge.MemberRole_MEMBER_ROLE_OWNER))
	week := aclTestNow.Add(7 * 24 * time.Hour)
	noEnd := AclGrantNoEnd(aclTestNow)
	first, receiving := aclImplicitRuleId(4), aclImplicitFeatureRuleId(AuthFeatureMailRules, 2)
	for _, c := range []struct {
		features AuthFeature
		name     string
		end      time.Time
		ruleId   Id
		want     []Id
	}{
		{name: aclMailReceiverName, end: noEnd},
		{name: aclMailReceiverName, end: week, want: []Id{first}},
		{features: AuthFeatureMailRules, name: aclMailReceiverName, end: noEnd, want: []Id{receiving}},
		{features: AuthFeatureMailRules, name: aclMailReceiverName, end: week, want: []Id{first, receiving}},
		{features: AuthFeatureMailRules, name: aclMailReceiverName, end: noEnd, ruleId: receiving, want: []Id{receiving}},
		{features: AuthFeatureMailRules, name: aclMailReceiverName, end: noEnd, ruleId: first},
		{features: AuthFeatureMailRules, name: "tls/443/blog", end: noEnd},
		{features: AuthFeatureMailRules, name: "tls/443/blog", end: week, want: []Id{first}},
	} {
		world.authFeatures = c.features
		ask := &AclGrantAsk{
			Subject: phone, Dst: []*protocol.AclTarget{{PublicName: c.name}},
			Allow: []protocol.AclAction{protocol.AclAction_ACL_ACTION_LISTEN}, ExpiresMs: c.end.UnixMilli(),
		}
		if c.ruleId != (Id{}) {
			ask.RuleId = c.ruleId.Bytes()
		}
		match, err := MatchAclRequest(world.state(t), ask, aclTestNow)
		if len(c.want) == 0 {
			if !errors.Is(err, ErrAclRequestNoMatch) {
				t.Errorf("features %s, %s until %v under %s: %+v, %v", c.features, c.name, c.end, c.ruleId, match, err)
			}
			continue
		}
		if err != nil || match.ExpiresMs != c.end.UnixMilli() || !slices.ContainsFunc(c.want, func(ruleId Id) bool {
			return bytes.Equal(match.Rule.GetRuleId(), ruleId.Bytes())
		}) {
			t.Errorf("features %s, %s until %v under %s: %+v, %v", c.features, c.name, c.end, c.ruleId, match, err)
		}
	}
}
