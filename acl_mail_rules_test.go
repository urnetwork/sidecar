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
	if AuthFeatureMailRules != 32 || AuthFeatureMailRules.String() != "mail_rules" || AuthFeaturesImplemented()&AuthFeatureMailRules == 0 {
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
			!slices.Equal(request.GetEvidence(), []uint32{uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE), uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE)}) {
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

// mail:autogroup:groups (§15.8; owner decision 1224): with the default policies an Owner's or Admin's devices make, send
// as and receive for a group's address and admin's group inbox, and no Member, Auditor or agent does. It takes no
// address that leads to anybody's mailbox, and an address may be written before its group's repo is made. A Team that
// names the form for a Member gives groups alone: admin's names stay an Owner's or Admin's.
func TestAclMailGroupsAreAnOwnersOrAdmins(t *testing.T) {
	for _, c := range []struct {
		name   string
		policy string
		// the Member a rule of the document names the groups for
		named bool
	}{
		{name: "a network with no document"},
		{name: "Team's starting document", policy: string(AclTeamStartDocumentFor(AuthFeatureMailRules))},
		{name: "a document that names the groups for dana", named: true, policy: `{ "grants": [
			{ "src": ["autogroup:member"], "dst": ["mail:autogroup:self"], "allow": ["send", "listen"] },
			{ "src": ["autogroup:admin", "dana@team.example"], "dst": ["mail:autogroup:groups"], "allow": ["send", "listen"] },
		] }`},
	} {
		world := newAclCompileWorld("mail groups")
		world.authFeatures = AuthFeatureMailRules
		world.tag("sidecar")
		olga, amir := world.member("olga@team.example", bridge.MemberRole_MEMBER_ROLE_OWNER), world.member("amir@team.example", bridge.MemberRole_MEMBER_ROLE_ADMIN)
		dana, uma := world.member("dana@team.example", bridge.MemberRole_MEMBER_ROLE_MEMBER), world.member("uma@team.example", bridge.MemberRole_MEMBER_ROLE_AUDITOR)
		devices := map[string]Id{
			"olga": world.device("olga laptop", olga), "amir": world.device("amir laptop", amir), "dana": world.device("dana laptop", dana),
			"uma": world.device("uma laptop", uma), "olga's agent": world.agent("olga agent", olga, "worker"),
		}
		olgaMailbox, danaMailbox := world.repo("olga mailbox", protocol.RepoKind_REPO_KIND_MAILBOX, olga), world.repo("dana mailbox", protocol.RepoKind_REPO_KIND_MAILBOX, dana)
		inbox := func(label string, role protocol.RepoInbox) Id {
			repoId := world.repo(label, protocol.RepoKind_REPO_KIND_GENERAL, Id{})
			world.statements.Repos[len(world.statements.Repos)-1].Inbox = role
			return repoId
		}
		support, admins := inbox("support", protocol.RepoInbox_REPO_INBOX_GROUP), inbox("admins", protocol.RepoInbox_REPO_INBOX_ADMIN)
		plain, deleted := inbox("notes", protocol.RepoInbox_REPO_INBOX_NONE), inbox("old", protocol.RepoInbox_REPO_INBOX_GROUP)
		world.statements.Repos[len(world.statements.Repos)-1].Deletion = &protocol.AclRepoDeletionRow{DeletedAt: 1}
		if c.policy != "" {
			world.setPolicy(t, c.policy)
		}
		engine := testAclMailEngine(t, world, devices["olga"])
		for _, address := range []struct {
			name  string
			alias string
			repo  Id
			// whether whom the groups are given to, and whether an Owner or Admin alone, holds it
			group bool
			admin bool
			// the one person whose mailbox it leads to
			own string
		}{
			{name: "a group's", alias: "support", repo: support, group: true},
			{name: "a group's before its repo is made", alias: "sales", repo: NewId(), group: true},
			{name: "admin@ to admin's inbox", alias: "admin", repo: admins, admin: true},
			{name: "postmaster@ to a group", alias: "postmaster", repo: support, admin: true},
			{name: "admin@ to a repo not made yet", alias: "admin", repo: NewId(), admin: true},
			{name: "one to a repo that is no inbox", alias: "notes", repo: plain},
			{name: "one to a deleted group", alias: "old", repo: deleted},
			{name: "one that leads nowhere", alias: "support"},
			{name: "olga's own", alias: "olga", repo: olgaMailbox, own: "olga"},
			{name: "dana's own", alias: "dana", repo: danaMailbox, own: "dana"},
			{name: "mailer-daemon", alias: "mailer-daemon", repo: support},
			{name: "a reserved name", alias: "r-k5mzq7x2", repo: support},
		} {
			for person, device := range devices {
				isAdmin := person == "olga" || person == "amir"
				want := address.own == person || address.admin && isAdmin || address.group && (isAdmin || c.named && person == "dana")
				mail := AclMailAddress{Alias: address.alias, MailboxRepoId: address.repo}
				for _, action := range []protocol.AclAction{protocol.AclAction_ACL_ACTION_SEND, protocol.AclAction_ACL_ACTION_LISTEN} {
					if decision := engine.AllowAlias(AclSidecarSubject(device), action, mail, aclTestNow); decision.Allowed != want {
						t.Errorf("%s: %s, %s by %s: %+v", c.name, address.name, action, person, decision)
					}
				}
				if honored := engine.HonorsMailcfgRecord(device, mail, aclTestNow); honored != want {
					t.Errorf("%s: %s, a record by %s is honored %t", c.name, address.name, person, honored)
				}
			}
		}
	}
}
