//go:build !sidecar_http && !ios_extension

package sidecar

// CACL-M11-05: acl.proto declares the repo kinds agents, agent and listeners and the inbox marker team, which
// DESIGN-COMPUTE.md's authorization features turn on (§16.6). Until each feature's readers land every reader refuses
// them as a reader that predates the values does, so a reader built with the values and one built before them agree on
// every entry and head that names one. Every feature kind's readers have landed: agent_repos' (SKILL-M11-01), whose
// agents, agent and team are taken past the feature's base and refused before it alike (agents_kinds_test.go), and
// listeners' (LSTN-M13-05; listeners_kind_test.go, listeners_repo_test.go).

import (
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The kinds and the marker a feature turns on.
var testFeatureRepoKinds = []protocol.RepoKind{
	protocol.RepoKind_REPO_KIND_AGENTS, protocol.RepoKind_REPO_KIND_AGENT, protocol.RepoKind_REPO_KIND_LISTENERS,
}

// The feature kinds whose readers have not landed: none, since listeners' did (LSTN-M13-05).
var testFeatureRepoKindsUnread = []protocol.RepoKind{}

// §11.12's nine, agent_repos' agents and agent and listeners' listeners are known, and no other value, to the ACL state,
// to evs and to a group's ur_group alike; the team marker fits a general repo alone.
func TestFeatureRepoKindsUnknownToReaders(t *testing.T) {
	known := []protocol.RepoKind{protocol.RepoKind_REPO_KIND_AGENTS, protocol.RepoKind_REPO_KIND_AGENT, protocol.RepoKind_REPO_KIND_LISTENERS}
	for kind := protocol.RepoKind_REPO_KIND_GENERAL; kind <= protocol.RepoKind_REPO_KIND_SECRET; kind++ {
		known = append(known, kind)
	}
	for _, kind := range known {
		if !aclRepoKindKnown(kind) || !EvsRepoKindKnown(kind) || mlsCheckUrGroup(&MlsUrGroup{Kind: kind}) != nil {
			t.Errorf("%s is unknown", kind)
		}
	}
	for _, kind := range append([]protocol.RepoKind{protocol.RepoKind_REPO_KIND_UNSPECIFIED, 99}, testFeatureRepoKindsUnread...) {
		if aclRepoKindKnown(kind) || EvsRepoKindKnown(kind) || mlsCheckUrGroup(&MlsUrGroup{Kind: kind}) == nil {
			t.Errorf("%s is known", kind)
		}
	}
	if !aclRepoInboxFits(protocol.RepoKind_REPO_KIND_GENERAL, protocol.RepoInbox_REPO_INBOX_TEAM) {
		t.Error("the team marker does not fit a general repo")
	}
	for _, kind := range testFeatureRepoKinds {
		if aclRepoInboxFits(kind, protocol.RepoInbox_REPO_INBOX_TEAM) {
			t.Errorf("the team marker fits %s", kind)
		}
	}
}

// A RepoCreate of a feature kind whose readers have not landed is refused by its member's consented device and by a
// config writer, as a reader that predates the value refuses it. No such kind remains: every one is judged by its own
// kind's rule, the listeners repo's a config writer's (listeners_kind_test.go).
func TestFeatureRepoKindsRefusedAtRepoCreate(t *testing.T) {
	if len(testFeatureRepoKindsUnread) != 0 {
		t.Fatalf("feature kinds still unread: %v", testFeatureRepoKindsUnread)
	}
	cast := newAclStatementCast()
	fixture := cast.fixture
	state := fixture.state(t)
	for _, kind := range testFeatureRepoKindsUnread {
		for _, signer := range []Id{cast.laptop, cast.ownerDevice} {
			create := &protocol.RepoCreate{RepoId: NewId().Bytes(), Kind: kind}
			_, err := state.CheckStatement(fixture.statement(bridge.SignedType_SIGNED_REPO_CREATE, create, signer), nil)
			if aclTestRefusal(err) != ErrConfigRule {
				t.Errorf("%s by %s: %v", kind, signer, err)
			}
		}
	}
}

// A versioning rule naming a feature kind is malformed, so no head names one a reader that predates the value would
// refuse; 0 and §11.12's nine read as before.
func TestFeatureRepoKindsRefusedInVersioningRules(t *testing.T) {
	rules := func(kind uint32) *protocol.VersioningRules {
		return &protocol.VersioningRules{Rules: []*protocol.VersioningRule{
			{Kinds: []uint32{kind}, Versioning: protocol.VersioningMode_VERSIONING_MODE_OFF},
		}}
	}
	for kind := uint32(0); kind <= uint32(protocol.RepoKind_REPO_KIND_SECRET); kind++ {
		if err := CheckVersioningRules(rules(kind)); err != nil {
			t.Errorf("kind %d: %v", kind, err)
		}
	}
	for _, kind := range testFeatureRepoKinds {
		if err := CheckVersioningRules(rules(uint32(kind))); !errors.Is(err, ErrConfigVersioningMalformed) {
			t.Errorf("%s: %v", kind, err)
		}
	}
}
