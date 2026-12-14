//go:build !sidecar_http && !ios_extension

package sidecar

// Feature repo kinds are recognized by the codecs independently of the signed authorization gates (§16.6).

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

// The ACL, EVS and MLS readers know the same repo kinds. Only general repos take the Team marker.
func TestFeatureRepoKindsUnknownToReaders(t *testing.T) {
	known := append([]protocol.RepoKind{}, testFeatureRepoKinds...)
	for kind := protocol.RepoKind_REPO_KIND_GENERAL; kind <= protocol.RepoKind_REPO_KIND_SECRET; kind++ {
		known = append(known, kind)
	}
	for _, kind := range known {
		if !aclRepoKindKnown(kind) || !EvsRepoKindKnown(kind) || mlsCheckUrGroup(&MlsUrGroup{Kind: kind}) != nil {
			t.Errorf("%s is unknown", kind)
		}
	}
	for _, kind := range []protocol.RepoKind{protocol.RepoKind_REPO_KIND_UNSPECIFIED, 99} {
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

// An unrecognized repo kind is not filed even by a config writer.
func TestUnknownRepoKindRefusedAtRepoCreate(t *testing.T) {
	cast := newAclStatementCast()
	fixture := cast.fixture
	state := fixture.state(t)
	for _, signer := range []Id{cast.laptop, cast.ownerDevice} {
		create := &protocol.RepoCreate{RepoId: NewId().Bytes(), Kind: protocol.RepoKind(99)}
		_, err := state.CheckStatement(fixture.statement(bridge.SignedType_SIGNED_REPO_CREATE, create, signer), nil)
		if !errors.Is(err, ErrConfigRule) {
			t.Errorf("%s by %s: %v", create.GetKind(), signer, err)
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
