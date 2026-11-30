//go:build !sidecar_http && !ios_extension

// LSTN-M13-06's rule in Team's starting document (DESIGN-COMPUTE §26.7, Q-LSTN-2; acl_team_start.hujson): held only
// where its head turns the listeners feature on, and compiling with it, on the legs acl_team_start_test.go's world is.

package sidecar

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// Team's starting document holds the listeners rule only where its head turns the feature on: every client to
// listener:*, dial, every port; and with it compiles.
func TestAclTeamStartListenersRule(t *testing.T) {
	off := AclTeamStartDocumentFor(AuthFeatureAgentRepos)
	on := AclTeamStartDocumentFor(AuthFeatureAgentRepos | AuthFeatureListeners)
	if bytes.Contains(off, []byte("listener:")) || !bytes.Contains(on, []byte(`"listener:*"`)) {
		t.Fatal("the listeners rule stands where the feature is off, or not where it is on")
	}
	policy, err := ParseAclPolicy(on)
	if err != nil {
		t.Fatal(err)
	}
	var rule *AclGrant
	for i := range policy.Grants {
		if len(policy.Grants[i].Dst) == 1 && policy.Grants[i].Dst[0].Kind == AclResourceListener {
			rule = &policy.Grants[i]
		}
	}
	if rule == nil {
		t.Fatal("no listeners rule in the starting document")
	}
	sources := []string{}
	for _, src := range rule.Src {
		sources = append(sources, src.String())
	}
	if !slices.Equal(sources, []string{"autogroup:member", "autogroup:untagged", "autogroup:tagged"}) ||
		rule.Dst[0].Subject.Autogroup != protocol.AclAutogroup_ACL_AUTOGROUP_NETWORK || len(rule.Ip) != 0 ||
		!slices.Equal(rule.Allow, []protocol.AclAction{protocol.AclAction_ACL_ACTION_DIAL}) {
		t.Fatalf("the starting document's listeners rule: %+v", rule)
	}
	team := newAclTeamWorld(t, string(on))
	input := team.world.input()
	input.AuthFeatures = AuthFeatureAgentRepos | AuthFeatureListeners
	if _, err := CompileAcl(input); err != nil {
		t.Fatalf("the starting document with listeners on: %v", err)
	}
	input.AuthFeatures = AuthFeatureAgentRepos
	if _, err := CompileAcl(input); !errors.Is(err, ErrAclCompile) {
		t.Fatalf("the starting document's listeners rule with the feature off: %v", err)
	}
}
