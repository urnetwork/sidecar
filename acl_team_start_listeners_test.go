//go:build !sidecar_http && !ios_extension

// LSTN-M13-06's rule in Team's starting document (DESIGN-COMPUTE §26.7, Q-LSTN-2; acl_team_start.hujson): held only
// where its head turns the listeners feature on, and compiling with it to its golden, team_start_listeners_rows.hex, on
// the legs acl_team_start_test.go's world is.

package sidecar

import (
	"bytes"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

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
	// its golden with listeners alone on: team_start_rows.hex's rows and request, and the listeners rule's row, a dial
	// row of every port to listener:*'s autogroup:network from the three client autogroups
	alone := newAclTeamWorld(t, string(AclTeamStartDocumentFor(AuthFeatureListeners)))
	aloneInput := alone.world.input()
	aloneInput.AuthFeatures = AuthFeatureListeners
	rows, err := CompileAcl(aloneInput)
	if err != nil {
		t.Fatalf("the starting document with listeners alone on: %v", err)
	}
	golden, err := testAclVectorFiles.ReadFile("testdata/acl/vectors/team_start_listeners_rows.hex")
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(aclEncodeRows(t, rows)); got != strings.TrimSpace(string(golden)) {
		t.Fatalf("the starting document with listeners on compiles to other rows:\n%s", got)
	}
	base := newAclTeamWorld(t, string(AclTeamStartDocument())).world.compile(t)
	listenerRows := 0
	for _, row := range rows.GetRules() {
		if slices.ContainsFunc(base.GetRules(), func(baseRow *protocol.AclRule) bool { return proto.Equal(row, baseRow) }) {
			continue
		}
		listenerRows++
		listener := AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_NETWORK)
		if len(row.GetTargets()) != 1 || Id(row.GetTargets()[0].GetListener()) != listener || row.GetPortsLimited() ||
			len(row.GetSrcAtoms()) != 3 || !slices.Equal(row.GetActions(), []uint32{uint32(protocol.AclAction_ACL_ACTION_DIAL)}) {
			t.Errorf("a row beside the starting document's own: %v", row)
		}
	}
	if listenerRows != 1 || len(rows.GetRules()) != len(base.GetRules())+1 || len(rows.GetRequests()) != len(base.GetRequests()) {
		t.Fatalf("%d rows beside the starting document's %d", len(rows.GetRules()), len(base.GetRules()))
	}
	input.AuthFeatures = AuthFeatureAgentRepos
	if _, err := CompileAcl(input); !errors.Is(err, ErrAclCompile) {
		t.Fatalf("the starting document's listeners rule with the feature off: %v", err)
	}
}
