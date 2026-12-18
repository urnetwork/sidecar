package sidecar

import (
	"bytes"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The two flags are independent. Software reading an older enrollment
// must still compile its exact rows. In an explicit document the member
// rule is absent even with both flags, unless the document grants it.
func TestAclComputeImplicitEnclaveCreate(t *testing.T) {
	w := newAclCompileWorld("enclave defaults")
	owner := w.member("owner@example.com", bridge.MemberRole_MEMBER_ROLE_OWNER)
	person := w.device("laptop", owner)
	actor := w.agent("worker", owner, "ci")
	create := protocol.AclAction_ACL_ACTION_CREATE
	target := AclComputeTarget{Resource: protocol.AclComputeResource_ACL_COMPUTE_RESOURCE_ENCLAVE}
	both := AuthFeatureEnclaves | AuthFeatureComputePolicy
	expected := aclImplicitFeatureRuleId(AuthFeatureEnclaves, 0)
	var previous *protocol.AclRows
	check := func(features AuthFeature, allowed bool) {
		t.Helper()
		input := w.input()
		input.AuthFeatures = features
		rows, err := CompileAcl(input)
		if err != nil {
			t.Fatal(err)
		}
		again, err := CompileAcl(input)
		if err != nil || !proto.Equal(rows, again) {
			t.Fatal("inconsistent rule projection", err)
		}
		if previous != nil && features == AuthFeatureEnclaves && !proto.Equal(previous, rows) {
			t.Fatal("changed a legacy enclaves-only projection")
		}
		previous = rows
		state, err := NewAclState(rows, w.view())
		if err != nil {
			t.Fatal(err)
		}
		local, err := CompileAclLocal(input)
		if err != nil {
			t.Fatal(err)
		}
		count := 0
		for _, rule := range local.Rules {
			if rule.RuleId == expected {
				count++
				if rule.Ssh != nil || rule.Shapes != nil {
					t.Fatal("unexpected implicit rule fields")
				}
			}
		}
		if (count == 1) != allowed || count > 1 {
			t.Fatal("inconsistent local policy", features, count)
		}
		positives := state.ComputeAllows(AclSidecarSubject(person), target, create, aclTestNow)
		if positives.Allowed != allowed || allowed && !bytes.Equal(positives.Rule.GetRuleId(), expected[:]) {
			t.Fatal("unexpected owner rule", features, positives.Reason)
		}
		testAclComputeChecks(t, "enclave defaults", state, []testAclComputeCheck{
			{name: "a tagged agent cannot create", subject: actor, target: target, action: create},
			{name: "an absent device cannot create", subject: w.id("absent"), target: target, action: create},
			{name: "the create rule conveys no admin right", subject: person, target: target, action: protocol.AclAction_ACL_ACTION_ADMIN},
			{name: "no generic SSH access", subject: person, target: AclComputeTarget{Subject: AclSidecarSubject(actor)}, action: protocol.AclAction_ACL_ACTION_SSH},
		})
	}
	check(0, false)
	check(AuthFeatureEnclaves, false)
	check(AuthFeatureComputePolicy, false)
	check(both, true)
	member := w.member("member@example.com", bridge.MemberRole_MEMBER_ROLE_MEMBER)
	laptop := w.device("second", member)
	current := testAclComputeState(t, w, both)
	if !current.ComputeAllows(AclSidecarSubject(laptop), target, create, aclTestNow).Allowed {
		t.Fatal("missing team member grant")
	}
	w.setPolicy(t, `{"grants":[]}`)
	check(both, false)
}
