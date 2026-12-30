//go:build !sidecar_http && !js && !ios_extension

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// §20.4's Community column, as GET /sidecar/limits gives it and a writer holds a document to it.
func aclTestFreePlanLimits() *AclLimits {
	return aclWriterLimits(&QuotaLimits{Tier: "free", Enforced: true, Limits: map[string]int64{"acl_rules": 50, "acl_requests": 1}}, DefaultSidecarSettings().AclWriter)
}

// The canonical forms of a source's rules, sorted.
func aclTestRuleForms(t testing.TB, sources ...[]byte) []string {
	t.Helper()
	forms := []string{}
	for _, source := range sources {
		policy, err := ParseAclPolicy(source)
		if err != nil {
			t.Fatalf("%v\n%s", err, source)
		}
		keys, err := AclPolicyRuleKeys(policy)
		if err != nil {
			t.Fatal(err)
		}
		for _, key := range keys {
			forms = append(forms, key.Kind+" "+string(key.CanonicalSha256[:]))
		}
	}
	slices.Sort(forms)
	return forms
}

// The starting document is what holds without one, rule for rule, under every set of features: the implicit document
// and the fragment of each feature that adds one. A rule added to either and not to acl_start.hujson fails here, since
// the first save would then take it away.
func TestAclStartDocumentIsWhatHoldsWithoutOne(t *testing.T) {
	features := []AuthFeature{0, AuthFeaturesImplemented(), AuthFeatureEnclaves, AuthFeatureComputePolicy | AuthFeatureEnclaves}
	for _, registration := range authFeatureRegistrations {
		features = append(features, registration.feature)
	}
	for _, on := range features {
		sources := [][]byte{AclImplicitPolicySource()}
		for _, registration := range authFeatureRegistrations {
			// aclImplicitFeatureRules' own condition
			if on&registration.feature == 0 || registration.fragment == nil ||
				registration.feature == AuthFeatureEnclaves && on&AuthFeatureComputePolicy == 0 {
				continue
			}
			sources = append(sources, registration.fragment)
		}
		start, err := aclStartDocumentFor(on, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got, want := aclTestRuleForms(t, start), aclTestRuleForms(t, sources...); !slices.Equal(got, want) {
			t.Errorf("features %s: %d rules, %d hold without a document:\n%s", on, len(got), len(want), start)
		}
		for _, marker := range []string{"// +", "// -"} {
			if strings.Contains(string(start), marker) {
				t.Errorf("features %s: a marker line %q is left:\n%s", on, marker, start)
			}
		}
	}
}

// On Community the starting document is one a save takes as it stands, which the implicit one is not: its first rule
// names each action but publish, no rule names another network, and none asks for a public name with no end (§13.9). All
// else is the implicit document's and its features'.
func TestAclStartDocumentSavesOnCommunity(t *testing.T) {
	limits := aclTestFreePlanLimits()
	validate := func(source []byte) error {
		world := newAclCompileWorld("community start")
		owner := world.member("owner@acme.example", bridge.MemberRole_MEMBER_ROLE_OWNER)
		world.device("laptop", owner)
		world.setPolicy(t, string(source))
		input := world.input()
		input.AuthFeatures = AuthFeaturesImplemented()
		return ValidateAclPolicy(&AclValidateInput{Compile: input, Limits: limits})
	}
	if err := validate(AclImplicitPolicySource()); !errors.Is(err, ErrAclPolicyInvalid) {
		t.Fatalf("Community saves the implicit document as it stands, so this one is not needed: %v", err)
	}
	start, err := aclStartDocumentFor(AuthFeaturesImplemented(), limits, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := validate(start); err != nil {
		t.Fatalf("%v\n%s", err, start)
	}
	paid, err := aclStartDocumentFor(AuthFeaturesImplemented(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	here, full := aclTestRuleForms(t, start), aclTestRuleForms(t, paid)
	missing := slices.DeleteFunc(slices.Clone(full), func(form string) bool { return slices.Contains(here, form) })
	added := slices.DeleteFunc(slices.Clone(here), func(form string) bool { return slices.Contains(full, form) })
	// its own first rule in place of the other plans', and neither other networks' asks nor a public name with no end
	if len(missing) != 3 || len(added) != 1 {
		t.Errorf("Community's differs by %d rules left out and %d of its own", len(missing), len(added))
	}
	policy, err := ParseAclPolicy(start)
	if err != nil {
		t.Fatal(err)
	}
	for _, action := range aclNameActions {
		if slices.Contains(policy.Grants[0].Allow, action) == (action == protocol.AclAction_ACL_ACTION_PUBLISH) {
			t.Errorf("the first rule on Community and %s: %v", action, policy.Grants[0].Allow)
		}
	}
	// a device that could not read its plan takes the same document
	if unknown, err := aclStartDocumentFor(AuthFeaturesImplemented(), &AclLimits{}, nil); err != nil || string(unknown) != string(start) {
		t.Errorf("with the plan unknown: %v\n%s", err, unknown)
	}
}

// Under implicit_tag_owners the ordinary tags of the head's tags file keep their Owners and Admins in the document; the
// reserved ones, which have authorizers of their own, get no row, and without the feature nobody's tag does.
func TestAclStartDocumentKeepsTheAdminsTags(t *testing.T) {
	net := newTestConfigNet(t)
	table, err := aclSaveEncode(&protocol.ConfigAtomTable{Atoms: []*protocol.ConfigAtomName{
		{Name: "build", AtomId: testConfigId("tag build").Bytes()}, {Name: "ci", AtomId: testConfigId("tag ci").Bytes()},
		{Name: "enclave", AtomId: EnclaveTagAtom().Bytes()},
	}})
	if err != nil {
		t.Fatal(err)
	}
	head, err := testConfigHead(t, net).WithFile(ConfigHeadTagsPath, table)
	if err != nil {
		t.Fatal(err)
	}
	if tags, err := aclStartAdminTags(head, AuthFeatureComputePolicy); err != nil || len(tags) != 0 {
		t.Fatalf("without the feature: %v, %v", tags, err)
	}
	tags, err := aclStartAdminTags(head, AuthFeatureImplicitTagOwners)
	if err != nil || !slices.Equal(tags, []string{"build", "ci"}) {
		t.Fatalf("the admins' tags: %v, %v", tags, err)
	}
	start, err := aclStartDocumentFor(0, nil, tags)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := ParseAclPolicy(start)
	if err != nil {
		t.Fatalf("%v\n%s", err, start)
	}
	if len(policy.TagOwners) != 2 {
		t.Fatalf("%d tagOwners rows:\n%s", len(policy.TagOwners), start)
	}
	for i, name := range tags {
		if row := policy.TagOwners[i]; row.Tag.Name != name || len(row.Owners) != 1 || row.Owners[0].String() != "autogroup:admin" {
			t.Errorf("the row of %s: %+v", name, row)
		}
	}
	if !slices.Equal(aclTestRuleForms(t, start), aclTestRuleForms(t, AclImplicitPolicySource())) {
		t.Error("the tags changed a rule")
	}
}

// A device with no plan to read still answers what its network starts from, and says that the plan is unknown; one
// that follows no network's log has nothing to answer from.
func TestAclPolicyDocumentWithoutThePlan(t *testing.T) {
	world := newTestConfigClientWorld(t)
	client := world.client(nil)
	state := world.caughtUp(client)
	running := &Sidecar{clock: world.clock}
	if _, err := running.AclPolicyDocument(context.Background()); !errors.Is(err, ErrAgentPlanNoState) {
		t.Fatalf("with no log: %v", err)
	}
	running.authorities.authority = client.Authority()
	document, err := running.AclPolicyDocument(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want, err := aclStartDocumentFor(state.AuthFeatures(), &AclLimits{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if document.Saved || !document.PlanUnknown || document.Source != string(want) || document.ConfigVersion != state.Base().GetConfigVersion() {
		t.Errorf("the document: %+v", document)
	}
}
