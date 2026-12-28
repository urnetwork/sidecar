//go:build !sidecar_http && !ios_extension

// attach in an access policy (DESIGN-COMPUTE §7.10; owner decision 1144): the one form a save takes, the feature it stands
// under, and the rule in a Team's starting document. What the compiled rule gives is acl_compute_devices_test.go's.

package sidecar

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// attach stands alone, on autogroup:self, in a grant with no key of its own; `*` doesn't include it, no request asks for
// it and no check names it.
func TestAclAttachParsesInOneFormAlone(t *testing.T) {
	for _, src := range []string{"autogroup:member", "autogroup:admin", "group:eng", "user:dana@team.example"} {
		policy, err := ParseAclPolicy([]byte(`{"grants": [{"id": "own", "note": "own devices", "src": ["` + src + `"], "dst": ["autogroup:self"], "allow": ["attach"]}]}`))
		if err != nil || !slices.Equal(policy.Grants[0].Allow, []protocol.AclAction{protocol.AclAction_ACL_ACTION_ATTACH}) {
			t.Errorf("attach for %s: %v", src, err)
		}
	}
	rule := `"src": ["autogroup:member"], "dst": ["autogroup:self"], "allow": ["attach"]`
	for _, grant := range []string{
		`"src": ["autogroup:member"], "dst": ["autogroup:self"], "allow": ["attach", "dial"]`,
		`"src": ["autogroup:member"], "dst": ["autogroup:self"], "allow": ["attach", "ssh"], "users": ["agent"]`,
		`"src": ["autogroup:member"], "dst": ["autogroup:self"], "allow": ["*", "attach"]`,
		`"src": ["autogroup:member"], "dst": ["autogroup:self"], "allow": ["Attach"]`,
		`"src": ["autogroup:member"], "dst": ["autogroup:member"], "allow": ["attach"]`,
		`"src": ["autogroup:member"], "dst": ["*"], "allow": ["attach"]`,
		`"src": ["autogroup:member"], "dst": ["tag:enclave"], "allow": ["attach"]`,
		`"src": ["autogroup:member"], "dst": ["user:dana@team.example"], "allow": ["attach"]`,
		`"src": ["autogroup:member"], "dst": ["autogroup:self", "tag:enclave"], "allow": ["attach"]`,
		`"src": ["autogroup:member"], "dst": ["compute:enclave"], "allow": ["attach"]`,
		`"src": ["autogroup:member"], "dst": ["listener:autogroup:self"], "allow": ["attach"]`,
		`"src": ["autogroup:member"], "dst": ["evs:notes"], "allow": ["attach"]`,
		rule + `, "users": ["agent"]`,
		rule + `, "check": "1h"`,
		rule + `, "shapes": ["cpu-2"]`,
		rule + `, "ip": ["tcp:22"]`,
		rule + `, "via": ["autogroup:self"]`,
		rule + `, "expires": "2030-01-01T00:00:00Z"`,
		rule + `, "sock": "sock:ssh"`,
		rule + `, "audience": "members"`,
		rule + `, "open_routes": false`,
		rule + `, "visitor_pays": "off"`,
		rule + `, "app_mode": "http"`,
	} {
		if _, err := ParseAclPolicy([]byte(`{"grants": [{` + grant + `}]}`)); !errors.Is(err, ErrAclPolicyInvalid) || !strings.Contains(err.Error(), "grants[0]") {
			t.Errorf("%s: %v", grant, err)
		}
	}
	for _, document := range []string{
		`{"requests": [{` + rule + `}]}`,
		`{"tests": [{"src": "autogroup:member", "deny": ["autogroup:self#attach"]}]}`,
	} {
		if _, err := ParseAclPolicy([]byte(document)); !errors.Is(err, ErrAclPolicyInvalid) {
			t.Errorf("%s: %v", document, err)
		}
	}
	if _, err := ParseAclAction("attach"); err == nil {
		t.Error("a check takes attach")
	}
	if _, err := ParseAclGrantAllow("attach"); err == nil {
		t.Error("a requested grant takes attach")
	}
	if name := AclActionName(protocol.AclAction_ACL_ACTION_ATTACH); name != "attach" {
		t.Errorf("the action reads as %q", name)
	}
}

// Every reader refuses a head whose policy holds the rule while enclaves is off, compute_policy on or not, and compiles
// it to one row once enclaves is on.
func TestAclAttachCompilesUnderEnclaves(t *testing.T) {
	team := newAclTeamWorld(t, `{"grants": [{"src": ["autogroup:member"], "dst": ["autogroup:self"], "allow": ["attach"]}]}`)
	for _, features := range []AuthFeature{0, AuthFeatureComputePolicy, authFeaturesKnown() &^ AuthFeatureEnclaves} {
		input := team.world.input()
		input.AuthFeatures = features
		if _, err := CompileAcl(input); !errors.Is(err, ErrAclCompile) {
			t.Errorf("the rule compiled under %s: %v", features, err)
		}
	}
	input := team.world.input()
	input.AuthFeatures = AuthFeatureEnclaves
	rows, err := CompileAcl(input)
	if err != nil {
		t.Fatal(err)
	}
	self := AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_SELF).Bytes()
	if len(rows.GetRules()) != 1 || !slices.Equal(rows.GetRules()[0].GetActions(), []uint32{15}) || len(rows.GetRules()[0].GetTargets()) != 1 ||
		!bytes.Equal(rows.GetRules()[0].GetTargets()[0].GetAtom(), self) {
		t.Fatalf("the rule's row: %v", rows.GetRules())
	}
}

// A Team's starting document holds the rule where its first head turns enclaves on, so its people reach their own
// devices from the start and nobody else's. Taken out, or narrowed to somebody else, it is off; a document saved
// before the rule has none.
func TestAclTeamStartLetsPeopleOpenTheirOwnDevices(t *testing.T) {
	start := string(AclTeamStartDocumentFor(AuthFeatureEnclaves))
	rule := `{ "src": ["autogroup:member"], "dst": ["autogroup:self"], "allow": ["attach"] },`
	if strings.Count(start, rule) != 1 || strings.Contains(string(AclTeamStartDocument()), "attach") {
		t.Fatal("the starting document's rule stands where enclaves is off, or not where it is on")
	}
	for _, c := range []struct {
		name     string
		document string
		dana     bool
		amir     bool
	}{
		{name: "the starting document", document: start, dana: true, amir: true},
		{name: "the rule taken out", document: strings.Replace(start, rule, "", 1)},
		{name: "the rule for dana alone", document: strings.Replace(start, rule,
			strings.Replace(rule, "autogroup:member", "user:dana@team.example", 1), 1), dana: true},
		{name: "a document from before the rule", document: string(AclTeamStartDocument())},
	} {
		team := newAclTeamWorld(t, c.document)
		amirSecond, amirStray := team.world.device("amir second", team.amir), team.world.device("amir stray", team.amir)
		amirAgent := team.world.agent("amir's agent", team.amir, "sidecar")
		// a person's first device was invited by the Owner's, and lets in their second one: a device is theirs by their own
		// consent alone (DESIGN 8.5). Nobody of amir's let the stray one in
		for _, row := range team.world.sidecars {
			switch Id(row.SidecarId) {
			case team.amirDevice:
				row.Capabilities = uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_INVITED)
				row.AdmissionSigners = [][]byte{team.ownerDevice.Bytes()}
			case amirSecond:
				row.AdmissionSigners = [][]byte{team.amirDevice.Bytes()}
			case team.danaSecond:
				row.AdmissionSigners = [][]byte{team.danaFirst.Bytes()}
			}
		}
		input := team.world.input()
		input.AuthFeatures = AuthFeatureEnclaves
		if err := ValidateAclPolicy(&AclValidateInput{Compile: input, Limits: aclTestTeamLimits()}); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		view := &testPredicateView{aclTestView: team.world.view(), features: AuthFeatureEnclaves}
		report, err := AclPolicyTestRun(&AclPolicyTestInput{Compile: input, View: view, Now: aclTestNow})
		if err != nil || !report.Passed() {
			t.Fatalf("%s: its tests: %+v, %v", c.name, report, err)
		}
		rows, err := CompileAcl(input)
		if err != nil {
			t.Fatal(err)
		}
		state, err := NewAclState(rows, view)
		if err != nil {
			t.Fatal(err)
		}
		allowed := func(source Id, destination Id) bool {
			return state.AllowsDeviceHarnessAttach(AclSidecarSubject(source), AclSidecarSubject(destination), "agent", aclTestNow)
		}
		if got := allowed(team.danaFirst, team.danaSecond); got != c.dana || allowed(team.danaSecond, team.danaFirst) != c.dana {
			t.Errorf("%s: dana's devices: %t", c.name, got)
		}
		if got := allowed(team.amirDevice, amirSecond); got != c.amir {
			t.Errorf("%s: amir's devices: %t", c.name, got)
		}
		want := RemoteHarnessDeniedByPolicy
		if c.amir {
			want = ""
		}
		if by := state.deviceHarnessDeniedBy(AclSidecarSubject(team.amirDevice), aclTestNow); by != want {
			t.Errorf("%s: amir's devices are kept apart by %q", c.name, by)
		}
		for _, pair := range [][2]Id{
			{team.danaFirst, team.amirDevice}, {team.amirDevice, team.danaFirst}, {team.ownerDevice, team.danaFirst},
			{amirAgent, team.amirDevice}, {team.amirDevice, amirAgent}, {amirStray, team.amirDevice}, {team.amirDevice, amirStray},
		} {
			if allowed(pair[0], pair[1]) {
				t.Errorf("%s: %s opens %s", c.name, pair[0], pair[1])
			}
		}
	}
}
