//go:build !ios_extension && !sidecar_http && !js

package sidecar

// What a browser's sheet says of a save (harness_save_facts.go; decision 1463): the values that are written, whatever
// the page showed, and no question without them. Synthetic values only.

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

func testHarnessSaveFacts(text string) []*ApprovalLine {
	return harnessSaveFact(func(facts *harnessSaveFacts) { facts.whole(HarnessSaveFactInstructions, text) })
}

// The lines as text, each value on its own: "2 role: role_admin" of the second thing.
func testFactTexts(facts []*ApprovalLine) []string {
	texts := []string{}
	for _, line := range facts {
		values := []string{}
		for _, value := range line.Values {
			switch value.Kind {
			case ApprovalValueWord:
				values = append(values, value.Id)
			case ApprovalValueCount, ApprovalValueTime, ApprovalValueAmount:
				values = append(values, fmt.Sprint(value.Number))
			default:
				values = append(values, value.Text)
			}
		}
		text := line.Id + ": " + strings.Join(values, " | ")
		if line.Entry != 0 {
			text = fmt.Sprintf("%d %s", line.Entry, text)
		}
		texts = append(texts, text)
	}
	return texts
}

// The texts of every sheet that a saver was shown, one entry for each.
func testSheetTexts(sheets [][]*ApprovalLine) [][]string {
	texts := make([][]string, 0, len(sheets))
	for _, facts := range sheets {
		texts = append(texts, testFactTexts(facts))
	}
	return texts
}

// No kind of save, one of a later version neither, is asked for without a line that says what it does.
func TestHarnessSaveWithoutFactsAsksNobody(t *testing.T) {
	world, _, saver := newTestHarnessSaver(t, `{"version":1}`)
	saves := testApprovalConstants(t, "harness_save.go", "HarnessSave")
	if len(saves) < 21 {
		t.Fatalf("%d kinds of save were read", len(saves))
	}
	saves["Later"] = "a later one"
	for name, save := range saves {
		for _, facts := range [][]*ApprovalLine{nil, {}, {nil}, {{Id: HarnessSaveFactAct}}} {
			err := world.core.checkHarnessSavePresence(t.Context(), world.vault.repoId, &harnessSaving{save: HarnessSave(save), content: []byte("text"), facts: facts})
			if !errors.Is(err, ErrHarnessConfigRefused) || len(saver.asked) != 0 {
				t.Errorf("%s with %v: %v, asked for %v", name, facts, err, saver.asked)
			}
		}
	}
}

// The sheet gets what is written, to its last character, and what the person reads there is what the key signs over.
func TestHarnessSaveFactsAreWhatIsWritten(t *testing.T) {
	text := "Never mail anybody.\nAsk before you \u202espend."
	parallel, deadline := HarnessParallelDefaults{Hedge: HarnessHedgeOn, WhenBusy: HarnessWhenBusyNew}, HarnessDeadlineDefaults{DefaultMinutes: 240, ProposalCapMinutes: 600}
	longer, model := HarnessCacheLongerOff, "deepseek-r2"
	for name, current := range map[string]struct {
		save func(core *Sidecar, vaultId Id) error
		want []string
	}{
		"instructions": {save: func(core *Sidecar, vaultId Id) error {
			return core.SetHarnessInstructions(t.Context(), testMemberConfigConfirmed, vaultId, "", text)
		}, want: []string{"agent: all_agents", "instructions: " + strings.Join(ApprovalUntrustedLines(text), "\n")}},
		"more beside each other": {save: func(core *Sidecar, vaultId Id) error {
			return core.SetHarnessParallelDefaults(t.Context(), testMemberConfigConfirmed, vaultId, HarnessParallelDefaults{Hedge: HarnessHedgeAuto, WhenBusy: HarnessWhenBusyAuto}, parallel)
		}, want: []string{"agent: all_agents", "hedge: on", "when_busy: new_session"}},
		"more time": {save: func(core *Sidecar, vaultId Id) error {
			return core.SetHarnessDeadlineDefaults(t.Context(), testMemberConfigConfirmed, vaultId,
				HarnessDeadlineDefaults{DefaultMinutes: 60, ProposalCapMinutes: 240, NotifyFirstPass: true}, deadline)
		}, want: []string{"agent: all_agents", "minutes: 240", "minutes_asked: 600"}},
		"another cache": {save: func(core *Sidecar, vaultId Id) error {
			return core.SetHarnessCacheLonger(t.Context(), longer, testMemberConfigConfirmed)
		}, want: []string{"setting: " + harnessCacheLongerKey + ` | "` + longer + `"`}},
		"a setting left open": {save: func(core *Sidecar, vaultId Id) error {
			_, err := core.ConfirmMemberSettings(t.Context(), testMemberConfigConfirmed, []MemberSettingAnswer{{Name: "models.tee_only", Value: json.RawMessage(`true`)}})
			return err
		}, want: []string{"setting: models.tee_only | true"}},
	} {
		world, _, saver := newTestHarnessSaver(t, `{"version":1}`)
		if err := current.save(world.core, world.vault.repoId); err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if len(saver.facts) != 1 || !slices.Equal(testFactTexts(saver.facts[0]), current.want) {
			t.Errorf("%s: the sheet says %q, not %q", name, testSheetTexts(saver.facts), current.want)
		}
	}
	if got := testFactTexts(inferModelsFacts(&InferModelsChange{Default: &model, Alternates: map[string][]string{model: {}}})); !slices.Equal(got,
		[]string{`setting: alternates | {"deepseek-r2":[]}`, `setting: default | "deepseek-r2"`}) {
		t.Errorf("the models: %q", got)
	}
}

// The settings that a person keeps are named each with what counts from now on: a default as one, the text that agents
// follow as a text, and automatic approvals by what they are.
func TestMemberSettingsFactsNameEachSetting(t *testing.T) {
	got := testFactTexts(memberSettingsFacts([]MemberSettingAnswer{
		{Name: harnessApprovalsKey, Value: json.RawMessage(` {"mode":"auto"}`)}, {Name: harnessDeadlineDefaultsKey}, {Name: "models.allow", Value: json.RawMessage(`null`)},
		{Name: harnessInstructionsKey, Value: json.RawMessage(`"Ask first.\nThen go."`)},
	}))
	want := []string{`setting: approvals | {"mode":"auto"}`, "setting: " + harnessDeadlineDefaultsKey + " | none", "setting: models.allow | none",
		"instructions: Ask first.\nThen go.", "1 act: automatic_approvals", "1 agent: all_agents"}
	if !slices.Equal(got, want) {
		t.Errorf("the settings say %q, not %q", got, want)
	}
	for _, still := range []string{`{"mode":"ask"}`, `null`, `7`} {
		if got := testFactTexts(memberSettingsFacts([]MemberSettingAnswer{{Name: harnessApprovalsKey, Value: json.RawMessage(still)}})); len(got) != 1 {
			t.Errorf("%s: %q", still, got)
		}
	}
}

// Two questions that a page has open at once have their own lines, by the bytes that each key signs. An answered one has
// none any more, so nothing of it can stand over the next.
func TestHarnessSaveFactsAreOfTheirOwnQuestion(t *testing.T) {
	world, _, saver := newTestHarnessSaver(t, `{"version":1}`)
	of := func(text string) *harnessSaving {
		return &harnessSaving{save: HarnessSaveInstructions, content: []byte(text), facts: testHarnessSaveFacts(text)}
	}
	saver.open = func(ctx context.Context) {
		saver.open = nil
		if err := world.core.checkHarnessSavePresence(ctx, world.vault.repoId, of("second")); err != nil {
			t.Errorf("the second question: %v", err)
		}
		if facts := testFactTexts(world.core.presenceSigns.factsOf(saver.seen[0])); !slices.Equal(facts, []string{"instructions: first"}) {
			t.Errorf("the first question says %q once the second was answered", facts)
		}
		if facts := world.core.presenceSigns.factsOf(saver.seen[1]); facts != nil {
			t.Errorf("the answered question still says %q", testFactTexts(facts))
		}
	}
	if err := world.core.checkHarnessSavePresence(t.Context(), world.vault.repoId, of("first")); err != nil {
		t.Fatal(err)
	}
	if len(saver.facts) != 2 || !slices.Equal(testFactTexts(saver.facts[0]), []string{"instructions: first"}) || !slices.Equal(testFactTexts(saver.facts[1]), []string{"instructions: second"}) {
		t.Errorf("the sheets said %q", testSheetTexts(saver.facts))
	}
}

// A policy's change is there by its rules, by whom a name stands for and by its lines: a person who moves from one group to
// another is in no rule, and the lines have it.
func TestAclPolicyFactsHoldTheWholeChange(t *testing.T) {
	before := "{\n  \"groups\": {\n    \"group:dev\": [\n      \"dana@team.example\"\n    ],\n    \"group:ops\": [\n    ]\n  },\n  \"grants\": [\n" +
		"    {\"src\": [\"group:dev\"], \"dst\": [\"tag:web\"], \"allow\": [\"dial\"]}\n  ]\n}"
	after := "{\n  \"groups\": {\n    \"group:dev\": [\n    ],\n    \"group:ops\": [\n      \"dana@team.example\"\n    ]\n  },\n  \"grants\": [\n" +
		"    {\"src\": [\"group:ops\"], \"dst\": [\"tag:db\"], \"allow\": [\"dial\"], \"ip\": [\"tcp:5432\"]}\n  ]\n}"
	lines := aclPolicyChangedLines(before, after)
	for _, line := range []string{"-       \"dana@team.example\"", "+       \"dana@team.example\"", "+     {\"src\": [\"group:ops\"], \"dst\": [\"tag:db\"], \"allow\": [\"dial\"], \"ip\": [\"tcp:5432\"]}"} {
		if !slices.Contains(strings.Split(lines, "\n"), line) {
			t.Errorf("the lines have no %q:\n%s", line, lines)
		}
	}
	if text := aclPolicyChangedLines(before, before); text != "" {
		t.Errorf("no change has the lines %q", text)
	}
	if text := aclPolicyChangedLines("", "a\nb"); text != "+ a\n+ b" {
		t.Errorf("a first document has the lines %q", text)
	}
	if text := aclPolicyChangedLines("a\n1\n2\n3\n4\n5\n6\n7\n8\nb", "A\n1\n2\n3\n4\n5\n6\n7\n8\nB"); text != "- a\n+ A\n  1\n  2\n  3\n…\n  6\n  7\n  8\n- b\n+ B" {
		t.Errorf("two changes far apart have the lines %q", text)
	}

	memberId := NewId()
	facts := testFactTexts(aclPolicyFacts([]byte(before), []byte(after), []AclSaveResolution{{Kind: "user", Text: "sam@team.example", Id: memberId}}))
	for _, text := range []string{
		"1 act: rule_added", "1 connects_from: group:ops", "1 reaches: tag:db", "1 allows: dial", "1 until: no_end",
		"2 act: rule_removed", "2 connects_from: group:dev", "2 reaches: tag:web",
		"3 act: policy_changed", "3 stands_for: sam@team.example | " + memberId.String(),
	} {
		if !slices.Contains(facts, text) {
			t.Errorf("the sheet doesn't say %q: %q", text, facts)
		}
	}

	// one that doesn't read shows no rule as new, and says that it doesn't
	for _, sources := range [][2]string{{before, "{\"later\": 1}"}, {"{\"later\": 1}", after}} {
		facts := testFactTexts(aclPolicyFacts([]byte(sources[0]), []byte(sources[1]), nil))
		if len(facts) != 3 || facts[0] != "act: policy_changed" || facts[1] != "details: not_read" || !strings.HasPrefix(facts[2], "policy_lines: ") {
			t.Errorf("a policy that doesn't read: %q", facts)
		}
	}
}

// Somebody else's words can't turn or hide the sheet's own, and one that is cut says so.
func TestApprovalFactTextIsEscapedAndSaysWhatItLacks(t *testing.T) {
	if values := approvalFactText("go_app", "notes\u202e\n\x07"); len(values) != 1 || ApprovalUntrustedHidden(values[0].Text) || strings.Contains(values[0].Text, "\n") {
		t.Errorf("a name: %q", values[0].Text)
	}
	long := strings.Repeat("ä", harnessSaveNameMaxCount) + "end"
	values := approvalFactText("go_app", long)
	if len(values) != 2 || !strings.HasSuffix(values[0].Text, "end") || !strings.Contains(values[0].Text, "…") || values[1].Id != HarnessSaveFactCut || values[1].Number != 3 {
		t.Errorf("a long name: %+v", values)
	}
	whole := strings.Repeat("a line\n", 4096)
	if values := approvalFactWhole("instructions", whole); len(values) != 1 || values[0].Text != whole {
		t.Error("a text that agents follow isn't there whole")
	}
	if values := approvalFactWhole("instructions", strings.Repeat("a", harnessSaveTextMaxCount+7)); len(values) != 2 || !strings.HasSuffix(values[0].Text, "…") || values[1].Number != 7 {
		t.Error("a text past the bound doesn't say what is missing")
	}
}

// Every kind of change of the network's people and devices that the access view describes has lines of its own, which name
// whom or what it is about. A kind of a later version has none, and is then said to be one that this device can't read.
func TestEveryTeamAccessChangeIsSaid(t *testing.T) {
	memberId, sidecarId, roleId, tagId := NewId(), NewId(), NewId(), NewId()
	view := &TeamAccessView{compiler: &aclCompiler{memberIds: map[string]Id{"sam@team.example": memberId}}, source: &TeamAccessSource{State: &ConfigState{}}}
	said := func(kind string) ([]string, bool) {
		facts := &harnessSaveFacts{}
		ok := facts.change(view, map[Id]string{sidecarId: "studio"}, &TeamAccessProposal{
			Change: kind, MemberId: &memberId, SidecarId: &sidecarId, RoleId: &roleId, Role: "auditor", RightsAfter: []string{"read"},
			Roles: []*TeamAccessRoleChange{{MemberId: memberId, Before: "member", After: "admin"}}, NeededBefore: 1, NeededAfter: 2,
			Enclave: &TeamAccessEnclave{TagId: tagId, NotAfterMs: 1000, IdentityKeySha256: "ab12"},
		})
		return testFactTexts(facts.made()), ok
	}
	kinds := testApprovalConstants(t, "team_access_proposals.go", "TeamAccessChange")
	if len(kinds) < 11 {
		t.Fatalf("%d kinds were read", len(kinds))
	}
	delete(kinds, "Other")
	for name, kind := range kinds {
		facts, ok := said(kind)
		names := func(fact string) bool {
			return strings.Contains(fact, memberId.String()) || strings.Contains(fact, sidecarId.String()) || strings.Contains(fact, roleId.String())
		}
		if !ok || len(facts) == 0 || !strings.Contains(facts[0], "act: ") || !slices.ContainsFunc(facts, names) {
			t.Errorf("%s says %q", name, facts)
		}
	}
	for _, kind := range []string{TeamAccessChangeOther, "a_later_one", ""} {
		if facts, ok := said(kind); ok || len(facts) != 0 {
			t.Errorf("%q says %q", kind, facts)
		}
	}
	for kind, want := range map[string][]string{
		TeamAccessChangeEnclaveAdmit: {"act: enclave_admitted", "device: studio | " + sidecarId.String(), "address: sam@team.example", "member: " + memberId.String(),
			"tag: " + tagId.String(), "identity_key: ab12", "until: 1000", "details: enclave_reach"},
		TeamAccessChangeRoles: {"1 act: admins_needed_changed", "1 was: 1", "1 admins_needed: 2",
			"2 act: role_changed", "2 address: sam@team.example", "2 member: " + memberId.String(), "2 was: role_member", "2 role: role_admin"},
	} {
		if facts, _ := said(kind); !slices.Equal(facts, want) {
			t.Errorf("%s says %q, not %q", kind, facts, want)
		}
	}
}

// A role that follows a group is said with the group, whether it is one of ours or the Team's own, and one that follows none
// any more says so.
func TestARoleThatFollowsAGroupIsSaid(t *testing.T) {
	view, roleId := &TeamAccessView{source: &TeamAccessSource{State: &ConfigState{}}}, NewId()
	for _, c := range []struct {
		change *TeamAccessProposal
		want   []string
	}{
		{change: &TeamAccessProposal{Role: "admin", Follows: true, FollowGroup: "it"}, want: []string{"act: role_follows", "role: role_admin", "group: it"}},
		{change: &TeamAccessProposal{Role: "admin", Follows: true}, want: []string{"act: role_follows", "role: role_admin", "group: not_read"}},
		{change: &TeamAccessProposal{Role: "auditor"}, want: []string{"act: role_follows_none", "role: role_auditor", "group: none"}},
		{change: &TeamAccessProposal{RoleId: &roleId, Follows: true, FollowGroup: "sales"}, want: []string{"act: role_follows", "own_role: " + roleId.String(), "group: sales"}},
	} {
		facts := &harnessSaveFacts{}
		c.change.Change = TeamAccessChangeRoleFollow
		if got := facts.change(view, nil, c.change); !got || !slices.Equal(testFactTexts(facts.made()), c.want) {
			t.Errorf("says %q, not %q", testFactTexts(facts.made()), c.want)
		}
	}
}

// A key that lets devices in is said with their role, how many and until when, and with what its act adds. One for a role that
// the policy doesn't name isn't said, so a browser asks for none, and neither is a Delegation that lets no device in.
func TestAKeyThatLetsDevicesInIsSaid(t *testing.T) {
	ci := NewId()
	view := &TeamAccessView{compiler: &aclCompiler{tagIds: map[string]Id{"ci": ci}}, source: &TeamAccessSource{State: &ConfigState{}}}
	for _, c := range []struct {
		name       string
		delegation *protocol.Delegation
		want       []string
	}{
		{name: "an auth key's", delegation: &protocol.Delegation{TagIds: [][]byte{ci.Bytes()}, MaxAdmits: 3, NotAfter: 1000},
			want: []string{"act: auth_key_lets_in", "tag: tag:ci", "key_devices: 3", "until: 1000"}},
		{name: "a role that nothing names", delegation: &protocol.Delegation{TagIds: [][]byte{ci.Bytes(), NewId().Bytes()}, MaxAdmits: 3, NotAfter: 1000}},
		{name: "a forwarding one", delegation: &protocol.Delegation{Forward: &bridge.ForwardScope{}}},
		{name: "a Go app's", delegation: &protocol.Delegation{TagIds: [][]byte{ci.Bytes()}, MaxAdmits: 3, NotAfter: 1000, GoApp: make([]byte, 16)}},
	} {
		facts := &harnessSaveFacts{}
		if ok := facts.keyLetsIn(view, c.delegation); ok != (c.want != nil) || ok && !slices.Equal(testFactTexts(facts.made()), c.want) {
			t.Errorf("%s says %t %q", c.name, ok, testFactTexts(facts.made()))
		}
	}

	world := newTestBridgeFileWorld(t, true)
	body := testMarshal(t, world.net.recoveryBind(testConfigRecovery(world.net.ownerMemberId, "said")))
	act := &sidecarAct{sidecar: world.sidecar, adds: harnessSaveFact(func(facts *harnessSaveFacts) { facts.name(HarnessSaveFactKeyName, "CI runners") })}
	act.statements = []*sidecarActStatement{{purpose: bridge.SignedPurposeAuthority, signedType: bridge.SignedType_SIGNED_RECOVERY_BIND, body: body}}
	if got := testFactTexts(act.facts()); len(got) < 2 || got[0] != "act: recovery_code_set" || got[len(got)-1] != "key_name: CI runners" {
		t.Errorf("an act says %q beside its own lines", got)
	}
	act.statements[0].body = []byte{0xff}
	if got := act.facts(); got != nil {
		t.Errorf("an act that nothing says has the lines %q", testFactTexts(got))
	}
}

// Every statement that the log takes the person's key for says what it does, without the network's policy where it names its
// own device, person or key: a browser asks for none that doesn't. A new type has to come here or among the access view's.
func TestEveryStatementOfTheKeysIsSaid(t *testing.T) {
	memberId, deviceId, lastId, sshKey, proposalId := NewId(), NewId(), NewId(), []byte{2}, [sha256.Size]byte{3}
	state := &ConfigState{
		members: map[Id]*bridge.MemberRow{memberId: {}}, sidecars: map[Id]*bridge.SidecarRow{deviceId: {MemberId: memberId.Bytes()}},
		keys: map[string]*bridge.KeyRow{
			"\x01":         {Purpose: bridge.KeyPurpose_KEY_PURPOSE_PRESENCE, Signer: deviceId.Bytes()},
			string(sshKey): {Purpose: bridge.KeyPurpose_KEY_PURPOSE_SSHSIG},
		},
		proposals: map[[sha256.Size]byte]*configProposal{proposalId: {statement: &configStatement{body: &protocol.RecoveryRebind{MemberId: memberId.Bytes()}}}},
	}
	device, person, none := "device: studio | "+deviceId.String(), "member: "+memberId.String(), "address: not_read"
	said := map[bridge.SignedType]bool{
		// by the access view (TestEveryTeamAccessChangeIsSaid, TestAKeyThatLetsDevicesInIsSaid), and the two that carry another
		bridge.SignedType_SIGNED_ADMIN_SET: true, bridge.SignedType_SIGNED_MEMBER_REVOKE: true, bridge.SignedType_SIGNED_ROLE_RIGHTS: true, bridge.SignedType_SIGNED_ROLE_FOLLOW: true,
		bridge.SignedType_SIGNED_DELEGATION: true, bridge.SignedType_SIGNED_SIDECAR_ADMIT: true, bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL: true, bridge.SignedType_SIGNED_AUTHORITY_COSIGN: true,
	}
	for _, statement := range []struct {
		signedType bridge.SignedType
		message    proto.Message
		want       []string
	}{
		{signedType: bridge.SignedType_SIGNED_SIDECAR_REVOKE, message: &bridge.SidecarRevoke{SidecarId: deviceId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST}, want: []string{"act: device_revoked", device}},
		{signedType: bridge.SignedType_SIGNED_SUSPEND, message: &bridge.Suspend{Subject: deviceId.Bytes()}, want: []string{"act: device_suspended", device}},
		{signedType: bridge.SignedType_SIGNED_SUSPEND, message: &bridge.Suspend{Subject: memberId.Bytes()}, want: []string{"act: member_suspended", none, person}},
		{signedType: bridge.SignedType_SIGNED_UNSUSPEND, message: &bridge.Unsuspend{Subject: memberId.Bytes()}, want: []string{"act: member_restored", none, person}},
		{signedType: bridge.SignedType_SIGNED_KEY_REVOKE, message: &protocol.KeyRevoke{KeyId: []byte{1}}, want: []string{"act: key_revoked", device, "registered_key: 01"}},
		{signedType: bridge.SignedType_SIGNED_KEY_REVOKE, message: &protocol.KeyRevoke{KeyId: sshKey}, want: []string{"act: ssh_key_revoked", "registered_key: 02"}},
		{signedType: bridge.SignedType_SIGNED_KEY_REGISTER, message: &protocol.KeyRegister{MemberId: memberId.Bytes(), KeyId: []byte{4}, Purpose: bridge.KeyPurpose_KEY_PURPOSE_PRESENCE, NotAfter: 1000},
			want: []string{"act: key_registered", none, person, "registered_key: 04", "until: 1000"}},
		{signedType: bridge.SignedType_SIGNED_RECOVERY_BIND, message: &protocol.RecoveryBind{MemberId: memberId.Bytes()}, want: []string{"act: recovery_code_set", none, person}},
		{signedType: bridge.SignedType_SIGNED_RECOVERY_REBIND, message: &protocol.RecoveryRebind{MemberId: memberId.Bytes()}, want: []string{"act: recovery_code_set", none, person}},
		{signedType: bridge.SignedType_SIGNED_RECOVERY_VETO, message: &protocol.RecoveryVeto{ProposalId: proposalId[:]}, want: []string{"act: recovery_stopped", none, person}},
		{signedType: bridge.SignedType_SIGNED_ADMISSION_CONFIRM, message: &protocol.AdmissionConfirm{SidecarId: deviceId.Bytes()}, want: []string{"act: device_confirmed", device, none, person}},
		{signedType: bridge.SignedType_SIGNED_OWNER_CONFIRM, message: &protocol.OwnerConfirm{SidecarId: deviceId.Bytes()}, want: []string{"act: owner_confirmed", device, none, person}},
		{signedType: bridge.SignedType_SIGNED_DELEGATION_REVOKE, message: &protocol.DelegationRevoke{DelegationId: []byte{5}, SinceN: 7},
			want: []string{"act: delegation_revoked", "delegation: 05", "details: undone", "undone_from: not_read"}},
	} {
		said[statement.signedType] = true
		facts := &harnessSaveFacts{state: state}
		ok := facts.named(nil, map[Id]string{deviceId: "studio"}, statement.message)
		if got := testFactTexts(facts.made()); !ok || !slices.Equal(got, statement.want) {
			t.Errorf("%s says %q, not %q", statement.signedType, got, statement.want)
		}
	}
	for signedType, statementType := range configStatementTypes {
		message := statementType.body.ProtoReflect().New().Interface()
		if covers := configPresenceCovers(state, signedType, message, lastId); covers && !said[signedType] {
			t.Errorf("%s takes the person's key, and nothing says what it does", signedType)
		}
	}
	// the person of this device is known without the policy, and a key that the log doesn't have isn't
	facts := &harnessSaveFacts{state: state, ownId: memberId}
	if ok := facts.named(nil, nil, &protocol.RecoveryBind{MemberId: memberId.Bytes()}); !ok || !slices.Equal(testFactTexts(facts.made()), []string{"act: recovery_code_set", "address: you", person}) {
		t.Errorf("their own code says %q", testFactTexts(facts.made()))
	}
	facts = &harnessSaveFacts{state: state}
	if facts.statement(nil, nil, bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_KEY_REVOKE, testMarshal(t, &protocol.KeyRevoke{KeyId: []byte{9}})) ||
		!slices.Equal(testFactTexts(facts.made()), []string{"act: key_revoke", "details: not_read"}) {
		t.Errorf("a key that nobody knows says %q", testFactTexts(facts.made()))
	}
}

// What the server is asked for by a statement of its own says whom it is about and what they lose, and beside the log's
// statement about the same nothing twice.
func TestAMemberActIsSaidWithTheLogsStatement(t *testing.T) {
	memberId := NewId()
	facts := func(act *protocol.MemberAct) ([]string, bool) {
		facts := &harnessSaveFacts{state: &ConfigState{members: map[Id]*bridge.MemberRow{memberId: {Role: bridge.MemberRole_MEMBER_ROLE_ADMIN}}}}
		ok := facts.statement(nil, nil, MemberActPurpose, bridge.SignedType_SIGNED_MEMBER_ACT, testMarshal(t, act))
		return testFactTexts(facts.made()), ok
	}
	who := []string{"address: not_read", "member: " + memberId.String()}
	for kind, want := range map[protocol.MemberActKind][]string{
		protocol.MemberActKind_MEMBER_ACT_KIND_REMOVE:  slices.Concat([]string{"act: member_removed"}, who),
		protocol.MemberActKind_MEMBER_ACT_KIND_SUSPEND: slices.Concat([]string{"act: member_suspended"}, who, []string{"role: role_admin", "details: access_ends"}),
		protocol.MemberActKind_MEMBER_ACT_KIND_RESTORE: slices.Concat([]string{"act: member_restored"}, who, []string{"role: role_admin"}),
	} {
		if said, ok := facts(&protocol.MemberAct{Kind: kind, MemberId: memberId.Bytes()}); !ok || !slices.Equal(said, want) {
			t.Errorf("%s says %q, not %q", kind, said, want)
		}
	}
	if said, ok := facts(&protocol.MemberAct{Kind: protocol.MemberActKind_MEMBER_ACT_KIND_REMOVE_CLIENTS, ClientCount: 3}); !ok || !slices.Equal(said, []string{"act: clients_removed", "clients: 3"}) {
		t.Errorf("clients say %q", said)
	}
	if said, ok := facts(&protocol.MemberAct{MemberId: memberId.Bytes()}); ok || !slices.Contains(said, "details: not_read") {
		t.Errorf("an act that nobody knows says %q", said)
	}

	revoke := &sidecarActStatement{signedType: bridge.SignedType_SIGNED_SUSPEND, purpose: bridge.SignedPurposeAuthority, body: testMarshal(t, &bridge.Suspend{Subject: memberId.Bytes()})}
	beside := &sidecarActStatement{signedType: bridge.SignedType_SIGNED_MEMBER_ACT, purpose: MemberActPurpose, forApi: true,
		body: testMarshal(t, &protocol.MemberAct{Kind: protocol.MemberActKind_MEMBER_ACT_KIND_REMOVE, MemberId: memberId.Bytes()})}
	device, _, _ := newActTestSidecar(t)
	if alone, both := testFactTexts(device.signedActFacts([]*sidecarActStatement{revoke})), testFactTexts(device.signedActFacts([]*sidecarActStatement{revoke, beside})); !slices.Equal(alone, both) {
		t.Errorf("one act says %q, and %q with the server's statement", alone, both)
	}
}

// A request that this device filed itself says what it is and what it holds where the person's key approves it.
func TestAnOwnRequestIsSaidBeforeTheKeyApprovesIt(t *testing.T) {
	world := newTestApproverWorld(t)
	world.sidecar.SetHarnessSavePresence(func(ctx context.Context, step *HarnessSaveStep) SidecarPresenceCheck { return nil })
	own := world.put(world.sidecar.Identity().SidecarId, testApproverDnsSet(t, "198.51.100.7"), "")
	decision := testShownApproval(own)
	decision.OwnRequest = true
	said := []string{}
	refused := func(message []byte) (*bridge.WebAuthnEvidence, error) {
		said = testFactTexts(world.sidecar.presenceSigns.factsOf(message))
		return nil, errors.New("the person said no")
	}
	if err := world.approver.ForHost(ApprovalHostAppLocal).Decide(t.Context(), own.ApprovalId(), decision, SidecarActConfirmed, refused); !errors.Is(err, ErrSidecarActPresence) {
		t.Errorf("on a refused check: %v", err)
	}
	if len(said) < 2 || said[0] != "1 act: "+harnessSaveWordKind+approvalKindName(SidecarActionDnsSet) || !strings.Contains(strings.Join(said, "\n"), "198.51.100.7") {
		t.Errorf("the sheet says %q", said)
	}
}

func testMarshal(t *testing.T, message proto.Message) []byte {
	t.Helper()
	encoded, err := proto.Marshal(message)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

// An act whose own signature isn't enough says how many it takes, and that an Owner's is still missing where one signature
// would do.
func TestSignedActFactsSayWhoHasToSign(t *testing.T) {
	ownerId, adminId, deviceId := NewId(), NewId(), NewId()
	members := map[Id]*bridge.MemberRow{ownerId: {Role: bridge.MemberRole_MEMBER_ROLE_OWNER}, adminId: {Role: bridge.MemberRole_MEMBER_ROLE_ADMIN}}
	view := &TeamAccessView{
		compiler: &aclCompiler{memberIds: map[string]Id{"kim@team.example": ownerId}},
		source:   &TeamAccessSource{State: &ConfigState{members: members, sidecars: map[Id]*bridge.SidecarRow{deviceId: {MemberId: adminId.Bytes()}}}, SidecarId: deviceId},
	}
	propose := func(statement proto.Message, signedType bridge.SignedType) []string {
		facts := &harnessSaveFacts{}
		if !facts.statement(view, nil, bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL,
			testMarshal(t, &protocol.AuthorityProposal{StatementType: uint32(signedType), Statement: testMarshal(t, statement)})) {
			t.Errorf("%s isn't said", signedType)
		}
		return testFactTexts(facts.made())
	}
	remove := &bridge.MemberRevoke{MemberId: ownerId.Bytes()}
	want := []string{"act: member_removed", "address: kim@team.example", "member: " + ownerId.String(), "was: role_owner", "signatures_needed: owner_needed"}
	if got := propose(remove, bridge.SignedType_SIGNED_MEMBER_REVOKE); !slices.Equal(got, want) {
		t.Errorf("with one signature it says %q, not %q", got, want)
	}
	members[NewId()] = &bridge.MemberRow{Role: bridge.MemberRole_MEMBER_ROLE_ADMIN}
	want[4] = "signatures_needed: 2 | owner_needed"
	if got := propose(remove, bridge.SignedType_SIGNED_MEMBER_REVOKE); !slices.Equal(got, want) {
		t.Errorf("with two signatures it says %q, not %q", got, want)
	}
	lost := &bridge.SidecarRevoke{SidecarId: deviceId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST}
	if got := propose(lost, bridge.SignedType_SIGNED_SIDECAR_REVOKE); !slices.Equal(got, []string{"act: device_revoked", "device: " + deviceId.String(), "signatures_needed: 2"}) {
		t.Errorf("a removal that takes no Owner says %q", got)
	}
}

// A statement that this device can't read against the signed state is no fact: the sheet then refuses a change of the Team.
func TestSignedActFactsWithoutTheNetworksPolicy(t *testing.T) {
	world, _, _ := newTestHarnessSaver(t, `{"version":1}`)
	if facts := world.core.signedActFacts([]*sidecarActStatement{{signedType: bridge.SignedType_SIGNED_MEMBER_ADMIT, purpose: bridge.SignedPurposeAuthority, body: []byte{0xff}}}); facts != nil {
		t.Errorf("a statement that doesn't read says %q", testFactTexts(facts))
	}
}

// A Go app's address says for whom, where and how long, each by itself, and more money says how much.
func TestGoAppFactsNameWhoWhereAndHowLong(t *testing.T) {
	deviceId := NewId()
	facts := testFactTexts(goAppPublishFacts("notes", map[Id]string{deviceId: "studio"}, []*GoAppPermission{
		{Area: goAppAreaTls, Thing: "tls/443/notes", Audience: TlsPublishAudiencePublic, DeviceId: &deviceId, ExpiresMillis: 1000},
		{Area: "mail", Thing: "dana@team.example"},
		{Area: goAppAreaTls, Thing: "tls/443/wiki", Audience: "later"},
	}))
	want := []string{
		"1 go_app: notes", "1 public_name: tls/443/notes", "1 audience: everyone", "1 device: studio | " + deviceId.String(), "1 until: 1000",
		"2 go_app: notes", "2 public_name: tls/443/wiki", "2 audience: later", "2 until: no_end",
	}
	if !slices.Equal(facts, want) {
		t.Errorf("the sheet says %q", facts)
	}
	if facts := testFactTexts(goAppBudgetFacts("notes", 5_000_000_000)); !slices.Equal(facts, []string{"go_app: notes", "budget: 5000000000", "budget_period: per_day"}) {
		t.Errorf("the sheet says %q", facts)
	}
}
