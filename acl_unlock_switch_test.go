//go:build !ios_extension && !sidecar_http && !js

// Owner decision 1151's switch for admins as a document has it (acl_unlock_switch.go): what each document says of it,
// that an edit changes the switch and no other byte, and that turned off it refuses an unlock whatever a list names.

package sidecar

import (
	"errors"
	"slices"
	"testing"
)

const testUnlockSwitchRule = `"requests": [{"src": ["autogroup:member"], "dst": ["autogroup:self"], "allow": ["dial"], "approver": ["autogroup:self"]`

func TestAclUnlockSwitchReadsTheDocument(t *testing.T) {
	for source, want := range map[string]struct {
		state    AclUnlockState
		noPolicy bool
		rules    int
	}{
		"":                                {state: AclUnlockOn, noPolicy: true},
		`{}`:                              {state: AclUnlockOn},
		`{"evidenceUnlock": true}`:        {state: AclUnlockOn},
		`{"evidenceUnlock": false}`:       {state: AclUnlockOff},
		`{"evidenceDefault": ["device"]}`: {state: AclUnlockOff},
		`{"evidenceDefault": ["device"], "evidenceUnlock": true}`:                                                          {state: AclUnlockOff},
		`{"evidenceDefault": ["device", "unlock"]}`:                                                                        {state: AclUnlockOn},
		`{"evidenceDefault": ["unlock"], "evidenceUnlock": false, ` + testUnlockSwitchRule + `, "evidence": ["unlock"]}]}`: {state: AclUnlockOff},
		`{` + testUnlockSwitchRule + `}]}`:                                                                                 {state: AclUnlockOn},
		`{` + testUnlockSwitchRule + `, "evidence": ["device", "presence"]}]}`:                                             {state: AclUnlockOn, rules: 1},
		`{"evidenceDefault": ["device"], ` + testUnlockSwitchRule + `, "evidence": ["unlock"]}]}`:                          {state: AclUnlockSome, rules: 1},
	} {
		local, _ := testAutoMustLocal(t, source, 0)
		view := local.UnlockSwitch()
		if view.State != want.state || view.NoPolicy != want.noPolicy || len(view.Rules) != want.rules {
			t.Errorf("%s: %+v, want %+v", source, view, want)
		}
		if want.rules == 1 && view.Rules[0] != testAutoRequestId(t, source, local, 0) {
			t.Errorf("%s: names rule %s", source, view.Rules[0])
		}
		// the pages about the Team's rules read the same of the document itself
		var policy *AclPolicy
		if !view.NoPolicy {
			var err error
			if policy, err = ParseAclPolicy([]byte(source)); err != nil {
				t.Fatal(err)
			}
		}
		if state, rules := policy.unlockStands(); state != want.state || rules != want.rules {
			t.Errorf("%s: the document says %s with %d rules, want %+v", source, state, rules, want)
		}
		// what the state says is what a decision meets
		if admits := local.EvidenceAdmitsUnlock(nil); admits != (want.state == AclUnlockOn) {
			t.Errorf("%s: state %s, and an unlock counts %t", source, view.State, admits)
		}
		if want.state == AclUnlockOff && slices.ContainsFunc(local.Requests, func(request AclLocalRequest) bool { return request.AdmitsUnlock }) {
			t.Errorf("%s: off, and a rule still takes an unlock", source)
		}
	}
	if (*AclLocalPolicy)(nil).UnlockSwitch() != nil {
		t.Error("a policy this device has not compiled has a switch")
	}
	for _, refused := range []string{`{"evidenceUnlock": "off"}`, `{"evidenceUnlock": null}`, `{"evidenceUnlock": 0}`, `{"evidenceUnlock": true, "evidenceUnlock": false}`} {
		if _, err := ParseAclPolicy([]byte(refused)); !errors.Is(err, ErrAclPolicyInvalid) {
			t.Errorf("%s: %v", refused, err)
		}
	}
}

// Turning it off writes the key alone, and no list: a document that names no kinds of proof still names none, so its
// automatic approvals stay what they were.
func TestSetAclUnlockChangesTheSwitchAlone(t *testing.T) {
	for _, edit := range []struct {
		source, off, on string
	}{
		{source: `{}`, off: `{"evidenceUnlock": false}`, on: `{}`},
		{source: "{\n  // who reaches what\n  \"grants\": [], // none yet\n}\n",
			off: "{\n  // who reaches what\n  \"grants\": [], \"evidenceUnlock\": false, // none yet\n}\n",
			on:  "{\n  // who reaches what\n  \"grants\": [], // none yet\n}\n"},
		{source: `{"evidenceUnlock": /* since May */ false, "grants": []}`,
			off: `{"evidenceUnlock": /* since May */ false, "grants": []}`, on: `{"evidenceUnlock": /* since May */ true, "grants": []}`},
		{source: `{"evidenceUnlock": true}`, off: `{"evidenceUnlock": false}`, on: `{"evidenceUnlock": true}`},
		{source: `{"evidenceDefault": ["device", "presence"]}`, off: `{"evidenceDefault": ["device", "presence"], "evidenceUnlock": false}`,
			on: `{"evidenceDefault": ["device", "presence", "unlock"]}`},
		{source: `{"evidenceDefault": ["device"], "evidenceUnlock": false}`, off: `{"evidenceDefault": ["device"], "evidenceUnlock": false}`,
			on: `{"evidenceDefault": ["device", "unlock"], "evidenceUnlock": true}`},
	} {
		for on, want := range map[bool]string{true: edit.on, false: edit.off} {
			got, err := SetAclUnlock([]byte(edit.source), on)
			if err != nil || string(got) != want {
				t.Errorf("%s, on %t:\n%s, %v\nwant\n%s", edit.source, on, got, err, want)
				continue
			}
			before, _ := testAutoMustLocal(t, edit.source, 0)
			after, _ := testAutoMustLocal(t, string(got), 0)
			if after.EvidenceAdmitsUnlock(nil) != on || after.approvalPolicyKnown != before.approvalPolicyKnown {
				t.Errorf("%s: an unlock counts %t, automatic approvals known %t, before %t", got, after.EvidenceAdmitsUnlock(nil), after.approvalPolicyKnown, before.approvalPolicyKnown)
			}
			if again, err := SetAclUnlock(got, on); err != nil || string(again) != want {
				t.Errorf("a second time: %s, %v", again, err)
			}
		}
	}
	// a rule's own list is the admin's to edit, never the switch's
	source := `{` + testUnlockSwitchRule + `, "evidence": ["device", "presence"]}]}`
	if got, err := SetAclUnlock([]byte(source), true); err != nil || string(got) != source {
		t.Errorf("turned on over a rule's own list: %s, %v", got, err)
	}
	for _, refused := range []string{``, `{`, `[]`, `{"evidenceUnlock": 1}`} {
		if got, err := SetAclUnlock([]byte(refused), false); !errors.Is(err, ErrAclUnlockEditInvalid) || got != nil {
			t.Errorf("%q: %s, %v", refused, got, err)
		}
	}
}
