//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"encoding/json"
	"errors"
	"testing"
)

// No write of the member's config in a browser turns automatic approvals on without the person's proof, which only the
// reviewed setting asks for (safety_modes_proof.go), whatever key it is for: not the mode, not
// a config left without the key, which has the default, auto, and not the acknowledgment of their disclosure, without
// which auto decides nothing. An app writes each of them, and a browser writes the rest.
func TestMemberConfigWriteInABrowserTurnsNoApprovalsOn(t *testing.T) {
	edit := func(value string, path ...string) *MemberHarnessConfigEdit {
		if value == "" {
			return &MemberHarnessConfigEdit{Path: path}
		}
		return &MemberHarnessConfigEdit{Path: path, Value: json.RawMessage(value)}
	}
	const asks = `{"version":1,"approvals":{"mode":"ask"},"models":{"tee_only":true},"compute":{"disclosures":{"search:web":1}}}`
	const decides = `{"version":1,"compute":{"disclosures":{"search:web":1}}}`
	const unread = `{"version":1,"compute":{"disclosures":{"approvals:auto":2,"search:web":"one"}}}`
	person := newTestMemberConfigPerson(t)
	for _, test := range []struct {
		name    string
		stored  string
		edits   []*MemberHarnessConfigEdit
		refused bool
	}{
		{name: "the key", stored: asks, edits: []*MemberHarnessConfigEdit{edit(`{"mode":"auto"}`, "approvals")}, refused: true},
		{name: "the mode in the key", stored: asks, edits: []*MemberHarnessConfigEdit{edit(`"auto"`, "approvals", "mode")}, refused: true},
		{name: "the key removed", stored: asks, edits: []*MemberHarnessConfigEdit{edit("", "approvals")}, refused: true},
		{name: "beside another key", stored: asks, edits: []*MemberHarnessConfigEdit{edit("false", "models", "tee_only"), edit("", "approvals")}, refused: true},
		{name: "the disclosure", stored: asks, edits: []*MemberHarnessConfigEdit{edit("2", "compute", "disclosures", "approvals:auto")}, refused: true},
		{name: "the disclosure under the default", stored: decides, edits: []*MemberHarnessConfigEdit{edit("2", "compute", "disclosures", "approvals:auto")}, refused: true},
		{name: "every disclosure at once", stored: decides, edits: []*MemberHarnessConfigEdit{edit(`{"approvals:auto":2}`, "compute", "disclosures")}, refused: true},
		{name: "what kept an acknowledgment from reading", stored: unread, edits: []*MemberHarnessConfigEdit{edit("1", "compute", "disclosures", "search:web")}, refused: true},
		{name: "a file of its own", stored: "", edits: []*MemberHarnessConfigEdit{edit("2", "compute", "disclosures", "approvals:auto")}, refused: true},
		{name: "asking", stored: decides, edits: []*MemberHarnessConfigEdit{edit(`{"mode":"ask"}`, "approvals")}, refused: false},
		{name: "another key", stored: asks, edits: []*MemberHarnessConfigEdit{edit("false", "models", "tee_only")}, refused: false},
		{name: "another key under the default", stored: decides, edits: []*MemberHarnessConfigEdit{edit("true", "models", "tee_only")}, refused: false},
		{name: "another disclosure", stored: decides, edits: []*MemberHarnessConfigEdit{edit("2", "compute", "disclosures", "search:web")}, refused: false},
		{name: "an acknowledgment taken back", stored: unread, edits: []*MemberHarnessConfigEdit{edit("", "compute", "disclosures")}, refused: false},
	} {
		for _, browser := range []bool{true, false} {
			world := newTestMemberConfigWorldOf(t, person)
			if world.store.turnsApprovalsOn != safetyApprovalTurnsAutoOn {
				t.Fatal("a store does not follow its build")
			}
			world.store.turnsApprovalsOn = !browser
			if test.stored != "" {
				world.vault.put(world.laptop, []byte(test.stored))
			}
			_, err := world.store.Update(t.Context(), testMemberConfigDeclared, func(*MemberHarnessConfigRead) ([]*MemberHarnessConfigEdit, error) {
				return test.edits, nil
			})
			refused := browser && test.refused
			if errors.Is(err, ErrHarnessConfigRefused) != refused || (err != nil) != refused {
				t.Errorf("%s, in a browser %t: %v", test.name, browser, err)
			}
			if written := world.vault.writeCount == 1; written == refused {
				t.Errorf("%s, in a browser %t: %d writes", test.name, browser, world.vault.writeCount)
			}
		}
	}
	if AcknowledgesDisclosureHere(safetyApprovalDisclosureId) != safetyApprovalTurnsAutoOn || !AcknowledgesDisclosureHere("search:web") {
		t.Error("the disclosures this build acknowledges")
	}
}
