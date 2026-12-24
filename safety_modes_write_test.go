//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"encoding/json"
	"errors"
	"testing"
)

// No write of the member's config in a browser turns automatic approvals on, whatever key it is for: not the mode, not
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
	for _, test := range []struct {
		name    string
		stored  string
		edits   []*MemberHarnessConfigEdit
		refused bool
	}{
		{"the key", asks, []*MemberHarnessConfigEdit{edit(`{"mode":"auto"}`, "approvals")}, true},
		{"the mode in the key", asks, []*MemberHarnessConfigEdit{edit(`"auto"`, "approvals", "mode")}, true},
		{"the key removed", asks, []*MemberHarnessConfigEdit{edit("", "approvals")}, true},
		{"beside another key", asks, []*MemberHarnessConfigEdit{edit("false", "models", "tee_only"), edit("", "approvals")}, true},
		{"the disclosure", asks, []*MemberHarnessConfigEdit{edit("2", "compute", "disclosures", "approvals:auto")}, true},
		{"the disclosure under the default", decides, []*MemberHarnessConfigEdit{edit("2", "compute", "disclosures", "approvals:auto")}, true},
		{"every disclosure at once", decides, []*MemberHarnessConfigEdit{edit(`{"approvals:auto":2}`, "compute", "disclosures")}, true},
		{"what kept an acknowledgment from reading", unread, []*MemberHarnessConfigEdit{edit("1", "compute", "disclosures", "search:web")}, true},
		{"a file of its own", "", []*MemberHarnessConfigEdit{edit("2", "compute", "disclosures", "approvals:auto")}, true},
		{"asking", decides, []*MemberHarnessConfigEdit{edit(`{"mode":"ask"}`, "approvals")}, false},
		{"another key", asks, []*MemberHarnessConfigEdit{edit("false", "models", "tee_only")}, false},
		{"another key under the default", decides, []*MemberHarnessConfigEdit{edit("true", "models", "tee_only")}, false},
		{"another disclosure", decides, []*MemberHarnessConfigEdit{edit("2", "compute", "disclosures", "search:web")}, false},
		{"an acknowledgment taken back", unread, []*MemberHarnessConfigEdit{edit("", "compute", "disclosures")}, false},
	} {
		for _, browser := range []bool{true, false} {
			world := newTestMemberConfigWorld(t)
			if world.store.turnsApprovalsOn != safetyApprovalTurnsAutoOn {
				t.Fatal("a store does not follow its build")
			}
			world.store.turnsApprovalsOn = !browser
			if test.stored != "" {
				world.vault.put(world.laptop, []byte(test.stored))
			}
			_, err := world.store.Update(t.Context(), testMemberConfigConfirmed, func(*MemberHarnessConfigRead) ([]*MemberHarnessConfigEdit, error) {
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
