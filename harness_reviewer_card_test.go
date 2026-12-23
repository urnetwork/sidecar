//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func testFailedReview() *HarnessReview {
	return &HarnessReview{Model: "synthetic-reviewer", Cost: 1200, Verdict: HarnessReviewVerdict{
		Severity: "major", Criteria: []string{"sources"},
		Reasons: []HarnessReviewReason{{Criterion: "sources", Finding: "One figure\u202e has no source", Evidence: "line 4\nline 5"}},
	}}
}

// The signed preview of a mail, as the daemon encodes it. These bytes are in
// requests already filed, so the fixture is written out, not marshaled.
const testReviewMailPreview = `{"kind":"mail_send","fields":[{"Name":"alias","Value":"agent@example.test"},` +
	`{"Name":"recipients","Value":"a@example.test, b@example.test"}],` +
	`"sections":[{"Name":"send.text","Title":"The message","Lines":["one\\u{202E}","two"]}],"subject":"Release notes","text":"Hello\nWorld"}`

func TestDeliveryReviewPreviewKeepsItsEncoding(t *testing.T) {
	encoded, err := json.Marshal(&deliveryReviewPreview{
		Kind:     "mail_send",
		Fields:   []*ApprovalRenderField{{Name: "alias", Value: "agent@example.test"}, {Name: "recipients", Value: "a@example.test, b@example.test"}},
		Sections: []*ApprovalComputeSection{{Name: "send.text", Title: "The message", Lines: []string{`one\u{202E}`, "two"}}},
		Subject:  "Release notes", Text: "Hello\nWorld",
	})
	if err != nil || string(encoded) != testReviewMailPreview {
		t.Fatalf("the signed encoding changed: %s %v", encoded, err)
	}
}

func TestDeliveryReviewCardShowsTheVerdictAndTheActionWhole(t *testing.T) {
	card := newDeliveryReviewCard(testFailedReview(), []string{testReviewMailPreview})
	if card == nil || card.Model != "synthetic-reviewer" || card.Severity != "major" || len(card.Reasons) != 1 || len(card.Actions) != 1 {
		t.Fatalf("card: %+v", card)
	}
	if reason := card.Reasons[0]; reason.Finding != `One figure\u{202E} has no source` || reason.Evidence != `line 4\u{000A}line 5` {
		t.Fatalf("reviewer text was not escaped: %+v", reason)
	}
	action := card.Actions[0]
	if action.Kind != "mail_send" || len(action.Fields) != 2 || action.Fields[1].Value != "a@example.test, b@example.test" ||
		action.Subject != "Release notes" || !slices.Equal(action.Text, []string{"Hello", "World"}) ||
		len(action.Sections) != 1 || !slices.Equal(action.Sections[0].Lines, []string{`one\u{202E}`, "two"}) {
		t.Fatalf("action: %+v", action)
	}
}

// What cannot be shown whole as fields has no card, and its words keep every byte.
func TestDeliveryReviewCardRefusesWhatItCannotShowWhole(t *testing.T) {
	for name, preview := range map[string]string{
		"a member this build does not know": `{"kind":"mail_send","fields":[{"Name":"alias","Value":"a"}],"attachment":"x"}`,
		"no fields":                         `{"kind":"mail_send","fields":[]}`,
		"no kind":                           `{"fields":[{"Name":"alias","Value":"a"}]}`,
		"words":                             "send the mail",
		"two values":                        testReviewMailPreview + testReviewMailPreview,
	} {
		if card := newDeliveryReviewCard(testFailedReview(), []string{testReviewMailPreview, preview}); card != nil {
			t.Fatalf("%s: %+v", name, card)
		}
		title, card, err := harnessReviewQuestion(testFailedReview(), []string{preview})
		if err != nil || card != nil || !strings.Contains(title, preview) || !strings.Contains(title, `"criterion":"sources"`) {
			t.Fatalf("%s: title %q %v", name, title, err)
		}
	}
	passed := testFailedReview()
	passed.Verdict.Pass = true
	if newDeliveryReviewCard(passed, []string{testReviewMailPreview}) != nil || newDeliveryReviewCard(testFailedReview(), nil) != nil || newDeliveryReviewCard(nil, nil) != nil {
		t.Fatal("a card with nothing to decide")
	}
}

// A view with no fields reads the same in words, with no JSON in it.
func TestHarnessReviewQuestionCarriesTheCardAndItsWords(t *testing.T) {
	title, card, err := harnessReviewQuestion(testFailedReview(), []string{testReviewMailPreview})
	if err != nil || card == nil {
		t.Fatalf("%+v %v", card, err)
	}
	if strings.ContainsAny(title, "{}") && strings.Contains(title, `"`) || !strings.HasPrefix(title, "Didn't pass review (major)\n") {
		t.Fatalf("title: %q", title)
	}
	for _, words := range []string{"sources", "has no source", "mail_send", "recipients: a@example.test, b@example.test", "Release notes", "Hello\nWorld"} {
		if !strings.Contains(title, words) {
			t.Fatalf("%q is not in %q", words, title)
		}
	}

	request := &HarnessUiRequest{Id: harnessReviewPromptPrefix + "1", Method: HarnessUiSelect, Title: title, Options: []string{"Stop"}, Review: card}
	encoded, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	read := &HarnessUiRequest{}
	if err := json.Unmarshal(encoded, read); err != nil || read.Review == nil || read.Review.Reasons[0] != card.Reasons[0] {
		t.Fatalf("read back %+v %v", read, err)
	}
	if again, err := json.Marshal(read); err != nil || string(again) != string(encoded) {
		t.Fatalf("%s\n%s %v", encoded, again, err)
	}
	// a daemon from before the card, and a card of a shape this build does not read
	for _, older := range []string{`{"id":"delivery_review/1","method":"select","title":"t"}`, `{"id":"delivery_review/1","method":"select","title":"t","review":{"reasons":7}}`} {
		read := &HarnessUiRequest{}
		if err := json.Unmarshal([]byte(older), read); err != nil || read.Review != nil || read.Title != "t" {
			t.Fatalf("%s: %+v %v", older, read, err)
		}
	}
	if withheld := NewHarnessUiRequestEvent(request).WithholdWork(); withheld.Field("review") != nil {
		t.Fatal("a view without the work report was shown the card")
	}
}
