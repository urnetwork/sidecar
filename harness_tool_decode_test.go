//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"errors"
	"strings"
	"testing"
)

// A decoder's refusal names the member and what it takes, and never repeats the call.
func TestToolArgumentsIssueNamesTheMember(t *testing.T) {
	type sample struct {
		Path   string            `json:"path"`
		Lines  *int              `json:"lines"`
		Follow bool              `json:"follow"`
		Labels map[string]string `json:"labels"`
	}
	for args, want := range map[string]string{
		`{"path":5}`:                    `the arguments do not read: Member "path" must be text.`,
		`{"lines":"private-word"}`:      `the arguments do not read: Member "lines" must be a whole number.`,
		`{"follow":"private-word"}`:     `the arguments do not read: Member "follow" must be true or false.`,
		`{"labels":{"private-word":1}}`: `the arguments do not read: `,
		`{"private-word":1}`:            `the arguments do not read: The tool takes only "follow", "labels", "lines", "path".`,
		`{"path":`:                      `the arguments do not read: ` + harnessToolNotOneObject,
		`{"path":"a"} {}`:               `the arguments do not read: ` + harnessToolNotOneObject,
	} {
		err := harnessDesignArgs([]byte(args), &sample{})
		if err == nil || !strings.HasPrefix(err.Error(), want) || strings.Contains(err.Error(), "private-word") {
			t.Errorf("%s: %v, want %s", args, err, want)
		}
	}
	if err := harnessToolArgs([]byte(`{"lines":"private-word"}`), &sample{}); err == nil || err.Error() != `the arguments do not read: Member "lines" must be a whole number.` {
		t.Error(err)
	}
}

// A question past a card's room is refused and never cut, by its place, its member and how much too long it is; and so is a
// call that asks and withdraws at once.
func TestHarnessAskPersonSaysWhatIsWrong(t *testing.T) {
	for change, want := range map[[2]string]string{
		{"How should the report be delivered?", strings.Repeat("why ", 80)}:                                    `question 1: "question" has 320 characters, and at most 300 fit`,
		{"A short message", strings.Repeat("x", 231)}:                                                          `question 1 option 1: "description" has 231 characters, and at most 200 fit`,
		{`"label":"File"`, `"label":" "`}:                                                                      `question 1 option 2: "label" needs text`,
		{`"description":"A Markdown file"`, `"description":"A","preview":"` + strings.Repeat("é", 1025) + `"`}: `question 1 option 2: "preview" has 2050 bytes, and at most 2048 fit`,
		{"How should", `How\nshould`}:                                                                          `question 1: "question" holds a line break`,
		{`"recommended":0`, `"recommended":"first"`}:                                                           `Member "recommended" must be a whole number.`,
	} {
		_, err := decodeHarnessQuestions([]byte(strings.Replace(testHarnessAskArguments, change[0], change[1], 1)))
		if !errors.Is(err, ErrHarnessQuestionInvalid) || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", want, err)
		}
	}
	schema := testHarnessToolSchema(t, []byte(harnessAskPersonSchema))
	two := strings.Replace(testHarnessAskArguments, `"questions":[`, `"questions":[`+strings.TrimSuffix(strings.TrimPrefix(testHarnessAskArguments, `{"questions":[`), `]}`)+",", 1)
	at := strings.LastIndex(two, "How should the report be delivered?")
	two = two[:at] + strings.Repeat("x", 342) + two[at+len("How should the report be delivered?"):]
	if issue := schema.checkArguments([]byte(two), 0); issue != `Arguments member "questions" item 2 member "question" must have at most 300 characters. It has 342.` {
		t.Error(issue)
	}
}
