package sidecartest

import (
	"slices"
	"strings"
	"testing"
)

// SKL-20. The check finds each thing that is written another way, and nothing in an answer that holds to the standard.
func TestToolFormsFindEachOtherForm(t *testing.T) {
	const id = "01a2c0c8-cf40-cc73-c035-5bf388cf31d4"
	bare := strings.ReplaceAll(id, "-", "")
	forms := NewToolForms(map[string]string{"plan_list events.start": "an event keeps its own zone", "plan_list never": "no answer has it"})
	for _, answer := range []string{
		`{"repo":"family","path":"/evs/family/visits.md","version":3,"size":14,"time":"2026-12-29T09:12:00-06:00","since":"2026-12-29T15:12:00Z","source":"evs:` + id + `"}`,
		`{"repo":"id:` + id + `","path":"/evs/id:` + id + `/a.md"}`,
		`{"id":"` + id + `","url":"ur://plum-home/id:` + id + `","sha256":"` + bare + bare + `","path":"notes/a.md"}`,
		`{"url":"https://plum.example/a?t=2026"}`, `Successfully wrote to notes/a.md`, `/evs/family/visits.md:3:Aunt Pell`,
		`{"stdout":"{\"repo\":\"family\",\"path\":\"/evs/family/a.md\"}"}`, `{"count":1700,"wait_ms":30}`,
	} {
		if issues := forms.Issues("plum_read", []byte(answer)); answer != `{"count":1700,"wait_ms":30}` && len(issues) != 0 {
			t.Errorf("%s: %q", answer, issues)
		}
	}
	for answer, want := range map[string]string{
		`{"repo_id":"` + id + `"}`:                          "a repository is in repo",
		`{"repo":"` + id + `"}`:                             "a repository is its name or id:<id>",
		`{"rows":[{"repo":"evs:` + id + `"}]}`:              "plum_read answers rows.repo: a repository is its name",
		`{"repo":"family","path":"visits.md"}`:              "a path of the network without /evs",
		`{"path":"ur://plum-home/id:` + id + `/visits.md"}`: "a file is /evs/<repository>/<path>",
		`ur://plum-home/id:` + id + `/visits.md:3:x`:        "a file is /evs/<repository>/<path>",
		`{"remote":"ur://plum-home/id:` + id + `"}`:         "an address is in url alone",
		`{"url":"ur://plum-home/family"}`:                   "an address is ur://<network>/id:<id>",
		`{"path":"./notes.md"}`:                             "no ./ before it",
		`{"id":"` + bare + `"}`:                             "an id is lower-case with its dashes",
		`{"thread":"` + strings.ToUpper(id) + `"}`:          "an id is lower-case with its dashes",
		bare + `: filed: Find the receipt`:                  "plum_read answers text: an id is",
		`{"targets":["agent:` + bare + `"]}`:                "an id is lower-case with its dashes",
		`{"time":1798556400}`:                               "a time as the number",
		`{"sent":1798556400123}`:                            "a time as the number",
		`{"time_millis":0}`:                                 "a time is in a member named time",
		`{"time":"2026-12-29T15:12:00.250Z"}`:               "a time is RFC 3339",
		`{"time":"2026-12-29T16:12:00.250+01:00"}`:          "a time is RFC 3339",
		`{"time":"2026-12-29T16:12:00+24:00"}`:              "a time is RFC 3339",
		`{"time":"2026-12-29T16:12:00-01:60"}`:              "a time is RFC 3339",
		`{"time":"2026-12-29T16:12:00"}`:                    "a time is RFC 3339",
		`{"time":"2026-12-29 16:12:00-06:00"}`:              "a time is RFC 3339",
		`notes.md  2026-12-29 15:12 UTC`:                    "a time is RFC 3339",
		`{"byte_count":3}`:                                  "a size is in size",
		`{"size":"1.2KB"}`:                                  "a size is a number of bytes",
		`{"room":"1.2 KiB"}`:                                "a size is a number of bytes in size",
	} {
		if issues := forms.Issues("plum_read", []byte(answer)); !slices.ContainsFunc(issues, func(issue string) bool { return strings.Contains(issue, want) }) {
			t.Errorf("%s: %q, not %q", answer, issues, want)
		}
	}
	event := []byte(`{"events":[{"start":"2026-12-29T16:12"}]}`)
	if issues := forms.Issues("plan_list", event); len(issues) != 0 {
		t.Errorf("an exception is reported: %q", issues)
	}
	if unused := forms.Unused(); !slices.Equal(unused, []string{"plan_list never"}) {
		t.Errorf("the exceptions that nothing needs are %q", unused)
	}
}

func TestToolThingsAreFoundByKind(t *testing.T) {
	const id = "01a2c0c8-cf40-cc73-c035-5bf388cf31d4"
	things := ToolThings([]byte(`{"repo":"family","id":"` + id + `","run_id":"` + id + `","rows":[{"path":"/evs/family/a.md","time":"2026-12-29T09:12:00-06:00"}],
		"text":"/evs/family/b.md:3:Aunt Pell\n/evs/family/c.md:4:x","url":"ur://plum-home/id:` + id + `","name":"a"}`))
	want := []ToolThing{{"id", id}, {"repo", "family"}, {"path", "/evs/family/a.md"}, {"time", "2026-12-29T09:12:00-06:00"}, {"run", id},
		{"path", "/evs/family/b.md"}, {"path", "/evs/family/c.md"}, {"url", "ur://plum-home/id:" + id}}
	if !slices.Equal(things, want) {
		t.Errorf("found %q, not %q", things, want)
	}
}
