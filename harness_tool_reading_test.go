//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// One call as it is written, and what it is read as: the arguments, a part of the note, or a part of the refusal.
type testToolReading struct {
	args    string
	want    string
	note    string
	refused string
}

// Holds each reading of a tool of this build, and that a call that is taken as it was written keeps its very bytes.
func testToolReadings(t *testing.T, reader *ToolArguments, readings []testToolReading) {
	t.Helper()
	if reader == nil {
		t.Fatal("no reader")
	}
	for _, one := range readings {
		reading := reader.Read([]byte(one.args))
		if one.refused != "" {
			if !strings.Contains(reading.Refusal(), one.refused) || string(reading.Arguments()) != one.args || reading.Note() != "" {
				t.Errorf("%s %s: refused %q, want %q", reader.name, one.args, reading.Refusal(), one.refused)
			}
			continue
		}
		if reading.Refusal() != "" {
			t.Errorf("%s %s: refused: %s", reader.name, one.args, reading.Refusal())
			continue
		}
		want := one.want
		if want == "" {
			want = one.args
			if string(reading.Arguments()) != want {
				t.Errorf("%s %s: became %s", reader.name, one.args, reading.Arguments())
			}
		}
		if got := testToolJson(t, reading.Arguments()); got != testToolJson(t, []byte(want)) {
			t.Errorf("%s %s: read as %s, want %s", reader.name, one.args, got, want)
		}
		if (one.note == "") != (reading.Note() == "") || !strings.Contains(reading.Note(), one.note) {
			t.Errorf("%s %s: note %q, want %q", reader.name, one.args, reading.Note(), one.note)
		}
	}
}

// JSON in one form.
func testToolJson(t *testing.T, raw []byte) string {
	t.Helper()
	value, ok := readHarnessToolSchemaJSON(raw)
	if !ok {
		t.Fatalf("no JSON: %s", raw)
	}
	encoded, err := harnessToolReadingJson(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

const testToolReadingSchema = `{"type":"object","properties":{
	"count":{"type":"integer","minimum":0},"ratio":{"type":"number"},"all":{"type":"boolean"},"name":{"type":"string"},
	"sort":{"type":"string","enum":["rank","by-time"]},"twins":{"type":"string","enum":["Go","GO","rust"]},
	"max_results":{"type":"integer"},"names":{"type":"array","items":{"type":"string"}},
	"counts":{"type":"array","items":{"type":"integer"}},"either":{"type":["string","array"],"items":{"type":"string"}},
	"empty":{"type":["integer","null"]},"body":{},"title":{"type":"string","minLength":1},
	"filter":{"type":"object","properties":{"kind":{"type":"array","items":{"type":"string","enum":["file","mail"]}},"since":{"type":"string"}},
		"additionalProperties":false},
	"labels":{"type":"object","additionalProperties":{"type":"integer"}}},"required":["name"],"additionalProperties":false}`

// Each form that has one meaning is taken, and the note says how, in the declaration's names and never with a value.
func TestToolReadingTakesEachForm(t *testing.T) {
	testToolReadings(t, NewToolArguments("sample", []byte(testToolReadingSchema), false), []testToolReading{
		{args: `{"name":"a","count":20,"all":true}`},
		{args: ` { "name" : "a" , "count":2e1 } `},
		// a number, a yes, and a number where text belongs
		{args: `{"name":"a","count":"20"}`, want: `{"name":"a","count":20}`, note: `"count" as a number`},
		{args: `{"name":"a","count":" 9007199254740993 "}`, want: `{"name":"a","count":9007199254740993}`, note: `"count" as a number`},
		{args: `{"name":"a","ratio":"0.5","all":"yes"}`, want: `{"name":"a","ratio":0.5,"all":true}`, note: `"all" as true; "ratio" as a number`},
		{args: `{"name":"a","all":"No"}`, want: `{"name":"a","all":false}`, note: `"all" as false`},
		{args: `{"name":100171}`, want: `{"name":"100171"}`, note: `"name" as text`},
		// one thing and a list
		{args: `{"name":"a","names":"b"}`, want: `{"name":"a","names":["b"]}`, note: `"names" as a list of one`},
		{args: `{"name":"a","counts":"7"}`, want: `{"name":"a","counts":[7]}`, note: `"counts" as a list of one`},
		{args: `{"name":["a"]}`, want: `{"name":"a"}`, note: `"name" as the one thing in its list`},
		{args: `{"name":"a","count":["3"]}`, want: `{"name":"a","count":3}`, note: `"count" as the one thing in its list`},
		// JSON as text
		{args: `{"name":"a","names":"[\"b\",\"c\"]"}`, want: `{"name":"a","names":["b","c"]}`, note: `"names" from the JSON in its text`},
		{args: `{"name":"a","filter":"{\"kind\":\"FILE\"}"}`, want: `{"name":"a","filter":{"kind":["file"]}}`, note: `"filter" from the JSON in its text`},
		{args: `"{\"name\":\"a\"}"`, want: `{"name":"a"}`, note: "from the JSON in its text"},
		// null is what is left out, unless the declaration has it
		{args: `{"name":"a","count":null,"names":null,"filter":null}`, want: `{"name":"a"}`},
		{args: `{"name":"a","empty":null,"body":null}`},
		// other letters, of a choice and of a member's name
		{args: `{"name":"a","sort":"Rank"}`, want: `{"name":"a","sort":"rank"}`, note: `"sort" in the letters of its choice`},
		{args: `{"name":"a","sort":"BY_TIME"}`, want: `{"name":"a","sort":"by-time"}`, note: `"sort"`},
		{args: `{"Name":"a","maxResults":"5"}`, want: `{"name":"a","max_results":5}`, note: `"max_results" by its name in other letters`},
		// what the values of a map are is the declaration's, and their names are the call's own
		{args: `{"name":"a","labels":{"secret-word":"4"}}`, want: `{"name":"a","labels":{"secret-word":4}}`, note: `"labels" as a number`},
	})
}

// What has two meanings, or none, is refused by the member and what it takes, and nothing of the call is repeated.
func TestToolReadingRefusesTheRest(t *testing.T) {
	testToolReadings(t, NewToolArguments("sample", []byte(testToolReadingSchema), false), []testToolReading{
		{args: `{"name":"a","count":"twenty"}`, refused: `Arguments member "count" must have type integer.`},
		{args: `{"name":"a","count":"2.5"}`, refused: `Arguments member "count" must have type integer.`},
		{args: `{"name":"a","count":"-1"}`, refused: `Arguments member "count" must be at least 0.`},
		{args: `{"name":"a","all":"maybe"}`, refused: `Arguments member "all" must have type boolean.`},
		{args: `{"name":["a","b"]}`, refused: `Arguments member "name" must have type string.`},
		{args: `{"name":"a","sort":"newest"}`, refused: `Arguments member "sort" must be one of "rank", "by-time".`},
		{args: `{"name":"a","twins":"go"}`, refused: `Arguments member "twins" must be one of`},
		{args: `{"name":"a","filter":{"kind":["file","file","post"]}}`, refused: `Arguments member "filter" member "kind" item 3 must be one of "file", "mail".`},
		{args: `{"name":"a","max_results":1,"maxResults":2}`, refused: `Did you mean "max_results"?`},
		{args: `{"name":"a","limit":5}`, refused: `Arguments accepts only "all", "body"`},
		{args: `{"name":"a","reason":"to see"}`, refused: `Arguments accepts only`},
		// a tool that writes leaves out no empty text by itself
		{args: `{"name":"a","count":""}`, refused: `Arguments member "count" must have type integer.`},
		{args: `{"name":null}`, refused: `Arguments member "name" must have type string.`},
		{args: `{}`, refused: `Arguments needs the required member "name".`},
		{args: `null`, refused: `Arguments needs the required member "name".`},
		{args: `["name"]`, refused: harnessToolNotOneObject},
		{args: `"name"`, refused: harnessToolNotOneObject},
		{args: `{"name":"a"} {"name":"b"}`, refused: harnessToolNotOneObject},
		// a member that stands twice, where one reader would take the first and another the last
		{args: `{"name":"a","count":1,"count":2}`, refused: harnessToolNamedTwice},
		{args: `{"name":"a","filter":{"since":"1","since":"1"}}`, refused: harnessToolNamedTwice},
		{args: `{"name":"a","filter":"{\"since\":\"1\",\"since\":\"2\"}"}`, refused: `Arguments member "filter" must have type object.`},
	})
	for _, secret := range []string{"private-word"} {
		reader := NewToolArguments("sample", []byte(testToolReadingSchema), true)
		for _, args := range []string{`{"name":"a","count":"%s"}`, `{"name":"a","%s":1}`, `{"name":"a","sort":"%s"}`, `{"name":"a","labels":{"%s":"x"}}`,
			`{"name":"a","labels":{"%s":"3"}}`, `{"name":"a","%s":""}`, `{"%s":"a"}`} {
			reading := reader.Read(fmt.Appendf(nil, args, secret))
			if strings.Contains(reading.Refusal()+reading.Note(), secret) {
				t.Errorf("%s: %q %q", args, reading.Refusal(), reading.Note())
			}
		}
	}
}

// A tool that only reads goes on without what says nothing and without a word on why the call is made, which its answer
// says. Anything else that it doesn't know could be a target, a scope or a limit.
func TestToolReadingOfAToolThatOnlyReads(t *testing.T) {
	testToolReadings(t, NewToolArguments("sample", []byte(testToolReadingSchema), true), []testToolReading{
		{args: `{"name":"a","count":"","sort":"","filter":"","title":""}`, want: `{"name":"a"}`},
		{args: `{"name":""}`},
		{args: `{"name":"a","reason":"to see","Description":"x"}`, want: `{"name":"a"}`, note: `without "description", which the tool doesn't take; without "reason"`},
		{args: `{"name":"a","folder":"","more":[]}`, want: `{"name":"a"}`},
		{args: `{"name":"a","folder":"x"}`, refused: `Arguments accepts only`},
		{args: `{"name":"a","max":3}`, refused: `Did you mean "max_results"?`},
	})
}

// Text stays to the byte where text belongs, whatever it looks like, and so does anything where no type is declared.
func TestToolReadingLeavesText(t *testing.T) {
	texts := []string{"true", "20", " null ", `{"a":1}`, `["a"]`, "YES", "", "\t\r\n", `\u0041 <&> "q"`, "\u2028 é ⟦ask:text:Code⟧"}
	for _, text := range texts {
		quoted, _ := json.Marshal(text)
		edit := fmt.Sprintf(`{"path":"notes.md","edits":[{"oldText":%s,"newText":%s}]}`, quoted, quoted)
		if reading := harnessFixedArguments()["edit"].Read([]byte(edit)); string(reading.Arguments()) != edit || reading.Refusal() != "" {
			t.Errorf("an edit of %q became %s %s", text, reading.Arguments(), reading.Refusal())
		}
		// beside a member that is read another way, the text is the same text
		mixed := fmt.Sprintf(`{"path":["notes.md"],"edits":{"oldText":%s,"newText":%s}}`, quoted, quoted)
		reading := harnessFixedArguments()["edit"].Read([]byte(mixed))
		parsed, err := harnessParseEditArgs(reading.Arguments())
		if err != nil || parsed.Path != "notes.md" || len(parsed.Edits) != 1 || parsed.Edits[0].OldText != text || parsed.Edits[0].NewText != text {
			t.Errorf("an edit of %q: %s: %+v, %v", text, reading.Refusal(), parsed, err)
		}
		body := fmt.Sprintf(`{"connection":"c","method":"post","path":"/x","body":%s}`, quoted)
		call := NewToolArguments("service_call", []byte(`{"type":"object","properties":{"connection":{"type":"string"},"method":{"type":"string","enum":["GET","POST"]},`+
			`"path":{"type":"string"},"body":{}},"required":["connection","method","path"],"additionalProperties":false}`), false)
		if reading := call.Read([]byte(body)); reading.Refusal() == "" {
			t.Errorf("a service's method was read in other letters: %s", reading.Arguments())
		}
		body = strings.Replace(body, "post", "POST", 1)
		if reading := call.Read([]byte(body)); reading.Refusal() != "" || string(reading.Arguments()) != body {
			t.Errorf("a service's body %q became %s", text, reading.Arguments())
		}
	}
}

// What a person's yes, a payment or a permission hangs on is taken as it is written. A letter to one address may name it
// without a list.
func TestToolReadingStaysStrict(t *testing.T) {
	testToolReadings(t, NewToolArguments("mail_send", []byte(harnessMailSendSchema), false), []testToolReading{
		{args: `{"from_alias":"me@plum.example","to":"ines@plum.example","subject":"Plums","text":"Ripe."}`,
			want: `{"from_alias":"me@plum.example","to":["ines@plum.example"],"subject":"Plums","text":"Ripe."}`, note: `"to" as a list of one`},
		{args: `{"from_alias":"me@plum.example","to":[["ines@plum.example"]],"subject":"Plums","text":"Ripe."}`, refused: `member "to" item must have type string`},
		{args: `{"from_alias":"me@plum.example","To":["ines@plum.example"],"subject":"Plums","text":"Ripe."}`, refused: `required member "to"`},
		{args: `{"from_alias":"me@plum.example","to":["ines@plum.example"],"subject":7,"text":"Ripe."}`, refused: `member "subject" must have type string`},
	})
	for name := range harnessToolStrict {
		reader := NewToolArguments(name, []byte(testToolReadingSchema), true)
		testToolReadings(t, reader, []testToolReading{
			{args: `{"name":"a","count":"20"}`, refused: "must have type integer"},
			{args: `{"name":"a","sort":"Rank"}`, refused: "must be one of"},
			{args: `{"name":"a","reason":"x"}`, refused: "accepts only"},
			{args: `{"name":["a"]}`, refused: "must have type string"},
			{args: `"{\"name\":\"a\"}"`, refused: harnessToolNotOneObject},
			{args: `{"name":"a","name":"b"}`, refused: harnessToolNamedTwice},
			{args: `"{\"name\":\"a\",\"name\":\"b\"}"`, refused: harnessToolNamedTwice},
		})
	}
}

// The calls that the runs show, each by the tool's own declaration.
func TestToolReadingOfRecordedCalls(t *testing.T) {
	object := func(properties string) string {
		return `{"type":"object","properties":{` + properties + `},"additionalProperties":false}`
	}
	const repoId = "019a4c1e-3b5f-7c02-9d11-0a2b3c4d5e6f"
	find := object(`"pattern":{"type":"string"},"query":{"type":"string"},"path":{"type":"string"},"limit":{"type":"integer"}`)
	question := `[{"question":"Which size?","header":"Size","options":[{"label":"Small","description":"64 MiB"},{"label":"Large","description":"1 GiB"}]}]`
	for _, tool := range []struct {
		name     string
		schema   string
		reads    bool
		readings []testToolReading
	}{
		{name: HarnessToolAskPerson, schema: harnessAskPersonSchema, reads: true, readings: []testToolReading{
			{args: `{"questions":` + question + `,"withdraw":""}`, want: `{"questions":` + question + `}`},
			{args: `{"questions":` + question + `,"why":"It decides the plan."}`, want: `{"questions":` + question + `}`, note: `without "why", which your person doesn't see`},
			{args: `{"withdraw":"` + repoId + `","why":"Settled.","questions":[]}`, want: `{"withdraw":"` + repoId + `","why":"Settled."}`},
			{args: `{"questions":` + strings.Replace(question, "64 MiB", strings.Repeat("x", 231), 1) + `}`,
				refused: `Arguments member "questions" item member "options" item 1 member "description" must have at most 200 characters. It has 231.`},
		}},
		{name: "evs_find", schema: find, reads: true, readings: []testToolReading{
			// the repository is taken as it is named, and evs_find reads it as every tool does
			{args: `{"repo":"` + repoId + `","pattern":"todo.md","limit":20}`},
			{args: `{"repo":["club"],"path":"2026/","query":"payment"}`, want: `{"repo":"club","path":"2026/","query":"payment"}`, note: `"repo" as the one thing in its list`},
			{args: `{"repo":{"id":1},"query":"payment"}`, refused: `Arguments member "repo" must have type string.`},
			{args: `{"repo":"","query":"payment"}`},
		}},
		{name: "search", schema: string(harnessSearchSchema), reads: true, readings: []testToolReading{
			{args: `{"query":"plum","kind":["approval"]}`, want: `{"query":"plum","filters":{"kind":["approval"]}}`, note: `"kind" as "filters.kind"`},
			{args: `{"query":"plum","types":["run"],"since":"2026-12-01T00:00:00Z"}`, want: `{"query":"plum","filters":{"kind":["run"],"since":"2026-12-01T00:00:00Z"}}`, note: `"types" as "filters.kind"`},
			{args: `{"query":"plum","kind":"run","filters":{"kind":["run"],"agent":"fix"}}`, want: `{"query":"plum","filters":{"kind":["run"],"agent":"fix"}}`, note: `"kind" as "filters.kind"`},
			{args: `{"query":"plum","agent":"fix","filters":{"agent":"plan"}}`, refused: `"agent" and "filters.agent" say two things.`},
		}},
		{name: CalendarToolAdd, schema: string(calendarAddSchema), readings: []testToolReading{
			{args: `{"events":[{"title":"Plums","start":"2026-12-30","calendar":"home"},{"title":"Pears","start":"2026-12-31","calendar":"home"}]}`,
				want: `{"calendar":"home","events":[{"title":"Plums","start":"2026-12-30"},{"title":"Pears","start":"2026-12-31"}]}`, note: `"events.calendar" as "calendar"`},
			{args: `{"events":[{"title":"Plums","start":"2026-12-30","attendees":[{"email":"ines@plum.example"}]}]}`,
				want: `{"events":[{"title":"Plums","start":"2026-12-30","attendees":["ines@plum.example"]}]}`, note: `"events.attendees" by their addresses`},
			{args: `{"events":[{"title":"Plums","start":"2026-12-30","calendar":"home"},{"title":"Pears","start":"2026-12-31"}]}`, refused: `"events" don't all name the same calendar.`},
			{args: `{"calendar":"work","events":{"title":"Plums","start":"2026-12-30","calendar":"home"}}`, refused: `"events" don't all name the same calendar.`},
			{args: `{"events":[{"title":"Plums","start":"2026-12-30","attendees":[{"email":"ines@plum.example","optional":true}]}]}`, refused: `must have type string`},
			{args: `{"events":[{"title":"Plums","start":"2026-12-30","color":"red"}]}`, refused: `Arguments member "events" item accepts only`},
			// a note could be the event's own text, and a reason is none of it
			{args: `{"events":[{"title":"Plums","start":"2026-12-30","reason":"ripe"}]}`, refused: `Arguments member "events" item accepts only`},
			{args: `{"events":[{"title":"Plums","start":"2026-12-30"}],"note":"bring a basket"}`, refused: `Arguments accepts only`},
			{args: `{"events":[{"title":"Plums","start":"2026-12-30"}],"reason":"asked for"}`, want: `{"events":[{"title":"Plums","start":"2026-12-30"}]}`, note: `without "reason"`},
		}},
		{name: "evs_repos", schema: object(""), reads: true, readings: []testToolReading{
			{args: `{}`},
			{args: `{"query":"plum-studio/lantern"}`},
			{args: `{"name":"lantern"}`, want: `{"query":"lantern"}`, note: `"name" as "query"`},
			{args: `{"limit":5}`, refused: "accepts no members"},
		}},
		{name: HarnessToolUrBash, schema: string(harnessShellSchema), readings: []testToolReading{
			{args: `{"cmd":"ls /evs"}`, want: `{"command":"ls /evs"}`, note: `"cmd" as "command"`},
			{args: `{"cmd":"ls /evs","command":"ls"}`, refused: `"cmd" and "command" say two things.`},
		}},
		{name: "edit", schema: harnessEditSchema, readings: []testToolReading{
			{args: `{"path":"a.md","oldText":"x","newText":"y"}`, want: `{"path":"a.md","edits":[{"oldText":"x","newText":"y"}]}`, note: `as one of "edits"`},
			{args: `{"file_path":"a.md","old_string":"x","new_string":""}`, want: `{"path":"a.md","edits":[{"oldText":"x","newText":""}]}`, note: `"file_path" as "path"`},
			{args: `{"path":"a.md","edits":"[{\"oldText\":\"x\",\"newText\":\"y\"}]"}`, want: `{"path":"a.md","edits":[{"oldText":"x","newText":"y"}]}`, note: `"edits" from the JSON in its text`},
			{args: `{"path":"a.md","edits":{"old_text":"x","new_text":"y"}}`, want: `{"path":"a.md","edits":[{"oldText":"x","newText":"y"}]}`, note: `"edits" as a list of one`},
			{args: `{"path":"a.md","edits":[{"oldText":"x","newText":"y"}],"replace_all":true}`, refused: `accepts only "edits", "path"`},
			{args: `{"path":"a.md","edits":[{"after":"x","newText":"y"},{"atEnd":true,"newText":"z"}]}`},
			{args: `{"path":"a.md","after":"x","newText":"y"}`, want: `{"path":"a.md","edits":[{"after":"x","newText":"y"}]}`, note: `as one of "edits"`},
			{args: `{"path":"a.md","atEnd":true,"newText":"y"}`, want: `{"path":"a.md","edits":[{"atEnd":true,"newText":"y"}]}`, note: `as one of "edits"`},
			{args: `{"path":"a.md","insert_after":"x","insert_text":"y"}`, want: `{"path":"a.md","edits":[{"after":"x","newText":"y"}]}`, note: `as one of "edits"`},
			{args: `{"path":"a.md","before":"x","edits":[{"newText":"y"}]}`, want: `{"path":"a.md","edits":[{"before":"x","newText":"y"}]}`, note: `as one of "edits"`},
			{args: `{"path":"a.md","edits":[{"insertBefore":"x","new_string":"y"}]}`, want: `{"path":"a.md","edits":[{"before":"x","newText":"y"}]}`, note: `"edits.insertBefore" as "edits.before"`},
		}},
		{name: "write", schema: harnessWriteSchema, readings: []testToolReading{
			// the declaration lets it by, and what it says would be lost
			{args: `{"path":"a.md","content":"x","mode":"append"}`, refused: `accepts only "content", "path"`},
			{args: `{"path":"a.md","content":"x","description":"the notes"}`, want: `{"path":"a.md","content":"x"}`, note: `without "description"`},
		}},
		{name: HarnessToolThreadFile, schema: harnessThreadFileSchema, readings: []testToolReading{
			{args: `{"threads":{"kind":"work","title":"` + strings.Repeat("plum ", 30) + `","why":"two\nlines"}}`,
				want: `{"threads":[{"kind":"work","title":"` + threadTextCut(strings.Repeat("plum ", 30), 120) + `","why":"two lines"}]}`, note: `"threads.title" cut to 120 characters; "threads.why" on one line`},
		}},
		{name: HarnessToolAgentWait, schema: string(harnessAgentWaitSchema), reads: true, readings: []testToolReading{
			{args: `{"agent":"fix","timeout":30}`, refused: `Did you mean "timeout_ms"?`},
		}},
		{name: HarnessToolGit, schema: object(`"args":{"type":"array","items":{"type":"string"}}`), readings: []testToolReading{
			{args: `{"args":"commit -m 'two words'"}`, want: `{"args":["commit","-m","two words"]}`, note: `"args" as the words of its line`},
			{args: `{"args":["git","status"]}`, want: `{"args":["status"]}`, note: `"args" without the program's name`},
			{args: `{"args":"[\"status\"]"}`, want: `{"args":["status"]}`, note: `"args" from the JSON in its text`},
			{args: `{"args":["clone","ur://lantern --branch main","lamp"]}`, want: `{"args":["clone","ur://lantern","--branch","main","lamp"]}`, note: `the address and its flags as words of their own`},
			{args: `{"args":["clone","team plans --branch"]}`},
			{args: `{"args":["commit","-m","/evs/lantern --amend"]}`},
			{args: `{"args":["status"]}`},
		}},
	} {
		testToolReadings(t, NewToolArguments(tool.name, []byte(tool.schema), tool.reads), tool.readings)
	}
}

// The record keeps the call as the model made it and the count of repeats goes by it. The tool, its keys and its events'
// answer have the call as it was read, and the model reads after the result what was read another way.
func TestHarnessReadsACallBeforeItsTool(t *testing.T) {
	const written = `{"count":"2","names":"plum","note":null}`
	executed := ""
	tool := &harnessTestTool{name: "count", tier: HarnessToolTierWrite,
		schema: []byte(`{"type":"object","properties":{"count":{"type":"integer"},"names":{"type":"array","items":{"type":"string"}},"note":{"type":"string"}},"additionalProperties":false}`),
		execute: func(ctx context.Context, callId string, args []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
			executed = string(args)
			return &HarnessToolResult{Text: "counted", Trust: HarnessToolTrusted}, nil
		}}
	router := newHarnessScriptedRouter(t, testInferRemoteEntry("engy", "glm-5.2", ComputeLabelNone, InferEffortHigh))
	world := newHarnessRecordTestWorld(t, router, map[string]*HarnessToolSpec{tool.name: harnessTestSpec(tool, false, HarnessProfileLocal)})
	agent := world.agent(t, &HarnessAgentSpec{Name: "counter"})
	log := harnessCollect(t, agent)
	router.script(harnessToolsCall([3]string{"one", tool.name, written}), harnessTextCall("done"))
	harnessPromptIdle(t, agent, "count")
	events := log.until(t, HarnessEventAgentSettled)
	if executed != `{"count":2,"names":["plum"]}` {
		t.Errorf("the tool got %s", executed)
	}
	for _, event := range events {
		if event.Type == HarnessEventToolExecutionStart && testToolJson(t, event.Field("args")) != testToolJson(t, []byte(written)) {
			t.Errorf("the event has %s", event.Field("args"))
		}
	}
	const note = `The call was read so: "count" as a number; "names" as a list of one.`
	if result := harnessToolResultOf(t, events, "one"); result.Text() != "counted" || result.callRead() != "[sidecar] "+note {
		t.Errorf("the result %q, %q", result.Text(), result.callRead())
	}
	calls := router.made()
	messages := calls[len(calls)-1].Messages
	heard := messages[len(messages)-1]
	if heard.Role != InferRoleTool || !strings.Contains(heard.Text(), "counted\n[sidecar] "+note) {
		t.Errorf("the model read %q", heard.Text())
	}
	at := slices.IndexFunc(messages, func(message *InferMessage) bool { return len(message.ToolCalls) != 0 })
	if at < 0 || testToolJson(t, []byte(messages[at].ToolCalls[0].Arguments)) != testToolJson(t, []byte(written)) {
		t.Errorf("the record's call: %+v", messages)
	}
}

// A call that names a member twice does nothing, and its record keeps both values, where an object would have kept the last.
func TestHarnessRefusesACallThatNamesAMemberTwice(t *testing.T) {
	const written = `{"path":"plum.md","path":"pear.md"}`
	ran := 0
	tool := &harnessTestTool{name: "count", tier: HarnessToolTierWrite,
		schema: []byte(`{"type":"object","properties":{"path":{"type":"string"}},"additionalProperties":false}`),
		execute: func(ctx context.Context, callId string, args []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
			ran += 1
			return &HarnessToolResult{Text: "counted", Trust: HarnessToolTrusted}, nil
		}}
	router := newHarnessScriptedRouter(t, testInferRemoteEntry("engy", "glm-5.2", ComputeLabelNone, InferEffortHigh))
	world := newHarnessRecordTestWorld(t, router, map[string]*HarnessToolSpec{tool.name: harnessTestSpec(tool, false, HarnessProfileLocal)})
	agent := world.agent(t, &HarnessAgentSpec{Name: "counter"})
	log := harnessCollect(t, agent)
	router.script(harnessToolsCall([3]string{"one", tool.name, written}), harnessTextCall("done"))
	harnessPromptIdle(t, agent, "count")
	events := log.until(t, HarnessEventAgentSettled)
	if result := harnessToolResultOf(t, events, "one"); ran != 0 || !strings.Contains(result.Text(), harnessToolNamedTwice) {
		t.Errorf("the tool ran %d times, and the answer is %q", ran, result.Text())
	}
	calls := router.made()
	messages := calls[len(calls)-1].Messages
	at := slices.IndexFunc(messages, func(message *InferMessage) bool { return len(message.ToolCalls) != 0 })
	if at < 0 || !strings.Contains(messages[at].ToolCalls[0].Arguments, "plum.md") || !strings.Contains(messages[at].ToolCalls[0].Arguments, "pear.md") {
		t.Errorf("the record's call: %+v", messages)
	}
}

// What the person allows is what will be done, after a restart too: the action is made of the call as it was read, never
// of the model's words, which the record keeps.
func TestHarnessParkedCallIsReadAgainOverRestart(t *testing.T) {
	seen := []string{}
	held := &harnessTestTool{name: "held", tier: HarnessToolTierOutward,
		schema: []byte(`{"type":"object","properties":{"count":{"type":"integer"}},"required":["count"],"additionalProperties":false}`)}
	daemon := newTestParkedDaemonOf(t, nil, held, `{"count":"2"}`, func(args []byte) { seen = append(seen, string(args)) })
	before := len(seen)
	daemon.restart(t)
	daemon.world.router.script(harnessTextCall("Understood."))
	daemon.approval.approvals.decide(daemon.view.ApprovalId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, ApprovalStatusApproved)
	daemon.settled(t)
	if before == 0 || len(seen) <= before || slices.ContainsFunc(seen, func(args string) bool { return args != `{"count":2}` }) {
		t.Errorf("the action was made of %q, %d of them before the restart", seen, before)
	}
	if runs := daemon.approval.effect.count(); runs != 1 {
		t.Errorf("the approved call ran %d times", runs)
	}
}

// A plan is kept as the model wrote it. A run that is opened again reads it as it was read, or its work would be lost.
func TestHarnessWorkPlanIsReadAgainFromItsRecord(t *testing.T) {
	settings := DefaultAgentWorkSettings()
	raw := `{"goal":"Ship","first_pass":"the list","estimate":"20","steps":"[{\"id\":\"a\",\"title\":\"List\",\"state\":\"Todo\",\"pass\":\"1\"}]"}`
	if _, err := decodeAgentWorkUpdate(AgentToolWorkPlan, []byte(raw), settings); err == nil {
		t.Fatal("the decoder reads the model's words by itself")
	}
	call := NewHarnessPiToolCallBlock(&HarnessPiToolCall{Id: "one", Name: AgentToolWorkPlan, Arguments: []byte(raw)}).ToolCall()
	update, err := decodeAgentWorkUpdate(call.Name, call.workArguments(settings), settings)
	if err != nil || update.Plan.Goal != "Ship" || len(update.Plan.Steps) != 1 || update.Plan.Steps[0].State != AgentWorkTodo ||
		update.Plan.Steps[0].Pass != AgentWorkFirstPass ||
		len(update.Intent.FirstPass) != 1 || update.Intent.Estimate != 20 {
		t.Fatalf("%+v, %v", update, err)
	}
}

// The checks that hang on what a call does see it as it was read: a push by another name for its command, a step that
// starts an agent within a text, and the days a calendar's write names.
func TestHarnessChecksSeeTheCallAsRead(t *testing.T) {
	reader := harnessFixedArguments()[harnessToolBash]
	call := &HarnessPiToolCall{Name: harnessToolBash, Arguments: []byte(`{"cmd":"git push origin main"}`)}
	call.reading = reader.Read(call.Arguments)
	if refused := (&harnessTemplateTask{}).refuse(call); refused == nil || !strings.Contains(refused.text, "push") {
		t.Errorf("a push went by: %+v", refused)
	}
	plan := &HarnessPiToolCall{Name: AgentToolWorkPlan, Arguments: []byte(`{"goal":"Ship","steps":"[{\"id\":\"a\",\"title\":\"A\",\"state\":\"todo\",\"agent\":{\"model\":\"m\"}}]"}`)}
	if !harnessGuestPlanLaunches(plan.workArguments(DefaultAgentWorkSettings())) {
		t.Error("a teammate's plan started an agent")
	}
	events := &HarnessPiToolCall{Name: CalendarToolAdd, Arguments: []byte(`{"events":{"title":"Plums","start":"2026-12-30"}}`)}
	if got := string(events.recordedArguments()); got != `{"events":[{"start":"2026-12-30","title":"Plums"}]}` {
		t.Errorf("a calendar's events: %s", got)
	}
	// a call whose arguments were replaced since has no reading
	call.Arguments = []byte(`{"command":"ls"}`)
	if string(call.readArguments()) != `{"command":"ls"}` {
		t.Error("an old reading stood for new arguments")
	}
}

// evs_repos picks by a part of the name, by the last part of owner/name and by the id, and shows them all where none has it.
func TestPickRepos(t *testing.T) {
	rows := [][2]string{{"019a4c1e-3b5f-7c02-9d11-0a2b3c4d5e6f", "Lantern"}, {"019a4c1e-3b5f-7c02-9d11-0a2b3c4d5e70", "lantern-site"}, {"019a4c1e-3b5f-7c02-9d11-0a2b3c4d5e71", "family"}}
	named := func(row [2]string) (string, string) { return row[0], row[1] }
	for query, want := range map[string]int{"": 3, "lantern": 2, "plum-studio/lantern": 2, "FAMILY": 1, "id:019A4C1E3B5F7C029D110A2B3C4D5E71": 1, "garden": 3} {
		picked, note := PickRepos(rows, query, named)
		if len(picked) != want || (query == "") != (note == "") || query == "garden" && !strings.Contains(note, "all of them") {
			t.Errorf("%q: %d, %q", query, len(picked), note)
		}
	}
}
