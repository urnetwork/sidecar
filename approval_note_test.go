//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The sentences of an approval page as data (approval_note.go, owner decision 1161): each id has its English sentence,
// which names only what its note holds; and a calendar write's cards warn by id, event, line and values, the English
// sentence of each beside it. Synthetic values only.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// The ids approval_note.go declares by the names of their constants past ApprovalNote, read from its source, so that a new
// one can't be left out of a test.
func testApprovalNoteIds(t *testing.T) map[string]string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), "approval_note.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]string{}
	ast.Inspect(file, func(node ast.Node) bool {
		spec, ok := node.(*ast.ValueSpec)
		if !ok {
			return true
		}
		name, named := strings.CutPrefix(spec.Names[0].Name, "ApprovalNote")
		if !named {
			return true
		}
		id, err := strconv.Unquote(spec.Values[0].(*ast.BasicLit).Value)
		if err != nil {
			t.Fatal(err)
		}
		ids[name] = id
		return true
	})
	return ids
}

// Every id is its own, a calendar event's has an English sentence, and no sentence stands without an id.
func TestApprovalNoteSentences(t *testing.T) {
	ids := []string{}
	for name, id := range testApprovalNoteIds(t) {
		if slices.Contains(ids, id) {
			t.Errorf("%s stands twice", id)
		}
		ids = append(ids, id)
		if strings.HasPrefix(name, "Event") && approvalNoteSentences[id] == "" {
			t.Errorf("%s has no sentence", id)
		}
	}
	if len(ids) == 0 {
		t.Fatal("no ids")
	}
	for id, sentence := range approvalNoteSentences {
		if !slices.Contains(ids, id) || sentence == "" {
			t.Errorf("the sentence of %s has no id", id)
		}
	}
}

// A sentence takes each value once, in its own place: a value that holds a name in braces stays as it is, and braces
// that name no value stay too. Every kind of value has its English form.
func TestApprovalNoteValuesInSentence(t *testing.T) {
	note := newApprovalNote(ApprovalNoteEventLink, 2, "", approvalContent(ApprovalFieldUrl, "https://a.example/{host}{event}"),
		approvalContent(ApprovalFieldHost, "a.example"))
	if want := "event 2's text holds the link https://a.example/{host}{event}, to host a.example, which the calendar's apps may show as a link"; note.Text != want {
		t.Errorf("the sentence: %s", note.Text)
	}
	note = newApprovalNote(ApprovalNoteEventHidden, 1, ApprovalFieldMails)
	if want := `event 1's mail holds characters shown escaped as \u{...}`; note.Text != want {
		t.Errorf("the sentence: %s", note.Text)
	}
	for want, value := range map[string]*ApprovalNoteValue{
		"a.example":                        approvalContent(ApprovalFieldHost, "a.example"),
		"12":                               {Id: "count", Kind: ApprovalValueCount, Number: 12},
		"2026-12-24T01:02:03Z":             {Id: "time", Kind: ApprovalValueTime, Number: 1798074123000},
		"$1.50":                            {Id: "amount", Kind: ApprovalValueAmount, Number: 1_500_000_000, Text: "USD"},
		"1.50 EUR":                         {Id: "amount", Kind: ApprovalValueAmount, Number: 1_500_000_000, Text: "EUR"},
		"0123456789abcdef0123456789abcdef": {Id: "device", Kind: ApprovalValueDevice, Text: "0123456789abcdef0123456789abcdef"},
	} {
		if got := value.english(); got != want {
			t.Errorf("a %s reads %q, not %q", value.Kind, got, want)
		}
	}
}

// Every warning of a calendar write comes by its id, the event's number from 1, the line and the values, each value as
// the card shows it; Flags holds its English sentence at the same place; and every warning the calendar has is asked for
// here.
func TestCalendarApproveWarnings(t *testing.T) {
	const hidden = "\u200b"
	action := &StoredCanonicalAction{Action: &protocol.CanonicalAction{
		Kind: uint32(SidecarActionCalendarWrite), Version: canonicalActionVersionCompute, CalendarHost: "bad_host.example",
		CalendarEvents: []*protocol.CalendarEventAction{
			{Operation: approvalComputeEventOperationAdd, Uid: "a", Title: "Lunch"},
			{
				Operation: approvalComputeEventOperationChange, Uid: "b" + hidden, Occurrence: "o" + hidden, Expected: "r" + hidden,
				Title: "t" + hidden, Start: "s" + hidden, End: "e" + hidden, Zone: "z" + hidden, Recurrence: "c" + hidden,
				Location: "l" + hidden, Reminders: []string{"m" + hidden}, Attendees: []string{"ana@bad_host.example"},
				Mails:       []string{"invitation" + hidden + " to bo@bad_host.example"},
				Description: "d" + hidden + "\nsee https://bücher.example/a, https://bücher.example/a\nhttps://bad_host.example/b https://:1/c",
				Source:      "202612/a" + hidden,
				Before: &protocol.CalendarEventFields{
					Title: "t" + hidden, Start: "s" + hidden, End: "e" + hidden, Zone: "z" + hidden, Recurrence: "c" + hidden,
					Location: "l" + hidden, Reminders: []string{"m" + hidden}, Attendees: []string{"ana@bad_host.example"},
					Description: "d" + hidden + "\nsecond line",
				},
			},
			{Operation: approvalComputeEventOperationAdd, Uid: "c", Title: "Payment", Location: "https://pay.example/9", Source: "202612/b"},
			{Operation: approvalComputeEventOperationAdd, Uid: "d", Title: "Gym", Source: "202612/c"},
		},
	}}
	cards := NewCalendarActionCards(action)
	cards.cite(t.Context(), &testCalendarApproveSources{messages: map[string]*ApprovalCalendarSource{
		"202612/b": {Sender: "ana@mail.example", Subject: "Dinner", Text: "Dinner on Friday"},
	}}, action)

	warned := func(warnings []*ApprovalNote, flags []string) []string {
		got := []string{}
		for i, warning := range warnings {
			line := strings.Trim(strings.Join([]string{warning.Id, strconv.FormatUint(warning.Event, 10), warning.Field}, " "), " ")
			for _, value := range warning.Values {
				if value.Kind != ApprovalValueContent {
					t.Errorf("%s holds %s as a %s, which would stand in our own words", warning.Id, value.Id, value.Kind)
				}
				line += " " + value.Id + "=" + value.Text
			}
			got = append(got, line)
			if len(flags) != len(warnings) || flags[i] != warning.Text || warning.Text == "" {
				t.Errorf("%s: its sentence %q beside %q", warning.Id, warning.Text, flags)
			}
		}
		return got
	}
	want := [][]string{
		{"calendar_host 0 host host=bad_host.example"},
		{},
		{
			"event_hidden 2 event_id", "event_hidden 2 occurrence", "event_hidden 2 revision", "event_hidden 2 title",
			"event_hidden 2 start", "event_hidden 2 end", "event_hidden 2 zone", "event_hidden 2 recurrence", "event_hidden 2 location",
			"event_hidden 2 reminders", "event_address 2 attendees address=ana@bad_host.example",
			"event_address 2 mails address=bo@bad_host.example", "event_hidden 2 mails", "event_hidden 2 description",
			"event_link 2 url=https://bücher.example/a host=xn--bcher-kva.example",
			"event_link_host 2 url=https://bad_host.example/b", "event_link_unknown 2 url=https://:1/c",
			"event_hidden_before 2 title", "event_hidden_before 2 start", "event_hidden_before 2 end", "event_hidden_before 2 zone",
			"event_hidden_before 2 recurrence", "event_hidden_before 2 location", "event_address_before 2 attendees address=ana@bad_host.example",
			"event_hidden_before 2 description", "event_hidden_before 2 reminders", "event_hidden 2 source", "event_source_unread 2 source",
		},
		{"event_link 3 url=https://pay.example/9 host=pay.example", "event_source_title 3 title", "event_source_location 3 location"},
		{"event_source_unread 4 source"},
	}
	got := [][]string{warned(cards.Warnings, cards.Flags)}
	for _, card := range cards.Events {
		got = append(got, warned(card.Warnings, card.Flags))
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("the warnings:\n%s\nnot\n%s", testApprovalNoteLines(got), testApprovalNoteLines(want))
	}
	all := testApprovalNoteLines(got) + " "
	for id := range approvalNoteSentences {
		if !strings.Contains(all, id+" ") {
			t.Errorf("no event here has the warning %s", id)
		}
	}
	if text := strings.Join(cards.Events[1].Flags, "\n"); !strings.Contains(text, `event 2's expected revision holds characters shown escaped as \u{...}`) ||
		!strings.Contains(text, "event 2's attendees before names ana@bad_host.example, whose domain does not convert to punycode") {
		t.Errorf("the English sentences:\n%s", text)
	}
}

// One warning a line, the cards apart.
func testApprovalNoteLines(cards [][]string) string {
	lines := []string{}
	for _, card := range cards {
		lines = append(lines, strings.Join(card, "\n"))
	}
	return strings.Join(lines, "\n--\n")
}
