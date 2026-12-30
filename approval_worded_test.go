//go:build !ios_extension && !sidecar_http && !js

package sidecar

// Whether an app says all of a request in its own words (approval_worded.go, owner decision 1161): a finished kind whose
// text stands in the page, value for value, and no other; and every doubt shows the text. Synthetic values only.

import (
	"encoding/hex"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// What a page says of a text's value, each part of which has to stand there: an amount by its number, a time without its
// seconds, an id as the app writes ids, and a place it reaches without the word that says what kind of place it is.
func testApprovalSaidParts(value string) []string {
	if first, second, ok := strings.Cut(value, " ("); ok {
		if amount, ok := strings.CutSuffix(second, " nano-USD)"); ok && strings.HasPrefix(first, "$") {
			return []string{amount}
		}
		if at, err := time.Parse(time.RFC3339, strings.TrimSuffix(second, ")")); err == nil && strconv.FormatInt(at.Unix(), 10) == first {
			return []string{strings.TrimSuffix(second, ")")}
		}
	}
	for _, prefix := range []string{"ip:", "dns:", "sock:"} {
		if place, ok := strings.CutPrefix(value, prefix); ok {
			return []string{place}
		}
	}
	named, reached := strings.CutPrefix(value, "sidecar:")
	first, port, _ := strings.Cut(named, ":")
	id, err := hex.DecodeString(first)
	if err != nil || len(id) != recordIdByteCount || port != "" && !reached {
		return []string{value}
	}
	parts := []string{recordIdOf(id).String()}
	if port != "" {
		parts = append(parts, port)
	}
	return parts
}

// Every finished kind is worded, a calendar write with its cards alone, and no other kind; and each value the text shows
// of a worded request stands in a line, a note or a card.
func TestApprovalPageWorded(t *testing.T) {
	renders := testApprovalLineRenders(t)
	calendar := testComputeStored(t, SidecarActionCalendarWrite)
	cards := NewCalendarActionCards(calendar)
	carded := RenderApprovalRequestCompute(&ApprovalComputeRenderArgs{Request: testDeviceActionRequest(t, calendar)})
	cards.into(carded)
	if page := carded.Page(); !page.Cards || !page.Worded(cards) || page.Worded(nil) {
		t.Errorf("a calendar write: cards %t, worded %t, without its cards %t", page.Cards, page.Worded(cards), page.Worded(nil))
	}
	worded := map[SidecarActionKind]bool{SidecarActionCalendarWrite: true}
	for name, render := range renders {
		page := render.Page()
		if want := slices.Contains(approvalLineKinds, render.Kind) && render.Kind != SidecarActionCalendarWrite; page.Worded(nil) != want {
			t.Errorf("%s: worded %t", name, page.Worded(nil))
			continue
		} else if !want {
			continue
		}
		worded[render.Kind] = true
		said := []string{}
		for _, note := range slices.Concat(page.Reasons, page.Warnings, page.Meanings) {
			said = append(said, note.Text)
		}
		for _, line := range page.Lines {
			said = append(said, strings.ReplaceAll(line.Text(), "\n", ", "))
			for _, value := range line.Values {
				said = append(said, value.Text, strconv.FormatInt(value.Number, 10))
				if value.Kind == ApprovalValueCode {
					// an id for support alone stands as the text has it
					said = append(said, testApprovalSaidParts(value.Text)...)
				}
			}
		}
		device := slices.Contains([]SidecarActionKind{SidecarActionTaintedSend, SidecarActionDeliveryReview, SidecarActionGitRepositoryUse,
			SidecarActionGitPush, SidecarActionGivenFolderChange, SidecarActionAssistantUse, SidecarActionRepositoryCreate, SidecarActionProgramShare, SidecarActionProgramSchedule, SidecarActionThreadsFinish}, render.Kind)
		for _, field := range render.Fields {
			if device && (field.Name == "device_action.title" || field.Name == "device_action.target" || strings.HasPrefix(field.Name, "device_action.lines[")) {
				// English around values, which TestApprovalLinesOfDeviceActions and TestApprovalLinesOfGitHosts find on the body's lines
				continue
			}
			if field.Name == "uses" && field.Value == strconv.Itoa(int(page.Uses)) || testApprovalFieldMeant(page, field.Name) {
				continue
			}
			parts := []string{}
			for _, value := range strings.Split(field.Value, ", ") {
				parts = append(parts, testApprovalSaidParts(value)...)
			}
			if slices.Equal(parts, strings.Split(field.Value, ", ")) {
				// nothing the page writes in its own way
				parts = []string{field.Value}
			}
			if slices.ContainsFunc(parts, func(want string) bool {
				return !slices.ContainsFunc(said, func(text string) bool { return text != "" && strings.Contains(text, want) })
			}) {
				t.Errorf("%s: the text alone says %s: %q", name, field.Name, field.Value)
			}
		}
	}
	for _, kind := range approvalLineKinds {
		if !worded[kind] {
			t.Errorf("no worded page of %s", approvalKindName(kind))
		}
	}
}

// Any doubt shows the text: no page, one of an older core or of an unfinished kind, a line without a value or a form, and
// an id, a choice or a kind of value this build does not have, wherever it stands.
func TestApprovalPageWordedInDoubt(t *testing.T) {
	build := func() *ApprovalPage { return testApprovalLineRenders(t)["dns_set"].Page() }
	if !build().Worded(nil) {
		t.Fatal("a DNS record's page is not worded")
	}
	if (*ApprovalPage)(nil).Worded(nil) {
		t.Error("no page is worded")
	}
	content := func(id string) []*ApprovalNoteValue {
		return []*ApprovalNoteValue{{Id: id, Kind: ApprovalValueContent, Text: "a"}}
	}
	line := func(line *ApprovalLine) func(page *ApprovalPage) {
		return func(page *ApprovalPage) { page.Lines = append(page.Lines, line) }
	}
	later := &ApprovalNote{Id: "of_a_later_core", Text: "a later sentence"}
	for name, change := range map[string]func(page *ApprovalPage){
		"an older core":            func(page *ApprovalPage) { page.Finished = false },
		"a calendar without cards": func(page *ApprovalPage) { page.Cards = true },
		"a later reason":           func(page *ApprovalPage) { page.Reasons = append(page.Reasons, later) },
		"a later warning":          func(page *ApprovalPage) { page.Warnings = append(page.Warnings, later) },
		"a later meaning":          func(page *ApprovalPage) { page.Meanings = append(page.Meanings, later) },
		"no meaning at all":        func(page *ApprovalPage) { page.Meanings = append(page.Meanings, nil) },
		"a note's later field": func(page *ApprovalPage) {
			page.Warnings = append(page.Warnings, &ApprovalNote{Id: ApprovalNoteRequestHidden, Field: "later", Text: "a"})
		},
		"a note's later kind": func(page *ApprovalPage) {
			page.Warnings = append(page.Warnings, &ApprovalNote{Id: ApprovalNoteRequestHidden, Text: "a", Values: []*ApprovalNoteValue{{Kind: "later"}}})
		},
		"a field without a form":      line(&ApprovalLine{Name: "dns_later", Values: content("")}),
		"a later line":                line(&ApprovalLine{Id: "later", Name: "dns_later", Values: content("later")}),
		"a later line for support":    line(&ApprovalLine{Id: "later", Name: "dns_later", Support: true, Values: content("later")}),
		"a nameless line for support": line(&ApprovalLine{Support: true, Values: content("")}),
		"a line without a value":      line(&ApprovalLine{Id: ApprovalLineRecordValue, Name: "dns_value"}),
		"no line":                     line(nil),
		"no value":                    line(&ApprovalLine{Id: ApprovalLineRecordValue, Name: "dns_value", Values: []*ApprovalNoteValue{nil}}),
		"a later kind of value":       line(&ApprovalLine{Id: ApprovalLineRecordValue, Name: "dns_value", Values: []*ApprovalNoteValue{{Id: ApprovalLineRecordValue, Kind: "distance", Number: 3}}}),
		"a later choice":              line(&ApprovalLine{Id: ApprovalLineRecordType, Name: "dns_type", Values: []*ApprovalNoteValue{{Id: "sometimes", Kind: ApprovalValueWord, Text: "sometimes"}}}),
	} {
		page := build()
		change(page)
		if page.Worded(nil) {
			t.Errorf("%s: the page is worded", name)
		}
	}
	held := build()
	line(&ApprovalLine{Name: "device_action.tool", Support: true, Values: content("")})(held)
	if !held.Worded(nil) {
		t.Error("a line for support under its field's name keeps the page from being worded")
	}

	// the check's card without its notes, and a disclosure without its line, stand in the text alone
	render := testApprovalLineRenders(t)["fetch_unlisted_url"]
	if !render.Page().Worded(nil) {
		t.Fatal("a fetch's page is not worded")
	}
	render.Compute.Auto = &SafetyAskCard{Text: SafetyAskCardText}
	checked := render.Page()
	render.Compute.Auto, render.Compute.DisclosureId = nil, "enclave:one"
	if disclosed := render.Page(); checked.Worded(nil) || disclosed.Worded(nil) {
		t.Errorf("worded with the check's card %t, with a disclosure %t", checked.Worded(nil), disclosed.Worded(nil))
	}

	// a reply of a core from before Finished
	encoded, err := json.Marshal(build())
	if err != nil {
		t.Fatal(err)
	}
	received := &ApprovalPage{}
	if err := json.Unmarshal(encoded, received); err != nil || !received.Worded(nil) {
		t.Errorf("a page over ur's connection: worded %t, %v", received.Worded(nil), err)
	}
	older := &ApprovalPage{}
	if err := json.Unmarshal([]byte(strings.Replace(string(encoded), `"finished":true`, `"finished_later":true`, 1)), older); err != nil || older.Worded(nil) {
		t.Errorf("an older core's page: worded %t, %v", older.Worded(nil), err)
	}
}

// A calendar write's cards keep the page from being worded where a sentence of theirs has no note, or a later one.
func TestApprovalCardsWordedInDoubt(t *testing.T) {
	calendar := testComputeStored(t, SidecarActionCalendarWrite)
	later := &ApprovalNote{Id: "of_a_later_core", Text: "a later sentence"}
	if !NewCalendarActionCards(calendar).worded() || (*CalendarActionCards)(nil).worded() || (&CalendarActionCards{}).worded() {
		t.Fatal("the cards as made are not worded, or no cards are")
	}
	for name, change := range map[string]func(cards *CalendarActionCards){
		"a later warning":           func(cards *CalendarActionCards) { cards.Warnings = append(cards.Warnings, later) },
		"a sentence without a note": func(cards *CalendarActionCards) { cards.Flags = append(cards.Flags, "an older sentence") },
		"an event's later warning":  func(cards *CalendarActionCards) { cards.Events[0].Warnings = append(cards.Events[0].Warnings, later) },
		"an event's sentence": func(cards *CalendarActionCards) {
			cards.Events[0].Flags = append(cards.Events[0].Flags, "an older sentence")
		},
		"no event":                    func(cards *CalendarActionCards) { cards.Events[0] = nil },
		"a later audience":            func(cards *CalendarActionCards) { cards.AudienceWord = "later" },
		"a refusal without a reason":  func(cards *CalendarActionCards) { cards.Changed = "the calendar link changed" },
		"a refusal of a later reason": func(cards *CalendarActionCards) { cards.Changed, cards.Reason = later.Text, later },
	} {
		cards := NewCalendarActionCards(calendar)
		change(cards)
		if cards.worded() {
			t.Errorf("%s: the cards are worded", name)
		}
	}
	moved := NewCalendarActionCards(calendar)
	moved.Reason = approvalNoteSaying(ApprovalNoteCalendarLinkChanged, "the calendar link changed")
	moved.Changed = moved.Reason.Text
	if !moved.worded() {
		t.Error("a link that changed, by its id, is not worded")
	}
}

// The lists name every id the core has and nothing else, so that one added later is said in words, not in English.
func TestApprovalWordedLists(t *testing.T) {
	for _, list := range []struct {
		name  string
		held  map[string]bool
		files map[string]string
	}{
		{name: "notes", held: approvalWordedNotes, files: map[string]string{"approval_note.go": "ApprovalNote", "approval_meaning.go": "ApprovalNote", "assistant_use.go": "ApprovalNote"}},
		{name: "lines", held: approvalWordedLines, files: map[string]string{"approval_note.go": "ApprovalField", "approval_lines.go": "ApprovalLine", "assistant_use.go": "ApprovalLine"}},
		{name: "choices", held: approvalWordedChoices, files: map[string]string{"approval_lines.go": "ApprovalWord", "assistant_use.go": "ApprovalWord"}},
		{name: "values", held: approvalWordedValues, files: map[string]string{"approval_note.go": "ApprovalValue", "approval_lines.go": "ApprovalValue"}},
	} {
		ids := map[string]bool{}
		for file, prefix := range list.files {
			for _, id := range testApprovalConstants(t, file, prefix) {
				ids[id] = true
				if !list.held[id] {
					t.Errorf("the %s leave out %q", list.name, id)
				}
			}
		}
		if len(ids) == 0 || len(ids) != len(list.held) {
			t.Errorf("the %s are %d, the core's ids %d", list.name, len(list.held), len(ids))
		}
	}
}
