// Exercises byte framing and typed draft intents without a native terminal or session.

package main

import (
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

// One input view and its synchronously received requests.
type testUrHarnessConsoleInput struct {
	decoder *urHarnessConsoleDecoder
	view    urHarnessConsoleInputView
	intents []urHarnessConsoleIntent
}

// Starts an independent lifetime with a drafted prompt and a fixture paste bound.
func newTestUrHarnessConsoleInput(draft string, cursor, limit int) *testUrHarnessConsoleInput {
	decoder := newUrHarnessConsoleDecoder(limit)
	return &testUrHarnessConsoleInput{
		decoder: decoder,
		view: urHarnessConsoleInputView{
			lifetime: decoder.lifetime,
			frame:    urHarnessConsoleFrame{draft: draft, draftCursor: cursor},
		},
	}
}

// Applies the current decoder event and collects any request it yields.
func (self *testUrHarnessConsoleInput) receive(event *urHarnessConsoleInputEvent) {
	if intent := self.view.apply(event); intent.kind != urHarnessIntentNone {
		self.intents = append(self.intents, intent)
	}
}

// Feeds the fixture's raw terminal bytes.
func (self *testUrHarnessConsoleInput) feed(text string) {
	self.decoder.feed([]byte(text), self.receive)
}

// Checks the exact typed request sequence.
func (self *testUrHarnessConsoleInput) checkIntents(t *testing.T, want ...urHarnessConsoleIntent) {
	t.Helper()
	for i := range want {
		want[i].lifetime = self.decoder.lifetime
	}
	if !slices.Equal(self.intents, want) {
		t.Fatalf("got intents %+v, expected %+v", self.intents, want)
	}
	self.intents = nil
}

// Holds each printable scalar, key and paste until complete across all read partitions.
func TestUrHarnessConsoleInputIsIndependentOfReadBoundaries(t *testing.T) {
	pasted := "界\r\n/guide\rX\t\x03\x04\x08\x7f\x1b[3~"
	stream := "\x1b[3~a界e\u0301X\x7fY\x08\x1b[D\x1bOC\x1b[5~\x1b[6~\x1b\r\n\x1b[200~" + pasted + urHarnessPasteEnd + "\r\n"
	wantEvents := []urHarnessConsoleInputEvent{
		{key: urHarnessKeyDelete},
		{key: urHarnessKeyText, text: "a"},
		{key: urHarnessKeyText, text: "界"},
		{key: urHarnessKeyText, text: "e"},
		{key: urHarnessKeyText, text: "\u0301"},
		{key: urHarnessKeyText, text: "X"},
		{key: urHarnessKeyBackspace},
		{key: urHarnessKeyText, text: "Y"},
		{key: urHarnessKeyBackspace},
		{key: urHarnessKeyLeft},
		{key: urHarnessKeyRight},
		{key: urHarnessKeyPageUp},
		{key: urHarnessKeyPageDown},
		{key: urHarnessKeyNewline},
		{key: urHarnessKeyPaste, text: pasted},
		{key: urHarnessKeyEnter},
	}
	wantDraft := "a界e\u0301\n界\n/guide\nX [3~Z"
	wantCursor := utf8.RuneCountInString(wantDraft) - 1

	check := func(parts []string) {
		setup := newTestUrHarnessConsoleInput("先Z", 0, 128)
		var events []urHarnessConsoleInputEvent
		for _, part := range parts {
			setup.decoder.feed([]byte(part), func(event *urHarnessConsoleInputEvent) {
				if event.lifetime != setup.decoder.lifetime {
					t.Fatal("decoded event lost its input lifetime")
				}
				setup.receive(event)
				observed := *event
				observed.lifetime = nil
				events = append(events, observed)
			})
		}
		if !slices.Equal(events, wantEvents) {
			t.Fatalf("parts %q gave gestures %+v", parts, events)
		}
		if setup.view.frame.draft != wantDraft || setup.view.frame.draftCursor != wantCursor {
			t.Fatalf("parts %q gave draft %q at %d", parts, setup.view.frame.draft, setup.view.frame.draftCursor)
		}
		setup.checkIntents(t,
			urHarnessConsoleIntent{kind: urHarnessIntentScroll, direction: -1},
			urHarnessConsoleIntent{kind: urHarnessIntentScroll, direction: 1},
			urHarnessConsoleIntent{kind: urHarnessIntentPrompt, text: wantDraft, cursor: wantCursor},
		)
	}
	check([]string{stream})
	oneByteReads := make([]string, 0, len(stream))
	for at := range len(stream) {
		check([]string{stream[:at], stream[at:]})
		oneByteReads = append(oneByteReads, stream[at:at+1])
	}
	check(oneByteReads)
}

// Holds a fragmented scalar across reads without publishing a temporary glyph or advancing the cursor.
func TestUrHarnessConsoleInputWaitsForCompleteScalar(t *testing.T) {
	setup := newTestUrHarnessConsoleInput("aZ", 1, 8)
	text := "界"
	for at := range len(text) - 1 {
		setup.feed(text[at : at+1])
		if setup.view.frame.draft != "aZ" || setup.view.frame.draftCursor != 1 {
			t.Fatalf("partial scalar edited draft %+v", setup.view.frame)
		}
	}
	setup.feed(text[len(text)-1:])
	setup.feed("\xf4\xbf")
	if setup.view.frame.draft != "a界Z" || setup.view.frame.draftCursor != 2 {
		t.Fatalf("decoded draft %+v", setup.view.frame)
	}
	setup.checkIntents(t)
}

// Only a still-solitary Escape can be resolved, exactly once, by its own decision.
func TestUrHarnessConsoleInputExpiresOnlyCurrentEscape(t *testing.T) {
	setup := newTestUrHarnessConsoleInput("held", 2, 8)
	setup.view.focus = urHarnessFocusEditor
	setup.feed("\x1b")
	first := setup.decoder.escape
	setup.feed("[A")
	setup.feed("\x1b")
	second := setup.decoder.escape
	if first == nil || second == nil || first == second {
		t.Fatal("the separate Escape decisions are unavailable")
	}
	setup.decoder.expireEscape(first, setup.receive)
	if setup.view.focus != urHarnessFocusEditor {
		t.Fatal("a prior decision resolved the next Escape")
	}
	setup.decoder.expireEscape(second, setup.receive)
	if setup.view.focus != urHarnessFocusPrompt || setup.view.frame.draft != "held" || setup.view.frame.draftCursor != 2 {
		t.Fatalf("solitary Escape left %+v", setup.view)
	}
	setup.view.focus = urHarnessFocusSearch
	setup.decoder.expireEscape(second, setup.receive)
	setup.feed("\x1b")
	partial := setup.decoder.escape
	setup.feed("[")
	setup.decoder.expireEscape(partial, setup.receive)
	if setup.view.focus != urHarnessFocusSearch {
		t.Fatal("a consumed or incomplete Escape decision moved focus")
	}
	setup.decoder.close()
	fresh := newTestUrHarnessConsoleInput("next", 1, 8)
	fresh.view.focus = urHarnessFocusEditor
	fresh.feed("\x1b")
	fresh.decoder.expireEscape(partial, fresh.receive)
	setup.decoder.expireEscape(partial, setup.receive)
	if fresh.view.focus != urHarnessFocusEditor || setup.view.focus != urHarnessFocusSearch {
		t.Fatal("an expired input lifetime affected a view")
	}
	fresh.decoder.expireEscape(fresh.decoder.escape, fresh.receive)
	if fresh.view.focus != urHarnessFocusPrompt || fresh.view.frame.draft != "next" {
		t.Fatal("the fresh lifetime could not resolve its own Escape")
	}
	setup.checkIntents(t)
	fresh.checkIntents(t)
}

// Unsupported control strings and overlong sequences consume their own payload before valid input resumes.
func TestUrHarnessConsoleInputConsumesUnsupportedControls(t *testing.T) {
	setup := newTestUrHarnessConsoleInput("held", 2, 8)
	parts := []string{
		"\x1b", "]caption", "\r\x04\x03\x08\x7f\x1b[3~", "\x1b", "\\",
		"\x1bPdevice", "\x07\r\x04\x03", "\x1b", "\\",
		"\x1b[", strings.Repeat("1;", 4096), "\r\x04\x08\x7f", "x",
		"\x9dmore", "\r\x04\x03", "\x9c",
		"\x1bO3~", "\x9b3~", "\u009b3~", "\x1b[3;2~", "\x1b[1\x1b[3~",
	}
	for i, part := range parts {
		setup.feed(part)
		if setup.view.frame.draft != "held" || setup.view.frame.draftCursor != 2 || setup.decoder.lifetime.closed || len(setup.intents) != 0 {
			t.Fatalf("unsupported control part %d affected the view", i)
		}
	}
	setup.feed("!\r")
	if setup.view.frame.draft != "he!ld" {
		t.Fatalf("fresh input left draft %q", setup.view.frame.draft)
	}
	setup.checkIntents(t, urHarnessConsoleIntent{kind: urHarnessIntentPrompt, text: "he!ld", cursor: 3})
}

// Recognizes raw and encoded C1 terminators only at the boundary of the corresponding encoding.
func TestUrHarnessConsoleInputKeepsUtf8InsideStringControls(t *testing.T) {
	for _, c := range []struct {
		open  string
		body  string
		close string
	}{
		{open: "\x9d", body: "Ü\r\x04", close: "\x9c"},
		{open: "\u0090", body: "Ü\x9c\r\x04\x07", close: "\u009c"},
	} {
		setup := newTestUrHarnessConsoleInput("held", 4, 8)
		framed := c.open + c.body + c.close
		for i := range len(framed) {
			setup.feed(framed[i : i+1])
			if setup.view.frame.draft != "held" || setup.decoder.lifetime.closed || len(setup.intents) != 0 {
				t.Fatalf("byte %d of %q acted before independent input", i, framed)
			}
		}
		setup.feed("!\r")
		setup.checkIntents(t, urHarnessConsoleIntent{kind: urHarnessIntentPrompt, text: "held!", cursor: 5})
	}
}

// The raw paste byte budget excludes framing and applies before any text normalization.
func TestUrHarnessConsoleInputChecksPasteBytesBeforeEditing(t *testing.T) {
	for _, c := range []struct {
		body  string
		limit int
		want  string
	}{
		{body: "界", limit: 3, want: "a界Z"},
		{body: "\x03界", limit: 3, want: "aZ"},
		{body: "1234\r\x04\x03", limit: 3, want: "aZ"},
		{body: "a\u202eb", limit: 2, want: "aZ"},
		{body: "valid\xff", limit: 12, want: "aZ"},
		{body: "x\x1b[20x", limit: 16, want: "ax[20xZ"},
	} {
		setup := newTestUrHarnessConsoleInput("aZ", 1, c.limit)
		setup.view.focus = urHarnessFocusTakeover
		setup.view.selection = urHarnessConsoleChoiceId{subject: "request", choice: "candidate"}
		selection := setup.view.selection
		setup.feed("\x1b[200~")
		for i := range len(c.body) {
			setup.feed(c.body[i : i+1])
			if setup.view.frame.draft != "aZ" || len(setup.intents) != 0 {
				t.Fatalf("body %q affected the view before its end", c.body)
			}
			if cap(setup.decoder.paste) > c.limit {
				t.Fatalf("body %q allocated %d bytes with limit %d", c.body, cap(setup.decoder.paste), c.limit)
			}
		}
		for i := range len(urHarnessPasteEnd) {
			setup.feed(urHarnessPasteEnd[i : i+1])
			if i+1 < len(urHarnessPasteEnd) && setup.view.frame.draft != "aZ" {
				t.Fatalf("body %q applied during a partial end marker", c.body)
			}
		}
		if setup.view.frame.draft != c.want || setup.view.frame.draftCursor != utf8.RuneCountInString(c.want)-1 ||
			setup.view.focus != urHarnessFocusTakeover || setup.view.selection != selection || setup.decoder.lifetime.closed {
			t.Fatalf("body %q gave view %+v, expected draft %q and retained focus", c.body, setup.view, c.want)
		}
		setup.checkIntents(t)
		setup.feed("\x03")
		if setup.view.frame.draft != "" || setup.view.selection != selection {
			t.Fatal("a real separate Ctrl-C did not clear only the draft")
		}
	}
}

// Ends any incomplete paste or sequence without manufacturing a keyboard gesture.
func TestUrHarnessConsoleInputClosesPartialFrames(t *testing.T) {
	for _, complete := range []string{
		"\x1b[200~界\r\n\x03\x04" + urHarnessPasteEnd,
		"\x1b[D",
		"\x1b[3~",
		"界",
		"\x1b]name\r\x04\x1b\\",
	} {
		for at := 1; at < len(complete); at++ {
			setup := newTestUrHarnessConsoleInput("aZ", 1, 12)
			setup.view.focus = urHarnessFocusEditor
			setup.feed(complete[:at])
			expiry := setup.decoder.escape
			setup.decoder.close()
			setup.decoder.expireEscape(expiry, setup.receive)
			setup.feed(complete[at:] + "\r\x04")
			if !setup.decoder.lifetime.closed || setup.view.frame.draft != "aZ" ||
				setup.view.frame.draftCursor != 1 || setup.view.focus != urHarnessFocusEditor {
				t.Fatalf("partial %q of %q altered %+v", complete[:at], complete, setup.view)
			}
			setup.checkIntents(t)
		}
	}
}

// Edits either side of the rune cursor in the prompt and full-screen editor.
func TestUrHarnessConsoleInputDeletesDraftRunes(t *testing.T) {
	for _, focus := range []urHarnessConsoleFocus{urHarnessFocusPrompt, urHarnessFocusEditor} {
		for _, c := range []struct {
			draft      string
			cursor     int
			keys       string
			wantDraft  string
			wantCursor int
		}{
			{draft: "a界𝄞z", cursor: 2, keys: "\x7f", wantDraft: "a𝄞z", wantCursor: 1},
			{draft: "a界𝄞z", cursor: 2, keys: "\x1b[3~", wantDraft: "a界z", wantCursor: 2},
			{draft: "a界\nz", cursor: 3, keys: "\x08", wantDraft: "a界z", wantCursor: 2},
			{draft: "e\u0301z", cursor: 1, keys: "\x1b[3~", wantDraft: "ez", wantCursor: 1},
			{draft: "界", cursor: 0, keys: "\x08", wantDraft: "界", wantCursor: 0},
			{draft: "界", cursor: 1, keys: "\x1b[3~", wantDraft: "界", wantCursor: 1},
			{keys: "\x7f\x1b[3~"},
		} {
			setup := newTestUrHarnessConsoleInput(c.draft, c.cursor, 8)
			if focus == urHarnessFocusEditor {
				setup.feed("\x07")
			}
			setup.feed(c.keys)
			if setup.view.focus != focus || setup.view.frame.draft != c.wantDraft || setup.view.frame.draftCursor != c.wantCursor {
				t.Fatalf("focus %d with %q at %d and keys %q gave %+v", focus, c.draft, c.cursor, c.keys, setup.view)
			}
			setup.checkIntents(t)
			if focus == urHarnessFocusEditor {
				setup.feed("\x1b")
				setup.decoder.expireEscape(setup.decoder.escape, setup.receive)
			}
			setup.feed("\t")
			setup.checkIntents(t, urHarnessConsoleIntent{kind: urHarnessIntentComplete, text: c.wantDraft, cursor: c.wantCursor})
		}
	}
}

// Backspace requests the shortened query and clears the selection while keeping the draft.
func TestUrHarnessConsoleInputBackspaceRefinesSearch(t *testing.T) {
	setup := newTestUrHarnessConsoleInput("held界", 2, 8)
	view := &setup.view
	setup.feed("\x12a界")
	setup.checkIntents(t,
		urHarnessConsoleIntent{kind: urHarnessIntentSearch},
		urHarnessConsoleIntent{kind: urHarnessIntentSearch, text: "a"},
		urHarnessConsoleIntent{kind: urHarnessIntentSearch, text: "a界"},
	)
	choice := urHarnessConsoleChoiceId{subject: "run", choice: "match"}
	view.search = urHarnessConsoleSearchResults{
		query: "a界",
		rows:  []urHarnessConsoleChoice{{id: choice, text: "matched prompt"}},
	}
	setup.feed("\x1b[B\x1b[3~")
	if view.query != "a界" || view.selection != choice {
		t.Fatalf("forward Delete at the end of the query gave %+v", view)
	}
	setup.checkIntents(t)
	setup.feed("\x7f")
	setup.checkIntents(t, urHarnessConsoleIntent{kind: urHarnessIntentSearch, text: "a"})
	if view.query != "a" || view.selection != (urHarnessConsoleChoiceId{}) {
		t.Fatalf("Backspace left the wrong query or result selection %+v", view)
	}
	setup.feed("\x1b[B\r\x08\x7f\x1b[3~")
	setup.checkIntents(t, urHarnessConsoleIntent{kind: urHarnessIntentSearch})
	if view.focus != urHarnessFocusSearch || view.query != "" || view.selection != (urHarnessConsoleChoiceId{}) ||
		view.frame.draft != "held界" || view.frame.draftCursor != 2 {
		t.Fatalf("deleting the search query gave %+v", view)
	}
}

// Deletion keeps the draft and selection while focus is on a read-only region.
func TestUrHarnessConsoleInputKeepsDraftInReadOnlyFocus(t *testing.T) {
	for _, focus := range []urHarnessConsoleFocus{urHarnessFocusHistory, urHarnessFocusPills, urHarnessFocusTakeover} {
		setup := newTestUrHarnessConsoleInput("a界z", 1, 8)
		view := &setup.view
		view.focus = focus
		view.selection = urHarnessConsoleChoiceId{subject: "console", choice: "highlighted"}
		selection := view.selection
		setup.feed("\x7f\x08\x1b[3~")
		if view.focus != focus || view.selection != selection || view.frame.draft != "a界z" || view.frame.draftCursor != 1 {
			t.Fatalf("deletion in focus %d gave %+v", focus, view)
		}
		setup.checkIntents(t)
	}
}

// Detach yields once and closes input before the remaining keystrokes can act.
func TestUrHarnessConsoleInputDetachesOnce(t *testing.T) {
	for _, draft := range []string{"", "held draft"} {
		setup := newTestUrHarnessConsoleInput(draft, 0, 20)
		setup.view.focus = urHarnessFocusTakeover
		setup.decoder.feed([]byte("\x04\r\x03"), func(event *urHarnessConsoleInputEvent) {
			setup.receive(event)
			if !setup.decoder.lifetime.closed {
				t.Error("the detach request did not close the input lifetime")
			}
		})
		setup.feed("\x04\r\x03")
		if setup.view.frame.draft != draft || setup.view.focus != urHarnessFocusTakeover {
			t.Fatalf("detach altered the draft or its focus %+v", setup.view)
		}
		setup.checkIntents(t, urHarnessConsoleIntent{kind: urHarnessIntentDetach, text: draft})
	}
}

// Deferred ordinary input from an old decoder cannot edit or choose in a replacement view.
func TestUrHarnessConsoleInputRejectsDeferredInputFromAnotherView(t *testing.T) {
	old := newTestUrHarnessConsoleInput("old", 3, 20)
	var deferred []*urHarnessConsoleInputEvent
	old.decoder.feed([]byte("\r\x1b[200~old body"+urHarnessPasteEnd), func(event *urHarnessConsoleInputEvent) {
		deferred = append(deferred, event)
	})
	if len(deferred) != 2 {
		t.Fatalf("expected two deferred events, got %+v", deferred)
	}
	fresh := newTestUrHarnessConsoleInput("fresh", 5, 20)
	fresh.view.focus = urHarnessFocusTakeover
	fresh.view.activePill = urHarnessConsoleChoiceId{subject: "console", choice: "Needs you"}
	target := urHarnessConsoleChoiceId{subject: "new request", choice: "allow"}
	fresh.view.pills = []urHarnessConsoleChoice{{id: fresh.view.activePill}}
	fresh.view.selection = target
	fresh.view.takeover = urHarnessConsoleTakeover{
		pill: fresh.view.activePill,
		rows: []urHarnessConsoleChoice{{id: target}},
	}
	for _, event := range deferred {
		fresh.receive(event)
	}
	old.decoder.close()
	for _, event := range deferred {
		old.receive(event)
		fresh.receive(event)
	}
	if fresh.view.frame.draft != "fresh" || old.view.frame.draft != "old" {
		t.Fatalf("deferred input changed drafts %q and %q", old.view.frame.draft, fresh.view.frame.draft)
	}
	old.checkIntents(t)
	fresh.checkIntents(t)
	fresh.feed("\r")
	fresh.checkIntents(t, urHarnessConsoleIntent{kind: urHarnessIntentChoose, target: target})
}

// A delivery can select once during its synchronous receive and cannot later retarget within the same view.
func TestUrHarnessConsoleInputConsumesEnterDuringDelivery(t *testing.T) {
	setup := newTestUrHarnessConsoleInput("draft", 2, 20)
	view := &setup.view
	pill := urHarnessConsoleChoiceId{subject: "console", choice: "Needs you"}
	first := urHarnessConsoleChoiceId{subject: "one", choice: "allow"}
	second := urHarnessConsoleChoiceId{subject: "two", choice: "allow"}
	view.pills = []urHarnessConsoleChoice{{id: pill}}
	view.takeover = urHarnessConsoleTakeover{pill: pill, initial: first,
		rows: []urHarnessConsoleChoice{{id: first}, {id: second}}}
	setup.feed("\x1b[B\r")
	setup.checkIntents(t, urHarnessConsoleIntent{kind: urHarnessIntentOpenPill, target: pill})
	var deferred *urHarnessConsoleInputEvent
	setup.decoder.feed([]byte("\r"), func(event *urHarnessConsoleInputEvent) {
		deferred = event
	})
	if deferred == nil {
		t.Fatal("the decoder did not deliver Enter")
	}
	setup.feed("\x1b[B")
	setup.receive(deferred)
	setup.checkIntents(t)
	setup.decoder.feed([]byte("\r"), func(event *urHarnessConsoleInputEvent) {
		setup.receive(deferred)
		setup.receive(event)
		setup.receive(event)
	})
	setup.checkIntents(t, urHarnessConsoleIntent{kind: urHarnessIntentChoose, target: second})
}

// Clearing the held draft from every focus preserves the search, selection and pending row.
func TestUrHarnessConsoleInputClearsOnlyTheDraft(t *testing.T) {
	for _, focus := range []urHarnessConsoleFocus{
		urHarnessFocusPrompt, urHarnessFocusHistory, urHarnessFocusPills, urHarnessFocusSearch, urHarnessFocusTakeover, urHarnessFocusEditor,
	} {
		for _, draft := range []string{"", "held draft"} {
			setup := newTestUrHarnessConsoleInput(draft, len(draft), 20)
			view := &setup.view
			view.focus = focus
			view.query = "query"
			view.selection = urHarnessConsoleChoiceId{subject: "run", choice: "child"}
			view.activePill = urHarnessConsoleChoiceId{subject: "console", choice: "Stop"}
			view.takeover = urHarnessConsoleTakeover{
				pill: view.activePill,
				rows: []urHarnessConsoleChoice{{id: view.selection, text: "pending fixture row"}},
			}
			selection, pill := view.selection, view.activePill
			setup.feed("\x03")
			if view.frame.draft != "" || view.frame.draftCursor != 0 || view.focus != focus ||
				view.query != "query" || view.selection != selection || view.activePill != pill ||
				len(view.takeover.rows) != 1 || view.takeover.rows[0].id != selection {
				t.Fatalf("clear in focus %d altered unrelated state %+v", focus, view)
			}
			setup.checkIntents(t)
			setup.feed("\x1b")
			setup.decoder.expireEscape(setup.decoder.escape, setup.receive)
			if view.focus != urHarnessFocusPrompt || view.frame.draft != "" ||
				len(view.takeover.rows) != 1 || view.takeover.rows[0].id != selection {
				t.Fatalf("Escape in focus %d revived a cleared draft or changed the pending row %+v", focus, view)
			}
			setup.checkIntents(t)
		}
	}
}

// An Enter follows the current focus, and search recall is distinct from prompt submission.
func TestUrHarnessConsoleInputEntersOnlyFocusedTarget(t *testing.T) {
	for _, running := range []bool{false, true} {
		setup := newTestUrHarnessConsoleInput("", 0, 32)
		setup.view.frame.running = running
		setup.feed("\r\n")
		setup.checkIntents(t)
		setup.feed(" \r")
		setup.checkIntents(t, urHarnessConsoleIntent{kind: urHarnessIntentPrompt, text: " ", cursor: 1})
		setup.feed("\x03draft\r\n")
		setup.checkIntents(t, urHarnessConsoleIntent{kind: urHarnessIntentPrompt, text: "draft", cursor: 5})
		if setup.view.frame.draft != "draft" || setup.view.frame.running != running {
			t.Fatal("the request assumed acknowledgment or changed the run")
		}
	}

	setup := newTestUrHarnessConsoleInput("original", 3, 32)
	view := &setup.view
	view.history = []urHarnessConsoleChoice{{id: urHarnessConsoleChoiceId{subject: "session", choice: "older"}, text: "earlier draft"}}
	view.search = urHarnessConsoleSearchResults{
		rows: []urHarnessConsoleChoice{{id: urHarnessConsoleChoiceId{subject: "session", choice: "visible result"}, text: "pasted\r\nresult"}},
	}
	setup.feed("\x1b[A\r")
	if view.focus != urHarnessFocusHistory || view.frame.draft != "original" {
		t.Fatal("History Enter changed the editor or submitted the preview")
	}
	setup.checkIntents(t)
	setup.feed("\x12\r")
	setup.checkIntents(t, urHarnessConsoleIntent{kind: urHarnessIntentSearch})
	if view.focus != urHarnessFocusSearch || view.frame.draft != "original" {
		t.Fatal("unselected search Enter changed the prompt")
	}
	setup.feed("query\x1b[B\r")
	setup.checkIntents(t,
		urHarnessConsoleIntent{kind: urHarnessIntentSearch, text: "q"},
		urHarnessConsoleIntent{kind: urHarnessIntentSearch, text: "qu"},
		urHarnessConsoleIntent{kind: urHarnessIntentSearch, text: "que"},
		urHarnessConsoleIntent{kind: urHarnessIntentSearch, text: "quer"},
		urHarnessConsoleIntent{kind: urHarnessIntentSearch, text: "query"},
	)
	if view.focus != urHarnessFocusSearch || view.frame.draft != "original" {
		t.Fatal("a result for an earlier query became selectable")
	}
	view.search.query = view.query
	setup.feed("\x1b[B\r")
	setup.checkIntents(t)
	if view.focus != urHarnessFocusPrompt || view.frame.draft != "pasted\nresult" || view.frame.draftCursor != 13 {
		t.Fatalf("visible match did not become editable %+v", view)
	}
	setup.feed("\r")
	setup.checkIntents(t, urHarnessConsoleIntent{kind: urHarnessIntentPrompt, text: "pasted\nresult", cursor: 13})
	setup.feed("\x07\r")
	setup.checkIntents(t)
	if view.focus != urHarnessFocusEditor || view.frame.draft != "pasted\nresult" {
		t.Fatal("editor Enter got an implicit save or submit meaning")
	}
}

// A pill opens only its own takeover and a Stop choice names the exact current run and target.
func TestUrHarnessConsoleInputKeepsStopBoundToItsRun(t *testing.T) {
	setup := newTestUrHarnessConsoleInput("draft", 2, 32)
	view := &setup.view
	stop := urHarnessConsoleChoiceId{subject: "console", choice: "Stop"}
	allA := urHarnessConsoleChoiceId{subject: "run-a", choice: "all"}
	allB := urHarnessConsoleChoiceId{subject: "run-b", choice: "all"}
	child := urHarnessConsoleChoiceId{subject: "run-b", choice: "agent-9"}
	view.pills = []urHarnessConsoleChoice{{id: stop}}
	view.takeover = urHarnessConsoleTakeover{pill: stop, initial: allA, rows: []urHarnessConsoleChoice{{id: allA}}}
	setup.feed("\x1b[B\r")
	setup.checkIntents(t, urHarnessConsoleIntent{kind: urHarnessIntentOpenPill, target: stop})
	if view.focus != urHarnessFocusTakeover || view.selection != allA {
		t.Fatalf("Stop opens with the owner's initial target, got %+v", view)
	}
	setup.feed("\r")
	setup.checkIntents(t, urHarnessConsoleIntent{kind: urHarnessIntentChoose, target: allA})

	view.takeover = urHarnessConsoleTakeover{pill: stop, initial: allB, rows: []urHarnessConsoleChoice{{id: allB}, {id: child}}}
	setup.feed("\r")
	setup.checkIntents(t)
	if view.selection != allA {
		t.Fatal("a replacement run acquired the old all-run selection")
	}
	setup.feed("\x1b[B\x1b[B\r")
	setup.checkIntents(t, urHarnessConsoleIntent{kind: urHarnessIntentChoose, target: child})
	view.takeover.rows = []urHarnessConsoleChoice{{id: allB}}
	setup.feed("\r")
	setup.checkIntents(t)
	if view.selection != child {
		t.Fatal("a removed child's selection silently promoted to the all-run target")
	}
	setup.feed("\x1b[A\r")
	setup.checkIntents(t, urHarnessConsoleIntent{kind: urHarnessIntentChoose, target: allB})
}

// An approval choice follows an exact available request and its local decision permission.
func TestUrHarnessConsoleInputRefusesReplacedOrDeviceOnlyChoices(t *testing.T) {
	setup := newTestUrHarnessConsoleInput("draft", 1, 20)
	view := &setup.view
	pill := urHarnessConsoleChoiceId{subject: "console", choice: "Needs you"}
	previous := urHarnessConsoleChoiceId{subject: "request-1", choice: "allow"}
	current := urHarnessConsoleChoiceId{subject: "request-2", choice: "allow"}
	view.pills = []urHarnessConsoleChoice{{id: pill}}
	view.takeover = urHarnessConsoleTakeover{pill: pill, initial: previous,
		rows: []urHarnessConsoleChoice{{id: previous, text: "Allow"}}}
	setup.feed("\x1b[B\r")
	setup.checkIntents(t, urHarnessConsoleIntent{kind: urHarnessIntentOpenPill, target: pill})
	setup.feed("\r")
	setup.checkIntents(t, urHarnessConsoleIntent{kind: urHarnessIntentChoose, target: previous})

	view.takeover.rows = []urHarnessConsoleChoice{{id: current, text: "Allow", deviceOnly: true}}
	setup.feed("\r\x1b[B\r")
	setup.checkIntents(t)
	if view.selection != current {
		t.Fatal("navigation did not select the current device-only row")
	}
	view.takeover.rows = []urHarnessConsoleChoice{{id: current, text: "Allow", disabled: true}}
	setup.feed("\r")
	setup.checkIntents(t)
	view.takeover.rows = []urHarnessConsoleChoice{{id: current, text: "Allow"}, {id: current, text: "Allow"}}
	setup.feed("\r")
	setup.checkIntents(t)
	view.takeover.rows = []urHarnessConsoleChoice{{id: current, text: "Allow"}}
	setup.feed("\r")
	setup.checkIntents(t, urHarnessConsoleIntent{kind: urHarnessIntentChoose, target: current})
}

// A retained takeover cache can yield a choice only with its current eligible parent pill.
func TestUrHarnessConsoleInputRequiresCurrentTakeoverPill(t *testing.T) {
	for _, pillName := range []string{"Needs you", "Stop"} {
		setup := newTestUrHarnessConsoleInput("draft", 1, 20)
		view := &setup.view
		pill := urHarnessConsoleChoiceId{subject: "console", choice: pillName}
		target := urHarnessConsoleChoiceId{subject: "owner supplied subject", choice: "exact target"}
		view.pills = []urHarnessConsoleChoice{{id: pill}}
		view.takeover = urHarnessConsoleTakeover{pill: pill, initial: target, rows: []urHarnessConsoleChoice{{id: target}}}
		setup.feed("\x1b[B\r")
		setup.checkIntents(t, urHarnessConsoleIntent{kind: urHarnessIntentOpenPill, target: pill})
		view.pills = nil
		setup.feed("\r")
		setup.checkIntents(t)
		view.pills = []urHarnessConsoleChoice{{id: pill, disabled: true}}
		setup.feed("\r")
		setup.checkIntents(t)
		view.pills = []urHarnessConsoleChoice{{id: pill}, {id: pill}}
		setup.feed("\r")
		setup.checkIntents(t)
		view.pills = []urHarnessConsoleChoice{{id: pill}}
		setup.feed("\r")
		setup.checkIntents(t, urHarnessConsoleIntent{kind: urHarnessIntentChoose, target: target})
	}
}

// Search, completion and editor gestures preserve the ownership of the original editable draft.
func TestUrHarnessConsoleInputKeepsDraftAcrossNavigation(t *testing.T) {
	setup := newTestUrHarnessConsoleInput("aZ", 1, 32)
	view := &setup.view
	view.history = []urHarnessConsoleChoice{
		{id: urHarnessConsoleChoiceId{subject: "run", choice: "newer"}, text: "recent"},
		{id: urHarnessConsoleChoiceId{subject: "run", choice: "older"}, text: "older"},
	}
	view.pills = []urHarnessConsoleChoice{
		{id: urHarnessConsoleChoiceId{subject: "console", choice: "Session"}},
		{id: urHarnessConsoleChoiceId{subject: "console", choice: "Model"}},
	}
	setup.feed("\x1b[A\x1b[A")
	if view.focus != urHarnessFocusHistory || view.selection != view.history[1].id {
		t.Fatal("Up did not walk newest-first history")
	}
	setup.feed("\x1b[B\x1b[B\x1b[B\x1b[C")
	if view.focus != urHarnessFocusPills || view.selection != view.pills[1].id {
		t.Fatal("Down and Right did not walk into the pill strip")
	}
	setup.feed("\x1b[A\t")
	setup.checkIntents(t, urHarnessConsoleIntent{kind: urHarnessIntentComplete, text: "aZ", cursor: 1})
	setup.feed("\x12界\x1b[5~")
	setup.checkIntents(t,
		urHarnessConsoleIntent{kind: urHarnessIntentSearch},
		urHarnessConsoleIntent{kind: urHarnessIntentSearch, text: "界"},
		urHarnessConsoleIntent{kind: urHarnessIntentScroll, direction: -1},
	)
	if view.focus != urHarnessFocusSearch || view.frame.draft != "aZ" || view.query != "界" {
		t.Fatal("search text altered the editable draft")
	}
	setup.feed("\x07e\x1b\r")
	if view.focus != urHarnessFocusEditor || view.frame.draft != "ae\nZ" || view.frame.draftCursor != 3 {
		t.Fatalf("editor did not edit the same draft %+v", view)
	}
	setup.feed("\x1b")
	setup.decoder.expireEscape(setup.decoder.escape, setup.receive)
	if view.focus != urHarnessFocusPrompt || view.frame.draft != "ae\nZ" || view.frame.draftCursor != 3 {
		t.Fatal("Escape did not preserve the edited draft")
	}
	setup.checkIntents(t)
}
