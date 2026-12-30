// Exercises the full welcome and explicit local replay through pure Console fixtures.

package cli

import (
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// One logical fixture entry, either the local guide or a supplied printable line.
type testUrHarnessConsoleGuideEntry struct {
	guide bool
	text  string
}

// Owns the local transcript for one explicit full-guide fixture and its input lifetime.
type testUrHarnessConsoleGuide struct {
	input   *testUrHarnessConsoleInput
	entries []testUrHarnessConsoleGuideEntry
}

// Opens the fixture with one welcome and preserves the supplied prompt and cursor.
func newTestUrHarnessConsoleGuide(draft string, cursor int) *testUrHarnessConsoleGuide {
	return &testUrHarnessConsoleGuide{
		input:   newTestUrHarnessConsoleInput(draft, cursor, 128),
		entries: []testUrHarnessConsoleGuideEntry{{guide: true}},
	}
}

// Formats the current entries at the requested width without changing the fixture.
func (self *testUrHarnessConsoleGuide) document(columns int) string {
	var document strings.Builder
	for _, entry := range self.entries {
		if entry.guide {
			document.WriteString(urHarnessConsoleGuideDocument(columns))
		} else {
			document.WriteString(entry.text)
		}
	}
	return document.String()
}

// Handles a current prompt request inside the decoder callback, before collecting other intents.
func (self *testUrHarnessConsoleGuide) receive(event *urHarnessConsoleInputEvent) {
	intent := self.input.view.apply(event)
	switch {
	case intent.kind == urHarnessIntentPrompt && intent.text == "/guide":
		self.entries = append(self.entries, testUrHarnessConsoleGuideEntry{guide: true})
		self.input.view.frame.draft = ""
		self.input.view.frame.draftCursor = 0
	case intent.kind != urHarnessIntentNone:
		self.input.intents = append(self.input.intents, intent)
	}
}

// Delivers bytes synchronously through the existing input fixture.
func (self *testUrHarnessConsoleGuide) feed(text string) {
	self.input.decoder.feed([]byte(text), self.receive)
}

// Both signed design blocks have the same bytes, including the final line feed.
func TestUrHarnessConsoleGuideKeepsSignedWideText(t *testing.T) {
	const wantDigest = "41f71a6bcb8aa00ff0011b3cc101117c50d33d06e6b1467b76ee85b2d67eab8f"
	for _, columns := range []int{132, 160} {
		document := urHarnessConsoleGuideDocument(columns)
		if got := fmt.Sprintf("%x", sha256.Sum256([]byte(document))); len(document) != 1358 || got != wantDigest {
			t.Fatalf("at %d columns got %d bytes with digest %s", columns, len(document), got)
		}
	}
}

// Each signed row stays intact if it fits or reflows in its original reading order.
func TestUrHarnessConsoleGuideReflowsInReadingOrder(t *testing.T) {
	wideRows := strings.Split(strings.TrimSuffix(urHarnessConsoleGuideDocument(132), "\n"), "\n")
	for _, columns := range []int{131, 120, 80, 64, 63, 40, 32} {
		document := urHarnessConsoleGuideDocument(columns)
		if !strings.HasSuffix(document, "\n") {
			t.Fatalf("at %d columns the document has no final line feed", columns)
		}
		rows := strings.Split(strings.TrimSuffix(document, "\n"), "\n")
		nextRow := func() string {
			t.Helper()
			if len(rows) == 0 {
				t.Fatalf("at %d columns the document ended early", columns)
			}
			row := rows[0]
			rows = rows[1:]
			if urHarnessConsoleColumns(row) > columns {
				t.Fatalf("row %q exceeds %d columns", row, columns)
			}
			return row
		}
		for _, wideRow := range wideRows {
			if urHarnessConsoleColumns(wideRow) <= columns {
				if row := nextRow(); row != wideRow {
					t.Fatalf("at %d columns got %q, want unchanged row %q", columns, row, wideRow)
				}
				continue
			}
			remaining := strings.Join(strings.Fields(wideRow), " ")
			for remaining != "" {
				row := nextRow()
				// two spaces part a topic from its explanation and that from its place
				rest, found := strings.CutPrefix(remaining, strings.Join(strings.Fields(row), " "))
				if row == "" || !found || strings.TrimRight(row, " ") != row || (rest != "" && rest[0] != ' ') {
					t.Fatalf("at %d columns row %q does not continue %q", columns, row, remaining)
				}
				// where there is room, the topics have a column of their own
				isTopic, inTable := strings.HasPrefix(wideRow, "  "), 64 <= columns
				isFirst := remaining == strings.Join(strings.Fields(wideRow), " ")
				switch {
				case isTopic && inTable && isFirst && (!strings.HasPrefix(row, wideRow[:28]) || row[29] != ' ' || row[30] == ' '),
					isTopic && inTable && !isFirst && (strings.TrimSpace(row[:30]) != "" || row[30] == ' '),
					(!isTopic || !inTable) && strings.TrimSpace(row) != row:
					t.Fatalf("at %d columns row %q is out of its column", columns, row)
				}
				remaining = strings.TrimPrefix(rest, " ")
			}
		}
		if len(rows) != 0 {
			t.Fatalf("at %d columns got extra rows %q", columns, rows)
		}
		for _, unit := range []string{
			"Model › Add a mentor", "Harness, Agents, @name", "Your yes comes first", "Your files", "Your own commands", "↓ pills",
			"Esc prompt", "Ctrl-C clear", "Ctrl-R search", "Ctrl-D leave",
		} {
			if !strings.Contains(document, unit) {
				t.Fatalf("at %d columns split %q", columns, unit)
			}
		}
		if strings.Count(document, "built in") != 3 {
			t.Fatalf("at %d columns split a built-in destination or topic", columns)
		}
	}
}

// The welcome tells how to work with tools: what to ask for, what waits for a yes, where the files are, how to run a
// command oneself and where help is, each row whole at the 120 columns of a wide terminal. The short one says it in a line.
func TestUrHarnessConsoleGuideTellsHowToWorkWithTools(t *testing.T) {
	_, tools, found := strings.Cut(urHarnessConsoleFullGuide, "\nSay what you want done, and your agent picks the tools\n\n")
	tools, _, closed := strings.Cut(tools, "\n\n")
	rows := strings.Split(tools, "\n")
	if !found || !closed || len(rows) != 5 {
		t.Fatalf("the tools have the rows %q", rows)
	}
	for i, want := range []string{"What did we spend", "Needs you", "/evs/house", "ur bash", "ur -h"} {
		if columns := urHarnessConsoleColumns(rows[i]); !strings.Contains(rows[i], want) || 120 < columns {
			t.Errorf("row %d has %d columns and no %q: %q", i, columns, want, rows[i])
		}
	}
	short := strings.Split(strings.TrimSuffix(urHarnessConsoleShortGuide, "\n"), "\n")
	if len(short) != 2 || !strings.HasSuffix(short[0], "/guide") {
		t.Fatalf("the short welcome is %q", short)
	}
	for _, row := range short {
		if columns := urHarnessConsoleColumns(row); 80 < columns {
			t.Errorf("a short row has %d columns: %q", columns, row)
		}
	}
}

// /guide shows the welcome in the session's text at the terminal's own width, whatever console.guide says.
func TestUrHarnessConsoleGuideShowsAgainAtTheWidth(t *testing.T) {
	for _, columns := range []int{40, 80, 120, 160} {
		transcript := &urHarnessConsoleTranscript{data: make([]byte, 0, 8192)}
		view := &urHarnessView{agent: &sidecar.HarnessAgentReply{}, renderer: sidecar.NewHarnessTerminalRenderer(&sidecar.HarnessTerminalRendererArgs{Out: transcript})}
		screen := &urHarnessLiveScreen{view: view, settings: defaultUrHarnessConsoleSettings(), shortGuide: true, transcript: transcript}
		first := strings.Join(screen.layout(urHarnessConsoleSize{columns: columns, rows: 64}).rows, "\n")
		if !strings.Contains(first, "it asks before it mails someone new") && columns != 40 || strings.Contains(first, "Mix and match models") {
			t.Errorf("at %d columns the short welcome is %q", columns, first)
		}
		if err := screen.submit(t.Context(), "/guide"); err != nil {
			t.Fatal(err)
		}
		if got := string(transcript.data); got != "\n"+urHarnessConsoleGuideDocument(columns) {
			t.Errorf("at %d columns /guide wrote %q", columns, got)
		}
	}
}

// Repainting, resizing and adding a rendered Harness event preserve the first welcome and draft.
func TestUrHarnessConsoleGuideOpensWithOneWelcome(t *testing.T) {
	setup := newTestUrHarnessConsoleGuide("界Z", 1)
	view := &setup.input.view
	check := func(columns, entries int, suffix string) {
		t.Helper()
		if len(setup.entries) != entries {
			t.Fatalf("got %d transcript entries, want %d", len(setup.entries), entries)
		}
		document := setup.document(columns)
		if want := urHarnessConsoleGuideDocument(columns) + suffix; document != want {
			t.Fatalf("at %d columns got transcript %q, want %q", columns, document, want)
		}
		layout := view.frame.layout(urHarnessConsoleSize{columns: columns, rows: 64}, document)
		visible := strings.Join(layout.rows[:layout.cursorRow-1], "\n")
		if !strings.HasSuffix(visible, strings.TrimSuffix(document, "\n")) {
			t.Fatalf("at %d columns the full transcript is absent from %q", columns, visible)
		}
		if view.focus != urHarnessFocusPrompt || view.frame.draft != "界Z" || view.frame.draftCursor != 1 ||
			layout.cursorColumn != 5 || layout.rows[layout.cursorRow-1] != "> 界Z" {
			t.Fatalf("at %d columns got view %+v and layout %+v", columns, view, layout)
		}
	}
	for _, columns := range []int{80, 80, 32, 132} {
		check(columns, 1, "")
	}

	event := sidecar.NewHarnessEvent(sidecar.HarnessEventCompactionStart)
	if err := event.SetField("reason", "/guide"); err != nil {
		t.Fatal(err)
	}
	var line strings.Builder
	sidecar.NewHarnessTerminalRenderer(&sidecar.HarnessTerminalRendererArgs{Out: &line}).Render(t.Context(), event)
	if !strings.Contains(line.String(), "/guide") {
		t.Fatalf("the supplied event did not render the example text: %q", line.String())
	}
	setup.entries = append(setup.entries, testUrHarnessConsoleGuideEntry{text: line.String()})
	check(132, 2, line.String())
	setup.input.checkIntents(t)
}

// A short frame shows a suffix while the underlying document retains every topic.
func TestUrHarnessConsoleGuideKeepsDocumentBeyondViewport(t *testing.T) {
	const columns = 32
	setup := newTestUrHarnessConsoleGuide("", 0)
	document := setup.document(columns)
	layout := setup.input.view.frame.layout(urHarnessConsoleSize{columns: columns, rows: 4}, document)
	visible := layout.rows[:layout.cursorRow-1]
	lines := strings.Split(strings.TrimSuffix(document, "\n"), "\n")
	if len(visible) == 0 || len(visible) >= len(lines) || !slices.Equal(visible, lines[len(lines)-len(visible):]) {
		t.Fatalf("got transcript viewport %q, want a short suffix of %q", visible, lines)
	}
	for _, topic := range []string{
		"Mentor", "Focus on delivery", "Mix and match models", "Coordinate across harnesses", "Private tools, built in",
		"Just ask", "Your yes comes first", "Your files", "Your own commands", "Tools and help",
	} {
		if !strings.Contains(document, topic) {
			t.Fatalf("the underlying document lost %q", topic)
		}
	}
	if setup.document(columns) != document || len(setup.entries) != 1 || setup.input.view.focus != urHarnessFocusPrompt {
		t.Fatal("painting a short frame changed the fixture")
	}
}

// Typing or pasting the command edits the draft; each distinct prompt Enter replays it once.
func TestUrHarnessConsoleGuideReplaysOncePerPromptEnter(t *testing.T) {
	setup := newTestUrHarnessConsoleGuide("", 0)
	view := &setup.input.view
	view.frame.running = true
	view.frame.needsYouCount = 1
	setup.feed("/guide")
	if len(setup.entries) != 1 || view.frame.draft != "/guide" || view.frame.draftCursor != 6 {
		t.Fatal("typing did not only edit the draft")
	}
	setup.input.checkIntents(t)

	var consumed *urHarnessConsoleInputEvent
	setup.input.decoder.feed([]byte("\r\n"), func(event *urHarnessConsoleInputEvent) {
		consumed = event
		setup.receive(event)
		setup.receive(event)
	})
	if len(setup.entries) != 2 || view.frame.draft != "" || view.frame.draftCursor != 0 {
		t.Fatal("one delivered Enter did not replay and clear the local command once")
	}
	setup.input.checkIntents(t)
	setup.feed("new edit")
	setup.receive(consumed)
	if len(setup.entries) != 2 || view.frame.draft != "new edit" || view.frame.draftCursor != 8 {
		t.Fatal("a completed delivery replayed or changed a newer edit")
	}

	setup.feed("\x03\x1b[200~/guide")
	if len(setup.entries) != 2 || view.frame.draft != "" {
		t.Fatal("the pending paste changed the fixture")
	}
	setup.feed(urHarnessPasteEnd)
	if len(setup.entries) != 2 || view.frame.draft != "/guide" || view.frame.draftCursor != 6 {
		t.Fatal("the paste delimiter did not only edit the draft")
	}
	setup.input.checkIntents(t)
	setup.feed("\x1b[D\r\n")
	if len(setup.entries) != 3 || view.frame.draft != "" || view.frame.draftCursor != 0 ||
		view.focus != urHarnessFocusPrompt || !view.frame.running || view.frame.needsYouCount != 1 {
		t.Fatal("the second prompt Enter did not stay local to the guide and draft")
	}
	if got, want := setup.document(32), strings.Repeat(urHarnessConsoleGuideDocument(32), 3); got != want {
		t.Fatalf("got transcript %q, want three complete copies of %q", got, urHarnessConsoleGuideDocument(32))
	}
	setup.input.checkIntents(t)
}

// The fixture recognizes only the exact single-line command.
func TestUrHarnessConsoleGuideLeavesOtherPromptsToTheirOwner(t *testing.T) {
	for _, draft := range []string{"/Guide", " /guide", "/guide ", "/guide\n", "/guide other"} {
		setup := newTestUrHarnessConsoleGuide(draft, len(draft))
		setup.feed("\r")
		if len(setup.entries) != 1 || setup.input.view.frame.draft != draft {
			t.Fatalf("draft %q was consumed as the guide", draft)
		}
		setup.input.checkIntents(t, urHarnessConsoleIntent{kind: urHarnessIntentPrompt, text: draft, cursor: len(draft)})
	}
}

// Deferred Enter and a current delivery from another lifetime cannot act in this fixture.
func TestUrHarnessConsoleGuideRejectsDeferredAndForeignEnter(t *testing.T) {
	setup := newTestUrHarnessConsoleGuide("/guide", 6)
	var deferred *urHarnessConsoleInputEvent
	setup.input.decoder.feed([]byte("\r"), func(event *urHarnessConsoleInputEvent) {
		deferred = event
	})
	if deferred == nil || len(setup.entries) != 1 {
		t.Fatal("receiving an unhandled Enter changed the transcript or produced no gesture")
	}
	setup.receive(deferred)

	foreign := newUrHarnessConsoleDecoder(128)
	foreign.feed([]byte("\r"), setup.receive)
	if len(setup.entries) != 1 || setup.input.view.frame.draft != "/guide" || setup.input.view.frame.draftCursor != 6 {
		t.Fatal("a deferred or foreign delivery changed the local transcript or draft")
	}
	setup.input.checkIntents(t)
}

// Search recall, takeover actions and navigation keep their existing ownership and effects.
func TestUrHarnessConsoleGuideKeepsFocusedIntentTargets(t *testing.T) {
	setup := newTestUrHarnessConsoleGuide("", 0)
	view := &setup.input.view
	result := urHarnessConsoleChoiceId{subject: "fixture session", choice: "previous prompt"}
	pill := urHarnessConsoleChoiceId{subject: "fixture Console", choice: "Needs you"}
	choice := urHarnessConsoleChoiceId{subject: "fixture request", choice: "allow"}
	view.search = urHarnessConsoleSearchResults{rows: []urHarnessConsoleChoice{{id: result, text: "/guide"}}}
	view.pills = []urHarnessConsoleChoice{{id: pill}}
	view.takeover = urHarnessConsoleTakeover{
		pill: pill, initial: choice, rows: []urHarnessConsoleChoice{{id: choice, text: "/guide"}},
	}

	setup.feed("\x12\x1b[B\r")
	setup.input.checkIntents(t, urHarnessConsoleIntent{kind: urHarnessIntentSearch})
	if view.focus != urHarnessFocusPrompt || view.frame.draft != "/guide" || len(setup.entries) != 1 {
		t.Fatal("search Enter did not just recall the draft")
	}
	setup.feed("\r")
	setup.input.checkIntents(t)
	if len(setup.entries) != 2 || view.frame.draft != "" {
		t.Fatal("prompt Enter after search recall did not replay the guide")
	}

	setup.feed("/guide\x1b[B\r\r")
	setup.input.checkIntents(t,
		urHarnessConsoleIntent{kind: urHarnessIntentOpenPill, target: pill},
		urHarnessConsoleIntent{kind: urHarnessIntentChoose, target: choice},
	)
	if view.focus != urHarnessFocusTakeover || view.frame.draft != "/guide" || len(setup.entries) != 2 {
		t.Fatal("pill or takeover Enter changed the draft or guide")
	}
	setup.feed("\x03\x1b[5~\x1b[6~\x1b")
	input := setup.input
	input.checkIntents(t,
		urHarnessConsoleIntent{kind: urHarnessIntentScroll, direction: -1},
		urHarnessConsoleIntent{kind: urHarnessIntentScroll, direction: 1},
	)
	if view.frame.draft != "" || view.frame.draftCursor != 0 || view.selection != choice || view.focus != urHarnessFocusTakeover {
		t.Fatal("clear or scroll changed the focused choice")
	}
	input.decoder.expireEscape(input.decoder.escape, setup.receive)
	if view.focus != urHarnessFocusPrompt || view.frame.draft != "" || len(setup.entries) != 2 {
		t.Fatal("Escape did not return to the cleared prompt")
	}
	input.checkIntents(t)
	setup.feed("/guide\x04\r")
	input.checkIntents(t, urHarnessConsoleIntent{kind: urHarnessIntentDetach, text: "/guide", cursor: 6})
	if len(setup.entries) != 2 || view.frame.draft != "/guide" {
		t.Fatal("detach replayed the guide or cleared the draft")
	}
}
