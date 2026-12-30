// Exercises bounded Console scrollback through the existing pure input and frame.

package cli

import (
	"reflect"
	"slices"
	"strings"
	"testing"
)

// These are the existing byte encodings for the two Console page gestures.
const (
	testUrHarnessConsolePageUp   = "\x1b[5~"
	testUrHarnessConsolePageDown = "\x1b[6~"
)

// One fixture lifetime owns its fixed document, input and reading position.
type testUrHarnessConsoleScrollback struct {
	input      *testUrHarnessConsoleInput
	document   urHarnessConsoleScrollbackDocument
	scrollback urHarnessConsoleScrollback
	size       urHarnessConsoleSize
}

// Opens a fresh view at the bottom of its supplied document.
func newTestUrHarnessConsoleScrollback(size urHarnessConsoleSize, document urHarnessConsoleScrollbackDocument) *testUrHarnessConsoleScrollback {
	return &testUrHarnessConsoleScrollback{
		input:    newTestUrHarnessConsoleInput("", 0, 128),
		document: document,
		size:     size,
	}
}

// Consumes a current scroll intent from the same delivery that admitted the gesture.
func (self *testUrHarnessConsoleScrollback) receive(event *urHarnessConsoleInputEvent) {
	intent := self.input.view.apply(event)
	switch intent.kind {
	case urHarnessIntentScroll:
		layout := self.input.view.frame.layoutRegions(self.size)
		self.scrollback.move(self.document.rows(self.size.columns), layout.transcriptRows, intent.direction)
	case urHarnessIntentNone:
	default:
		self.input.intents = append(self.input.intents, intent)
	}
}

// Sends key bytes through the same decoder used by the input fixtures.
func (self *testUrHarnessConsoleScrollback) feed(text string) {
	self.input.decoder.feed([]byte(text), self.receive)
}

// Paints the base regions and the requested transcript page in memory.
func (self *testUrHarnessConsoleScrollback) layout() urHarnessConsoleLayout {
	layout := self.input.view.frame.layoutRegions(self.size)
	self.scrollback.paint(&layout, self.document.rows(self.size.columns))
	return layout
}

// The complete welcome is reachable in both directions at the actual transcript height.
func TestUrHarnessConsoleScrollbackPagesTheFullGuide(t *testing.T) {
	for _, size := range []urHarnessConsoleSize{{columns: 32, rows: 4}, {columns: 80, rows: 9}} {
		document := urHarnessConsoleScrollbackDocument{fullGuide: true}
		setup := newTestUrHarnessConsoleScrollback(size, document)
		view := &setup.input.view
		view.frame.draft, view.frame.draftCursor = "kept", 2
		wantHeight := 1
		if size.columns == 80 {
			view.frame.draft, view.frame.draftCursor = "first\nsecond", 8
			view.frame.focusedPill = "Model"
			view.focus = urHarnessFocusPills
			wantHeight = 5
		}
		guide := urHarnessConsoleGuideDocument(size.columns)
		ordinary := view.frame.layout(size, guide)
		if ordinary.transcriptRows != wantHeight || (size.columns == 80 && ordinary.cursorRow != size.rows) {
			t.Fatalf("at %+v got region height %d and cursor row %d", size, ordinary.transcriptRows, ordinary.cursorRow)
		}
		if got := setup.layout(); got.screen() != ordinary.screen() {
			t.Fatalf("at %+v initial tail differs from ordinary layout: %q", size, got.rows)
		}
		wantRows := strings.Split(strings.TrimSuffix(guide, "\n"), "\n")
		last := len(wantRows) - wantHeight
		first := last
		for _, pass := range []struct {
			key       string
			end       int
			direction int
		}{
			{key: testUrHarnessConsolePageUp, end: 0, direction: -1},
			{key: testUrHarnessConsolePageDown, end: last, direction: 1},
		} {
			encountered := make([]bool, len(wantRows))
			check := func() {
				t.Helper()
				layout := setup.layout()
				if !slices.Equal(layout.rows[:wantHeight], wantRows[first:first+wantHeight]) {
					t.Fatalf("at %+v page %d got %q, want %q", size, first, layout.rows[:wantHeight], wantRows[first:first+wantHeight])
				}
				if !slices.Equal(layout.rows[wantHeight:], ordinary.rows[wantHeight:]) ||
					layout.cursorRow != ordinary.cursorRow || layout.cursorColumn != ordinary.cursorColumn {
					t.Fatalf("at %+v paging moved the prompt, hint, pills or cursor", size)
				}
				for index := first; index < first+wantHeight; index++ {
					encountered[index] = true
				}
			}
			check()
			for first != pass.end {
				setup.feed(pass.key)
				first = min(max(0, first+pass.direction*wantHeight), last)
				check()
			}
			setup.feed(pass.key)
			check()
			if slices.Contains(encountered, false) {
				t.Fatalf("at %+v direction %d missed a guide row", size, pass.direction)
			}
		}
		if setup.layout().screen() != ordinary.screen() || setup.scrollback.reading || setup.document != document {
			t.Fatalf("at %+v paging did not return to the original single welcome tail", size)
		}
		setup.input.checkIntents(t)
	}
}

// Partial writes are joined before wrapping and one final line feed is consumed.
func TestUrHarnessConsoleScrollbackWrapsACompleteSnapshot(t *testing.T) {
	text := strings.Join([]string{"left", "right\n\n"}, "")
	for _, check := range []struct {
		document urHarnessConsoleScrollbackDocument
		columns  int
		want     []string
		offsets  []int
	}{
		{document: urHarnessConsoleScrollbackDocument{text: text}, columns: 32,
			want: []string{"leftright", ""}, offsets: []int{0, 10}},
		{document: urHarnessConsoleScrollbackDocument{text: text}, columns: 5,
			want: []string{"leftr", "ight", ""}, offsets: []int{0, 5, 10}},
		{document: urHarnessConsoleScrollbackDocument{fullGuide: true, text: "\n"}, columns: 132,
			want: append(strings.Split(strings.TrimSuffix(urHarnessConsoleFullGuide, "\n"), "\n"), "")},
	} {
		size := urHarnessConsoleSize{columns: check.columns, rows: 48}
		setup := newTestUrHarnessConsoleScrollback(size, check.document)
		projected := check.document.rows(check.columns)
		if len(projected) != len(check.want) {
			t.Fatalf("at %d columns got rows %+v, want %q", check.columns, projected, check.want)
		}
		for index, row := range projected {
			if row.text != check.want[index] {
				t.Fatalf("at %d columns row %d is %q, want %q", check.columns, index, row.text, check.want[index])
			}
			if check.offsets != nil && row.position.offset != check.offsets[index] {
				t.Fatalf("at %d columns row %d starts at %d, want %d", check.columns, index, row.position.offset, check.offsets[index])
			}
		}
		plain := check.document.text
		if check.document.fullGuide {
			plain = urHarnessConsoleGuideDocument(check.columns) + plain
		}
		ordinary := setup.input.view.frame.layout(size, plain)
		if got := setup.layout(); got.screen() != ordinary.screen() {
			t.Fatalf("at %d columns complete snapshot differs from ordinary tail: %q", check.columns, got.rows)
		}
	}
}

// Resizing while reading preserves the original guide location between different wraps.
func TestUrHarnessConsoleScrollbackKeepsGuidePositionOnResize(t *testing.T) {
	size := urHarnessConsoleSize{columns: 32, rows: 4}
	document := urHarnessConsoleScrollbackDocument{fullGuide: true}
	setup := newTestUrHarnessConsoleScrollback(size, document)
	var position urHarnessConsoleScrollbackPosition
	for range len(document.rows(size.columns)) {
		setup.feed(testUrHarnessConsolePageUp)
		if setup.layout().rows[0] == "other machines and harnesses." {
			position = setup.scrollback.anchor
			break
		}
	}
	if want := strings.Index(urHarnessConsoleFullGuide, "other machines and harnesses."); position.offset != want {
		t.Fatalf("guide anchor %+v, want signed byte offset %d", position, want)
	}
	setup.size.columns = 80
	if row := setup.layout().rows[0]; !strings.HasPrefix(row, "  Coordinate across harnesses") || !strings.Contains(row, "machines") {
		t.Fatalf("resize hid the anchored guide text in %q", row)
	}
	if setup.scrollback.anchor != position || !setup.scrollback.reading {
		t.Fatal("resize moved the original guide position")
	}
	setup.size = size
	if row := setup.layout().rows[0]; row != "other machines and harnesses." {
		t.Fatalf("resize back lost the earlier guide row: %q", row)
	}
	setup.input.checkIntents(t)

	tail := newTestUrHarnessConsoleScrollback(size, document)
	tail.size.columns = 80
	ordinary := tail.input.view.frame.layout(tail.size, urHarnessConsoleGuideDocument(80))
	if tail.layout().screen() != ordinary.screen() || tail.scrollback.reading {
		t.Fatal("resizing the tail did not keep following the tail")
	}
}

// A row with a wide glyph and combining mark keeps its byte anchor through reflow.
func TestUrHarnessConsoleScrollbackKeepsUnicodeAndRepeatedLinePositions(t *testing.T) {
	text := "first\nsame\nmiddle\nsame\nAAAA界e\u0301XYZ\ntail"
	setup := newTestUrHarnessConsoleScrollback(urHarnessConsoleSize{columns: 5, rows: 4},
		urHarnessConsoleScrollbackDocument{text: text})
	setup.feed(testUrHarnessConsolePageUp + testUrHarnessConsolePageUp)
	if row := setup.layout().rows[0]; row != "界e\u0301XY" || setup.scrollback.anchor.offset != strings.Index(text, "界") {
		t.Fatalf("at five columns got row %q at %+v", row, setup.scrollback.anchor)
	}
	anchor := setup.scrollback.anchor
	setup.size.columns = 9
	if row := setup.layout().rows[0]; row != "AAAA界e\u0301XY" || setup.scrollback.anchor != anchor {
		t.Fatalf("at nine columns got row %q at %+v", row, setup.scrollback.anchor)
	}
	setup.feed(testUrHarnessConsolePageUp)
	if row := setup.layout().rows[0]; row != "same" || setup.scrollback.anchor.offset != strings.LastIndex(text, "same") {
		t.Fatalf("the second repeated line has row %q at %+v", row, setup.scrollback.anchor)
	}
	setup.size.columns = 6
	if row := setup.layout().rows[0]; row != "same" {
		t.Fatalf("resize hid the repeated line: %q", row)
	}
	setup.feed(testUrHarnessConsolePageUp)
	if row := setup.layout().rows[0]; row != "middle" {
		t.Fatalf("the repeated line resolved to the wrong source position: %q", row)
	}
	setup.input.checkIntents(t)
}

// A narrower wrap preserves the logical line when its leading glyph cannot fit.
func TestUrHarnessConsoleScrollbackKeepsLineWhenLeadingGlyphCannotFit(t *testing.T) {
	size := urHarnessConsoleSize{columns: 2, rows: 9}
	text := "p\n界a\nz"
	setup := newTestUrHarnessConsoleScrollback(size, urHarnessConsoleScrollbackDocument{text: text})
	setup.feed(testUrHarnessConsolePageUp + testUrHarnessConsolePageUp)
	before := setup.layout()
	if before.transcriptRows != 1 || before.rows[0] != "界" || setup.scrollback.anchor.offset != strings.Index(text, "界") {
		t.Fatalf("at two columns got layout %+v and position %+v", before, setup.scrollback)
	}
	anchor := setup.scrollback
	setup.size = urHarnessConsoleSize{columns: 1, rows: 10}
	narrow := setup.layout()
	if narrow.transcriptRows != 1 || narrow.rows[0] != "a" || setup.scrollback != anchor {
		t.Fatalf("at one column got layout %+v and position %+v", narrow, setup.scrollback)
	}
	setup.size = size
	if setup.layout().screen() != before.screen() || setup.scrollback != anchor {
		t.Fatal("restoring two columns lost the original reading position")
	}
	setup.input.checkIntents(t)
}

// A hidden or fully displayed transcript preserves the saved reading position.
func TestUrHarnessConsoleScrollbackKeepsPositionWithoutMovableRows(t *testing.T) {
	size := urHarnessConsoleSize{columns: 32, rows: 4}
	document := urHarnessConsoleScrollbackDocument{fullGuide: true}
	setup := newTestUrHarnessConsoleScrollback(size, document)
	setup.feed(testUrHarnessConsolePageUp)
	before := setup.layout()
	position := setup.scrollback
	for _, rows := range []int{2, 64} {
		setup.size.rows = rows
		layout := setup.layout()
		if rows == 2 && layout.transcriptRows != 0 {
			t.Fatalf("at %d rows transcript height is %d", rows, layout.transcriptRows)
		}
		if rows == 64 && layout.transcriptRows < len(document.rows(size.columns)) {
			t.Fatal("the tall frame did not fit the full guide")
		}
		setup.feed(testUrHarnessConsolePageUp + testUrHarnessConsolePageDown)
		if setup.layout().screen() != layout.screen() || setup.scrollback != position {
			t.Fatalf("paging at %d rows changed the view or reading position", rows)
		}
	}
	setup.size = size
	if setup.layout().screen() != before.screen() || setup.scrollback != position {
		t.Fatal("restoring the earlier geometry did not restore the reading view")
	}
	setup.input.checkIntents(t)
}

// Each supported focus can page the underlying transcript while retaining its input state.
func TestUrHarnessConsoleScrollbackPreservesFocusedInputState(t *testing.T) {
	for _, focus := range []urHarnessConsoleFocus{
		urHarnessFocusPrompt, urHarnessFocusHistory, urHarnessFocusPills, urHarnessFocusSearch,
		urHarnessFocusEditor, urHarnessFocusTakeover,
	} {
		setup := newTestUrHarnessConsoleScrollback(urHarnessConsoleSize{columns: 32, rows: 4},
			urHarnessConsoleScrollbackDocument{text: "first\nsecond\nthird"})
		view := &setup.input.view
		pill := urHarnessConsoleChoiceId{subject: "fixture", choice: "Needs you"}
		request := urHarnessConsoleChoiceId{subject: "fixture request", choice: "allow"}
		view.frame.draft, view.frame.draftCursor = "held", 2
		view.frame.needsYouCount = 1
		view.focus, view.selection, view.activePill = focus, request, pill
		view.query = "earlier prompt"
		view.history = []urHarnessConsoleChoice{{id: request, text: "fixture history"}}
		view.search = urHarnessConsoleSearchResults{
			query: view.query, rows: []urHarnessConsoleChoice{{id: request, text: "fixture result"}},
		}
		view.pills = []urHarnessConsoleChoice{{id: pill}}
		view.takeover = urHarnessConsoleTakeover{
			pill: pill, initial: request, rows: []urHarnessConsoleChoice{{id: request}},
		}
		before := *view
		before.history = slices.Clone(view.history)
		before.search.rows = slices.Clone(view.search.rows)
		before.pills = slices.Clone(view.pills)
		before.takeover.rows = slices.Clone(view.takeover.rows)
		setup.feed(testUrHarnessConsolePageUp)
		if !reflect.DeepEqual(*view, before) || setup.layout().rows[0] != "second" {
			t.Fatalf("paging focus %d changed state or failed to page: %+v", focus, view)
		}
		setup.feed(testUrHarnessConsolePageDown)
		if !reflect.DeepEqual(*view, before) || setup.layout().rows[0] != "third" {
			t.Fatalf("returning to the tail in focus %d changed state or failed to page", focus)
		}
		setup.input.checkIntents(t)
	}
}

// Deferred, duplicate, foreign and detached input cannot move another reading position.
func TestUrHarnessConsoleScrollbackRequiresCurrentDelivery(t *testing.T) {
	size := urHarnessConsoleSize{columns: 32, rows: 4}
	first := newTestUrHarnessConsoleScrollback(size, urHarnessConsoleScrollbackDocument{text: "old first\nold middle\nold tail"})
	second := newTestUrHarnessConsoleScrollback(size, urHarnessConsoleScrollbackDocument{text: "new first\nnew middle\nnew tail"})

	var deferred *urHarnessConsoleInputEvent
	first.input.decoder.feed([]byte(testUrHarnessConsolePageUp), func(event *urHarnessConsoleInputEvent) {
		deferred = event
	})
	if deferred == nil || first.layout().rows[0] != "old tail" {
		t.Fatal("an unconsumed gesture changed the tail or produced no event")
	}
	first.receive(deferred)
	if row := first.layout().rows[0]; row != "old tail" {
		t.Fatalf("deferred delivery moved the old view to %q", row)
	}
	first.input.decoder.feed([]byte(testUrHarnessConsolePageUp), func(event *urHarnessConsoleInputEvent) {
		second.receive(event)
		first.receive(event)
		first.receive(event)
	})
	if first.layout().rows[0] != "old middle" || second.layout().rows[0] != "new tail" {
		t.Fatal("a current delivery acted twice or moved a different view")
	}
	first.input.checkIntents(t)
	first.feed("\x04" + testUrHarnessConsolePageUp)
	first.input.checkIntents(t, urHarnessConsoleIntent{kind: urHarnessIntentDetach})
	reopened := newTestUrHarnessConsoleScrollback(size, second.document)
	first.receive(deferred)
	reopened.receive(deferred)
	if first.layout().rows[0] != "old middle" || reopened.layout().rows[0] != "new tail" {
		t.Fatal("a detached delivery changed the saved or reopened view")
	}
	reopened.feed(testUrHarnessConsolePageUp)
	if row := reopened.layout().rows[0]; row != "new middle" {
		t.Fatalf("reopened view did not page its own document: %q", row)
	}
	first.input.checkIntents(t)
	second.input.checkIntents(t)
	reopened.input.checkIntents(t)
}
