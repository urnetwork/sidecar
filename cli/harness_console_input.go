// Decodes fixture terminal input and applies each gesture to its own draft and view.

package main

import (
	"slices"
	"unicode/utf8"

	"github.com/urnetwork/sidecar"
)

// One owned input lifetime. Closing it also invalidates already decoded input.
type urHarnessConsoleInputLifetime struct {
	private  *urHarnessPrivateEdit
	closed   bool
	delivery *urHarnessConsoleInputEvent
}

// Identifies one pending Escape within an input lifetime.
type urHarnessConsoleEscapeDecision struct {
	lifetime *urHarnessConsoleInputLifetime
}

// The distinct gestures recognized by the input decoder.
type urHarnessConsoleKey int

const (
	urHarnessKeyText urHarnessConsoleKey = iota + 1
	urHarnessKeyPaste
	urHarnessKeyEscape
	urHarnessKeyClear
	urHarnessKeyDetach
	urHarnessKeySearch
	urHarnessKeyEditor
	urHarnessKeyEnter
	urHarnessKeyComplete
	urHarnessKeyUp
	urHarnessKeyDown
	urHarnessKeyLeft
	urHarnessKeyRight
	urHarnessKeyPageUp
	urHarnessKeyPageDown
	urHarnessKeyNewline
	urHarnessKeyBackspace
	urHarnessKeyDelete
)

// A decoded gesture tagged with the input lifetime that received its bytes.
type urHarnessConsoleInputEvent struct {
	lifetime *urHarnessConsoleInputLifetime
	key      urHarnessConsoleKey
	text     string
}

// The current input frame, independent of read boundaries.
type urHarnessConsoleDecodeMode int

const (
	urHarnessDecodeText urHarnessConsoleDecodeMode = iota
	urHarnessDecodeEscape
	urHarnessDecodeControl
	urHarnessDecodeString
	urHarnessDecodePaste
)

// The C1 terminator encoding admitted by a string's opener.
type urHarnessConsoleStringEnding int

const (
	urHarnessStringEscape urHarnessConsoleStringEnding = iota
	urHarnessStringRawC1
	urHarnessStringUtf8C1
)

const urHarnessPasteEnd = "\x1b[201~"

// An incremental decoder. Its synchronous receiver applies gestures during the owned input lifetime.
type urHarnessConsoleDecoder struct {
	lifetime *urHarnessConsoleInputLifetime
	mode     urHarnessConsoleDecodeMode
	stopping bool
	skipLf   bool

	scalar      [utf8.UTFMax]byte
	scalarCount int

	escape       *urHarnessConsoleEscapeDecision
	control      [4]byte
	controlCount int
	controlStart byte
	controlKey   bool
	stringEscape bool
	stringBell   bool
	stringEnding urHarnessConsoleStringEnding

	pasteLimit    int
	paste         []byte
	pasteEndCount int
	pasteRejected bool
}

// Establishes a fresh fixture lifetime and its maximum raw paste payload.
func newUrHarnessConsoleDecoder(pasteLimit int) *urHarnessConsoleDecoder {
	return &urHarnessConsoleDecoder{
		lifetime:   new(urHarnessConsoleInputLifetime),
		pasteLimit: max(0, pasteLimit),
	}
}

// Releases partial framing and prevents deferred input from acting.
func (self *urHarnessConsoleDecoder) close() {
	self.lifetime.closed = true
	self.lifetime.private.close()
	self.lifetime.private = nil
	self.lifetime.delivery = nil
	self.escape = nil
	self.scalarCount = 0
	self.controlCount = 0
	self.discardPaste()
}

// Resolves just this solitary Escape, at the supplied native decision boundary.
func (self *urHarnessConsoleDecoder) expireEscape(
	decision *urHarnessConsoleEscapeDecision,
	receive func(*urHarnessConsoleInputEvent),
) {
	if self.lifetime.closed || self.mode != urHarnessDecodeEscape || decision == nil ||
		decision.lifetime != self.lifetime || self.escape != decision {
		return
	}
	self.escape = nil
	self.mode = urHarnessDecodeText
	self.emit(receive, urHarnessKeyEscape, "")
}

// Delivers the next complete gestures in order, retaining partial input for the next feed.
func (self *urHarnessConsoleDecoder) feed(data []byte, receive func(*urHarnessConsoleInputEvent)) {
	for _, b := range data {
		if self.lifetime.closed || self.stopping {
			return
		}
		if self.skipLf {
			self.skipLf = false
			if b == '\n' {
				continue
			}
		}
		switch self.mode {
		case urHarnessDecodeText:
			self.textByte(b, receive)
		case urHarnessDecodeEscape:
			self.escapeByte(b, receive)
		case urHarnessDecodeControl:
			self.controlByte(b, receive)
		case urHarnessDecodeString:
			self.stringByte(b)
		case urHarnessDecodePaste:
			self.pasteByte(b, receive)
		}
	}
}

// Makes one gesture available only for its synchronous delivery.
func (self *urHarnessConsoleDecoder) emit(receive func(*urHarnessConsoleInputEvent), key urHarnessConsoleKey, text string) {
	event := &urHarnessConsoleInputEvent{lifetime: self.lifetime, key: key, text: text}
	self.lifetime.delivery = event
	defer func() { self.lifetime.delivery = nil }()
	receive(event)
}

// Takes a raw keyboard byte or part of a printable UTF-8 scalar.
func (self *urHarnessConsoleDecoder) textByte(b byte, receive func(*urHarnessConsoleInputEvent)) {
	if self.scalarCount != 0 {
		if !utf8.RuneStart(b) {
			if r, complete := self.scalarByte(b); complete {
				if 0x80 <= r && r <= 0x9f {
					self.c1Control(byte(r), urHarnessStringUtf8C1)
				} else if clean := sidecar.HarnessSanitizeLine(string(r)); clean != "" {
					self.emit(receive, urHarnessKeyText, clean)
				}
			}
			return
		}
		self.scalarCount = 0
	}
	switch b {
	case '\x1b':
		self.mode = urHarnessDecodeEscape
		self.escape = &urHarnessConsoleEscapeDecision{lifetime: self.lifetime}
	case '\x03':
		self.emit(receive, urHarnessKeyClear, "")
	case '\x04':
		self.stopping = true
		self.emit(receive, urHarnessKeyDetach, "")
		self.close()
	case '\x12':
		self.emit(receive, urHarnessKeySearch, "")
	case '\x07':
		self.emit(receive, urHarnessKeyEditor, "")
	case '\r', '\n':
		self.skipLf = b == '\r'
		self.emit(receive, urHarnessKeyEnter, "")
	case '\t':
		self.emit(receive, urHarnessKeyComplete, "")
	case '\x08', '\x7f':
		self.emit(receive, urHarnessKeyBackspace, "")
	default:
		switch {
		case ' ' <= b && b <= '~':
			self.emit(receive, urHarnessKeyText, string(b))
		case 0xc2 <= b && b <= 0xf4:
			self.scalar[0] = b
			self.scalarCount = 1
		case 0x80 <= b && b <= 0x9f:
			self.c1Control(b, urHarnessStringRawC1)
		}
	}
}

// Finishes a UTF-8 scalar held across input reads.
func (self *urHarnessConsoleDecoder) scalarByte(b byte) (rune, bool) {
	self.scalar[self.scalarCount] = b
	self.scalarCount++
	pending := self.scalar[:self.scalarCount]
	if !utf8.FullRune(pending) {
		return 0, false
	}
	r, size := utf8.DecodeRune(pending)
	self.scalarCount = 0
	return r, size > 1
}

// Consumes a byte following Escape. An Escape within another control only frames discarded input.
func (self *urHarnessConsoleDecoder) escapeByte(b byte, receive func(*urHarnessConsoleInputEvent)) {
	fromKeyboard := self.escape != nil
	self.escape = nil
	self.mode = urHarnessDecodeText
	switch b {
	case '[', 'O':
		self.startControl(b, fromKeyboard)
	case ']', 'P', 'X', '^', '_':
		self.startString(b == ']', urHarnessStringEscape)
	case '\r':
		if fromKeyboard {
			self.skipLf = true
			self.emit(receive, urHarnessKeyNewline, "")
		}
	case '\x1b':
		self.mode = urHarnessDecodeEscape
	default:
		if 0x20 <= b && b <= 0x2f {
			self.startControl(b, false)
		}
	}
}

// Consumes C1 control framing without accepting an alternate keyboard protocol.
func (self *urHarnessConsoleDecoder) c1Control(b byte, ending urHarnessConsoleStringEnding) {
	switch b {
	case 0x8f, 0x9b:
		self.startControl('[', false)
	case 0x90, 0x98, 0x9d, 0x9e, 0x9f:
		self.startString(b == 0x9d, ending)
	}
}

// Starts a control sequence whose prefix is held only to recognize a supported key.
func (self *urHarnessConsoleDecoder) startControl(start byte, keyboard bool) {
	self.mode = urHarnessDecodeControl
	self.controlStart = start
	self.controlKey = keyboard
	self.controlCount = 0
}

// Reads up to the sequence's final byte, including when its prefix exceeds the key buffer.
func (self *urHarnessConsoleDecoder) controlByte(b byte, receive func(*urHarnessConsoleInputEvent)) {
	if b == '\x1b' {
		self.mode = urHarnessDecodeEscape
		return
	}
	if self.controlCount <= len(self.control) {
		if self.controlCount < len(self.control) {
			self.control[self.controlCount] = b
		}
		self.controlCount++
	}
	finalMin := byte(0x40)
	if self.controlStart < 0x30 {
		finalMin = 0x30
	}
	if b < finalMin || b > 0x7e {
		return
	}
	self.mode = urHarnessDecodeText
	if !self.controlKey || self.controlCount > len(self.control) {
		return
	}
	switch string(self.control[:self.controlCount]) {
	case "A":
		self.emit(receive, urHarnessKeyUp, "")
	case "B":
		self.emit(receive, urHarnessKeyDown, "")
	case "C":
		self.emit(receive, urHarnessKeyRight, "")
	case "D":
		self.emit(receive, urHarnessKeyLeft, "")
	case "3~":
		if self.controlStart == '[' {
			self.emit(receive, urHarnessKeyDelete, "")
		}
	case "5~":
		if self.controlStart == '[' {
			self.emit(receive, urHarnessKeyPageUp, "")
		}
	case "6~":
		if self.controlStart == '[' {
			self.emit(receive, urHarnessKeyPageDown, "")
		}
	case "200~":
		if self.controlStart == '[' {
			self.mode = urHarnessDecodePaste
			self.paste = make([]byte, 0, self.pasteLimit)
		}
	}
}

// Discards OSC, DCS and other string controls until the applicable terminator.
func (self *urHarnessConsoleDecoder) startString(bell bool, ending urHarnessConsoleStringEnding) {
	self.mode = urHarnessDecodeString
	self.scalarCount = 0
	self.stringEscape = false
	self.stringBell = bell
	self.stringEnding = ending
}

// Consumes one string byte. A continuation belongs to its UTF-8 scalar before it can be a C1 terminator.
func (self *urHarnessConsoleDecoder) stringByte(b byte) {
	if self.scalarCount != 0 {
		if !utf8.RuneStart(b) {
			if r, complete := self.scalarByte(b); complete && self.stringEnding == urHarnessStringUtf8C1 && r == 0x9c {
				self.mode = urHarnessDecodeText
			}
			return
		}
		self.scalarCount = 0
	}
	if (self.stringEscape && b == '\\') || (self.stringBell && b == '\x07') ||
		(self.stringEnding == urHarnessStringRawC1 && b == 0x9c) {
		self.mode = urHarnessDecodeText
		return
	}
	self.stringEscape = b == '\x1b'
	if 0xc2 <= b && b <= 0xf4 {
		self.scalar[0] = b
		self.scalarCount = 1
	}
}

// Clears the active paste without making its content editable.
func (self *urHarnessConsoleDecoder) discardPaste() {
	clear(self.paste)
	self.paste = nil
	self.pasteEndCount = 0
	self.pasteRejected = false
}

// Retains raw paste bytes until the limit, then drops the entire body.
func (self *urHarnessConsoleDecoder) pastePayload(b byte) {
	if self.pasteRejected {
		return
	}
	if len(self.paste) == self.pasteLimit {
		clear(self.paste)
		self.paste = nil
		self.pasteRejected = true
		return
	}
	self.paste = append(self.paste, b)
}

// Matches the split closing delimiter separately from the raw payload budget.
func (self *urHarnessConsoleDecoder) pasteByte(b byte, receive func(*urHarnessConsoleInputEvent)) {
	if b == urHarnessPasteEnd[self.pasteEndCount] {
		self.pasteEndCount++
		if self.pasteEndCount == len(urHarnessPasteEnd) {
			accepted := !self.pasteRejected && utf8.Valid(self.paste)
			text := ""
			if accepted {
				text = string(self.paste)
			}
			self.discardPaste()
			self.mode = urHarnessDecodeText
			if accepted {
				self.emit(receive, urHarnessKeyPaste, text)
			}
		}
		return
	}
	for i := range self.pasteEndCount {
		self.pastePayload(urHarnessPasteEnd[i])
	}
	self.pasteEndCount = 0
	if b == urHarnessPasteEnd[0] {
		self.pasteEndCount = 1
	} else {
		self.pastePayload(b)
	}
}

// The currently focused Console region.
type urHarnessConsoleFocus int

const (
	urHarnessFocusPrompt urHarnessConsoleFocus = iota
	urHarnessFocusHistory
	urHarnessFocusPills
	urHarnessFocusSearch
	urHarnessFocusTakeover
	urHarnessFocusEditor
)

// The exact subject and choice supplied by the owner, such as a run and child or request and action.
type urHarnessConsoleChoiceId struct {
	subject string
	choice  string
}

// A row in the fixture's current visible choices.
type urHarnessConsoleChoice struct {
	id         urHarnessConsoleChoiceId
	text       string
	disabled   bool
	deviceOnly bool
}

// A supplied takeover and its explicit initial selection.
type urHarnessConsoleTakeover struct {
	pill    urHarnessConsoleChoiceId
	initial urHarnessConsoleChoiceId
	rows    []urHarnessConsoleChoice
}

// A set of visible search results for the query the fixture requested.
type urHarnessConsoleSearchResults struct {
	query string
	rows  []urHarnessConsoleChoice
}

// The effects the input fixture can request of an owner.
type urHarnessConsoleIntentKind int

const (
	urHarnessIntentNone urHarnessConsoleIntentKind = iota
	urHarnessIntentPrompt
	urHarnessIntentDetach
	urHarnessIntentSearch
	urHarnessIntentScroll
	urHarnessIntentComplete
	urHarnessIntentOpenPill
	urHarnessIntentChoose
)

// One typed request bound to its input view, carrying the applicable draft or selection.
type urHarnessConsoleIntent struct {
	kind      urHarnessConsoleIntentKind
	lifetime  *urHarnessConsoleInputLifetime
	target    urHarnessConsoleChoiceId
	text      string
	cursor    int
	direction int
}

// The draft and input focus for one view. Choice sets come from that view's fixture.
type urHarnessConsoleInputView struct {
	privacy    *urHarnessConsolePrivacy
	lifetime   *urHarnessConsoleInputLifetime
	frame      urHarnessConsoleFrame
	focus      urHarnessConsoleFocus
	selection  urHarnessConsoleChoiceId
	activePill urHarnessConsoleChoiceId
	query      string
	history    []urHarnessConsoleChoice
	search     urHarnessConsoleSearchResults
	pills      []urHarnessConsoleChoice
	takeover   urHarnessConsoleTakeover
}

// Finds one exact visible identity, refusing missing and ambiguous selections.
func urHarnessConsoleChoiceIndex(rows []urHarnessConsoleChoice, id urHarnessConsoleChoiceId) int {
	if id.subject == "" || id.choice == "" {
		return -1
	}
	found := -1
	for i, row := range rows {
		if row.id == id {
			if found != -1 {
				return -1
			}
			found = i
		}
	}
	return found
}

// Builds a request for the current input lifetime.
func (self *urHarnessConsoleInputView) request(kind urHarnessConsoleIntentKind) urHarnessConsoleIntent {
	return urHarnessConsoleIntent{kind: kind, lifetime: self.lifetime}
}

// Builds a request carrying the full editable draft and its rune cursor.
func (self *urHarnessConsoleInputView) draftRequest(kind urHarnessConsoleIntentKind) urHarnessConsoleIntent {
	intent := self.request(kind)
	intent.text, intent.cursor = self.frame.draft, self.frame.draftCursor
	return intent
}

// Requests results for the query and clears the previous selection.
func (self *urHarnessConsoleInputView) searchRequest(query string) urHarnessConsoleIntent {
	self.query = query
	self.selection = urHarnessConsoleChoiceId{}
	intent := self.request(urHarnessIntentSearch)
	intent.text = query
	return intent
}

// Returns to the draft and leaves any transient selection behind.
func (self *urHarnessConsoleInputView) prompt() {
	self.frame.picker = nil
	self.focus = urHarnessFocusPrompt
	self.selection = urHarnessConsoleChoiceId{}
	self.activePill = urHarnessConsoleChoiceId{}
}

// Reports whether a focus writes the shared editable draft.
func (self *urHarnessConsoleInputView) editing() bool {
	return self.focus == urHarnessFocusPrompt || self.focus == urHarnessFocusEditor
}

// Consumes this lifetime's current synchronous delivery before any gesture can issue a request.
func (self *urHarnessConsoleInputView) apply(event *urHarnessConsoleInputEvent) urHarnessConsoleIntent {
	if event == nil || self.lifetime == nil || self.lifetime != event.lifetime ||
		self.lifetime.closed || self.lifetime.delivery != event {
		return urHarnessConsoleIntent{}
	}
	self.lifetime.delivery = nil
	if self.lifetime.private != nil {
		return self.privateKey(event)
	}
	switch event.key {
	case urHarnessKeyText:
		if self.editing() {
			self.frame.insertPaste(event.text)
			self.beginRedact(false)
		} else if self.focus == urHarnessFocusSearch {
			return self.searchRequest(self.query + sidecar.HarnessSanitizeLine(event.text))
		}
	case urHarnessKeyBackspace, urHarnessKeyDelete:
		if self.editing() {
			draft := []rune(self.frame.draft)
			cursor := min(max(0, self.frame.draftCursor), len(draft))
			if event.key == urHarnessKeyBackspace {
				cursor--
			}
			if 0 <= cursor && cursor < len(draft) {
				self.frame.draft = string(slices.Delete(draft, cursor, cursor+1))
				self.frame.draftCursor = cursor
			}
		} else if self.focus == urHarnessFocusSearch && event.key == urHarnessKeyBackspace && self.query != "" {
			_, size := utf8.DecodeLastRuneInString(self.query)
			return self.searchRequest(self.query[:len(self.query)-size])
		}
	case urHarnessKeyPaste:
		self.frame.insertPaste(event.text)
		self.beginRedact(false)
	case urHarnessKeyEscape:
		self.prompt()
	case urHarnessKeyClear:
		self.frame.draft = ""
		self.frame.draftCursor = 0
	case urHarnessKeyDetach:
		self.lifetime.closed = true
		return self.draftRequest(urHarnessIntentDetach)
	case urHarnessKeySearch:
		self.focus = urHarnessFocusSearch
		return self.searchRequest("")
	case urHarnessKeyEditor:
		self.focus = urHarnessFocusEditor
		self.selection = urHarnessConsoleChoiceId{}
	case urHarnessKeyEnter:
		return self.enter()
	case urHarnessKeyComplete:
		if self.focus == urHarnessFocusPrompt {
			return self.draftRequest(urHarnessIntentComplete)
		}
	case urHarnessKeyNewline:
		if self.editing() {
			self.frame.insertPaste("\n")
		}
	case urHarnessKeyPageUp, urHarnessKeyPageDown:
		intent := self.request(urHarnessIntentScroll)
		intent.direction = -1
		if event.key == urHarnessKeyPageDown {
			intent.direction = 1
		}
		return intent
	case urHarnessKeyLeft, urHarnessKeyRight:
		direction := -1
		if event.key == urHarnessKeyRight {
			direction = 1
		}
		if self.editing() {
			count := utf8.RuneCountInString(self.frame.draft)
			cursor := min(max(0, self.frame.draftCursor), count)
			self.frame.draftCursor = min(max(0, cursor+direction), count)
		} else if self.focus == urHarnessFocusTakeover && self.frame.picker != nil {
			return self.pickerTask(direction)
		} else if self.focus == urHarnessFocusPills {
			self.moveChoice(self.pills, direction)
		}
	case urHarnessKeyUp, urHarnessKeyDown:
		self.vertical(event.key == urHarnessKeyUp)
		if self.focus == urHarnessFocusTakeover && self.frame.picker != nil {
			copy := *self.frame.picker
			copy.confirm = ""
			copy.index = urHarnessConsoleChoiceIndex(self.activeTakeoverRows(), self.selection)
			self.frame.picker = &copy
		}
	}
	return urHarnessConsoleIntent{}
}

// Enters the focused prompt or checks the current exact visible choice.
func (self *urHarnessConsoleInputView) enter() urHarnessConsoleIntent {
	var rows []urHarnessConsoleChoice
	var kind urHarnessConsoleIntentKind
	switch self.focus {
	case urHarnessFocusPrompt:
		if self.beginRedact(true) {
			return urHarnessConsoleIntent{}
		}
		if self.frame.draft != "" {
			return self.draftRequest(urHarnessIntentPrompt)
		}
		return urHarnessConsoleIntent{}
	case urHarnessFocusPills:
		rows, kind = self.pills, urHarnessIntentOpenPill
	case urHarnessFocusSearch:
		if self.search.query != self.query {
			return urHarnessConsoleIntent{}
		}
		rows = self.search.rows
	case urHarnessFocusTakeover:
		rows, kind = self.activeTakeoverRows(), urHarnessIntentChoose
	default:
		return urHarnessConsoleIntent{}
	}
	index := urHarnessConsoleChoiceIndex(rows, self.selection)
	if index < 0 || rows[index].disabled || rows[index].deviceOnly {
		return urHarnessConsoleIntent{}
	}
	target := rows[index]
	if self.focus == urHarnessFocusSearch {
		self.frame.draft = ""
		self.frame.draftCursor = 0
		self.frame.insertPaste(target.text)
		self.prompt()
		return urHarnessConsoleIntent{}
	}
	if kind == urHarnessIntentOpenPill {
		self.focus = urHarnessFocusTakeover
		self.activePill = target.id
		self.selection = urHarnessConsoleChoiceId{}
		if self.takeover.pill == target.id {
			self.selection = self.takeover.initial
		}
	}
	intent := self.request(kind)
	intent.target = target.id
	return intent
}

// Uses takeover rows only while the pill that opened them is still present and eligible.
func (self *urHarnessConsoleInputView) activeTakeoverRows() []urHarnessConsoleChoice {
	if self.takeover.pill != self.activePill {
		return nil
	}
	index := urHarnessConsoleChoiceIndex(self.pills, self.activePill)
	if index < 0 || self.pills[index].disabled || self.pills[index].deviceOnly {
		return nil
	}
	return self.takeover.rows
}

// Moves the selected identity by one row, or selects the first row for an explicit entry gesture.
func (self *urHarnessConsoleInputView) moveChoice(rows []urHarnessConsoleChoice, direction int) {
	if len(rows) == 0 {
		return
	}
	index := urHarnessConsoleChoiceIndex(rows, self.selection)
	if index < 0 {
		index = 0
	} else {
		index = min(max(0, index+direction), len(rows)-1)
	}
	self.selection = rows[index].id
}

// Moves through the supplied history, prompt, pills, search results or takeover choices.
func (self *urHarnessConsoleInputView) vertical(up bool) {
	direction := 1
	if up {
		direction = -1
	}
	switch self.focus {
	case urHarnessFocusPrompt:
		if up && len(self.history) != 0 {
			self.focus = urHarnessFocusHistory
			self.selection = self.history[0].id
		} else if !up && len(self.pills) != 0 {
			self.focus = urHarnessFocusPills
			self.selection = self.pills[0].id
		}
	case urHarnessFocusHistory:
		if !up && urHarnessConsoleChoiceIndex(self.history, self.selection) == 0 {
			self.prompt()
		} else {
			self.moveChoice(self.history, -direction)
		}
	case urHarnessFocusPills:
		if up {
			self.prompt()
		}
	case urHarnessFocusSearch:
		if self.search.query == self.query {
			self.moveChoice(self.search.rows, direction)
		}
	case urHarnessFocusTakeover:
		self.moveChoice(self.activeTakeoverRows(), direction)
	}
}
