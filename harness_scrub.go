//go:build !ios_extension && !sidecar_http

// The Harness's side of DESIGN-COMPUTE §37.8 (D-SCRUB-5): the live check before every model call an agent makes, its
// markers' values kept in the run's fills, and the notes a tool shows where a fill was kept back.

package sidecar

import (
	"context"
	"strings"
	"unicode/utf8"
)

// The place a model call's text is met. A format value.
const harnessScrubPlaceModelCall = "model_call"

// The place a tool's result is met before a part of it shows. A format value.
const harnessScrubPlaceToolResult = "tool_result"

// request as the model may read it (scrub_live.go): every listed value the person chose to redact and every match of
// ur's formats replaced by its marker, each marker kept in the run's fills; the call's model noted on each value that
// goes as written, for its card and its caveat.
func (self *harnessAgent) liveCheckRequest(request *InferRequest, expected *InferCatalogResolution) *InferRequest {
	check := self.harness.liveCheck
	if check == nil || request == nil || self.run == nil {
		return request
	}
	runId := self.run.Id()
	where := &RedactWhere{RunId: &runId, Place: harnessScrubPlaceModelCall}
	var sentTo *RedactionSentTo
	if expected != nil && expected.Entry != nil {
		sentTo = &RedactionSentTo{Kind: "model", Provider: expected.Entry.Provider, Model: expected.Name,
			Label: string(expected.Entry.Label), RunId: &runId, AtMs: self.harness.clock.Now().UnixMilli()}
	}
	safe, changed := check.redactRequest(request, where, self.run.ScrubFills(), sentTo)
	if !changed {
		return request
	}
	return safe
}

// text as the model, the record and the screens may read it, for a place about to show a part of it: the check of what it
// shows reads no value in a part of one (§37.8).
func (self *HarnessRun) checkedText(text string) string {
	if self == nil || self.harness == nil {
		return text
	}
	runId := self.runId
	return self.harness.liveCheck.RedactText(text, &RedactWhere{RunId: &runId, Place: harnessScrubPlaceToolResult}, self.ScrubFills(), nil)
}

// The run whose tool ctx runs, nil outside one.
func harnessRunOf(ctx context.Context) *HarnessRun {
	call, ok := HarnessCallFromContext(ctx)
	if !ok {
		return nil
	}
	return call.Run()
}

// A tool's text from a command of the enclave's own container, checked as a run's own is: its host does not know the run.
func (self *Harness) checkedText(text string) string {
	return self.liveCheck.RedactText(text, &RedactWhere{Place: harnessScrubPlaceToolResult}, nil, nil)
}

// checkedText for a text its source cut at a limit or has not finished: the end that may be the beginning of a value goes.
func (self *HarnessRun) checkedStart(text string) string {
	text = self.checkedText(text)
	if self == nil || self.harness == nil {
		return text
	}
	return self.harness.liveCheck.uncut(text)
}

// checkedText for what a running command has written so far: its last line, unfinished, may be the beginning of a value,
// and so may the whole lines before it of an encoded value printed over many.
func (self *HarnessRun) checkedSoFar(text string) string {
	text = self.checkedText(text)
	if self == nil || self.harness == nil {
		return text
	}
	whole := text[:strings.LastIndexAny(text, "\r\n")+1]
	for minRun := self.harness.liveCheck.decodeMinRun(); scrubWrapsAfter(whole, minRun); {
		whole = whole[:strings.LastIndexAny(strings.TrimRight(whole, " \t\r\n"), "\r\n")+1]
	}
	return text[:max(len(self.harness.liveCheck.uncut(text)), len(whole))]
}

// The lines a tool's result opens with for each marker kept back from its destination, as the person reads them
// (§37.8's refused row): empty for none.
func harnessScrubRefusalNote(refusals []string) string {
	note := ""
	for _, refusal := range refusals {
		note += refusal + "\n"
	}
	return note
}

// A single call's adjacent text deltas. Retaining the tail across callbacks
// lets a match span chunks before either a record or a subscriber reads it.
type harnessScrubStream struct {
	check   *ScrubLiveCheck
	fills   *ScrubRunFills
	where   *RedactWhere
	receive func(*InferEvent)
	kind    InferEventKind
	tail    string
	// The last short word already delivered, in case the next delta
	// continues a longer encoded run at an unaligned offset.
	lookback         string
	list             *RedactionList
	pending          []string
	pendingByteCount int
	holdByteCount    int
	hold             bool
	hidden           bool
}

// The retained text belongs only to this dispatch and ends with its stream.
func (self *harnessAgent) newScrubStream(receive func(*InferEvent)) *harnessScrubStream {
	stream := &harnessScrubStream{receive: receive}
	if self.harness != nil && self.run != nil {
		stream.check = self.harness.liveCheck
		stream.fills = self.run.ScrubFills()
		id := self.run.Id()
		stream.where = &RedactWhere{RunId: &id, Place: "model_output"}
	}
	return stream
}

// Flushes before the next kind of event so reasoning and visible text stay separate.
func (self *harnessScrubStream) accept(event *InferEvent) {
	if self.kind != event.Kind {
		self.flush()
	}
	if self.check == nil || (event.Kind != InferEventText && event.Kind != InferEventReasoning) {
		self.receive(event)
		return
	}
	if self.kind == "" {
		self.kind = event.Kind
		self.list = self.check.activeList()
		self.holdByteCount = self.check.Settings().StreamHoldByteCount
		if self.holdByteCount <= 0 {
			self.holdByteCount = DefaultScrubSettings().StreamHoldByteCount
		}
	}
	if self.hidden || event.Text == "" {
		return
	}
	// A boundary at the start of a delta also completes the prior word.
	if scrubStreamSpace(event.Text[0]) {
		if !self.wraps(event.Text[:len(event.Text)-len(strings.TrimLeft(event.Text, " \r\n\t"))]) {
			self.release(false)
		}
		if len(self.pending) == 0 {
			self.lookback = ""
		}
	}
	if self.hidden {
		return
	}
	if len(event.Text) > self.holdByteCount-self.pendingByteCount-len(self.lookback) || self.check.activeList() != self.list {
		self.withhold()
		return
	}
	self.pending = append(self.pending, event.Text)
	self.pendingByteCount += len(event.Text)
	if scrubStreamSpace(event.Text[len(event.Text)-1]) {
		self.release(false)
	} else if self.lookback == "" && len(self.pending) == 1 && self.plainWordEnd(event.Text) {
		self.release(false)
		if !self.hold && !self.hidden {
			self.lookback = strings.Clone(event.Text[strings.LastIndexAny(event.Text, " \r\n\t")+1:])
		}
	}
}

// A provider may wait for its first ordinary text to reach the caller
// before cancellation. Release complete prose without waiting for another
// delta. An open token, a possible encoded run or a partial mandatory
// prefix still needs lookahead. release keeps the listed-value window.
func (self *harnessScrubStream) plainWordEnd(text string) bool {
	last := text[strings.LastIndexAny(text, " \r\n\t")+1:]
	if self.list != nil || len(last) == 0 || len(last) >= self.check.Settings().decodeMinRun() {
		return false
	}
	for _, b := range []byte(last) {
		if b < 'a' || 'z' < b {
			return false
		}
	}
	for _, rule := range redactRules {
		if !scrubAlwaysRuleIds[rule.id] {
			continue
		}
		for _, prefix := range rule.keywords {
			for i := 1; i <= len(prefix) && i <= len(last); i++ {
				if strings.HasSuffix(last, prefix[:i]) {
					return false
				}
			}
		}
	}
	// The lowercase initial of a base64 URnetwork key precedes an
	// uppercase letter. Other mandatory runs start with punctuation,
	// digits or uppercase letters in these encodings.
	return !strings.HasSuffix(last, "d")
}

// These separators cannot occur inside base64, hex, percent runs or an
// ordinary URnetwork key. A partial escape or PEM block can span spaces.
func scrubStreamSpace(b byte) bool {
	return b == ' ' || b == '\n' || b == '\t' || b == '\r'
}

// Losing the list or reaching the bound makes the rest of this block unsafe.
func (self *harnessScrubStream) withhold() {
	self.hidden = true
	self.lookback = ""
	self.pending = nil
	self.tail = ""
	self.receive(&InferEvent{Kind: self.kind, Text: "[REDACTED]"})
}

// Whether text ends in a line that ends in one run of at least minRun bytes, as base64 and xxd print a long value: the
// next line may go on with it, and a value across the two shows in neither alone. A line ends at its "\r" too, whose "\n"
// may come only with the next delta.
func scrubWrapsAfter(text string, minRun int) bool {
	body := strings.TrimRight(text, " \t")
	line := strings.TrimSuffix(strings.TrimSuffix(body, "\n"), "\r")
	if len(line) == len(body) || len(line) < minRun {
		return false
	}
	for _, b := range []byte(line[len(line)-minRun:]) {
		if !scrubIsBase64(b) {
			return false
		}
	}
	return true
}

// scrubWrapsAfter for what waits, with next after it, read no further back than it takes: to the word that went ahead of
// what waits, which begins its line's run.
func (self *harnessScrubStream) wraps(next string) bool {
	minRun := self.check.decodeMinRun()
	line, i := next, len(self.pending)-1
	for ; 0 <= i && len(strings.TrimRight(line, " \r\n\t")) < minRun; i -= 1 {
		line = self.pending[i] + line
	}
	if i < 0 {
		line = self.lookback + line
	}
	return scrubWrapsAfter(line, minRun)
}

// Check the whole spelling before making any marker. A credential prefix
// can be a valid key itself. Masking it early would expose the suffix.
func (self *harnessScrubStream) release(final bool) {
	if self.hidden || self.hold && !final || len(self.pending) == 0 && (!final || self.tail == "") || !final && self.wraps("") {
		return
	}
	raw := strings.Join(self.pending, "")
	if !final && (strings.ContainsAny(raw, "\\\x00") || strings.Contains(raw, "&#") ||
		strings.Contains(strings.ToUpper(raw), "-----BEGIN")) {
		self.hold = true
		return
	}
	if self.check.activeList() != self.list {
		self.withhold()
		return
	}
	pieces := self.pending
	self.pending = nil
	self.pendingByteCount = 0
	clean := self.check.RedactText(self.lookback+self.tail+raw, self.where, self.fills, nil)
	if self.check.activeList() != self.list || !strings.HasPrefix(clean, self.lookback) {
		self.withhold()
		return
	}
	clean = clean[len(self.lookback):]
	self.lookback = ""
	keep := 0
	if !final && self.list != nil {
		self.list.stateLock.Lock()
		for _, lengths := range self.list.windows {
			for length := range lengths {
				keep = max(keep, length-1)
			}
		}
		for length := range self.list.variables {
			keep = max(keep, length-1)
		}
		self.list.stateLock.Unlock()
		if strings.Contains(clean, "&") {
			// a value may stand here with each of its characters as an entity, whose spaces end no run
			keep *= scrubEncodedByteCount
		}
	}
	// Unchanged responses keep the provider's original event boundaries
	// for the checked collector's length-framed digest.
	if keep == 0 && self.tail == "" && clean == raw {
		for _, piece := range pieces {
			self.receive(&InferEvent{Kind: self.kind, Text: piece})
		}
		return
	}
	self.tail = clean
	cut := len(self.tail) - keep
	if cut <= 0 {
		return
	}
	for cut < len(self.tail) && cut > 0 && !utf8.RuneStart(self.tail[cut]) {
		cut--
	}
	for _, span := range redactMarkerPattern().FindAllStringIndex(self.tail, -1) {
		if span[0] < cut && cut < span[1] {
			cut = span[1]
		}
	}
	if cut > 0 {
		self.receive(&InferEvent{Kind: self.kind, Text: self.tail[:cut]})
		self.tail = self.tail[cut:]
	}
}

// Finish a block before its terminal event or the other text kind.
func (self *harnessScrubStream) flush() {
	self.release(true)
	self.kind = ""
	self.lookback = ""
	self.list = nil
	self.hold = false
	self.hidden = false
	self.pendingByteCount = 0
}
