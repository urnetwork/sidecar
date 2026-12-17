//go:build !ios_extension && !sidecar_http

// The Harness's side of DESIGN-COMPUTE §37.8 (D-SCRUB-5): the live check before every model call an agent makes, its
// markers' values kept in the run's fills, and the notes a tool shows where a fill was kept back.

package sidecar

import "unicode/utf8"

// The place a model call's text is met. A format value.
const harnessScrubPlaceModelCall = "model_call"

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
	return check.RedactRequest(request, where, self.run.ScrubFills(), sentTo)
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
	self.kind = event.Kind
	self.tail = self.check.RedactText(self.tail+event.Text, self.where, self.fills, nil)
	keep := 0
	if list := self.check.activeList(); list != nil {
		func() {
			list.stateLock.Lock()
			defer list.stateLock.Unlock()
			for _, lengths := range list.windows {
				for length := range lengths {
					keep = max(keep, length-1)
				}
			}
		}()
	}
	cut := len(self.tail) - keep
	if cut <= 0 {
		return
	}
	for cut < len(self.tail) && cut > 0 && !utf8.RuneStart(self.tail[cut]) {
		cut--
	}
	for _, span := range redactMarkerPattern.FindAllStringIndex(self.tail, -1) {
		if span[0] < cut && cut < span[1] {
			cut = span[1]
		}
	}
	if cut > 0 {
		self.receive(&InferEvent{Kind: self.kind, Text: self.tail[:cut]})
		self.tail = self.tail[cut:]
	}
}

// Emits a completed tail, if any.
func (self *harnessScrubStream) flush() {
	if self.tail != "" {
		self.receive(&InferEvent{Kind: self.kind, Text: self.tail})
		self.tail = ""
	}
}
