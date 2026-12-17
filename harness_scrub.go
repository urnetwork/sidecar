//go:build !ios_extension && !sidecar_http

// The Harness's side of DESIGN-COMPUTE §37.8 (D-SCRUB-5): the live check before every model call an agent makes, its
// markers' values kept in the run's fills, and the notes a tool shows where a fill was kept back.

package sidecar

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
