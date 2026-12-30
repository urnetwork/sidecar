//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// Exercise the production redaction projector, its sealed-shaped thread log and the canceled
// request reader together. The private test uses synthetic credentials, clock and questions.
package sidecar

import (
	"errors"
	"fmt"
	"testing"
)

func TestThreadJoinedCanceledCardUnderCurrentRedactions(t *testing.T) {
	list := newTestRedactionList(t, nil, 61)
	redactor := newTestRedactor(t)
	allowed := true
	redactor.SetList(list, func() bool { return allowed })
	log := &threadRecordLog{record: &SidecarRecord{writer: &recordWriter{}}, redactor: redactor}
	store := newThreadStoreOn(log, nil, list.clock)
	store.history = func() (*RedactionList, error) {
		if !allowed {
			return nil, ErrThreadVaultUnavailable
		}
		return list, nil
	}
	h := &Harness{settings: DefaultHarnessSettings()}
	h.questions = newHarnessQuestions(h, nil, nil)
	run, agent := NewId(), NewId()
	zero := 0
	at := list.clock.Now()
	req := HarnessQuestionRequest{Id: NewId(), AgentId: agent, RunId: run, AskedAt: at, Attended: true, Tainted: true,
		Questions: []HarnessQuestion{{Question: "Which size?", Header: "Size", MultiSelect: true, Recommended: &zero, Options: []HarnessQuestionOption{
			{Label: "small", Description: "Lower limit"}, {Label: "large", Description: "Higher limit", Preview: "Uses more memory"}}}}}
	entry := func() harnessQuestionEntryIdentity {
		return harnessQuestionEntryIdentity{Key: "entry", NodeId: NewId(), ItemSha256: [32]byte{1}, ChainSha256: [32]byte{2}}
	}
	saved := &harnessQuestionPrompt{Version: harnessQuestionJournalVersion, Prompt: harnessQuestionPromptPosition{Entry: entry(), Order: 1},
		Records: []harnessQuestionRecord{{Turn: entry(), TurnCount: 1, CallId: "question", Request: req, Resolution: req.resolution(at, HarnessQuestionCanceled)}}}
	save := func() {
		if err := h.questions.journal.save(run, saved); err != nil {
			t.Fatal(err)
		}
	}
	save()
	version := &ThreadVersion{EntryId: NewId(), Thread: &Thread{Id: NewId(), Kind: ThreadKindQuestion, What: ThreadWhatAsked,
		Source: ThreadSource{Kind: ThreadSourceRun, RunId: &run, AgentId: &agent}, Title: "Which size?", DefaultChoice: "small", Where: ThreadWhere{Message: fmt.Sprintf("%s/0", req.Id)}}}
	c := &ThreadChoice{Id: threadReviewId(version.Thread.Id), Verb: ThreadFinish, Recommended: true}
	attempt := func(want bool) {
		t.Helper()
		d := &threadDecision{store: store, version: version}
		err := d.stoppedCard(h, c)
		if want {
			if err != nil || d.origin.Trusted() || !d.preview.Untrusted || d.message == "" {
				t.Fatal("verified answer missing", err)
			}
		} else if !errors.Is(err, ErrThreadReviewChanged) && !errors.Is(err, ErrThreadNeedsOwner) {
			t.Fatal("unsafe card", err)
		}
	}
	attempt(true)
	allowed = false
	attempt(false)
	allowed = true
	attempt(true)
	for _, value := range []string{"[REDACTED]", "%5BREDACTED%5D", "%255BREDACTED%255D"} {
		saved.Records[0].Request.Questions[0].Options[1].Preview = value
		save()
		attempt(false)
	}
	saved.Records[0].Request.Questions[0].Options[1].Preview = "Uses more memory"
	save()
	c.Recommended = false
	c.Answers = []HarnessQuestionAnswer{{Question: 0, Choices: []int{0, 1}}}
	attempt(true)
	if _, err := list.Redact([]byte("small\nlarge")); err != nil {
		t.Fatal(err)
	}
	attempt(false)
	c.Answers = nil
	c.Recommended = true
	attempt(true)
	if _, err := list.Redact([]byte("Higher limit")); err != nil {
		t.Fatal(err)
	}
	attempt(false)
}
