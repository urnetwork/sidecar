//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

import (
	"strings"
	"testing"
	"time"
)

func TestThreadStoppedCardRecoversOnlyTheExactCanceledQuestion(t *testing.T) {
	world := newHarnessThreadTestWorld(t, true)
	agent := world.agent.(*harnessAgent)
	harness := world.world.harness
	ctx := t.Context()
	zero := 0
	at := time.Unix(1_800_000_000, 0).UTC()
	request := &HarnessQuestionRequest{Id: NewId(), AgentId: agent.id, RunId: agent.run.Id(), AskedAt: at, Attended: true, Tainted: true,
		Questions: []HarnessQuestion{
			{Question: "Which counter?", Header: "Counter", Options: []HarnessQuestionOption{{Label: "Samples", Description: "Count samples"}, {Label: "Rows", Description: "Count rows"}}},
			{Question: "Which cache size?", Header: "Size", Recommended: &zero, Options: []HarnessQuestionOption{
				{Label: "64 MiB", Description: "Smaller cache", Preview: "Keeps the memory cap."}, {Label: "128 MiB", Description: "Larger cache"}}},
		}}
	entry := func() harnessQuestionEntryIdentity {
		return harnessQuestionEntryIdentity{Key: "entry", NodeId: NewId(), ItemSha256: [32]byte{1}, ChainSha256: [32]byte{2}}
	}
	doc := &harnessQuestionPrompt{Version: harnessQuestionJournalVersion, Prompt: harnessQuestionPromptPosition{Entry: entry(), Order: 1},
		Records: []harnessQuestionRecord{{Turn: entry(), TurnCount: 1, CallId: "question", Request: *request, Resolution: request.resolution(at, HarnessQuestionCanceled)}}}
	harness.threads.questionStopped(request)
	agent.threadsLeftOpen(nil, &harnessRunEnd{stopReason: HarnessStopAborted, aborted: true})
	thread := world.counted(t)["Which cache size?"]
	if thread == nil {
		t.Fatal("missing question")
	}
	choice := &ThreadChoice{Verb: ThreadFinish, Id: threadReviewId(thread.Id)}
	if _, err := harness.PreviewThread(ctx, choice); err == nil {
		t.Fatal("inferred a card without proof")
	}
	save := func() {
		if err := harness.questions.journal.save(request.RunId, doc); err != nil {
			t.Fatal(err)
		}
	}
	save()
	for _, unsafe := range []string{"suppressed option", "[REDACTED:private]", "%5BREDACTED%3Aprivate%5D"} {
		doc.Records[0].Request.Questions[1].Options[1].Description = unsafe
		save()
		if _, err := harness.PreviewThread(ctx, choice); err == nil {
			t.Fatal("recovered masked option")
		}
	}
	doc.Records[0].Request.Questions[1].Options[1].Description = "Larger cache"
	save()
	card, err := harness.PreviewThread(ctx, choice)
	if err != nil || card.Question == nil || !card.Untrusted || len(card.Question.Questions) != 1 || card.Question.Questions[0].Options[1].Label != "128 MiB" || card.Need != "answers" || card.Digest != "" {
		t.Fatal("wrong card", card, err)
	}
	doc.Records[0].Request.Questions[1].MultiSelect = true
	save()
	choice.Answers = []HarnessQuestionAnswer{{Question: 0, Choices: []int{0, 1}}}
	if _, err := harness.PreviewThread(ctx, choice); err == nil {
		t.Fatal("combined labels disclosed protected words")
	}
	doc.Records[0].Request.Questions[1].MultiSelect = false
	save()
	own := "My own answer"
	choice.Answers = []HarnessQuestionAnswer{{Question: 0, Other: &own}}
	decision, err := harness.threadDecision(ctx, choice)
	if err != nil || decision.message != own || !decision.origin.Trusted() {
		t.Fatal("missing personal answer", err)
	}
	choice.Answers = nil
	choice.Recommended = true
	decision, err = harness.threadDecision(ctx, choice)
	if err != nil || decision.origin.Trusted() || decision.message != "64 MiB" {
		t.Fatal("recommendation provenance", err)
	}
	preview, err := harness.PreviewThread(ctx, choice)
	if err != nil || !strings.Contains(strings.Join(preview.Lines, " "), "Keeps the memory cap.") {
		t.Fatal("missing full option", err)
	}
	doc.Records[0].Resolution = request.recommend(at, HarnessQuestionTimeout)
	save()
	if err := harness.ApplyThread(ctx, choice, preview.Digest, SidecarActConfirmed); err == nil {
		t.Fatal("already resolved question")
	}
	// nobody answered in time, so nothing was decided
	doc.Records[0].Resolution = request.unanswered(at, HarnessQuestionTimeout)
	doc.Records[0].Request.Questions[1].Options[0].Preview = "Changed preview"
	save()
	if err := harness.ApplyThread(ctx, choice, preview.Digest, SidecarActConfirmed); err == nil {
		t.Fatal("changed card")
	}
	preview, err = harness.PreviewThread(ctx, choice)
	if err != nil {
		t.Fatal(err)
	}
	world.router.script(harnessTextCall("Recorded."))
	log := harnessCollect(t, world.agent)
	if err := harness.ApplyThread(ctx, choice, preview.Digest, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	log.until(t, HarnessEventAgentSettled)
	closed, err := world.store.Get(ctx, thread.Id)
	if err != nil || closed.Thread.State != ThreadStateFinished || len(world.router.made()) != 1 || world.counted(t)["Which counter?"] == nil {
		t.Fatal("continuation scope", err)
	}
}
func (self *threadTestLog) projectDetached(text []byte) ([]byte, int, error) {
	if strings.Contains(string(text), "suppressed option") || string(text) == "64 MiB\n128 MiB" {
		return nil, 1, nil
	}
	return text, 0, nil
}

func (self *threadTestLog) unsafeDetachedMarker(text []byte) bool {
	return strings.Contains(string(text), "[REDACTED:") || strings.Contains(string(text), "%5BREDACTED")
}
