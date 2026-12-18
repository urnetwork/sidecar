//go:build !ios_extension && !sidecar_http && !js && !plan9 && !wasip1

// The situation note (DESIGN-COMPUTE §33.8): a trusted note the Harness writes, which opens each new prompt in both
// modes before the person's words. A prompt and each follow-up taken up once no work remained open one; a steer, a
// retry or a resume does not.
//
//	what      the date, time and time zone, the profile, the device's label from the verified config, the run's open
//	          Work steps and items and its waiting questions, and in a worktree its status, last commits and branch
//	          (harness_situation_note.go, harness_situation_worktree.go); nothing from the person's other runs
//	trust     a custom_message node of type ur-harness-situation, journaled untrusted=false, so the model reads it
//	          unfenced, apart from the person's words, which keep their own fence where their origin is not trusted;
//	          the branch, the one free text, is left out of a tainted run's note
//	size      at most HarnessSituationSettings.TokenCount (400) by the selected model's tokenizer where the network
//	          gives one, else the Harness's estimate; and the whole first request with the note, the person's words
//	          and the note's framing must fit what the window leaves before the model's answer and the compaction
//	          reserve, and the context's own estimate must stay under the compaction threshold, else the note is
//	          withheld whole for this prompt; it never shortens the person's words or causes a compaction
//	order     journaled before the person's message, so the record and every rebuild carry it where it was sent
//	off       TokenCount zero turns it off; a leg without the worktree reader delivers none (harness_situation_off.go)

package sidecar

import (
	"context"
	"encoding/json"
	"reflect"
	"slices"
)

// A custom message, distinct from a person's words, tool output and the compaction instruction.
const harnessSituationCustomType = "ur-harness-situation"

// What the turn owner knows for this prompt. The input count includes the conversation, the pending words
// and images, system text, tool schemas and framing, excluding only the note's text. An unknown count
// withholds the note. The counter, where available, belongs to this selection.
type harnessSituationPrompt struct {
	selection   *InferCatalogResolution
	inputTokens int64
	settings    *HarnessSituationSettings
	countTokens func(string) (int64, error)
}

// Prepares a separate context entry on the current leaf, without changing the journal or the request.
// The turn owner must journal it before the prompt's first message and admit the same selection. A stale
// selection needs a fresh projection. A steer, retry or resume does not open another prompt.
func (self *harnessAgent) situationEntry(ctx context.Context, prompt *harnessSituationPrompt) *HarnessPiEntry {
	if ctx.Err() != nil || prompt == nil || prompt.selection == nil || prompt.selection.Entry == nil || prompt.inputTokens <= 0 {
		return nil
	}
	resolved := prompt.selection
	selection := *resolved
	inputTokens := prompt.inputTokens
	entry := selection.Entry
	window, output := entry.ContextWindow, entry.MaxOutput
	if entry.Kind != InferCatalogKindLocal && entry.Kind != InferCatalogKindTee && entry.Kind != InferCatalogKindDirect {
		return nil
	}
	if selection.Name == "" || selection.Name != entry.Name(selection.Effort) || !slices.Contains(entry.Efforts, selection.Effort) ||
		entry.Unavailable != "" || output <= 0 || window <= output {
		return nil
	}
	settings := self.harness.settings
	// Keep both the model's full answer and the compaction reserve available. A note alone must never
	// cause a compaction or displace even one token of the prompt.
	room := harnessSituationRoom(settings, entry)
	if room <= inputTokens {
		return nil
	}
	limits := prompt.settings.limits()
	limits.TokenCount = min(limits.TokenCount, room-inputTokens)
	if limits.TokenCount <= 0 || limits.ByteCount <= 0 {
		return nil
	}
	count := prompt.countTokens
	if count == nil {
		// Only the absence of a tokenizer permits an estimate. Never retry a failed counter as an estimate.
		count = func(text string) (int64, error) {
			return harnessEstimateTokens(settings, len(text)), nil
		}
	}
	position := func() (string, string, string) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.model, self.systemNodeId, self.leafNodeId
	}
	model, system, leaf := position()
	number := self.run.PromptCount()
	if number == 0 || model != selection.Name || system == "" || leaf == "" {
		return nil
	}
	// A resolution holds editable model fields. A provider pin, label or kind can change without
	// changing the canonical name. Keep the complete entry and the immutable signed selection.
	expected := entry.clone()
	text := self.harness.situationNote(ctx, self.id, self.run.Id(), &limits, count)
	current, currentSystem, currentLeaf := position()
	if text == "" || ctx.Err() != nil || current != model || currentSystem != system || currentLeaf != leaf ||
		number != self.run.PromptCount() || inputTokens != prompt.inputTokens || prompt.selection != resolved || *resolved != selection ||
		entry.policyModel != expected.policyModel || !reflect.DeepEqual(entry, expected) {
		return nil
	}
	return NewHarnessPiCustomMessageEntry(NewHarnessPiEntryId(), leaf, self.harness.clock.Now(), harnessSituationCustomType, text, false)
}

// What a window leaves for the prompt's request: the lesser of the compaction threshold and the window less the
// model's answer. Zero where the entry gives no usable window.
func harnessSituationRoom(settings *HarnessSettings, entry *InferCatalogEntry) int64 {
	if entry == nil {
		return 0
	}
	window, output := entry.ContextWindow, entry.MaxOutput
	if output <= 0 || window <= output {
		return 0
	}
	threshold, _ := harnessCompactionThresholds(settings, window)
	if threshold <= 0 || window < threshold {
		return 0
	}
	return min(threshold, window-output)
}

// Journals the situation note that opens a new prompt, just before the person's message is journaled, and emits it
// as a hidden custom message. untrusted and sender are the person's message's, so its words are counted fenced as the
// model will read them. A note that cannot be counted, does not fit or does not journal is left out, and the prompt
// goes on without it.
func (self *harnessAgent) deliverSituationNote(ctx context.Context, person *HarnessPiMessage, untrusted bool, sender string, newMessages *[]*HarnessPiMessage) {
	settings := self.harness.settings.Situation
	if limits := settings.limits(); ctx.Err() != nil || person == nil || self.profile != HarnessProfileLocal ||
		limits.TokenCount <= 0 || limits.ByteCount <= 0 {
		return
	}
	model, pending := func() (string, string) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.model, self.pendingModel
	}()
	selection, err := self.harness.modelEntry(ctx, model)
	if err != nil || selection == nil || selection.Entry == nil {
		return
	}
	room := harnessSituationRoom(self.harness.settings, selection.Entry)
	if pending != "" && pending != model {
		// the prompt's first call takes the pending model first: the note must fit its window too
		next, err := self.harness.modelEntry(ctx, pending)
		if err != nil || next == nil || next.Entry == nil {
			return
		}
		room = min(room, harnessSituationRoom(self.harness.settings, next.Entry))
	}
	countRequest, ok := self.harness.situationTokenizer(ctx, selection.Entry)
	if !ok {
		return
	}
	request, noteAt := self.situationRequest(ctx, selection, person, untrusted, sender)
	if request == nil {
		return
	}
	count := func(request *InferRequest) int64 {
		return harnessSituationRequestTokens(self.harness.settings, countRequest, request)
	}
	// the request without the note's text, its framing included
	inputTokens := count(request)
	if inputTokens <= 0 || room <= inputTokens {
		return
	}
	var countTokens func(string) (int64, error)
	if countRequest != nil {
		countTokens = func(text string) (int64, error) {
			return countRequest(&InferRequest{Model: selection.Name, Messages: []*InferMessage{harnessSituationMessage(text)}})
		}
	}
	entry := self.situationEntry(ctx, &harnessSituationPrompt{selection: selection, inputTokens: inputTokens, settings: settings,
		countTokens: countTokens})
	if entry == nil {
		return
	}
	content := entry.object.str("content")
	// the first request as it will be sent, the note in its place, within what every window it may meet leaves
	request.Messages[noteAt] = harnessSituationMessage(content)
	if total := count(request); total <= 0 || room < total {
		return
	}
	// the context's own estimate, which compaction reads, stays under the threshold with the note and the words
	threshold, _ := harnessCompactionThresholds(self.harness.settings, selection.Entry.ContextWindow)
	words := NewHarnessPiMessageEntry(NewHarnessPiEntryId(), entry.Id(), entry.Timestamp(), person)
	if threshold < self.contextTokens()+self.entryTokens(entry)+self.entryTokens(words) {
		return
	}
	if err := self.journalWith(ctx, entry, nil, false, ""); err != nil {
		self.harness.log.Warningf("[harness]the situation note was not journaled, so the prompt goes without it: %v", err)
		return
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.contextNodes = append(self.contextNodes, &harnessContextNode{entry: entry, tokens: self.entryTokens(entry)})
	}()
	message := NewHarnessPiCustomMessage(harnessSituationCustomType, content, false, nil, entry.Timestamp().UnixMilli())
	self.emitDeliveredMessage(message, newMessages)
}

// The note as the model reads it: a user message of its text alone.
func harnessSituationMessage(text string) *InferMessage {
	return &InferMessage{Role: InferRoleUser, Parts: []*InferPart{{Kind: InferPartText, Text: text}}}
}

// The prompt's first request without the note's text: the journal's render at the leaf for selection, an empty note
// message, then the person's message as the model reads it, fenced where untrusted. Answers the request and the
// note's index in it, nil where it does not render. The native journal renders without touching its last call.
func (self *harnessAgent) situationRequest(ctx context.Context, selection *InferCatalogResolution, person *HarnessPiMessage, untrusted bool, sender string) (*InferRequest, int) {
	system, leaf := func() (string, string) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.systemNodeId, self.leafNodeId
	}()
	if system == "" || leaf == "" {
		return nil, 0
	}
	runId, agentId := self.run.Id(), self.id
	var budget *InferBudgetRef
	if self.spec.Budget != nil {
		budget = &InferBudgetRef{Kind: InferBudgetHarness, Id: self.spec.Budget.Id}
	}
	args := &HarnessRenderArgs{RunId: runId, InputNodeId: leaf, SystemNodeId: system, Model: selection.Name, AgentId: &agentId,
		Budget: budget}
	var request *InferRequest
	var err error
	if journal, ok := self.harness.journal.(*harnessSessionJournal); ok && journal != nil {
		request, err = func() (*InferRequest, error) {
			journal.stateLock.Lock()
			defer journal.stateLock.Unlock()
			if journal.runs[runId] == nil {
				return nil, ErrSessionRenderRefused
			}
			request, _, err := journal.renderWithLock(args)
			return request, err
		}()
	} else {
		request, err = self.harness.journal.Render(ctx, args)
	}
	if err != nil || request == nil {
		return nil, 0
	}
	words := NewHarnessPiMessageEntry(NewHarnessPiEntryId(), leaf, self.harness.clock.Now(), person)
	item, err := SessionHarnessEntryWithTrust(words, untrusted, sender).Json()
	if err != nil {
		return nil, 0
	}
	message, err := sessionHarnessMessage(&SessionRenderItem{Item: item}, false, true)
	if err != nil || message == nil || message.Role != InferRoleUser {
		return nil, 0
	}
	noteAt := len(request.Messages)
	request.Messages = append(slices.Clone(request.Messages), harnessSituationMessage(""), message)
	return request, noteAt
}

// The tokens a whole request takes: countRequest's count where the model has a tokenizer, else the Harness's
// estimate of its JSON. Without a tokenizer an image's cost cannot be told from its bytes, so a request with one
// counts zero, which withholds the note. Zero for a failed count.
func harnessSituationRequestTokens(settings *HarnessSettings, countRequest func(*InferRequest) (int64, error), request *InferRequest) int64 {
	if countRequest != nil {
		// a tokenizer may keep or change what it is given, so it counts a detached copy
		encoded, err := json.Marshal(request)
		if err != nil {
			return 0
		}
		detached := &InferRequest{}
		if err := json.Unmarshal(encoded, detached); err != nil {
			return 0
		}
		detached.harnessSkillSectionByteCounts = slices.Clone(request.harnessSkillSectionByteCounts)
		count, err := countRequest(detached)
		if err != nil || count <= 0 {
			return 0
		}
		return count
	}
	for _, message := range request.Messages {
		for _, part := range message.Parts {
			if part != nil && part.Kind == InferPartImage {
				return 0
			}
		}
	}
	encoded, err := json.Marshal(request)
	if err != nil {
		return 0
	}
	return harnessEstimateTokens(settings, len(encoded))
}

// Use the model's tokenizer for prompt-size bands as well as budgeting.
func (self *Harness) hedgePromptTokens(ctx context.Context, entry *InferCatalogEntry, request *InferRequest) int64 {
	count, _ := self.situationTokenizer(ctx, entry)
	return harnessSituationRequestTokens(self.settings, count, request)
}
