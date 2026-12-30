//go:build !ios_extension && !sidecar_http && !js

// What a driven harness reports of one turn, as this Harness's events and record (DESIGN-COMPUTE §43.11, §7.6). Each
// response of its model is one assistant message, journaled once it asks for a permission, answers a result or ends;
// each call's result follows it, untrusted. A call the harness never answered ends as stopped, so no message is left
// with a call open. Its tokens aren't counted here: the gateway its model calls go through charges and counts them.
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"time"
	"unicode/utf8"
)

// One of the harness's tool calls.
type harnessDrivenCall struct {
	call *HarnessPiToolCall
	// when its message was journaled, zero before
	startedAt time.Time
}

// One turn. The link calls delta, call and result one at a time, in the order the harness reports them.
type harnessDrivenTurn struct {
	driven *HarnessDriven
	agent  *harnessAgent
	// the run's own context, which a stop ends
	ctx context.Context
	// closed once the turn's record failed, which ends the turn
	failed chan struct{}

	stateLock   sync.Mutex
	newMessages *[]*HarnessPiMessage
	err         error
	ended       bool
	// the open message and the harness's id for it, nil between messages
	stream *harnessStream
	source string
	// the last message journaled and its entry, the person's own before the first
	message *HarnessPiMessage
	entryId string
	count   int
	results []*HarnessPiMessage
	// what goes to the harness from the agent's inbox with this turn's message, in order, nil once the harness has it
	arriving []*harnessDrivenArrival
	// the calls with no result yet, and the order they came in
	calls map[string]*harnessDrivenCall
	order []string
	// the prompts with the person, by the harness's ids
	asks   map[string]context.CancelFunc
	asking sync.WaitGroup
	// how many of them wait for the person's answer
	askedCount int
}

// One message from the agent's inbox on its way to the harness. A turn that ends without the harness having it leaves it
// in the inbox, for the next message to the harness or, where that one is over, for the next one's conversation.
type harnessDrivenArrival struct {
	// puts it in the record and shows it
	journal func(ctx context.Context) error
	// takes it from the inbox
	taken func()
}

// What the Harness itself says of an inbox message, which goes to the harness before it and outside its fence. A note that
// doesn't journal ends nothing (harnessAgent.deliverInboxNote).
func (self *harnessDrivenTurn) inboxNote(note string) *harnessDrivenArrival {
	return &harnessDrivenArrival{journal: func(ctx context.Context) error {
		self.agent.deliverInboxNote(ctx, note, self.newMessages)
		return nil
	}, taken: func() {}}
}

// The turn for one message, which is not in the record yet.
func newHarnessDrivenTurn(ctx context.Context, driven *HarnessDriven, agent *harnessAgent, newMessages *[]*HarnessPiMessage) *harnessDrivenTurn {
	return &harnessDrivenTurn{driven: driven, agent: agent, ctx: ctx, failed: make(chan struct{}), newMessages: newMessages,
		calls: map[string]*harnessDrivenCall{}, asks: map[string]context.CancelFunc{}}
}

// The harness has the turn's message, as its first answer to it shows: it is in the conversation from now on, however the
// turn ends, so what came with it from the agent's inbox is in the record and taken there (§20.7).
func (self *harnessDrivenTurn) took() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.ended {
		self.tookWithLock()
	}
}

// took, before anything of the turn's own is in the record. The caller holds stateLock.
func (self *harnessDrivenTurn) tookWithLock() {
	arriving := self.arriving
	self.arriving = nil
	for _, arrival := range arriving {
		if self.err == nil {
			if err := arrival.journal(context.WithoutCancel(self.ctx)); err != nil {
				self.failWithLock(err)
			}
		}
		// said again, it would be in the conversation twice: a record that failed is what the run's end tells of
		arrival.taken()
	}
}

// Text or thinking of the message the harness knows as source.
func (self *harnessDrivenTurn) delta(source string, kind string, text string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.ended || text == "" {
		return
	}
	self.openWithLock(source)
	self.stream.delta(kind, text)
}

// A tool call of source's message, "" for the one open now.
func (self *harnessDrivenTurn) call(source string, call *HarnessPiToolCall) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.ended || call.Id == "" || self.calls[call.Id] != nil {
		return
	}
	if len(call.Arguments) == 0 || !json.Valid(call.Arguments) {
		call.Arguments = json.RawMessage("{}")
	}
	self.openWithLock(source)
	self.calls[call.Id] = &harnessDrivenCall{call: call}
	self.order = append(self.order, call.Id)
	for _, kind := range []InferEventKind{InferEventToolCallStart, InferEventToolCallArgs, InferEventToolCallEnd} {
		self.stream.take(&InferEvent{Kind: kind, ToolCall: &InferToolCall{Id: call.Id, Name: call.Name, Arguments: string(call.Arguments)}})
	}
}

// A call's result.
func (self *harnessDrivenTurn) result(callId string, text string, isError bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.ended {
		return
	}
	self.resultWithLock(callId, text, isError)
}

// Opens source's message, closing the one before it. The caller holds stateLock.
func (self *harnessDrivenTurn) openWithLock(source string) {
	if self.stream != nil && (source == "" || source == self.source) {
		return
	}
	self.tookWithLock()
	self.closeWithLock()
	if self.message != nil {
		self.endWithLock()
		self.agent.emit(NewHarnessTurnStartEvent())
		self.agent.hooks(func(hook HarnessTurnHook) { hook.TurnStart(self.agent) })
	}
	self.source = source
	self.stream = &harnessStream{agent: self.agent, model: self.driven.start.Model, provider: self.driven.provider, toolIndexes: map[string]int{}}
}

// Journals and shows the open message, and its calls as started. The caller holds stateLock.
func (self *harnessDrivenTurn) closeWithLock() {
	stream := self.stream
	if stream == nil {
		return
	}
	self.stream = nil
	stream.closeOpen()
	stream.start()
	stopReason := HarnessPiStopStop
	if 0 < len(stream.toolIndexes) {
		stopReason = HarnessPiStopToolUse
	}
	message := stream.message(stopReason, "")
	// what the harness did is kept however the run ends
	entry, err := self.agent.journalMessage(context.WithoutCancel(self.ctx), message, false, "")
	if err != nil {
		self.failWithLock(err)
	} else {
		self.entryId = entry.Id()
	}
	self.count += 1
	self.message, self.results = message, nil
	self.agent.emitCallEnd(message, self.driven.kind, nil, Id{})
	*self.newMessages = append(*self.newMessages, message)
	for _, call := range message.ToolCalls() {
		if open := self.calls[call.Id]; open != nil {
			open.startedAt = self.agent.harness.clock.Now()
			self.agent.emit(NewHarnessToolExecutionStartEvent(call.Id, call.Name, call.Arguments))
		}
	}
}

// Ends the last message's turn. The caller holds stateLock.
func (self *harnessDrivenTurn) endWithLock() {
	self.agent.emit(NewHarnessTurnEndEvent(self.message, self.results))
	self.agent.hooks(func(hook HarnessTurnHook) { hook.TurnEnd(self.agent) })
	if err := self.agent.harness.journal.TurnEnd(context.WithoutCancel(self.ctx), self.agent.run.Id()); err != nil {
		self.agent.harness.log.Warningf("[harness]the turn's entries did not leave: %v", err)
	}
}

// The caller holds stateLock.
func (self *harnessDrivenTurn) resultWithLock(callId string, text string, isError bool) {
	open := self.calls[callId]
	if open == nil {
		return
	}
	if open.startedAt.IsZero() {
		self.closeWithLock()
	}
	delete(self.calls, callId)
	if limit := self.agent.harness.settings.OutputByteCount; limit < len(text) {
		text = harnessDrivenHead(self.agent.run.checkedText(text), limit)
	}
	durationMs := self.agent.harness.clock.Now().Sub(open.startedAt).Milliseconds()
	self.agent.emit(NewHarnessToolExecutionEndEvent(callId, open.call.Name,
		&HarnessToolResultPayload{Content: []*HarnessPiBlock{NewHarnessPiTextBlock(text)}}, isError, &durationMs))
	result := &harnessCallResult{toolCall: open.call, text: text, keep: true, isError: isError, untrusted: true, durationMs: &durationMs}
	message, err := self.agent.persistResult(context.WithoutCancel(self.ctx), result, nil)
	if err != nil {
		self.failWithLock(err)
		return
	}
	self.results = append(self.results, message)
	*self.newMessages = append(*self.newMessages, message)
}

// Notes that the turn's record failed, the first error alone. The caller holds stateLock.
func (self *harnessDrivenTurn) failWithLock(err error) {
	if self.err == nil {
		self.err = err
		close(self.failed)
	}
}

// Takes back the prompt the harness knows as id.
func (self *harnessDrivenTurn) withdraw(id string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if cancel := self.asks[id]; cancel != nil {
		cancel()
	}
}

// Puts a prompt of the harness's to the person beside the turn, so the harness is still read. Its answer is dropped
// where the harness took the prompt back or the turn is over: neither waits for one. A prompt that nobody is asked about is
// answered as any other request of the harness's, beside its reader (HarnessDriven.answer).
func (self *harnessDrivenTurn) ask(ask *harnessDrivenAsk) {
	ctx, refused := self.askPerson(ask)
	if ctx != nil {
		self.driven.answer(func() error {
			// ends its context, which the turn would keep to its end
			defer self.withdraw(ask.id)
			return ask.tell(ctx, nil, refused)
		}, self.noteAnswer)
	}
}

// Asks the person where they can be, answering nil, and else why not and the prompt's own context.
func (self *harnessDrivenTurn) askPerson(ask *harnessDrivenAsk) (context.Context, string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.ended || self.asks[ask.id] != nil {
		return nil, ""
	}
	self.tookWithLock()
	// a card shows after the message whose call it is about
	self.closeWithLock()
	if self.err != nil {
		return nil, ""
	}
	ctx, cancel := context.WithCancel(self.ctx)
	self.asks[ask.id] = cancel
	settings := self.driven.settings
	switch {
	case ask.refused != "":
		return ctx, ask.refused
	case settings.PromptTimeout <= 0:
		return ctx, "This agent's prompts are off, so nobody was asked and it was denied."
	case max(settings.PromptMaxCount, 1) <= self.askedCount:
		return ctx, fmt.Sprintf("Nobody was asked: %d of its prompts wait for the person already. Ask again once one is answered.", self.askedCount)
	}
	self.askedCount += 1
	self.driven.askCount += 1
	order, entryId, count := self.driven.askCount, self.entryId, max(self.count, 1)
	self.asking.Add(1)
	go func() {
		defer self.asking.Done()
		defer cancel()
		resolution, refused := self.put(ctx, ask, order, entryId, count)
		if resolution != nil {
			// the harness may ask its next as soon as it hears of this one
			self.answered()
		} else {
			// one that nobody could answer comes back at once, so its place is free once the harness has read why
			defer self.answered()
		}
		self.noteAnswer(ask.tell(ctx, resolution, refused))
	}()
	return nil, ""
}

// Frees a prompt's place among those with the person.
func (self *harnessDrivenTurn) answered() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.askedCount -= 1
}

// Notes a prompt's answer that did not reach the harness, which fails the turn.
func (self *harnessDrivenTurn) noteAnswer(err error) {
	if err != nil {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.failWithLock(err)
	}
}

// The person's resolution, or why there is none.
func (self *harnessDrivenTurn) put(ctx context.Context, ask *harnessDrivenAsk, order uint64, entryId string, count int) (*HarnessQuestionResolution, string) {
	waits := self.driven.settings.PromptTimeout
	harness := self.agent.harness
	call := NewHarnessCall(&HarnessCallArgs{
		Run: self.agent.run, AgentName: self.agent.cardName(), ToolCallId: "prompt-" + strconv.FormatUint(order, 10), ToolName: HarnessToolAskPerson,
	})
	resolution, err := harness.questions.askPrompt(self.agent.workContext(ctx), call, harnessQuestionTurn{
		id:        entryId,
		prompt:    harnessQuestionPromptPosition{Entry: harnessQuestionEntryOf(ctx, harness.journal, self.agent.run.Id(), entryId), Order: order},
		turnCount: count,
		waits:     waits,
	}, ask.questions)
	switch {
	case ctx.Err() != nil:
		return nil, ""
	case errors.Is(err, ErrHarnessWaitDeadline):
		return nil, "The agent's own time limit came before an answer, so it was denied."
	case err != nil:
		harness.log.Warningf("[harness]a driven harness's prompt was not shown: %v", err)
		return nil, "The question could not be shown to the person, so it was denied."
	case resolution.Source == HarnessQuestionPerson:
		return resolution, ""
	default:
		return nil, fmt.Sprintf("Nobody answered within %s, so it was denied.", harnessDrivenTime(waits))
	}
}

// Ends the turn: its prompts go, its open calls end as stopped, and its last message is journaled.
func (self *harnessDrivenTurn) finish() error {
	self.stateLock.Lock()
	self.ended = true
	for _, cancel := range self.asks {
		cancel()
	}
	self.stateLock.Unlock()
	// a prompt's own record is written before the turn's end is
	self.asking.Wait()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.closeWithLock()
	for _, callId := range self.order {
		self.resultWithLock(callId, "It was stopped before it finished.", true)
	}
	if self.message != nil {
		self.endWithLock()
	}
	return self.err
}

// text's first count bytes at most, saying what was left out.
func harnessDrivenHead(text string, count int) string {
	if len(text) <= count {
		return text
	}
	cut := max(count, 0)
	for 0 < cut && !utf8.RuneStart(text[cut]) {
		cut -= 1
	}
	return fmt.Sprintf("%s\n[the first %d of %d bytes]", text[:cut], cut, len(text))
}
