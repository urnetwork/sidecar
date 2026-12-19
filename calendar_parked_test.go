//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
	"testing"
	"time"
)

// Stand in only for the completed native write. CF-17 separately exercises the actual gate,
// signed decision and create-only writes through the model and provider adapters.
func testCalendarParkedWake(t *testing.T) (*harnessTestWorld, *harnessAgent, *calendarParkedSource, HarnessParkedCall, *calendarProposalProjection) {
	t.Helper()
	net := newTestConfigNet(t)
	host := &Sidecar{log: NewNoopLogger(), settings: DefaultSidecarSettings()}
	installTestMailCalendarAuthority(host, net, net.owner)
	core := &CalendarTools{settings: DefaultCalendarSettings()}
	component := &CalendarComponent{}
	host.compute.Store(newSidecarComputeComponents(host, []*sidecarComputeRegistration{
		newSidecarComputeRegistration(calendarToolsComponentName, func(_ *Sidecar) (*CalendarTools, error) { return core, nil }, nil),
		newSidecarComputeRegistration(calendarComponentName, func(_ *Sidecar) (*CalendarComponent, error) { return component, nil }, nil),
		testHarnessModelsRegistration(t, net.owner.sidecarId, net.ownerMemberId),
	}))
	t.Cleanup(host.closeComputeComponents)
	approval := newTestApprovalWorld(t)
	t.Cleanup(host.InstallGate(approval.gate))
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{CalendarToolAdd: harnessToolSpecs[CalendarToolAdd]}, &HarnessArgs{Gate: host, Network: &harnessSidecarNetwork{sidecar: host}})
	agent := world.agent(t, nil).(*harnessAgent)
	world.router.script(harnessTextCall("Ready."))
	log := harnessCollect(t, agent)
	harnessPromptIdle(t, agent, "Review the calendar.")
	waitHarnessTurnStop(t, agent, log, HarnessStopEnded)
	tool, _, ok := world.harness.Tools().Tool(CalendarToolAdd, HarnessProfileLocal)
	if !ok {
		t.Fatal("no native Calendar Add")
	}
	source := captureCalendarParkedSource(agent, tool)
	if source == nil || !source.current(agent) {
		t.Fatal("the installed Calendar Add lost its authority")
	}
	view := HarnessParkedCall{Id: NewId(), RunId: agent.run.Id(), AgentId: agent.id, CallId: "add", ToolName: CalendarToolAdd, ApprovalId: NewId(), Row: "K-58", Outcome: HarnessParkedRan, Expires: world.clock.Now().Add(time.Minute)}
	proposals := &calendarProposalProjection{core: core, host: host, approval: view.ApprovalId, notices: []calendarProposalNotice{
		{State: CalendarStateDeclined, Reason: CalendarCodeDeclined, Index: new(0), Start: "2026-12-04T10:00:00Z", End: "2026-12-04T11:00:00Z", AllDay: new(false)},
	}}
	return world, agent, source, view, proposals
}

// Neither a denial, a stale use nor a local import proposal can supply a resumed receipt.
func TestHarnessCalendarParkedSource(t *testing.T) {
	_, agent, source, view, proposals := testCalendarParkedWake(t)
	for _, change := range []func(*HarnessParkedCall){
		func(v *HarnessParkedCall) { v.Outcome = HarnessParkedDenied },
		func(v *HarnessParkedCall) { v.Outcome = HarnessParkedExpired },
		func(v *HarnessParkedCall) { v.Outcome = HarnessParkedWithdrawn },
		func(v *HarnessParkedCall) { v.ApprovalId = NewId() },
		func(v *HarnessParkedCall) { v.AgentId = NewId() },
		func(v *HarnessParkedCall) { v.RunId = NewId() },
		func(v *HarnessParkedCall) { v.ToolName = CalendarToolDelete },
	} {
		changed := view
		change(&changed)
		if source.delivery(changed, "answer", proposals) != nil {
			t.Fatal("accepted an unrelated result")
		}
	}
	for _, change := range []func(*calendarProposalProjection){
		func(p *calendarProposalProjection) { p.approval = Id{} },
		func(p *calendarProposalProjection) { p.core = &CalendarTools{} },
		func(p *calendarProposalProjection) { p.host = &Sidecar{} },
		func(p *calendarProposalProjection) { p.events = map[int]*CalendarEvent{0: {}} },
	} {
		changed := *proposals
		change(&changed)
		if source.delivery(view, "answer", &changed) != nil {
			t.Fatal("accepted an unrelated projection")
		}
	}
	if source.delivery(view, "answer", nil) != nil || source.delivery(view, "answer", proposals) == nil || source.delivery(view, "answer", proposals) != nil {
		t.Fatal("incorrect one-use binding")
	}
	source.host.stateLock.Lock()
	source.host.identity.Generation++
	source.host.stateLock.Unlock()
	if source.current(agent) {
		t.Fatal("survived a change of identity generation")
	}
}

// A busy agent drains the result once. The journal, owner and message determine whether a
// matching card may follow the real message_end. No later text can reanimate a used witness.
func TestHarnessCalendarParkedDelivery(t *testing.T) {
	_, agent, source, view, proposals := testCalendarParkedWake(t)
	log := harnessCollect(t, agent)
	ctx, err := agent.startRun()
	if err != nil {
		t.Fatal(err)
	}
	defer agent.endRun()
	const text = "a resumed answer"
	origin := HarnessRunOrigin(view.RunId, view.AgentId, false)
	receipt := source.delivery(view, text, proposals)
	if receipt == nil {
		t.Fatal("missing receipt")
	}
	if err := agent.deliverWake(ctx, &harnessQueued{wake: true, origin: origin, text: text, calendar: receipt}); err != nil {
		t.Fatal(err)
	}
	queued := agent.takeSteering()
	if len(queued) != 1 || queued[0].wakeInput().calendar != receipt {
		t.Fatal("lost receipt at the idle transition")
	}
	log.until(t, HarnessEventQueueUpdate)
	log.until(t, HarnessEventQueueUpdate)
	var messages []*HarnessPiMessage
	if err := agent.deliver(ctx, queued, &messages, false); err != nil || len(messages) != 1 {
		t.Fatalf("delivery: %v", err)
	}
	receipt.publish(ctx, agent, origin, messages[0], 999)
	agent.emit(NewHarnessQueueUpdateEvent(nil, nil))
	events := log.until(t, HarnessEventQueueUpdate)
	cards := testCalendarProposalCards(events)
	var seq uint64
	for _, e := range events {
		if e.Type == HarnessEventMessageEnd && e.Message().Text() == text {
			seq = e.Seq
		}
	}
	var notice calendarProposalNotice
	if seq == 0 || len(cards) != 1 || !cards[0].Decode("card", &notice) || notice.ResultSeq != seq || cards[0].Seq <= seq {
		t.Fatalf("expected one card at message %d, got %d", seq, len(cards))
	}
}

// Refusal of a wake's journal entry cannot publish even a native card.
func TestHarnessCalendarParkedRefusedJournal(t *testing.T) {
	world, agent, source, view, proposals := testCalendarParkedWake(t)
	log := harnessCollect(t, agent)
	const text = "refused answer"
	receipt := source.delivery(view, text, proposals)
	refusal := errors.New("refused calendar wake")
	world.journal.stateLock.Lock()
	world.journal.gate = func(*HarnessJournalNode) error { return refusal }
	world.journal.stateLock.Unlock()
	item := &harnessQueued{wake: true, origin: HarnessRunOrigin(view.RunId, view.AgentId, false), text: text, calendar: receipt}
	var messages []*HarnessPiMessage
	if err := agent.deliver(t.Context(), []*harnessQueued{item}, &messages, false); !errors.Is(err, refusal) || len(messages) != 0 {
		t.Fatalf("journal: %v", err)
	}
	agent.emit(NewHarnessQueueUpdateEvent(nil, nil))
	events := log.until(t, HarnessEventQueueUpdate)
	if len(testCalendarProposalCards(events)) != 0 {
		t.Fatal("unjournaled result had a card")
	}
}

// Publication is unavailable for a lost message or stale authority. A second delivery with a
// valid origin cannot recover a previously suppressed notice.
func TestHarnessCalendarParkedWithheld(t *testing.T) {
	world, agent, source, view, proposals := testCalendarParkedWake(t)
	log := harnessCollect(t, agent)
	const text = "delayed answer"
	message := NewHarnessPiUserMessage(text, nil, world.clock.Now().UnixMilli())
	good := HarnessRunOrigin(view.RunId, view.AgentId, false)
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	for _, test := range []struct {
		origin  *HarnessOrigin
		ctx     context.Context
		seq     uint64
		text    string
		expired bool
	}{
		{origin: good, ctx: canceled, seq: 9, text: text},
		{origin: good, ctx: t.Context(), text: text},
		{origin: HarnessPersonOrigin(), ctx: t.Context(), seq: 9, text: text},
		{origin: HarnessRunOrigin(NewId(), view.AgentId, false), ctx: t.Context(), seq: 9, text: text},
		{origin: good, ctx: t.Context(), seq: 9, text: "changed"},
		{origin: good, ctx: t.Context(), seq: 9, text: text, expired: true},
	} {
		changed := view
		if test.expired {
			changed.Expires = world.clock.Now()
		}
		tool, _, _ := world.harness.Tools().Tool(CalendarToolAdd, HarnessProfileLocal)
		receipt := captureCalendarParkedSource(agent, tool).delivery(changed, test.text, proposals)
		if receipt == nil {
			t.Fatal("missing receipt before publication check")
		}
		receipt.publish(test.ctx, agent, test.origin, message, test.seq)
		receipt.publish(t.Context(), agent, good, message, 10)
	}
	receipt := source.delivery(view, text, proposals)
	source.host.closeComputeComponents()
	receipt.publish(t.Context(), agent, good, message, 11)
	agent.emit(NewHarnessQueueUpdateEvent(nil, nil))
	if cards := testCalendarProposalCards(log.until(t, HarnessEventQueueUpdate)); len(cards) != 0 {
		t.Fatal("suppressed result had a card")
	}
}
