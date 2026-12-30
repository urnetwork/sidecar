//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Calendar input with no provider call. The date-only event takes the existing one-day default end.
const testCalendarProposalArgs = `{"events":[{"title":"Review","start":"2026-12-06"}]}`

// A native component with locally prepared links and a tripwire for anything beyond enumeration.
type testCalendarProposalHost struct {
	sidecar   *Sidecar
	links     []*CalendarLinkEntry
	enabled   bool
	listErr   error
	afterList func()
	listCalls atomic.Int64
	forbidden atomic.Int64
}

// The tripwire used instead of contacting any provider, mailbox, or approval service.
var errTestCalendarProposalExternal = errors.New("unexpected proposal fixture operation")

// Installs the actual CalendarTools type, so a native Add built from the registry finds its own Sidecar's component.
func newTestCalendarProposalHost(t *testing.T, readOnly bool) *testCalendarProposalHost {
	t.Helper()
	host := &testCalendarProposalHost{sidecar: &Sidecar{log: NewNoopLogger(), settings: testDefaultSettings()}, enabled: true}
	net := newTestConfigNet(t)
	installTestMailCalendarAuthority(host.sidecar, net, net.owner)
	if readOnly {
		host.links = []*CalendarLinkEntry{{
			RepoId: NewId(), Link: &CalendarLink{
				Label: "calendar-canary", Form: CalendarLinkFormIcs, Url: "https://link-canary.invalid/credential-canary",
				Saved: &CalendarLinkSaved{SidecarId: NewId(), AtMs: 1},
			},
		}}
	}
	core, err := NewCalendarTools(&CalendarToolsArgs{
		Links: func() (CalendarToolLinks, error) { return host, nil },
		Transport: func() (*CalendarTransport, error) {
			host.forbidden.Add(1)
			return nil, errTestCalendarProposalExternal
		},
		Policy: func(context.Context) (*ComputeRoutePolicy, error) {
			return &ComputeRoutePolicy{Enabled: host.enabled}, nil
		},
		MailReads: host,
	})
	if err != nil {
		t.Fatal(err)
	}
	registration := newSidecarComputeRegistration(calendarToolsComponentName, func(_ *Sidecar) (*CalendarTools, error) {
		return core, nil
	}, nil)
	// the Harness reads the person's standing instructions through the models component as each run starts
	models := testHarnessModelsRegistration(t, net.owner.sidecarId, net.ownerMemberId)
	host.sidecar.compute.Store(newSidecarComputeComponents(host.sidecar, []*sidecarComputeRegistration{registration, models}))
	t.Cleanup(host.sidecar.closeComputeComponents)
	return host
}

// Lists the bounded fixture entries and optionally changes the phone's foreground state.
func (self *testCalendarProposalHost) List(context.Context) ([]*CalendarLinkEntry, error) {
	self.listCalls.Add(1)
	if self.afterList != nil {
		self.afterList()
	}
	return self.links, self.listErr
}

// Records any attempted link open.
func (self *testCalendarProposalHost) Open(context.Context, Id) (*CalendarLinkOpened, error) {
	self.forbidden.Add(1)
	return nil, errTestCalendarProposalExternal
}

// Records any attempt to read the cited mail.
func (self *testCalendarProposalHost) RunRead(context.Context, Id, string) (*CalendarSourceMessage, bool, error) {
	self.forbidden.Add(1)
	return nil, false, errTestCalendarProposalExternal
}

// Records any attempted approval filing.
func (self *testCalendarProposalHost) Authorize(context.Context, *SidecarAction, *bridge.Signed) error {
	self.forbidden.Add(1)
	return errTestCalendarProposalExternal
}

// Runs the build's real Calendar registrations on the chosen Sidecar unless a test substitutes a tool.
func (self *testCalendarProposalHost) world(t *testing.T, router *harnessScriptedRouter, tools map[string]*HarnessToolSpec,
	args *HarnessArgs) *harnessTestWorld {
	t.Helper()
	if args == nil {
		args = &HarnessArgs{}
	}
	if tools == nil {
		tools = map[string]*HarnessToolSpec{
			CalendarToolAdd:    harnessToolSpecs[CalendarToolAdd],
			CalendarToolUpdate: harnessToolSpecs[CalendarToolUpdate],
			CalendarToolDelete: harnessToolSpecs[CalendarToolDelete],
		}
	}
	args.Network = &harnessSidecarNetwork{sidecar: self.sidecar}
	args.Gate = self
	return newHarnessTestWorld(t, router, tools, args)
}

// Filters the live event stream for the notice, retaining its exact event envelope.
func testCalendarProposalCards(events []*HarnessEvent) []*HarnessEvent {
	var cards []*HarnessEvent
	for _, event := range events {
		if event.Type == harnessEventCalendarProposal {
			cards = append(cards, event)
		}
	}
	return cards
}

// Each notice's state and original item index, in order.
func testCalendarNoticeStates(notices []calendarProposalNotice) []string {
	states := []string{}
	for _, notice := range notices {
		states = append(states, fmt.Sprintf("%s %d", notice.State, *notice.Index))
	}
	return states
}

// The tool-result ends in order as seen separately from the card.
func testCalendarProposalResultEnds(events []*HarnessEvent) []*HarnessEvent {
	var ends []*HarnessEvent
	for _, event := range events {
		if event.Type == HarnessEventMessageEnd {
			if message := event.Message(); message != nil && message.Role() == HarnessPiRoleToolResult {
				ends = append(ends, event)
			}
		}
	}
	return ends
}

// Prompts a real local agent through one scripted Calendar tool call and its closing answer.
func testCalendarProposalPrompt(t *testing.T, world *harnessTestWorld, call [3]string) (HarnessAgent, []*HarnessEvent) {
	t.Helper()
	world.router.script(harnessToolsCall(call), harnessTextCall("Reviewed."))
	agent := world.agent(t, nil)
	log := harnessCollect(t, agent)
	harnessPromptIdle(t, agent, "Review the date.")
	return agent, waitHarnessTurnStop(t, agent, log, HarnessStopEnded)
}

// Reads the ordinary tool result without using the new event's schema.
func testCalendarProposalAnswer(t *testing.T, result *HarnessEvent) *CalendarWriteResult {
	t.Helper()
	message := result.Message()
	var answer CalendarWriteResult
	if message.IsError() || message.Text() != string(message.Details()) || json.Unmarshal(message.Details(), &answer) != nil {
		t.Fatalf("ordinary Calendar result: %s", message.Text())
	}
	return &answer
}

// A live notice is emitted per offer, after the stored result, in original item order and without input text.
func TestHarnessCalendarProposalCardsFollowJournaledResults(t *testing.T) {
	const args = `{"calendar":"calendar-canary","events":[
		{"title":"title-canary","start":"2026-12-06T14:30:00+02:00","end":"2026-12-06T15:40:00+02:00",
		 "location":"https://location-canary.invalid","description":"description-canary",
		 "attendees":["attendee-canary@example.invalid"],"source":"source-canary"},
		{"title":"Invalid","start":"2026-12-07","end":"invalid-date"},
		{"title":"All day","start":"2026-12-08"},
		{"title":"Last civil year","start":"9999-12-31"}
	]}`
	for _, reason := range []CalendarErrorCode{CalendarCodeNoLink, CalendarCodeReadOnlyLink} {
		host := newTestCalendarProposalHost(t, reason == CalendarCodeReadOnlyLink)
		durable := make(chan bool, 4)
		var world *harnessTestWorld
		world = host.world(t, nil, nil, &HarnessArgs{Observer: func(agentId Id, event *HarnessEvent) {
			if event.Type == harnessEventCalendarProposal {
				agent, ok := world.harness.Agent(agentId)
				durable <- ok && slices.Equal(harnessJournaledToolCallIds(world.journal, agent.Run().Id()), []string{"provider-canary"})
			}
		}})
		agent, events := testCalendarProposalPrompt(t, world, [3]string{"provider-canary", CalendarToolAdd, args})
		ends, cards := testCalendarProposalResultEnds(events), testCalendarProposalCards(events)
		if len(ends) != 1 || len(cards) != 2 || len(durable) != 2 || !<-durable || !<-durable {
			t.Fatalf("%s: %d results and %d notices, journal witness count %d", reason, len(ends), len(cards), len(durable))
		}
		result := ends[0]
		answer := testCalendarProposalAnswer(t, result)
		if len(answer.Events) != 4 || len(answer.Proposals) != 3 || answer.Proposals[0].Index != 0 ||
			answer.Proposals[1].Index != 2 || answer.Proposals[2].Index != 3 || answer.Proposals[2].End != "10000-01-01" ||
			answer.Proposals[0].Title != "title-canary" || answer.Calendar != "calendar-canary" || answer.Outward ||
			result.Message().TurnMeter() == nil || agent.Run().Tainted() {
			t.Fatalf("%s: legacy answer or result meter changed: %+v, meter %v", reason, answer, result.Message().TurnMeter())
		}
		for _, item := range answer.Events {
			if item.Code != reason || item.State != CalendarStateFailed {
				t.Fatalf("%s: an ordinary failed event became %+v", reason, item)
			}
		}
		wantBodies := []string{
			fmt.Sprintf(`{"state":"proposed","reason":%q,"index":0,"start":"2026-12-06T12:30:00Z","end":"2026-12-06T13:40:00Z","all_day":false,"result_seq":%d}`, reason, result.Seq),
			fmt.Sprintf(`{"state":"proposed","reason":%q,"index":2,"start":"2026-12-08","end":"2026-12-09","all_day":true,"result_seq":%d}`, reason, result.Seq),
		}
		wantLines := []string{
			"Proposed calendar event 2026-12-06T12:30:00Z to 2026-12-06T13:40:00Z",
			"Proposed calendar event 2026-12-08 to 2026-12-09",
		}
		for i, card := range cards {
			if card.Agent != agent.Id().String() || card.Seq != result.Seq+uint64(i)+1 || card.Enclave != "" ||
				!slices.Equal(card.FieldNames(), []string{"card"}) || string(card.Field("card")) != wantBodies[i] {
				t.Fatalf("%s: notice %d envelope/body: %v %s", reason, i, card, card.Field("card"))
			}
			lines, err := HarnessEventTerminalRendering(card.Type)(card)
			if err != nil || !slices.Equal(lines, []string{wantLines[i]}) {
				t.Fatalf("%s: render %v: %v", reason, lines, err)
			}
		}
		requests := world.router.made()
		if host.listCalls.Load() != 1 || host.forbidden.Load() != 0 || len(requests) != 2 ||
			agent.Run().PromptCount() != 1 {
			t.Fatalf("%s: reads=%d unexpected operations=%d model calls=%d prompts=%d", reason, host.listCalls.Load(),
				host.forbidden.Load(), len(requests), agent.Run().PromptCount())
		}
		sent := requests[1].Messages[len(requests[1].Messages)-1]
		if sent.ToolCallId != "provider-canary" || sent.Text() != result.Message().Text() {
			t.Fatalf("%s: model result changed: %q", reason, sent.Text())
		}
	}
}

// Clones the genuine declaration for a test constructor without mutating the process-wide registration.
func testCalendarProposalAddSpec(makeTool func(*Harness) (HarnessTool, error)) *HarnessToolSpec {
	spec := *harnessToolSpecs[CalendarToolAdd]
	spec.New = makeTool
	return &spec
}

// A matching name, real foreign object, wrong installed core, or wrapper cannot offer someone else's notice.
func TestHarnessCalendarProposalCardsRequireTheirOwnHostAndResult(t *testing.T) {
	foreignHost := newTestCalendarProposalHost(t, true)
	foreignWorld := foreignHost.world(t, nil, nil, nil)
	foreign, _, ok := foreignWorld.harness.Tools().Tool(CalendarToolAdd, HarnessProfileLocal)
	if !ok {
		t.Fatal("foreign native Calendar Add was not installed")
	}
	local := newTestCalendarProposalHost(t, false)
	wrongHost := testCalendarProposalAddSpec(func(*Harness) (HarnessTool, error) { return foreign, nil })
	wrongCore := testCalendarProposalAddSpec(func(harness *Harness) (HarnessTool, error) {
		native, err := newCalendarAddHarnessTool(harness)
		if err == nil {
			native.(*calendarHarnessTool).core = foreignHost.sidecar.CalendarTools
		}
		return native, err
	})
	wrapper := testCalendarProposalAddSpec(func(harness *Harness) (HarnessTool, error) {
		native, err := newCalendarAddHarnessTool(harness)
		if err != nil {
			return nil, err
		}
		return harnessLoopTool(CalendarToolAdd, HarnessToolSequential, HarnessToolTierWrite,
			func(ctx context.Context, args []byte) (*HarnessToolResult, error) {
				call, _ := HarnessCallFromContext(ctx)
				return native.Execute(ctx, call.ToolCallId(), args, nil)
			}).New(harness)
	})
	for _, test := range []struct {
		name     string
		host     *testCalendarProposalHost
		spec     *HarnessToolSpec
		producer *testCalendarProposalHost
		reason   CalendarErrorCode
	}{
		{name: "foreign host", host: local, spec: wrongHost, producer: foreignHost, reason: CalendarCodeReadOnlyLink},
		{name: "same host foreign Harness", host: foreignHost, spec: wrongHost, producer: foreignHost, reason: CalendarCodeReadOnlyLink},
		{name: "wrong installed core", host: local, spec: wrongCore, producer: foreignHost, reason: CalendarCodeReadOnlyLink},
		{name: "wrapper returning real projection", host: local, spec: wrapper, producer: local, reason: CalendarCodeNoLink},
	} {
		reads := test.producer.listCalls.Load()
		world := test.host.world(t, nil, map[string]*HarnessToolSpec{CalendarToolAdd: test.spec}, nil)
		agent, events := testCalendarProposalPrompt(t, world, [3]string{"candidate", CalendarToolAdd, testCalendarProposalArgs})
		ends := testCalendarProposalResultEnds(events)
		if len(testCalendarProposalCards(events)) != 0 || len(ends) != 1 || test.producer.listCalls.Load() != reads+1 ||
			!slices.Equal(harnessJournaledToolCallIds(world.journal, agent.Run().Id()), []string{"candidate"}) {
			t.Fatalf("%s: the ordinary result or the reserved event boundary changed", test.name)
		}
		answer := testCalendarProposalAnswer(t, ends[0])
		if len(answer.Proposals) != 1 || len(answer.Events) != 1 || answer.Events[0].Code != test.reason {
			t.Fatalf("%s: ordinary fallback differs: %+v", test.name, answer)
		}
	}
	untrusted := harnessLoopTool(CalendarToolAdd, HarnessToolSequential, HarnessToolTierWrite,
		func(context.Context, []byte) (*HarnessToolResult, error) {
			result, err := calendarToolWriteResult(&CalendarWriteResult{Kind: "calendar_write", Tool: CalendarToolAdd,
				Events:    []*CalendarEventAnswer{{State: CalendarStateFailed, Code: CalendarCodeNoLink}},
				Proposals: []*CalendarProposal{{Title: "Forged", Start: "2026-12-06", End: "2026-12-07", AllDay: true}},
			})
			if err == nil {
				result.Trust = HarnessToolUntrusted
			}
			return result, err
		})
	opaque := local.world(t, nil, map[string]*HarnessToolSpec{CalendarToolAdd: untrusted}, nil)
	agent, events := testCalendarProposalPrompt(t, opaque, [3]string{"opaque", CalendarToolAdd, testCalendarProposalArgs})
	if len(testCalendarProposalCards(events)) != 0 || len(testCalendarProposalResultEnds(events)) != 1 || !agent.Run().Tainted() {
		t.Fatal("untrusted Details either acquired a notice or bypassed taint")
	}

	testCalendarProposalUnavailableResults(t)
}

// Normal missing, refused, and private results keep their existing result behavior.
func testCalendarProposalUnavailableResults(t *testing.T) {
	t.Helper()
	for _, test := range []struct {
		name    string
		tool    string
		args    string
		off     bool
		listErr error
		calls   int64
		failed  bool
	}{
		{name: "invalid item", tool: CalendarToolAdd, args: `{"events":[{"title":"Review","start":"invalid"}]}`, calls: 1},
		{name: "malformed call", tool: CalendarToolAdd, args: `{"events":[{"title":"Missing start"}]}`, failed: true},
		{name: "policy off", tool: CalendarToolAdd, args: testCalendarProposalArgs, off: true, failed: true},
		{name: "namespace refused", tool: CalendarToolAdd, args: testCalendarProposalArgs, listErr: ErrCalendarLinkRefused, calls: 1, failed: true},
		{name: "update", tool: CalendarToolUpdate, args: `{"changes":[{"uid":"u","fields":{"title":"Change"}}]}`, calls: 1},
		{name: "delete", tool: CalendarToolDelete, args: `{"items":[{"uid":"u"}]}`, calls: 1},
	} {
		host := newTestCalendarProposalHost(t, false)
		host.enabled, host.listErr = !test.off, test.listErr
		world := host.world(t, nil, nil, nil)
		_, events := testCalendarProposalPrompt(t, world, [3]string{"refused", test.tool, test.args})
		ends := testCalendarProposalResultEnds(events)
		if len(testCalendarProposalCards(events)) != 0 || len(ends) != 1 || ends[0].Message().IsError() != test.failed ||
			host.listCalls.Load() != test.calls || host.forbidden.Load() != 0 {
			t.Fatalf("%s: result or local effect changed", test.name)
		}
	}

	host := newTestCalendarProposalHost(t, false)
	entry := testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh)
	entry.MaxOutput = 100
	world := host.world(t, newHarnessScriptedRouter(t, entry), nil, nil)
	cut := harnessToolsCall([3]string{"cut", CalendarToolAdd, testCalendarProposalArgs})
	cut.events[len(cut.events)-2].Usage.OutputTokens = 100
	world.router.script(cut, harnessTextCall("Closed the cut call."))
	agent := world.agent(t, nil)
	log := harnessCollect(t, agent)
	harnessPromptIdle(t, agent, "Review the date.")
	events := waitHarnessTurnStop(t, agent, log, HarnessStopEnded)
	ends := testCalendarProposalResultEnds(events)
	if len(testCalendarProposalCards(events)) != 0 || len(ends) != 1 || !ends[0].Message().IsError() || host.listCalls.Load() != 0 {
		t.Fatal("an output cut ran or showed a proposal")
	}

	world.journal.stateLock.Lock()
	world.journal.gate = func(node *HarnessJournalNode) error {
		if message := node.Entry.Message(); message != nil && message.Role() == HarnessPiRoleToolResult {
			return errors.New("fixture refused result journal")
		}
		return nil
	}
	world.journal.stateLock.Unlock()
	world.router.script(harnessToolsCall([3]string{"failed-journal", CalendarToolAdd, testCalendarProposalArgs}))
	harnessPromptIdle(t, agent, "Review again.")
	events = waitHarnessTurnStop(t, agent, log, HarnessStopError)
	if len(testCalendarProposalCards(events)) != 0 || len(testCalendarProposalResultEnds(events)) != 0 || host.listCalls.Load() != 1 ||
		!slices.Equal(harnessJournaledToolCallIds(world.journal, agent.Run().Id()), []string{"cut"}) {
		t.Fatal("an unjournaled Calendar proposal reached the card or result stream")
	}

	world.journal.stateLock.Lock()
	world.journal.gate = nil
	world.journal.stateLock.Unlock()
	native := agent.(*harnessAgent)
	result := native.runCall(t.Context(), native.run, &HarnessPiToolCall{
		Id: "private-details", Name: CalendarToolAdd, Arguments: json.RawMessage(testCalendarProposalArgs),
	})
	if result.calendarProposals == nil {
		t.Fatal("the test did not prepare a native proposal")
	}
	result.keep = false
	message, err := native.persistResult(t.Context(), result, nil)
	// A usual queued event is the fence after persistResult's result events.
	native.emit(NewHarnessQueueUpdateEvent(nil, nil))
	events = log.until(t, HarnessEventQueueUpdate)
	if err != nil || message == nil || len(message.Details()) == 0 || len(testCalendarProposalCards(events)) != 0 ||
		!slices.Equal(harnessJournaledToolCallIds(world.journal, agent.Run().Id()), []string{"cut", "private-details"}) {
		t.Fatalf("keep-false result changed or leaked a notice: %v", err)
	}
	journaled := world.journal.node(agent.Run().Id(), native.leafNodeId)
	if journaled == nil || journaled.Entry.Message().ToolCallId() != "private-details" ||
		len(journaled.Entry.Message().Details()) != 0 {
		t.Fatal("keep-false Details reached the ordinary result journal")
	}
}

// Closing the installed core in the first observer withholds the next notice before its stamp.
func TestHarnessCalendarProposalCardsRecheckComponentBetweenNotices(t *testing.T) {
	host := newTestCalendarProposalHost(t, false)
	world := host.world(t, nil, nil, &HarnessArgs{Observer: func(_ Id, event *HarnessEvent) {
		if event.Type == harnessEventCalendarProposal {
			host.sidecar.closeComputeComponents()
		}
	}})
	const args = `{"events":[{"title":"First","start":"2026-12-06"},{"title":"Second","start":"2026-12-07"}]}`
	agent, events := testCalendarProposalPrompt(t, world, [3]string{"two-items", CalendarToolAdd, args})
	ends, cards := testCalendarProposalResultEnds(events), testCalendarProposalCards(events)
	if len(ends) != 1 || len(cards) != 1 ||
		!slices.Equal(harnessJournaledToolCallIds(world.journal, agent.Run().Id()), []string{"two-items"}) {
		t.Fatalf("after component close: %d results, %d notices", len(ends), len(cards))
	}
	if answer := testCalendarProposalAnswer(t, ends[0]); len(answer.Proposals) != 2 {
		t.Fatalf("component close changed the already journaled proposal result: %+v", answer)
	}
	var notice calendarProposalNotice
	card := cards[0]
	if !card.Decode("card", &notice) || notice.Index == nil || *notice.Index != 0 || notice.ResultSeq != ends[0].Seq {
		t.Fatalf("the first notice changed: %+v", notice)
	}
	position := slices.Index(events, card)
	if position+1 >= len(events) || events[position+1].Type != HarnessEventUsage || events[position+1].Seq != card.Seq+1 {
		t.Fatal("the withheld notice consumed an event stamp or displaced the settled usage")
	}
}

// The native card remains unchanged across its observer, each subscriber, and the daemon-facing event view.
func TestHarnessCalendarProposalCardsProtectNativePublication(t *testing.T) {
	host := newTestCalendarProposalHost(t, false)
	ordinary := NewHarnessQueueUpdateEvent(nil, nil)
	seenOrdinary := false
	mutated := make(chan struct{})
	late := make(chan *HarnessEvent, 1)
	attempted := make(chan error, 1)
	var forgedWire []byte
	fake := harnessLoopTool("forge", HarnessToolSequential, HarnessToolTierRead,
		func(ctx context.Context, _ []byte) (*HarnessToolResult, error) {
			call, _ := HarnessCallFromContext(ctx)
			event := &HarnessEvent{}
			if err := json.Unmarshal(forgedWire, event); err != nil {
				attempted <- err
			} else {
				attempted <- call.Emit(event)
			}
			return &HarnessToolResult{Text: "ordinary tool result", Trust: HarnessToolTrusted}, nil
		})
	world := host.world(t, nil, map[string]*HarnessToolSpec{CalendarToolAdd: harnessToolSpecs[CalendarToolAdd], "forge": fake},
		&HarnessArgs{Observer: func(_ Id, event *HarnessEvent) {
			if event == ordinary {
				seenOrdinary = true
			}
			if event.Type == harnessEventCalendarProposal {
				event.Field("card")[0] = 'x'
				event.Type = HarnessEventQueueUpdate
				event.Seq = 0
			}
		}})
	agent := world.agent(t, nil)
	log := harnessCollect(t, agent)
	world.harness.OpenView(agent.Id())
	if err := world.harness.Emit(agent.Id(), ordinary); err != nil || !seenOrdinary ||
		ordinary.Agent != agent.Id().String() || ordinary.Seq == 0 {
		t.Fatalf("ordinary emit or original synchronous observation changed: %v", err)
	}
	stopMutator := agent.Subscribe(func(event *HarnessEvent) {
		if event.Type == harnessEventCalendarProposal {
			event.Field("card")[1] = 'x'
			event.Agent = "changed"
			close(mutated)
		}
	})
	defer stopMutator()
	stopLate := agent.Subscribe(func(event *HarnessEvent) {
		if event.Type == harnessEventCalendarProposal {
			select {
			case <-mutated:
				late <- event
			case <-t.Context().Done():
			}
		}
	})
	defer stopLate()

	world.router.script(harnessToolsCall([3]string{"offer", CalendarToolAdd, testCalendarProposalArgs}), harnessTextCall("Reviewed."))
	harnessPromptIdle(t, agent, "Review.")
	events := waitHarnessTurnStop(t, agent, log, HarnessStopEnded)
	ends, cards := testCalendarProposalResultEnds(events), testCalendarProposalCards(events)
	if len(ends) != 1 || len(cards) != 1 {
		t.Fatalf("the native observer changed the notice stream: %d results, %d cards", len(ends), len(cards))
	}
	card := cards[0]
	want := fmt.Sprintf(`{"state":"proposed","reason":"no_link","index":0,"start":"2026-12-06","end":"2026-12-07","all_day":true,"result_seq":%d}`, ends[0].Seq)
	if card.Agent != agent.Id().String() || string(card.Field("card")) != want {
		t.Fatalf("the native event changed: %+v, %s", card, card.Field("card"))
	}
	select {
	case received := <-late:
		if received == card || received.Agent != card.Agent || received.Seq != card.Seq || string(received.Field("card")) != want {
			t.Fatalf("one subscriber changed another's card or shared its object: %+v", received)
		}
	case <-time.After(testScaled(10 * time.Second)):
		t.Fatal("listener never received the notice after the other listener modified its copy")
	}
	view := world.harness.viewLog().read(agent.Id(), 0, 256, 1<<20)
	if !view.known {
		t.Fatal("the daemon view was not open")
	}
	forgedWire, err := card.Json()
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, raw := range view.events {
		if string(raw) == string(forgedWire) {
			found++
		}
	}
	if found != 1 {
		t.Fatalf("the unchanged native notice occurs %d times in the daemon event stream", found)
	}
	replayed := &HarnessEvent{}
	if err := json.Unmarshal(forgedWire, replayed); err != nil {
		t.Fatal(err)
	}
	before := world.harness.stamper.seqOf(agent.Id())
	if err := world.harness.Emit(agent.Id(), replayed); !errors.Is(err, ErrHarnessEventInvalid) ||
		world.harness.stamper.seqOf(agent.Id()) != before || replayed.Seq != card.Seq {
		t.Fatalf("public reinjection assigned a new stamp or was accepted: %v", err)
	}
	world.router.script(harnessToolsCall([3]string{"spoof", "forge", `{}`}), harnessTextCall("Reviewed."))
	harnessPromptIdle(t, agent, "Try the registered tool.")
	events = waitHarnessTurnStop(t, agent, log, HarnessStopEnded)
	if len(testCalendarProposalCards(events)) != 0 || len(attempted) != 1 || !errors.Is(<-attempted, ErrHarnessEventInvalid) {
		t.Fatal("native-tool Emit could impersonate a settled Calendar notice")
	}

	for _, raw := range []string{
		strings.Replace(want, `"proposed"`, `"written"`, 1),
		strings.Replace(want, `"no_link"`, `"approval_pending"`, 1),
		strings.Replace(want, `"index":0`, `"index":null`, 1),
		strings.Replace(want, `"all_day":true`, `"all_day":null`, 1),
		strings.Replace(want, "2026-12-06", "2026-02-30", 1),
		strings.Replace(want, "2026-12-06", `private\u001b\ntext`, 1),
		strings.Replace(want, "2026-12-07", "2026-12-05", 1),
		strings.Replace(want, fmt.Sprintf(`"result_seq":%d`, ends[0].Seq), fmt.Sprintf(`"result_seq":%d`, card.Seq), 1),
		strings.Replace(want, `"index":0`, `"index":0,"title":"private"`, 1),
		strings.Replace(strings.Replace(strings.Replace(want, "2026-12-06", "2026-12-06T00:00:00+24:00", 1),
			"2026-12-07", "2026-12-07T00:00:00+24:00", 1), `"all_day":true`, `"all_day":false`, 1),
	} {
		bad := &HarnessEvent{}
		wire := fmt.Sprintf(`{"type":"calendar_event","agent":%q,"seq":%d,"card":%s}`, card.Agent, card.Seq, raw)
		if err := json.Unmarshal([]byte(wire), bad); err != nil {
			t.Fatal(err)
		}
		if lines, err := HarnessEventTerminalRendering(bad.Type)(bad); !errors.Is(err, errCalendarProposalNotice) || len(lines) != 0 {
			t.Fatalf("the terminal displayed a noncanonical notice: %v, %v", lines, err)
		}
	}
	duplicate := card.Clone()
	// Give the renderer the raw member: Pi's generic decoder collapses duplicate names.
	duplicate.fields.setRaw("card", json.RawMessage(strings.Replace(want, `"index":0`, `"index":0,"index":0`, 1)))
	if lines, err := HarnessEventTerminalRendering(duplicate.Type)(duplicate); !errors.Is(err, errCalendarProposalNotice) || len(lines) != 0 {
		t.Fatalf("the renderer accepted a raw duplicate member: %v, %v", lines, err)
	}
	testCalendarProposalKeepsPreObserverStamp(t)
}

// Exercises the stamp independently of an observer deliberately changing its legacy event object.
func testCalendarProposalKeepsPreObserverStamp(t *testing.T) {
	t.Helper()
	host := newTestCalendarProposalHost(t, false)
	var resultSeq uint64
	world := host.world(t, nil, nil, &HarnessArgs{Observer: func(_ Id, event *HarnessEvent) {
		if event.Type == HarnessEventMessageEnd {
			if message := event.Message(); message != nil && message.Role() == HarnessPiRoleToolResult {
				resultSeq = event.Seq
				event.Seq = 0
			}
		}
	}})
	_, events := testCalendarProposalPrompt(t, world, [3]string{"before-observer", CalendarToolAdd, testCalendarProposalArgs})
	ends, cards := testCalendarProposalResultEnds(events), testCalendarProposalCards(events)
	var notice calendarProposalNotice
	if resultSeq == 0 || len(ends) != 1 || ends[0].Seq != 0 || len(cards) != 1 ||
		!cards[0].Decode("card", &notice) || notice.ResultSeq != resultSeq {
		t.Fatalf("the notice did not carry the stamp assigned before observation: %d, %+v", resultSeq, notice)
	}
}

// Pausing, resuming, and reopening keep the already displayed notice tied to its original result.
func TestHarnessCalendarProposalCardsResumeOnce(t *testing.T) {
	host := newTestCalendarProposalHost(t, false)
	foreground := &harnessTestForeground{foreground: true}
	host.afterList = func() {
		if host.listCalls.Load() == 1 {
			foreground.set(false)
		}
	}
	openRuns := newHarnessTestOpenRuns()
	world := host.world(t, nil, nil, &HarnessArgs{Foreground: foreground, OpenRuns: openRuns})
	world.router.script(harnessToolsCall([3]string{"first", CalendarToolAdd, testCalendarProposalArgs},
		[3]string{"second", CalendarToolAdd, testCalendarProposalArgs}))
	agent := world.agent(t, &HarnessAgentSpec{MaxTurnCount: 1})
	log := harnessCollect(t, agent)
	other := world.agent(t, &HarnessAgentSpec{Name: "unrelated"})
	otherLog := harnessCollect(t, other)
	harnessPromptIdle(t, agent, "Review two proposed dates.")
	events := waitHarnessTurnStop(t, agent, log, HarnessStopBackgrounded)
	if len(testCalendarProposalCards(events)) != 1 ||
		!slices.Equal(harnessJournaledToolCallIds(world.journal, agent.Run().Id()), []string{"first"}) {
		t.Fatal("the paused batch lost or duplicated the completed proposal")
	}
	if err := agent.(*harnessAgent).Resume(t.Context()); err != nil {
		t.Fatal(err)
	}
	events = append(events, waitHarnessTurnStop(t, agent, log, HarnessStopBackgrounded)...)
	if len(testCalendarProposalCards(events)) != 1 || host.listCalls.Load() != 1 {
		t.Fatal("a background resume ran or issued the completed proposal again")
	}
	foreground.set(true)
	if err := agent.(*harnessAgent).Resume(t.Context()); err != nil {
		t.Fatal(err)
	}
	events = append(events, waitHarnessTurnStop(t, agent, log, HarnessStopMaxTurns)...)
	assertHarnessResumedToolTurn(t, world.journal, agent, events, []string{"first", "second"})
	ends, cards := testCalendarProposalResultEnds(events), testCalendarProposalCards(events)
	if len(ends) != 2 || len(cards) != 2 || host.listCalls.Load() != 2 || len(world.router.made()) != 1 ||
		ends[0].Message().TurnMeter() != nil || ends[1].Message().TurnMeter() == nil {
		t.Fatal("resume changed proposal count or the final ordinary result meter")
	}
	for i, card := range cards {
		var notice calendarProposalNotice
		if !card.Decode("card", &notice) || notice.ResultSeq != ends[i].Seq {
			t.Fatalf("notice %d refers to the wrong result: %+v", i, notice)
		}
	}
	world.router.script(harnessTextCall("Unrelated answer."))
	harnessPromptIdle(t, other, "Unrelated question.")
	if unrelated := waitHarnessTurnStop(t, other, otherLog, HarnessStopEnded); len(testCalendarProposalCards(unrelated)) != 0 {
		t.Fatal("a different agent received the original agent's proposals")
	}
	other.Close()
	restarted, err := NewHarness(&HarnessArgs{
		Router: world.router, Journal: world.journal, Skill: world.skill, Runs: world.runs, Clock: world.clock,
		Tools:     map[string]*HarnessToolSpec{CalendarToolAdd: harnessToolSpecs[CalendarToolAdd]},
		TurnHooks: map[string]HarnessTurnHook{}, Network: &harnessSidecarNetwork{sidecar: host.sidecar},
		WorkspaceParent: t.TempDir(), OpenRuns: openRuns, RunReader: &harnessTestRunReader{journal: world.journal},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restarted.Close)
	replay := &harnessEventLog{events: make(chan *HarnessEvent, 64)}
	t.Cleanup(restarted.Subscribe(func(event *HarnessEvent) { replay.events <- event }))
	reopened, err := restarted.Reopen(t.Context())
	if err != nil || len(reopened) != 1 || reopened[0].Id() != agent.Id() {
		t.Fatalf("reopened %d agents: %v", len(reopened), err)
	}
	if again, err := restarted.Reopen(t.Context()); err != nil || len(again) != 0 {
		t.Fatalf("a second reopen was not a no-op: %d, %v", len(again), err)
	}
	world.router.script(harnessTextCall("Old proposals are visible in the conversation."))
	harnessPromptIdle(t, reopened[0], "Read the existing conversation.")
	events = waitHarnessTurnStop(t, reopened[0], replay, HarnessStopEnded)
	if len(testCalendarProposalCards(events)) != 0 || host.listCalls.Load() != 2 {
		t.Fatal("reopening regenerated a previously published proposal")
	}
	requests := world.router.made()
	toolResults := 0
	for _, message := range requests[len(requests)-1].Messages {
		if message.Role == InferRoleTool && (message.ToolCallId == "first" || message.ToolCallId == "second") {
			toolResults++
		}
	}
	if toolResults != 2 {
		t.Fatalf("the reopened model did not receive both ordinary results: %d", toolResults)
	}
}

// The metadata already available to a Calendar write. Any other client operation is outside this fixture.
type testCalendarDeclinedClient struct{ CalendarClient }

func (testCalendarDeclinedClient) Calendar(context.Context) (*CalendarInfo, error) {
	return &CalendarInfo{Name: "Private calendar display name"}, nil
}

func (testCalendarDeclinedClient) Audience(context.Context) (*CalendarAudience, error) {
	return &CalendarAudience{Reported: true}, nil
}

// A real gate and its Calendar receipts are the authority for a decline, including a restored outcome. The native
// journal publishes it once and only after saving the ordinary result.
func TestHarnessCalendarDeclinedCardFollowsJournaledResult(t *testing.T) {
	host := newTestCalendarProposalHost(t, false)
	approval := newTestApprovalWorld(t)
	t.Cleanup(host.sidecar.InstallGate(approval.gate))
	openRuns := newHarnessTestOpenRuns()
	tools := map[string]*HarnessToolSpec{CalendarToolAdd: harnessToolSpecs[CalendarToolAdd]}
	world := newHarnessTestWorld(t, nil, tools, &HarnessArgs{Gate: host.sidecar, OpenRuns: openRuns,
		Network: &harnessSidecarNetwork{sidecar: host.sidecar}})
	world.router.script(harnessTextCall("Ready."))
	agent := world.agent(t, nil).(*harnessAgent)
	log := harnessCollect(t, agent)
	harnessPromptIdle(t, agent, "Review the calendar.")
	waitHarnessTurnStop(t, agent, log, HarnessStopEnded)

	const callId = "declined"
	run := agent.Run()
	ctx := harnessCallContext(t.Context(), NewHarnessCall(&HarnessCallArgs{
		Run: run, Profile: HarnessProfileLocal, ToolCallId: callId, ToolName: CalendarToolAdd,
	}))
	approval.runId, approval.agentId = run.Id(), agent.Id()
	if err := approval.runs.Create(ctx, &RunFile{RunId: run.Id(), Harness: HarnessRunHarnessName}); err != nil {
		t.Fatal(err)
	}
	core, err := host.sidecar.CalendarTools()
	if err != nil {
		t.Fatal(err)
	}
	component, err := NewCalendarComponent(&CalendarComponentArgs{
		Links:     core.links,
		Transport: core.transport,
		Ledger:    func() (*ApprovalLedger, error) { return approval.ledger, nil },
		Clock:     approval.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	core.component = func() (*CalendarComponent, error) { return component, nil }
	entry := &CalendarLinkEntry{RepoId: NewId(), Link: &CalendarLink{
		Label:    "personal",
		Form:     CalendarLinkFormCaldav,
		Url:      "https://calendar.example/private-collection/",
		Account:  "https://calendar.example/private-principal/",
		Calendar: &CalendarLinkCalendar{Name: "Private calendar display name"},
		Salt:     make([]byte, calendarLinkSaltByteCount),
		Writable: true,
	}}
	call := &calendarToolCall{entry: entry, client: testCalendarDeclinedClient{}}
	var actions []*CalendarActionEvent
	args := &calendarAddArgs{Calendar: entry.Link.Label,
		Events: []*calendarEventArgs{{Title: new("Already exists"), Start: new("2026-12-04T08:00:00Z")}}}
	writeKey, err := CalendarWriteKey(run.Id(), callId)
	if err != nil {
		t.Fatal(err)
	}
	for i, hour := range []int{9, 10, 11, 12} {
		action := testCalendarApproveAddition("private-title", hour, "private-description", "invitee@calendar.example")
		uid, err := NewCalendarEventUid(writeKey, i+1)
		if err != nil {
			t.Fatal(err)
		}
		action.Event.Uid, action.Source = uid.Uid(), ""
		actions = append(actions, action)
		event := action.Event
		args.Events = append(args.Events, &calendarEventArgs{Title: new(event.Title), Start: new(calendarActionTime(event.Start, false)),
			End: new(calendarActionTime(event.End, false)), TimeZone: new(event.Zone), Description: new(event.Description),
			Attendees: calendarActionAttendees(event)})
	}
	arguments, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	write := func(ctx context.Context, authorize func(context.Context, *HarnessAuthorizeRequest) (*SidecarOutcome, error)) (*HarnessToolResult, *CalendarWriteResult) {
		t.Helper()
		var live []*calendarWriteItem
		// The first tool item already existed. The approval and its receipts index only the remaining items.
		result := &CalendarWriteResult{Kind: "calendar_write", Tool: CalendarToolAdd, Calendar: entry.Link.Label,
			Events: []*CalendarEventAnswer{{Index: 0, State: CalendarStateExists}}}
		for i, action := range actions {
			answer := &CalendarEventAnswer{Index: i + 1, Uid: action.Event.Uid}
			live = append(live, &calendarWriteItem{index: answer.Index, operation: action.Operation, event: action.Event, answer: answer})
			result.Events = append(result.Events, answer)
		}
		env := &CalendarToolEnv{AgentId: agent.Id(), RunId: run.Id(), ToolCallId: callId, Authorize: authorize}
		answer, err := core.writeOutward(ctx, env, call, live, actions, result, false, nil)
		if err != nil || answer == nil {
			t.Fatalf("the Calendar result failed: %v", err)
		}
		return answer, result
	}
	pending, result := write(ctx, func(context.Context, *HarnessAuthorizeRequest) (*SidecarOutcome, error) {
		return nil, &ApprovalPendingError{ApprovalId: NewId()}
	})
	if pending.calendarProposals != nil || result.Events[2].State != CalendarStatePending {
		t.Fatal("the waiting batch showed a decline")
	}

	var approvalId Id
	var savedReceipts []*CalendarReceipt
	var nativeOutcome *SidecarOutcome
	var effectRan bool
	var approver *calendarCardApprover
	authorize := func(ctx context.Context, request *HarnessAuthorizeRequest) (*SidecarOutcome, error) {
		if request.Kind != SidecarActionCalendarWrite {
			t.Fatalf("the Calendar gate received kind %d", request.Kind)
		}
		stored := request.Action
		action, err := NewSidecarAction(stored, request.PolicyRisk, request.AgentAskedRisk, &approval.runId, &approval.agentId)
		if err != nil {
			return nil, err
		}
		action.Effect = request.Effect
		if approvalId == (Id{}) {
			asked := approval.pendingRequest(approval.gate.Authorize(ctx, action, nil))
			approvalId = asked.ApprovalId()
			decision := testComputeSelectingDecision(t, approval, asked, []uint32{0, 2, 3})
			approval.log.putDecision(approvalId, decision)
			if err := approval.inbox.Poll(ctx); err != nil {
				t.Fatal(err)
			}
			if approver = calendarCardApproverOf(approval.state(approvalId)); approver == nil {
				t.Fatal("the approval's first decision names no approver")
			}
			actionId := stored.ActionId(approvalId)
			key, payload := ApprovalEffectKey(approvalId, actionId), stored.PayloadSha256()
			hold := approval.ledger.Hold(approvalId)
			_, _, err := hold.ReserveUse(stored.Bytes, actionId[:], payload[:], key[:], 1)
			hold.Release()
			if err != nil {
				t.Fatal(err)
			}
			for _, saved := range []struct {
				index uint32
				state CalendarReceiptState
				code  CalendarErrorCode
			}{
				{index: 0, state: CalendarReceiptDone},
				{index: 2, state: CalendarReceiptConflict, code: CalendarCodeConflict},
				{index: 3, state: CalendarReceiptUncertain},
			} {
				event := stored.Action.GetCalendarEvents()[saved.index]
				receipt := &CalendarReceipt{ActionId: actionId[:], Index: saved.index, Operation: event.GetOperation(),
					Uid: event.GetUid(), State: saved.state, Code: saved.code}
				if err := approval.ledger.Append(approvalId, receipt); err != nil {
					t.Fatal(err)
				}
				savedReceipts = append(savedReceipts, receipt)
			}
		}
		if err := approval.gate.Authorize(ctx, action, nil); err != nil {
			return nil, err
		}
		effect, ok := request.Effect.(*calendarNativeWriteEffect)
		if !ok || effect.runCount > 1 {
			t.Fatal("the stock gate did not receive one native effect")
		}
		effectRan = effect.runCount == 1
		nativeOutcome = action.Outcome
		return nativeOutcome, nil
	}
	live, result := write(ctx, authorize)
	if !effectRan || live.calendarProposals == nil ||
		!slices.Equal(testCalendarNoticeStates(live.calendarProposals.notices), []string{"written 1", "declined 2", "uncertain 4"}) ||
		result.Events[2].State != CalendarStateDeclined || result.Events[3].Code != CalendarCodeConflict ||
		result.Events[4].State != CalendarStateUncertain {
		t.Fatal("the live effect confused a decline with a conflict or an unresolved write")
	}
	if uncertain := live.calendarProposals.notices[2]; uncertain.ApprovalId != approvalId.String() || uncertain.ApprovalIndex == nil ||
		*uncertain.ApprovalIndex != 3 || live.calendarProposals.notices[0].Uid != actions[0].Event.Uid {
		t.Fatal("the uncertain card does not name its approval and index, or the written card its uid")
	}
	unresolved := nativeOutcome
	unbound, result := write(ctx, func(context.Context, *HarnessAuthorizeRequest) (*SidecarOutcome, error) {
		return unresolved, nil
	})
	if unbound.calendarProposals != nil || result.Events[2].State != CalendarStateUncertain {
		t.Fatal("an unresolved outcome without this caller's live attempt showed a decline")
	}

	settledReceipt := *savedReceipts[2]
	settledReceipt.State, settledReceipt.Answer = CalendarReceiptDone, CalendarReceiptAnswerApplied
	if err := approval.ledger.Append(approvalId, &settledReceipt); err != nil {
		t.Fatal(err)
	}
	write(ctx, authorize)
	answer, result := write(ctx, authorize)
	if effectRan || answer.calendarProposals == nil ||
		!slices.Equal(testCalendarNoticeStates(answer.calendarProposals.notices), []string{"written 1", "declined 2", "written 4"}) ||
		result.Events[0].State != CalendarStateExists || result.Events[1].State != CalendarStateAdded ||
		result.Events[2].State != CalendarStateDeclined || result.Events[3].Code != CalendarCodeConflict ||
		result.Events[4].State != CalendarStateAdded || host.forbidden.Load() != 0 {
		t.Fatal("the gate's restored result lost the proven decline or reran the effect")
	}

	// The same canonical Add arguments cannot turn an aggregate done or matching per-event done into proof.
	for _, response := range []struct {
		name string
		ref  []byte
	}{
		{name: "aggregate done"},
		{name: "matching per-event done", ref: nativeOutcome.EffectRef},
	} {
		unproven, result := write(ctx, func(context.Context, *HarnessAuthorizeRequest) (*SidecarOutcome, error) {
			return &SidecarOutcome{State: ApprovalOutcomeDone, EffectRef: response.ref}, nil
		})
		if unproven.calendarProposals != nil || result.Events[0].State != CalendarStateExists {
			t.Fatalf("%s published an unproven card or changed the existing item", response.name)
		}
		for _, event := range result.Events[1:] {
			if event.State != CalendarStateUncertain {
				t.Errorf("%s reported item %d as %s", response.name, event.Index, event.State)
			}
		}
	}
	legacy, result := write(t.Context(), func(context.Context, *HarnessAuthorizeRequest) (*SidecarOutcome, error) {
		return &SidecarOutcome{State: ApprovalOutcomeDone, EffectRef: nativeOutcome.EffectRef}, nil
	})
	if legacy.calendarProposals != nil || result.Events[1].State != CalendarStateAdded ||
		result.Events[2].State != CalendarStateDeclined || result.Events[3].Code != CalendarCodeConflict ||
		result.Events[4].State != CalendarStateAdded {
		t.Fatal("the non-native caller lost its ordinary per-event result")
	}

	var forged CalendarWriteAnswers
	if err := json.Unmarshal(nativeOutcome.EffectRef, &forged); err != nil {
		t.Fatal(err)
	}
	forged.Events[0].State = calendarWriteDeclined
	forged.Events[1] = nil
	forgedRef, err := json.Marshal(&forged)
	if err != nil {
		t.Fatal(err)
	}
	invented, result := write(ctx, func(context.Context, *HarnessAuthorizeRequest) (*SidecarOutcome, error) {
		return &SidecarOutcome{State: ApprovalOutcomeDone, EffectRef: forgedRef}, nil
	})
	if invented.calendarProposals != nil || result.Events[1].State != CalendarStateUncertain ||
		result.Events[2].State != CalendarStateUncertain {
		t.Fatal("an unproven decline or a missing item became a settled result")
	}
	copied := *nativeOutcome
	copied.EffectRef = forgedRef
	forgedAnswer, result := write(ctx, func(context.Context, *HarnessAuthorizeRequest) (*SidecarOutcome, error) { return &copied, nil })
	if forgedAnswer.calendarProposals == nil ||
		!slices.Equal(testCalendarNoticeStates(forgedAnswer.calendarProposals.notices), []string{"written 1", "declined 2", "written 4"}) ||
		result.Events[1].State != CalendarStateAdded ||
		result.Events[2].State != CalendarStateDeclined {
		t.Fatal("a copied gate key gave forged answers authority over the saved receipts")
	}

	tool, err := newCalendarAddHarnessTool(world.harness)
	if err != nil {
		t.Fatal(err)
	}
	toolCall := &HarnessPiToolCall{Id: callId, Name: CalendarToolAdd, Arguments: arguments}
	message := NewHarnessPiAssistantMessage(&HarnessPiAssistant{Content: []*HarnessPiBlock{NewHarnessPiToolCallBlock(toolCall)},
		Api: HarnessPiApi, Provider: "engy", Model: harnessTestModel, StopReason: HarnessPiStopToolUse,
		TimestampMs: world.clock.Now().UnixMilli()})
	if _, err := agent.journalMessage(ctx, message, false, ""); err != nil {
		t.Fatal(err)
	}
	settled := &harnessCallResult{toolCall: toolCall, text: answer.Text, details: answer.Details, builtIn: true, keep: true}
	settled.calendarProposals = agent.bindCalendarProposals(tool, settled, answer.calendarProposals)
	if settled.calendarProposals == nil {
		t.Fatal("the native Calendar result did not bind")
	}
	refusal := errors.New("refuse the result journal")
	world.journal.stateLock.Lock()
	world.journal.gate = func(*HarnessJournalNode) error { return refusal }
	world.journal.stateLock.Unlock()
	if _, err := agent.persistResult(ctx, settled, nil); !errors.Is(err, refusal) {
		t.Fatalf("the refused result journal: %v", err)
	}
	agent.emit(NewHarnessQueueUpdateEvent(nil, nil))
	events := log.until(t, HarnessEventQueueUpdate)
	if len(testCalendarProposalCards(events)) != 0 || len(testCalendarProposalResultEnds(events)) != 0 {
		t.Fatal("an unjournaled decline or result was published")
	}
	world.journal.stateLock.Lock()
	world.journal.gate = nil
	world.journal.stateLock.Unlock()
	if _, err := agent.persistResult(ctx, settled, nil); err != nil {
		t.Fatal(err)
	}
	agent.emit(NewHarnessQueueUpdateEvent(nil, nil))
	events = log.until(t, HarnessEventQueueUpdate)
	ends, cards := testCalendarProposalResultEnds(events), testCalendarProposalCards(events)
	if len(ends) != 1 || len(cards) != 3 || cards[0].Seq <= ends[0].Seq {
		t.Fatalf("expected three cards after the result, got %d results and %d cards", len(ends), len(cards))
	}
	wants := []string{
		fmt.Sprintf(`{"state":"written","reason":"","index":1,"start":"2026-12-04T09:00:00Z","end":"2026-12-04T10:00:00Z","all_day":false,"result_seq":%d,"uid":"%s","approver":"%s","approver_device":"%s"}`,
			ends[0].Seq, actions[0].Event.Uid, approver.member, approver.device),
		fmt.Sprintf(`{"state":"declined","reason":"declined","index":2,"start":"2026-12-04T10:00:00Z","end":"2026-12-04T11:00:00Z","all_day":false,"result_seq":%d}`, ends[0].Seq),
		fmt.Sprintf(`{"state":"written","reason":"","index":4,"start":"2026-12-04T12:00:00Z","end":"2026-12-04T13:00:00Z","all_day":false,"result_seq":%d,"uid":"%s","approver":"%s","approver_device":"%s"}`,
			ends[0].Seq, actions[3].Event.Uid, approver.member, approver.device),
	}
	for i, want := range wants {
		if string(cards[i].Field("card")) != want {
			t.Fatalf("card %d's fields, original item index, dates or result stamp differ: %s", i, cards[i].Field("card"))
		}
	}
	lines, err := HarnessEventTerminalRendering(cards[1].Type)(cards[1])
	if err != nil || !slices.Equal(lines, []string{"Declined calendar event 2026-12-04T10:00:00Z to 2026-12-04T11:00:00Z"}) {
		t.Fatalf("the decline rendered as %v, %v", lines, err)
	}
	for _, card := range cards {
		if data, err := card.CalendarProposalIcs(); data != nil || !errors.Is(err, ErrCalendarEventInvalid) || card.CalendarProposal() != nil {
			t.Fatal("a declined or written addition offered a manual import")
		}
	}
	if err := world.harness.Emit(agent.Id(), cards[1].Clone()); !errors.Is(err, ErrHarnessEventInvalid) {
		t.Fatalf("an old decline could be emitted again: %v", err)
	}

	restarted, err := NewHarness(&HarnessArgs{
		Router: world.router, Journal: world.journal, Skill: world.skill, Runs: world.runs, Clock: world.clock,
		Tools: tools, Gate: host.sidecar, TurnHooks: map[string]HarnessTurnHook{},
		Network:         &harnessSidecarNetwork{sidecar: host.sidecar},
		WorkspaceParent: t.TempDir(), OpenRuns: openRuns, RunReader: &harnessTestRunReader{journal: world.journal},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restarted.Close)
	replay := &harnessEventLog{events: make(chan *HarnessEvent, 64)}
	t.Cleanup(restarted.Subscribe(func(event *HarnessEvent) { replay.events <- event }))
	reopened, err := restarted.Reopen(ctx)
	if err != nil || len(reopened) != 1 || reopened[0].Id() != agent.Id() {
		t.Fatalf("reopened %d agents: %v", len(reopened), err)
	}
	world.router.script(harnessTextCall("Calendar reviewed."))
	harnessPromptIdle(t, reopened[0], "Read the existing conversation.")
	events = waitHarnessTurnStop(t, reopened[0], replay, HarnessStopEnded)
	if len(testCalendarProposalCards(events)) != 0 || host.listCalls.Load() != 0 || host.forbidden.Load() != 0 {
		t.Fatal("reopening repeated the Calendar call or the decline notice")
	}
	requests := world.router.made()
	resultCount := 0
	for _, message := range requests[len(requests)-1].Messages {
		if message.Role == InferRoleTool && message.ToolCallId == toolCall.Id {
			resultCount++
		}
	}
	if resultCount != 1 {
		t.Fatalf("the reopened conversation has %d copies of the saved Calendar result", resultCount)
	}
}

// Earlier unresolved outcomes cannot lend their key to another caller. The actual later stock effect has both signed
// selections and can show the second member's decline. An unbound recovery still requires an unambiguous selection.
func TestCalendarDeclineEvidenceUsesRecordedAttempt(t *testing.T) {
	approval := newTestApprovalWorld(t)
	approval.states.approvers = append(approval.states.approvers, approval.spend.other)
	approval.states.rule.named = append(approval.states.rule.named, approval.spend.other)
	links := newTestCalendarApproveWorld(t)
	entry := links.save("personal", "personal")
	stored := testCalendarApproveAction(t, entry, testCalendarApproveAddition("Sending", 9, ""),
		testCalendarApproveAddition("Unsent", 10, ""), testCalendarApproveAddition("Declined", 11, ""))
	ctx := t.Context()
	asked := approval.pendingRequest(approval.gate.Authorize(ctx, approval.action(stored), nil))
	approvalId := asked.ApprovalId()
	first := testComputeSelectingDecision(t, approval, asked, []uint32{0, 1})
	if _, err := approval.inbox.Receive(ctx, first); err != nil {
		t.Fatal(err)
	}
	actionId := stored.ActionId(approvalId)
	key, payload := ApprovalEffectKey(approvalId, actionId), stored.PayloadSha256()
	hold := approval.ledger.Hold(approvalId)
	_, _, err := hold.ReserveUse(stored.Bytes, actionId[:], payload[:], key[:], 1)
	hold.Release()
	if err != nil {
		t.Fatal(err)
	}
	event := stored.Action.GetCalendarEvents()[0]
	if err := approval.ledger.Append(approvalId, &CalendarReceipt{ActionId: actionId[:], Index: 0, Operation: event.GetOperation(),
		Uid: event.GetUid(), State: CalendarReceiptSending}); err != nil {
		t.Fatal(err)
	}
	record := func() {
		t.Helper()
		if err := approval.ledger.Append(approvalId, &ApprovalOutcome{ActionId: actionId[:], State: ApprovalOutcomeUncertain}); err != nil {
			t.Fatal(err)
		}
	}
	record()
	firstDecision, err := ParseStoredApprovalDecision(first)
	if err != nil {
		t.Fatal(err)
	}
	body := proto.Clone(firstDecision.Decision).(*protocol.ApprovalDecision)
	body.ApproverMemberId = approval.spend.other.Bytes()
	body.Selected = []uint32{0}
	second, err := proto.Marshal(approval.spend.signed(t, approval.spend.otherDevice, body))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := approval.inbox.Receive(ctx, second); err != nil {
		t.Fatal(err)
	}

	forbidden := errors.New("a saved Calendar use should need no link or provider")
	component, err := NewCalendarComponent(&CalendarComponentArgs{
		Links:     func() (CalendarToolLinks, error) { return nil, forbidden },
		Transport: func() (*CalendarTransport, error) { return nil, forbidden },
		Ledger:    func() (*ApprovalLedger, error) { return approval.ledger, nil },
		Clock:     approval.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	checkUnbound := func() {
		t.Helper()
		state := approval.state(approvalId)
		if component.calendarAnswersFromLedger(stored, asked, state, state.FindReserve(actionId[:]), state.Outcome(actionId[:]), nil) != nil {
			t.Fatal("an unbound unresolved attempt gained a result from a later signer")
		}
	}
	checkUnbound()
	record()
	checkUnbound()

	if err := approval.ledger.Append(approvalId, &CalendarReceipt{ActionId: actionId[:], Index: 0,
		Operation: event.GetOperation(), Uid: event.GetUid(), State: CalendarReceiptDone}); err != nil {
		t.Fatal(err)
	}
	effect := &calendarNativeWriteEffect{gate: approval.gate, component: component}
	action := approval.action(stored)
	action.Effect = effect
	if err := approval.gate.Authorize(ctx, action, nil); err != nil || action.Outcome == nil || action.Outcome.State != ApprovalOutcomeDone {
		t.Fatalf("the actual two-signer spend failed: %v", err)
	}
	state := approval.state(approvalId)
	reserve, recorded := state.FindReserve(actionId[:]), state.Outcome(actionId[:])
	attempt := effect.attemptFor(state, recorded, key[:])
	if attempt == nil || effect.runCount != 1 || len(attempt.spend.Decisions) != 2 {
		t.Fatal("the two-signer effect did not retain exactly one native attempt")
	}
	answers := component.calendarAnswersFromLedger(stored, asked, state, reserve, recorded, attempt)
	if answers == nil || len(answers.Events) != 3 || answers.Events[0].State != string(CalendarReceiptDone) ||
		answers.Events[1].State != calendarWriteDeclined || answers.Events[2].State != calendarWriteDeclined {
		t.Fatal("the bound native attempt lost the later signer's actual decline")
	}
	legacy := component.calendarAnswersFromLedger(stored, asked, state, reserve, recorded, nil)
	if legacy == nil || len(legacy.Events) != 3 || legacy.Events[0].State != string(CalendarReceiptDone) ||
		legacy.Events[1].State != string(CalendarReceiptUncertain) || legacy.Events[2].State != calendarWriteDeclined {
		t.Fatal("restoring the final result lost its proved write or asserted an ambiguous decline")
	}
	record()
	later := approval.state(approvalId)
	if effect.attemptFor(later, later.Outcome(actionId[:]), key[:]) != nil {
		t.Fatal("the live witness survived a competing outcome row")
	}
}

// Export follows the actual native calls. Keep the original indexes past a bad item, the local zone across
// daylight savings, the exclusive all-day end and the private fields out of the wire notice.
func TestCalendarProposalIcs(t *testing.T) {
	const args = `{"events":[
		{"title":"Skipped","start":"bad-date"},
		{"title":"Planning, spring","start":"2027-03-22T09:00:00+01:00","time_zone":"Europe/Berlin",
		 "location":"Room 1; West","description":"Hello\r\nMETHOD:REQUEST","recurrence":"FREQ=WEEKLY;COUNT=3",
		 "reminders":[10,60],"attendees":["person@calendar.example"],"source":"private-source"},
		{"title":"Holiday","start":"2027-04-01"}
	]}`
	for _, readOnly := range []bool{false, true} {
		host := newTestCalendarProposalHost(t, readOnly)
		world := host.world(t, nil, nil, nil)
		agent, events := testCalendarProposalPrompt(t, world, [3]string{"offer", CalendarToolAdd, args})
		cards := testCalendarProposalCards(events)
		if len(cards) != 2 {
			t.Fatalf("read only %t, got %d cards", readOnly, len(cards))
		}
		key, err := CalendarWriteKey(agent.Run().Id(), "offer")
		if err != nil {
			t.Fatal(err)
		}
		for i, card := range cards {
			proposal := card.CalendarProposal()
			if proposal == nil || proposal.Index != i+1 {
				t.Fatalf("missing proposal at original index %d", i+1)
			}
			wire, err := card.Json()
			if err != nil || strings.Contains(string(wire), proposal.Title) || strings.Contains(string(wire), "calendar.example") {
				t.Fatalf("a wire card carried private proposal data or failed to encode: %v", err)
			}
			content, err := card.CalendarProposalIcs()
			if err != nil {
				t.Fatal(err)
			}
			for _, text := range []string{"private-source", "link-canary", "calendar-canary", "credential-canary", "\r\nMETHOD:", "\r\nORGANIZER"} {
				if strings.Contains(string(content), text) {
					t.Fatal("the file contained a scheduling directive or a private source or link field")
				}
			}
			data, err := CalendarParseIcs(content, &CalendarParseArgs{Caps: testCalendarIcsCaps()})
			if err != nil || data.Skipped != 0 || data.Method != "" || len(data.Events) != 1 {
				t.Fatalf("manual calendar import: %+v, %v", data, err)
			}
			event := data.Events[0]
			uid, err := NewCalendarEventUid(key, i+1)
			if err != nil || event.Uid != uid.Uid() || event.Title != proposal.Title || event.Organizer != nil ||
				calendarActionTime(event.Start, event.AllDay) != proposal.Start || calendarActionTime(event.End, event.AllDay) != proposal.End {
				t.Fatalf("the proposal changed during export: %+v", event)
			}
			if i == 0 {
				if event.Title != "Planning, spring" || event.Location != "Room 1; West" || event.Description != "Hello\nMETHOD:REQUEST" ||
					event.Recurrence != "FREQ=WEEKLY;COUNT=3" || event.Zone != "Europe/Berlin" || event.AllDay ||
					!strings.Contains(string(content), "BEGIN:VTIMEZONE") || len(event.Attendees) != 1 ||
					event.Attendees[0].Address != "person@calendar.example" || !slices.Equal(event.Reminders, []int{10, 60}) {
					t.Fatalf("missing timed event fields: %+v", event)
				}
				proposal.Reminders[0] = 99
				proposal.Attendees[0] = "changed@calendar.example"
				again := card.Clone().CalendarProposal()
				if again.Reminders[0] != 10 || again.Attendees[0] != "person@calendar.example" {
					t.Fatal("the add sheet changed a second view of the event")
				}
			} else if !event.AllDay || event.Title != "Holiday" || proposal.End != "2027-04-02" ||
				!strings.Contains(string(content), "DTEND;VALUE=DATE:20270402") || strings.Contains(string(content), "VTIMEZONE") {
				t.Fatalf("all-day event changed: %+v", event)
			}
			saved := string(content)
			clear(content)
			again, err := card.Clone().CalendarProposalIcs()
			if err != nil || string(again) != saved {
				t.Fatalf("a second export changed the content: %v", err)
			}
		}
		if host.forbidden.Load() != 0 || host.listCalls.Load() != 1 {
			t.Fatal("a manual offer reached a provider, mailbox or approval gate or reopened the link store")
		}
	}
}

// Neither an altered view nor a card read back from untrusted JSON has the live proposal's authority.
func TestCalendarProposalIcsRequiresOriginalNotice(t *testing.T) {
	host := newTestCalendarProposalHost(t, false)
	world := host.world(t, nil, nil, nil)
	_, events := testCalendarProposalPrompt(t, world, [3]string{"offer", CalendarToolAdd, testCalendarProposalArgs})
	card := testCalendarProposalCards(events)[0]
	wire, err := card.Json()
	if err != nil {
		t.Fatal(err)
	}
	replayed := &HarnessEvent{}
	if err := json.Unmarshal(wire, replayed); err != nil {
		t.Fatal(err)
	}
	wrongAgent, remote, restamped := card.Clone(), card.Clone(), card.Clone()
	wrongAgent.Agent = NewId().String()
	remote.Enclave = "remote"
	restamped.Seq += 1
	changed, renamed := card.Clone(), card.Clone()
	changed.Field("card")[0] = 'x'
	renamed.Type = HarnessEventQueueUpdate
	if err := world.harness.Emit(NewId(), renamed); !errors.Is(err, ErrHarnessEventInvalid) {
		t.Fatalf("restamped a proposal as a different event: %v", err)
	}
	for _, event := range []*HarnessEvent{nil, replayed, wrongAgent, remote, restamped, changed, renamed, testCalendarProposalResultEnds(events)[0]} {
		if content, err := event.CalendarProposalIcs(); content != nil || !errors.Is(err, ErrCalendarEventInvalid) || event.CalendarProposal() != nil {
			t.Fatalf("an invalid offer produced %d bytes: %v", len(content), err)
		}
	}
	if _, err := card.CalendarProposalIcs(); err != nil {
		t.Fatalf("a subscriber changed the original proposal: %v", err)
	}
}

// A published card keeps the producing component's file bound. A smaller cap on notices leaves the ordinary result.
func TestCalendarProposalIcsRespectsSettings(t *testing.T) {
	for _, hide := range []bool{false, true} {
		host := newTestCalendarProposalHost(t, false)
		core, err := host.sidecar.CalendarTools()
		if err != nil {
			t.Fatal(err)
		}
		core.settings.IcsFileMaxByteCount = 1
		if hide {
			core.settings.ProposalNoticeMaxByteCount = 0
		}
		world := host.world(t, nil, nil, nil)
		_, events := testCalendarProposalPrompt(t, world, [3]string{"offer", CalendarToolAdd, testCalendarProposalArgs})
		cards := testCalendarProposalCards(events)
		if len(testCalendarProposalResultEnds(events)) != 1 || len(cards) > 1 || (len(cards) == 0) != hide {
			t.Fatalf("hide %t, got %d cards or lost the ordinary result", hide, len(cards))
		}
		if !hide {
			if content, err := cards[0].CalendarProposalIcs(); content != nil || !errors.Is(err, ErrCalendarIcsTooLarge) {
				t.Fatalf("the export ignored its bound: %v", err)
			}
		}
	}
}

// §23.11's calendar_event states from one approved batch's answers: written with its uid, waiting, declined, and
// uncertain, for a lost answer and for one still sending, naming its approval and its index there for Applied or Not
// applied; an addition that failed has no card. The renderer shows each and refuses a notice whose members do not fit
// its state.
func TestCalendarEventCardStates(t *testing.T) {
	link := &CalendarLink{Label: "personal", Form: CalendarLinkFormCaldav, Url: "https://calendar.example/collection/",
		Account: "https://calendar.example/principal/", Calendar: &CalendarLinkCalendar{Name: "Personal"},
		Salt: make([]byte, calendarLinkSaltByteCount), Writable: true}
	writeKey, err := CalendarWriteKey(NewId(), "states")
	if err != nil {
		t.Fatal(err)
	}
	states := []string{string(CalendarReceiptDone), calendarWriteUnsent, calendarWriteDeclined, string(CalendarReceiptUncertain),
		string(CalendarReceiptSending), string(CalendarReceiptConflict)}
	var actions []*CalendarActionEvent
	var live []*calendarWriteItem
	answers := &CalendarWriteAnswers{}
	for i := range states {
		action := testCalendarApproveAddition("private-title", 9+i, "private-description")
		uid, err := NewCalendarEventUid(writeKey, i)
		if err != nil {
			t.Fatal(err)
		}
		action.Event.Uid, action.Source = uid.Uid(), ""
		actions = append(actions, action)
		live = append(live, &calendarWriteItem{index: i + 1, operation: action.Operation, event: action.Event,
			answer: &CalendarEventAnswer{Index: i + 1, Uid: uid.Uid()}})
		answer := &CalendarWriteAnswer{Index: uint32(i), State: states[i], Uid: uid.Uid()}
		if states[i] == string(CalendarReceiptConflict) {
			answer.Code = CalendarCodeConflict
		}
		answers.Events = append(answers.Events, answer)
	}
	stored, err := CalendarWriteAction(&CalendarWriteActionArgs{Link: link, RepoId: NewId(), Calendar: "Personal",
		Audience: &CalendarAudience{Reported: true}, Events: actions})
	if err != nil {
		t.Fatal(err)
	}
	approvalId := NewId()
	approver := &calendarCardApprover{member: NewId(), device: NewId()}
	projection := calendarDeclinesOf(nil, stored, live, answers, approvalId, approver)
	if projection == nil || !slices.Equal(testCalendarNoticeStates(projection.notices),
		[]string{"written 1", "waiting 2", "declined 3", "uncertain 4", "uncertain 5"}) {
		t.Fatalf("the notices: %+v", projection)
	}
	notices := projection.notices
	if notices[0].Uid != actions[0].Event.Uid || notices[0].Approver != approver.member.String() ||
		notices[0].ApproverDevice != approver.device.String() || notices[0].Automatic || notices[1].Approver != "" || notices[3].ApprovalId != approvalId.String() || *notices[3].ApprovalIndex != 3 ||
		*notices[4].ApprovalIndex != 4 || notices[1].Uid != "" || notices[2].ApprovalId != "" {
		t.Fatalf("the notices' members: %+v", notices)
	}

	render := func(notice calendarProposalNotice) ([]string, error) {
		notice.ResultSeq = 1
		event := newHarnessEventOf(harnessEventCalendarProposal, "card", notice)
		event.Agent, event.Seq = NewId().String(), 2
		return renderCalendarProposalNotice(event)
	}
	wants := []string{
		"Calendar event written 2026-12-04T09:00:00Z to 2026-12-04T10:00:00Z, approved by " + approver.member.String() + " on " +
			approver.device.String() + ": open it in your calendar app",
		"Calendar event waiting to be written 2026-12-04T10:00:00Z to 2026-12-04T11:00:00Z",
		"Declined calendar event 2026-12-04T11:00:00Z to 2026-12-04T12:00:00Z",
		"Calendar event uncertain 2026-12-04T12:00:00Z to 2026-12-04T13:00:00Z: check your calendar, then answer with " +
			"ur calendar reconcile " + approvalId.String() + " 4 --applied, or --send to send it again",
	}
	for i, want := range wants {
		if lines, err := render(notices[i]); err != nil || !slices.Equal(lines, []string{want}) {
			t.Errorf("notice %d rendered as %q, %v", i, lines, err)
		}
	}
	automatic := notices[0]
	automatic.Automatic = true
	unnamed := notices[0]
	unnamed.Approver, unnamed.ApproverDevice = "", ""
	for want, notice := range map[string]calendarProposalNotice{", approved automatically by this device's check: open": automatic, "10:00:00Z: open": unnamed} {
		if lines, err := render(notice); err != nil || len(lines) != 1 || !strings.Contains(lines[0], want) {
			t.Errorf("the notice of %q rendered as %q, %v", want, lines, err)
		}
	}
	for _, broken := range []func(notice *calendarProposalNotice){
		func(notice *calendarProposalNotice) { *notice = notices[0]; notice.Uid = "" },
		func(notice *calendarProposalNotice) { *notice = notices[0]; notice.ApproverDevice = "" },
		func(notice *calendarProposalNotice) { *notice = unnamed; notice.Automatic = true },
		func(notice *calendarProposalNotice) {
			*notice = notices[1]
			notice.Approver, notice.ApproverDevice = notices[0].Approver, notices[0].ApproverDevice
		},
		func(notice *calendarProposalNotice) {
			*notice = notices[0]
			notice.Uid = "someone-else@calendar.example"
		},
		func(notice *calendarProposalNotice) { *notice = notices[0]; notice.ApprovalId = approvalId.String() },
		func(notice *calendarProposalNotice) { *notice = notices[1]; notice.Reason = CalendarCodeDeclined },
		func(notice *calendarProposalNotice) { *notice = notices[2]; notice.Uid = actions[2].Event.Uid },
		func(notice *calendarProposalNotice) { *notice = notices[3]; notice.ApprovalId = "" },
		func(notice *calendarProposalNotice) { *notice = notices[3]; notice.ApprovalIndex = new(-1) },
		func(notice *calendarProposalNotice) { *notice = notices[3]; notice.Reason = "" },
	} {
		notice := calendarProposalNotice{}
		broken(&notice)
		if lines, err := render(notice); err == nil {
			t.Errorf("%+v rendered as %q", notice, lines)
		}
	}
}
