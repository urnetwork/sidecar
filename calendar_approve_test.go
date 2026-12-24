//go:build !ios_extension && !sidecar_http && !js

package sidecar

// MAILCAL-M13-06: kind 25's approver (DESIGN-COMPUTE §23.9; D-MAILCAL-9, D-MCP-17). The approver's device reads the
// link a calendar write names from its own copy of the member's links, here a real CalendarLinkStore on the seal's
// world (calendar_link_store_test.go), and signs nothing where the link is gone or now points at another calendar
// (R2-03); it shows one card per event, every switch on, every string escaped and each attendee's domain in punycode,
// each description whole in its own section and never in the preview; the message an event cites shown on its card as
// this device reads it, its words in no text a terminal prints, with the flags it gives the event; a write to one
// occurrence shown as that instance; an approval names the events the person left on at decision version 2, every
// event where they turned none off, and never none; and a build that predates CanonicalAction version 5 refuses the
// request whole. Synthetic values only.

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// An approver's device with its member's links: the approver world's device, reading its links from a seal world's
// device of the same member.
type testCalendarApproveWorld struct {
	*testApproverWorld
	links *testCalendarLinkDevice
}

// The approver world's device, reading its links from a seal world's device of a member.
func newTestCalendarApproveWorld(t *testing.T) *testCalendarApproveWorld {
	t.Helper()
	approver := newTestApproverWorld(t)
	seal := newTestDeviceSealWorld(t)
	member := NewId()
	links := newTestCalendarLinkDevice(t, seal, &testDeviceSealDeviceArgs{member: &member, consented: true}, nil)
	world := &testCalendarApproveWorld{testApproverWorld: approver, links: links}
	world.approver = world.approver.WithCalendarTargets(newCalendarApprovalLinks(links.store))
	return world
}

// A caldav link saved as label, at calendar under the test's host.
func (self *testCalendarApproveWorld) save(label string, calendar string) *CalendarLinkEntry {
	self.t.Helper()
	args := testCalendarLinkCaldavArgs(label, "an app password")
	args.Url = "https://caldav.calendar.example/dav/calendars/user/person@mail.example/" + calendar + "/"
	entry, err := self.links.store.Save(context.Background(), args)
	if err != nil {
		self.t.Fatal(err)
	}
	return entry
}

// A kind-25 action for entry's link holding events, as the calendar tools build one.
func testCalendarApproveAction(t *testing.T, entry *CalendarLinkEntry, events ...*CalendarActionEvent) *StoredCanonicalAction {
	t.Helper()
	stored, err := CalendarWriteAction(&CalendarWriteActionArgs{
		Link:     entry.Link,
		RepoId:   entry.RepoId,
		Calendar: "Personal",
		Events:   events,
	})
	if err != nil {
		t.Fatal(err)
	}
	return stored
}

// An addition of title at hour on a fixed day, with attendees.
func testCalendarApproveAddition(title string, hour int, description string, attendees ...string) *CalendarActionEvent {
	start := time.Date(2026, 12, 4, hour, 0, 0, 0, time.UTC)
	event := &CalendarEvent{
		Uid:         strings.Repeat("a", 31) + string(rune('0'+hour%10)) + "@ur.io",
		Title:       title,
		Start:       start,
		End:         start.Add(time.Hour),
		Zone:        "UTC",
		Description: description,
	}
	for _, attendee := range attendees {
		event.Attendees = append(event.Attendees, &CalendarAttendee{Address: attendee})
	}
	return &CalendarActionEvent{Operation: approvalComputeEventOperationAdd, Event: event, Source: "message-1"}
}

// The R2-03 case: a request made for the link's calendar shows its account and takes an approval; once the person's
// link under the same label and host points at a second calendar while the request waits, the device shows that the
// link changed, lists deny alone and signs nothing, and a deny still files.
func TestCalendarApproveTargetChanged(t *testing.T) {
	world := newTestCalendarApproveWorld(t)
	entry := world.save("personal", "personal")
	stored := testCalendarApproveAction(t, entry, testCalendarApproveAddition("Lunch", 12, ""))
	request := world.put(world.requesterId, stored, "add lunch")
	item := world.item(request.ApprovalId())
	if item.Calendar == nil || item.Calendar.Changed != "" || item.Render.Unshown ||
		!slices.Equal(item.Decisions, []string{SidecarDecisionApprove, SidecarDecisionDeny}) {
		t.Fatalf("the item before the change: %+v, %+v", item.Calendar, item.Decisions)
	}
	if item.Calendar.Account != entry.Link.Account || !strings.Contains(item.Render.Text(), entry.Link.Account) {
		t.Errorf("the account %q", item.Calendar.Account)
	}

	// the same label, the same host, another calendar: the same repo, another target
	moved := world.save("personal", "second")
	if moved.RepoId != entry.RepoId {
		t.Fatalf("the replaced link moved repos")
	}
	item = world.item(request.ApprovalId())
	if item.Calendar.Changed != calendarApproveLinkChanged || !item.Render.Unshown ||
		!slices.Equal(item.Decisions, []string{SidecarDecisionDeny}) || !strings.Contains(item.Render.Text(), "the calendar link changed") {
		t.Fatalf("the item after the change: %+v, %v", item.Calendar, item.Decisions)
	}
	if reasons := item.Render.Page().Reasons; len(reasons) != 1 || reasons[0].Id != ApprovalNoteCalendarLinkChanged || item.Calendar.Reason != reasons[0] {
		t.Errorf("the page's reasons: %v", approvalNoteTexts(reasons))
	}
	err := world.approver.Decide(t.Context(), request.ApprovalId(), &SidecarRequestDecision{Decision: SidecarDecisionApprove, RequestSha256: request.Sha256Hex()}, SidecarActConfirmed, nil)
	if !errors.Is(err, ErrApprovalCalendarLinkChanged) || !errors.Is(err, ErrApprovalUnshown) {
		t.Fatalf("an approval after the change: %v", err)
	}
	if world.decisionCount() != 0 {
		t.Fatalf("%d decisions filed", world.decisionCount())
	}
	if err := world.approver.Decide(t.Context(), request.ApprovalId(), &SidecarRequestDecision{Decision: SidecarDecisionDeny, RequestSha256: request.Sha256Hex()}, SidecarActConfirmed, nil); err != nil {
		t.Fatalf("a deny: %v", err)
	}
	if world.lastDecision().Decision.GetDecision() != uint32(protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY) {
		t.Error("the deny")
	}
}

// A link removed while its request waits, and a device that reads no links at all, sign nothing.
func TestCalendarApproveLinkGone(t *testing.T) {
	world := newTestCalendarApproveWorld(t)
	entry := world.save("personal", "personal")
	stored := testCalendarApproveAction(t, entry, testCalendarApproveAddition("Lunch", 12, ""))
	request := world.put(world.requesterId, stored, "")
	if err := world.links.store.Remove(context.Background(), entry.RepoId, true); err != nil {
		t.Fatal(err)
	}
	item := world.item(request.ApprovalId())
	if item.Calendar.Changed != calendarApproveLinkGone || item.Calendar.Reason.Id != ApprovalNoteCalendarLinkGone || !slices.Equal(item.Decisions, []string{SidecarDecisionDeny}) {
		t.Fatalf("the item: %+v, %v", item.Calendar, item.Decisions)
	}
	if err := world.approver.Decide(t.Context(), request.ApprovalId(), testShownApproval(request), SidecarActConfirmed, nil); !errors.Is(err, ErrApprovalCalendarLinkChanged) {
		t.Errorf("an approval of a removed link: %v", err)
	}
	// a device whose leg reads no links
	blind := world.approver.WithCalendarTargets(nil)
	if err := blind.Decide(t.Context(), request.ApprovalId(), testShownApproval(request), SidecarActConfirmed, nil); !errors.Is(err, ErrApprovalCalendarLinkChanged) {
		t.Errorf("an approval on a device with no links: %v", err)
	}
	// another member's device reads none of this member's links
	other := NewId()
	stranger := newTestCalendarLinkDevice(t, world.links.world, &testDeviceSealDeviceArgs{member: &other, consented: true}, nil)
	strangers := world.approver.WithCalendarTargets(newCalendarApprovalLinks(stranger.store))
	live := world.save("work", "work")
	waiting := world.put(world.requesterId, testCalendarApproveAction(t, live, testCalendarApproveAddition("Review", 9, "")), "")
	if err := strangers.Decide(t.Context(), waiting.ApprovalId(), testShownApproval(waiting), SidecarActConfirmed, nil); !errors.Is(err, ErrApprovalCalendarLinkChanged) {
		t.Errorf("an approval on another member's device: %v", err)
	}
	if world.decisionCount() != 0 {
		t.Fatalf("%d decisions filed", world.decisionCount())
	}
}

// An approval names the events the person left on, ascending and each once, at decision version 2: every event where
// they turned none off; a deny is version 1 and selects none.
func TestCalendarApproveSelectedIndexes(t *testing.T) {
	world := newTestCalendarApproveWorld(t)
	entry := world.save("personal", "personal")
	stored := testCalendarApproveAction(t, entry, testCalendarApproveAddition("One", 9, ""), testCalendarApproveAddition("Two", 10, ""),
		testCalendarApproveAddition("Three", 11, ""))
	request := world.put(world.requesterId, stored, "")
	item := world.item(request.ApprovalId())
	if len(item.Calendar.Events) != 3 || !slices.Equal(item.Calendar.Selected(), []uint32{0, 1, 2}) {
		t.Fatalf("the cards: %+v", item.Calendar.Events)
	}
	if err := world.approver.Decide(t.Context(), request.ApprovalId(), &SidecarRequestDecision{Decision: SidecarDecisionApprove, RequestSha256: request.Sha256Hex(),
		Selected: []uint32{2, 0, 2}}, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	decision := world.lastDecision()
	if decision.Decision.GetVersion() != approvalDecisionVersionSelected || !slices.Equal(decision.Decision.GetSelected(), []uint32{0, 2}) ||
		decision.Decision.GetUses() != 1 || !decision.Binds(request) {
		t.Errorf("the decision: %+v", decision.Decision)
	}
	if err := CheckApprovalDecisionSelection(decision, request.Action); err != nil {
		t.Errorf("the spend check: %v", err)
	}
	if err := world.approver.Decide(t.Context(), request.ApprovalId(), &SidecarRequestDecision{Decision: SidecarDecisionApprove, RequestSha256: request.Sha256Hex()}, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	if every := world.lastDecision(); !slices.Equal(every.Decision.GetSelected(), []uint32{0, 1, 2}) {
		t.Errorf("an approval as shown selects %v", every.Decision.GetSelected())
	}
	if err := world.approver.Decide(t.Context(), request.ApprovalId(), &SidecarRequestDecision{Decision: SidecarDecisionDeny, RequestSha256: request.Sha256Hex()}, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	if denial := world.lastDecision(); denial.Decision.GetVersion() != approvalDecisionVersion1 || len(denial.Decision.GetSelected()) != 0 {
		t.Errorf("the deny: %+v", denial.Decision)
	}
	if err := world.approver.Decide(t.Context(), request.ApprovalId(), &SidecarRequestDecision{Decision: SidecarDecisionApprove, RequestSha256: request.Sha256Hex(),
		Selected: []uint32{3}}, SidecarActConfirmed, nil); !errors.Is(err, ErrApprovalSelected) {
		t.Errorf("an index past the batch: %v", err)
	}
}

// An empty selection approves none, so the device refuses to sign it; a selection on a deny or on another kind is
// refused too, nothing filed.
func TestCalendarApproveNoneRefused(t *testing.T) {
	world := newTestCalendarApproveWorld(t)
	entry := world.save("personal", "personal")
	request := world.put(world.requesterId, testCalendarApproveAction(t, entry, testCalendarApproveAddition("One", 9, "")), "")
	for name, decision := range map[string]*SidecarRequestDecision{
		"none":           {Decision: SidecarDecisionApprove, Selected: []uint32{}},
		"a deny's":       {Decision: SidecarDecisionDeny, Selected: []uint32{0}},
		"another kind's": nil,
	} {
		decided := request
		if decision == nil {
			decided = world.put(world.requesterId, testApproverDnsSet(t, "198.51.100.7"), "")
			decision = &SidecarRequestDecision{Decision: SidecarDecisionApprove, Selected: []uint32{0}}
		}
		decision.RequestSha256 = decided.Sha256Hex()
		if err := world.approver.Decide(t.Context(), decided.ApprovalId(), decision, SidecarActConfirmed, nil); !errors.Is(err, ErrApprovalSelected) {
			t.Errorf("%s selection: %v", name, err)
		}
	}
	if world.decisionCount() != 0 {
		t.Fatalf("%d decisions filed", world.decisionCount())
	}
}

// Every string a card shows is escaped, a bidi override, a zero-width space and a control character among them, each
// attendee's and each mail's domain in punycode, and each URL flagged with its host in punycode; nothing is dropped.
func TestCalendarApproveRenderEscapes(t *testing.T) {
	world := newTestCalendarApproveWorld(t)
	entry := world.save("personal", "personal")
	addition := testCalendarApproveAddition("Pay‮emit​\x07", 12, "see https://bücher.example/pay", "anna@bücher.example")
	addition.Event.Location = "Room⁦ 1"
	stored := testCalendarApproveAction(t, entry, addition)
	request := world.put(world.requesterId, stored, "")
	item := world.item(request.ApprovalId())
	card := item.Calendar.Events[0]
	if card.Title != `Pay\u{202E}emit\u{200B}\u{0007}` || card.Location != `Room\u{2066} 1` {
		t.Errorf("the escaped title %q and location %q", card.Title, card.Location)
	}
	if !slices.Equal(card.Attendees, []string{"anna@xn--bcher-kva.example"}) ||
		!slices.Equal(card.Mails, []string{"invitation to anna@xn--bcher-kva.example"}) {
		t.Errorf("the attendees %v and mails %v", card.Attendees, card.Mails)
	}
	flagged := strings.Join(card.Flags, "\n")
	if !strings.Contains(flagged, "title holds characters shown escaped") || !strings.Contains(flagged, "to host xn--bcher-kva.example") {
		t.Errorf("the flags: %v", card.Flags)
	}
	text := item.Render.Text()
	for _, hidden := range []string{"‮", "​", "\x07", "⁦"} {
		if strings.Contains(text, hidden) {
			t.Errorf("the render prints %q unescaped", hidden)
		}
	}
	if !strings.Contains(text, `calendar_events[1].card: event 1, its switch on: add "Pay\u{202E}emit\u{200B}\u{0007}"`) ||
		!strings.Contains(text, "attendees anna@xn--bcher-kva.example") {
		t.Errorf("the render:\n%s", text)
	}
	// a person reads and types events counted from 1 (§15.1), so nothing in the text counts them from 0
	if strings.Contains(text, "event 0") || strings.Contains(text, "calendar_events[0]") || !strings.Contains(text, "calendar_events[1].title: ") {
		t.Errorf("the render counts its events from 0:\n%s", text)
	}
	if strings.Contains(text, approvalComputeCalendarCardsWithheld) || item.Render.Unshown {
		t.Errorf("the card still withholds:\n%s", text)
	}
}

// The messages an approver's device reads for its cards (ApprovalCalendarSources), each read counted.
type testCalendarApproveSources struct {
	messages map[string]*ApprovalCalendarSource
	reads    int
	// what a message not held answers; nil answers that it is absent
	err error
}

// See ApprovalCalendarSources.
func (self *testCalendarApproveSources) ApprovalCalendarSource(ctx context.Context, messageId string) (*ApprovalCalendarSource, error) {
	self.reads += 1
	if source := self.messages[messageId]; source != nil {
		return source, nil
	}
	if self.err != nil {
		return nil, self.err
	}
	return nil, ErrMailViewEntryAbsent
}

// The message an event cites is shown on its card as this device reads it, escaped, its sender's domain in punycode,
// read once however many events cite it; the card flags a title or a location's link the message does not hold, and a
// message this device did not read; no text a terminal prints holds its words, and an app that may not read them gets
// the cards without.
func TestCalendarApproveCitedSource(t *testing.T) {
	world := newTestCalendarApproveWorld(t)
	entry := world.save("personal", "personal")
	sources := &testCalendarApproveSources{messages: map[string]*ApprovalCalendarSource{
		"202612/a": {Sender: "Ana\u202e <ana@bücher.example>", Subject: "Dinner\u200b?", Snippet: "Canary snippet",
			Text: "Dinner on Friday, see https://rooms.calendar.example/4"},
	}}
	world.approver = world.approver.WithCalendarSources(sources)
	held := testCalendarApproveAddition("dinner", 19, "")
	held.Event.Location, held.Source = "https://rooms.calendar.example/4", "202612/a"
	other := testCalendarApproveAddition("Payment", 20, "")
	other.Event.Location, other.Source = "https://pay.calendar.example/9", "202612/a"
	unread := testCalendarApproveAddition("Lunch", 12, "")
	unread.Source = "202612/b"
	uncited := testCalendarApproveAddition("Gym", 18, "")
	uncited.Source = ""
	request := world.put(world.requesterId, testCalendarApproveAction(t, entry, held, other, unread, uncited), "")
	item := world.item(request.ApprovalId())
	cards := item.Calendar.Events
	if sources.reads != 2 {
		t.Errorf("%d reads of two messages", sources.reads)
	}
	if cards[0].SourceSender != `Ana\u{202E} <ana@xn--bcher-kva.example>` || cards[0].SourceSubject != `Dinner\u{200B}?` ||
		cards[0].SourceSnippet != "Canary snippet" || cards[0].Source != "202612/a" {
		t.Errorf("the cited message: %+v", cards[0])
	}
	flags := func(card *CalendarActionCard) string { return strings.Join(card.Flags, "\n") }
	if strings.Contains(flags(cards[0]), "not in the message") {
		t.Errorf("an event its message holds: %v", cards[0].Flags)
	}
	if !strings.Contains(flags(cards[1]), "event 2's title is not in the message the agent cites") ||
		!strings.Contains(flags(cards[1]), "event 2's location holds a link that is not in the message the agent cites") {
		t.Errorf("an event its message does not hold: %v", cards[1].Flags)
	}
	if !strings.Contains(flags(cards[2]), "event 3 cites a message this device could not read") || cards[2].SourceSender != "" {
		t.Errorf("a message not read: %+v", cards[2])
	}
	if strings.Contains(flags(cards[3]), "message") {
		t.Errorf("an event that cites none: %v", cards[3].Flags)
	}
	text := item.Render.Text()
	for _, word := range []string{"Canary snippet", "Dinner\\u", "ana@"} {
		if strings.Contains(text, word) {
			t.Errorf("the render holds %q:\n%s", word, text)
		}
	}
	if !strings.Contains(text, "the agent says it came from message 202612/a") || !strings.Contains(text, "not in the message the agent cites") {
		t.Errorf("the render's claim and flags:\n%s", text)
	}
	if !item.Calendar.showsSources() || item.Calendar.withoutSources().showsSources() || cards[0].SourceSnippet == "" ||
		len(item.Calendar.withoutSources().Events) != len(cards) {
		t.Error("the cards without the cited messages' words")
	}
	for from, want := range map[string]string{"ana@bücher.example": "ana@xn--bcher-kva.example", "Ana": "Ana", "": "",
		"Bo <not an address>": "Bo <not an address>", "\"B, o\" <bo@mail.example>": "\"B, o\" <bo@mail.example>"} {
		if shown := calendarApproveSender(from); shown != want {
			t.Errorf("the sender %q shown as %q", from, shown)
		}
	}
	// the message unread stops no approval: the source is the agent's claim
	if !slices.Contains(item.Decisions, SidecarDecisionApprove) {
		t.Errorf("the decisions: %v", item.Decisions)
	}
	// a call whose peer's process is not known reads none of the words
	if daemonApprovalsAppSources(t.Context(), &DaemonCall{}, []*SidecarRequestItem{item}) {
		t.Error("a caller with no readable process read the cited messages' words")
	}
	if !daemonApprovalsAppSources(t.Context(), &DaemonCall{}, []*SidecarRequestItem{{}}) {
		t.Error("a list with no cited words is held back")
	}
}

// The device's own read of a cited message over its mail: its sender, subject and snippet, its whole text for the
// flags; a sign-in message's words withheld; one not in the mailbox, or no message's id, an error.
func TestCalendarApproveSourceFromMail(t *testing.T) {
	mail := newTestHarnessMail(t, nil)
	mail.deposit(testMailIngestMessage("Dinner", strings.Repeat("Dinner on Friday. ", 20)+"In the garden room."),
		testMailIngestMessage("482-913 is your code", "Your code is 482913."))
	sources := &calendarApprovalSources{mail: func() (*MailClient, error) { return mail.world.client, nil }}
	page, err := mail.world.client.List(t.Context(), &MailListArgs{Folder: MailFolderAll})
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]*ApprovalCalendarSource{}
	for _, entry := range page.Entries {
		source, err := sources.ApprovalCalendarSource(t.Context(), harnessMailListedOf(entry).Id)
		if err != nil {
			t.Fatal(err)
		}
		found[entry.Entry.GetSubject()] = source
	}
	dinner, code := found["Dinner"], found["482-913 is your code"]
	if dinner == nil || dinner.Sender == "" || dinner.Subject != "Dinner" || dinner.Snippet == "" || !strings.Contains(dinner.Text, "garden room") {
		t.Errorf("a message: %+v", dinner)
	}
	if code == nil || strings.Contains(code.Subject+code.Snippet, "482") || !strings.Contains(code.Snippet, "(withheld)") {
		t.Errorf("a sign-in message: %+v", code)
	}
	// nor does the text its card's flags are read from hold its code, since a flag tells whether a title an agent wrote is
	// in it
	if code != nil && (strings.Contains(code.Text, "482") || !strings.Contains(code.Text, "Your code is")) {
		t.Errorf("a sign-in message's text: %q", code.Text)
	}
	for _, messageId := range []string{"202612/" + NewId().String(), "not an id", ""} {
		if source, err := sources.ApprovalCalendarSource(t.Context(), messageId); err == nil {
			t.Errorf("%q: %+v", messageId, source)
		}
	}
}

// Mail whose raw messages answer only once their read ends.
type testStalledMailParts struct {
	mailClientParts
	reading chan struct{}
}

// The repo's store, its raw messages' reads stalled.
func (self *testStalledMailParts) store(repoId Id) mailStore {
	return &testStalledMailStore{mailStore: self.mailClientParts.store(repoId), reading: self.reading}
}

// See testStalledMailParts.
type testStalledMailStore struct {
	mailStore
	reading chan struct{}
}

// See mailStore.
func (self *testStalledMailStore) ReadBlob(ctx context.Context, path string, maxByteCount int64) (*Blob, uint64, error) {
	if !strings.HasPrefix(path, mailMessageFamily+"/") {
		return self.mailStore.ReadBlob(ctx, path, maxByteCount)
	}
	self.reading <- struct{}{}
	<-ctx.Done()
	return nil, 0, ctx.Err()
}

// A message whose read does not answer within ApprovalSourceReadTimeout reads as none, and a render asks the mail for no
// other: it waits out one timeout however many messages its events cite, and the request still takes its decision.
func TestCalendarApproveSourceTimeout(t *testing.T) {
	mail := newTestHarnessMail(t, nil)
	mail.deposit(testMailIngestMessage("Dinner", "Dinner on Friday."))
	page, err := mail.world.client.List(t.Context(), &MailListArgs{Folder: MailFolderAll})
	if err != nil {
		t.Fatal(err)
	}
	stalled := &testStalledMailParts{mailClientParts: mail.world.client.partsOverride, reading: make(chan struct{})}
	mail.world.client.partsOverride = stalled
	clock := newTestEnvelopeClock()
	clock.firesWaits = true
	sources := &calendarApprovalSources{mail: func() (*MailClient, error) { return mail.world.client, nil }, clock: clock}
	done := make(chan error, 1)
	go func() {
		_, err := sources.ApprovalCalendarSource(context.Background(), harnessMailListedOf(page.Entries[0]).Id)
		done <- err
	}()
	<-stalled.reading
	clock.Advance(DefaultCalendarSettings().ApprovalSourceReadTimeout)
	if err := <-done; !errors.Is(err, ErrApprovalCalendarSourceTimeout) {
		t.Fatalf("a read that does not answer: %v", err)
	}

	world := newTestCalendarApproveWorld(t)
	entry := world.save("personal", "personal")
	slow := &testCalendarApproveSources{err: ErrApprovalCalendarSourceTimeout}
	world.approver = world.approver.WithCalendarSources(slow)
	events := []*CalendarActionEvent{}
	for i, source := range []string{"202612/a", "202612/b", "202612/c"} {
		event := testCalendarApproveAddition("Lunch", 12+i, "")
		event.Source = source
		events = append(events, event)
	}
	request := world.put(world.requesterId, testCalendarApproveAction(t, entry, events...), "")
	item := world.item(request.ApprovalId())
	if slow.reads != 1 || !slices.Contains(item.Decisions, SidecarDecisionApprove) {
		t.Errorf("%d reads, decisions %v", slow.reads, item.Decisions)
	}
	for i, card := range item.Calendar.Events {
		if !strings.Contains(strings.Join(card.Flags, "\n"), "cites a message this device could not read") {
			t.Errorf("event %d: %v", i, card.Flags)
		}
	}
}

// A write to one occurrence is shown as that instance under its start, as the write leaves it and as it stood.
func TestCalendarApproveOccurrence(t *testing.T) {
	world := newTestCalendarApproveWorld(t)
	entry := world.save("personal", "personal")
	start := time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC)
	before := &CalendarEvent{Uid: "series@uid.calendar.example", Title: "Standup", Start: start, End: start.Add(time.Hour), Zone: "UTC", RecurrenceId: start}
	after := *before
	after.Title, after.Start, after.End = "Standup, late", start.Add(time.Hour), start.Add(2*time.Hour)
	request := world.put(world.requesterId, testCalendarApproveAction(t, entry, &CalendarActionEvent{
		Operation: approvalComputeEventOperationChange, Event: &after, Before: before, Occurrence: start, Expected: "e1"}), "")
	card := world.item(request.ApprovalId()).Calendar.Events[0]
	if card.Title != "Standup, late" || card.Occurrence != "2026-12-04T09:00:00Z" || card.Start != "2026-12-04T10:00:00Z" ||
		card.Before == nil || card.Before.Title != "Standup" || card.Before.Start != "2026-12-04T09:00:00Z" {
		t.Errorf("the card: %+v, before %+v", card, card.Before)
	}
}

// Each event's description is shown whole, line by line in a section of its own, on its card too, and never in the
// action's preview; a description past what the render shows whole takes no approval.
func TestCalendarApproveDescriptionWhole(t *testing.T) {
	world := newTestCalendarApproveWorld(t)
	entry := world.save("personal", "personal")
	description := strings.Repeat("the agenda line\n", 200) + "last line"
	stored := testCalendarApproveAction(t, entry, testCalendarApproveAddition("Review", 9, description))
	if stored.Action.GetPreview() != "" {
		t.Errorf("the preview holds %q", stored.Action.GetPreview())
	}
	request := world.put(world.requesterId, stored, "")
	item := world.item(request.ApprovalId())
	card := item.Calendar.Events[0]
	if len(card.Description) != 201 || card.Description[200] != "last line" {
		t.Errorf("the card's description holds %d lines", len(card.Description))
	}
	var section *ApprovalComputeSection
	for _, each := range item.Render.Compute.Sections {
		if each.Name == "calendar_events[1].description" {
			section = each
		}
	}
	if section == nil || strings.Join(section.Lines, "\n") != description {
		t.Fatalf("the description's section: %+v", section)
	}
	if err := world.approver.Decide(t.Context(), request.ApprovalId(), &SidecarRequestDecision{Decision: SidecarDecisionApprove, RequestSha256: request.Sha256Hex()}, SidecarActConfirmed, nil); err != nil {
		t.Errorf("an approval of a description shown whole: %v", err)
	}
	// a description longer than this device shows whole takes no approval
	long := testCalendarApproveAction(t, entry, testCalendarApproveAddition("Long", 10, strings.Repeat("x", DefaultApprovalComputeRenderSettings().TextMaxByteCount+1)))
	waiting := world.put(world.requesterId, long, "")
	if item := world.item(waiting.ApprovalId()); !slices.Equal(item.Decisions, []string{SidecarDecisionDeny}) {
		t.Errorf("an oversize description lists %v", item.Decisions)
	}
}

// A build that predates CanonicalAction version 5 refuses a calendar write's request whole, as a version it does not
// know, before any card; today's approver parses and renders it as version 5's.
func TestCalendarApproveOldVersionRefused(t *testing.T) {
	world := newTestCalendarApproveWorld(t)
	entry := world.save("personal", "personal")
	stored := testCalendarApproveAction(t, entry, testCalendarApproveAddition("Lunch", 12, ""))
	storedRequest := testRecordStored(t, testRecordRequest(t, stored.Bytes))
	if _, err := parseStoredApprovalRequest(storedRequest, testRecordVersionsKnown(1, 2, 3, 4)); !errors.Is(err, ErrCanonicalActionVersionUnknown) {
		t.Errorf("a request before version 5: %v", err)
	}
	request, err := ParseStoredApprovalRequest(storedRequest)
	if err != nil {
		t.Fatal(err)
	}
	if render := RenderApprovalRequest(request); render.Compute == nil || render.Version != canonicalActionVersionCompute {
		t.Errorf("today's render is not version 5's")
	}
	// and an action of kind 25 at any version but 5 is no action
	action := stored.Action
	action.Version = 4
	if _, err := NewCanonicalAction(action); err == nil {
		t.Error("kind 25 built at version 4")
	}
}

// An app host's approver keeps what the device's approver reads with: ForHost once kept only version 4's opener and the
// socket ring, so an app showed every calendar write with no link to check (deny alone), and every version-5 detail
// and kind-19 line unopened. A calendar write takes an approval on the local app's row as on the daemon's.
func TestCalendarApproveOnAppHost(t *testing.T) {
	world := newTestCalendarApproveWorld(t)
	entry := world.save("personal", "personal")
	request := world.put(world.requesterId, testCalendarApproveAction(t, entry, testCalendarApproveAddition("Lunch", 12, "")), "")
	app := world.approver.WithDetailOpener5(testComputeDetailOpener{}).WithDisclosureLines(testComputeDisclosures()).ForHost(ApprovalHostAppLocal)
	if app.calendars == nil || app.details5 == nil || app.disclosures == nil || app.Host() != ApprovalHostAppLocal {
		t.Fatalf("the app host's approver dropped a reader: %+v", app)
	}
	items, err := app.Pending(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].Calendar == nil || items[0].Calendar.Changed != "" ||
		!slices.Equal(items[0].Decisions, []string{SidecarDecisionApprove, SidecarDecisionDeny}) {
		t.Fatalf("the app's item: %+v", items)
	}
	if err := app.Decide(t.Context(), request.ApprovalId(), &SidecarRequestDecision{Decision: SidecarDecisionApprove, RequestSha256: request.Sha256Hex(), Selected: []uint32{0}},
		SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(world.lastDecision().Decision.GetSelected(), []uint32{0}) {
		t.Error("the app's approval selects other events")
	}
}
