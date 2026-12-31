//go:build !ios_extension && !sidecar_http && !js

package sidecar

// What waits in the outbox, whole, and the person's acts on a message not sent (support_outbox_acts.go; AN-41, AN-42):
// a message that waits, one given up after its window, one awaiting a decision; Resend posting once under its one
// client_ref, and asking a decision again where none was made; Discard removing the message and its files, withdrawing
// its request, and refusing what was posted; the follow-up's bundle equal to what Send attaches. Synthetic values
// only.

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// A person's message as an app sends it.
func testSupportPersonArgs(text string) *SupportSendArgs {
	return &SupportSendArgs{Surface: SupportSurfacePerson, Text: text}
}

// A tainted Harness run's message, which waits for kind 27's decision.
func (self *testSupportWorld) taintedArgs(text string, toolCallId string) *SupportSendArgs {
	return self.harnessArgs(text, &SupportRun{RunId: Id{9}, ToolCallId: toolCallId, Tainted: true, TaintReasons: []string{"web_tool"}, MarksKnown: true})
}

// Passes the loop through the retry window, an hour at a time.
func (self *testSupportWorld) passTheWindow() {
	for range int(self.client.settings.RetryWindow/time.Hour) + 2 {
		self.clock.advance(time.Hour)
		self.pass()
	}
}

// The outbox whole, which must answer.
func (self *testSupportWorld) outbox() []*SupportPageOutbox {
	self.t.Helper()
	outbox, err := self.client.Outbox(context.Background())
	if err != nil {
		self.t.Fatal(err)
	}
	return outbox
}

// The message of clientRef in the outbox, nil for none.
func testSupportOutboxMessage(outbox []*SupportPageOutbox, clientRef string) *SupportPageOutbox {
	for _, message := range outbox {
		if message.ClientRef == clientRef {
			return message
		}
	}
	return nil
}

// The store's outbox files of clientRef, its descriptor and attachments.
func (self *testSupportWorld) outboxFiles(clientRef string) []string {
	self.t.Helper()
	store, err := self.client.supportStore()
	if err != nil {
		self.t.Fatal(err)
	}
	entries, err := store.List(supportOutboxPrefix + clientRef)
	if err != nil {
		self.t.Fatal(err)
	}
	names := []string{}
	for _, entry := range entries {
		names = append(names, entry.Name)
	}
	return names
}

// The releases of a bundle's app.started events, in order.
func testSupportOutboxReleases(document *SupportLogBundleDocument) []any {
	releases := []any{}
	for _, event := range testSupportLogEvents(document, "app.started") {
		releases = append(releases, event.Fields["release"])
	}
	return releases
}

// Each message not posted is listed whole, newest first, so a screen shows its words after a restart: its text, its
// files by name, type and size, the bundle it carries, its state and its request's id. A posted one is not listed.
func TestSupportOutboxListsEachMessageNotPostedWhole(t *testing.T) {
	world := newTestSupportWorld(t)
	world.service.failNext = 1 << 20
	file := &SupportFile{Name: "vpn.log", Data: []byte("step 3 failed\n")}
	waiting, err := world.send(&SupportSendArgs{
		Surface: SupportSurfacePerson, Text: "The VPN drops after sleep.", Logs: true, Files: []*SupportFile{file},
	})
	if err != nil {
		t.Fatal(err)
	}
	world.clock.advance(time.Second)
	awaiting, err := world.send(world.taintedArgs("the fetch tool fails", "t"))
	if err != nil || awaiting.Outcome != SupportOutcomeApprovalPending {
		t.Fatalf("the tainted run's message: %+v, %v", awaiting, err)
	}
	// the person's post fails and waits for its next try; the request waits for a person
	world.pass()

	outbox := world.outbox()
	if len(outbox) != 2 || outbox[0].ClientRef != awaiting.ClientRef || outbox[1].ClientRef != waiting.ClientRef {
		t.Fatalf("the outbox, newest first: %+v", outbox)
	}
	wantAwaiting := &SupportPageOutbox{
		ClientRef: awaiting.ClientRef, State: "awaiting_approval", CreatedMillis: world.clock.Now().UnixMilli(),
		ApprovalId: awaiting.ApprovalId, Text: "the fetch tool fails",
	}
	if !reflect.DeepEqual(outbox[0], wantAwaiting) {
		t.Fatalf("the awaiting message listed as %+v, want %+v", outbox[0], wantAwaiting)
	}
	manifest := waiting.Manifest
	wantWaiting := &SupportPageOutbox{
		ClientRef: waiting.ClientRef, State: "sending", CreatedMillis: world.clock.Now().Add(-time.Second).UnixMilli(),
		Text:  "The VPN drops after sleep.",
		Files: []*SupportPageFile{{Name: "vpn.log", Type: "text", Bytes: int64(len(file.Data))}},
		Logs:  &SupportPageBundle{Events: manifest.Events, First: manifest.First, Last: manifest.Last, Bytes: manifest.ByteCount, Kept: true},
	}
	if !reflect.DeepEqual(outbox[1], wantWaiting) {
		t.Fatalf("the waiting message listed as %+v, %+v, %+v; want %+v", outbox[1], outbox[1].Files, outbox[1].Logs, wantWaiting)
	}

	// posted, it leaves the list, and the view holds it
	world.service.failNext = 0
	world.clock.advance(time.Hour)
	world.pass()
	if outbox := world.outbox(); len(outbox) != 1 || outbox[0].ClientRef != awaiting.ClientRef {
		t.Fatalf("after the post the outbox is %+v", outbox)
	}
}

// A message given up after its window is not sent again but by the person's Resend, which posts it once under its one
// client_ref, its window begun again, however many times the person asks before the post; a posted message, an unknown
// one and a client_ref no outbox names are not_found.
func TestSupportResendPostsAMessageGivenUpOnceUnderItsClientRef(t *testing.T) {
	world := newTestSupportWorld(t)
	world.service.failNext = 1 << 20
	sent, err := world.send(testSupportPersonArgs("The VPN drops after sleep."))
	if err != nil {
		t.Fatal(err)
	}
	world.passTheWindow()
	if message := testSupportOutboxMessage(world.outbox(), sent.ClientRef); message == nil || message.State != "not_sent" {
		t.Fatalf("after the window the message is %+v", message)
	}
	if posts := world.service.snapshot(); len(posts) != 0 {
		t.Fatalf("%d posts taken while the service failed", len(posts))
	}

	world.service.failNext = 0
	// one message, however its client_ref is written
	for _, clientRef := range []string{sent.ClientRef, ToolIdTextOf(sent.ClientRef)} {
		resent, err := world.client.Resend(context.Background(), clientRef)
		if err != nil || resent.Outcome != SupportOutcomeQueued || resent.ClientRef != sent.ClientRef || resent.ApprovalId != nil {
			t.Fatalf("Resend answered %+v, %v", resent, err)
		}
		if message := testSupportOutboxMessage(world.outbox(), sent.ClientRef); message == nil || message.State != "sending" {
			t.Fatalf("resent, the message is %+v", message)
		}
	}
	world.pass()
	world.pass()
	posts := world.service.snapshot()
	if len(posts) != 1 || posts[0].idempotencyKey != sent.ClientRef || posts[0].body.Text != "The VPN drops after sleep." {
		t.Fatalf("posts %+v", posts)
	}
	if outbox := world.outbox(); len(outbox) != 0 {
		t.Fatalf("posted, the outbox still lists %+v", outbox)
	}
	stubs, err := world.client.List(&SupportListArgs{})
	if err != nil {
		t.Fatal(err)
	}
	for _, stub := range stubs {
		if len(stub.NotSent) != 0 || len(stub.Waiting) != 0 {
			t.Fatalf("posted, a stub still names it: %+v", stub)
		}
	}

	for _, clientRef := range []string{sent.ClientRef, strings.Repeat("05", supportClientRefByteCount), strings.Repeat("0A", supportClientRefByteCount), "../state", ""} {
		if _, err := world.client.Resend(context.Background(), clientRef); SupportRefusalOf(err) != SupportRefusalNotFound {
			t.Errorf("Resend(%q) answered %v", clientRef, err)
		}
	}
	if posts := world.service.snapshot(); len(posts) != 1 {
		t.Fatalf("%d posts after the refused resends", len(posts))
	}
}

// A message no one decided in its window is asked again by Resend, never taken as decided: its request is filed again
// and nothing goes until a person approves, then once. A message still awaiting its decision is answered as it is,
// with no second request.
func TestSupportResendAsksAgainForAnUndecidedMessage(t *testing.T) {
	world := newTestSupportWorld(t)
	sent, err := world.send(world.taintedArgs("the fetch tool fails", "t"))
	if err != nil || sent.Outcome != SupportOutcomeApprovalPending || sent.ApprovalId == nil {
		t.Fatalf("the tainted run's message: %+v, %v", sent, err)
	}
	requests := len(world.host.requests)
	resent, err := world.client.Resend(context.Background(), sent.ClientRef)
	if err != nil || resent.Outcome != SupportOutcomeApprovalPending || resent.ApprovalId == nil || *resent.ApprovalId != *sent.ApprovalId {
		t.Fatalf("Resend of an awaiting message answered %+v, %v", resent, err)
	}
	if len(world.host.requests) != requests {
		t.Fatalf("Resend of an awaiting message filed %d requests", len(world.host.requests)-requests)
	}

	world.passTheWindow()
	if message := testSupportOutboxMessage(world.outbox(), sent.ClientRef); message == nil || message.State != "not_sent" {
		t.Fatalf("after the window the message is %+v", message)
	}
	requests = len(world.host.requests)
	resent, err = world.client.Resend(context.Background(), sent.ClientRef)
	if err != nil || resent.Outcome != SupportOutcomeApprovalPending || resent.ApprovalId == nil {
		t.Fatalf("Resend of an undecided message answered %+v, %v", resent, err)
	}
	if len(world.host.requests) != requests+1 {
		t.Fatalf("Resend filed %d requests, want one", len(world.host.requests)-requests)
	}
	if message := testSupportOutboxMessage(world.outbox(), sent.ClientRef); message == nil || message.State != "awaiting_approval" {
		t.Fatalf("resent, the message is %+v", message)
	}
	world.pass()
	if posts := world.service.snapshot(); len(posts) != 0 {
		t.Fatal("a message posted before a person decided it")
	}
	world.host.approved = true
	world.pass()
	world.pass()
	if posts := world.service.snapshot(); len(posts) != 1 || posts[0].idempotencyKey != sent.ClientRef {
		t.Fatalf("approved, posts %+v", posts)
	}
}

// The gate answers nil for whatever became of an approved use: the message is on its way only where that is done. Where
// it isn't, or isn't known, sending and sending again say so, the message waits in the outbox, and nothing is posted.
func TestSupportApprovedMessageIsQueuedOnlyOnceItIsDone(t *testing.T) {
	refused := errors.New("the outbox could not be written")
	for name, c := range map[string]struct {
		outcome *SidecarOutcome
		want    error
	}{
		"not done":          {outcome: &SidecarOutcome{State: ApprovalOutcomeNotDone}, want: ErrSidecarEffectNotDone},
		"not done, and why": {outcome: &SidecarOutcome{State: ApprovalOutcomeNotDone, Err: refused}, want: refused},
		"uncertain":         {outcome: &SidecarOutcome{State: ApprovalOutcomeUncertain, Err: refused}, want: ErrSupportSendUncertain},
		"no outcome":        {want: ErrSupportSendUncertain},
	} {
		world := newTestSupportWorld(t)
		world.host.approved, world.host.came = true, &testSupportOutcome{outcome: c.outcome}
		if sent, err := world.send(world.taintedArgs("the fetch tool fails", "t")); sent != nil || !errors.Is(err, c.want) {
			t.Errorf("%s: sending answered %+v, %v", name, sent, err)
		}
		messages := world.outbox()
		if len(messages) != 1 || messages[0].State != "awaiting_approval" {
			t.Fatalf("%s: the outbox holds %+v", name, messages)
		}
		clientRef := messages[0].ClientRef
		if resent, err := world.client.Resend(context.Background(), clientRef); resent != nil || !errors.Is(err, c.want) {
			t.Errorf("%s: sending again answered %+v, %v", name, resent, err)
		}
		world.pass()
		world.pass()
		if posts := world.service.snapshot(); len(posts) != 0 {
			t.Fatalf("%s: %d posts", name, len(posts))
		}
		world.host.came = nil
		if resent, err := world.client.Resend(context.Background(), clientRef); err != nil || resent.Outcome != SupportOutcomeQueued {
			t.Errorf("%s: once it is done, sending again answered %+v, %v", name, resent, err)
		}
		world.pass()
		if posts := world.service.snapshot(); len(posts) != 1 || posts[0].idempotencyKey != clientRef {
			t.Errorf("%s: once it is done, posts %+v", name, posts)
		}
	}
}

// The message of a run that was stopped before anyone decided goes nowhere, also where a person then approves its
// request: it stands as not sent and asks for nothing by itself. Sent again by the person, it asks anew.
func TestSupportMessageOfAStoppedRunGoesNowhere(t *testing.T) {
	world := newTestSupportWorld(t)
	sent, err := world.send(world.taintedArgs("the fetch tool fails", "t"))
	if err != nil || sent.Outcome != SupportOutcomeApprovalPending || sent.ApprovalId == nil {
		t.Fatalf("the tainted run's message: %+v, %v", sent, err)
	}
	world.host.takenBack = []Id{*sent.ApprovalId}
	world.host.approved = true
	requests := len(world.host.requests)
	world.pass()
	world.pass()
	if message := testSupportOutboxMessage(world.outbox(), sent.ClientRef); message == nil || message.State != "not_sent" {
		t.Fatalf("after the stop the message is %+v", message)
	}
	if posts := world.service.snapshot(); len(posts) != 0 || len(world.host.requests) != requests {
		t.Fatalf("after the stop, %d posts and %d requests more", len(posts), len(world.host.requests)-requests)
	}
	world.host.approved = false
	resent, err := world.client.Resend(context.Background(), sent.ClientRef)
	if err != nil || resent.Outcome != SupportOutcomeApprovalPending || len(world.host.requests) != requests+1 {
		t.Fatalf("Resend answered %+v after %d requests, %v", resent, len(world.host.requests)-requests, err)
	}
}

// The outbox's waiting limits hold for a message sent again: past the device's bound a given-up message stays given up,
// refused support_queue_full.
func TestSupportResendKeepsTheOutboxsWaitingLimits(t *testing.T) {
	world := newTestSupportWorld(t)
	world.service.failNext = 1 << 20
	world.client.settings.OutboxDeviceMaxCount = 1
	given, err := world.send(testSupportPersonArgs("The VPN drops after sleep."))
	if err != nil {
		t.Fatal(err)
	}
	world.passTheWindow()
	if _, err := world.send(testSupportPersonArgs("It drops again.")); err != nil {
		t.Fatal(err)
	}
	if _, err := world.client.Resend(context.Background(), given.ClientRef); SupportRefusalOf(err) != SupportRefusalQueueFull {
		t.Fatalf("Resend past the waiting bound answered %v", err)
	}
	if message := testSupportOutboxMessage(world.outbox(), given.ClientRef); message == nil || message.State != "not_sent" {
		t.Fatalf("refused, the message is %+v", message)
	}
}

// Discard removes a message not posted from the device with its attachments and its place among the waiting, whether
// it waits, was given up or awaits a decision, whose request it withdraws, so a decision spent after it sends nothing.
// A posted message, a discarded one and a client_ref no outbox names are not_found, and a posted message keeps its
// bundle.
func TestSupportDiscardRemovesAMessageNotSentAndItsFiles(t *testing.T) {
	world := newTestSupportWorld(t)
	world.service.failNext = 1 << 20
	given, err := world.send(testSupportPersonArgs("The VPN drops after sleep."))
	if err != nil {
		t.Fatal(err)
	}
	world.passTheWindow()
	waiting, err := world.send(&SupportSendArgs{
		Surface: SupportSurfacePerson, Text: "It drops again.", Logs: true, Files: []*SupportFile{{Name: "vpn.log", Data: []byte("step 3\n")}},
	})
	if err != nil {
		t.Fatal(err)
	}
	world.pass()
	awaiting, err := world.send(world.taintedArgs("the fetch tool fails", "t"))
	if err != nil || awaiting.ApprovalId == nil {
		t.Fatalf("the tainted run's message: %+v, %v", awaiting, err)
	}
	if files := world.outboxFiles(waiting.ClientRef); len(files) != 3 {
		t.Fatalf("the waiting message's files: %v", files)
	}
	state, err := world.client.loadState()
	if err != nil || len(state.Waiting) != 1 {
		t.Fatalf("waiting before the discards: %+v, %v", state, err)
	}

	for _, clientRef := range []string{given.ClientRef, waiting.ClientRef, awaiting.ClientRef} {
		// one message in either form of its client_ref: gone by the one, it is gone by the other
		if err := world.client.Discard(context.Background(), ToolIdTextOf(clientRef)); err != nil {
			t.Fatalf("Discard(%s): %v", clientRef, err)
		}
		if err := world.client.Discard(context.Background(), clientRef); SupportRefusalOf(err) != SupportRefusalNotFound {
			t.Errorf("discarded once more, %s answered %v", clientRef, err)
		}
		if files := world.outboxFiles(clientRef); len(files) != 0 {
			t.Fatalf("discarded, %s keeps %v", clientRef, files)
		}
	}
	if outbox := world.outbox(); len(outbox) != 0 {
		t.Fatalf("after the discards the outbox lists %+v", outbox)
	}
	if stubs, err := world.client.List(&SupportListArgs{}); err != nil || len(stubs) != 0 {
		t.Fatalf("after the discards the list is %+v, %v", stubs, err)
	}
	if state, err := world.client.loadState(); err != nil || len(state.Waiting) != 0 {
		t.Fatalf("waiting after the discards: %+v, %v", state, err)
	}
	if !slices.Equal(world.host.withdrawn, []Id{*awaiting.ApprovalId}) {
		t.Fatalf("withdrawn %v, want the awaiting message's request alone", world.host.withdrawn)
	}

	// a decision spent after the discard finds no message, and nothing goes
	effect := &supportOutboxEffect{client: world.client, clientRef: awaiting.ClientRef}
	if _, err := effect.Run(context.Background(), []byte("effect-key")); !errors.Is(err, ErrSidecarEffectNotDone) {
		t.Fatalf("the effect after the discard answered %v", err)
	}
	world.service.failNext = 0
	world.host.approved = true
	world.pass()
	if posts := world.service.snapshot(); len(posts) != 0 {
		t.Fatalf("%d posts of discarded messages", len(posts))
	}

	// a posted message is no longer the outbox's to discard, and keeps its bundle for the person to read; the bundle's
	// interval since the discarded message's passes first
	world.clock.advance(world.client.settings.BundleMinInterval)
	posted, err := world.send(&SupportSendArgs{Surface: SupportSurfacePerson, Text: "Now it works.", Logs: true})
	if err != nil {
		t.Fatal(err)
	}
	world.pass()
	for _, clientRef := range []string{posted.ClientRef, given.ClientRef, strings.Repeat("05", supportClientRefByteCount), "../state", "outbox/x"} {
		if err := world.client.Discard(context.Background(), clientRef); SupportRefusalOf(err) != SupportRefusalNotFound {
			t.Errorf("Discard(%q) answered %v", clientRef, err)
		}
	}
	bundle, err := world.client.SentBundle(posted.ClientRef)
	if err != nil {
		t.Fatalf("the posted message's bundle: %v", err)
	}
	// support_send answers the client_ref with dashes, and the person gives it as they read it
	written := ToolIdTextOf(posted.ClientRef)
	if again, err := world.client.SentBundle(written); err != nil || written == posted.ClientRef || !bytes.Equal(again, bundle) {
		t.Errorf("the bundle of %s: %d bytes, not %d: %v", written, len(again), len(bundle), err)
	}
}

// What a follow-up on an item would carry is what Send attaches to it: the support log since the item's first message,
// longer than a new message's last day; an entry no item can have is not_found.
func TestSupportFollowUpBundleIsWhatSendAttaches(t *testing.T) {
	world := newTestSupportWorld(t)
	world.log.Event(SupportLogCodeAppStarted, SupportLogFieldRelease("0.9"))
	world.clock.advance(48 * time.Hour)
	first, err := world.send(testSupportPersonArgs("The VPN drops after sleep."))
	if err != nil {
		t.Fatal(err)
	}
	world.pass()
	stubs, err := world.client.List(&SupportListArgs{})
	if err != nil || len(stubs) != 1 || stubs[0].Entry == "" {
		t.Fatalf("the first message's item: %+v, %v", stubs, err)
	}
	entry := stubs[0].Entry
	world.log.Event(SupportLogCodeAppStarted, SupportLogFieldRelease("1.0"))
	world.clock.advance(30 * time.Hour)
	world.log.Event(SupportLogCodeAppStarted, SupportLogFieldRelease("2.0"))

	followUp, err := world.client.FollowUpBundle(context.Background(), entry)
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := world.client.FollowUpBundle(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	if releases := testSupportOutboxReleases(followUp.Document); !reflect.DeepEqual(releases, []any{"1.0", "2.0"}) {
		t.Fatalf("the follow-up's window holds %v", releases)
	}
	if releases := testSupportOutboxReleases(fresh.Document); !reflect.DeepEqual(releases, []any{"2.0"}) {
		t.Fatalf("a new message's window holds %v", releases)
	}

	sent, err := world.send(&SupportSendArgs{Surface: SupportSurfacePerson, Text: "It drops again.", Entry: entry, Logs: true})
	if err != nil || sent.Manifest == nil {
		t.Fatalf("the follow-up: %+v, %v", sent, err)
	}
	if sent.Manifest.Events != followUp.Manifest.Events || sent.Manifest.First != followUp.Manifest.First ||
		sent.Manifest.Last != followUp.Manifest.Last || !reflect.DeepEqual(sent.Manifest.Codes, followUp.Manifest.Codes) {
		t.Fatalf("Send attached %+v, the follow-up showed %+v", sent.Manifest, followUp.Manifest)
	}
	attached, err := world.client.SentBundle(sent.ClientRef)
	if err != nil {
		t.Fatal(err)
	}
	document, err := SupportLogBundleOpen(attached, world.client.settings.BundleDocumentMaxByteCount)
	if err != nil {
		t.Fatal(err)
	}
	if releases := testSupportOutboxReleases(document); !reflect.DeepEqual(releases, []any{"1.0", "2.0"}) {
		t.Fatalf("the attached bundle holds %v", releases)
	}
	if first.ClientRef == sent.ClientRef {
		t.Fatal("two messages under one client_ref")
	}

	for _, entry := range []string{"not an entry", "../state"} {
		if _, err := world.client.FollowUpBundle(context.Background(), entry); SupportRefusalOf(err) != SupportRefusalNotFound {
			t.Errorf("FollowUpBundle(%q) answered %v", entry, err)
		}
	}
}

// A page's outbox lists each message whole, as Outbox does, through the enrolled member's store: its text, files and
// bundle.
func TestSupportPageListsTheOutboxWhole(t *testing.T) {
	fixture := newSupportReadingFixture(t)
	client := fixture.client
	at := fixture.clock.at.UnixMilli()
	log, err := OpenSupportLog(&SupportLogArgs{Directory: t.TempDir(), Settings: client.Settings(), Deferred: true})
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	bundle, err := log.Bundle(&SupportLogBundleArgs{Host: &SupportLogBundleHost{Version: supportSentReadVersion}})
	if err != nil {
		t.Fatal(err)
	}
	file := []byte("Synthetic notes.")
	body, err := json.Marshal(&SupportBody{
		V: 1, Product: SupportProductUrnetwork, ClientRef: supportReadingPendingRef, Tier: SupportTierHuman,
		Text: "Synthetic question.", Sender: &SupportBodySender{Person: true},
		Bundle: &SupportBodyAttachment{Sha256: hex.EncodeToString(bundle.Manifest.Sha256), Bytes: bundle.Manifest.ByteCount},
		Files:  []*SupportBodyAttachment{{Type: "text", Name: "notes.txt", Bytes: int64(len(file))}},
	})
	if err != nil {
		t.Fatal(err)
	}
	owner, err := client.captureSupportWriteOwner(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	pending := &supportOutboxItem{
		ClientRef: supportReadingPendingRef, Body: body, Tier: SupportTierHuman, Logs: true, FileCount: 1, Manifest: bundle.Manifest,
		State: supportOutboxPending, CreatedMillis: at,
	}
	if err := client.storeOutboxItem(t.Context(), owner, pending, [][]byte{bundle.Bytes, file}, bundle); err != nil {
		t.Fatal(err)
	}
	want := &SupportPageOutbox{
		ClientRef: supportReadingPendingRef, State: "sending", CreatedMillis: at, Text: "Synthetic question.",
		Files: []*SupportPageFile{{Name: "notes.txt", Type: "text", Bytes: int64(len(file))}},
		Logs: &SupportPageBundle{
			Events: bundle.Manifest.Events, First: bundle.Manifest.First, Last: bundle.Manifest.Last, Bytes: bundle.Manifest.ByteCount, Kept: true,
		},
	}
	page := fixture.page(t, &SupportPageArgs{Limit: 10})
	if len(page.Outbox) != 1 || !reflect.DeepEqual(page.Outbox[0], want) {
		t.Fatalf("the page's outbox is %+v", page.Outbox)
	}
	outbox, err := client.Outbox(t.Context())
	if err != nil || !reflect.DeepEqual(outbox, page.Outbox) {
		t.Fatalf("Outbox answered %+v, %v; the page %+v", outbox, err, page.Outbox)
	}
	// the bytes the page reads are the descriptor's, never re-encoded
	stored, err := client.outboxItem(supportReadingPendingRef)
	if err != nil || !bytes.Equal(stored.Body, body) {
		t.Fatalf("the stored body: %v", err)
	}
}
