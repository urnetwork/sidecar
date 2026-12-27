//go:build !sidecar_http && !js && !ios_extension

// The list of sends (mail_send_list.go; NOTICE-12, QD-1749, QD-1750) on the send result's world: the Sent folder's
// copies page by page with each recipient domain's outcome as or/ holds it now, on the composing device and on the
// member's phone alike; mail inside the network with none; a record that cannot be read claiming nothing; and the open
// sends alone, with those that have no copy, without one whose copy the person moved to Trash.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

// Sends one message from the world's client, to those addresses.
func (self *mailSendResultTestWorld) send(subject string, to ...string) *MailSendResult {
	self.t.Helper()
	result, err := self.client.Send(context.Background(), &MailSendArgs{From: testMailSendFrom, To: to, Subject: subject, Text: "Synthetic."})
	if err != nil || !result.SentCopy {
		self.t.Fatalf("%s: %+v, %v", subject, result, err)
	}
	return result
}

// The sends client lists, by their copies' subjects, "" for one with no copy.
func testMailSendsBySubject(t *testing.T, client *MailClient, args *MailSendListArgs) (*MailSendPage, map[string]*MailSendEntry) {
	t.Helper()
	page, err := client.ListSends(context.Background(), args)
	if err != nil {
		t.Fatal(err)
	}
	sends := map[string]*MailSendEntry{}
	for _, send := range page.Sends {
		subject := ""
		if send.Message != nil {
			subject = send.Message.Subject
		}
		if sends[subject] != nil {
			t.Fatalf("%q is listed twice", subject)
		}
		sends[subject] = send
	}
	return page, sends
}

// What a mail app wrote and handed to this device is among the sends as a draft's is, whatever Message-ID the app gave
// it: its copy with what became of it at each domain, and while it is open among the open ones.
func TestMailListSendsShowsAMailAppsOwn(t *testing.T) {
	world := newMailSendResultTestWorld(t)
	submitted, err := world.client.SubmitMessage(t.Context(), &MailSubmitArgs{
		Message:    []byte("From: " + testMailSendFrom + "\r\nTo: someone@outside.example\r\nSubject: Dinner\r\nMessage-ID: <client-1@laptop.example>\r\n\r\nEight works.\r\n"),
		Recipients: []string{"someone@outside.example"},
	})
	if err != nil {
		t.Fatal(err)
	}
	world.writeOutcomes(submitted.EffectKey, &SmtpDomainOutcome{Domain: "outside.example", Outcome: SmtpOutcomeRefused, ReplyCode: 550, UpdateTime: time.UnixMilli(testMailIngestPushMillis)})
	for _, args := range []*MailSendListArgs{nil, {Open: true}} {
		_, sends := testMailSendsBySubject(t, world.client, args)
		if send := sends["Dinner"]; len(sends) != 1 || send == nil || send.SendId == nil || *send.SendId != submitted.SendId ||
			send.State != MailSendStateAttention || len(send.Domains) != 1 || send.Domains[0].ReplyCode != 550 {
			t.Errorf("with %+v the sends are %+v", args, sends)
		}
	}
}

// The list shows each send with what became of every copy, the same on the device that composed it and on another, a
// page at a time in one order.
func TestMailListSendsShowsWhatBecameOfEachCopy(t *testing.T) {
	world := newMailSendResultTestWorld(t)
	ctx := context.Background()
	now := time.UnixMilli(testMailIngestPushMillis)
	plans := world.send("Plans", "someone@outside.example", "other@elsewhere.example")
	refused := world.send("Refused", "someone@outside.example")
	world.send("Inside", testMailIngestRecipient)
	world.writeOutcomes(plans.EffectKey,
		&SmtpDomainOutcome{Domain: "outside.example", Mode: SmtpModeBdat, Outcome: SmtpOutcomeSent, UpdateTime: now, TlsLevel: SmtpTlsLevelDane},
		&SmtpDomainOutcome{Domain: "elsewhere.example", Mode: SmtpModeData, Outcome: SmtpOutcomeDeferred, RetryAfter: time.Minute, UpdateTime: now},
	)
	world.writeOutcomes(refused.EffectKey, &SmtpDomainOutcome{Domain: "outside.example", Outcome: SmtpOutcomeRefused, ReplyCode: 550, UpdateTime: now})

	for name, client := range map[string]*MailClient{"the composing device": world.client, "the phone": world.deviceClient(world.phone)} {
		page, sends := testMailSendsBySubject(t, client, nil)
		if len(sends) != 3 || page.NextCursor != "" || page.Untold || page.More {
			t.Fatalf("%s lists %d sends: %+v", name, len(sends), page)
		}
		if send := sends["Plans"]; send.SendId == nil || *send.SendId != plans.SendId || send.State != MailSendStateOnItsWay ||
			!slices.Equal(testMailSendResultWords(&SmtpSendResult{Domains: send.Domains}), []string{"outside.example:sent", "elsewhere.example:deferred"}) ||
			send.Domains[1].RetryAfter != time.Minute || send.TimeMillis != send.Message.TimeMillis || send.Message.SendId == nil || *send.Message.SendId != plans.SendId {
			t.Errorf("%s shows the first send as %+v", name, send)
		}
		if send := sends["Refused"]; send.State != MailSendStateAttention || len(send.Domains) != 1 || send.Domains[0].ReplyCode != 550 {
			t.Errorf("%s shows the refused send as %+v", name, send)
		}
		if send := sends["Inside"]; send.SendId != nil || send.State != "" || len(send.Domains) != 0 {
			t.Errorf("%s shows mail inside the network as %+v", name, send)
		}
	}

	// a page at a time, in one order, the settings' bound over what is asked
	whole, err := world.client.ListSends(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	world.client.settings.Inbox = DefaultMailInboxSettings()
	world.client.settings.Inbox.SendList.PageEntryMaxCount = 1
	args := &MailSendListArgs{Limit: 9}
	for index, want := range whole.Sends {
		page, err := world.client.ListSends(ctx, args)
		if err != nil || len(page.Sends) != 1 || page.Sends[0].Message.Id != want.Message.Id || page.Sends[0].State != want.State {
			t.Fatalf("page %d %+v: %v", index, page, err)
		}
		if (page.NextCursor == "") != (index == len(whole.Sends)-1) {
			t.Fatalf("page %d's cursor %q", index, page.NextCursor)
		}
		if page.NextCursor != "" {
			if args.After, err = ParseMailListCursor(page.NextCursor); err != nil {
				t.Fatal(err)
			}
		}
	}

	// the watch's last read names each record, and what is told is the record now
	if _, err := world.client.passSendWatch(ctx); err != nil {
		t.Fatal(err)
	}
	world.client.settings.Inbox = nil
	world.writeOutcomes(plans.EffectKey,
		&SmtpDomainOutcome{Domain: "outside.example", Mode: SmtpModeBdat, Outcome: SmtpOutcomeSent, UpdateTime: now, TlsLevel: SmtpTlsLevelDane},
		&SmtpDomainOutcome{Domain: "elsewhere.example", Mode: SmtpModeData, Outcome: SmtpOutcomeSent, UpdateTime: now, TlsLevel: SmtpTlsLevelDane},
	)
	// a record that cannot be read claims neither delivery nor failure, and leaves the others told
	path, err := MailOutcomePath(refused.EffectKey)
	if err != nil {
		t.Fatal(err)
	}
	world.ingest.store.put(path, []byte{0xff})
	page, sends := testMailSendsBySubject(t, world.client, nil)
	if !page.Untold || sends["Refused"].State != MailSendStateUnread || len(sends["Refused"].Domains) != 0 {
		t.Errorf("an unread record shows %+v, untold %t", sends["Refused"], page.Untold)
	}
	if sends["Plans"].State != MailSendStateSent || sends["Inside"].State != "" {
		t.Errorf("beside it %q and %q", sends["Plans"].State, sends["Inside"].State)
	}
}

// The open sends are those still on their way and those their person has to act on. One that was delivered leaves the
// list and is not read again.
func TestMailListOpenSendsKeepsWhatIsOnItsWayOrNeedsThePerson(t *testing.T) {
	world := newMailSendResultTestWorld(t)
	ctx := context.Background()
	now := time.UnixMilli(testMailIngestPushMillis)
	waits := world.send("Waits", "someone@outside.example")
	refused := world.send("Refused", "someone@outside.example")
	delivered := world.send("Delivered", "someone@outside.example")
	world.send("Inside", testMailIngestRecipient)
	world.writeOutcomes(waits.EffectKey, &SmtpDomainOutcome{Domain: "outside.example", Mode: SmtpModeData, Outcome: SmtpOutcomeDeferred, RetryAfter: time.Minute, UpdateTime: now})
	world.writeOutcomes(refused.EffectKey, &SmtpDomainOutcome{Domain: "outside.example", Outcome: SmtpOutcomeRefused, ReplyCode: 550, UpdateTime: now})
	world.writeOutcomes(delivered.EffectKey, &SmtpDomainOutcome{Domain: "outside.example", Mode: SmtpModeBdat, Outcome: SmtpOutcomeSent, UpdateTime: now, TlsLevel: SmtpTlsLevelDane})
	// an entry with neither a copy nor a record, as an older writer's no host has started
	bare := NewId()
	if _, err := newTestMailOutbox(t, world.ingest.store, world.signer, testMailOutboxStanding(AbuseStandingStandard, true)).
		Queue(ctx, testMailOutboxQueueArgs(testMailOutboxEffectKey(), testMailOutboxMessage(bare))); err != nil {
		t.Fatal(err)
	}

	open := &MailSendListArgs{Open: true}
	for _, read := range []string{"with no last read", "after the watch's read"} {
		page, sends := testMailSendsBySubject(t, world.client, open)
		if len(sends) != 3 || page.Untold || page.More || page.NextCursor != "" {
			t.Fatalf("%s: %d open sends in %+v", read, len(sends), page)
		}
		if send := sends["Waits"]; send == nil || *send.SendId != waits.SendId || send.State != MailSendStateOnItsWay {
			t.Errorf("%s: the deferred send %+v", read, send)
		}
		if send := sends["Refused"]; send == nil || *send.SendId != refused.SendId || send.State != MailSendStateAttention {
			t.Errorf("%s: the refused send %+v", read, send)
		}
		if send := sends[""]; send == nil || *send.SendId != bare || send.State != MailSendStateOnItsWay || len(send.Domains) != 2 {
			t.Errorf("%s: the send with no copy %+v", read, send)
		}
		if _, err := world.client.passSendWatch(ctx); err != nil {
			t.Fatal(err)
		}
	}
	// a send the watch read as delivered is not read again
	path, err := MailOutcomePath(delivered.EffectKey)
	if err != nil {
		t.Fatal(err)
	}
	world.ingest.store.put(path, []byte{0xff})
	page, sends := testMailSendsBySubject(t, world.client, open)
	if page.Untold || len(sends) != 3 {
		t.Errorf("a delivered send's record was read again: %+v", page)
	}
	if cut, err := world.client.ListSends(ctx, &MailSendListArgs{Open: true, Limit: 2}); err != nil || len(cut.Sends) != 2 || !cut.More {
		t.Errorf("a cut answer %+v: %v", cut, err)
	}

	// the copies moved to Trash: the failed send is seen to, the one on its way is not stopped by it
	refs, yes := []MailMessageRef{}, true
	for _, subject := range []string{"Waits", "Refused"} {
		ref, err := ParseMailMessageRef(sends[subject].Message.Id)
		if err != nil {
			t.Fatal(err)
		}
		refs = append(refs, ref)
	}
	if _, err := world.client.SetMessageFlags(ctx, refs, &MailInboxFlags{Trash: &yes}); err != nil {
		t.Fatal(err)
	}
	_, sends = testMailSendsBySubject(t, world.client, open)
	if len(sends) != 2 || sends["Refused"] != nil || sends["Waits"] == nil || !sends["Waits"].Message.Trash {
		t.Errorf("with both copies in Trash the open sends are %+v", sends)
	}
	if _, err := world.client.ListSends(ctx, &MailSendListArgs{Open: true, After: &MailListCursor{}}); !errors.Is(err, ErrMailClientInvalid) {
		t.Errorf("a cursor beside open answered %v", err)
	}
}

// One domain that did not go outweighs what is on its way, and that what went; an outcome this version does not know
// claims no delivery.
func TestMailSendStateReadsTheWorstOutcome(t *testing.T) {
	for _, testCase := range []struct {
		outcomes []SmtpOutcomeKind
		want     string
	}{
		{want: ""},
		{outcomes: []SmtpOutcomeKind{SmtpOutcomeSent, SmtpOutcomeSent}, want: MailSendStateSent},
		{outcomes: []SmtpOutcomeKind{SmtpOutcomeSent, SmtpOutcomeQueued}, want: MailSendStateOnItsWay},
		{outcomes: []SmtpOutcomeKind{SmtpOutcomeDeferred, SmtpOutcomeSent}, want: MailSendStateOnItsWay},
		{outcomes: []SmtpOutcomeKind{SmtpOutcomeSent, SmtpOutcomeKind(99)}, want: MailSendStateOnItsWay},
		{outcomes: []SmtpOutcomeKind{SmtpOutcomeQueued, SmtpOutcomeTooLarge}, want: MailSendStateAttention},
		{outcomes: []SmtpOutcomeKind{SmtpOutcomeRefused}, want: MailSendStateAttention},
		{outcomes: []SmtpOutcomeKind{SmtpOutcomeSent, SmtpOutcomeTlsRefused}, want: MailSendStateAttention},
		{outcomes: []SmtpOutcomeKind{SmtpOutcomeFailed, SmtpOutcomeQueued}, want: MailSendStateAttention},
	} {
		outcomes := []*SmtpDomainOutcome{}
		for _, outcome := range testCase.outcomes {
			outcomes = append(outcomes, &SmtpDomainOutcome{Outcome: outcome})
		}
		if got := mailSendStateOf(outcomes); got != testCase.want {
			t.Errorf("%v reads %q, want %q", testCase.outcomes, got, testCase.want)
		}
	}
}
