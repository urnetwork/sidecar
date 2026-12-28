//go:build !sidecar_http && !js && !ios_extension

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An api whose plan includes a count of internet messages a day, and whose network has domains of its own.
type testMailForwardApi struct {
	MailApi
	connectionsPerDay int64
	domains           []string
}

func (self *testMailForwardApi) Limits(ctx context.Context) (*QuotaLimits, error) {
	return &QuotaLimits{Enforced: true, Limits: map[string]int64{"smtp_connections_per_day": self.connectionsPerDay}}, nil
}

func (self *testMailForwardApi) MailStatus(ctx context.Context) (*MailNetworkStatus, error) {
	return &MailNetworkStatus{Enabled: true, VerifiedDomains: self.domains}, nil
}

// Binds world's client over api, the rest of its binding as it stands.
func testMailForwardBindApi(t *testing.T, world *mailClientTestWorld, api *testMailForwardApi) {
	t.Helper()
	binding, _, err := world.client.bound()
	if err != nil {
		t.Fatal(err)
	}
	copied := *binding
	api.MailApi = binding.Api
	copied.Api = api
	world.client.Bind(&copied)
}

// The reply world with the whole address testMailSendFrom forwarded to testMailForwardAddress, on a clock the test moves.
func newTestMailForwardAddressWorld(t *testing.T) (*mailClientTestWorld, *testMailCredentialClock) {
	t.Helper()
	world, _, _, _ := newTestMailBurnerReplyWorld(t)
	clock := newTestMailCredentialClock(world.client.clock.Now())
	world.client.clock = clock
	testMailForwardConfirm(t, world, &MailSetForwardArgs{Address: testMailForwardAddress, Addresses: []string{testMailSendFrom}})
	return world, clock
}

// Sends args' code and takes it.
func testMailForwardConfirm(t *testing.T, world *mailClientTestWorld, args *MailSetForwardArgs) {
	t.Helper()
	pending, err := world.client.SetForward(t.Context(), args)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := world.client.ConfirmForward(t.Context(), testMailForwardCode(t, world, pending)); err != nil {
		t.Fatal(err)
	}
}

// considerForward's word on one message to testMailSendFrom from a store, and the message.
func testMailForwardOne(t *testing.T, world *mailClientTestWorld) (mailForwardDecision, *MailMessage) {
	t.Helper()
	message := testMailForwardIngested(t, world, testMailSendFrom, "Store <store@shop.example>", 10, protocol.DmarcVerdict_DMARC_PASS, "")
	decision, err := world.client.considerForward(t.Context(), message)
	if err != nil {
		t.Fatal(err)
	}
	return decision, message
}

// The entry that file's signature covers.
func testSmtpOutboxEntry(t *testing.T, file *SmtpOutboxFile) *protocol.SmtpOutboxEntry {
	t.Helper()
	signed, entry := &bridge.Signed{}, &protocol.SmtpOutboxEntry{}
	if err := proto.Unmarshal(file.Signed, signed); err != nil {
		t.Fatal(err)
	}
	if err := proto.Unmarshal(signed.Body, entry); err != nil {
		t.Fatal(err)
	}
	return entry
}

func testMailForwardStanding(t *testing.T, world *mailClientTestWorld) *protocol.MailForward {
	t.Helper()
	forward, err := world.client.Forward(t.Context())
	if err != nil || forward == nil {
		t.Fatalf("no forwarding stands: %v", err)
	}
	return forward
}

// A whole address goes on as this network's own message: From the address with the sender's name and none of their
// address, Reply-To the sender, the original's subject, id and body, under the mailbox's bounce address and no burner's
// flag, with the way to stop it. Its code came from the address itself. What the category's row refuses this one does.
func TestMailForwardForwardsAWholeAddress(t *testing.T) {
	world, _ := newTestMailForwardAddressWorld(t)
	ctx := t.Context()
	decision, message := testMailForwardOne(t, world)
	file := testMailSendOutbox(t, world)[string(mailForwardEffectKey(mailForwardEffectKeyLabel, message.Id))]
	if decision != mailForwardForwarded || file == nil {
		t.Fatalf("the forward is %q, %+v", decision, file)
	}
	text := string(testSmtpOutboxMessage(t, file))
	for _, want := range []string{
		MailForwardedHeader + ": 1\r\n", "List-Unsubscribe: <mailto:" + testMailSendFrom + "?subject=stop>\r\n",
		"From: \"Store (forwarded)\" <" + testMailSendFrom + ">\r\n", "To: " + testMailForwardAddress + "\r\n", "Reply-To: \"Store\" <store@shop.example>\r\n",
		"Subject: Your receipt\r\n", "Message-ID: <r1@shop.example>\r\n", "Date: Tue, 10 Nov 2026 12:00:00 +0000\r\n", "\r\n\r\nThanks for your order.\r\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in\n%s", want, text)
		}
	}
	if strings.Contains(text, "Received:") || strings.Contains(text, "DKIM-Signature") {
		t.Errorf("it carries the original's trace\n%s", text)
	}
	if entry := testSmtpOutboxEntry(t, file); entry.GetFlags()&SmtpFlagBurner != 0 || !strings.HasPrefix(entry.GetSender(), "bounces+") {
		t.Errorf("its envelope is %+v", entry)
	}

	for name, refused := range map[string]*MailMessage{
		"spam":            testMailForwardIngested(t, world, testMailSendFrom, "store@shop.example", world.client.settings.Store.SpamScoreThreshold, protocol.DmarcVerdict_DMARC_PASS, ""),
		"a forged sender": testMailForwardIngested(t, world, testMailSendFrom, "store@shop.example", 10, protocol.DmarcVerdict_DMARC_FAIL, ""),
		"a forward":       testMailForwardIngested(t, world, testMailSendFrom, "store@shop.example", 10, protocol.DmarcVerdict_DMARC_PASS, MailForwardedHeader+": 1\r\n"),
		"the target's":    testMailForwardIngested(t, world, testMailSendFrom, testMailForwardAddress, 10, protocol.DmarcVerdict_DMARC_PASS, ""),
	} {
		if decision, err := world.client.considerForward(ctx, refused); err != nil || decision != mailForwardRefused {
			t.Errorf("%s: %q, %v", name, decision, err)
		}
	}
	other := testMailForwardIngested(t, world, "bo@acme.root.example", "store@shop.example", 10, protocol.DmarcVerdict_DMARC_PASS, "")
	if decision, err := world.client.considerForward(ctx, other); err != nil || decision != mailForwardNone {
		t.Errorf("an address not chosen: %q, %v", decision, err)
	}
}

// The mailbox forwards half of the internet messages the plan includes a day. Past that a message stays here alone and is
// counted, a retry of one that went counts once, and the next day starts anew. The status says all of it.
func TestMailForwardHoldsTheDaysMost(t *testing.T) {
	world, clock := newTestMailForwardAddressWorld(t)
	testMailForwardBindApi(t, world, &testMailForwardApi{connectionsPerDay: 5})
	_, first := testMailForwardOne(t, world)
	if decision, err := world.client.considerForward(t.Context(), first); err != nil || decision != mailForwardForwarded {
		t.Fatalf("tried again it is %q: %v", decision, err)
	}
	if decision, _ := testMailForwardOne(t, world); decision != mailForwardForwarded {
		t.Fatalf("the second is %q", decision)
	}
	if decision, _ := testMailForwardOne(t, world); decision != mailForwardLeft {
		t.Fatalf("the third is %q", decision)
	}
	status, err := world.client.ForwardStatus(t.Context())
	if err != nil || status.Address != testMailForwardAddress || status.Pause != MailForwardRuns || status.DayCount != 2 || status.DayLeftCount != 1 ||
		status.DayMaxCount != 2 || status.DayEndMillis <= clock.Now().UnixMilli() {
		t.Fatalf("it stands as %+v: %v", status, err)
	}
	clock.Advance(24 * time.Hour)
	if decision, _ := testMailForwardOne(t, world); decision != mailForwardForwarded {
		t.Fatalf("the next day's is %q", decision)
	}
	if forward := testMailForwardStanding(t, world); forward.GetDayCount() != 1 || forward.GetDayLeftCount() != 0 {
		t.Fatalf("the next day counts %+v", forward)
	}
}

// Three forwards in a row that the address's server refused pause it: nothing more goes, and the status said so before
// the next message came. One it took among them does not. A new code starts it again.
func TestMailForwardPausesWhereItsServerRefuses(t *testing.T) {
	world, _ := newTestMailForwardAddressWorld(t)
	ctx := t.Context()
	mailboxId, _ := world.client.mailboxId()
	_, parts, _ := world.client.bound()
	mailbox := newMailSmtpMailbox(parts.store(mailboxId), nil, nil, world.client.outboxSettings(), world.client.clock)
	answer := func(message *MailMessage, outcome SmtpOutcomeKind) {
		t.Helper()
		err := mailbox.WriteOutcomes(ctx, mailForwardEffectKey(mailForwardEffectKeyLabel, message.Id), []*SmtpDomainOutcome{{
			Domain: "personal.example", Outcome: outcome, ReplyCode: 550, UpdateTime: world.client.clock.Now(),
		}})
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, outcome := range []SmtpOutcomeKind{SmtpOutcomeRefused, SmtpOutcomeSent, SmtpOutcomeRefused, SmtpOutcomeRefused} {
		decision, message := testMailForwardOne(t, world)
		if decision != mailForwardForwarded {
			t.Fatalf("before three in a row it is %q", decision)
		}
		answer(message, outcome)
	}
	_, last := testMailForwardOne(t, world)
	answer(last, SmtpOutcomeRefused)
	if status, err := world.client.ForwardStatus(ctx); err != nil || status.Pause != MailForwardPausedRefused {
		t.Fatalf("after three it stands as %+v: %v", status, err)
	}
	if decision, _ := testMailForwardOne(t, world); decision != mailForwardLeft {
		t.Fatalf("after three it is %q", decision)
	}
	if pause := testMailForwardStanding(t, world).GetPause(); pause != protocol.MailForwardPause_MAIL_FORWARD_PAUSE_REFUSED {
		t.Fatalf("the entry says %v", pause)
	}
	testMailForwardConfirm(t, world, &MailSetForwardArgs{Address: testMailForwardAddress, Addresses: []string{testMailSendFrom}})
	if decision, _ := testMailForwardOne(t, world); decision != mailForwardForwarded {
		t.Fatalf("after a new code it is %q", decision)
	}
}

// The address ends it by its own word, which another sender's, or one that only claims to be it, does not.
func TestMailForwardStopsAtTheAddresssWord(t *testing.T) {
	world, _ := newTestMailForwardAddressWorld(t)
	ctx := t.Context()
	stop := func(from string, subject string, dmarc protocol.DmarcVerdict) mailForwardDecision {
		t.Helper()
		message := testMailForwardIngested(t, world, testMailSendFrom, from, 10, dmarc, "")
		message.Entry.Subject = subject
		decision, err := world.client.considerForward(ctx, message)
		if err != nil {
			t.Fatal(err)
		}
		return decision
	}
	for _, other := range []struct {
		from    string
		subject string
		dmarc   protocol.DmarcVerdict
	}{
		{from: "store@shop.example", subject: "stop", dmarc: protocol.DmarcVerdict_DMARC_PASS},
		{from: testMailForwardAddress, subject: "stop", dmarc: protocol.DmarcVerdict_DMARC_FAIL},
		{from: testMailForwardAddress, subject: "stop it", dmarc: protocol.DmarcVerdict_DMARC_PASS},
	} {
		if decision := stop(other.from, other.subject, other.dmarc); decision == mailForwardStopped {
			t.Errorf("%+v stopped it", other)
		}
	}
	if decision := stop(testMailForwardAddress, "Re: STOP ", protocol.DmarcVerdict_DMARC_PASS); decision != mailForwardStopped {
		t.Fatalf("its word is %q", decision)
	}
	if decision, _ := testMailForwardOne(t, world); decision != mailForwardLeft {
		t.Fatalf("after it a message is %q", decision)
	}
	if status, err := world.client.ForwardStatus(ctx); err != nil || status.Pause != MailForwardPausedStopped || status.PauseMillis == 0 {
		t.Fatalf("it stands as %+v: %v", status, err)
	}
}

// The person changes whose mail goes on with no code, never to an address that is not theirs, and ends it: then nothing
// stands, and the code that waited is gone. An address at the network's own domain takes no forwards.
func TestMailForwardIsChangedAndEnded(t *testing.T) {
	world, _ := newTestMailForwardAddressWorld(t)
	ctx := t.Context()
	if err := world.client.ChangeForward(ctx, nil, []string{"zoe@acme.root.example"}); !errors.Is(err, ErrMailForwardBurnerRefused) {
		t.Fatalf("another's address: %v", err)
	}
	if err := world.client.ChangeForward(ctx, nil, nil); !errors.Is(err, ErrMailForwardBurnerRefused) {
		t.Fatalf("no source: %v", err)
	}
	if err := world.client.ChangeForward(ctx, nil, []string{"BO@acme.root.example"}); err != nil {
		t.Fatal(err)
	}
	if forward := testMailForwardStanding(t, world); forward.GetAddress() != testMailForwardAddress || !slices.Equal(forward.GetAddresses(), []string{"bo@acme.root.example"}) {
		t.Fatalf("changed it is %+v", forward)
	}
	if decision, _ := testMailForwardOne(t, world); decision != mailForwardNone {
		t.Fatalf("an address taken out is %q", decision)
	}
	testMailForwardBindApi(t, world, &testMailForwardApi{connectionsPerDay: 200, domains: []string{"own.example"}})
	if _, err := world.client.SetForward(ctx, &MailSetForwardArgs{Address: "me@own.example", Addresses: []string{testMailSendFrom}}); !errors.Is(err, ErrMailForwardAddressRefused) {
		t.Fatalf("an address at the network's own domain: %v", err)
	}
	result, err := world.client.ForwardRequest(ctx, &MailForwardRequest{Action: MailForwardActionSet, Address: "other@personal.example", Sources: []string{testMailSendFrom}})
	if err != nil || result.Forward.Code == nil || result.Forward.Code.Address != "other@personal.example" || result.Forward.Address != testMailForwardAddress {
		t.Fatalf("with a code waiting it is %+v: %v", result, err)
	}
	if result, err = world.client.ForwardRequest(ctx, &MailForwardRequest{Action: MailForwardActionEnd}); err != nil || result.Forward.Address != "" || result.Forward.Code != nil {
		t.Fatalf("ended it is %+v: %v", result, err)
	}
	for _, source := range result.Forward.Sources {
		if source.On {
			t.Errorf("ended, %+v is on", source)
		}
	}
	if _, err := world.client.ForwardRequest(ctx, &MailForwardRequest{Action: MailForwardActionChange, Sources: []string{testMailSendFrom}}); !errors.Is(err, ErrMailForwardNone) {
		t.Fatalf("a change of nothing: %v", err)
	}
	if _, err := world.client.ForwardRequest(ctx, &MailForwardRequest{Action: MailForwardActionRead, Address: "x@personal.example"}); !errors.Is(err, ErrMailClientInvalid) {
		t.Fatalf("a mixed request: %v", err)
	}
}

// A category whose address was changed goes on under its new one.
func TestMailForwardFollowsACategorysNewAddress(t *testing.T) {
	world, label := newTestMailForwardWorld(t)
	rotated, err := world.client.RotateBurner(t.Context(), &MailBurnerRotateArgs{Address: "shop@" + label + ".acme.root.example"})
	if err != nil {
		t.Fatal(err)
	}
	message := testMailForwardIngested(t, world, rotated.Address, "store@shop.example", 10, protocol.DmarcVerdict_DMARC_PASS, "")
	if decision, err := world.client.considerForward(t.Context(), message); err != nil || decision != mailForwardForwarded {
		t.Fatalf("mail to the new address is %q: %v", decision, err)
	}
	status, err := world.client.ForwardStatus(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	at := slices.IndexFunc(status.Sources, func(source *MailForwardSource) bool { return source.Label == rotated.Label })
	if at < 0 || !status.Sources[at].On || slices.ContainsFunc(status.Sources, func(source *MailForwardSource) bool { return source.Label == label }) {
		t.Fatalf("its sources are %+v", status.Sources)
	}
}
