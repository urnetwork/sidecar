//go:build !sidecar_http && !ios_extension && !js

// A message goes to a mail server whole at most once without its answer (smtp_sender.go's once row; owner decision
// 1214, whose proofs take seconds on a phone that can end the app at any moment): an attempt that ends earlier starts
// again from nothing, one whose answer never came ends as unconfirmed and is never sent again, and of two devices that
// send one message at once one alone gives it to the server.

package sidecar_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A dialer whose streams break at the first read after broken says so, as a radio that goes does.
type testBreakingDialer struct {
	sidecar.SmtpEdgeDialer
	broken func() bool
}

func (self *testBreakingDialer) DialSmtpEdge(ctx context.Context) (sidecar.SmtpEdgeStream, error) {
	stream, err := self.SmtpEdgeDialer.DialSmtpEdge(ctx)
	if err != nil {
		return nil, err
	}
	return &testBreakingStream{SmtpEdgeStream: stream, broken: self.broken}, nil
}

type testBreakingStream struct {
	sidecar.SmtpEdgeStream
	broken func() bool
}

func (self *testBreakingStream) Read(buffer []byte) (int, error) {
	n, err := self.SmtpEdgeStream.Read(buffer)
	if err == nil && self.broken() {
		self.SmtpEdgeStream.Abort()
		return 0, io.ErrUnexpectedEOF
	}
	return n, err
}

// A mailbox whose write of an open offer runs before first, and fails with its error.
type testOfferMailbox struct {
	sidecar.SmtpMailbox
	writeCount atomic.Int64
	before     func(write int64) error
}

func (self *testOfferMailbox) WriteOutcomes(ctx context.Context, effectKey []byte, outcomes []*sidecar.SmtpDomainOutcome) error {
	if err := self.before(self.writeCount.Add(1)); err != nil {
		return err
	}
	return self.SmtpMailbox.WriteOutcomes(ctx, effectKey, outcomes)
}

// The server took the message and its answer was lost: the send ends as unconfirmed, the person is told, and neither
// this sender nor one started later sends it again.
func TestSmtpSendWithItsAnswerLostIsUnconfirmed(t *testing.T) {
	var world *testSenderWorld
	world = newTestSenderWorld(t, &testSenderOptions{configureSender: func(args *sidecar.SmtpSenderArgs) {
		args.Dialer = &testBreakingDialer{SmtpEdgeDialer: args.Dialer, broken: func() bool { return len(world.mx.Transactions()) != 0 }}
	}})
	message := world.message([]string{"bob@" + testTlsDomain}, nil, "body\r\n")
	result := world.send(message)
	if outcome := testDomainOutcome(t, result, testTlsDomain); outcome.Outcome != sidecar.SmtpOutcomeUnconfirmed {
		t.Fatalf("%+v", outcome)
	}
	dsns := world.mailbox.Dsns()
	if len(dsns) != 1 || !bytes.Contains(dsns[0].Dsn, []byte("We can't tell whether "+testTlsDomain+" took this mail.")) ||
		!bytes.Contains(dsns[0].Dsn, []byte("Action: delayed\r\nStatus: 4.4.2")) || bytes.Contains(dsns[0].Dsn, []byte("Undelivered")) {
		t.Errorf("dsns %s", testDsnText(dsns))
	}
	world.tls.clock.Advance(24 * time.Hour)
	result = world.send(message)
	if outcome := testDomainOutcome(t, result, testTlsDomain); outcome.Outcome != sidecar.SmtpOutcomeUnconfirmed || len(result.ResentDomains) != 0 {
		t.Errorf("the replay: %+v, resent %v", outcome, result.ResentDomains)
	}
	if len(world.mx.Transactions()) != 1 || world.stub.DialCount() != 1 || len(world.mailbox.Dsns()) != 1 {
		t.Errorf("%d transactions, %d dials, %d dsns", len(world.mx.Transactions()), world.stub.DialCount(), len(world.mailbox.Dsns()))
	}
}

// A connection that ends while the message is still being proven or sent starts again on a new one, and the message
// arrives once.
func TestSmtpSendBrokenBeforeTheLastRecordStartsAgain(t *testing.T) {
	var world *testSenderWorld
	var broken atomic.Bool
	world = newTestSenderWorld(t, &testSenderOptions{configureSender: func(args *sidecar.SmtpSenderArgs) {
		args.Dialer = &testBreakingDialer{SmtpEdgeDialer: args.Dialer, broken: func() bool {
			// the first answer the server gives past MAIL
			for _, event := range world.mx.Events() {
				if event.Secure && bytes.HasPrefix([]byte(event.Command), []byte("MAIL")) {
					return broken.CompareAndSwap(false, true)
				}
			}
			return false
		}}
	}})
	message := world.message([]string{"bob@" + testTlsDomain}, nil, "body\r\n")
	first := testDomainOutcome(t, world.send(message), testTlsDomain)
	if first.Outcome != sidecar.SmtpOutcomeDeferred || len(world.mx.Transactions()) != 0 || !broken.Load() {
		t.Fatalf("%+v after a break, %d transactions", first, len(world.mx.Transactions()))
	}
	world.tls.clock.Advance(first.RetryAfter)
	if outcome := testDomainOutcome(t, world.send(message), testTlsDomain); outcome.Outcome != sidecar.SmtpOutcomeSent || len(world.mx.Transactions()) != 1 {
		t.Fatalf("%+v, %d transactions", outcome, len(world.mx.Transactions()))
	}
}

// A dialer that finds no edge while away says so, as a device with no network does.
type testAwayDialer struct {
	sidecar.SmtpEdgeDialer
	away *atomic.Bool
}

func (self *testAwayDialer) DialSmtpEdge(ctx context.Context) (sidecar.SmtpEdgeStream, error) {
	if self.away.Load() {
		return nil, errors.New("no network")
	}
	return self.SmtpEdgeDialer.DialSmtpEdge(ctx)
}

// A lost connection says nothing of the receiving server, so the mail goes on soon after it and doesn't wait for the
// schedule's half hour: within minutes while no edge is reached, and once after an edge answered, since that attempt may
// have cost a unit.
func TestSmtpSendGoesOnSoonAfterALostConnection(t *testing.T) {
	var world *testSenderWorld
	var away, breaks atomic.Bool
	// the commands the server had inside TLS when the present attempt began
	var before atomic.Int64
	secureCount := func() int64 {
		count := int64(0)
		for _, event := range world.mx.Events() {
			if event.Secure {
				count += 1
			}
		}
		return count
	}
	world = newTestSenderWorld(t, &testSenderOptions{configureSender: func(args *sidecar.SmtpSenderArgs) {
		args.Dialer = &testBreakingDialer{
			SmtpEdgeDialer: &testAwayDialer{SmtpEdgeDialer: args.Dialer, away: &away},
			broken:         func() bool { return breaks.Load() && before.Load() < secureCount() },
		}
	}})
	message := world.message([]string{"bob@" + testTlsDomain}, nil, "body\r\n")
	created := world.tls.clock.Now()
	held := func(name string, want time.Duration) {
		t.Helper()
		before.Store(secureCount())
		outcome := testDomainOutcome(t, world.send(message), testTlsDomain)
		if outcome.Outcome != sidecar.SmtpOutcomeDeferred || outcome.RetryAfter != want {
			t.Fatalf("%s: %+v, want a wait of %s", name, outcome, want)
		}
		world.tls.clock.Advance(outcome.RetryAfter)
	}
	away.Store(true)
	for _, want := range []time.Duration{15 * time.Second, time.Minute, 4 * time.Minute, 5 * time.Minute, 5 * time.Minute, 5 * time.Minute, 5 * time.Minute} {
		held("no network", want)
	}
	// never later than the schedule's own slot
	held("no network before the half hour", created.Add(30*time.Minute).Sub(world.tls.clock.Now()))

	away.Store(false)
	breaks.Store(true)
	held("broken after the edge answered", 15*time.Second)
	held("broken once more", created.Add(90*time.Minute).Sub(world.tls.clock.Now()))
	breaks.Store(false)
	// each of the two may have cost a unit, and a message's retries spend no third the same day
	now := world.tls.clock.Now()
	held("the day's units spent", time.Date(now.Year(), now.Month(), now.Day()+1, 0, 0, 0, 0, time.UTC).Sub(now))
	if outcome := testDomainOutcome(t, world.send(message), testTlsDomain); outcome.Outcome != sidecar.SmtpOutcomeSent || len(world.mx.Transactions()) != 1 {
		t.Fatalf("%+v, %d transactions", outcome, len(world.mx.Transactions()))
	}
}

// An app that ends leaves or/ queued. The same device starts it again at once, another waits the takeover time; and
// once the server was given the whole message, no device sends it again.
func TestSmtpSendLeftByAnEndedApp(t *testing.T) {
	phone, computer := sidecar.NewId(), sidecar.NewId()
	// a send on phone that ends, as an app the system ends does, at the write numbered endAt and with nothing after it
	leave := func(t *testing.T, endAt int64) (*testSenderWorld, *sidecar.SmtpOutboundMessage, func(sidecarId sidecar.Id) *sidecar.SmtpSendResult) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var restartArgs sidecar.SmtpSenderArgs
		var world *testSenderWorld
		ended := errors.New("the app has ended")
		world = newTestSenderWorld(t, &testSenderOptions{configureSender: func(args *sidecar.SmtpSenderArgs) {
			restartArgs = *args
			args.SidecarId = phone
			args.Mailbox = &testOfferMailbox{SmtpMailbox: args.Mailbox, before: func(write int64) error {
				if write < endAt {
					return nil
				}
				cancel()
				return ended
			}}
		}})
		message := world.message([]string{"bob@" + testTlsDomain}, nil, "body\r\n")
		if _, err := world.sender.Send(ctx, message); !errors.Is(err, ended) {
			t.Fatalf("the ended send: %v", err)
		}
		return world, message, func(sidecarId sidecar.Id) *sidecar.SmtpSendResult {
			args := restartArgs
			args.SidecarId = sidecarId
			sender, err := sidecar.NewSmtpSender(&args)
			if err != nil {
				t.Fatal(err)
			}
			defer sender.Close()
			result, err := sender.Send(t.Context(), message)
			if err != nil {
				t.Fatal(err)
			}
			return result
		}
	}

	// ended at the write before the last record: the server never had the message
	world, _, again := leave(t, 2)
	if len(world.mx.Transactions()) != 0 {
		t.Fatal("the server had a message whose offer was not written")
	}
	if outcome := testDomainOutcome(t, again(computer), testTlsDomain); outcome.Outcome != sidecar.SmtpOutcomeQueued || len(world.mx.Transactions()) != 0 {
		t.Fatalf("another device took a fresh attempt over: %+v", outcome)
	}
	result := again(phone)
	if outcome := testDomainOutcome(t, result, testTlsDomain); outcome.Outcome != sidecar.SmtpOutcomeSent || len(result.ResentDomains) != 1 || len(world.mx.Transactions()) != 1 {
		t.Fatalf("the device's own attempt: %+v, %d transactions", outcome, len(world.mx.Transactions()))
	}

	// ended at the write of the server's answer: it had the message, and or/ says it was offered
	for _, sidecarId := range []sidecar.Id{phone, computer} {
		world, _, again = leave(t, 3)
		if len(world.mx.Transactions()) != 1 {
			t.Fatalf("%d transactions before the end", len(world.mx.Transactions()))
		}
		if sidecarId == computer {
			world.tls.clock.Advance(world.settings.OutboxTakeoverTimeout)
		}
		result = again(sidecarId)
		if outcome := testDomainOutcome(t, result, testTlsDomain); outcome.Outcome != sidecar.SmtpOutcomeUnconfirmed || len(world.mx.Transactions()) != 1 || world.stub.DialCount() != 1 {
			t.Fatalf("after an offer: %+v, %d transactions, %d dials", outcome, len(world.mx.Transactions()), world.stub.DialCount())
		}
	}
}

// Two devices send one message at once, the second having taken it over from a first that was only slow: the first to
// offer it to the server sends it, and the other's last record never goes.
func TestSmtpSendFromTwoDevicesArrivesOnce(t *testing.T) {
	var world *testSenderWorld
	var otherArgs sidecar.SmtpSenderArgs
	var other *sidecar.SmtpSender
	message := &sidecar.SmtpOutboundMessage{}
	var otherResult *sidecar.SmtpSendResult
	world = newTestSenderWorld(t, &testSenderOptions{configureSender: func(args *sidecar.SmtpSenderArgs) {
		otherArgs = *args
		otherArgs.SidecarId = sidecar.NewId()
		args.SidecarId = sidecar.NewId()
		args.Mailbox = &testOfferMailbox{SmtpMailbox: args.Mailbox, before: func(write int64) error {
			if write != 2 {
				return nil
			}
			// the first device is about to offer the message; the second takes it over and sends it whole
			world.tls.clock.Advance(world.settings.OutboxTakeoverTimeout)
			var err error
			otherResult, err = other.Send(t.Context(), message)
			return err
		}}
	}})
	var err error
	if other, err = sidecar.NewSmtpSender(&otherArgs); err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	message = world.message([]string{"bob@" + testTlsDomain}, nil, "body\r\n")
	world.send(message)
	if outcome := testDomainOutcome(t, otherResult, testTlsDomain); outcome.Outcome != sidecar.SmtpOutcomeSent {
		t.Fatalf("the second device: %+v", outcome)
	}
	stored, err := world.mailbox.ReadOutcomes(t.Context(), message.EffectKey)
	if err != nil || len(stored) != 1 || stored[0].Outcome != sidecar.SmtpOutcomeSent {
		t.Fatalf("or/ holds %+v, %v", stored, err)
	}
	if len(world.mx.Transactions()) != 1 || world.stub.DialCount() != 2 {
		t.Fatalf("%d transactions over %d dials", len(world.mx.Transactions()), world.stub.DialCount())
	}
}

// An offer another device left open refuses a later one's, and its answer or a new offer after it stands.
func TestSmtpOfferIsOneAtATime(t *testing.T) {
	record := func(sendId byte, answered bool, kind protocol.MailOutcomeKind) *protocol.MailOutcomeRecord {
		return &protocol.MailOutcomeRecord{
			Outcomes: []*protocol.MailOutcome{{Domain: testTlsDomain, Outcome: kind}},
			RecipientProgress: []*protocol.MailRecipientProgress{{
				Domain: testTlsDomain, EnvelopeSha256: make([]byte, 32), OfferSendId: bytes.Repeat([]byte{sendId}, 12), OfferAnswered: answered,
			}},
		}
	}
	const queued = protocol.MailOutcomeKind_MAIL_OUTCOME_QUEUED
	for name, c := range map[string]struct {
		standing *protocol.MailOutcomeRecord
		next     *protocol.MailOutcomeRecord
		refused  bool
		sendId   byte
		answered bool
	}{
		"the first":                      {next: record(1, false, queued), sendId: 1},
		"over an open one":               {standing: record(1, false, queued), next: record(2, false, queued), refused: true},
		"over an answered one":           {standing: record(1, true, queued), next: record(2, false, queued), sendId: 2},
		"its own again":                  {standing: record(1, false, queued), next: record(1, false, queued), sendId: 1},
		"its own answer":                 {standing: record(1, false, queued), next: record(1, true, queued), sendId: 1, answered: true},
		"an old answer over an open one": {standing: record(2, false, queued), next: record(1, true, queued), sendId: 2},
		"over a sent one":                {standing: record(1, true, protocol.MailOutcomeKind_MAIL_OUTCOME_SENT), next: record(2, false, queued), refused: true},
		"over an unconfirmed one":        {standing: record(1, false, protocol.MailOutcomeKind_MAIL_OUTCOME_UNCONFIRMED), next: record(2, false, queued), refused: true},
	} {
		outcomes, err := sidecar.SmtpMailboxOutcomes(c.next)
		if err != nil {
			t.Fatal(err)
		}
		merged, err := sidecar.SmtpMailboxOutcomeRecord(outcomes, c.standing)
		if c.refused {
			if !errors.Is(err, sidecar.ErrSmtpMailboxNotTaken) {
				t.Errorf("%s: %+v, %v", name, merged, err)
			}
			continue
		}
		if err != nil || len(merged.RecipientProgress) != 1 {
			t.Errorf("%s: %+v, %v", name, merged, err)
			continue
		}
		if progress := merged.RecipientProgress[0]; !bytes.Equal(progress.OfferSendId, bytes.Repeat([]byte{c.sendId}, 12)) || progress.OfferAnswered != c.answered {
			t.Errorf("%s: %+v", name, progress)
		}
	}
}

// An edge that takes no part for now holds the mail for the time it names, and spends no retry of the day's.
func TestSmtpSendHeldByTheEdgeWaits(t *testing.T) {
	for _, code := range []protocol.SmtpProofCode{protocol.SmtpProofCode_SMTP_PROOF_QUOTA, protocol.SmtpProofCode_SMTP_PROOF_TRY_LATER} {
		edgeSettings := sidecartest.DefaultStubSmtpEdgeSettings()
		var held atomic.Bool
		edgeSettings.AnswerPart = func(part *sidecar.SmtpProofPart) *protocol.SmtpProofResult {
			if part.Index != 2 || !held.CompareAndSwap(false, true) {
				return nil
			}
			return &protocol.SmtpProofResult{Code: uint32(code), RetryAfterMs: 90_000}
		}
		world := newTestSenderWorld(t, &testSenderOptions{edge: edgeSettings})
		message := world.message([]string{"bob@" + testTlsDomain}, nil, "body\r\n")
		if outcome := testDomainOutcome(t, world.send(message), testTlsDomain); outcome.Outcome != sidecar.SmtpOutcomeDeferred || outcome.RetryAfter != 90*time.Second {
			t.Fatalf("%s: %+v", code, outcome)
		}
		if outcome := testDomainOutcome(t, world.send(message), testTlsDomain); outcome.Outcome != sidecar.SmtpOutcomeDeferred || world.stub.DialCount() != 1 {
			t.Fatalf("%s: sent before its time: %+v", code, outcome)
		}
		world.tls.clock.Advance(90 * time.Second)
		if outcome := testDomainOutcome(t, world.send(message), testTlsDomain); outcome.Outcome != sidecar.SmtpOutcomeSent || len(world.mx.Transactions()) != 1 || len(world.mailbox.Dsns()) != 0 {
			t.Fatalf("%s: %+v after the wait", code, outcome)
		}
	}
}
