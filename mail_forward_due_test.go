//go:build !sidecar_http && !js && !ios_extension

// The forwards still due (mail_forward_due.go) on MAIL-M9-04's forwarding world: one whose standing did not read, one
// whose reader ended right after the push that filed it, and what is let go.

package sidecar

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The forwarding world on a clock the test moves, with what the component gives its ingestor.
func newTestMailForwardDueWorld(t *testing.T) (*mailClientTestWorld, string, *testMailCredentialClock, *MailIngestArgs) {
	t.Helper()
	world, label := newTestMailForwardWorld(t)
	clock := newTestMailCredentialClock(world.client.clock.Now())
	world.client.clock = clock
	binding, _, err := world.client.bound()
	if err != nil {
		t.Fatal(err)
	}
	mailboxId, err := world.client.mailboxId()
	if err != nil {
		t.Fatal(err)
	}
	return world, label, clock, world.client.ingestArgs(&mailComponentRun{ctx: t.Context()}, binding, mailboxId)
}

// The messages the client keeps due.
func testMailForwardDueCount(t *testing.T, client *MailClient) int {
	t.Helper()
	files, err := client.store.List(mailForwardDuePrefix)
	if err != nil {
		t.Fatal(err)
	}
	return len(files)
}

// A standing that did not read as the message came in leaves its forward due: the component's passes try again, each
// wait twice the last, and the first that reads it queues the one forward. A message settled at once is never due after.
func TestMailForwardIsTriedAgainAfterAStandingThatDidNotRead(t *testing.T) {
	world, label, clock, args := newTestMailForwardDueWorld(t)
	burner := "shop@" + label + ".acme.root.example"
	signer := newTestMailOutboxSigner(world.device)
	reads := 0
	testMailSendBindOutbox(world, signer, func(ctx context.Context) (*AbuseStatus, error) {
		reads += 1
		return nil, errors.New("the api is away")
	})
	message := testMailForwardIngested(t, world, burner, "Store <store@shop.example>", 10, protocol.DmarcVerdict_DMARC_PASS, "")
	key := string(mailForwardEffectKey(mailForwardEffectKeyLabel, message.Id))
	args.filing(message)
	args.Message(message)
	if reads != 1 || testMailSendOutbox(t, world)[key] != nil || testMailForwardDueCount(t, world.client) != 1 {
		t.Fatalf("%d reads, %d due", reads, testMailForwardDueCount(t, world.client))
	}
	interval := world.client.forwardSettings().DueRetryInterval
	for _, wait := range []time.Duration{interval, 2 * interval} {
		if settled, err := world.client.passForwardDue(t.Context()); settled != 0 || err != nil {
			t.Fatalf("a pass before the next try: %d, %v", settled, err)
		}
		before := reads
		clock.Advance(wait)
		if settled, err := world.client.passForwardDue(t.Context()); settled != 0 || !errors.Is(err, ErrMailOutboxStanding) || reads != before+1 {
			t.Fatalf("a try the api still fails after %s: %d, %v, %d reads", wait, settled, err, reads-before)
		}
	}
	testMailSendBindOutbox(world, signer, testMailOutboxStanding(AbuseStandingStandard, true))
	clock.Advance(4 * interval)
	if settled, err := world.client.passForwardDue(t.Context()); settled != 1 || err != nil {
		t.Fatalf("the try that reads it: %d, %v", settled, err)
	}
	entries := len(testMailSendOutbox(t, world))
	if testMailSendOutbox(t, world)[key] == nil || testMailForwardDueCount(t, world.client) != 0 {
		t.Fatalf("%d entries, %d due", entries, testMailForwardDueCount(t, world.client))
	}

	next := testMailForwardIngested(t, world, burner, "store@shop.example", 10, protocol.DmarcVerdict_DMARC_PASS, "")
	args.filing(next)
	args.Message(next)
	spam := testMailForwardIngested(t, world, burner, "store@shop.example", world.client.settings.Store.SpamScoreThreshold, protocol.DmarcVerdict_DMARC_PASS, "")
	args.filing(spam)
	args.Message(spam)
	if count := len(testMailSendOutbox(t, world)); count != entries+1 || testMailForwardDueCount(t, world.client) != 0 {
		t.Fatalf("%d entries of %d, %d due", count, entries+1, testMailForwardDueCount(t, world.client))
	}
}

// A reader that ends right after the push that files a message, its deposit consumed or standing, has kept its forward
// due before the push, so the next pass forwards it, once.
func TestMailForwardSurvivesAReaderEndingAfterItsPush(t *testing.T) {
	world, label, clock, args := newTestMailForwardDueWorld(t)
	mailboxId, err := world.client.mailboxId()
	if err != nil {
		t.Fatal(err)
	}
	_, parts, err := world.client.bound()
	if err != nil {
		t.Fatal(err)
	}
	message := testMailIngestMessage("Your receipt", "Thanks for your order.")
	trailer := testMailIngestTrailer(world.ingest.receiverId, message)
	trailer.Recipients = []string{"shop@" + label + ".acme.root.example"}
	world.ingest.repo.deposit(world.ingest.receiverId, world.ingest.receiverId, testMailIngestPlaintext(t, message, trailer))
	filed, entries := len(world.ingest.messagePaths()), len(testMailSendOutbox(t, world))
	var id Id
	filing := args.filing
	args.filing = func(message *MailMessage) {
		if len(world.ingest.messagePaths()) != filed {
			t.Error("the message was filed before it was kept due")
		}
		id = message.Id
		filing(message)
	}
	// the process ends before what follows the push
	args.Message = nil
	ingestor, err := parts.ingestor(mailboxId, args)
	if err != nil {
		t.Fatal(err)
	}
	if pass, err := ingestor.Ingest(t.Context()); err != nil || pass.Ingested != 1 {
		t.Fatalf("the pass %+v, %v", pass, err)
	}
	if count := len(testMailSendOutbox(t, world)); count != entries || testMailForwardDueCount(t, world.client) != 1 {
		t.Fatalf("%d entries of %d, %d due", count, entries, testMailForwardDueCount(t, world.client))
	}
	clock.Advance(world.client.forwardSettings().DueRetryInterval)
	for range 2 {
		if _, err := world.client.passForwardDue(t.Context()); err != nil {
			t.Fatal(err)
		}
		files := testMailSendOutbox(t, world)
		if len(files) != entries+1 || files[string(mailForwardEffectKey(mailForwardEffectKeyLabel, id))] == nil || testMailForwardDueCount(t, world.client) != 0 {
			t.Fatalf("%d entries of %d, %d due", len(files), entries+1, testMailForwardDueCount(t, world.client))
		}
	}
}

// A reader whose push lost to another's judges the message it kept due by the row that stands: one the other filed over
// the spam threshold, with a DMARC fail or blocked goes nowhere, however this reader sealed it, and one this reader
// alone took for spam is forwarded.
func TestMailForwardDueIsJudgedAsItWasFiled(t *testing.T) {
	world, label, clock, args := newTestMailForwardDueWorld(t)
	burner := "shop@" + label + ".acme.root.example"
	threshold := world.client.settings.Store.SpamScoreThreshold
	filer := NewMailFlagWriter(world.ingest.store, NewMailHlc(clock), NewId(), world.client.settings.Store)
	for _, test := range []struct {
		name      string
		spamScore uint32
		dmarc     protocol.DmarcVerdict
		blocked   bool
		// this reader's own score of it
		sealed    uint32
		forwarded bool
	}{
		{name: "filed as spam", spamScore: threshold, dmarc: protocol.DmarcVerdict_DMARC_PASS, sealed: 10},
		{name: "filed with a dmarc fail", spamScore: 10, dmarc: protocol.DmarcVerdict_DMARC_FAIL, sealed: 10},
		{name: "filed blocked", spamScore: 10, dmarc: protocol.DmarcVerdict_DMARC_PASS, blocked: true, sealed: 10},
		{name: "spam to this reader alone", spamScore: 10, dmarc: protocol.DmarcVerdict_DMARC_PASS, sealed: threshold, forwarded: true},
	} {
		filed := testMailForwardIngested(t, world, burner, "store@shop.example", test.spamScore, test.dmarc, "")
		if test.blocked {
			if _, err := filer.Apply(t.Context(), []*MailFlagChange{
				{MessageId: filed.Id, Month: filed.Month, Kind: protocol.MailFlagKind_MAIL_FLAG_TRASH, Set: true},
				{MessageId: filed.Id, Month: filed.Month, Kind: protocol.MailFlagKind_MAIL_FLAG_LABEL, Label: MailLabelBlocked, Set: true},
			}); err != nil {
				t.Fatal(err)
			}
		}
		own := *filed
		own.Entry = &protocol.IndexEntry{
			Id: filed.Id.Bytes(), Time: filed.Entry.GetTime(), Address: burner, From: "store@shop.example", SpamScore: test.sealed,
			AuthResults: &protocol.MailAuthResults{Dmarc: protocol.DmarcVerdict_DMARC_PASS},
		}
		args.filing(&own)
		clock.Advance(world.client.forwardSettings().DueRetryInterval)
		settled, err := world.client.passForwardDue(t.Context())
		forwarded := testMailSendOutbox(t, world)[string(mailForwardEffectKey(mailForwardEffectKeyLabel, filed.Id))] != nil
		if err != nil || settled != 1 || forwarded != test.forwarded || testMailForwardDueCount(t, world.client) != 0 {
			t.Errorf("%s: forwarded %t, %d settled, %d due: %v", test.name, forwarded, settled, testMailForwardDueCount(t, world.client), err)
		}
	}
}

// A device whose clock ran a year ahead as a message was kept due, and was set right since, tries it at its next pass and
// lets it go DueLifetime after that: neither its wait nor its end lies in the year ahead.
func TestMailForwardDueOutlivesAClockSetBack(t *testing.T) {
	world, label, clock, args := newTestMailForwardDueWorld(t)
	burner := "shop@" + label + ".acme.root.example"
	settings := world.client.forwardSettings()
	signer := newTestMailOutboxSigner(world.device)
	const ahead = 365 * 24 * time.Hour
	entries := len(testMailSendOutbox(t, world))
	clock.Advance(ahead)
	args.filing(testMailForwardIngested(t, world, burner, "store@shop.example", 10, protocol.DmarcVerdict_DMARC_PASS, ""))
	args.filing(testMailForwardIngested(t, world, burner, "store@shop.example", 10, protocol.DmarcVerdict_DMARC_PASS, ""))
	clock.Advance(-ahead)
	if settled, err := world.client.passForwardDue(t.Context()); err != nil || settled != 2 || len(testMailSendOutbox(t, world)) != entries+2 {
		t.Fatalf("a pass on the clock set right: %d settled, %v", settled, err)
	}

	testMailSendBindOutbox(world, signer, testMailOutboxStanding(AbuseStandingProbation, true))
	clock.Advance(ahead)
	args.filing(testMailForwardIngested(t, world, burner, "store@shop.example", 10, protocol.DmarcVerdict_DMARC_PASS, ""))
	clock.Advance(-ahead)
	if _, err := world.client.passForwardDue(t.Context()); !errors.Is(err, ErrMailOutboxStanding) || testMailForwardDueCount(t, world.client) != 1 {
		t.Fatalf("a try the standing refuses: %v, %d due", err, testMailForwardDueCount(t, world.client))
	}
	clock.Advance(settings.DueLifetime)
	if _, err := world.client.passForwardDue(t.Context()); err != nil || testMailForwardDueCount(t, world.client) != 0 {
		t.Fatalf("past its time: %v, %d due", err, testMailForwardDueCount(t, world.client))
	}
}

// A message kept due under a right clock, whose try failed while the clock ran a day ahead, is tried at the first pass after
// the clock is set right, not a day later, and the wait after a try that fails then is as long as ever.
func TestMailForwardDueTriedUnderAClockAheadGoesOn(t *testing.T) {
	world, label, clock, args := newTestMailForwardDueWorld(t)
	burner := "shop@" + label + ".acme.root.example"
	settings := world.client.forwardSettings()
	signer := newTestMailOutboxSigner(world.device)
	const ahead = 24 * time.Hour
	if settings.DueLifetime <= ahead || ahead <= settings.DueRetryMaxInterval {
		t.Fatalf("a day is no time between %s and %s", settings.DueRetryMaxInterval, settings.DueLifetime)
	}
	entries := len(testMailSendOutbox(t, world))
	testMailSendBindOutbox(world, signer, testMailOutboxStanding(AbuseStandingProbation, true))
	args.filing(testMailForwardIngested(t, world, burner, "store@shop.example", 10, protocol.DmarcVerdict_DMARC_PASS, ""))
	clock.Advance(ahead)
	for _, now := range []string{"a day ahead", "set right"} {
		if _, err := world.client.passForwardDue(t.Context()); !errors.Is(err, ErrMailOutboxStanding) || testMailForwardDueCount(t, world.client) != 1 {
			t.Fatalf("a try the standing refuses on the clock %s: %v, %d due", now, err, testMailForwardDueCount(t, world.client))
		}
		if now == "a day ahead" {
			clock.Advance(-ahead)
		}
	}
	testMailSendBindOutbox(world, signer, testMailOutboxStanding(AbuseStandingStandard, true))
	if settled, err := world.client.passForwardDue(t.Context()); err != nil || settled != 0 {
		t.Fatalf("a pass before the next try: %d settled, %v", settled, err)
	}
	clock.Advance(settings.DueRetryMaxInterval)
	if settled, err := world.client.passForwardDue(t.Context()); err != nil || settled != 1 || len(testMailSendOutbox(t, world)) != entries+1 {
		t.Fatalf("the try after its wait: %d settled, %v", settled, err)
	}
}

// What is due ends: a message no push filed after DueAbsentTimeout, and one no try could decide after DueLifetime, late
// news being sent to nobody. The member's own mail to a name alias is due until it is judged, which may be forwarded whole
// (owner decision 1593); a group's never is, and a file that does not decode goes.
func TestMailForwardDueEnds(t *testing.T) {
	world, label, clock, args := newTestMailForwardDueWorld(t)
	burner := "shop@" + label + ".acme.root.example"
	settings := world.client.forwardSettings()
	entries := len(testMailSendOutbox(t, world))
	named := testMailForwardIngested(t, world, testMailIngestRecipient, "store@shop.example", 10, protocol.DmarcVerdict_DMARC_PASS, "")
	grouped := *named
	grouped.RepoId = NewId()
	args.filing(&grouped)
	if count := testMailForwardDueCount(t, world.client); count != 0 {
		t.Fatalf("%d due of a group's mail to a name", count)
	}
	args.filing(named)
	if count := testMailForwardDueCount(t, world.client); count != 1 {
		t.Fatalf("%d due of the member's mail to a name", count)
	}
	// the forwarding names a burner alone, so the name's mail goes nowhere
	args.Message(named)
	if count := testMailForwardDueCount(t, world.client); count != 0 || len(testMailSendOutbox(t, world)) != entries {
		t.Fatalf("%d due of mail to a name that isn't forwarded, %d entries of %d", count, len(testMailSendOutbox(t, world)), entries)
	}

	absent := testMailForwardIngested(t, world, burner, "store@shop.example", 10, protocol.DmarcVerdict_DMARC_PASS, "")
	absent.Id = NewId()
	args.filing(absent)
	clock.Advance(settings.DueRetryInterval)
	if _, err := world.client.passForwardDue(t.Context()); !errors.Is(err, ErrEvsPathAbsent) || testMailForwardDueCount(t, world.client) != 1 {
		t.Fatalf("a message whose push may still commit: %v", err)
	}
	clock.Advance(settings.DueAbsentTimeout)
	if _, err := world.client.passForwardDue(t.Context()); err != nil || testMailForwardDueCount(t, world.client) != 0 {
		t.Fatalf("a message no push filed: %v", err)
	}

	testMailSendBindOutbox(world, newTestMailOutboxSigner(world.device), testMailOutboxStanding(AbuseStandingProbation, true))
	old := testMailForwardIngested(t, world, burner, "store@shop.example", 10, protocol.DmarcVerdict_DMARC_PASS, "")
	args.filing(old)
	args.Message(old)
	clock.Advance(settings.DueLifetime - time.Minute)
	if _, err := world.client.passForwardDue(t.Context()); !errors.Is(err, ErrMailOutboxStanding) || testMailForwardDueCount(t, world.client) != 1 {
		t.Fatalf("a message within its time: %v", err)
	}
	testMailSendBindOutbox(world, newTestMailOutboxSigner(world.device), testMailOutboxStanding(AbuseStandingStandard, true))
	clock.Advance(time.Minute)
	if settled, err := world.client.passForwardDue(t.Context()); err != nil || settled != 0 || testMailForwardDueCount(t, world.client) != 0 {
		t.Fatalf("a message past its time: %d, %v", settled, err)
	}
	if count := len(testMailSendOutbox(t, world)); count != entries {
		t.Fatalf("%d entries of %d", count, entries)
	}

	writer, err := world.client.store.Create(mailForwardDuePrefix + "torn")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write([]byte("{")); err != nil {
		t.Fatal(err)
	}
	if err := writer.Commit(); err != nil {
		t.Fatal(err)
	}
	if _, err := world.client.passForwardDue(t.Context()); err != nil || testMailForwardDueCount(t, world.client) != 0 {
		t.Fatalf("a file that does not decode: %v", err)
	}
}
