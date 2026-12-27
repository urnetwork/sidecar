//go:build !sidecar_http && !sidecar_page && !js && !ios_extension

// Owner decision 1461 for a mail (mail_send_stands.go), through §16.6's own gate: the same message sent again asks and goes
// once surely nobody has the first, and is answered with the first otherwise.

package sidecar

import (
	"context"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

func TestTheSameMailGoesAgainOnlyWhereNobodyHasTheFirst(t *testing.T) {
	for _, test := range []struct {
		outcome SmtpOutcomeKind
		pressed bool
		again   bool
	}{
		{outcome: SmtpOutcomeTlsRefused, again: true},
		{outcome: SmtpOutcomeTlsRefused, pressed: true, again: true},
		// taken back: an agent's second send asks too, and goes only after a yes of its own
		{outcome: SmtpOutcomeCancelled, again: true},
		{outcome: SmtpOutcomeCancelled, pressed: true, again: true},
		{outcome: SmtpOutcomeUnconfirmed, pressed: true, again: true},
		{outcome: SmtpOutcomeUnconfirmed},
		{outcome: SmtpOutcomeSent, pressed: true},
		{outcome: SmtpOutcomeDeferred, pressed: true},
	} {
		t.Logf("outcome %d, pressed by the person %t", test.outcome, test.pressed)
		mail := newMailSendResultTestWorld(t)
		gate := &testStandsGate{world: newTestApprovalWorld(t)}
		testMailSubmitRebind(mail.mailClientTestWorld, gate)
		testMailSendBindOutbox(mail.mailClientTestWorld, mail.signer, testMailOutboxStanding(AbuseStandingStandard, true))
		ctx := t.Context()
		if test.pressed {
			ctx = WithPersonStart(ctx, SidecarActionMail)
		}
		draft := &MailSendArgs{From: testMailSendFrom, To: []string{"someone@outside.example"}, Subject: "Plans", Text: "Dinner at eight."}
		var result *MailSendResult
		send := &testStandingAct{name: "the mail", do: func() (err error) {
			result, err = mail.client.SubmitSend(ctx, draft)
			return err
		}}
		// while it waits to go it answers for the second press
		gate.asksAndStands(send)
		first := result.SendId
		record, err := mail.client.SendResult(ctx, first)
		if err != nil {
			t.Fatal(err)
		}
		mail.writeOutcomes(record.EffectKey, &SmtpDomainOutcome{Domain: "outside.example", Outcome: test.outcome})
		if !test.again {
			gate.stands(send)
			if result.SendId != first {
				t.Fatalf("the same mail is answered with another send than the first")
			}
			continue
		}
		gate.asksAndStands(send)
		if result.SendId == first {
			t.Fatalf("the approved mail is the one that nobody got")
		}
	}
}

// A recipient who may have the mail keeps it a deed: one inside the network, whom no outcome names, one of a domain that took
// it in part, and one whose domain is still tried. Of several at one domain, one may have got it before the domain ended, and a
// mail too large for one computer may go from another: only the person's own press asks past either. What isn't known is no
// word that nobody has it.
func TestAMailStandsWhileAnybodyMayHaveIt(t *testing.T) {
	outcome := func(domain string, kind SmtpOutcomeKind, delivered ...uint32) *SmtpDomainOutcome {
		return &SmtpDomainOutcome{Domain: domain, Outcome: kind, progress: &protocol.MailRecipientProgress{Delivered: delivered}}
	}
	one, both, two := []string{"a@one.example"}, []string{"a@one.example", "b@two.example"}, []string{"a@one.example", "b@One.Example"}
	for _, test := range []struct {
		name       string
		recipients []string
		outcomes   []*SmtpDomainOutcome
		// for a call of anybody's, and for the person's own press
		stands  bool
		pressed bool
	}{
		{name: "refused", recipients: one, outcomes: []*SmtpDomainOutcome{outcome("one.example", SmtpOutcomeRefused)}},
		{name: "too large", recipients: one, outcomes: []*SmtpDomainOutcome{outcome("one.example", SmtpOutcomeTooLarge)}, stands: true},
		{name: "failed at both", recipients: both, outcomes: []*SmtpDomainOutcome{outcome("one.example", SmtpOutcomeFailed), outcome("two.example", SmtpOutcomeTlsRefused)}},
		{name: "two at a domain that refused it", recipients: two, outcomes: []*SmtpDomainOutcome{outcome("one.example", SmtpOutcomeRefused)}},
		{name: "two at a domain that couldn't be checked", recipients: two, outcomes: []*SmtpDomainOutcome{outcome("one.example", SmtpOutcomeTlsRefused)}, stands: true},
		{name: "two at a domain that failed", recipients: two, outcomes: []*SmtpDomainOutcome{outcome("one.example", SmtpOutcomeFailed)}, stands: true},
		{name: "unconfirmed", recipients: one, outcomes: []*SmtpDomainOutcome{outcome("one.example", SmtpOutcomeUnconfirmed)}, stands: true},
		{name: "one of both has it", recipients: both, outcomes: []*SmtpDomainOutcome{outcome("one.example", SmtpOutcomeTlsRefused), outcome("two.example", SmtpOutcomeSent)}, stands: true, pressed: true},
		{name: "one of both is tried", recipients: both, outcomes: []*SmtpDomainOutcome{outcome("one.example", SmtpOutcomeTlsRefused), outcome("two.example", SmtpOutcomeQueued)}, stands: true, pressed: true},
		{name: "one inside the network", recipients: both, outcomes: []*SmtpDomainOutcome{outcome("one.example", SmtpOutcomeTlsRefused)}, stands: true, pressed: true},
		{name: "taken in part", recipients: two, outcomes: []*SmtpDomainOutcome{outcome("one.example", SmtpOutcomeTooLarge, 0)}, stands: true, pressed: true},
		{name: "no outcome", recipients: one, stands: true, pressed: true},
	} {
		if stands := mailSendStands(test.recipients, test.outcomes, false); stands != test.stands {
			t.Errorf("%s: stands %t", test.name, stands)
		}
		if stands := mailSendStands(test.recipients, test.outcomes, true); stands != test.pressed {
			t.Errorf("%s, pressed by the person: stands %t", test.name, stands)
		}
	}
	mail := newMailSendResultTestWorld(t)
	for name, effectRef := range map[string][]byte{"no send": nil, "a send that nobody knows": slices.Clone(NewId().Bytes())} {
		if !mail.client.sendStands(context.Background(), one, effectRef) {
			t.Errorf("%s: asked again", name)
		}
	}
}
