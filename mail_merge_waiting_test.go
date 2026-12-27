//go:build !sidecar_http && !js && !ios_extension

// The mail merge's waiting mail (mail_merge.go's waiting row): an entry the member's device signed into the source's
// outbox stands in the destination as a host of the member's takes it, with the outcomes of the domains that have it, and
// one that a host there finished stays finished at a rerun.

package sidecar

import (
	"slices"
	"testing"
	"time"
)

func TestMailMergeCarriesWhatWaitsToBeSent(t *testing.T) {
	ctx := t.Context()
	source, destination := newMailIngestTestWorld(t), newMailIngestTestWorld(t)
	signer := newTestMailOutboxSigner(testMailId(0xb1))
	outbox := newTestMailOutbox(t, source.store, signer, testMailOutboxStanding(AbuseStandingStandard, true))
	effectKey, sendId := testMailOutboxEffectKey(), newMailOutboxSendId()
	if _, err := outbox.Queue(ctx, testMailOutboxQueueArgs(effectKey, testMailOutboxMessage(sendId))); err != nil {
		t.Fatal(err)
	}
	now := time.UnixMilli(testMailIngestPushMillis).UTC()
	outcomes := []*SmtpDomainOutcome{
		{Domain: "outside.example", Outcome: SmtpOutcomeSent, UpdateTime: now},
		{Domain: "elsewhere.example", Outcome: SmtpOutcomeDeferred, RetryAfter: time.Hour, UpdateTime: now},
	}
	if err := newMailSmtpMailbox(source.store, nil, nil, nil, nil).WriteOutcomes(ctx, effectKey, outcomes); err != nil {
		t.Fatal(err)
	}

	merge := &MailMergeArgs{
		Source:      &mailMergeTestSource{mailTestStore: source.store, repo: source.repo},
		Destination: &mailMergeTestDestination{world: destination, merger: NewId(), senders: map[Id]bool{signer.sidecarId: true}},
	}
	result, err := MailMerge(ctx, merge)
	if err != nil || result.Written != 2 {
		t.Fatalf("the merge: %+v, %v", result, err)
	}
	mailbox := newMailSmtpMailbox(destination.store, nil, nil, nil, nil)
	file, err := mailbox.ReadOutbox(ctx, effectKey)
	if err != nil {
		t.Fatalf("the waiting mail in the destination: %v", err)
	}
	verified, err := VerifySmtpOutboxEntry(file, func(sidecarId Id) []byte {
		if sidecarId == signer.sidecarId {
			return signer.publicKey()
		}
		return nil
	})
	file.Close()
	if err != nil || verified.SignerId != signer.sidecarId || verified.Message.SendId != sendId {
		t.Fatalf("the entry as a host verifies it: %+v, %v", verified, err)
	}
	kinds := func() []SmtpOutcomeKind {
		t.Helper()
		namedId, standing, err := mailbox.ReadSendOutcomes(ctx, effectKey)
		if err != nil || namedId != sendId {
			t.Fatalf("the outcomes of %s: %v", namedId, err)
		}
		kinds := []SmtpOutcomeKind{}
		for _, outcome := range standing {
			kinds = append(kinds, outcome.Outcome)
		}
		return kinds
	}
	if got := kinds(); !slices.Equal(got, []SmtpOutcomeKind{SmtpOutcomeSent, SmtpOutcomeDeferred}) {
		t.Fatalf("the outcomes carried: %v", got)
	}

	// a host of the member's sends the rest and removes the entry: a rerun of the merge sends nothing twice
	outcomes[1] = &SmtpDomainOutcome{Domain: "elsewhere.example", Outcome: SmtpOutcomeSent, UpdateTime: now.Add(time.Hour)}
	if err := mailbox.WriteOutcomes(ctx, effectKey, outcomes); err != nil {
		t.Fatal(err)
	}
	if err := mailbox.RemoveOutbox(ctx, effectKey); err != nil {
		t.Fatal(err)
	}
	if again, err := MailMerge(ctx, merge); err != nil || again.Written != 0 {
		t.Fatalf("a rerun: %+v, %v", again, err)
	}
	if keys, err := mailbox.ListOutbox(ctx); err != nil || len(keys) != 0 {
		t.Fatalf("a mail that was sent waits again: %d, %v", len(keys), err)
	}
	if got := kinds(); !slices.Equal(got, []SmtpOutcomeKind{SmtpOutcomeSent, SmtpOutcomeSent}) {
		t.Fatalf("the outcomes after the rerun: %v", got)
	}
}
