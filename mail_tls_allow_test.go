//go:build !sidecar_http && !js && !ios_extension

// The person's choice of a domain whose mail server can't be authenticated (mail_tls_allow.go) on a mail client bound as
// a device binds its own: who may make it, its approval, a restart, and the outbox entry that carries it.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

// The kind's Lookup as world's gate holds it, nil for none.
func testMailTlsLookup(gate *mailConfigTestGate) SidecarEffectLookup {
	gate.stateLock.Lock()
	defer gate.stateLock.Unlock()
	return gate.lookups[SidecarActionMailTlsUnauthenticated]
}

// The domains that world's one outbox entry under result lets go without an authenticated server, verified as another
// of the member's devices verifies them before it sends.
func testMailTlsQueuedDomains(t *testing.T, world *mailClientTestWorld, signer *testMailOutboxSigner, result *MailSendResult) []string {
	t.Helper()
	file := testMailSendOutbox(t, world)[string(result.EffectKey)]
	if file == nil {
		t.Fatal("the send queued nothing")
	}
	verified, err := VerifySmtpOutboxEntry(file, func(sidecarId Id) []byte {
		if sidecarId == world.device {
			return signer.publicKey()
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return verified.Message.Tl4Domains
}

// No agent, hook or unconfirmed call makes the choice: each is refused before the gate hears of it.
func TestMailTlsAllowIsThePersonsAlone(t *testing.T) {
	world, _, _ := newMailSendTestWorld(t)
	actionsBefore, _ := world.gate.counts()
	for _, origin := range []SidecarActOrigin{SidecarActMcp, SidecarActHook, SidecarActUnconfirmed, 0} {
		if err := world.client.AllowUnauthenticated(t.Context(), "outside.example", time.Time{}, origin); !errors.Is(err, ErrMailTlsAllowPerson) {
			t.Errorf("origin %d: %v", origin, err)
		}
	}
	if actions, _ := world.gate.counts(); actions != actionsBefore {
		t.Errorf("%d actions reached the gate", actions-actionsBefore)
	}
	if allowances, err := world.client.UnauthenticatedAllowances(); err != nil || len(allowances) != 0 {
		t.Errorf("allowances %v, %v", allowances, err)
	}
}

// The person ends an allowance before its time: no agent does, no approval is asked, a restart brings none back, a
// message queued before keeps its domains and one after carries none. The used approval doesn't bring it back either.
func TestMailTlsAllowEndsForGood(t *testing.T) {
	world, _, _ := newMailSendTestWorld(t)
	signer := newTestMailOutboxSigner(world.device)
	testMailSendBindOutbox(world, signer, testMailOutboxStanding(AbuseStandingStandard, true))
	until := world.client.clock.Now().Add(48 * time.Hour)
	for _, domain := range []string{"outside.example", "elsewhere.example"} {
		if err := world.client.AllowUnauthenticated(t.Context(), domain, until, SidecarActConfirmed); err != nil {
			t.Fatal(err)
		}
	}
	before, err := world.client.Send(t.Context(), testMailSubmitDraft())
	if err != nil {
		t.Fatal(err)
	}

	for _, origin := range []SidecarActOrigin{SidecarActMcp, SidecarActHook, SidecarActUnconfirmed, 0} {
		if err := world.client.EndUnauthenticated(t.Context(), "outside.example", origin); !errors.Is(err, ErrMailTlsAllowPerson) {
			t.Errorf("origin %d: %v", origin, err)
		}
	}
	if err := world.client.EndUnauthenticated(t.Context(), "not a domain", SidecarActConfirmed); !errors.Is(err, ErrSmtpTlsRequest) {
		t.Errorf("no domain: %v", err)
	}
	if allowances, err := world.client.UnauthenticatedAllowances(); err != nil || len(allowances) != 2 {
		t.Fatalf("before the end: %v, %v", allowances, err)
	}
	// it needs no approval, and none that stands is no error
	actionsBefore, _ := world.gate.counts()
	for range 2 {
		if err := world.client.EndUnauthenticated(t.Context(), "Outside.Example.", SidecarActConfirmed); err != nil {
			t.Fatal(err)
		}
	}
	if actions, _ := world.gate.counts(); actions != actionsBefore {
		t.Errorf("the end asked the gate %d times", actions-actionsBefore)
	}

	for name, client := range map[string]*MailClient{"here": world.client, "after a restart": world.newClient()} {
		allowances, err := client.UnauthenticatedAllowances()
		if err != nil || len(allowances) != 1 || allowances[0].RecipientDomain != "elsewhere.example" {
			t.Errorf("%s: %v, %v", name, allowances, err)
		}
	}
	if domains := testMailTlsQueuedDomains(t, world, signer, before); !slices.Equal(domains, []string{"outside.example", "elsewhere.example"}) {
		t.Errorf("the message queued before carries %v", domains)
	}
	draft := testMailSubmitDraft()
	draft.Subject = "Plans again"
	after, err := world.client.Send(t.Context(), draft)
	if err != nil {
		t.Fatal(err)
	}
	if domains := testMailTlsQueuedDomains(t, world, signer, after); !slices.Equal(domains, []string{"elsewhere.example"}) {
		t.Errorf("a message after the end carries %v", domains)
	}
	if err := world.client.AllowUnauthenticated(t.Context(), "outside.example", until, SidecarActConfirmed); !errors.Is(err, ErrSmtpTlsAllowanceNotKept) {
		t.Errorf("the used approval again: %v", err)
	}
	if err := world.client.AllowUnauthenticated(t.Context(), "outside.example", until.Add(time.Hour), SidecarActConfirmed); err != nil {
		t.Errorf("another time: %v", err)
	}
}

// The choice waits for the person's approval, holds for its own domain until it ends, survives a restart, and goes with
// each message this device queues, which carries no domain before it and none that wasn't chosen.
func TestMailTlsAllowGoesWithTheMessage(t *testing.T) {
	world, _, _ := newMailSendTestWorld(t)
	signer := newTestMailOutboxSigner(world.device)
	testMailSendBindOutbox(world, signer, testMailOutboxStanding(AbuseStandingStandard, true))
	if testMailTlsLookup(world.gate) == nil {
		t.Fatal("the gate has no Lookup for the kind, and so refuses it")
	}
	before, err := world.client.Send(t.Context(), testMailSubmitDraft())
	if err != nil {
		t.Fatal(err)
	}
	if domains := testMailTlsQueuedDomains(t, world, signer, before); len(domains) != 0 {
		t.Fatalf("a message before the choice carries %v", domains)
	}

	until := world.client.clock.Now().Add(48 * time.Hour)
	testMailSubmitHold(world.gate, true)
	var pending *ApprovalPendingError
	if err := world.client.AllowUnauthenticated(t.Context(), "Outside.Example.", until, SidecarActConfirmed); !errors.As(err, &pending) {
		t.Fatalf("before the approval: %v", err)
	}
	if allowances, err := world.client.UnauthenticatedAllowances(); err != nil || len(allowances) != 0 {
		t.Fatalf("before the approval: %v, %v", allowances, err)
	}
	testMailSubmitHold(world.gate, false)
	if err := world.client.AllowUnauthenticated(t.Context(), "Outside.Example.", until, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	held := world.gate.lastAction()

	restarted := world.newClient()
	allowances, err := restarted.UnauthenticatedAllowances()
	if err != nil || len(allowances) != 1 || allowances[0].RecipientDomain != "outside.example" || allowances[0].ExpireTime.UnixMilli() != until.UnixMilli() {
		t.Fatalf("after a restart: %v, %v", allowances, err)
	}
	outcome, err := testMailTlsLookup(world.gate)(context.Background(), held.Canonical, mailConfigTestEffectKey(held.Canonical))
	if err != nil || outcome.State != ApprovalOutcomeDone {
		t.Fatalf("the Lookup after a restart: %+v, %v", outcome, err)
	}

	draft := testMailSubmitDraft()
	draft.Subject = "Plans again"
	after, err := world.client.Send(t.Context(), draft)
	if err != nil {
		t.Fatal(err)
	}
	if domains := testMailTlsQueuedDomains(t, world, signer, after); !slices.Equal(domains, []string{"outside.example"}) {
		t.Fatalf("a message after the choice carries %v", domains)
	}
}
