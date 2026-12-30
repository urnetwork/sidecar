//go:build sidecar_testhooks && !sidecar_http && !js && !ios_extension

// FS-137's M9-out send case on T2 (§22.8; §14.4, §14.5, §15.4 and §15.5 on Community; D-SMTP-24, D-MAIL-17; owner
// decision 816; STORAGE-814 T76), over mailworld.MailCommunitySendWorld: FS-137's world (fs137.go), its receiver D,
// beside another network's prover host that sends through §14's outbound path to the network's MX.
//
//	Fs137OutboxWaitsForTheReceiver   a message to the network's mailbox waits in its sender's o/: with D offline the
//	                                 sender's pass reaches the router, which finds no receiver through its wake hold
//	                                 (§15.6) and closes the handshake, so the domain is deferred in the sender's or/,
//	                                 the entry stays, the router opened nothing and nothing stands; D serving, the
//	                                 sender's retry once its time has come reaches D at TL1 over the TLSA of D's key,
//	                                 its outcome sent, and the message stands in D's island, once
//
// Readings and gaps, held as the report names them:
//   - The sender is another network's sidecar: §22.8's row has mail from another URnetwork network travel as internet
//     mail through smtpedge and mxedge, waiting on its sender's retries as any sender's does, and the plan's M9 exit
//     reads "a deposit to a Community network with no receiver online waits in its sender's outbox and lands once one
//     is". The network's own members' sends to it are deposits, the deposit case's (TestFs137Deposit).
//   - The edge is SMTP's stub on T2 and the receiver's mail checks run on the world's resolver, which knows nothing of
//     the sender's domain: the message is deposited as unauthenticated mail, which is what FS-137 asks of it. T3's
//     TestFs137SendOnT3 and TestFs137DepositOnT3 are server's sidecart3's, which hands the cases the T3 Net's clock and
//     Redis.

package fault

import (
	"bytes"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/mailworld"
)

// FS-137's send case (see the file header).
func Fs137OutboxWaitsForTheReceiver(t testing.TB, tier *mailworld.MailCommunityWorldSettings) {
	t.Helper()
	world := newFs137World(t, tier)
	d := world.Receiver
	send := mailworld.NewMailCommunitySendWorld(world)
	message := send.Message("waits in the outbox")
	send.Queue(message)

	// D offline: the router finds no receiver through its wake hold, the handshake closes, and the domain waits on the
	// sender's retry
	if pass := send.RunOnce(); pass.Sent != 1 || pass.Refused != 0 {
		t.Fatalf("the pass with no receiver online: %+v", pass)
	}
	deferred := send.Outcome(message)
	if deferred == nil || deferred.Outcome != sidecar.SmtpOutcomeDeferred || deferred.RetryAfter <= 0 {
		t.Fatalf("the outcome with no receiver online: %+v", deferred)
	}
	if !fs137OutboxHolds(t, send, message) {
		t.Fatal("the entry left the sender's outbox with no receiver online")
	}
	fs137ExpectOpens(t, d, 0)
	fs137ExpectStanding(t, world, "with no receiver online")

	// D serving, and the retry's time come: the next pass reaches D, at TL1, once
	world.StartServing(d)
	if retryAt := deferred.UpdateTime.Add(deferred.RetryAfter); world.Mail.Clock.Now().Before(retryAt) {
		world.Mail.Clock.AdvanceTo(retryAt)
	}
	if pass := send.RunOnce(); pass.Sent != 1 {
		t.Fatalf("the pass with D serving: %+v", pass)
	}
	sent := send.Outcome(message)
	if sent == nil || sent.Outcome != sidecar.SmtpOutcomeSent || sent.TlsLevel != sidecar.SmtpTlsLevelDane {
		t.Fatalf("the outcome with D serving: %+v", sent)
	}
	fs137ExpectOpens(t, d, 1)
	standing := fs137Standing(world)
	if len(standing) != 1 || !bytes.Contains(standing[0], []byte("Subject: waits in the outbox")) {
		t.Fatalf("the mailbox holds %d messages after the retry", len(standing))
	}

	// a later pass sends nothing more
	if pass := send.RunOnce(); pass.Sent != 0 {
		t.Fatalf("a pass after the send: %+v", pass)
	}
	if standing := fs137Standing(world); len(standing) != 1 {
		t.Fatalf("the mailbox holds %d messages after a later pass", len(standing))
	}
}

// Whether the sending mailbox's o/ still holds message.
func fs137OutboxHolds(t testing.TB, send *mailworld.MailCommunitySendWorld, message *sidecar.SmtpOutboundMessage) bool {
	t.Helper()
	effectKeys, err := send.Send.Mailbox.ListOutbox(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, effectKey := range effectKeys {
		if bytes.Equal(effectKey, message.EffectKey) {
			return true
		}
	}
	return false
}
