//go:build !ios_extension && !sidecar_http && !js

// The one-call unsubscribe (mail_unsubscribe.go's one call row; QD-2025) on the unsubscribe tests' mailbox and list,
// through the approval world's real inbox, gate, ledger and spend: a person's yes to that one request sends it once, by
// the installed gate or, on a host with none, by the call's private one, which no other call reaches meanwhile. A
// destination the list changed while the request waited, a lost authority, a no and a withdrawal send nothing.

package sidecar

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

const testMailUnsubscribeDisclosure = "Approving sends this request."

// The unsubscribe world under the completion host's gate, the list's newest message and kind 30's lookup.
func newTestMailUnsubscribeHost(t *testing.T) (*testMailCompletionHost, *testMailUnsubscribeList, MailMessageRef) {
	t.Helper()
	mail, list, ref := newTestMailUnsubscribeWorld(t, testMailUnsubscribeDefault())
	mailboxId, err := mail.client.mailboxId()
	if err != nil {
		t.Fatal(err)
	}
	host := newTestMailCompletionHostOf(t, mail, mailboxId)
	host.world.lookups[SidecarActionMailUnsubscribe] = FetchUnlistedUrlLookup(mail.client.unsubscribeState().entries)
	return host, list, ref
}

// The list writes once more, a second later, its Unsubscribe now at another address.
func (self *testMailCompletionHost) changeListDestination(t *testing.T) {
	t.Helper()
	shape := testMailUnsubscribeDefault()
	shape.list = strings.Replace(shape.list, "opaque-token", "changed", 1)
	message := shape.raw("Weekly list four")
	ingest := self.mail.ingest
	trailer := testMailIngestTrailer(ingest.receiverId, message)
	trailer.Ingress.ReceiveTimeMillis += 1000
	trailer.Evidence.ReceiveTimeMillis += 1000
	ingest.repo.deposit(ingest.receiverId, ingest.receiverId, testMailIngestPlaintext(t, message, trailer))
	self.mail.ingestAll(self.mailboxId)
}

// One yes, one request, and the same tap afterwards answers what became of it with nobody asked.
func TestMailUnsubscribeOnApprovalSendsOnce(t *testing.T) {
	host, list, ref := newTestMailUnsubscribeHost(t)
	client, confirmed := host.mail.client, &MailUnsubscribeArgs{Confirmed: true}
	var id Id
	result, err := client.UnsubscribeOnApproval(t.Context(), ref, confirmed, func(pending Id) {
		id = pending
		request := host.request(id, testMailUnsubscribeDisclosure)
		if text := RenderApprovalRequest(request).Text(); !strings.Contains(text, "https://example.com/u/opaque-token") {
			t.Errorf("the card names no destination:\n%s", text)
		}
		if len(list.taken()) != 0 || len(host.world.state(id).Reserves) != 0 {
			t.Fatal("sent before the approval")
		}
		host.approve(request)
	})
	if err != nil || result == nil || result.State != MailUnsubscribeStateSent || result.Status != 200 {
		t.Fatalf("approved: %+v, %v", result, err)
	}
	if len(list.taken()) != 1 || len(host.world.state(id).Reserves) != 1 || client.WithdrawApproval(id) {
		t.Fatalf("%d requests, %d uses", len(list.taken()), len(host.world.state(id).Reserves))
	}
	again, err := client.UnsubscribeOnApproval(t.Context(), ref, confirmed, func(Id) { t.Error("asked again for a request that went") })
	if err != nil || again == nil || again.State != MailUnsubscribeStateSent || len(list.taken()) != 1 {
		t.Errorf("the same tap again: %+v, %v, %d requests", again, err, len(list.taken()))
	}
	for name, args := range map[string]*MailUnsubscribeArgs{"unconfirmed": {}, "a decision in hand": {Confirmed: true, Decision: &bridge.Signed{}}, "nothing": nil} {
		if _, err := client.UnsubscribeOnApproval(t.Context(), ref, args, func(Id) { t.Errorf("%s: asked", name) }); !errors.Is(err, ErrMailUnsubscribeConfirmation) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// What the person approved is what leaves or nothing does.
func TestMailUnsubscribeOnApprovalRefusesWhatChanged(t *testing.T) {
	for _, c := range []struct {
		step string
		want error
	}{
		{step: "destination", want: ErrMailUnsubscribeTarget},
		{step: "another message", want: ErrApprovalRefused},
		{step: "policy", want: ErrSidecarGateDenied},
		{step: "denied", want: ErrApprovalDenied},
		{step: "withdrawn", want: ErrApprovalCancelled},
	} {
		host, list, ref := newTestMailUnsubscribeHost(t)
		client, world := host.mail.client, host.world
		var id Id
		result, err := client.UnsubscribeOnApproval(t.Context(), ref, &MailUnsubscribeArgs{Confirmed: true}, func(pending Id) {
			id = pending
			request := host.request(id, testMailUnsubscribeDisclosure)
			switch c.step {
			case "destination":
				host.changeListDestination(t)
			case "another message":
				for completion := range client.completions {
					completion.message = MailMessageRef{Month: ref.Month, Id: NewId()}
				}
			case "policy":
				host.refused = true
			case "denied":
				denial := world.decision(request, world.spend.phone, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY, 0)
				if _, err := world.inbox.Receive(t.Context(), denial); err != nil {
					t.Fatal(err)
				}
				return
			case "withdrawn":
				if !client.WithdrawApproval(id) {
					t.Fatal("not withdrawn")
				}
			}
			host.approve(request)
		})
		if id == (Id{}) || !errors.Is(err, c.want) || result != nil {
			t.Errorf("%s: %+v, %v", c.step, result, err)
		}
		if len(list.taken()) != 0 || list.dialCount() != 0 || len(world.state(id).Reserves) != 0 || len(client.completions) != 0 {
			t.Errorf("%s: %d requests, %d uses", c.step, len(list.taken()), len(world.state(id).Reserves))
		}
	}
}

// Two taps at once each ask, and a yes to both still sends one request.
func TestMailUnsubscribeOnApprovalTwiceAtOnceSendsOnce(t *testing.T) {
	host, list, ref := newTestMailUnsubscribeHost(t)
	client, confirmed := host.mail.client, &MailUnsubscribeArgs{Confirmed: true}
	var first, second Id
	result, err := client.UnsubscribeOnApproval(t.Context(), ref, confirmed, func(id Id) {
		first = id
		inner, err := client.UnsubscribeOnApproval(t.Context(), ref, confirmed, func(id Id) {
			second = id
			host.approve(host.request(id, testMailUnsubscribeDisclosure))
		})
		if err != nil || inner == nil || inner.State != MailUnsubscribeStateSent || len(host.world.state(first).Reserves) != 0 {
			t.Fatalf("the second tap: %+v, %v", inner, err)
		}
		host.approve(host.request(first, testMailUnsubscribeDisclosure))
	})
	if first == second || !errors.Is(err, ErrMailBlockChoice) || result != nil || len(list.taken()) != 1 {
		t.Errorf("the first tap after the second's request went: %+v, %v, %d requests", result, err, len(list.taken()))
	}
}

// A host with no gate: the call's own gate serves that call, an ordinary tap made while it waits is refused, and none is
// left installed.
func TestMailUnsubscribeOnApprovalKeepsItsGatePrivate(t *testing.T) {
	host, list, ref := newTestMailUnsubscribeHost(t)
	client, confirmed := host.mail.client, &MailUnsubscribeArgs{Confirmed: true}
	owner := &Sidecar{}
	var completion *mailCompletion
	completion, err := client.newCompletion(t.Context(), nil, func(id Id) {
		if _, err := client.Unsubscribe(t.Context(), ref, confirmed); !errors.Is(err, ErrSidecarGateDenied) {
			t.Errorf("an ordinary tap while the call waits: %v", err)
		}
		if copied := *completion.action; !errors.Is(owner.Authorize(t.Context(), &copied, nil), ErrSidecarGateDenied) {
			t.Error("the waiting request passed outside its call")
		}
		if len(list.taken()) != 0 {
			t.Fatal("sent before the approval")
		}
		host.approve(host.request(id, testMailUnsubscribeDisclosure))
	})
	if err != nil || completion == nil {
		t.Fatal(err)
	}
	defer completion.remove()
	completion.message = ref
	completion.native = &mailNativeGate{owner: owner, gate: host.world.gate, current: func(*AclEngine) bool { return owner.mailGateAbsent() }}
	client.binding.Gate = owner
	result, err := client.requestUnsubscribe(context.WithValue(t.Context(), mailCompletionKey{}, completion), ref, confirmed, nil, nil)
	if err != nil || result == nil || result.State != MailUnsubscribeStateSent || len(list.taken()) != 1 || !owner.mailGateAbsent() {
		t.Fatalf("the private call: %+v, %v, %d requests", result, err, len(list.taken()))
	}
}
