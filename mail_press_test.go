//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

// What a person asks of their mail themselves, after their own no (owner decision 1482): through the mail's own calls and
// the actual approval inbox, gate and ledger of mail_completion_test.go's world. The no answers the press that waited on it,
// the next press files a request of its own, and that one needs its own yes. For everybody else the no lasts.

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

func TestMailPressAfterTheirOwnNoAsksAnew(t *testing.T) {
	for _, act := range []struct {
		name string
		kind SidecarActionKind
		// what stands before the person's press
		before func(ctx context.Context, client *MailClient) error
		press  func(ctx context.Context, client *MailClient) error
	}{
		{name: "send", kind: SidecarActionMail, before: nil, press: func(ctx context.Context, client *MailClient) error {
			_, err := client.SubmitSend(ctx, testMailCompletionDraft())
			return err
		}},
		{name: "make an address", kind: SidecarActionAliasCreate, before: nil, press: func(ctx context.Context, client *MailClient) error {
			_, err := client.CreateAlias(ctx, &MailAliasCreateArgs{LocalPart: "letters"})
			return err
		}},
		{name: "remove an address", kind: SidecarActionAliasDelete, before: func(ctx context.Context, client *MailClient) error {
			_, err := client.CreateAlias(ctx, &MailAliasCreateArgs{LocalPart: "letters"})
			return err
		}, press: func(ctx context.Context, client *MailClient) error {
			return client.DeleteAlias(ctx, "letters", MailConfigActionArgs{})
		}},
	} {
		host := newTestMailCompletionHost(t)
		client, world := host.mail.client, host.world
		approve := func(request *StoredApprovalRequest) {
			if _, err := world.inbox.Receive(t.Context(), world.approve(request)); err != nil {
				t.Fatal(act.name+":", err)
			}
		}
		if act.before != nil {
			approve(world.pendingRequest(act.before(t.Context(), client)))
			if err := act.before(t.Context(), client); err != nil {
				t.Fatal(act.name+":", err)
			}
		}
		press := func(waited ...Id) error {
			return act.press(WithPersonWaits(WithPersonStart(t.Context(), act.kind), waited...), client)
		}
		denied := world.pendingRequest(press())
		denial := world.decision(denied, world.spend.phone, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY, 0)
		if _, err := world.inbox.Receive(t.Context(), denial); err != nil {
			t.Fatal(act.name+":", err)
		}
		world.clock.advance(time.Second)
		if err := press(denied.ApprovalId()); !errors.Is(err, ErrApprovalDenied) {
			t.Fatalf("%s: the press that waited on the no answers %v", act.name, err)
		}
		// not the person's own press
		if err := act.press(t.Context(), client); !errors.Is(err, ErrApprovalDenied) {
			t.Fatalf("%s: a call that nobody pressed answers %v", act.name, err)
		}
		next := world.pendingRequest(press())
		if next.ApprovalId() == denied.ApprovalId() {
			t.Fatal(act.name + ": the next press waits on the request that was denied")
		}
		// it waits as every other does, and does nothing before its own yes
		if again := world.pendingRequest(press(next.ApprovalId())); again.ApprovalId() != next.ApprovalId() || len(world.state(next.ApprovalId()).Reserves) != 0 {
			t.Fatal(act.name + ": the next press did not wait")
		}
		approve(next)
		if err := press(next.ApprovalId()); err != nil {
			t.Fatalf("%s: after its yes: %v", act.name, err)
		}
		if len(world.state(next.ApprovalId()).Reserves) != 1 || len(world.state(denied.ApprovalId()).Reserves) != 0 {
			t.Fatal(act.name + ": a use of the wrong request")
		}
	}
}

// The daemon's methods that ask for one of these acts carry the mark, for the kind of act that each files.
func TestMailMethodsSayWhosePressItIs(t *testing.T) {
	for method, kind := range map[string]SidecarActionKind{
		"burner.create":            SidecarActionAliasCreate,
		"burner.rotate":            SidecarActionAliasCreate,
		"id.create":                SidecarActionAliasCreate,
		"id.group_create":          SidecarActionAliasCreate,
		"id.rm":                    SidecarActionAliasDelete,
		"mail.forward":             SidecarActionMail,
		"mail.on_approval.address": SidecarActionAliasCreate,
		"mail.on_approval.send":    SidecarActionMail,
		"mail.send":                SidecarActionMail,
		"mail.tls.allow":           SidecarActionMailTlsUnauthenticated,
		"mail.unsubscribe":         SidecarActionMailUnsubscribe,
	} {
		if kinds := slices.Concat(daemonMethodStarts[method], daemonMethodPresses[method]); len(kinds) != 1 || kinds[0] != kind {
			t.Errorf("%s presses %v", method, kinds)
		}
	}
}
