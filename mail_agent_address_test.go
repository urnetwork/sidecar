//go:build !sidecar_http && !js && !ios_extension

package sidecar

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// An agent's address is one of the member's own, of kind agent: made by one action a person decides, its mail in the
// member's mailbox as untrusted as any, deleted as every address is. The name of another address of the network is taken,
// also where the same action made that one.
func TestMailAgentAddressIsTheMembersToMakeAndDelete(t *testing.T) {
	ctx := t.Context()
	world := newMailClientTestWorld(t)
	mailboxId := world.enable()
	if _, err := world.client.CreateAlias(ctx, &MailAliasCreateArgs{LocalPart: "bo", Group: "team", Agent: true}); !errors.Is(err, ErrMailClientInvalid) {
		t.Fatalf("an agent's address in a group: %v", err)
	}
	created, err := world.client.CreateAlias(ctx, &MailAliasCreateArgs{LocalPart: "bo", Agent: true})
	if err != nil || created.Kind != protocol.MailAddressKind_MAIL_ADDRESS_AGENT || created.Address != testMailIngestRecipient || created.MailboxRepoId != mailboxId || !created.Known {
		t.Fatalf("the agent's address is %+v: %v", created, err)
	}
	if action := world.gate.lastAction(); action.Kind != SidecarActionAliasCreate {
		t.Fatalf("the gate was asked %+v", action)
	}
	world.ingest.depositMessage(testMailIngestMessage("Welcome", "Your code is 482913."))
	world.ingestAll(mailboxId)
	page, err := world.client.List(ctx, &MailListArgs{})
	if err != nil || len(page.Entries) != 1 {
		t.Fatalf("its mail is %+v: %v", page, err)
	}
	read, err := world.client.Read(ctx, &MailReadArgs{Month: MailYearMonthOf(testMailIngestReceiveMillis), Id: mailEntryId(page.Entries[0].Entry)})
	if err != nil || read.Trust != MailTrustUntrusted {
		t.Fatalf("its mail reads as %+v: %v", read, err)
	}
	if kinds := world.client.inboxAddressKinds(ctx); kinds[testMailIngestRecipient] != "agent" {
		t.Fatalf("its inbox is of kind %q", kinds[testMailIngestRecipient])
	}
	if err := world.client.DeleteAlias(ctx, "bo", MailConfigActionArgs{}); err != nil {
		t.Fatal(err)
	}
	if aliases, err := world.client.Aliases(ctx); err != nil || len(aliases) != 0 {
		t.Fatalf("deleted, the network holds %+v: %v", aliases, err)
	}

	if _, err := world.client.CreateAlias(ctx, &MailAliasCreateArgs{LocalPart: "cy"}); err != nil {
		t.Fatal(err)
	}
	if _, err := world.client.CreateAlias(ctx, &MailAliasCreateArgs{LocalPart: "cy", Agent: true}); !errors.Is(err, ErrMailConfigAddressTaken) {
		t.Fatalf("the person's own address as an agent's: %v", err)
	}
}

// A paired device makes and deletes an agent's address at R under its own gate's use alone.
func TestMailRemoteAppsAgentAddress(t *testing.T) {
	ctx := t.Context()
	pair, receiver := newMailRemoteAppsTestPair(t, true)
	device := pair.paired.client
	receiverActions, runs := len(receiver.gate.actions), pair.paired.gate.runCount
	created, err := device.CreateAlias(ctx, &MailAliasCreateArgs{LocalPart: "fixer", Agent: true})
	if err != nil || created.Kind != protocol.MailAddressKind_MAIL_ADDRESS_AGENT || !strings.HasPrefix(created.Address, "fixer@") {
		t.Fatalf("made from E it is %+v: %v", created, err)
	}
	agents := func() []string {
		lookups, err := receiver.client.Aliases(ctx)
		if err != nil {
			t.Fatal(err)
		}
		addresses := []string{}
		for _, lookup := range lookups {
			if lookup.Kind == protocol.MailAddressKind_MAIL_ADDRESS_AGENT {
				addresses = append(addresses, lookup.Address)
			}
		}
		return addresses
	}
	if at := agents(); !slices.Equal(at, []string{created.Address}) {
		t.Fatalf("R holds %v", at)
	}
	if len(receiver.gate.actions) != receiverActions || pair.paired.gate.runCount != runs+1 {
		t.Fatalf("R's gate saw %d, E's ran %d", len(receiver.gate.actions)-receiverActions, pair.paired.gate.runCount-runs)
	}
	if err := device.DeleteAlias(ctx, "fixer", MailConfigActionArgs{}); err != nil || len(agents()) != 0 {
		t.Fatalf("deleted from E, R holds %v: %v", agents(), err)
	}
}
