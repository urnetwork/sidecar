//go:build !sidecar_http && !sidecar_page && !js && !ios_extension

// A gate answers the recorded outcome of an earlier use where the same action is asked again (AU4). What that use made
// may be gone, or be another thing than what is asked for now: no creation says then that it made an address, and none
// writes over what the earlier one left.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A gate that answers every action with one recorded outcome and runs no effect.
type testMailRecordedGate struct {
	*mailConfigTestGate
	effectRef []byte
}

func (self *testMailRecordedGate) Authorize(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error {
	action.Outcome = &SidecarOutcome{State: ApprovalOutcomeDone, EffectRef: bytes.Clone(self.effectRef)}
	return nil
}

// A recorded use names no address but the one it made, and only while that stands.
func TestMailConfigARecordedUseMakesNoAddress(t *testing.T) {
	repo, authority := newMailConfigTestWorld(t)
	phone := newMailConfigTestDevice(t, repo, authority, testMailConfigPhoneId, func(args *MailConfigArgs) {
		args.BurnerLabels = func(effectKey []byte) []string { return []string{"otter-4821", "heron-0007"} }
	})
	gate := &testMailRecordedGate{mailConfigTestGate: newMailConfigTestGate()}
	recorded := newMailConfigTestDevice(t, repo, authority, testMailConfigPhoneId, func(args *MailConfigArgs) {
		args.BurnerLabels = func(effectKey []byte) []string { return []string{"lynx-1234"} }
		args.Gate = gate
	})
	ctx := context.Background()
	create := func(localPart string) (*MailAddressLookup, error) {
		return recorded.config.CreateAddress(ctx, &MailCreateAddressArgs{
			LocalPart: localPart, Kind: protocol.MailAddressKind_MAIL_ADDRESS_ID, MailboxRepoId: testMailConfigMailboxId,
		})
	}
	notMade := func(what string, made bool, err error) {
		t.Helper()
		if made || !errors.Is(err, ErrMailConfigNotMade) || !errors.Is(err, ErrSidecarEffectNotDone) || errors.Is(err, ErrMailConfigUncertain) {
			t.Fatalf("%s: made %t, %v", what, made, err)
		}
	}

	// a category's use, which made a label and no address
	category, err := phone.config.CreateBurnerRecord(ctx, &MailCreateBurnerArgs{Alias: "bakery", Site: "bakery.test", MailboxRepoId: testMailConfigMailboxId})
	if err != nil {
		t.Fatal(err)
	}
	gate.effectRef = mailConfigEffectRef(1, category.Label)
	lookup, err := create("bakery")
	notMade("an address after a category's use", lookup != nil, err)

	// an address's own use: it answers the address while it stands, and nothing once it is deleted
	phone.createId(t, "ada")
	gate.effectRef = mailConfigEffectRef(1, "")
	if lookup, err = create("ada"); err != nil || !lookup.Known || lookup.Address != "ada@acme.root.example" {
		t.Fatalf("the use's own address %+v: %v", lookup, err)
	}
	lookup, err = create("grace")
	notMade("an address nobody made", lookup != nil, err)
	if err := phone.config.DeleteAddress(ctx, &MailDeleteAddressArgs{LocalPart: "ada"}); err != nil {
		t.Fatal(err)
	}
	lookup, err = create("ada")
	notMade("a deleted address", lookup != nil, err)

	// an address's use, which made no label
	burner, err := recorded.config.CreateBurnerRecord(ctx, &MailCreateBurnerArgs{Alias: "ada", Site: "ada.example", MailboxRepoId: testMailConfigMailboxId})
	notMade("a category after an address's use", burner != nil, err)
	rotation, err := recorded.config.RotateBurnerRecord(ctx, &MailRotateBurnerArgs{Label: category.Label, Name: "bakery"})
	notMade("a rotation after an address's use", rotation != nil, err)
	// the use that made the category itself rotated nothing
	gate.effectRef = mailConfigEffectRef(1, category.Label)
	rotation, err = recorded.config.RotateBurnerRecord(ctx, &MailRotateBurnerArgs{Label: category.Label, Name: "bakery"})
	notMade("a rotation after its category's use", rotation != nil, err)
	if burner, err := phone.config.Burner(ctx, category.Label); err != nil || burner.Successor != "" {
		t.Fatalf("the category names a successor: %+v, %v", burner, err)
	}
}

// An address made, deleted and made again: whatever the gate answers, the creation says made only where it stands.
func TestMailConfigAnAddressMadeAgainStandsOrIsNotMade(t *testing.T) {
	repo, authority := newMailConfigTestWorld(t)
	phone := newMailConfigTestDevice(t, repo, authority, testMailConfigPhoneId, nil)
	ctx := context.Background()
	phone.createId(t, "ada")
	if err := phone.config.DeleteAddress(ctx, &MailDeleteAddressArgs{LocalPart: "ada"}); err != nil {
		t.Fatal(err)
	}
	lookup, err := phone.config.CreateAddress(ctx, &MailCreateAddressArgs{
		LocalPart: "ada", Kind: protocol.MailAddressKind_MAIL_ADDRESS_ID, MailboxRepoId: testMailConfigMailboxId,
	})
	stands := phone.resolve(t, "ada@acme.root.example").Known
	switch {
	case err == nil && (!stands || lookup == nil || !lookup.Known):
		t.Fatalf("made, and no address stands: %+v", lookup)
	case err != nil && (stands || lookup != nil || !errors.Is(err, ErrMailConfigNotMade)):
		t.Fatalf("not made: %+v, %v, stands %t", lookup, err, stands)
	}
}

// The same over a paired device, whose receiver holds the addresses.
func TestMailRemoteAnAliasMadeAgainStandsOrIsNotMade(t *testing.T) {
	pair := newMailRemoteTestPair(t)
	ctx := context.Background()
	device := pair.paired.client
	if _, err := device.CreateAlias(ctx, &MailAliasCreateArgs{LocalPart: "cy"}); err != nil {
		t.Fatal(err)
	}
	if err := pair.receiver.client.DeleteAlias(ctx, "cy", MailConfigActionArgs{}); err != nil {
		t.Fatal(err)
	}
	lookup, err := device.CreateAlias(ctx, &MailAliasCreateArgs{LocalPart: "cy"})
	stands := len(pair.receiverAliases()) == 2
	switch {
	case err == nil && (!stands || lookup == nil):
		t.Fatalf("made, and the receiver holds no such address: %+v", lookup)
	case err != nil && (stands || lookup != nil || !errors.Is(err, ErrMailConfigNotMade)):
		t.Fatalf("not made: %+v, %v, stands %t", lookup, err, stands)
	}
}

// The same category asked for again finds the first one's entry, and keeps the login that the person put there.
func TestMailBurnerMadeAgainKeepsItsLogin(t *testing.T) {
	world := newMailBurnerTestWorld(t)
	ctx := context.Background()
	created, err := world.client.CreateBurner(ctx, &MailBurnerCreateArgs{Site: "shop.example.org"})
	if err != nil {
		t.Fatal(err)
	}
	entry, err := world.client.VaultEntry(ctx, created.EntryId)
	if err != nil {
		t.Fatal(err)
	}
	login := proto.Clone(entry).(*protocol.VaultEntry)
	login.Username, login.Password, login.Notes = "ada", "correct horse", "the blue card"
	saved, err := world.client.PutVaultEntry(ctx, login)
	if err != nil {
		t.Fatal(err)
	}
	again, err := world.client.CreateBurner(ctx, &MailBurnerCreateArgs{Site: "shop.example.org"})
	if err != nil || again.Label != created.Label || again.EntryId != created.EntryId {
		t.Fatalf("the same category again %+v: %v", again, err)
	}
	kept, err := world.client.VaultEntry(ctx, created.EntryId)
	if err != nil || !proto.Equal(kept, saved) {
		t.Fatalf("the login after it %+v, saved %+v: %v", kept, saved, err)
	}
}
