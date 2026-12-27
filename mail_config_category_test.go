//go:build !sidecar_http && !sidecar_page && !js && !ios_extension

// A category and a plain address of one name are two acts, each with an approval of its own, and so are two sites that
// share their name and each rotation of one category. The gate here keeps every use it recorded, so what one act was
// approved for is never another's answer.

package sidecar

import (
	"context"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// bakery.test, the address bakery, bakery.example, then two rotations of the first, in one gate's life: all five are made.
func TestMailCategoriesAndAnAddressOfOneNameAreAllMade(t *testing.T) {
	world := newMailBurnerTestWorld(t)
	ctx := context.Background()
	labels := []string{}
	category := func(site string) *MailBurnerCreated {
		t.Helper()
		created, err := world.client.CreateBurner(ctx, &MailBurnerCreateArgs{Site: site})
		if err != nil || created.Address != "bakery@"+created.Label+"."+testMailRotateZone || !world.resolve(created.Address).Known {
			t.Fatalf("the category for %s %+v: %v", site, created, err)
		}
		labels = append(labels, created.Label)
		return created
	}
	first := category("https://bakery.test/login")
	alias, err := world.client.CreateAlias(ctx, &MailAliasCreateArgs{LocalPart: "bakery"})
	if err != nil || alias.Address != "bakery@"+testMailRotateZone || !world.resolve(alias.Address).Known {
		t.Fatalf("the address after a category of its name %+v: %v", alias, err)
	}
	category("bakery.example")
	address := first.Address
	for range 2 {
		rotated := testMailRotate(t, world, address, false)
		if rotated.PreviousAddress != address || !world.resolve(rotated.Address).Known {
			t.Fatalf("the rotation of %s: %+v", address, rotated)
		}
		address = rotated.Address
		labels = append(labels, rotated.Label)
	}
	slices.Sort(labels)
	if len(slices.Compact(labels)) != 4 || world.gate.runCount != 5 {
		t.Fatalf("labels %v after %d uses", labels, world.gate.runCount)
	}
}

// The other order: the address first, then a category of its name.
func TestMailACategoryAfterAnAddressOfItsNameIsMade(t *testing.T) {
	world := newMailBurnerTestWorld(t)
	ctx := context.Background()
	if _, err := world.client.CreateAlias(ctx, &MailAliasCreateArgs{LocalPart: "bakery"}); err != nil {
		t.Fatal(err)
	}
	created, err := world.client.CreateBurner(ctx, &MailBurnerCreateArgs{Site: "bakery.test"})
	if err != nil || !world.resolve(created.Address).Known {
		t.Fatalf("the category after an address of its name %+v: %v", created, err)
	}
}

// The same through a paired computer that holds the mail: this device's gate sees the site, and each act is made there.
func TestMailRemoteACategoryAndAnAddressOfOneNameAreBothMade(t *testing.T) {
	ctx := context.Background()
	pair, receiver := newMailRemoteAppsTestPair(t, true)
	device := pair.paired.client
	first, err := device.CreateBurner(ctx, &MailBurnerCreateArgs{Site: "bakery.test"})
	if err != nil {
		t.Fatal(err)
	}
	alias, err := device.CreateAlias(ctx, &MailAliasCreateArgs{LocalPart: "bakery"})
	if err != nil || !receiver.resolve(alias.Address).Known {
		t.Fatalf("the address after a category of its name %+v: %v", alias, err)
	}
	second, err := device.CreateBurner(ctx, &MailBurnerCreateArgs{Site: "bakery.example"})
	if err != nil || second.Label == first.Label {
		t.Fatalf("the category of another site %+v: %v", second, err)
	}
	sites := []string{}
	for _, action := range pair.paired.gate.actions {
		stored, err := ParseStoredCanonicalAction(action.Canonical)
		if err != nil {
			t.Fatal(err)
		}
		sites = append(sites, stored.Action.GetCategorySite())
	}
	if !slices.Equal(sites, []string{"bakery.test", "", "bakery.example"}) || pair.paired.gate.runCount != 3 {
		t.Fatalf("this device approved %q in %d uses", sites, pair.paired.gate.runCount)
	}
}

// A label that the use's key drew for the category's creation is no rotation's: the effect passes over it.
func TestMailRotateUnderItsCreationsKeyPassesOverThatLabel(t *testing.T) {
	world := newMailBurnerTestWorld(t)
	ctx := context.Background()
	created, err := world.client.CreateBurner(ctx, &MailBurnerCreateArgs{Site: "shop.example.org"})
	if err != nil {
		t.Fatal(err)
	}
	other, err := world.client.CreateBurner(ctx, &MailBurnerCreateArgs{Site: "news.example.net"})
	if err != nil {
		t.Fatal(err)
	}
	creationKey := mailConfigTestEffectKey(world.gate.lastAction().Canonical)
	config, err := world.client.syncedConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	old, _ := mailConfigBurnerName(created.Label)
	effect := &mailConfigRotateBurnerEffect{config: config, old: old, name: "example", keep: DefaultMailBurnerSettings().RotationKeep}
	effectRef, err := effect.Run(ctx, creationKey)
	_, label, ok := parseMailConfigEffectRef(effectRef)
	if err != nil || !ok || label == created.Label || label == other.Label {
		t.Fatalf("the rotation took %q: %v", label, err)
	}
	if current, err := config.Burner(ctx, label); err != nil || current.Predecessor != created.Label || current.State != protocol.MailBurnerState_MAIL_BURNER_LIVE {
		t.Fatalf("the rotation's label %+v: %v", current, err)
	}
}

// The address a category is made for says its site to the approver: with none it is refused before any gate.
func TestMailConfigACategoryNeedsItsSite(t *testing.T) {
	repo, authority := newMailConfigTestWorld(t)
	phone := newMailConfigTestDevice(t, repo, authority, testMailConfigPhoneId, func(args *MailConfigArgs) {
		args.BurnerLabels = func(effectKey []byte) []string { return []string{"otter-4821"} }
	})
	burner, err := phone.config.CreateBurnerRecord(context.Background(), &MailCreateBurnerArgs{Alias: "bakery", MailboxRepoId: testMailConfigMailboxId})
	if err == nil || burner != nil || phone.gate.runCount != 0 || len(phone.gate.actions) != 0 {
		t.Fatalf("a category for no site %+v: %v", burner, err)
	}
}
