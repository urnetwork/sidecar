//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar_test

import (
	"errors"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The address that a browser's page says of a person counts only where the access policy has none: one that differs is
// refused before anybody is asked, and the question says which of the two it shows (config_member_remove_browser.go).
func TestARemovalShowsTheAddressThatThePolicyHolds(t *testing.T) {
	world := newTestTeamAccessWorld(t)
	world.standing(world.running, world.network)
	if _, err := world.running.PlanMemberRemoval(t.Context(), world.sam, "dana@team.example"); !errors.Is(err, sidecar.ErrSidecarAddressDiffers) {
		t.Fatalf("somebody else's address: %v", err)
	}
	held, err := world.running.PlanMemberRemoval(t.Context(), world.sam, "sam@team.example")
	if err != nil {
		t.Fatal(err)
	}
	if held.Address != "sam@team.example" || !held.AddressHeld {
		t.Fatalf("the policy's own address: %q, held %v", held.Address, held.AddressHeld)
	}
	unsaid, err := world.running.PlanMemberRemoval(t.Context(), world.sam, "")
	if err != nil {
		t.Fatal(err)
	}
	if unsaid.Address != "sam@team.example" || !unsaid.AddressHeld || unsaid.Digest() != held.Digest() {
		t.Fatalf("an address that the page doesn't have: %q, held %v", unsaid.Address, unsaid.AddressHeld)
	}
	said, err := world.running.PlanMemberRemoval(t.Context(), world.ivy, "ivy@team.example")
	if err != nil {
		t.Fatal(err)
	}
	if said.Address != "ivy@team.example" || said.AddressHeld {
		t.Fatalf("an address that only the page said: %q, held %v", said.Address, said.AddressHeld)
	}
	if held.Digest() == said.Digest() {
		t.Fatal("two people's removals have one digest")
	}
}
