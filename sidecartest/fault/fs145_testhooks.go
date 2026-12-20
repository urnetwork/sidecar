//go:build sidecar_testhooks && !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// FS-145's `enclaves` feature (fs145.go's header): this build registers no reader of it yet, so the run adds it to the
// process's implemented set through the root's sidecar_testhooks seam (AddAuthFeaturesImplementedForTest) before its
// world's network is created, which then turns it on from its first head as QD-1672 has it. fs145_untagged.go is the
// untagged build's half.

package fault

import (
	"context"
	"fmt"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// The enclaves feature implemented until the answered restore runs, or the Net ends.
func fs145ImplementEnclaves(net *Net) (func(), error) {
	restore := sidecar.AddAuthFeaturesImplementedForTest(sidecar.AuthFeatureEnclaves)
	context.AfterFunc(net.Context(), restore)
	return restore, nil
}

// Offers the same signed fixture policy to the device's store. Both providers must ask the person
// before the device records the confirmed version and text through its ordinary approval path.
func fs145ConfirmDisclosures(ctx context.Context, world *fs145World, policies *computetest.FakeComputePolicy) error {
	device := world.world.Host.Sidecar.Sidecar()
	store, err := device.ComputePolicyStore()
	if err != nil {
		return err
	}
	policy, err := world.settings.Enclaves.Policy()
	if err != nil {
		return err
	}
	signed, err := policies.Sign(policy, computetest.FakePolicySignerPolicy)
	if err != nil {
		return err
	}
	verifier, err := policies.Verifier(false)
	if err != nil {
		return err
	}
	if _, err := store.OfferWithVerifierForTest(signed.Document, signed.Signature, verifier); err != nil {
		return err
	}
	registry, err := device.ComputeDisclosureRegistry()
	if err != nil {
		return err
	}
	check, err := device.ComputeDisclosureCheck()
	if err != nil {
		return err
	}
	for _, id := range fs145DisclosureIds {
		verdict, err := check.Check(ctx, id)
		if err != nil {
			return err
		}
		if !verdict.Askable || verdict.Covered || verdict.Scope != sidecar.ComputeDisclosureScopePerson {
			return fmt.Errorf("%s did not require the person's acknowledgment", id)
		}
		entry, err := registry.Disclosure(id)
		if err != nil {
			return err
		}
		shown := sidecar.ComputeDisclosureShown{
			Id: id, Version: entry.Version(), Revision: entry.Revision(), Locale: entry.Text("en").Locale,
		}
		if err := device.AckComputeDisclosureShown(ctx, shown, sidecar.SidecarActConfirmed); err != nil {
			return err
		}
	}
	return nil
}
