//go:build !sidecar_http && !ios_extension && !js

package sidecar

import (
	"crypto/sha256"
	"slices"
	"testing"
)

// What the first release does by default, by name. Each of these was off in some line of work before the release, so a
// merge or a careless edit can turn one round without a conflict, and nothing else would say so. Change a line here only
// with the decision that changes the default.
func TestTheReleaseDefaultsAreTheDecidedOnes(t *testing.T) {
	policy := DefaultComputePolicyBuildSettings()
	sidecar := DefaultSidecarSettings()
	for name, state := range map[string]struct{ on, want bool }{
		"the signed list: a transport descriptor": {on: policy.TeeTransportSignable, want: true},
		"the signed list: a seller's evidence":    {on: policy.SellerPolicySignable, want: true},
		"the signed list: caches":                 {on: policy.CacheSignable, want: true},
		"the signed list: community builds":       {on: policy.CommunityBuildSignable, want: true},
		"the signed list: probes":                 {on: policy.HarnessProbeSignable, want: true},
		"the signed list: featured withdrawals":   {on: policy.FeaturedDelistingsSignable, want: true},
		"the signed list: sellers' keys":          {on: policy.ProviderKeysSignable, want: true},
		"the signed list: a plan's models":        {on: policy.PlanModelStrengthsSignable, want: true},
		"the signed list: enclaves":               {on: policy.EnclavesSignable, want: true},
		// only by one of Google's own, which the list's builder is given and checks first
		"the signed list: launch endorsements": {on: policy.CloudEndorsementSignable, want: true},

		"mail received in an indexer enclave": {on: DefaultEnclaveSettings().IndexerMail, want: true},
		"members ask each other for access":   {on: sidecar.Directory.AccessRequests, want: true},
		// whoever ran an agent chooses what their team sees
		"every run announced to the team":                 {on: sidecar.Directory.AnnounceUnasked, want: false},
		"a new secret kept back until the person answers": {on: DefaultScrubSettings().KeepNewValuesUntilAnswered, want: true},
	} {
		if state.on != state.want {
			t.Errorf("%s: %t by default, want %t", name, state.on, state.want)
		}
	}

	// who a production policy may name
	if approved, want := ComputePolicyProductionApprovedIdentities(), []string{"aws", "brave", "cathedral", "chutes", "gcp", "parallel"}; !slices.Equal(slices.Sorted(slices.Values(approved)), want) {
		t.Errorf("the approved sellers: %v, want %v", approved, want)
	}

	// models on the device, and support
	manifest, err := InferReleaseManifest(DefaultInferSettings())
	if err != nil {
		t.Fatal(err)
	}
	if !manifest.Support || len(manifest.Engines) == 0 || len(manifest.Models) == 0 {
		t.Errorf("the release's manifest: support %t, %d engines, %d models", manifest.Support, len(manifest.Engines), len(manifest.Models))
	}
}

// Whole stores move in every direction a person can choose: up into hosted storage, down to a device, and across from
// one device to another.
func TestWholeStoresMoveUpDownAndAcross(t *testing.T) {
	genesis := sha256.Sum256([]byte("a synthetic genesis"))
	holder, other := NewId(), NewId()
	hosted := StorageStoreRef{Mode: StorageModeHosted, GenesisSha256: genesis[:]}
	held := StorageStoreRef{Mode: StorageModeNetwork, HolderId: &holder, GenesisSha256: genesis[:]}
	elsewhere := StorageStoreRef{Mode: StorageModeNetwork, HolderId: &other, GenesisSha256: genesis[:]}
	for name, move := range map[string][2]StorageStoreRef{"up": {held, hosted}, "down": {hosted, held}, "across": {held, elsewhere}} {
		if err := storageWholeBuilt(move[0], move[1]); err != nil {
			t.Errorf("a store moved %s: %v", name, err)
		}
	}
}
