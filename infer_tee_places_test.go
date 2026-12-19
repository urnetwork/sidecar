//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"strings"
	"testing"
	"time"
)

// No excluded seller or verified place may be used, even with a warm
// selection. A missing region neither grants nor denies a residence.
func TestTeePlacementExcludedPlace(t *testing.T) {
	now := time.Unix(7, 0)
	call := &InferCall{Entry: &InferCatalogEntry{Kind: InferCatalogKindTee, Remote: &InferRemoteModel{}}}
	// An independently verified billing outcome keeps the unrelated
	// anonymous_eu refusal from masking a geographic policy error.
	call.placement.outsideEuAndUk = true
	inv := &inferTeeVerifiedInvocation{}
	for _, claim := range []string{"Iran", "cn-north-1", "Crimea", "China", "HONG KONG", "Macao", "ru-east-2", "North Korea", "DNR", "LNR", "Cuba", "Venezuela", "ＣＮ"} {
		call.Entry.Remote.RegionClaim = claim
		if err := call.placementAllows(t.Context(), inv, now); err == nil || strings.Contains(err.Error(), claim) {
			t.Fatalf("did not privately refuse %s", claim)
		}
	}
	for _, claim := range []string{"Portugal", "Ireland", "us-east-1", ""} {
		call.Entry.Remote.RegionClaim = claim
		if err := call.placementAllows(t.Context(), inv, now); err != nil {
			t.Fatal(err)
		}
	}
	for _, custody := range []*inferTeeCustody{
		{country: "CN", place: "a data center"},
		{country: "UA", place: "Crimea"},
		{country: "PT", licenseRequired: true},
		{country: "PT", prohibitedEntity: true},
	} {
		if (inferTeePlacement{}).refusal(custody) == "" {
			t.Fatal("verified an excluded place")
		}
	}
}
