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

// §4.3.1. A custodian's country is asked about in the codes of today: SU may be Russia, so it is excluded as RU is. An
// old code none of whose countries is excluded passes, and the place's name is asked about whatever the code.
func TestTeePlacementExcludedPlaceUnderAnOldCode(t *testing.T) {
	for _, c := range []struct {
		country  string
		place    string
		excluded bool
	}{
		{country: "RU", place: "a data center", excluded: true},
		{country: "SU", place: "a data center", excluded: true},
		{country: "YU", place: "a data center"},
		{country: "CS", place: "a data center"},
		{country: "DD", place: "a data center"},
		{country: "UK", place: "a data center"},
		{country: "DD", place: "Crimea", excluded: true},
	} {
		reason := (&inferTeeCustody{country: c.country, place: c.place}).refusal()
		if (reason != "") != c.excluded {
			t.Errorf("a custodian in %s, %s: %q", c.country, c.place, reason)
		}
	}
}

// §4.3.1. EZ and UN name no country, so nobody can say that a paid host recorded under one is outside the excluded
// places. It is refused where no residency rule stands, and an excluded place is still named first. A custodian without
// a country never gets this far as one: its evidence isn't taken.
func TestTeePlacementUnknownCountry(t *testing.T) {
	for _, country := range []string{"EZ", "UN"} {
		if !computeResidencyCountry(country) {
			t.Fatalf("%s is no longer taken as a code", country)
		}
		custody := &inferTeeCustody{country: country, place: "a data center"}
		for _, reason := range []string{custody.refusal(), (inferTeePlacement{}).refusal(custody)} {
			if reason != "the host's country isn't known" {
				t.Errorf("a custodian in %s: %q", country, reason)
			}
		}
		custody.place = "Crimea"
		if reason := custody.refusal(); !strings.Contains(reason, "sanctions") {
			t.Errorf("a custodian in %s, Crimea: %q", country, reason)
		}
	}
	if computeResidencyCountry("") {
		t.Error("evidence without a country is taken")
	}
}
