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
// places. It is refused where no residency rule stands, and an excluded place is still named first.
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
}

// §4.3.1. Evidence that is there but not valid refuses a host, never as an anonymous holder: what it says that excludes
// the host is named first, whatever the country is, and a code in small letters is no country to be guessed at. Only a
// host without any evidence is an anonymous holder.
func TestTeePlacementUnreadEvidence(t *testing.T) {
	const unread = "the host's evidence doesn't read"
	for _, c := range []struct {
		name    string
		custody *inferTeeCustody
		reason  string
		unread  string
	}{
		{name: "Crimea without a country", custody: &inferTeeCustody{place: "Crimea"}, reason: "sanctions", unread: "sanctions"},
		{name: "an excluded entity without a country", custody: &inferTeeCustody{place: "a data center", prohibitedEntity: true}, reason: "entity", unread: "entity"},
		{name: "no licence and no country", custody: &inferTeeCustody{place: "a data center", licenseRequired: true}, reason: "GPU licence", unread: "GPU licence"},
		{name: "cn", custody: &inferTeeCustody{country: "cn", place: "a data center"}, reason: unread, unread: unread},
		{name: "pt", custody: &inferTeeCustody{country: "pt", place: "Lisbon"}, reason: unread, unread: unread},
		{name: "a name for a code", custody: &inferTeeCustody{country: "China", place: "a data center"}, reason: unread, unread: unread},
		{name: "an empty record", custody: &inferTeeCustody{}, reason: unread, unread: unread},
		// what valid refuses for something else than its country: another chip, another policy, its end
		{name: "a country that reads", custody: &inferTeeCustody{country: "PT", place: "Lisbon"}, reason: "", unread: unread},
		{name: "SU for another chip", custody: &inferTeeCustody{country: "SU", place: "a data center"}, reason: "country-of-concern", unread: "country-of-concern"},
	} {
		// where an anonymous holder would be paid
		allowed := inferTeePlacement{outsideEuAndUk: true}
		for _, reason := range []string{c.custody.refusal(), allowed.refusal(c.custody)} {
			if (reason == "") != (c.reason == "") || !strings.Contains(reason, c.reason) {
				t.Errorf("%s: %q", c.name, reason)
			}
		}
		if reason := c.custody.unread(); !strings.Contains(reason, c.unread) {
			t.Errorf("%s, not valid: %q", c.name, reason)
		}
	}
	if reason := (inferTeePlacement{outsideEuAndUk: true}).refusal(nil); reason != "" {
		t.Errorf("no record at all: %q", reason)
	}
}
