//go:build !ios_extension && !sidecar_http

// Section 4.3.1's minimum exclusions. The seller's region is one-way
// evidence here. A place it names can prevent a purchase but can never
// satisfy the member's residency or promote an anonymous chip.
package sidecar

import (
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"
)

// Test a place name or a country code in a provider region. Match whole
// words and common region codes, so a prefix of another country does not
// exclude it. Diagnostics describe only the rule.
func inferTeePlaceRefusal(value string) string {
	words := strings.FieldsFunc(strings.ToLower(norm.NFKC.String(value)), func(r rune) bool { return !unicode.IsLetter(r) })
	name := " " + strings.Join(words, " ") + " "
	for _, country := range []string{" iran ", " ir ", " irn ", " cuba ", " cu ", " cub ", " north korea ", " kp ", " prk ", " dprk ", " crimea ", " dnr ", " lnr ", " donetsk ", " luhansk ", " lugansk "} {
		if strings.Contains(name, country) {
			return "a paid host is excluded by the sanctions rule"
		}
	}
	for _, country := range []string{" china ", " cn ", " chn ", " hong kong ", " hongkong ", " hk ", " hkg ", " macau ", " macao ", " mo ", " mac ", " russia ", " russian federation ", " ru ", " rus ", " venezuela ", " ve ", " ven "} {
		if strings.Contains(name, country) {
			return "a paid host is excluded by the country-of-concern rule"
		}
	}
	return ""
}

// Why a host whose evidence is there but not valid is not paid.
const inferTeeCustodyUnread = "the host's evidence doesn't read"

// Whether a seller's region claim names a place no paid host may be in, for the broker's catalog: a row that loses such a
// claim would be used as one that says nothing of where it is.
func InferTeePlaceExcluded(claim string) bool {
	return inferTeePlaceRefusal(claim) != ""
}

// The refusal of evidence whose verified custodian no paid host may be, in the rule's own words, which name no place and
// may be shown to the person.
type inferTeePlaceError string

// The rule.
func (self inferTeePlaceError) Error() string {
	return string(self)
}

// A verified name never overrides a prohibited place. The independent
// licence and entity checks come from the current gate, never the member's
// location or anything a model or caller put into a prompt. The country is
// asked about in the codes of today: one recorded as SU may be Russia, and
// one recorded as EZ or UN may be anywhere, so it is refused.
//
// Evidence without a country, or with text that is no code, is refused too,
// and never guessed at. What the rest of it says comes first: an excluded
// place is named whatever the country is. Nil is an anonymous holder.
func (self *inferTeeCustody) refusal() string {
	if self == nil {
		return ""
	}
	read := computeResidencyCountry(self.country)
	countries := computeResidencyCurrent(self.country)
	for _, country := range countries {
		if reason := inferTeePlaceRefusal(country); read && reason != "" {
			return reason
		}
	}
	if reason := inferTeePlaceRefusal(self.place); reason != "" {
		return reason
	}
	if self.licenseRequired && !self.licenseVerified {
		return "the host has no verified GPU licence"
	}
	if self.prohibitedEntity {
		return "the host is excluded by the entity rule"
	}
	if !read {
		return inferTeeCustodyUnread
	}
	if len(countries) == 0 {
		return "the host's country isn't known"
	}
	return ""
}

// Why a host is refused whose evidence is there but not valid: what it says
// that excludes the host, else that it doesn't read.
func (self *inferTeeCustody) unread() string {
	if reason := self.refusal(); reason != "" {
		return reason
	}
	return inferTeeCustodyUnread
}
