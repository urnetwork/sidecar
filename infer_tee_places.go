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

// A verified name never overrides a prohibited place. The independent
// licence and entity checks come from the current gate, never the member's
// location or anything a model or caller put into a prompt. The country is
// asked about in the codes of today: one recorded as SU may be Russia, and
// one recorded as EZ or UN may be anywhere, so it is refused.
func (self *inferTeeCustody) refusal() string {
	if self == nil {
		return ""
	}
	countries := computeResidencyCurrent(self.country)
	for _, country := range countries {
		if reason := inferTeePlaceRefusal(country); reason != "" {
			return reason
		}
	}
	if reason := inferTeePlaceRefusal(self.place); reason != "" {
		return reason
	}
	if len(countries) == 0 {
		return "the host's country isn't known"
	}
	if self.licenseRequired && !self.licenseVerified {
		return "the host has no verified GPU licence"
	}
	if self.prohibitedEntity {
		return "the host is excluded by the entity rule"
	}
	return ""
}
