//go:build !ios_extension && !sidecar_http

// CO-116. A brokered machine's region is a seller claim. A label or a
// cloud name alone never establishes which organization holds the machine.
package sidecar

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// The same bound as names elsewhere in the compute catalog. Reject
// directional overrides, line breaks and punctuation that imitates labels.
func enclaveRegionClaim(region string) bool {
	return region == "" || len(region) <= DefaultInferSettings().NameMaxByteCount && utf8.ValidString(region) &&
		strings.TrimSpace(region) == region && strings.IndexFunc(region, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsNumber(r) && !unicode.IsMark(r) && !strings.ContainsRune(" -.,", r)
	}) < 0
}

// The broker has no independent custody evidence on this path. The
// separate Cathedral offer retains its exact badge and no trust label.
func EnclaveHolderNotice(provider, claim, role string) string {
	if provider == EnclaveProviderCathedral {
		return EnclaveCathedralBadge
	}
	text := "anonymous holder"
	if claim != "" && enclaveRegionClaim(claim) {
		text += " · seller says it’s in " + claim
	}
	text += " · " + enclaveAnonymousHolderWarning
	if role == "indexer" {
		text += " " + enclaveAnonymousIndexerWarning
	}
	return text
}
