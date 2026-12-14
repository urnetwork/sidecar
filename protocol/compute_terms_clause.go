//go:build !ios_extension

// Wire text rules shared by the compute terms publisher and the device reader.
package protocol

import "unicode/utf8"

// The default byte limit for one published compute terms clause.
func DefaultComputeTermsClauseTextMaxByteCount() int {
	return 64 * 1024
}

// A clause must be valid UTF-8. Only line feeds and tabs may appear as control characters.
func ComputeTermsClauseTextValid(text string) bool {
	if !utf8.ValidString(text) {
		return false
	}
	for _, r := range text {
		if r == '\n' || r == '\t' {
			continue
		}
		if r < 0x20 || r == 0x7f || (0x80 <= r && r < 0xa0) {
			return false
		}
	}
	return true
}
