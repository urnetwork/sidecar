// Shared text rules for the build publication and the ordinary Compute reader.
package computeclause

import "unicode/utf8"

// The default receiver's text limit. The release publication stays readable at this default.
func DefaultTextMaxByteCount() int {
	return 64 * 1024
}

// Text may contain lines and tabs, but no other terminal control characters.
func TextValid(text string) bool {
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
