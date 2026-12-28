//go:build !ios_extension

// The program-share namespace is reserved in all zones. Parsing a label
// only establishes its shape. Admission still checks the current member,
// device consent, sharing policy and any Team scope.
package sidecar

import "strings"

// Prefix of the member-derived share label (§29.11).
const programCommunityHostPrefix = "programs-"

// All labels beginning with the prefix, including malformed hashes,
// belong to the system. Gate callers supply canonical lowercase labels.
func ProgramShareLabelReserved(label string) bool {
	return strings.HasPrefix(label, programCommunityHostPrefix)
}

// Accept exactly the lowercase unpadded base32 fragments used for a
// member's published host, the shorter one of the member alone and the
// longer one of an island. This grammar also applies to scoped hosts.
func IsProgramShareLabel(label string) bool {
	hash, ok := strings.CutPrefix(label, programCommunityHostPrefix)
	settings := DefaultProgramActionSettings()
	if !ok || len(hash) != settings.HostHashCharCount && len(hash) != settings.IslandHostHashCharCount {
		return false
	}
	for _, c := range hash {
		if !(('a' <= c && c <= 'z') || ('2' <= c && c <= '7')) {
			return false
		}
	}
	return true
}

// Relative host within one network. A scope, when present, must be one
// ordinary label. Checking its binding is the admitting device's job.
func ParseProgramShareHost(host string) (label string, scope string, ok bool) {
	first, second, scoped := strings.Cut(host, ".")
	if !IsProgramShareLabel(first) || (scoped && (!isScreenLabel(second) || ProgramShareLabelReserved(second))) {
		return "", "", false
	}
	return first, second, true
}
