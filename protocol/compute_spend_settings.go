//go:build !ios_extension

package protocol

// The defaults for HTTP spend windows and the expanded member response.
type ComputeSpendSettings struct {
	// The default explicit window and the server's default limit for a requested window.
	DayCount int
	// The established window for requests that omit the day count.
	LegacyDayCount int
	// Compact JSON bytes for the explicit default window grouped by member.
	MemberAnswerMaxByteCount int64
}

// The spend windows for current requests and legacy callers, and the existing Spend reader's ceiling.
func DefaultComputeSpendSettings() ComputeSpendSettings {
	return ComputeSpendSettings{DayCount: 30, LegacyDayCount: 7, MemberAnswerMaxByteCount: 16 * 1024 * 1024}
}
