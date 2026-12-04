package protocol

// The defaults for the HTTP spend window on the client and server.
type ComputeSpendSettings struct {
	// The default explicit window and the server's default limit for a requested window.
	DayCount int
	// The established window for requests that omit the day count.
	LegacyDayCount int
}

// The spend windows for current requests and legacy callers.
func DefaultComputeSpendSettings() ComputeSpendSettings {
	return ComputeSpendSettings{DayCount: 30, LegacyDayCount: 7}
}
