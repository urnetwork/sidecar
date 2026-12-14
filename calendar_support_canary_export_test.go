//go:build !ios_extension && !sidecar_http

// The bridge calendar's canary driver registers through (DESIGN-COMPUTE §28.7; MAILCAL-M13-10): the driver lives in
// the external test package (calendar_support_canary_test.go), since it writes through computetest's FakeCalendarServer
// and computetest imports this package; the registry and the corpus it drives are support_log_canary_test.go's.

package sidecar

import "testing"

// Adds an external test package's canary driver for component, as registerSupportLogCanaryDriver does.
func RegisterSupportLogCanaryDriverForTest(component string, drive func(t *testing.T, log *SupportLog)) {
	registerSupportLogCanaryDriver(component, drive)
}

// The corpus's strings, a copy.
func SupportLogCanaryStringsForTest() []string {
	return append([]string{}, testSupportLogCanaryStrings...)
}
