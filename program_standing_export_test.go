//go:build !ios_extension && !sidecar_http

// What the external standing tests (program_standing_test.go) need of the support log's canary corpus
// (support_log_canary_test.go): to register the programs component's driver from the component's own test file, and
// the corpus it drives through the component's inputs.

package sidecar

import (
	"bytes"
	"slices"
	"testing"
)

// Registers drive as component's canary driver.
func RegisterSupportLogCanaryDriverForTest(component string, drive func(t *testing.T, log *SupportLog)) {
	registerSupportLogCanaryDriver(component, drive)
}

// The corpus's strings, a copy.
func SupportLogCanaryStringsForTest() []string {
	return slices.Clone(testSupportLogCanaryStrings)
}

// The corpus's ids, a copy.
func SupportLogCanaryIdsForTest() [][]byte {
	ids := [][]byte{}
	for _, id := range testSupportLogCanaryIds {
		ids = append(ids, bytes.Clone(id))
	}
	return ids
}
