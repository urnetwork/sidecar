package sidecar

// The name of the table case a test failed in.

import "testing"

// Names the table case a test failed in. Defer the returned func at the top of the case: it runs even when the case
// stops the test with t.Fatal, so a failure says which case it came from.
func nameTestCase(t *testing.T, name string) func() {
	failedBefore := t.Failed()
	return func() {
		if !failedBefore && t.Failed() {
			t.Logf("the failure above is in the case %q", name)
		}
	}
}

// See nameTestCase, for the external tests.
func NameTestCaseForTest(t *testing.T, name string) func() {
	return nameTestCase(t, name)
}
