//go:build !ios_extension && !sidecar_http && !js

package sidecar

// What the runtime lets a row of the waits register hold, and whether it reads the row's deadline as another event's
// end, for harness_wait_register_test.go to hold to the design's cells. A row it lacks holds nothing.
func HarnessWaitRowReadingForTest(rowId string) ([]HarnessWaitHolds, bool) {
	row := harnessWaitRegister[rowId]
	if row == nil {
		return nil, false
	}
	allowed := []HarnessWaitHolds{}
	for _, holds := range []HarnessWaitHolds{HarnessWaitHoldsCall, HarnessWaitHoldsAgent, HarnessWaitHoldsRun, HarnessWaitHoldsSession} {
		if row.allows(holds) {
			allowed = append(allowed, holds)
		}
	}
	return allowed, row.eventDeadline()
}
