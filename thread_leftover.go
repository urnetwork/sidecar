//go:build !ios_extension && !sidecar_http

// Drop and Restore of what a run of the Harness left behind (DESIGN-COMPUTE §36.13's leftovers), which no repository holds.

package sidecar

// Whether a thread is what a run of the Harness left, a call, a result or a list, rather than work in a repository
// (§36.13's leftovers).
func threadLeftover(t *Thread) bool {
	switch t.What {
	case ThreadWhatLaterList, ThreadWhatParkedCall, ThreadWhatJobResult:
		return t.Kind == ThreadKindWork
	}
	return false
}

// What dropping or restoring a leftover does, in the sheet's words.
func threadLeftoverLines(t *Thread, verb string) []string {
	switch {
	case verb == ThreadRestore:
		return []string{"Reopen this thread"}
	case t.What == ThreadWhatParkedCall:
		return []string{"Withdraw this action and cancel its request. It can't be restored."}
	case t.What == ThreadWhatJobResult:
		return []string{"Discard this result. Restore within 30 days."}
	}
	return []string{"Discard this list. Restore within 30 days."}
}
