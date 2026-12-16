//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The continuation conversion harnessSessionJournal.sessionNodeOf makes of a continued run's first node: the root keeps
// its item and drops its Pi parent, which the body's parent link names instead.
func ProgramContinuationRootForTest(entry *HarnessPiEntry) *HarnessPiEntry {
	root := entry.Clone()
	root.object.remove("parentId")
	return root
}
