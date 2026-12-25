//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

// A state whose rows don't say what a sidecar held in a log before the positions it keeps: an entry from there is shown
// as not checked. A stand-in without rows refuses it.
type testRecordUnsaidPast struct {
	RecordAuthView
}

func (self *testRecordUnsaidPast) vaultRightAt(logId Id, sidecarId Id, position uint64) recordPastRight {
	return recordPastRight{}
}

func (self *testRecordUnsaidPast) ownVault(logId Id, sidecarId Id) recordPastAnswer {
	return recordPastUnknown
}

func NewRecordUnsaidPastForTest(view RecordAuthView) RecordAuthView {
	return &testRecordUnsaidPast{RecordAuthView: view}
}
