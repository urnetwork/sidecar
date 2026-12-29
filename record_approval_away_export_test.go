//go:build !ios_extension

package sidecar

// What an approver's device lists and files while its store gives no answer, for the external suites.
func (self *RecordApprovals) PendingReadForTest() ([]*RecordPendingApproval, error) {
	return self.pendingRead()
}

func (self *RecordApprovals) FileOwnDecisionForTest(request *StoredApprovalRequest, storedSigned []byte) (*RecordEntryRef, error) {
	return self.fileOwnDecision(request, storedSigned)
}
