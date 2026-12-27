//go:build sidecar_testhooks

// An approver of an earlier release, for the end-to-end tests: the production parse, given the CanonicalAction versions
// that release knows (record_hash.go's parseStoredApprovalRequest).

package sidecar

// ParseStoredApprovalRequest as a build that knows the versions known answers for parses it.
func ParseStoredApprovalRequestForTest(stored []byte, known func(version uint32) bool) (*StoredApprovalRequest, error) {
	return parseStoredApprovalRequest(stored, known)
}
