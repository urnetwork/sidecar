//go:build sidecar_http && !ios_extension

package sidecar

// The read-only HTTP leg has no support log.
func (*Sidecar) logMemberPageAdmission(error, bool) {}

// Records nothing on the read-only HTTP leg.
func (*Sidecar) logPageApprovalDecision(error, bool) {}
