//go:build !ios_extension && !sidecar_http

package sidecar

import "sync"

// An opaque handle kept only by the current parked call or MCP session.
// Copies of a handle share one spend and one terminal state.
type EnclaveToolPending struct {
	launch *enclaveToolInvocation
}

// Pin the first review, account and invocation before the first filing.
// Retain the private request bytes only in memory for the wait.
type enclaveToolInvocation struct {
	lock              sync.Mutex
	closed            bool
	id                Id
	request           []byte
	canonical         []byte
	gate              *ApprovalGate
	launch            *EnclaveLauncher
	scope             *MemberTeamScope
	run, agent, vault Id
	tainted           bool
	reasons           []RunTaintReason
	proposal          string
	spec              EnclaveLaunchSpec
	review            EnclaveLaunchReview
	writer            Id
	version           uint64
	disclosure        uint32
}
