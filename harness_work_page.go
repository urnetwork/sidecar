//go:build !ios_extension && !js && !sidecar_http

package sidecar

// Earlier goals from newest to oldest, and the cursor for another page.
type HarnessWorkEarlierReply struct {
	Goals      []*AgentWorkSnapshot `json:"goals"`
	NextBefore uint64               `json:"next_before,omitempty"`
}
