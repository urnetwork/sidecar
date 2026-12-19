//go:build !ios_extension && !sidecar_http

// The delivery check (§49). A verdict never grants permission to an outward
// call. Even a pass leaves the call's existing approval and spend gates in
// force. A malformed reply cannot manufacture a person's override prompt.
package sidecar

import "encoding/json"

// On a retry only. The run's taint stays as it was at review. The quoted
// findings have no authority and cannot close their own fence.
func (self *HarnessReview) retryText() string {
	if self == nil || self.Verdict.Pass {
		return ""
	}
	reasons, err := json.Marshal(self.Verdict.Reasons)
	if err != nil {
		return ""
	}
	return HarnessUntrustedText("reviewer "+self.Model, string(reasons))
}
