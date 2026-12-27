//go:build !js && (!ios || macos) && !android && !ios_extension && !sidecar_http

package sidecar

import (
	"errors"
	"net/http"
	"testing"
)

// The daemon tells an app of an operator's hold on a network's compute by a reason of its own, and of no other refusal so.
func TestDaemonTellsAnAppOfAComputeHold(t *testing.T) {
	for _, reason := range []string{"hold", "standing", ""} {
		err := error(&ComputeServiceError{Route: "POST /v1/enclaves", Status: http.StatusForbidden, Code: "suspended", Reason: reason})
		data := newDaemonRpcErrorData(err)
		if held := reason == "hold"; errors.Is(err, ErrComputeHold) != held || (data != nil) != held ||
			held && (data.Reason != DaemonReasonComputeHold || !errors.Is(&DaemonRpcError{Message: err.Error(), Data: data}, ErrComputeHold)) {
			t.Errorf("%q: a client of the daemon reads %+v", reason, data)
		}
	}
}
