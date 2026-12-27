//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

// A cloud computer that would be one device more than the plan lets connect at once (owner decision 1515): the broker's
// refusal, what the person reads, and the same through the daemon.
package sidecar

import (
	"errors"
	"net/http"
	"strings"
	"testing"
)

func TestTheBrokersRefusalForWantOfADevice(t *testing.T) {
	const wordMaxByteCount = 64
	for _, status := range []int{http.StatusPaymentRequired, http.StatusConflict} {
		refusal := enclaveRefusal(enclaveCreateRoute, status, []byte(`{"code":"device_limit","limit":4,"used":4}`), wordMaxByteCount)
		full := (*EnclaveDeviceLimitError)(nil)
		if refusal == nil || !errors.As(error(refusal), &full) || full.Limit != 4 || full.Used != 4 {
			t.Fatalf("status %d: %+v, %+v", status, refusal, full)
		}
		if !strings.Contains(full.Error(), "allows 4 at once") {
			t.Errorf("what the person reads: %s", full)
		}
		// an app beside the daemon has the same
		data := daemonRpcReasonOf(errors.Join(ErrSidecarEffectNotDone, refusal))
		again := (*EnclaveDeviceLimitError)(nil)
		if data == nil || data.Reason != DaemonReasonDeviceLimit || !errors.As(error(&DaemonRpcError{Data: data}), &again) || *again != *full {
			t.Errorf("through the daemon: %+v, %+v", data, again)
		}
	}
	for what, refusal := range map[string]*ComputeServiceError{
		"another status":            enclaveRefusal(enclaveCreateRoute, http.StatusForbidden, []byte(`{"code":"device_limit","limit":4,"used":4}`), wordMaxByteCount),
		"a limit below none":        enclaveRefusal(enclaveCreateRoute, http.StatusConflict, []byte(`{"code":"device_limit","limit":-1,"used":4}`), wordMaxByteCount),
		"numbers of another code":   enclaveRefusal(enclaveCreateRoute, http.StatusConflict, []byte(`{"code":"spent","limit":4,"used":4}`), wordMaxByteCount),
		"a read, which starts none": enclaveRefusal("GET /sidecar/enclaves", http.StatusConflict, []byte(`{"code":"device_limit","limit":4,"used":4}`), wordMaxByteCount),
	} {
		if refusal != nil {
			t.Errorf("%s: %+v", what, refusal)
		}
	}
	if full := (*EnclaveDeviceLimitError)(nil); errors.As(error(&ComputeServiceError{Code: "spent"}), &full) {
		t.Error("another refusal names devices")
	}
}
