//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

package fault

import (
	"errors"
	"fmt"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// FS-145's create is rerun (fs145CreateWithRerun) only on the daemon's answer that the incarnation's settings found no
// overlay session to it, wrapped as a step wraps it; every other answer, the settings refused for another reason
// among them, fails the step as it comes.
func TestFs145RerunsOnlyASettingsSendThatFoundNoSession(t *testing.T) {
	unavailable := &sidecar.SubprotocolError{Code: protocol.ErrorCode_ERR_UNAVAILABLE, Reason: sidecar.SubprotocolReasonEncryption}
	notFormed := &sidecar.DaemonRpcError{Code: sidecar.DaemonRpcFailed, Message: fmt.Sprintf("%s: %s", sidecar.ErrCloudEnclaveSettings, unavailable)}
	if !fs145SessionNotFormed(notFormed) {
		t.Errorf("the settings send that found no session is not rerun: %v", notFormed)
	}
	if wrapped := fmt.Errorf("indexer's create once admitted: %w", notFormed); !fs145SessionNotFormed(wrapped) {
		t.Errorf("the wrapped answer is not rerun: %v", wrapped)
	}
	plainUnavailable := &sidecar.SubprotocolError{Code: protocol.ErrorCode_ERR_UNAVAILABLE}
	deadline := &sidecar.SubprotocolError{Code: protocol.ErrorCode_ERR_DEADLINE_EXCEEDED}
	for _, err := range []error{
		nil,
		errors.New(notFormed.Message),
		unavailable,
		&sidecar.DaemonRpcError{Code: sidecar.DaemonRpcTimeout, Message: notFormed.Message},
		&sidecar.DaemonRpcError{Code: sidecar.DaemonRpcFailed, Message: fmt.Sprintf("%s: %s", sidecar.ErrCloudEnclaveSettings, plainUnavailable)},
		&sidecar.DaemonRpcError{Code: sidecar.DaemonRpcFailed, Message: fmt.Sprintf("%s: %s", sidecar.ErrCloudEnclaveSettings, deadline)},
		&sidecar.DaemonRpcError{Code: sidecar.DaemonRpcFailed, Message: fmt.Sprintf("%s: the answer names other bytes", sidecar.ErrCloudEnclaveSettings)},
		&sidecar.DaemonRpcError{Code: sidecar.DaemonRpcFailed, Message: notFormed.Message + ": and more"},
	} {
		if fs145SessionNotFormed(err) {
			t.Errorf("rerun on %v", err)
		}
	}
}
