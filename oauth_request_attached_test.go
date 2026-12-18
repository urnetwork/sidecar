//go:build !ios_extension && !sidecar_http

// Shared by the native connection card and the Worker's refusal test.
package sidecar_test

import (
	"context"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A Google calendar request whose reason the card shows as the agent's.
const testConnectionRequestGoogle = `{"service":"google","features":["calendar"],"reason":"to add the dentist visit to your calendar"}`

// A world whose run has a person attached on device, who is never asked through the ui broker.
func newTestConnectionRequestAttached(t *testing.T, device *sidecar.ConnectDeviceForTest) *sidecar.ServiceWorldForTest {
	t.Helper()
	return sidecar.NewServiceWorldForTest(t, device, &sidecar.ServiceWorldArgsForTest{
		Ask: func(ctx context.Context, request *sidecar.HarnessUiRequest) (*sidecar.HarnessUiResponse, error) {
			t.Errorf("connection_request asked the ui broker: %+v", request)
			return nil, sidecar.ErrHarnessUiNoHandler
		},
	})
}
