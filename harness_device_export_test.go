//go:build !ios_extension && !sidecar_http && !js

// Bridge the external journal fixtures to the receiver after the SSH
// handshake. The member's vault and both consent checks remain real.
package sidecar

import "context"

// Re-encode the actual selectors and run the journal stage without a socket.
func (self *SessionContinue) ReceiveDeviceContinuationForTest(ctx context.Context, review HarnessDeviceReview, store SidecarStore, available func() bool) (*SessionContinued, error) {
	stamp, err := review.stamp()
	if err != nil {
		return nil, err
	}
	cmd, err := harnessContinueSelectors(stamp, review.Plan, review.AgentName)
	if err != nil {
		return nil, err
	}
	data, err := cmd.MarshalJSON()
	if err != nil {
		return nil, err
	}
	received, _, err := ParseHarnessRpcCommand(data)
	if err != nil {
		return nil, err
	}
	received.Origin = &HarnessOrigin{Kind: HarnessOriginPerson}
	spec, id, err := harnessReadContinuation(received, harnessDeviceContinuePrefix)
	if err != nil {
		return nil, err
	}
	return self.receiveDeviceContinuation(ctx, review.Target, spec, id, received.Id, store, func() bool {
		return available() && self.deviceReaders(review.Target, review.Target.Device)
	})
}
