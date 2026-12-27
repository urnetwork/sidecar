//go:build !ios_extension && !sidecar_http

package sidecar

import "context"

// Answers the cards of world's component as a Sidecar's own connector does, until the answer is called.
func (self *ServiceWorldForTest) AnswerSignIns(ctx context.Context) func() {
	return self.Device.Connector.AddConnectionListener(func(event *ConnectionEvent) { self.Component.answerSignedIn(ctx, event) })
}
