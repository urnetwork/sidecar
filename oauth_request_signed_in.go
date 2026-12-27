//go:build !ios_extension && !sidecar_http

// The card of a connection_request (oauth_request.go) that ends with the person's sign-in: they were asked to connect a
// service, and did so on this device. A sign-in begins with their confirmed act alone (ConnectArgs.Origin), so it is the
// answer, checked as one that is pressed: the card's service, the connection it names, and every feature it asks.
// The agent learns the label, as from any connected answer.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
)

// The cards waiting for service, in their ids' order.
func (self *connectionRequests) ofService(service string) []*connectionRequestPending {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	pendings := []*connectionRequestPending{}
	for _, pending := range self.idPendings {
		if pending.card.Service == service {
			pendings = append(pendings, pending)
		}
	}
	slices.SortFunc(pendings, func(a *connectionRequestPending, b *connectionRequestPending) int {
		return strings.Compare(a.card.RequestId, b.card.RequestId)
	})
	return pendings
}

// Answers each waiting card that event's sign-in gives what it asks for. One that asks for more keeps waiting.
func (self *ServiceComponent) answerSignedIn(ctx context.Context, event *ConnectionEvent) {
	switch event.Kind {
	case ConnectionEventMade, ConnectionEventFeatureAdded, ConnectionEventUsedHere, ConnectionEventReconnected, ConnectionEventReplaced:
	default:
		return
	}
	for _, pending := range self.requests.ofService(event.Service) {
		if pending.card.Connection != "" && pending.card.Connection != event.Label {
			continue
		}
		err := self.AnswerConnectionRequest(ctx, SidecarActConfirmed, pending.card.RequestId,
			&ConnectionRequestAnswer{Answer: ConnectionRequestConnected, Label: event.Label})
		if err != nil && !errors.Is(err, ErrConnectionRequestAnswer) && !errors.Is(err, ErrConnectionRequestNotFound) {
			self.log.Errorf("[connections]a sign-in did not answer the request it was made for: %v", err)
		}
	}
}

// The listener of this Sidecar's connector. The service component constructs after it, so it is found at each event.
func (self *Sidecar) answerConnectionRequests(event *ConnectionEvent) {
	if component, err := self.ServiceComponent(); err == nil {
		component.answerSignedIn(self.ctx, event)
	}
}
