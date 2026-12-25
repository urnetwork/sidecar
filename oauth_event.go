//go:build !ios_extension && !sidecar_http

// The connection event (DESIGN-COMPUTE §25.11's Events, §7.6; CONN-M13-05): a connection made, a feature added, made
// usable on a device, connected again, rejected, suspended, replaced or removed, or an agent's request waiting, with
// its label, service, account, features and state and a rejection's reason: never a token, a code, a verifier, a
// client secret or an exit. Its fields are the person's own account and the daemon's words, so it taints nothing. Who hears:
//
//	screens  every event raises the Sidecar's connection event, which names nothing: the Connected services screen reads
//	         its rows again (newSidecarConnect, SidecarEventConnection)
//	runs     a service_call refused because its connection is rejected or suspended shows its run the connection card,
//	         registered here with its terminal rendering (ServiceComponent.showEnded)
//
// connectionEvents is the device's broadcast: listeners are called on the emitting goroutine, in the order they were
// added, outside the lock, each with its own copy, so a listener must not block. Safe for concurrent use.

package sidecar

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
)

// A connection of the member's was made, changed, rejected, suspended, replaced or removed on this device: the screens that
// list them read them again. It names none.
const SidecarEventConnection SidecarEventKind = "connection"

// The card's type (§7.6).
const HarnessEventConnection HarnessEventType = "connection"

// What happened to a connection: identifiers.
type ConnectionEventKind string

const (
	// Saved by a sign-in (§25.5).
	ConnectionEventMade ConnectionEventKind = "made"
	// A feature added by a sign-in for the union of scopes (§25.5's Adding a feature).
	ConnectionEventFeatureAdded ConnectionEventKind = "feature_added"
	// Made usable on this device's platform (§25.7's Use on this device).
	ConnectionEventUsedHere ConnectionEventKind = "used_here"
	// Connected again after a rejection, a new generation written; or one given up for a lost refresh serves again, its
	// answer come after all or its token never spent (§25.7).
	ConnectionEventReconnected ConnectionEventKind = "reconnected"
	// A refresh answered invalid_grant, a 401 came back with a fresh token, or a strict refresh's answer was lost.
	ConnectionEventRejected ConnectionEventKind = "rejected"
	// The provider refused URnetwork's client itself (§25.7's Suspended).
	ConnectionEventSuspended ConnectionEventKind = "suspended"
	// Replaced after a lost device (§25.7, CONN-M13-09's).
	ConnectionEventReplaced ConnectionEventKind = "replaced"
	// Disconnected (CONN-M13-09's).
	ConnectionEventRemoved ConnectionEventKind = "removed"
	// An agent's request waiting for the person (CONN-M13-10's connection_request).
	ConnectionEventRequested ConnectionEventKind = "requested"
)

// One connection's event: see the file header.
type ConnectionEvent struct {
	Kind    ConnectionEventKind `json:"kind"`
	Label   string              `json:"label"`
	Service string              `json:"service"`
	// The account's display name, an email or a user principal name.
	Account  string               `json:"account"`
	Features []*ConnectionFeature `json:"features"`
	State    ConnectionState      `json:"state"`
	// A rejection's or a suspension's reason, empty otherwise.
	Reason ConnectionReason `json:"reason,omitempty"`
}

// The event of kind for connection as its record stands: the record's label, service, account, features and state,
// nothing else of it.
func NewConnectionEvent(kind ConnectionEventKind, connection *Connection) *ConnectionEvent {
	event := &ConnectionEvent{Kind: kind, Features: []*ConnectionFeature{}}
	if connection == nil {
		return event
	}
	event.Label = connection.Label
	event.State = connection.State
	event.Reason = connection.Reason
	if connection.Service != nil {
		event.Service = connection.Service.Id
	}
	if connection.Account != nil {
		event.Account = connection.Account.Name
	}
	for _, feature := range connection.Features {
		if feature != nil {
			event.Features = append(event.Features, &ConnectionFeature{Name: feature.Name, On: feature.On})
		}
	}
	return event
}

// A copy sharing nothing.
func (self *ConnectionEvent) clone() *ConnectionEvent {
	clone := *self
	clone.Features = []*ConnectionFeature{}
	for _, feature := range self.Features {
		clone.Features = append(clone.Features, &ConnectionFeature{Name: feature.Name, On: feature.On})
	}
	return &clone
}

// The Harness's connection card for the event (§7.6): its members in the event's order.
func (self *ConnectionEvent) HarnessEvent() (*HarnessEvent, error) {
	event := NewHarnessEvent(HarnessEventConnection)
	for _, member := range []struct {
		name  string
		value any
	}{
		{name: "kind", value: self.Kind},
		{name: "label", value: self.Label},
		{name: "service", value: self.Service},
		{name: "account", value: self.Account},
		{name: "features", value: self.Features},
		{name: "state", value: self.State},
	} {
		if err := event.SetField(member.name, member.value); err != nil {
			return nil, err
		}
	}
	if self.Reason != "" {
		if err := event.SetField("reason", self.Reason); err != nil {
			return nil, err
		}
	}
	return event, nil
}

// The words a terminal shows for each kind.
var connectionEventKindWords = map[ConnectionEventKind]string{
	ConnectionEventMade:         "connected",
	ConnectionEventFeatureAdded: "a feature was added",
	ConnectionEventUsedHere:     "usable on this device",
	ConnectionEventReconnected:  "connected again",
	ConnectionEventRejected:     "rejected: connect again",
	ConnectionEventSuspended:    "suspended by the provider",
	ConnectionEventReplaced:     "replaced",
	ConnectionEventRemoved:      "removed",
	ConnectionEventRequested:    "an agent asks to connect it",
}

// The words a terminal shows for each reason.
var connectionReasonWords = map[ConnectionReason]string{
	ConnectionReasonInvalidGrant:  "the provider ended the grant",
	ConnectionReasonUnauthorized:  "the provider refused a fresh token",
	ConnectionReasonRefreshLost:   "a refresh was cut off, and presenting its token again could end the connection for every device",
	ConnectionReasonClientRefused: "the provider refused URnetwork's app itself",
}

// The card's terminal lines: plain text, every string the record's, sanitized.
func harnessRenderConnection(event *HarnessEvent) ([]string, error) {
	read := &ConnectionEvent{}
	for _, member := range []struct {
		name string
		into any
	}{
		{name: "kind", into: &read.Kind},
		{name: "label", into: &read.Label},
		{name: "service", into: &read.Service},
		{name: "account", into: &read.Account},
		{name: "features", into: &read.Features},
		{name: "state", into: &read.State},
	} {
		if !event.Decode(member.name, member.into) {
			return nil, fmt.Errorf("%w: a connection card without its %s", ErrHarnessEventInvalid, member.name)
		}
	}
	event.Decode("reason", &read.Reason)
	what, ok := connectionEventKindWords[read.Kind]
	if !ok {
		what = string(read.State)
	}
	line := fmt.Sprintf("connection %s (%s, %s): %s", HarnessSanitizeLine(read.Label), HarnessSanitizeLine(read.Service),
		HarnessSanitizeLine(read.Account), what)
	if words, ok := connectionReasonWords[read.Reason]; ok {
		line += ", " + words
	}
	lines := []string{line}
	if 0 < len(read.Features) {
		features := []string{}
		for _, feature := range read.Features {
			if feature == nil {
				continue
			}
			state := "off"
			if feature.On {
				state = "on"
			}
			features = append(features, HarnessSanitizeLine(feature.Name)+" "+state)
		}
		lines = append(lines, "  features: "+strings.Join(features, ", "))
	}
	return lines, nil
}

// Registers the card.
func init() {
	RegisterHarnessEventType(HarnessEventConnection, harnessRenderConnection)
}

// A listener of a device's connection events.
type ConnectionEventListener func(event *ConnectionEvent)

// The device's broadcast of connection events (see the file header).
type connectionEvents struct {
	stateLock sync.Mutex
	nextId    uint64
	listeners map[uint64]ConnectionEventListener
}

// An empty broadcast.
func newConnectionEvents() *connectionEvents {
	return &connectionEvents{listeners: map[uint64]ConnectionEventListener{}}
}

// Adds listener; the answer removes it.
func (self *connectionEvents) add(listener ConnectionEventListener) func() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.nextId += 1
	listenerId := self.nextId
	self.listeners[listenerId] = listener
	return func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.listeners, listenerId)
	}
}

// Hands each listener its own copy of event, outside the lock, in the order they were added.
func (self *connectionEvents) emit(event *ConnectionEvent) {
	if event == nil {
		return
	}
	listeners := func() []ConnectionEventListener {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		listenerIds := slices.Sorted(maps.Keys(self.listeners))
		listeners := []ConnectionEventListener{}
		for _, listenerId := range listenerIds {
			listeners = append(listeners, self.listeners[listenerId])
		}
		return listeners
	}()
	for _, listener := range listeners {
		listener(event.clone())
	}
}

// The event as JSON, the sdk listener's form.
func (self *ConnectionEvent) Json() ([]byte, error) {
	return json.Marshal(self)
}
