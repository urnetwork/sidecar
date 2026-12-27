// What server's own exchange tells a client in ControlId's name, held to its fields (§22.7's CC2; R-PROTO-8; §6.8's
// exposure). CC2 lets a frame from ControlId pass in the clear, and connect's resident sends more there than a push's
// hint: the messages of its own transport, which it makes of what the platform itself keeps. Each is decoded here, and
// may hold nothing but its fields, each in the form its field is for. The needles are looked for in it besides.
//
// The messages are the ones that server/connect's residents build, and no others: a message that the exchange begins to
// send, or a field that connect gives one of these, is a finding until it stands here.

package sidecartest

import (
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/connect/protocol"
)

// The header an ingress names a client's address in, as server/session's ResolveClientAddress reads it.
const exchangeForwardedForHeader = "X-UR-Forwarded-For"

// The transport messages of a resident, each with what decodes it and where server/connect builds it.
func exchangeControlMessages() map[protocol.MessageType]func() proto.Message {
	return map[protocol.MessageType]func() proto.Message{
		// stream_authorization.go: the streams the client is an end or a hop of, and the lease of each
		protocol.MessageType_TransferStreamReset:         func() proto.Message { return &protocol.StreamReset{} },
		protocol.MessageType_TransferStreamOpen:          func() proto.Message { return &protocol.StreamOpen{} },
		protocol.MessageType_TransferStreamClose:         func() proto.Message { return &protocol.StreamClose{} },
		protocol.MessageType_TransferStreamAuthorization: func() proto.Message { return &protocol.StreamAuthorization{} },
		// resident_observed_addresses.go: where the client's own connections come from
		protocol.MessageType_TransferObservedAddresses: func() proto.Message { return &protocol.ObservedAddresses{} },
		// session_notifications.go: the revision of the network's sessions, which the client then asks api for
		protocol.MessageType_TransferNetworkSessionsChanged: func() proto.Message { return &protocol.NetworkSessionsChanged{} },
		// resident.go's handleNetworkPeerEvent: the network's connected clients, as each registered itself
		protocol.MessageType_TransferNetworkPeersReset:  func() proto.Message { return &protocol.NetworkPeersReset{} },
		protocol.MessageType_TransferNetworkPeersUpdate: func() proto.Message { return &protocol.NetworkPeersUpdate{} },
		// resident_move.go, and resident.go's sendResidentMigrate: when the client is to connect again, and to which host
		protocol.MessageType_TransferResidentMigrate: func() proto.Message { return &protocol.ResidentMigrate{} },
		// client_close.go: the contracts and the peers whose sequences the client is to end
		protocol.MessageType_TransferCloseSequences: func() proto.Message { return &protocol.CloseSequences{} },
	}
}

// Why a field's value is not in the form the field is for, or empty.
type exchangeControlForm func(value protoreflect.Value) string

// Every field of those messages, by its message's name and its own. isOwnAddress says whether the client's connections
// come from an address.
func (self *PrivacyCapture) exchangeControlForms(isOwnAddress func(address netip.Addr) bool) map[string]exchangeControlForm {
	id := func(value protoreflect.Value) string {
		if len(value.Bytes()) != 16 {
			return fmt.Sprintf("%d bytes, where an id has 16", len(value.Bytes()))
		}
		return ""
	}
	address := func(value protoreflect.Value) string {
		if _, ok := netip.AddrFromSlice(value.Bytes()); !ok {
			return fmt.Sprintf("%d bytes, which are no address", len(value.Bytes()))
		}
		return ""
	}
	ownAddress := func(value protoreflect.Value) string {
		if reason := address(value); reason != "" {
			return reason
		}
		if own, _ := netip.AddrFromSlice(value.Bytes()); !isOwnAddress(own.Unmap()) {
			return fmt.Sprintf("the address %s, which no connection of the client's comes from", own)
		}
		return ""
	}
	// a time, a lease, a count or a flag, which has no room for a word
	number := func(value protoreflect.Value) string { return "" }
	generation := func(value protoreflect.Value) string {
		if _, err := connect.ParseId(value.String()); err != nil {
			return "words where a generation's id stands"
		}
		return ""
	}
	// what the client registered at api of itself
	registered := func(value protoreflect.Value) string {
		text := value.String()
		switch {
		case self.settings.PeerTextMaxByteCount < len(text):
			return fmt.Sprintf("%d bytes of text, past the %d a client registers", len(text), self.settings.PeerTextMaxByteCount)
		case !utf8.ValidString(text) || strings.ContainsFunc(text, func(r rune) bool { return !unicode.IsPrint(r) }):
			return "text that is not one printed line"
		}
		return ""
	}
	enum := func(names map[int32]string) exchangeControlForm {
		return func(value protoreflect.Value) string {
			if _, ok := names[int32(value.Enum())]; !ok {
				return fmt.Sprintf("the value %d, which connect does not define", value.Enum())
			}
			return ""
		}
	}
	return map[string]exchangeControlForm{
		"StreamOpen.stream_id":                          id,
		"StreamOpen.source_id":                          id,
		"StreamOpen.destination_id":                     id,
		"StreamOpen.authorization_generation":           id,
		"StreamOpen.authorization_lease_millis":         number,
		"StreamOpen.authorization_deadline_unix_millis": number,
		"StreamOpen.path_has_intermediaries":            number,
		"StreamClose.stream_id":                         id,
		"StreamClose.authorization_generation":          id,
		"StreamAuthorization.stream_id":                 id,
		"StreamAuthorization.authorization_generation":  id,
		"StreamAuthorization.lease_millis":              number,
		"StreamAuthorization.retired":                   number,
		"StreamAuthorization.clock_id":                  id,
		"StreamAuthorization.clock_unix_millis":         number,
		"StreamAuthorization.deadline_unix_millis":      number,
		"ObservedAddresses.addresses":                   ownAddress,
		"NetworkSessionsChanged.generation":             generation,
		"NetworkSessionsChanged.event_id":               number,
		"NetworkPeer.client_id":                         id,
		"NetworkPeer.provide_modes":                     enum(protocol.ProvideMode_name),
		"NetworkPeer.principal":                         registered,
		"NetworkPeer.roles":                             registered,
		"NetworkPeer.device_name":                       registered,
		"NetworkPeer.device_spec":                       registered,
		"NetworkPeer.disconnect_time":                   number,
		"ResidentMigrate.migrate_time":                  number,
		"ResidentMigrate.move_id":                       id,
		"ResidentMigrate.kind":                          enum(protocol.ResidentMoveKind_name),
		"ResidentMigrate.close_time":                    number,
		"ResidentMigrate.prefer_duration":               number,
		"ResidentMoveTarget.ip":                         address,
		"CloseSequences.contract_ids":                   id,
		"CloseSequences.peer_ids":                       id,
	}
}

// Why one frame from ControlId through server's exchange is more than a push's hint fields or a transport message's own,
// or empty.
func (self *PrivacyCapture) exchangeControlReason(frame *protocol.Frame, isOwnAddress func(address netip.Addr) bool) string {
	newMessage, ok := exchangeControlMessages()[frame.MessageType]
	if !ok {
		return pushFrameReason(frame)
	}
	message := newMessage()
	if err := proto.Unmarshal(frame.MessageBytes, message); err != nil {
		return fmt.Sprintf("a ControlId %s that does not parse: %v", frame.MessageType, err)
	}
	if unknownFields(message.ProtoReflect()) {
		return fmt.Sprintf("a ControlId %s carrying fields its message does not define", frame.MessageType)
	}
	if reason := controlFieldReason(message.ProtoReflect(), self.exchangeControlForms(isOwnAddress)); reason != "" {
		return fmt.Sprintf("a ControlId %s whose %s", frame.MessageType, reason)
	}
	return ""
}

// Why a field of message, or of one it holds, is not in its form, or empty.
func controlFieldReason(message protoreflect.Message, forms map[string]exchangeControlForm) string {
	reason := ""
	message.Range(func(field protoreflect.FieldDescriptor, value protoreflect.Value) bool {
		name := string(field.Parent().Name()) + "." + string(field.Name())
		check := func(value protoreflect.Value) string {
			if field.Message() != nil {
				return controlFieldReason(value.Message(), forms)
			}
			form := forms[name]
			if form == nil {
				return name + " is no field that a resident sets"
			}
			if why := form(value); why != "" {
				return name + " holds " + why
			}
			return ""
		}
		if field.IsList() {
			for index := range value.List().Len() {
				if reason = check(value.List().Get(index)); reason != "" {
					return false
				}
			}
			return true
		}
		reason = check(value)
		return reason == ""
	})
	return reason
}

// Where a request's client connects from, as the exchange takes it: the one address the ingress names, else the peer's.
func exchangeClientAddress(request *http.Request) netip.Addr {
	texts := []string{request.RemoteAddr}
	if forwarded := request.Header.Values(exchangeForwardedForHeader); len(forwarded) == 1 {
		texts = []string{strings.TrimSpace(forwarded[0]), request.RemoteAddr}
	}
	for _, text := range texts {
		if addressPort, err := netip.ParseAddrPort(text); err == nil {
			return addressPort.Addr().Unmap()
		}
	}
	return netip.Addr{}
}

// Keeps address as one that clientId's connections to the exchange come from.
func (self *PrivacyCapture) addExchangeAddress(clientId connect.Id, address netip.Addr) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.exchangeAddresses == nil {
		self.exchangeAddresses = map[connect.Id][]netip.Addr{}
	}
	if !slices.Contains(self.exchangeAddresses[clientId], address) {
		self.exchangeAddresses[clientId] = append(self.exchangeAddresses[clientId], address)
	}
}

// Whether a connection of clientId's to the exchange came from address.
func (self *PrivacyCapture) isExchangeAddress(clientId connect.Id, address netip.Addr) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Contains(self.exchangeAddresses[clientId], address)
}
