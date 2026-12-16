//go:build !sidecar_http && !ios_extension

// Private receiver observations for the socket carrying evs/store HTTP/1.1.
// Neither the in-process pipe nor a hint stream participates.
package sidecar

import (
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// Called before publication at both ends. Require the ordinary dial's exact
// StoreOpen header in early data. A split header or an early HTTP suffix leaves
// the carrier of the first HTTP interval unproved. Never retain the header.
func newStorageHttpDelivery(stream *SubprotocolStream, earlyData []byte) *streamDelivery {
	label, name, _ := strings.Cut(stream.target, ":")
	if stream.edge || stream.identity == nil || label == "" || name != SocketStoreName ||
		len(earlyData) != 2 || earlyData[0] != storeOpenWireVersion ||
		earlyData[1] != byte(protocol.StoreOpenKind_STORE_OPEN_HTTP) {
		return nil
	}
	first := stream.state.receivedOffset
	return &streamDelivery{firstOffset: first, runOffset: first}
}

// Access through an admitted store socket. The holder reads requests starting
// after StoreOpen, the dialer reads responses starting at zero. Require the
// corresponding socket wrapper and stream role before taking the local cut.
func (self *SocketConn) storageHttpCut(offset uint64) (streamDeliveryCut, bool) {
	stream := self.storageHttpStream()
	if stream == nil {
		return streamDeliveryCut{}, false
	}
	return stream.deliveryCut(offset)
}

// Resolve the admitted socket without retaining its ticket.
func (self *SocketConn) storageHttpStream() *SubprotocolStream {
	if self == nil || self.ticket.GetName() != SocketStoreName || len(self.ticket.GetNameToken()) != 0 {
		return nil
	}
	transport := self.stream
	role := streamRoleOpener
	if listener, ok := transport.(*socketListenerStream); ok {
		if listener == nil {
			return nil
		}
		transport = listener.stream
		role = streamRoleAcceptor
	}
	socket, ok := transport.(*subprotocolSocketStream)
	if !ok || socket == nil || socket.stream == nil || socket.stream.state.role != role {
		return nil
	}
	return socket.stream
}
