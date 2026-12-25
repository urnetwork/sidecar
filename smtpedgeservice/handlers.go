// What the engine takes on a platform client's dispatcher, besides the ur/smtpedge streams its listener serves
// (splice.go): SMTP_OUTCOME's NO_REPLY envelope (outcome.go). A send's parts and SHTS come on its own stream
// (proof_stream.go; owner decision 1214), so no RPC reaches a connection.

package smtpedgeservice

import (
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// The edge serves ticketed opens, cancellations and outcomes. Its listener verifies the ticket, and an outcome counts
// only from the authenticated client that dialed its send.
func Inbound(inbound sidecar.SubprotocolInbound) bool {
	switch inbound.MessageType {
	case protocol.MessageType_STREAM_OPEN:
		return !inbound.Response && inbound.StreamId != 0
	case protocol.MessageType_SMTP_OUTCOME, protocol.MessageType_CANCEL:
		return !inbound.Response && inbound.StreamId == 0
	default:
		return sidecar.EdgeDialInbound(inbound)
	}
}

// Registers the engine's function on subprotocol, one platform client's dispatcher in the edge role. remove takes it
// away.
func (self *SmtpEdgeService) registerHandlers(subprotocol *sidecar.Subprotocol) (remove func(), err error) {
	return subprotocol.HandleNoReply(protocol.MessageType_SMTP_OUTCOME, self.handleOutcome)
}
