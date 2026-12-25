//go:build !ios_extension

// Equality of one app delivery card at presentation and at decision.
// A binding never grants permission, replaces presence or signs an effect.
package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// QD-2159. Every id and digest has a fixed byte width. The host and
// channel are specific to this check, independent of their enum numbers.
type deliveryCardIdentity struct {
	host, channel, taint                 byte
	network, member, sidecar, client     Id
	generation                           uint64
	log, entry, requester, approval, run Id
	request, payload                     [sha256.Size]byte
}

// No string formatting, locale or daemon presentation affects these bytes.
func (self *deliveryCardIdentity) binding() string {
	encoded := []byte("urnetwork/app/delivery-review/v1\x00")
	encoded = append(encoded, self.host, self.channel, self.taint)
	for _, id := range []Id{self.network, self.member, self.sidecar, self.client} {
		if id == (Id{}) {
			return ""
		}
		encoded = append(encoded, id[:]...)
	}
	encoded = binary.BigEndian.AppendUint64(encoded, self.generation)
	for _, id := range []Id{self.log, self.entry, self.requester, self.approval, self.run} {
		if id == (Id{}) {
			return ""
		}
		encoded = append(encoded, id[:]...)
	}
	encoded = append(encoded, self.request[:]...)
	encoded = append(encoded, self.payload[:]...)
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:])
}

// Reopen the immutable request, retaining the actual signed payload and
// verified host, rather than trusting a caller's model of the card.
func (self *ApprovalApprover) deliveryBinding(waiting *RecordPendingApproval, render *ApprovalRender, identity *SidecarIdentity, own *AclSidecar, channel protocol.ApprovalChannel) string {
	if self.sidecar == nil || self.sidecar.clock == nil || waiting == nil || waiting.Refused != nil || waiting.Request == nil ||
		render == nil || render.Kind != SidecarActionDeliveryReview || render.Compute == nil || !render.Whole() ||
		render.Template || render.Uses != 1 || identity == nil || identity.Generation <= 0 || own == nil || !approvalHostApp(self.host) {
		return ""
	}
	request, err := ParseStoredApprovalRequest(waiting.Request.Bytes)
	if err != nil || waiting.Request.Action == nil || !proto.Equal(request.Request, waiting.Request.Request) ||
		!proto.Equal(request.Action.Action, waiting.Request.Action.Action) || !bytes.Equal(request.Action.Bytes, waiting.Request.Action.Bytes) ||
		SidecarActionKind(request.Action.Action.GetKind()) != render.Kind || request.ApprovalId() != render.ApprovalId ||
		recordIdOf(request.Request.GetRequesterSidecarId()) != render.RequesterSidecarId || recordIdOf(request.Request.GetRunId()) != render.RunId ||
		request.Request.GetTainted() != render.Tainted || waiting.WriterSidecarId != render.RequesterSidecarId {
		return ""
	}
	review, err := parseDeliveryReviewAction(request.Action.Action.GetDeviceAction())
	now := self.sidecar.clock.Now().UnixMilli()
	if err != nil || review.RunId != render.RunId || now < review.CreatedMillis || now >= review.ExpiresMillis ||
		now >= request.Request.GetNotAfterMillis() || request.Request.GetNotAfterMillis() > review.ExpiresMillis {
		return ""
	}
	proof := deliveryCardIdentity{host: 1, channel: 1, network: identity.NetworkId, member: own.MemberId, sidecar: identity.SidecarId,
		client: identity.ClientId, generation: uint64(identity.Generation), log: waiting.LogId, entry: waiting.EntryId,
		requester: render.RequesterSidecarId, approval: render.ApprovalId, run: render.RunId, request: request.Sha256(), payload: request.Action.PayloadSha256()}
	if self.host == ApprovalHostAppRemote {
		proof.host = 2
	}
	ownRequest := render.RequesterSidecarId == identity.SidecarId
	switch {
	case channel == ApprovalChannelUnlock && self.host == ApprovalHostAppRemote && ownRequest:
		// the app shows the card by it, and approves by the review that an unlock takes (record_approval_unlock.go)
		proof.channel = 3
	case channel == protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE && self.host == ApprovalHostAppRemote && ownRequest:
		// the same, with a key held here after the unlock (record_approval_key.go)
		proof.channel = 4
	case channel != ApprovalHostChannel(self.host, ownRequest):
		return ""
	case channel == protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE && self.host == ApprovalHostAppLocal:
		proof.channel = 2
	case channel != protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE:
		return ""
	}
	if waiting.Flagged || render.Tainted {
		proof.taint = 1
	}
	return proof.binding()
}
