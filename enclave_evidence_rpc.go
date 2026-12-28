//go:build !ios_extension && !sidecar_http

// EVIDENCE on the incarnation's verified overlay RPC (DESIGN-COMPUTE §11.6, §11.10).
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"sync/atomic"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The role's current health, as seen by the daemon.
type EnclaveReadiness struct {
	HarnessServing bool
	CardsTakenOver bool
	// It may listen for the network's mail, and the mail edge has it. In a Team that begins before its 24 hours are over.
	MailReceiverUp bool
	SearchUp       bool
	// The mail edge gives it streams now, its key being live. No part of what makes a start ready.
	MailReceiving bool
}

// What binds the EVIDENCE server to one boot and its quote and authorization sources.
type EnclaveEvidenceServerArgs struct {
	room      bool
	Bootstrap []byte
	// Formats defaults to DefaultEnclaveFormatSettings.
	Formats *EnclaveFormatSettings
	// Quote takes a caller nonce, as EnclaveGuest.Evidence does. Each invocation must use the current guest's keys.
	Quote func(context.Context, []byte) (*protocol.EnclaveEvidenceAnswer, error)
	// Authorize checks the authenticated peer at the current verified state.
	Authorize func(Id) bool
	// Readiness may be nil while the daemon is joining.
	Readiness func() EnclaveReadiness
	// What an agents' incarnation reports of its offline input to peerId, which asked for it: no report to any but a
	// device of its sponsor's. Nil never reports.
	OfflineInput func(peerId Id) protocol.EnclaveOfflineInput
	// What an agents' incarnation says of its egress to peerId, which asked for it, with the same bounds.
	Egress func(peerId Id) *EnclaveEgressReport
}

// Attaches the same incarnation's EVIDENCE handler to successive client generations.
type EnclaveEvidenceServer struct {
	room      bool
	bootstrap []byte
	role      protocol.EnclaveRole
	formats   EnclaveFormatSettings
	quote     func(context.Context, []byte) (*protocol.EnclaveEvidenceAnswer, error)
	authorize func(Id) bool
	readiness func() EnclaveReadiness
	offline   func(peerId Id) protocol.EnclaveOfflineInput
	egress    func(peerId Id) *EnclaveEgressReport
	closed    atomic.Bool
}

// Takes the exact measured B that the guest read at boot.
func NewEnclaveEvidenceServer(args *EnclaveEvidenceServerArgs) (*EnclaveEvidenceServer, error) {
	if args == nil || args.Quote == nil || args.Authorize == nil {
		return nil, ErrEnclaveEvidenceInvalid
	}
	formats := args.Formats
	if formats == nil {
		formats = DefaultEnclaveFormatSettings()
	}
	bootstrap, err := ParseEnclaveBootstrap(args.Bootstrap, formats)
	if err != nil {
		return nil, err
	}
	return &EnclaveEvidenceServer{
		room:      args.room && bootstrap.GetCloud() == "",
		bootstrap: bytes.Clone(args.Bootstrap), role: bootstrap.GetRole(), formats: *formats,
		quote: args.Quote, authorize: args.Authorize, readiness: args.Readiness, offline: args.OfflineInput, egress: args.Egress,
	}, nil
}

// The Sidecar component that serves EVIDENCE.
func (self *EnclaveEvidenceServer) Name() string {
	return "enclave-evidence"
}

// Serves the incarnation's EVIDENCE on this verified peer dispatcher until the generation ends.
func (self *EnclaveEvidenceServer) Attach(env *SidecarEnv) error {
	if env.Subprotocol == nil || self.closed.Load() {
		return ErrEnclaveEvidenceInvalid
	}
	remove, err := env.Subprotocol.Handle(protocol.MessageType_EVIDENCE, self.handle, nil)
	if err != nil {
		return err
	}
	context.AfterFunc(env.Ctx, remove)
	return nil
}

// Stops answering EVIDENCE, including requests whose quotes are still in progress.
func (self *EnclaveEvidenceServer) Close() {
	self.closed.Store(true)
}

// Validates the requester and the nonce before using the quote interface.
func (self *EnclaveEvidenceServer) handle(ctx context.Context, request *SubprotocolRequest) ([]byte, error) {
	if self.closed.Load() {
		return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_UNAVAILABLE}
	}
	if request == nil || request.Peer == nil || request.Peer.Admission == nil ||
		!self.authorize(request.Peer.SidecarId) {
		return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_PERMISSION_DENIED}
	}
	evidenceRequest := &protocol.EnclaveEvidenceRequest{}
	// The bytes field has only a tag and a length in addition to its nonce, each flag a tag and a byte.
	if len(request.Body) > protowire.SizeTag(1)+protowire.SizeBytes(self.formats.NonceByteCount)+
		protowire.SizeTag(2)+protowire.SizeVarint(1)+protowire.SizeTag(3)+protowire.SizeVarint(1) ||
		proto.Unmarshal(request.Body, evidenceRequest) != nil ||
		len(evidenceRequest.ProtoReflect().GetUnknown()) != 0 ||
		CheckEnclaveEvidenceRequest(evidenceRequest, &self.formats) != nil {
		return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_INVALID_ARGUMENT}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	answer, err := self.quote(ctx, evidenceRequest.GetNonce())
	if errors.Is(err, ErrEnclaveGuestNonce) {
		return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_INVALID_ARGUMENT}
	}
	if err != nil {
		return nil, err
	}
	result := &protocol.EnclaveEvidenceResult{Answer: answer, Bootstrap: self.bootstrap}
	if self.room {
		if !enclaveRoomAnswer(answer, false) {
			return nil, ErrEnclaveEvidenceInvalid
		}
	} else if _, err := CheckEnclaveEvidenceResult(result, &self.formats); err != nil {
		return nil, err
	}
	if self.readiness != nil {
		health := self.readiness()
		switch self.role {
		case protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS:
			result.HarnessServing = health.HarnessServing
			result.CardsTakenOver = health.CardsTakenOver
		case protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER:
			result.MailReceiverUp = health.MailReceiverUp
			result.SearchUp = health.SearchUp
			result.MailReceiving = health.MailReceiverUp && health.MailReceiving
		}
	}
	if evidenceRequest.GetOfflineInput() && self.offline != nil && self.role == protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS {
		result.OfflineInput = self.offline(request.Peer.SidecarId)
	}
	if evidenceRequest.GetEgress() && self.egress != nil && self.role == protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS {
		result.Egress = self.egress(request.Peer.SidecarId).wire()
	}
	if self.closed.Load() {
		return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_UNAVAILABLE}
	}
	if !self.authorize(request.Peer.SidecarId) {
		return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_PERMISSION_DENIED}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return proto.MarshalOptions{Deterministic: true}.Marshal(result)
}
