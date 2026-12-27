//go:build !ios_extension && !sidecar_http

// How far a device of the network has read the log and its repositories, asked by an Owner's device before it opens the
// storage of a restarted enclave (enclave_store_reopen_device.go), so that a disk older than what any of the person's
// devices saw is found. It is an ENCLAVE_STORE_LOOK with read, over the devices' verified sessions, since the network's
// storage is closed meanwhile. The answer names repositories by their ids, and goes to an Owner's consented device alone.
package sidecar

import (
	"context"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// This device's own answer, nil where it runs none (enclave_store_reopen_device.go).
var enclaveStoreOwnRead func(sidecar *Sidecar) (*protocol.EnclaveStoreLookResult, error)

// This device's upkeep of its copy of the holder's record, run by the storage's own pass (storage_join.go); nil in a
// build without the cloud's wizard (enclave_store_reopen_kept.go).
var enclaveHolderPass func(ctx context.Context, sidecar *Sidecar)

// Serves the question on this generation's verified peers until it ends.
func (self *Sidecar) attachEnclaveStoreRead(env *SidecarEnv) error {
	if env.Subprotocol == nil || enclaveStoreOwnRead == nil {
		return nil
	}
	remove, err := env.Subprotocol.Handle(protocol.MessageType_ENCLAVE_STORE_LOOK, func(ctx context.Context, request *SubprotocolRequest) ([]byte, error) {
		denied := &SubprotocolError{Code: protocol.ErrorCode_ERR_PERMISSION_DENIED}
		if request == nil || request.Peer == nil || request.Peer.Restricted || request.Peer.Admission == nil {
			return nil, denied
		}
		look := &protocol.EnclaveStoreLook{}
		if proto.Unmarshal(request.Body, look) != nil || !proto.Equal(look, &protocol.EnclaveStoreLook{Read: true}) {
			return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_INVALID_ARGUMENT}
		}
		state, err := self.verifiedConfigState()
		if err != nil {
			return nil, err
		}
		if !state.OwnersConsentedDevice(request.Peer.SidecarId, self.clock.Now()) {
			return nil, denied
		}
		result, err := enclaveStoreOwnRead(self)
		if err != nil {
			return nil, err
		}
		return proto.MarshalOptions{Deterministic: true}.Marshal(result)
	}, nil)
	if err != nil {
		return err
	}
	context.AfterFunc(env.Ctx, remove)
	return nil
}

// Asks sidecarId how far it has read.
func (self *Sidecar) askEnclaveStoreRead(ctx context.Context, sidecarId Id) (*protocol.EnclaveStoreLookResult, error) {
	dispatcher := self.runningSubprotocol()
	if dispatcher == nil {
		return nil, ErrListenersAskUnavailable
	}
	clientId, err := self.listenersHostClient(ctx, dispatcher, sidecarId)
	if err != nil {
		return nil, err
	}
	peer, err := (&subprotocolSocketOpener{subprotocol: dispatcher}).verify(ctx, clientId)
	if err != nil {
		return nil, err
	}
	if peer == nil || peer.Restricted || peer.Admission == nil || peer.SidecarId != sidecarId {
		return nil, errListenersAskPeer
	}
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.EnclaveStoreLook{Read: true})
	if err != nil {
		return nil, err
	}
	answer, err := dispatcher.Call(ctx, clientId, protocol.MessageType_ENCLAVE_STORE_LOOK, body, nil)
	if err != nil {
		return nil, err
	}
	if after, ok := dispatcher.PeerIdentity(clientId); !ok || !samePeerIdentity(peer, after) {
		return nil, errListenersAskPeer
	}
	result := &protocol.EnclaveStoreLookResult{}
	if err := proto.Unmarshal(answer, result); err != nil {
		return nil, err
	}
	return result, nil
}
