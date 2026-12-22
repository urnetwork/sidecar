//go:build !ios_extension && !sidecar_http

// Deterministic C3 requests on the device's authenticated compute leg.
package sidecar

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"strconv"

	"github.com/urnetwork/sidecar/protocol"
	"google.golang.org/protobuf/proto"
)

// The same unpadded key format as the other approval-gated routes.
func enclaveWireKey(key []byte) string { return base64.RawURLEncoding.EncodeToString(key) }

// Admit one exact encoding. Re-marshalling after unknown field removal
// rejects nested unknowns as well as duplicate or nonminimal fields.
func enclaveReadCanonical(raw []byte, to proto.Message) bool {
	if (proto.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(raw, to) != nil {
		return false
	}
	canonical, err := proto.MarshalOptions{Deterministic: true}.Marshal(to)
	return err == nil && bytes.Equal(raw, canonical)
}

// QD-1808's own-state response is a projection of EnclaveView. An
// older full response still needs its embedded subject checked.
func (self *EnclaveClient) incarnationState(ctx context.Context, id Id) (*protocol.EnclaveView, error) {
	raw, err := self.send(ctx, enclaveViewRoute, http.MethodGet, enclaveViewPath+EvsKeyId(id), nil, "", nil, 0)
	if err != nil {
		return nil, err
	}
	v := &protocol.EnclaveView{}
	if !enclaveReadCanonical(raw, v) || v.Incarnation == 0 || v.State < protocol.EnclaveState_ENCLAVE_STATE_REQUESTED || v.State > protocol.EnclaveState_ENCLAVE_STATE_FAILED {
		return nil, ErrComputeServiceAnswer
	}
	projected := &protocol.EnclaveView{State: v.State, Incarnation: v.Incarnation}
	if !proto.Equal(v, projected) {
		if _, err := parseEnclaveView(id, raw); err != nil {
			return nil, err
		}
	}
	return projected, nil
}

// Resolve an already approved effect at its own enclave only.
func (self *EnclaveClient) effectView(ctx context.Context, id Id, key []byte) (*protocol.EnclaveView, error) {
	raw, err := self.send(ctx, enclaveViewRoute, http.MethodGet, enclaveViewPath+EvsKeyId(id), nil, enclaveWireKey(key), nil, 0)
	if err != nil {
		return nil, err
	}
	return parseEnclaveView(id, raw)
}

// The keys of a room that may take minutes to boot. The broker takes one
// nonce for a room and holds an ask for it only as long as a load balancer
// lets an answer take, so the device asks for the same one until the room
// answers or the broker, whose AttestingTimeout ends the room, refuses. A
// broker that does neither is left after its time and one more ask.
func (self *EnclaveClient) awaitRoomKeys(ctx context.Context, id Id, nonce []byte, clock Clock, settings *EnclaveSettings) (*protocol.EnclaveEvidenceAnswer, error) {
	start := clock.Now()
	for {
		asked := clock.Now()
		answer, err := self.roomKeys(ctx, id, nonce)
		if !errors.Is(err, ErrEnclaveEvidencePending) || settings.AttestingTimeout+settings.EvidencePollTimeout <= clock.Now().Sub(start) {
			return answer, err
		}
		// a broker that held the ask is asked again at once, and any other no more often than this
		if pause := settings.ReadinessPollInterval - clock.Now().Sub(asked); 0 < pause {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-clock.After(pause):
			}
		}
	}
}

// Step 5 carries the whole identity only in the boot relay. A room
// providing no TEE has a separate, strictly key-only response shape.
// ErrEnclaveEvidencePending while the room has given none.
func (self *EnclaveClient) roomKeys(ctx context.Context, id Id, nonce []byte) (*protocol.EnclaveEvidenceAnswer, error) {
	if id == (Id{}) || CheckEnclaveEvidenceRequest(&protocol.EnclaveEvidenceRequest{Nonce: nonce}, self.formats) != nil {
		return nil, ErrComputeServiceRequest
	}
	raw, err := self.send(ctx, enclaveEvidenceRoute, http.MethodGet, enclaveViewPath+EvsKeyId(id)+enclaveEvidenceTail, url.Values{enclaveNonceQuery: []string{hex.EncodeToString(nonce)}}, "", nil, self.settings.EvidenceAnswerMaxByteCount)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return nil, ErrEnclaveEvidencePending
	}
	answer := &protocol.EnclaveEvidenceAnswer{}
	if !enclaveReadCanonical(raw, answer) || !enclaveProvisionIdentity(answer) || !enclaveRoomAnswer(answer, true) {
		return nil, ErrEnclaveEvidenceInvalid
	}
	return answer, nil
}

// Boot and post-join health never carry a provider claim on Cathedral.
func enclaveRoomAnswer(a *protocol.EnclaveEvidenceAnswer, boot bool) bool {
	if a == nil || enclavePublicKeysCheck(a.Keys) != nil {
		return false
	}
	allowed := &protocol.EnclaveEvidenceAnswer{Keys: a.Keys}
	if boot {
		allowed.IdentityPublicKey = a.IdentityPublicKey
	}
	return proto.Equal(a, allowed) && enclaveNoUnknownFields(a)
}

// The two forms have no common payload, only their binding.
func (self *EnclaveClient) provision(ctx context.Context, id Id, msg *protocol.EnclaveProvisionRequest) (*protocol.EnclaveView, error) {
	if msg == nil || msg.Incarnation == 0 || id == (Id{}) || len(msg.BootstrapSha256) != 32 ||
		(len(msg.SealedBundle) != 0) == (msg.Ready != nil) || !enclaveNoUnknownFields(msg) {
		return nil, ErrComputeServiceRequest
	}
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(msg)
	if err != nil {
		return nil, err
	}
	defer clear(body)
	raw, err := self.send(ctx, "POST /v1/enclaves/{id}/provision", http.MethodPost, enclaveViewPath+EvsKeyId(id)+"/provision", nil, "", body, 0)
	if err != nil {
		return nil, err
	}
	view, err := parseEnclaveView(id, raw)
	if err != nil || msg.Incarnation != view.Incarnation || !bytes.Equal(msg.BootstrapSha256, view.BootstrapSha256) {
		return nil, ErrComputeServiceAnswer
	}
	return view, nil
}

// The authenticated caller proves the operation separately. Never send
// a run, person, or reason in the URL or body.
func (self *EnclaveClient) endRoom(ctx context.Context, id Id, incarnation uint64, remove bool) (*protocol.EnclaveView, error) {
	if id == (Id{}) || incarnation == 0 {
		return nil, ErrComputeServiceRequest
	}
	method, path, route := http.MethodPost, enclaveViewPath+EvsKeyId(id)+"/stop", "POST /v1/enclaves/{id}/stop"
	if remove {
		method, path, route = http.MethodDelete, enclaveViewPath+EvsKeyId(id), "DELETE /v1/enclaves/{id}"
	}
	raw, err := self.send(ctx, route, method, path, url.Values{"incarnation": []string{strconv.FormatUint(incarnation, 10)}}, "", nil, 0)
	if err != nil {
		return nil, err
	}
	v, err := parseEnclaveView(id, raw)
	if err != nil || v.Incarnation != incarnation {
		return nil, ErrComputeServiceAnswer
	}
	return v, nil
}

// Initialization happens after all compute components have been made.
// A read-only request may configure the local adapter, never authorize
// work, ask for a decision or contact a VM.
func (self *EnclaveClient) provisionHost(device *Sidecar) error {
	self.sourceLock.Lock()
	defer self.sourceLock.Unlock()
	self.launchLock.Lock()
	closed, registered := self.closed, self.launch != nil
	self.launchLock.Unlock()
	if closed {
		return ErrEnclaveNoProvider
	}
	if registered || self.settings == nil || self.settings.Provision == nil {
		return nil
	}
	source, controls, err := self.settings.Provision(device)
	if err != nil {
		return err
	}
	if source, err = programImportRoomsAround(device, source); err != nil {
		return err
	}
	remove, err := device.InstallEnclaveProvisioner(source, controls)
	if err != nil {
		return err
	}
	self.unregister = remove
	return nil
}

// Disarm the device's launch and effect-lookup registration on close.
func (self *EnclaveClient) close() {
	self.sourceLock.Lock()
	self.launchLock.Lock()
	self.closed = true
	self.launchLock.Unlock()
	remove := self.unregister
	self.unregister = nil
	self.sourceLock.Unlock()
	if remove != nil {
		remove()
	}
}
