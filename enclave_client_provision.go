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

// Step 5 carries the whole identity only in the boot relay. A room
// providing no TEE has a separate, strictly key-only response shape.
func (self *EnclaveClient) roomKeys(ctx context.Context, id Id, nonce []byte) (*protocol.EnclaveEvidenceAnswer, error) {
	if id == (Id{}) || CheckEnclaveEvidenceRequest(&protocol.EnclaveEvidenceRequest{Nonce: nonce}, self.formats) != nil {
		return nil, ErrComputeServiceRequest
	}
	raw, err := self.send(ctx, enclaveEvidenceRoute, http.MethodGet, enclaveViewPath+EvsKeyId(id)+enclaveEvidenceTail, url.Values{enclaveNonceQuery: []string{hex.EncodeToString(nonce)}}, "", nil, self.settings.EvidenceAnswerMaxByteCount)
	if err != nil {
		return nil, err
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

// Builds the device's own side of a brokered room (enclave_provision_broker.go); nil on a build that has none.
var provisionEnclaveRooms func(*Sidecar) (EnclaveProvisionSource, *EnclaveLifecycle, error)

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
	if registered || self.settings == nil {
		return nil
	}
	provision, own := self.settings.Provision, false
	if provision == nil && self.settings.Rooms && device != nil {
		provision, own = provisionEnclaveRooms, true
	}
	if provision == nil {
		return nil
	}
	var remove func()
	source, controls, err := provision(device)
	if err == nil {
		remove, err = device.InstallEnclaveProvisioner(source, controls)
	}
	if own && errors.Is(err, ErrComputeComponentUnavailable) {
		// this build or this device has no part a room needs, which leaves it without a provider
		return nil
	}
	if err != nil {
		return err
	}
	self.unregister = remove
	return nil
}

// Asks a daemon for NoEnclaveProvider of the network's device.
const DaemonMethodEnclaveProvider = "enclave.provider"

// The params and the answer of DaemonMethodEnclaveProvider.
type EnclaveProviderParams struct {
	Network string `json:"network,omitempty"`
}

// Who provides an enclave, as far as this device can answer.
type EnclaveProviderAnswer struct {
	// nobody provides an enclave yet
	None bool `json:"none"`
	// the person's own agents' enclave takes templates, whatever None says of imports
	Templates bool `json:"templates,omitempty"`
	// a skill or a program can be imported, which no release can yet (ImportsProvided): until one can, None says it
	Imports bool `json:"imports,omitempty"`
}

// What an app asks before it offers to install a template or an import (DESIGN-UI D-UI-131).
func (self *Sidecar) EnclaveProvider() *EnclaveProviderAnswer {
	return &EnclaveProviderAnswer{None: self.NoEnclaveProvider(), Templates: self.TemplatesProvided(), Imports: self.ImportsProvided()}
}

// Whether this device can import a skill or a program into an enclave of its own. No release has a provider that fills
// one yet (programImportProvisionSource).
func (self *Sidecar) ImportsProvided() bool {
	return false
}

// Whether nobody provides an enclave for an import to this device yet: exactly while EnclaveClientSettings.Provision is
// nil. It runs in an enclave of its own that its provider must also fill, which the device's own rooms (Rooms) don't do,
// so until then none can be installed, and an app says so in place of the review (DESIGN-UI D-UI-131). A template needs
// no such provider: see TemplatesProvided. It contacts no one, and says nothing of whether a provider answers.
func (self *Sidecar) NoEnclaveProvider() bool {
	return self == nil || self.settings == nil || self.settings.Enclave == nil || self.settings.Enclave.Client == nil ||
		self.settings.Enclave.Client.Provision == nil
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
