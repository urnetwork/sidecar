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
	"time"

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

// Whether the broker gave no answer at all: it could not be reached, or what it said was lost.
func enclaveUnanswered(ctx context.Context, err error) bool {
	return ctx.Err() == nil && (errors.Is(err, errEnclaveReadTransport) || errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, errComputeServiceCredentials))
}

// Whether err says nothing of the enclave: the broker gave no answer, or could not answer now. The same read may be
// made again within its step's own bound. Every other answer, a refusal above all, is final.
func enclaveAskAgain(ctx context.Context, err error) bool {
	var refusal *ComputeServiceError
	return enclaveUnanswered(ctx, err) || ctx.Err() == nil && errors.As(err, &refusal) && refusal.Code == "unavailable"
}

// Asks for launch's room until the broker answers, no longer than settings.EvidencePollTimeout. One effect key is
// one room, however often it is asked for. Any answer is final here, one that the broker is unavailable too: that is
// what it says while the enclave's last room still stands, and a start is not to wait for that room's end unasked.
func (self *EnclaveClient) askRoom(ctx context.Context, launch *enclaveRoomLaunch, clock Clock, settings *EnclaveSettings) (view *protocol.EnclaveView, err error) {
	err = enclaveAsk(ctx, clock, settings.EvidencePollTimeout, settings.ReadinessPollInterval, enclaveUnanswered, func() (err error) {
		view, err = self.sendRoom(ctx, launch)
		return err
	})
	return view, err
}

// Makes ask again while again says so of its error, no more often than pause and no longer than limit. Only for an ask
// that may arrive twice.
func enclaveAsk(ctx context.Context, clock Clock, limit time.Duration, pause time.Duration, again func(context.Context, error) bool, ask func() error) error {
	end := clock.Now().Add(limit)
	for {
		err := ask()
		if err == nil || !again(ctx, err) || !clock.Now().Before(end) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-clock.After(pause):
		}
	}
}

// The keys of a room that may take minutes to boot. The broker takes one
// nonce for a room and holds an ask for it only as long as a load balancer
// lets an answer take, so the device asks for the same one until the room
// answers or the broker, whose AttestingTimeout ends the room, refuses. A
// broker that does neither is left after its time and one more ask, and one
// that could not be reached for a while is asked on: a lost answer is not a
// room that failed to prove itself.
func (self *EnclaveClient) awaitRoomKeys(ctx context.Context, id Id, nonce []byte, clock Clock, settings *EnclaveSettings) (*protocol.EnclaveEvidenceAnswer, error) {
	start := clock.Now()
	for {
		asked := clock.Now()
		answer, err := self.roomKeys(ctx, id, nonce)
		if !errors.Is(err, ErrEnclaveEvidencePending) && !enclaveAskAgain(ctx, err) || settings.AttestingTimeout+settings.EvidencePollTimeout <= clock.Now().Sub(start) {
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

// Hands a room its sealed bundle. The broker takes one for a room, so it is never sent twice: where the answer was lost
// the broker's own row, which matches checks, says whether the bundle arrived.
func (self *EnclaveClient) handBundle(ctx context.Context, id Id, msg *protocol.EnclaveProvisionRequest, matches func(*protocol.EnclaveView) bool, clock Clock, settings *EnclaveSettings) error {
	view, sent := self.provision(ctx, id, msg)
	if sent != nil {
		if !enclaveAskAgain(ctx, sent) {
			return sent
		}
		if err := enclaveAsk(ctx, clock, settings.EvidencePollTimeout, settings.ReadinessPollInterval, enclaveAskAgain, func() (err error) {
			view, err = self.Get(ctx, id)
			return err
		}); err != nil {
			return err
		}
	}
	switch {
	case !matches(view):
		return ErrEnclaveLaunchChanged
	case view.State == protocol.EnclaveState_ENCLAVE_STATE_PROVISIONED:
		return nil
	case sent != nil && view.State == protocol.EnclaveState_ENCLAVE_STATE_JOINING:
		// taken, and the guest has gone on since
		return nil
	case sent != nil && view.State == protocol.EnclaveState_ENCLAVE_STATE_ATTESTING:
		return sent
	}
	return ErrEnclaveLaunchChanged
}

// Reports that the enclave is ready until the broker's own row says that it runs, each time only where current still
// holds. The broker counts one report and refuses the next, so the row alone tells a lost answer from a refused report.
// Answers whether the enclave may run, and so be charged, whatever the error.
func (self *EnclaveClient) reportReady(ctx context.Context, id Id, msg *protocol.EnclaveProvisionRequest, matches func(*protocol.EnclaveView) bool,
	current func(context.Context) error, clock Clock, settings *EnclaveSettings) (reported bool, err error) {
	for {
		if err := current(ctx); err != nil {
			return reported, err
		}
		reported = true
		view, sent := self.provision(ctx, id, msg)
		if sent == nil {
			if !matches(view) || view.State != protocol.EnclaveState_ENCLAVE_STATE_RUNNING {
				return true, ErrEnclaveLaunchChanged
			}
			return true, nil
		}
		view, err := self.Get(ctx, id)
		switch {
		case err != nil:
			if !enclaveAskAgain(ctx, err) {
				return true, err
			}
		case !matches(view):
			return true, ErrEnclaveLaunchChanged
		case view.State == protocol.EnclaveState_ENCLAVE_STATE_RUNNING:
			return true, nil
		case view.State != protocol.EnclaveState_ENCLAVE_STATE_JOINING:
			return true, ErrEnclaveLaunchChanged
		case !enclaveAskAgain(ctx, sent):
			// refused, and the row does not run: nothing is charged
			return false, sent
		}
		select {
		case <-ctx.Done():
			return true, ctx.Err()
		case <-clock.After(settings.ReadinessPollInterval):
		}
	}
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
		source, err = programImportRoomsAround(device, source)
	}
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
