//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The one way a person's own device makes, starts, stops and removes a cloud computer on Cathedral as offered
// (DESIGN-COMPUTE §11.7's "The device's source", §11.3, §11.11, §5.4; QD-1632, QD-1698, QD-2030, QD-2076). Every host
// gives it as EnclaveClientSettings.Provision: `ur daemon`, the sdk's apps, ur.io's page and a cloud computer's own
// daemon. It needs nothing but the device's own credentials, over the broker's routes. Each answer has one origin:
//
//	where and what   the signed policy alone. A room is made only of an image its enclaves line pins with a payload root
//	                 and an end (EnclaveCathedralPins.RoomImage); no setting, price list or broker names one
//	shape and price  the server's price list (enclave_broker_offers.go), fetched anew for each list and quote. The
//	                 person signs that price, and the broker holds the create to it
//	the decision     this device's approval router, kind 19 for a launch and kind 22 for a removal, waited for until a
//	                 person decides on an approval-capable device (enclaveDeviceDecision). A person's own press on Start
//	                 of a stopped room, and its chosen keeper, ask for none (enclave_broker_start.go)
//	the guest        found through its verified admission and a Hello that proves its identity; its SSH host key from
//	                 a handshake it signs, over the private route SSH itself takes, never from its own word
//	its key          a single-use key that this device mints with its own proof: an untagged one of the person's own
//	                 membership (QD-2030), only within a launch the person approved, and the network's indexer enclave's
//	                 by that enclave's names (enclave_broker_indexer.go)
//	its config       the member's models, compute.disclosures and approvals keys, and no other
//	its egress       changed through this device's own gate and signed rows, an exit named by the verified config alone
//	                 (enclave_broker_egress.go)
//	its extras       a person's agents' enclave also takes templates (program_template_room_provider.go), and one made of
//	                 an image that says so holds imports (ImportRoomsImage)
//
// Nothing here opens a gate. While the newest policy pins no room or the server sells none, every list, quote and launch
// answers no_enclave_provider, as a build without a source does. The source stands all the same, since the stop and the
// removal of an enclave that exists must outlast its pins and its price.
//
// Safe for concurrent use: the source holds only its device and what reads it.

package sidecar

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"net"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var _ EnclaveProvisionSource = (*enclaveBrokerSource)(nil)
var _ EnclaveEgressHost = (*enclaveBrokerSource)(nil)
var _ enclaveIncarnationHost = (*enclaveBrokerSource)(nil)

// See the file header. Its seams are the reads and writes a test scripts; newEnclaveBrokerSource sets them to the
// device's own.
type enclaveBrokerSource struct {
	// The device's host of its enclaves' egress choices (§11.8).
	*EnclaveDeviceEgress
	// What its agents' enclaves do for templates.
	*templateRoomProvider
	device *Sidecar
	clock  Clock
	// The member's enclaves' settings files.
	store *EnclaveSettingsStore
	// The newest verified policy whose own term has not passed.
	policy func() (*ComputePolicy, error)
	// Fetches a newer policy for an operation, where none is current. Nil fetches none.
	refresh func(ctx context.Context, operation ComputeRemoteOperation) error
	// The machines the server sells now.
	offers func(ctx context.Context) ([]*EnclaveShape, error)
	// The broker's view of one enclave.
	view func(ctx context.Context, enclaveId Id) (*protocol.EnclaveView, error)
	// The newest verified config state.
	state func() (*ConfigState, error)
	// The enclave's saved settings.
	settings func(ctx context.Context, enclaveId Id) (*EnclaveSettingsRead, error)
	// Nil where this device could read a room's host key now.
	reach func(ctx context.Context) error
	// A single-use, untagged key of this device's own membership.
	mint func(ctx context.Context, lifetime time.Duration) (*AuthKey, error)
	// The single-use key of one incarnation of the network's indexer enclave.
	mintIndexer func(ctx context.Context, enclaveId Id, incarnation uint64, lifetime time.Duration) (*AuthKey, error)
	// The member's harness config.
	harness func(ctx context.Context) (*MemberHarnessConfigRead, error)
	// What the indexer's quote is made of beside the machines: the tier of the network's store, its group inboxes, and
	// what its balance has free, in nano-USD, 0 for an account that can't pay.
	tier         func(ctx context.Context) (string, error)
	groupInboxes func(ctx context.Context) (map[Id]bool, error)
	available    func(ctx context.Context) (int64, error)
	// Whether every card of the incarnation's enclave is retired, and their retirement.
	cardsRetired func(ctx context.Context, sidecarId Id) (bool, error)
	retireCards  func(ctx context.Context, sidecarId Id) error
}

// The source and the controls EnclaveClientSettings.Provision answers with (see the file header). A device that lacks a
// part answers that part's own error, which reads as no provider (EnclaveClient.provisionHost).
func EnclaveBrokerProvision(device *Sidecar) (EnclaveProvisionSource, *EnclaveLifecycle, error) {
	if device == nil {
		return nil, nil, enclaveNoProvider()
	}
	source, err := newEnclaveBrokerSource(device)
	if err != nil {
		return nil, nil, err
	}
	return source, &EnclaveLifecycle{
		Sidecar:       device,
		Store:         source.store,
		Keeper:        &EnclaveKeeper{Store: source.store, Clock: device.clock, Observe: source.observe, RevokeLost: source.revokeEnded},
		DecideRemoval: source.Decide,
		Status:        source.status,
		Revoke:        source.revoke,
		sweep:         source.sweep,
		Retire:        source.retire,
	}, nil
}

// No provider a room can be made on (§11.3), in the words of a build without a source.
func enclaveNoProvider() error {
	return &EnclaveNoProviderError{Gates: slices.Clone(enclaveProviderGates)}
}

// The source on device's own components. What only some answers need is looked up as they are asked for.
func newEnclaveBrokerSource(device *Sidecar) (*enclaveBrokerSource, error) {
	gate, err := device.ComputePolicyGate()
	if err != nil {
		return nil, err
	}
	client, err := device.EnclaveClient()
	if err != nil {
		return nil, err
	}
	store, err := device.EnclaveSettingsStore()
	if err != nil {
		return nil, err
	}
	minter := &cloudDeviceInviteMinter{sidecar: device}
	source := &enclaveBrokerSource{
		device:       device,
		clock:        device.clock,
		store:        store,
		policy:       gate.PolicyCurrent,
		refresh:      gate.RemoteWork,
		offers:       device.enclaveOffers,
		view:         client.Get,
		state:        device.verifiedConfigState,
		settings:     store.Read,
		mint:         minter.MintCloudInvite,
		mintIndexer:  minter.MintIndexerKey,
		groupInboxes: device.MailGroupInboxes,
		available:    device.enclaveBalanceAvailable,
	}
	source.reach = func(ctx context.Context) error {
		_, err := source.hostKeyRoute(ctx)
		return err
	}
	source.harness = func(ctx context.Context) (*MemberHarnessConfigRead, error) {
		config, err := device.MemberHarnessConfig()
		if err != nil {
			return nil, err
		}
		return config.Read(ctx)
	}
	source.cardsRetired = func(ctx context.Context, sidecarId Id) (bool, error) {
		agents, err := device.AgentsClient()
		if err != nil {
			return false, err
		}
		return agents.EnclaveCardsRetired(ctx, sidecarId)
	}
	source.retireCards = func(ctx context.Context, sidecarId Id) error {
		agents, err := device.AgentsClient()
		if err != nil {
			return err
		}
		return agents.RetireEnclaveCards(ctx, sidecarId)
	}
	source.tier = func(ctx context.Context) (string, error) {
		limits, known := device.StorageLimits()
		if !known {
			// no storage component of this host has asked yet
			if err := device.refreshStorageLimits(ctx, device.sidecarApi); err != nil {
				return "", err
			}
			limits, _ = device.StorageLimits()
		}
		return storageLimitsStoreTier(limits), nil
	}
	if source.EnclaveDeviceEgress, err = NewEnclaveDeviceEgress(&EnclaveDeviceEgressArgs{
		Device: device, View: source.view, Peer: source.egressPeer, Settings: device.settings.Enclave.Egress,
	}); err != nil {
		return nil, err
	}
	source.templateRoomProvider = source.forTemplates()
	return source, nil
}

// What this source does for templates, over its own answers.
func (self *enclaveBrokerSource) forTemplates() *templateRoomProvider {
	return &templateRoomProvider{
		device: self.device, store: self.store, admits: self.admits, pins: self.pins, shapes: self.EnclaveShapes, peer: self.RoomPeer,
	}
}

// The row of target's incarnation, whose admission must name target's enclave and be one this member manages.
func (self *enclaveBrokerSource) targetRow(target EnclaveLifecycleTarget) (*ConfigState, *bridge.SidecarRow, *ConfigEnclaveAdmission, error) {
	state, err := self.state()
	if err != nil {
		return nil, nil, nil, err
	}
	admission := enclaveManagedAdmission(state, self.device.currentIdentity(), target.SidecarId)
	if admission == nil || target.EnclaveId == (Id{}) || admission.EnclaveTagId != EnclaveIdTagAtom(target.EnclaveId) {
		return nil, nil, nil, ErrEnclaveSettingsConflict
	}
	return state, state.SidecarRow(target.SidecarId), admission, nil
}

// Whether the verified config admits target as an incarnation of its enclave now, neither suspended nor parked.
func (self *enclaveBrokerSource) admits(target EnclaveLifecycleTarget) bool {
	state, err := self.state()
	if err != nil || state == nil {
		return false
	}
	row, standing := state.standingSidecar(target.SidecarId, self.clock.Now().UnixMilli())
	admission, admitted := ConfigRowEnclaveAdmission(row)
	return standing && admitted && target.EnclaveId != (Id{}) && admission.EnclaveTagId == EnclaveIdTagAtom(target.EnclaveId) &&
		!state.Suspended(target.SidecarId) && !state.Parked(target.SidecarId)
}

// Where the current policy has Cathedral's rooms run. Where none is current, one is fetched for operation first.
func (self *enclaveBrokerSource) pins(ctx context.Context, operation ComputeRemoteOperation) (*EnclaveCathedralPins, error) {
	policy, err := self.policy()
	if err != nil && self.refresh != nil {
		if err := self.refresh(ctx, operation); err != nil {
			return nil, err
		}
		policy, err = self.policy()
	}
	if err != nil {
		return nil, err
	}
	return policy.CathedralPins(self.device.settings.Attest)
}

// The image a new room is made of now, as the current policy pins it.
func (self *enclaveBrokerSource) roomImage(ctx context.Context, operation ComputeRemoteOperation) (*EnclaveRoomImage, error) {
	pins, err := self.pins(ctx, operation)
	if err != nil {
		return nil, err
	}
	return pins.RoomImage(self.clock.Now().UnixMilli())
}

// See ProgramImportRoomsSource: what the image a new room is made of now says of imports in the signed policy. It
// contacts no one. None where this device is a cloud computer itself, which makes no other one.
func (self *enclaveBrokerSource) ImportRoomsImage() *ProgramImportRoomsImage {
	state, err := self.state()
	identity := self.device.currentIdentity()
	if err != nil || state == nil || identity == nil {
		return nil
	}
	if _, enclave := ConfigRowEnclaveAdmission(state.SidecarRow(identity.SidecarId)); enclave {
		return nil
	}
	policy, err := self.policy()
	if err != nil {
		return nil
	}
	pins, err := policy.CathedralPins(self.device.settings.Attest)
	if err != nil {
		return nil
	}
	return pins.importsImage(self.clock.Now().UnixMilli())
}

// See EnclaveShapeSource: none while the policy pins no room to make, whatever the server sells. No policy is fetched
// while it sells nothing.
func (self *enclaveBrokerSource) EnclaveShapes(ctx context.Context) ([]*EnclaveShape, error) {
	shapes, err := self.offers(ctx)
	if err != nil || len(shapes) == 0 {
		return nil, err
	}
	if _, err := self.roomImage(ctx, ComputeRemoteEnclaveCreate); err != nil {
		if errors.Is(err, ErrEnclavePolicyPins) || errors.Is(err, ErrComputePolicyNotCurrent) {
			return nil, ctx.Err()
		}
		return nil, err
	}
	return shapes, ctx.Err()
}

// The current terms of review's seller and shape, and for a start the stopped incarnation it follows, as the broker
// shows it. Refused where this device could not finish the room, before anyone is asked and anything is charged: an
// agents' whose host key it never reads at step 9 runs out joining's time and is destroyed, and no pinned room has the
// volume that an indexer's store takes.
func (self *enclaveBrokerSource) Quote(ctx context.Context, review EnclaveLaunchReview) (EnclaveLaunchQuote, error) {
	none := EnclaveLaunchQuote{}
	indexer := review.Role == "indexer"
	if !indexer && (review.Role != "agents" || review.Store) {
		return none, ErrEnclaveIndexerUnavailable
	}
	shapes, err := self.EnclaveShapes(ctx)
	if err != nil {
		return none, err
	}
	if len(shapes) == 0 {
		return none, enclaveNoProvider()
	}
	index := slices.IndexFunc(shapes, func(shape *EnclaveShape) bool {
		return shape.Provider == review.Provider && shape.ShapeId == review.Shape
	})
	// a room shows no evidence, so none has a label to choose
	if index < 0 || review.Label != "" || review.Incarnation == 0 {
		return none, fmt.Errorf("%w: %s", ErrEnclaveShapeUnoffered, review.Shape)
	}
	if indexer {
		if err := self.indexerReady(review.Store); err != nil {
			return none, err
		}
	} else if err := self.reach(ctx); err != nil {
		return none, fmt.Errorf("this device cannot check a new room yet: %w", err)
	}
	shape := shapes[index]
	quote := EnclaveLaunchQuote{
		Provider: shape.Provider, Label: shape.Label, RegionClaim: shape.RegionClaim, HourNanoUsd: shape.HourNanoUsd,
	}
	if review.Incarnation == 1 {
		return quote, nil
	}
	view, err := self.view(ctx, review.EnclaveId)
	if err != nil {
		return none, err
	}
	stopped := view.GetState() == protocol.EnclaveState_ENCLAVE_STATE_STOPPED || view.GetState() == protocol.EnclaveState_ENCLAVE_STATE_FAILED
	// a later one than the settings name was made by a launch cut off before it was saved
	if !stopped || view.GetProvider() != shape.Provider || view.GetIncarnation() < review.Incarnation-1 {
		return none, ErrEnclaveLaunchChanged
	}
	quote.StoppedIncarnation = view.GetIncarnation()
	return quote, nil
}

// The person's decision of a launch or a removal, filed on this device's router and waited for.
func (self *enclaveBrokerSource) Decide(ctx context.Context, canonical []byte) (*bridge.Signed, error) {
	return self.device.enclaveDeviceDecision(ctx, canonical, nil, nil)
}

// See EnclaveProvisionSource. One image serves both roles, which B names and the guest runs by.
func (self *enclaveBrokerSource) RoomImage(ctx context.Context, review EnclaveLaunchReview) (EnclaveRoomImage, error) {
	if _, known := enclaveSettingsRole(review.Role); !known || review.Store || review.Provider != EnclaveProviderCathedral {
		return EnclaveRoomImage{}, ErrEnclaveNoProvider
	}
	operation := ComputeRemoteEnclaveCreate
	if 1 < review.Incarnation {
		operation = ComputeRemoteEnclaveStart
	}
	image, err := self.roomImage(ctx, operation)
	if err != nil {
		return EnclaveRoomImage{}, fmt.Errorf("%w: %w", ErrEnclaveNoProvider, err)
	}
	return *image, ctx.Err()
}

// The running dispatcher and the client the incarnation enrolled as, once a Hello has proved it is that incarnation. An
// error while it has not enrolled or answered yet, which the provisioner asks again after.
func (self *enclaveBrokerSource) RoomPeer(ctx context.Context, target EnclaveLifecycleTarget) (*Subprotocol, Id, error) {
	if _, _, _, err := self.targetRow(target); err != nil {
		return nil, Id{}, err
	}
	dispatcher := self.device.runningSubprotocol()
	if dispatcher == nil {
		return nil, Id{}, ErrListenersAskUnavailable
	}
	clientId, err := self.device.listenersHostClient(ctx, dispatcher, target.SidecarId)
	if err != nil {
		return nil, Id{}, err
	}
	peer, err := (&subprotocolSocketOpener{subprotocol: dispatcher}).verify(ctx, clientId)
	if err != nil {
		return nil, Id{}, err
	}
	if peer == nil || peer.Restricted || peer.Admission == nil || peer.SidecarId != target.SidecarId || dispatcher != self.device.runningSubprotocol() {
		return nil, Id{}, ErrEnclaveEvidenceInvalid
	}
	return dispatcher, clientId, nil
}

// The private route to a room's SSH server from this device: its own registered SSH key's enrollment, which the
// person confirms once, and the host's overlay dial.
type enclaveHostKeyRoute struct {
	local     *sshDeviceIdentity
	component *remoteHarnessComponent
	host      *RemoteHarnessHost
}

// ErrSshDeviceKeyRefused while this device's SSH key is not registered, ErrRemoteHarnessUnavailable while its host
// has no overlay dial.
func (self *enclaveBrokerSource) hostKeyRoute(ctx context.Context) (*enclaveHostKeyRoute, error) {
	local, err := self.device.followedSshIdentity(ctx)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, fmt.Errorf("%w: this device has made none", ErrSshDeviceKeyRefused)
	}
	if err != nil {
		return nil, err
	}
	component, err := sidecarComputeComponent[remoteHarnessComponent](self.device, remoteHarnessComponentName)
	if err != nil {
		return nil, err
	}
	host := component.ready()
	if host == nil || host.enclaveDial == nil {
		return nil, ErrRemoteHarnessUnavailable
	}
	return &enclaveHostKeyRoute{local: local, component: component, host: host}, nil
}

// The Ed25519 host key the incarnation's SSH server proves it holds, over the private route an SSH command to the
// enclave takes. The provisioner compares it with the attested key; this trusts none.
func (self *enclaveBrokerSource) RoomHostKey(ctx context.Context, target EnclaveLifecycleTarget) ([]byte, error) {
	route, err := self.hostKeyRoute(ctx)
	if err != nil {
		return nil, err
	}
	allowed := func() bool {
		if ctx.Err() != nil || !route.local.active() || route.component.current() != route.host {
			return false
		}
		_, _, admission, err := self.targetRow(target)
		return err == nil && admission.Agents && self.admits(target)
	}
	if !allowed() {
		return nil, ErrHarnessRpcRefused
	}
	private := context.WithValue(ctx, sshEnclaveWindowKey{}, &sshEnclaveWindow{
		core: self.device, network: route.local.network, device: target.SidecarId, allowed: allowed,
	})
	conn, err := route.host.enclaveDial(private, route.local.network, target.SidecarId)
	if err != nil {
		return nil, err
	}
	if conn == nil {
		return nil, ErrRemoteHarnessUnavailable
	}
	defer conn.Close()
	key, err := enclaveSshHostKey(ctx, conn)
	if err != nil {
		return nil, err
	}
	if !allowed() {
		return nil, ErrHarnessRpcRefused
	}
	return key, nil
}

// Ends the handshake once the key has been read, before this side authenticates.
var errEnclaveSshHostKeyRead = errors.New("the enclave's host key was read")

// The Ed25519 key of the SSH server at conn. The handshake calls back only once the server's signature over the
// exchange has verified under the key, so an answer is a key the server holds. Nothing authenticates to the server.
func enclaveSshHostKey(ctx context.Context, conn net.Conn) ([]byte, error) {
	stop := context.AfterFunc(ctx, func() {
		conn.Close()
	})
	defer stop()
	var proved ed25519.PublicKey
	client, channels, requests, err := ssh.NewClientConn(conn, "enclave", &ssh.ClientConfig{
		User:              "agent",
		HostKeyAlgorithms: []string{ssh.KeyAlgoED25519},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			raw, ok := sshPlainDeviceKey(key)
			if !ok {
				return ErrSshDeviceKeyRefused
			}
			proved = bytes.Clone(raw)
			return errEnclaveSshHostKeyRead
		},
	})
	if err == nil {
		// unreachable while the callback ends every handshake; no session may come of a key read
		go ssh.DiscardRequests(requests)
		go func() {
			for channel := range channels {
				channel.Reject(ssh.Prohibited, "a key read accepts no channel")
			}
		}()
		client.Close()
		return nil, ErrSshDeviceKeyRefused
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if len(proved) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: %w", ErrSshDeviceKeyRefused, err)
	}
	return proved, nil
}

// The part of the member's harness config the enclave runs on (§11.7 step 7), as the sponsor's newest verified file
// holds it.
func (self *enclaveBrokerSource) RoomHarnessConfig(ctx context.Context, review EnclaveLaunchReview) ([]byte, error) {
	if review.Role != "agents" {
		return nil, ErrEnclaveIndexerUnavailable
	}
	read, err := self.harness(ctx)
	if err != nil {
		return nil, err
	}
	return enclaveRoomHarnessConfig(read)
}

// read's models, compute.disclosures and approvals keys as one file of version 1, each value as written and one the
// member never set left out. An error for a file that does not read, since the enclave would run on other choices than
// the person's.
func enclaveRoomHarnessConfig(read *MemberHarnessConfigRead) ([]byte, error) {
	if read == nil || read.Source != MemberHarnessConfigSourceFile && read.Source != MemberHarnessConfigSourceMissing {
		return nil, ErrHarnessConfigUnavailable
	}
	config := bytes.NewBufferString(`{"version":1`)
	if models, found := read.Key("models"); found {
		config.WriteString(`,"models":`)
		config.Write(models)
	}
	if disclosures, found := read.Key("compute", "disclosures"); found {
		config.WriteString(`,"compute":{"disclosures":`)
		config.Write(disclosures)
		config.WriteString(`}`)
	}
	if approvals, found := read.Key("approvals"); found {
		config.WriteString(`,"approvals":`)
		config.Write(approvals)
	}
	config.WriteString(`}`)
	return config.Bytes(), nil
}

// See EnclaveAdminCommandRunner: the one command a launch runs is its incarnation's auth key, which the device mints on
// its own membership (QD-2030) in place of an admin's. Every other command is refused, and one for a tagged key too: the
// indexer's is asked for by its enclave (MintIndexerKey).
func (self *enclaveBrokerSource) RunAdminCommand(ctx context.Context, command *AdminCommand) ([]byte, error) {
	request, err := enclaveAuthKeyRequestOf(command)
	if err != nil {
		return nil, err
	}
	if len(request.Tags) != 0 {
		return nil, fmt.Errorf("%w: a tagged key is made only for the network's admitted indexer enclave", ErrSidecarGateDenied)
	}
	key, err := self.mint(ctx, request.lifetime())
	if err != nil {
		return nil, err
	}
	defer key.Erase()
	if key.Bearer() == "" || key.Bundle() != nil {
		return nil, ErrEnclaveAuthKey
	}
	return jsonv2.Marshal(&enclaveAuthKeyResult{AuthKey: key.Bearer()})
}

// What this device can say of the incarnation, for the keeper and the card: the broker's row, its admission in the
// verified config, whether the current policy still pins where Cathedral's rooms run, and whether the server still sells
// its shape. Only the broker's own word that the seller lost the machine is a loss. The installer adds the cause of a
// stop, and whether the balance that ended it is funded again (EnclaveStopReader.Explain). Nothing but the broker's own
// answer can keep a person from stopping a room: a price list or a policy that can't be read only takes the start away.
func (self *enclaveBrokerSource) observe(ctx context.Context, target EnclaveLifecycleTarget) (*EnclaveKeeperObservation, error) {
	state, row, _, err := self.targetRow(target)
	if err != nil {
		return nil, err
	}
	view, err := self.view(ctx, target.EnclaveId)
	if enclaveRoomUnknown(err) {
		// deleted, as a removal's status has it, so one cut off past the delete can be asked for again
		view, err = self.deletedView(ctx, target)
	}
	if err != nil {
		return nil, err
	}
	if target.Incarnation < view.GetIncarnation() {
		// a later start that came to nothing leaves the enclave as it was
		read, err := self.settings(ctx, target.EnclaveId)
		if err != nil {
			return nil, err
		}
		view = enclaveStandingView(read.File, target, view)
	}
	observation := &EnclaveKeeperObservation{View: view, Revoked: row.GetRevokedAt() != 0,
		ProviderLost: view.GetState() == protocol.EnclaveState_ENCLAVE_STATE_FAILED && view.GetFailure() == EnclaveFailureLost}
	if notAfter := row.GetNotAfter(); notAfter != 0 {
		observation.Expires = time.UnixMilli(notAfter)
	}
	_, err = self.pins(ctx, ComputeRemoteEnclaveStart)
	observation.PinnedHost = err == nil
	if shapes, err := self.offers(ctx); err == nil {
		// a price list that did not read says nothing; a start quotes anew either way
		observation.CatalogOut = !slices.ContainsFunc(shapes, func(shape *EnclaveShape) bool {
			return shape.Provider == view.GetProvider() && shape.ShapeId == view.GetShape()
		})
	}
	if identity := self.device.currentIdentity(); identity != nil {
		_, _, observation.Administrator = enclaveIndexerAdministrator(state, identity.SidecarId, self.clock.Now().UnixMilli())
	}
	return observation, ctx.Err()
}

// See enclaveIncarnationHost.
func (self *enclaveBrokerSource) latestIncarnation(ctx context.Context, enclaveId Id) (uint64, error) {
	view, err := self.view(ctx, enclaveId)
	if enclaveRoomUnknown(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return view.GetIncarnation(), nil
}

// The incarnation of the settings where it is target's and a room of this broker's, nil otherwise.
func (self *enclaveBrokerSource) savedRoom(file *EnclaveSettingsFile, target EnclaveLifecycleTarget) (*EnclaveProvisionState, *protocol.EnclaveBootstrap) {
	current := file.Incarnation(target.Incarnation)
	if file.Provider != EnclaveProviderCathedral || file.Label != "" || current == nil {
		return nil, nil
	}
	bootstrap, err := ParseEnclaveBootstrap(current.Bootstrap, enclaveBrokerFormats(self.device))
	if err != nil || bootstrap.GetCloud() != "" {
		return nil, nil
	}
	return current, bootstrap
}

// The view of an incarnation the broker no longer holds, as the settings have it.
func (self *enclaveBrokerSource) deletedView(ctx context.Context, target EnclaveLifecycleTarget) (*protocol.EnclaveView, error) {
	read, err := self.settings(ctx, target.EnclaveId)
	if err != nil {
		return nil, err
	}
	if read.File == nil {
		return nil, ErrEnclaveSettingsUnavailable
	}
	current, bootstrap := self.savedRoom(read.File, target)
	if current == nil {
		return nil, ErrEnclaveSettingsConflict
	}
	hash := EnclaveBootstrapSha256(current.Bootstrap)
	return &protocol.EnclaveView{EnclaveId: target.EnclaveId.Bytes(), Incarnation: target.Incarnation, Role: bootstrap.GetRole(),
		State: protocol.EnclaveState_ENCLAVE_STATE_DELETED, Provider: read.File.Provider, Shape: read.File.Shape, BootstrapSha256: hash[:]}, nil
}

// What the verified config holds of a removal's enclave.
type enclaveRemovalRows struct {
	state *ConfigState
	// The admission the removal answers for: target's own, or the enclave's newest where target was never admitted. A
	// zero sidecar and a nil admission where no incarnation ever was.
	sidecarId Id
	admission *ConfigEnclaveAdmission
	// The incarnations still admitted.
	standing []Id
}

// target's rows, each an incarnation of target's enclave this member manages, else ErrEnclaveSettingsConflict.
func (self *enclaveBrokerSource) removalRows(target EnclaveLifecycleTarget) (*enclaveRemovalRows, error) {
	state, err := self.state()
	if err != nil {
		return nil, err
	}
	if state.SidecarRow(target.SidecarId) != nil {
		if _, _, _, err := self.targetRow(target); err != nil {
			return nil, err
		}
	}
	if target.EnclaveId == (Id{}) {
		return nil, ErrEnclaveSettingsConflict
	}
	rows, identity, newest := &enclaveRemovalRows{state: state}, self.device.currentIdentity(), uint64(0)
	for _, sidecarId := range state.SidecarIds() {
		row := state.SidecarRow(sidecarId)
		if admission, ok := ConfigRowEnclaveAdmission(row); !ok || admission.EnclaveTagId != EnclaveIdTagAtom(target.EnclaveId) {
			continue
		}
		admission := enclaveManagedAdmission(state, identity, sidecarId)
		if admission == nil {
			return nil, ErrEnclaveSettingsConflict
		}
		if row.GetRevokedAt() == 0 {
			rows.standing = append(rows.standing, sidecarId)
		}
		if rows.admission == nil || rows.sidecarId != target.SidecarId && (sidecarId == target.SidecarId || newest < row.GetAdmittedAt()) {
			rows.sidecarId, rows.admission, newest = sidecarId, admission, row.GetAdmittedAt()
		}
	}
	return rows, nil
}

// How far a removal has come: every incarnation revoked in the verified config, and the network's mail indexer out of its
// designation too, deleted at the broker, and its cards retired. Not known, so nothing is undone, for an enclave whose
// settings name another provider or a person's own cloud, which this broker's silence says nothing about. A stopped room
// is not gone: the delete ends the broker's record of it too.
func (self *enclaveBrokerSource) status(ctx context.Context, target EnclaveLifecycleTarget) (EnclaveRemovalStatus, error) {
	none := EnclaveRemovalStatus{}
	rows, err := self.removalRows(target)
	if err != nil {
		return none, err
	}
	read, err := self.settings(ctx, target.EnclaveId)
	if err != nil {
		return none, err
	}
	if read.File != nil {
		// the settings are erased only once the room was seen gone, so an erased file was this provider's
		current, _ := self.savedRoom(read.File, target)
		if current == nil {
			return none, nil
		}
		if current.Step >= EnclaveStepAdmitted && rows.sidecarId != target.SidecarId {
			// the settings name an admission this device has not followed yet
			return none, ErrEnclaveSettingsConflict
		}
	} else if rows.admission == nil && read.Version == 0 {
		// neither the config nor the settings ever knew it
		return none, ErrEnclaveSettingsConflict
	}
	named := (rows.admission == nil || !rows.admission.Agents) && rows.state.enclaveIndexerNamed(target.EnclaveId)
	status := EnclaveRemovalStatus{Known: true, Revoked: len(rows.standing) == 0 && !named}
	view, err := self.view(ctx, target.EnclaveId)
	switch {
	case enclaveRoomUnknown(err):
		status.VmGone = true
	case err != nil:
		return none, err
	case view.GetIncarnation() < target.Incarnation:
		// only a start that was saved and never reached the broker is ahead of it
		if !enclaveUnfinished(read.File) {
			return none, ErrEnclaveSettingsConflict
		}
		status.VmGone = view.GetState() == protocol.EnclaveState_ENCLAVE_STATE_DELETED
	default:
		switch view.GetState() {
		case protocol.EnclaveState_ENCLAVE_STATE_DELETED:
			status.VmGone = true
		case protocol.EnclaveState_ENCLAVE_STATE_RUNNING, protocol.EnclaveState_ENCLAVE_STATE_STOPPING,
			protocol.EnclaveState_ENCLAVE_STATE_STOPPED, protocol.EnclaveState_ENCLAVE_STATE_FAILED,
			protocol.EnclaveState_ENCLAVE_STATE_DELETING:
			// one whose delete the seller has not confirmed is asked for again
		default:
			status.Starting = true
		}
	}
	if rows.admission == nil || !rows.admission.Agents {
		status.CardsRetired = true
		return status, ctx.Err()
	}
	// cards that do not read hold back neither the revocation nor the room's end; retiring them says why
	status.CardsRetired, _ = self.cardsRetired(ctx, rows.sidecarId)
	return status, ctx.Err()
}

// The formats a saved bootstrap is read with.
func enclaveBrokerFormats(device *Sidecar) *EnclaveFormatSettings {
	if device.settings.Enclave != nil && device.settings.Enclave.Formats != nil {
		return device.settings.Enclave.Formats
	}
	return DefaultEnclaveFormatSettings()
}

// The removal's revocation, on the person's approved removal: every incarnation still admitted, and for the network's
// mail indexer the end of its designation.
func (self *enclaveBrokerSource) revoke(ctx context.Context, target EnclaveLifecycleTarget, effectKey []byte) error {
	if err := self.sweep(ctx, target, effectKey); err != nil {
		return err
	}
	state, err := self.state()
	if err != nil || !state.enclaveIndexerNamed(target.EnclaveId) {
		return err
	}
	return self.device.retireEnclaveIndexer(ctx, target.EnclaveId)
}

// Revokes every incarnation of target's enclave still admitted, each by this device's own signed act, and waits until
// this device has followed it. A guest that was admitted after its enclave's removal is revoked without an effect's key.
func (self *enclaveBrokerSource) sweep(ctx context.Context, target EnclaveLifecycleTarget, effectKey []byte) error {
	rows, err := self.removalRows(target)
	if err != nil {
		return err
	}
	if len(effectKey) != 0 && len(effectKey) != sha256.Size {
		return ErrSidecarGateDenied
	}
	for _, sidecarId := range rows.standing {
		standing := EnclaveLifecycleTarget{EnclaveId: target.EnclaveId, SidecarId: sidecarId, Incarnation: target.Incarnation}
		if err := self.device.revokeEnclave(ctx, standing, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED); err != nil {
			return err
		}
	}
	return nil
}

// Retires the removed enclave's cards (§20.5) under the removal's own effect, never those of one that still stands.
func (self *enclaveBrokerSource) retire(ctx context.Context, target EnclaveLifecycleTarget, effectKey []byte) error {
	rows, err := self.removalRows(target)
	if err != nil {
		return err
	}
	if len(rows.standing) != 0 {
		return ErrEnclaveRemovalPending
	}
	if rows.admission == nil || !rows.admission.Agents {
		return nil
	}
	if len(effectKey) != sha256.Size {
		return ErrSidecarGateDenied
	}
	return self.retireCards(ctx, rows.sidecarId)
}
