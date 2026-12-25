//go:build !js && !ios_extension && !sidecar_http && !sidecar_page

// The shipped client's own provisioning source (DESIGN-COMPUTE §11.7's "The device's source", §11.3, §11.11, §5.4;
// QD-1632, QD-1698, QD-2030, QD-2076): what `ur daemon` and the sdk give EnclaveClientSettings.Provision, so a person's
// device launches, stops and removes a room on Cathedral as offered with nothing but its own credentials, over the
// broker's routes. Each answer has one origin:
//
//	where and what   the signed policy alone. A room is made only of an image its enclaves line pins with a payload root
//	                 and an end (EnclaveCathedralPins.RoomImage); no setting, catalog or broker names one
//	shape and price  the catalog's enclave section (enclave_catalog.go), fetched anew for each list and quote. The
//	                 person signs that price, and the broker holds the create to it
//	the decision     this device's approval router, kind 19 for a launch and kind 22 for a removal, waited for until a
//	                 person decides on an approval-capable device (enclaveDeviceDecision)
//	the guest        found through its verified admission and a Hello that proves its identity; its SSH host key from
//	                 a handshake it signs, over the private route SSH itself takes, never from its own word
//	its key          an untagged, single-use key of the person's own membership, minted by this device's credential
//	                 (QD-2030), only within a launch the person approved. The network's indexer enclave's is a tagged one,
//	                 made by the sign-in of an Owner or Admin beside the device (enclave_broker_indexer.go)
//	its config       the member's models, compute.disclosures and approvals keys, and no other
//	its egress       changed through this device's own gate and signed rows, an exit named by the verified config alone and
//	                 a move off none by the running incarnation's own word on what it took in (enclave_egress_device.go)
//	a removal        this device's signed revocation, then the broker's delete, then the enclave's cards retired
//
// It gives nothing it cannot prove, so these stay closed, each refused with its reason: an indexer enclave that holds
// the network's store, whose volume the policy line cannot pin, so a Community network has none; one where nobody is
// signed in to make its key; a restart without an approval, whether a person's or the keeper's, which needs an
// independent proof this client has none of (EnclaveStartAuthority); and any judgment that the provider lost a room,
// which the broker's view does not say. An approved start (kind 19) of a stopped enclave works.
//
// Nothing here opens a gate. While the newest policy pins no room every list, quote and launch answers
// no_enclave_provider, as a build without a source does, and the source is installed at all only where the policy names
// Cathedral or the member already has an enclave, whose stop and removal must outlast the pins.
//
// Safe for concurrent use: the source holds only its device and what reads it.

package sidecar

import (
	"bytes"
	"context"
	"crypto/ed25519"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var _ EnclaveEgressHost = (*enclaveBrokerSource)(nil)

// See the file header. Its seams are the reads and writes a test scripts; newEnclaveBrokerSource sets them to the
// device's own.
type enclaveBrokerSource struct {
	// The device's host of its enclaves' egress choices (§11.8).
	*EnclaveDeviceEgress
	device *Sidecar
	clock  Clock
	// The newest verified policy whose own term has not passed.
	policy func() (*ComputePolicy, error)
	// The catalog's machines, fetched first where fresh.
	offers func(ctx context.Context, fresh bool) ([]*EnclaveShape, error)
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
	// The member's harness config.
	harness func(ctx context.Context) (*MemberHarnessConfigRead, error)
	// What makes the indexer's key, nil where this host has no way to, and what its quote is made of beside the
	// machines: the tier of the network's store, its group inboxes, and what its balance has free, in nano-USD.
	indexerKeys  EnclaveAdminCommandRunner
	tier         func(ctx context.Context) (string, error)
	groupInboxes func(ctx context.Context) (map[Id]bool, error)
	available    func(ctx context.Context) (int64, error)
	// Whether every card of the incarnation's enclave is retired, and their retirement.
	cardsRetired func(ctx context.Context, sidecarId Id) (bool, error)
	retireCards  func(ctx context.Context, sidecarId Id) error
}

// The source and the controls EnclaveClientSettings.Provision answers with (see the file header).
// *EnclaveNoProviderError while the newest policy names no Cathedral rooms and the member has no enclave.
func EnclaveBrokerProvision(device *Sidecar) (EnclaveProvisionSource, *EnclaveLifecycle, error) {
	if device == nil {
		return nil, nil, enclaveNoProvider()
	}
	policies, err := device.ComputePolicyStore()
	if err != nil {
		return nil, nil, enclaveNoProvider()
	}
	// the newest held, past its term or not: a stop or a removal takes nothing from it
	if _, err := policies.Newest().CathedralPins(device.settings.Attest); err != nil && !enclaveMemberHasOne(device) {
		return nil, nil, enclaveNoProvider()
	}
	source, err := newEnclaveBrokerSource(device)
	if err != nil {
		return nil, nil, err
	}
	store, err := device.EnclaveSettingsStore()
	if err != nil {
		return nil, nil, err
	}
	return source, &EnclaveLifecycle{
		Sidecar:       device,
		Store:         store,
		Keeper:        &EnclaveKeeper{Store: store, Clock: device.clock, Observe: source.observe},
		DecideRemoval: source.Decide,
		Status:        source.status,
		Revoke:        source.revoke,
		Retire:        source.retire,
	}, nil
}

// No provider a room can be made on (§11.3), in the words of a build without a source.
func enclaveNoProvider() error {
	return &EnclaveNoProviderError{Gates: slices.Clone(enclaveProviderGates)}
}

// The source on device's own components.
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
	config, err := device.MemberHarnessConfig()
	if err != nil {
		return nil, err
	}
	agents, err := device.AgentsClient()
	if err != nil {
		return nil, err
	}
	compute, err := device.ComputeClient()
	if err != nil {
		return nil, err
	}
	minter := &cloudDeviceInviteMinter{sidecar: device}
	source := &enclaveBrokerSource{
		device:       device,
		clock:        device.clock,
		policy:       gate.PolicyCurrent,
		offers:       device.enclaveCatalogOffers,
		view:         client.Get,
		state:        device.verifiedConfigState,
		settings:     store.Read,
		mint:         minter.MintCloudInvite,
		harness:      config.Read,
		indexerKeys:  client.settings.IndexerKeys,
		groupInboxes: device.MailGroupInboxes,
		cardsRetired: agents.EnclaveCardsRetired,
		retireCards:  agents.RetireEnclaveCards,
	}
	source.reach = func(ctx context.Context) error {
		_, err := source.hostKeyRoute(ctx)
		return err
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
	source.available = func(ctx context.Context) (int64, error) {
		balance, err := compute.Balance(ctx)
		if err != nil {
			return 0, err
		}
		return balance.AvailableNanoUsd, nil
	}
	// a device that follows no config yet has no source either, and is asked again at the next use
	if source.EnclaveDeviceEgress, err = NewEnclaveDeviceEgress(&EnclaveDeviceEgressArgs{
		Device: device, View: source.view, Peer: source.RoomPeer, Settings: device.settings.Enclave.Egress,
	}); err != nil {
		return nil, err
	}
	return source, nil
}

// Whether device's member has had an enclave admitted, or the network an indexer, running or not.
func enclaveMemberHasOne(device *Sidecar) bool {
	state, err := device.verifiedConfigState()
	if err != nil || state == nil {
		return false
	}
	return slices.ContainsFunc(state.SidecarIds(), func(sidecarId Id) bool {
		return enclaveManagedAdmission(state, device.currentIdentity(), sidecarId) != nil
	})
}

// The admission of sidecarId where it is an incarnation the member of identity's device manages: their own agents'
// enclave's or the network's indexer's, revoked or not. Nil for any other sidecar.
func enclaveManagedAdmission(state *ConfigState, identity *SidecarIdentity, sidecarId Id) *ConfigEnclaveAdmission {
	if identity == nil || state == nil || state.NetworkId() != identity.NetworkId {
		return nil
	}
	memberId, member := configRowMember(state.SidecarRow(identity.SidecarId))
	admission, ok := ConfigRowEnclaveAdmission(state.SidecarRow(sidecarId))
	if !member || !ok || admission.Agents && admission.MemberId != memberId {
		return nil
	}
	return admission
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

// The image a new room is made of now, as the current policy pins it.
func (self *enclaveBrokerSource) roomImage() (*EnclaveRoomImage, error) {
	policy, err := self.policy()
	if err != nil {
		return nil, err
	}
	pins, err := policy.CathedralPins(self.device.settings.Attest)
	if err != nil {
		return nil, err
	}
	return pins.RoomImage(self.clock.Now().UnixMilli())
}

// See ProgramImportRoomsSource: what the image a new room is made of now says of imports in the signed policy.
func (self *enclaveBrokerSource) ImportRoomsImage() *ProgramImportRoomsImage {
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

// See EnclaveShapeSource: none while the policy pins no room to make, whatever the catalog lists.
func (self *enclaveBrokerSource) EnclaveShapes(ctx context.Context) ([]*EnclaveShape, error) {
	if _, err := self.roomImage(); err != nil {
		return nil, ctx.Err()
	}
	return self.offers(ctx, true)
}

// The current terms of review's seller and shape, and for a start the stopped incarnation it follows, as the broker
// shows it. Refused where this device could not finish the room, before anyone is asked and anything is charged: an
// agents' whose host key it never reads at step 9 runs out joining's time and is destroyed, and an indexer nobody can
// make the key of never enrolls.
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
	if index < 0 {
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
		NeedsKey: indexer,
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
	image, err := self.roomImage()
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
	self.device.followSshConfig(ctx)
	local, err := self.device.sshAttachIdentity()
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
	host := component.current()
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
		state, _, admission, err := self.targetRow(target)
		if err != nil || !admission.Agents || state.Suspended(target.SidecarId) {
			return false
		}
		_, standing := state.standingSidecar(target.SidecarId, self.clock.Now().UnixMilli())
		return standing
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

// See EnclaveAdminCommandRunner: the one command a launch runs is its incarnation's auth key. An agents' enclave's the
// device mints on its own membership (QD-2030) in place of an admin's; the indexer's tagged one the person signed in
// beside the device makes (runIndexerKey). Every other command is refused.
func (self *enclaveBrokerSource) RunAdminCommand(ctx context.Context, command *AdminCommand) ([]byte, error) {
	request, err := enclaveAuthKeyRequestOf(command)
	if err != nil {
		return nil, err
	}
	if len(request.Tags) != 0 {
		return self.runIndexerKey(ctx, command, request)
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
// verified config, whether the current policy still pins where Cathedral's rooms run, and whether the kept catalog
// still offers its shape. The view gives no reason for a failure, so a loss is never claimed here (ProviderLost).
// A balance is never reported ready either: it has the keeper restart a room, which takes the proof this client has none
// of (EnclaveStartAuthority), so nothing restarts unattended. The installer adds the cause of a stop.
func (self *enclaveBrokerSource) observe(ctx context.Context, target EnclaveLifecycleTarget) (*EnclaveKeeperObservation, error) {
	state, row, _, err := self.targetRow(target)
	if err != nil {
		return nil, err
	}
	view, err := self.view(ctx, target.EnclaveId)
	if enclaveBrokerHasNone(err) {
		// deleted, as a removal's status has it, so one cut off past the delete can be asked for again
		view, err = self.deletedView(ctx, target)
	}
	if err != nil {
		return nil, err
	}
	observation := &EnclaveKeeperObservation{View: view, Revoked: row.GetRevokedAt() != 0}
	if notAfter := row.GetNotAfter(); notAfter != 0 {
		observation.Expires = time.UnixMilli(notAfter)
	}
	if policy, err := self.policy(); err == nil {
		_, err := policy.CathedralPins(self.device.settings.Attest)
		observation.PinnedHost = err == nil
	}
	if shapes, err := self.offers(ctx, false); err == nil {
		// a catalog that did not read says nothing; a start quotes anew either way
		observation.CatalogOut = !slices.ContainsFunc(shapes, func(shape *EnclaveShape) bool {
			return shape.Provider == view.GetProvider() && shape.ShapeId == view.GetShape()
		})
	}
	if identity := self.device.currentIdentity(); identity != nil {
		_, _, observation.Administrator = enclaveIndexerAdministrator(state, identity.SidecarId, self.clock.Now().UnixMilli())
	}
	return observation, ctx.Err()
}

// Whether err is the broker's word that it holds no such enclave.
func enclaveBrokerHasNone(err error) bool {
	var refusal *ComputeServiceError
	return errors.As(err, &refusal) && refusal.Status == http.StatusNotFound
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
	rows, identity, newest := &enclaveRemovalRows{}, self.device.currentIdentity(), uint64(0)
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

// How far a removal has come: every incarnation revoked in the verified config, deleted at the broker, and its cards
// retired. Not known, so nothing is undone, for an enclave whose settings name another provider or a person's own cloud,
// which this broker's silence says nothing about. A stopped room is not gone: the delete ends the broker's record of it
// too.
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
	status := EnclaveRemovalStatus{Known: true, Revoked: len(rows.standing) == 0}
	view, err := self.view(ctx, target.EnclaveId)
	switch {
	case enclaveBrokerHasNone(err):
		status.VmGone = true
	case err != nil:
		return none, err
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

// Revokes every incarnation of target's enclave still admitted, each by this device's own signed act, and waits until
// this device has followed it.
func (self *enclaveBrokerSource) revoke(ctx context.Context, target EnclaveLifecycleTarget, effectKey []byte) error {
	rows, err := self.removalRows(target)
	if err != nil {
		return err
	}
	for _, sidecarId := range rows.standing {
		if err := self.revokeOne(ctx, sidecarId); err != nil {
			return err
		}
	}
	return nil
}

// Signs one sidecar's revocation, and answers once this device's log holds it.
func (self *enclaveBrokerSource) revokeOne(ctx context.Context, sidecarId Id) error {
	_, pins, err := self.device.SignAgentAct(ctx, sidecarId, AgentActRevoke, false, 0, SidecarActConfirmed, nil)
	if err != nil {
		return err
	}
	follower := self.device.ConfigFollower()
	if follower == nil {
		return ErrSidecarActNoAuthority
	}
	for _, pin := range pins {
		if _, err := follower.Client().WaitFor(ctx, pin.GetVersion()); err != nil {
			return err
		}
	}
	return nil
}

// Retires the removed enclave's cards (§20.5), never those of one that still stands.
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
	return self.retireCards(ctx, rows.sidecarId)
}
