//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The room host (DESIGN-COMPUTE §4.7, §11.7, §11.11; QD-1632, QD-1698): what a person's own device brings to an enclave
// that URnetwork's broker starts for it, on every computer, phone and browser that opens a Sidecar. It is installed where nothing
// else provides an enclave (EnclaveClientSettings.Rooms), and offers a machine only while two sides both say so:
//
//	offered   the server's price list names a seller this build knows, with its shape and price (GET /compute/tiers,
//	          enclave_offers). Before the seller is on sale the list is empty, and every page says that no provider is
//	          available yet
//	pinned    the device's own current compute policy names that seller's host and image (EnclavePins). The server alone
//	          can't open a room: a device whose policy pins nothing offers nothing
//
// The one such seller is Cathedral as offered: its rooms show no evidence of their own, so a room carries no label, and
// a person reads its disclosure before anything is charged. A room that receives the network's mail is the same kind of
// room at the same price (enclave_provision_broker_indexer.go). An enclave in the person's own cloud never comes through
// here (cloud_wizard.go).
//
// The offer and the pins decide what is created and started. An enclave that exists stays readable, and can be stopped
// and removed, when either is gone.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The device's side of a brokered room. Its fields are set once, and every answer is read anew.
type enclaveRoomHost struct {
	device *Sidecar
	client *EnclaveClient
	store  *EnclaveSettingsStore
	gate   *ComputePolicyGate
	// the host of its enclaves' egress choices (enclave_provision_broker_egress.go)
	*EnclaveDeviceEgress
}

var _ EnclaveProvisionSource = (*enclaveRoomHost)(nil)
var _ EnclaveStartAuthority = (*enclaveRoomHost)(nil)
var _ enclavePredecessorHost = (*enclaveRoomHost)(nil)
var _ enclaveIncarnationHost = (*enclaveRoomHost)(nil)
var _ EnclaveInspector = (*enclaveRoomHost)(nil)

// Lets provisionHost build the room host, in ur.io's page too.
func init() {
	provisionEnclaveRooms = newEnclaveRoomHost
}

// The host and the lifecycle for device. A component this build or this device lacks answers its own error, which reads
// as no provider (provisionHost).
func newEnclaveRoomHost(device *Sidecar) (EnclaveProvisionSource, *EnclaveLifecycle, error) {
	if device == nil {
		return nil, nil, ErrEnclaveNoProvider
	}
	client, err := device.EnclaveClient()
	if err != nil {
		return nil, nil, err
	}
	store, err := device.EnclaveSettingsStore()
	if err != nil {
		return nil, nil, err
	}
	gate, err := device.ComputePolicyGate()
	if err != nil {
		return nil, nil, err
	}
	host := &enclaveRoomHost{device: device, client: client, store: store, gate: gate}
	if host.EnclaveDeviceEgress, err = newEnclaveRoomEgress(host); err != nil {
		return nil, nil, err
	}
	keeper := &EnclaveKeeper{Store: store, Clock: device.clock, Observe: host.observe, RevokeLost: host.revokeEnded}
	return host, &EnclaveLifecycle{
		Sidecar: device, Store: store, Keeper: keeper, DecideRemoval: host.Decide,
		Status: host.status, Revoke: host.revoke, sweep: host.sweep, Retire: host.retire,
	}, nil
}

// One seller's row of the price list, as api writes it.
type enclaveRoomOffer struct {
	ShapeId        string `json:"shape_id"`
	Provider       string `json:"provider"`
	HourNanoUsd    int64  `json:"hour_nano_usd"`
	ReserveNanoUsd int64  `json:"reserve_nano_usd"`
}

// The rows of the price list api answers now whose seller this build opens a room at. A seller it doesn't know is left
// out; a row that doesn't read refuses the answer.
func (self *enclaveRoomHost) offers(ctx context.Context) ([]*enclaveRoomOffer, error) {
	compute, err := self.device.ComputeClient()
	if err != nil {
		return nil, err
	}
	tiers, err := compute.Tiers(ctx)
	if err != nil {
		return nil, err
	}
	return readEnclaveRoomOffers(tiers.PriceList)
}

// The price list's enclave_offers, which is absent while nothing is on sale.
func readEnclaveRoomOffers(priceList json.RawMessage) ([]*enclaveRoomOffer, error) {
	list := struct {
		EnclaveOffers []*enclaveRoomOffer `json:"enclave_offers"`
	}{}
	if err := json.Unmarshal(priceList, &list); err != nil {
		return nil, ErrComputeServiceAnswer
	}
	offers := []*enclaveRoomOffer{}
	for _, offer := range list.EnclaveOffers {
		if offer == nil || !enclaveLaunchWord(offer.Provider) || !enclaveLaunchWord(offer.ShapeId) || offer.HourNanoUsd <= 0 ||
			slices.ContainsFunc(offers, func(prior *enclaveRoomOffer) bool {
				return prior.Provider == offer.Provider && prior.ShapeId == offer.ShapeId
			}) {
			return nil, ErrComputeServiceAnswer
		}
		if offer.Provider == EnclaveProviderCathedral {
			offers = append(offers, offer)
		}
	}
	return offers, nil
}

// Where the current policy has provider's rooms run. An expired policy is asked for once more first.
func (self *enclaveRoomHost) pins(ctx context.Context, provider string, operation ComputeRemoteOperation) (*EnclavePins, error) {
	policy, err := self.gate.PolicyCurrent()
	if err != nil {
		if refreshErr := self.gate.RemoteWork(ctx, operation); refreshErr != nil {
			return nil, refreshErr
		}
		if policy, err = self.gate.PolicyCurrent(); err != nil {
			return nil, err
		}
	}
	return policy.EnclavePins(provider, self.gate.Now())
}

// The machines a person can choose now: what the server sells, while the policy pins its host and image. No label and no
// CPU family is claimed for a room, since it shows no evidence of either.
func (self *enclaveRoomHost) EnclaveShapes(ctx context.Context) ([]*EnclaveShape, error) {
	offers, err := self.offers(ctx)
	if err != nil || len(offers) == 0 {
		return nil, err
	}
	shapes := []*EnclaveShape{}
	for _, offer := range offers {
		_, err := self.pins(ctx, offer.Provider, ComputeRemoteEnclaveCreate)
		if errors.Is(err, ErrEnclavePinsAbsent) {
			continue
		}
		if err != nil {
			return nil, err
		}
		shapes = append(shapes, &EnclaveShape{Provider: offer.Provider, ShapeId: offer.ShapeId, HourNanoUsd: offer.HourNanoUsd})
	}
	return shapes, nil
}

// The price of the review's machine now. A start also needs the broker's word that the incarnation before it ended.
func (self *enclaveRoomHost) Quote(ctx context.Context, review EnclaveLaunchReview) (EnclaveLaunchQuote, error) {
	none := EnclaveLaunchQuote{}
	shapes, err := self.EnclaveShapes(ctx)
	if err != nil {
		return none, err
	}
	if len(shapes) == 0 {
		return none, &EnclaveNoProviderError{Gates: slices.Clone(enclaveProviderGates)}
	}
	index := slices.IndexFunc(shapes, func(shape *EnclaveShape) bool {
		return shape.Provider == review.Provider && shape.ShapeId == review.Shape
	})
	if index < 0 || review.Label != "" || review.Incarnation == 0 {
		return none, ErrEnclaveShapeUnoffered
	}
	quote := EnclaveLaunchQuote{Provider: shapes[index].Provider, HourNanoUsd: shapes[index].HourNanoUsd}
	if review.Incarnation == 1 {
		return quote, nil
	}
	view, err := self.client.Get(ctx, review.EnclaveId)
	if err != nil {
		return none, err
	}
	if view.GetState() != protocol.EnclaveState_ENCLAVE_STATE_STOPPED && view.GetState() != protocol.EnclaveState_ENCLAVE_STATE_FAILED ||
		view.GetProvider() != review.Provider {
		return none, ErrEnclaveLaunchChanged
	}
	quote.StoppedIncarnation = view.GetIncarnation()
	return quote, nil
}

// The newest incarnation the broker holds for enclaveId, 0 where it holds none.
func (self *enclaveRoomHost) latestIncarnation(ctx context.Context, enclaveId Id) (uint64, error) {
	view, err := self.client.Get(ctx, enclaveId)
	if enclaveRoomUnknown(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return view.GetIncarnation(), nil
}

// Files the request on the person's own approval page and waits for its answer there.
func (self *enclaveRoomHost) Decide(ctx context.Context, canonical []byte) (*bridge.Signed, error) {
	return self.device.enclaveDeviceDecision(ctx, canonical, nil, nil)
}

// The one command an agents' room needs is its own single-use key, which this device mints with its own proof
// (cloud_device_invite.go). An indexer's comes from MintIndexerKey. Every other admin command is refused.
func (self *enclaveRoomHost) RunAdminCommand(ctx context.Context, command *AdminCommand) ([]byte, error) {
	if command == nil || command.Method != enclaveAuthKeyMethod || command.Path != enclaveAuthKeyPath {
		return nil, ErrSidecarGateDenied
	}
	args := struct {
		DurationSeconds int64    `json:"duration_seconds"`
		MaxUses         int      `json:"max_uses"`
		Tags            []string `json:"tags"`
	}{}
	if err := json.Unmarshal(command.Body, &args); err != nil || args.MaxUses != 1 || len(args.Tags) != 0 {
		return nil, ErrSidecarGateDenied
	}
	minter := &cloudDeviceInviteMinter{sidecar: self.device}
	key, err := minter.MintCloudInvite(ctx, time.Duration(args.DurationSeconds)*time.Second)
	if err != nil {
		return nil, err
	}
	defer key.Erase()
	return json.Marshal(&enclaveAuthKeyResult{AuthKey: key.Bearer()})
}

// The policy's image for a new incarnation. A room keeps no volume of its own: what it holds beside the vault is lost
// when it ends.
func (self *enclaveRoomHost) RoomImage(ctx context.Context, review EnclaveLaunchReview) (EnclaveRoomImage, error) {
	operation := ComputeRemoteEnclaveCreate
	if 1 < review.Incarnation {
		operation = ComputeRemoteEnclaveStart
	}
	pins, err := self.pins(ctx, review.Provider, operation)
	if err != nil {
		return EnclaveRoomImage{}, err
	}
	root, err := pins.Image.PayloadRoot()
	if err != nil {
		return EnclaveRoomImage{}, err
	}
	return EnclaveRoomImage{Version: pins.Image.Version, PayloadRootSha256: root, ProfileExpiresMs: pins.Image.ExpiresMs}, nil
}

// The admitted incarnation's client on this device's own connection, its Hello run first so that the caller finds a
// verified peer.
func (self *enclaveRoomHost) RoomPeer(ctx context.Context, target EnclaveLifecycleTarget) (*Subprotocol, Id, error) {
	link := self.device.runningSubprotocol()
	if link == nil {
		return nil, Id{}, ErrEnclaveSettingsUnavailable
	}
	clientId, err := self.device.listenersHostClient(ctx, link, target.SidecarId)
	if err != nil {
		return nil, Id{}, err
	}
	if err := link.EnsureHello(ctx, clientId); err != nil {
		return nil, Id{}, err
	}
	return link, clientId, nil
}

// Ends the read of a room's host key once the key is known: nothing is signed in to.
var errEnclaveRoomHostKeyRead = errors.New("enclave: the room's host key is read")

// The host key the room's own SSH server proves it holds, raw. The connection is this device's private one to the
// admitted incarnation, it ends before any sign-in, and the caller compares the key.
func (self *enclaveRoomHost) RoomHostKey(ctx context.Context, target EnclaveLifecycleTarget) ([]byte, error) {
	component, err := sidecarComputeComponent[remoteHarnessComponent](self.device, remoteHarnessComponentName)
	if err != nil {
		return nil, err
	}
	host := component.current()
	identity := self.device.currentIdentity()
	if host == nil || host.enclaveDial == nil || identity == nil {
		return nil, ErrEnclaveSettingsUnavailable
	}
	window := &sshEnclaveWindow{core: self.device, network: identity.NetworkId, device: target.SidecarId, allowed: func() bool {
		return ctx.Err() == nil && self.admits(target)
	}}
	if !window.allowed() {
		return nil, ErrEnclaveAdmitSigner
	}
	conn, err := host.enclaveDial(context.WithValue(ctx, sshEnclaveWindowKey{}, window), identity.NetworkId, target.SidecarId)
	if err != nil {
		return nil, err
	}
	if conn == nil {
		return nil, ErrEnclaveSettingsUnavailable
	}
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	var hostKey []byte
	_, _, _, err = ssh.NewClientConn(conn, target.SidecarId.String(), &ssh.ClientConfig{
		User: "agent", HostKeyAlgorithms: []string{ssh.KeyAlgoED25519},
		HostKeyCallback: func(name string, address net.Addr, key ssh.PublicKey) error {
			raw, ok := sshPlainDeviceKey(key)
			if !ok {
				return ErrEnclaveEvidenceInvalid
			}
			hostKey = bytes.Clone(raw)
			return errEnclaveRoomHostKeyRead
		},
	})
	if len(hostKey) == 0 {
		return nil, errors.Join(ErrEnclaveSettingsUnavailable, err)
	}
	return hostKey, ctx.Err()
}

// Whether the verified state admits target as an incarnation of its enclave now.
func (self *enclaveRoomHost) admits(target EnclaveLifecycleTarget) bool {
	state, err := self.device.verifiedConfigState()
	if err != nil {
		return false
	}
	row, standing := state.standingSidecar(target.SidecarId, self.device.clock.Now().UnixMilli())
	admission, admitted := ConfigRowEnclaveAdmission(row)
	return standing && admitted && admission.EnclaveTagId == EnclaveIdTagAtom(target.EnclaveId) &&
		!state.Suspended(target.SidecarId) && !state.Parked(target.SidecarId)
}

// The keys of the member's harness config a room is given, as the guest takes them (EnclaveSealArgs.HarnessConfig). The
// room reads the current values from the vault itself, so these are what it starts with.
func (self *enclaveRoomHost) RoomHarnessConfig(ctx context.Context, review EnclaveLaunchReview) ([]byte, error) {
	store, err := self.device.MemberHarnessConfig()
	if err != nil {
		return nil, err
	}
	read, err := store.Read(ctx)
	if err != nil {
		return nil, err
	}
	if read.Source != MemberHarnessConfigSourceFile && read.Source != MemberHarnessConfigSourceMissing {
		return nil, ErrHarnessConfigUnavailable
	}
	config := map[string]json.RawMessage{}
	for _, name := range []string{"models", "approvals"} {
		if value, ok := read.Key(name); ok {
			config[name] = value
		}
	}
	if value, ok := read.Key("compute", "disclosures"); ok {
		compute, err := json.Marshal(map[string]json.RawMessage{"disclosures": value})
		if err != nil {
			return nil, err
		}
		config["compute"] = compute
	}
	return json.Marshal(config)
}

// The person's press on Start, or the keeper this member chose, stands behind a start with no approval of its own
// (QD-2076). It is held to the network, member and device of the review, to the exact bootstrap by its key, and for the
// keeper to the settings file naming this device.
func (self *enclaveRoomHost) AuthorizeEnclaveStart(ctx context.Context, target EnclaveLifecycleTarget, review EnclaveLaunchReview, mode uint32, key [sha256.Size]byte) error {
	if mode != EnclaveStartPerson && mode != EnclaveStartKeeper || key == ([sha256.Size]byte{}) || target.EnclaveId != review.EnclaveId ||
		target.Incarnation == 0 || review.Incarnation <= target.Incarnation || review.Provider != EnclaveProviderCathedral {
		return ErrSidecarGateDenied
	}
	place, err := self.store.place()
	if err != nil {
		return err
	}
	if place.sidecarId != review.DeviceId || place.memberId != review.MemberId || !place.authority.ApprovalCapable(place.sidecarId) {
		return ErrSidecarGateDenied
	}
	read, err := self.store.readAt(ctx, place, review.EnclaveId)
	if err != nil {
		return err
	}
	if read.File == nil || len(read.PassedOver) != 0 || !place.authority.ConfigWriter(read.WriterSidecarId, place.memberId) ||
		mode == EnclaveStartKeeper && (read.File.Keeper == nil || *read.File.Keeper != place.sidecarId) {
		return ErrSidecarGateDenied
	}
	return ctx.Err()
}

// Whether the member's saved file is of a brokered room. An enclave in the person's own cloud answers
// ErrEnclaveSettingsUnavailable: the cloud wizard, not this host, knows its state.
func (self *enclaveRoomHost) room(ctx context.Context, enclaveId Id) (*EnclaveSettingsRead, *enclaveSettingsPlace, error) {
	place, err := self.store.place()
	if err != nil {
		return nil, nil, err
	}
	read, err := self.store.readAt(ctx, place, enclaveId)
	if err != nil {
		return nil, nil, err
	}
	if read.File == nil || read.File.Provider != EnclaveProviderCathedral {
		return nil, nil, ErrEnclaveSettingsUnavailable
	}
	return read, place, nil
}

// The keeper's facts of one incarnation (EnclaveKeeper.Observe). While a room runs, nothing but the broker's own answer
// can keep a person from stopping it: a price list or a policy that can't be read only takes the start away.
func (self *enclaveRoomHost) observe(ctx context.Context, target EnclaveLifecycleTarget) (*EnclaveKeeperObservation, error) {
	read, place, err := self.room(ctx, target.EnclaveId)
	if err != nil {
		return nil, err
	}
	view, err := self.client.Get(ctx, target.EnclaveId)
	if err != nil {
		return nil, err
	}
	state, err := self.device.verifiedConfigState()
	if err != nil {
		return nil, err
	}
	facts := &EnclaveKeeperObservation{View: view, Administrator: configRoleAdmitsMembers(state.Member(place.memberId).GetRole())}
	if row := state.SidecarRow(target.SidecarId); row != nil {
		facts.Revoked = row.GetRevokedAt() != 0
		if row.GetNotAfter() != 0 {
			facts.Expires = time.UnixMilli(row.GetNotAfter())
		}
	}
	ended := view.GetState() == protocol.EnclaveState_ENCLAVE_STATE_STOPPED || view.GetState() == protocol.EnclaveState_ENCLAVE_STATE_FAILED
	facts.ProviderLost = view.GetState() == protocol.EnclaveState_ENCLAVE_STATE_FAILED && view.GetFailure() == EnclaveFailureLost
	_, pinsErr := self.pins(ctx, read.File.Provider, ComputeRemoteEnclaveStart)
	facts.PinnedHost = pinsErr == nil
	offers, err := self.offers(ctx)
	if err != nil && ended {
		return nil, err
	}
	facts.CatalogOut = err == nil && !slices.ContainsFunc(offers, func(offer *enclaveRoomOffer) bool {
		return offer.Provider == read.File.Provider && offer.ShapeId == read.File.Shape
	})
	if ended || view.GetState() == protocol.EnclaveState_ENCLAVE_STATE_STOPPING {
		stop, known := self.stopOf(ctx, target, place)
		facts.Stop = enclaveStopWithBroker(view, stop, known)
	}
	if facts.Stop.Cause == EnclaveStopBalance {
		facts.BalanceReady = self.balanceReady(ctx)
	}
	return facts, nil
}

// Whether the network has credit for a start now.
func (self *enclaveRoomHost) balanceReady(ctx context.Context) bool {
	compute, err := self.device.ComputeClient()
	if err != nil {
		return false
	}
	balance, err := compute.Balance(ctx)
	return err == nil && balance.State.CanPay() && 0 < balance.BalanceNanoUsd
}

// The last stop the member's own devices recorded for this incarnation, and whether the record could be read.
func (self *enclaveRoomHost) stopOf(ctx context.Context, target EnclaveLifecycleTarget, place *enclaveSettingsPlace) (EnclaveStopRecord, bool) {
	none := EnclaveStopRecord{}
	record, err := self.device.Record()
	if err != nil {
		return none, false
	}
	reader := record.Reader()
	if reader == nil {
		return none, false
	}
	if err := reader.Sync(ctx, place.vaultId); err != nil {
		return none, false
	}
	if _, err := reader.FetchBodies(ctx, place.vaultId, func(entry *RecordReadEntry) bool { return entry.Kind() == RecordKindEnclave }); err != nil {
		return none, false
	}
	entries, complete := reader.enclaveEntriesWhole(place.vaultId)
	if !complete {
		return none, false
	}
	return enclaveStopOfTarget(entries, target, func(writer Id) bool { return place.authority.ConfigWriter(writer, place.memberId) }), true
}

// The newest stop or loss among entries for target that one of the member's own devices wrote. A room can write to its
// sponsor's record too, so its own word about its end counts for nothing. A tainted run's stop is read as any other: only
// the entry's ids and cause are, never its text.
func enclaveStopOfTarget(entries []*RecordReadEntry, target EnclaveLifecycleTarget, writer func(Id) bool) EnclaveStopRecord {
	stop := EnclaveStopRecord{}
	for _, entry := range entries {
		if entry.State != RecordEntryLive || entry.BodyInvalid || entry.BodyGeneric || len(entry.Body) == 0 {
			continue
		}
		body := &protocol.EnclaveEntryBody{}
		if proto.Unmarshal(entry.Body, body) != nil || RecordBodyValidate(RecordKindEnclave, body) != nil ||
			!bytes.Equal(body.GetEnclaveId(), target.EnclaveId.Bytes()) || body.GetIncarnation() != target.Incarnation ||
			!bytes.Equal(body.GetSidecarId(), target.SidecarId.Bytes()) {
			continue
		}
		writerId, err := IdFromBytes(entry.Header.Header.GetWriterSidecarId())
		if err != nil || writerId == target.SidecarId || !writer(writerId) {
			continue
		}
		switch {
		case body.GetEvent() == enclaveRecordLost && !entry.Flagged:
			stop = EnclaveStopRecord{Cause: EnclaveStopLoss}
		case body.GetEvent() != enclaveRecordStop:
		case body.GetCause() == enclaveRecordPerson:
			stop = EnclaveStopRecord{Cause: EnclaveStopPerson}
		case body.GetCause() == enclaveRecordBalance:
			stop = EnclaveStopRecord{Cause: EnclaveStopBalance}
		case body.GetCause() == recordEnclaveCauseRun:
			runId, err := IdFromBytes(body.GetCauseRunId())
			if err == nil {
				stop = EnclaveStopRecord{Cause: EnclaveStopRun, RunId: runId, Tainted: body.GetCauseRunTainted()}
			}
		}
	}
	return stop
}

// Why a room ended: the record's word, and what the broker alone knows. A standing hold is why nothing starts, whoever
// stopped the room before it. That the balance ended one counts only behind a record that could be read and names no
// other cause, so nothing starts again unasked.
func enclaveStopWithBroker(view *protocol.EnclaveView, stop EnclaveStopRecord, known bool) EnclaveStopRecord {
	switch {
	case view.GetFailure() == EnclaveFailureHold:
		return EnclaveStopRecord{Cause: EnclaveStopHold}
	case view.GetFailure() == EnclaveFailureBalance && known && stop.Cause == "":
		return EnclaveStopRecord{Cause: EnclaveStopBalance}
	}
	return stop
}

// What a removal has done so far: revoked once no incarnation of the enclave stands, and its cards retired once none of
// any of them does. An enclave of which nothing was ever admitted is addressed by its own id (enclaveRemovalSubject),
// and only its settings and the broker's record remain of it.
func (self *enclaveRoomHost) status(ctx context.Context, target EnclaveLifecycleTarget) (EnclaveRemovalStatus, error) {
	none := EnclaveRemovalStatus{}
	state, err := self.device.verifiedConfigState()
	if err != nil {
		return none, err
	}
	if state == nil {
		return none, ErrEnclaveSettingsUnavailable
	}
	standing := enclaveStanding(state, target.EnclaveId)
	never := target.SidecarId == target.EnclaveId
	admission, admitted := ConfigRowEnclaveAdmission(state.SidecarRow(target.SidecarId))
	if never && len(standing) != 0 || !never && (!admitted || admission.EnclaveTagId != EnclaveIdTagAtom(target.EnclaveId)) {
		return none, nil
	}
	// the network's mail indexer is out of the log once its designation is too
	status := EnclaveRemovalStatus{Known: true, Revoked: len(standing) == 0 && (admission.Agents || !state.enclaveIndexerNamed(target.EnclaveId))}
	view, err := self.client.Get(ctx, target.EnclaveId)
	switch {
	case enclaveRoomUnknown(err):
		// the broker keeps no row of an enclave it has removed
		status.VmGone = true
	case err != nil:
		return none, err
	case view.GetIncarnation() < target.Incarnation:
		// only a start that was saved and never reached the broker is ahead of it
		read, _, err := self.room(ctx, target.EnclaveId)
		if err != nil {
			return none, err
		}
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
		default:
			status.Starting = true
		}
	}
	if never {
		status.CardsRetired = true
		return status, nil
	}
	if !admission.Agents {
		status.CardsRetired = true
		return status, nil
	}
	agents, err := self.device.AgentsClient()
	if err != nil {
		return none, err
	}
	names, err := agents.enclaveCards(ctx, target.SidecarId)
	if err != nil && !errors.Is(err, ErrAgentsRepoAbsent) {
		return none, err
	}
	status.CardsRetired = len(names) == 0
	return status, nil
}

// The removal's revocation, on the person's approved removal: every incarnation that still stands, and for a mail indexer
// the end of its designation.
func (self *enclaveRoomHost) revoke(ctx context.Context, target EnclaveLifecycleTarget, effectKey []byte) error {
	if err := self.sweep(ctx, target, effectKey); err != nil {
		return err
	}
	return self.device.retireEnclaveIndexer(ctx, target.EnclaveId)
}

// Revokes every incarnation of the enclave that still stands, each by this device's own signed act. A guest that was
// admitted after its enclave's removal is revoked without an effect's key.
func (self *enclaveRoomHost) sweep(ctx context.Context, target EnclaveLifecycleTarget, effectKey []byte) error {
	if len(effectKey) != 0 && len(effectKey) != sha256.Size {
		return ErrSidecarGateDenied
	}
	state, err := self.device.verifiedConfigState()
	if err != nil {
		return err
	}
	if state == nil {
		return ErrEnclaveSettingsUnavailable
	}
	for _, sidecarId := range enclaveStanding(state, target.EnclaveId) {
		standing := EnclaveLifecycleTarget{EnclaveId: target.EnclaveId, SidecarId: sidecarId, Incarnation: target.Incarnation}
		if err := self.device.revokeEnclave(ctx, standing, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED); err != nil {
			return err
		}
	}
	return nil
}

// The revocation of a room that ended without signing its own. The broker's machine is gone the moment it stops, so a
// stopped room seldom gets to it. A lost one is revoked as lost, which a later incarnation's sessions are held to.
func (self *enclaveRoomHost) revokeEnded(ctx context.Context, target EnclaveLifecycleTarget) error {
	view, err := self.client.Get(ctx, target.EnclaveId)
	if err != nil {
		return err
	}
	if view.GetIncarnation() < target.Incarnation {
		return ErrEnclaveSettingsConflict
	}
	reason := bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED
	if view.GetIncarnation() == target.Incarnation {
		switch view.GetState() {
		case protocol.EnclaveState_ENCLAVE_STATE_STOPPED, protocol.EnclaveState_ENCLAVE_STATE_DELETED:
		case protocol.EnclaveState_ENCLAVE_STATE_FAILED:
			if view.GetFailure() == EnclaveFailureLost {
				reason = bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST
			}
		default:
			return ErrEnclaveLaunchChanged
		}
	}
	return self.device.revokeEnclave(ctx, target, reason)
}

// Before a next incarnation is asked for, the one before it holds no admission any more.
func (self *enclaveRoomHost) settlePredecessor(ctx context.Context, target EnclaveLifecycleTarget) error {
	return self.revokeEnded(ctx, target)
}

// Retires the cards of the enclave's agents, whose rooms are gone.
func (self *enclaveRoomHost) retire(ctx context.Context, target EnclaveLifecycleTarget, effectKey []byte) error {
	if len(effectKey) != sha256.Size {
		return ErrSidecarGateDenied
	}
	agents, err := self.device.AgentsClient()
	if err != nil {
		return err
	}
	_, err = agents.RetireEnclave(ctx, target.SidecarId)
	return err
}

// The live card of one incarnation (EnclaveInspector, which the provisioner asks): the broker's view, and why the room ended. An answer that can't be
// had leaves the card at its saved values.
func (self *enclaveRoomHost) InspectEnclave(ctx context.Context, enclaveId Id, incarnation uint64) (*EnclaveInspection, error) {
	read, place, err := self.room(ctx, enclaveId)
	if err != nil {
		return nil, err
	}
	view, err := self.client.Get(ctx, enclaveId)
	if enclaveRoomUnknown(err) || err == nil && view.GetIncarnation() < incarnation {
		return nil, errors.Join(ErrEnclaveSettingsUnavailable, errEnclaveUnplaced)
	}
	if err != nil {
		return nil, errors.Join(ErrEnclaveSettingsUnavailable, err)
	}
	if view.GetIncarnation() != incarnation {
		return nil, ErrEnclaveSettingsUnavailable
	}
	inspection := &EnclaveInspection{View: view}
	state := read.File.Incarnation(incarnation)
	if state == nil {
		return nil, ErrEnclaveSettingsUnavailable
	}
	switch view.GetState() {
	case protocol.EnclaveState_ENCLAVE_STATE_STOPPING, protocol.EnclaveState_ENCLAVE_STATE_STOPPED, protocol.EnclaveState_ENCLAVE_STATE_FAILED:
		known := true
		var stop EnclaveStopRecord
		if state.SidecarId != nil {
			target := EnclaveLifecycleTarget{EnclaveId: enclaveId, SidecarId: *state.SidecarId, Incarnation: incarnation}
			stop, known = self.stopOf(ctx, target, place)
		}
		inspection.StopCause = string(enclaveStopWithBroker(view, stop, known).Cause)
		if inspection.StopCause == "" && known && view.GetFailure() == EnclaveFailureLost {
			inspection.StopCause = string(EnclaveStopLoss)
		}
	}
	return inspection, nil
}
