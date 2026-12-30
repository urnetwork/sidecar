// The C3 boundary for lifecycle and provisioning. A compiled route
// provides no offer, credential, identity, admission or spend authority.
package computeservice

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"slices"
	"strconv"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"google.golang.org/protobuf/proto"
)

// Only a provisioned process may install this service. Its transient
// relay is shared with the VM handler, never with persistence.
type EnclaveBroker struct {
	rooms     *EnclaveOrchestrator
	records   enclaveDirectory
	authority EnclaveBrokerAuthority
	relay     enclaveRelay
	// The networks' own MCP enclaves (enclave_mcp_install.go). Nil keeps none.
	mcp *McpEnclaveBroker
}

// Each call must obtain fresh independent proof for this operation from
// the authenticated device and current policy. For management it covers
// the exact origin, scope, role and any person confirmation. A start also
// requires provider, catalog, ticket, image, disclosure and budget checks.
// A designation alone cannot satisfy a keeper's machine and loss checks.
type EnclaveBrokerAuthority interface {
	AuthorizeEnclave(context.Context, *ComputeCaller, EnclaveBrokerCheck) error
	EnclaveOffer(context.Context, *ComputeCaller, EnclaveBrokerCheck) (*EnclaveBrokerOffer, error)
}

// No unverified role, selector or effect key can authorize a request.
// Launch carries the proposed B. Current, if present, came from the store.
type EnclaveBrokerCheck struct {
	Route     string
	Current   *EnclaveRecord
	Launch    *protocol.EnclaveCreateRequest
	EffectKey [32]byte
	Ready     *protocol.EnclaveReadyReport
}

// The selected offer, from a verified live catalog and billing policy.
// Community's spend proof must be supplied separately because the broker
// does not hold the community's configuration.
type EnclaveBrokerOffer struct {
	// Only current independent policy may certify an explicitly designated
	// keeper's placement, and a suspension recovered by a top-up or a loss
	// the seller confirmed as what its start is made for.
	KeeperMachineAllowed bool
	SuspensionRecovered  bool
	LossConfirmed        bool
	Shape                *ComputeProviderShape
	PricePerHourNanoUsd  int64
	Tier                 string
	AccountCpuMaxCount   int
	Egress               sidecar.EnclaveEgressMode
	Kept                 bool
	CommunitySpend       sidecar.SpendState
	// What the incarnation's charges name (enclave_charge_terms.go). Nil
	// where the installation's Attribution keeps them itself.
	Charge *EnclaveChargeTerms
}

// Read current records, including the latest incarnation on effect
// lookup, without using a caller-supplied network.
type enclaveDirectory interface {
	latestEnclave(context.Context, sidecar.Id, sidecar.Id) (*EnclaveRecord, error)
	enclaveIds(context.Context, sidecar.Id) ([]sidecar.Id, error)
}

// Bind to the orchestrator's own guarded store and clock.
func NewEnclaveBroker(rooms *EnclaveOrchestrator, authority EnclaveBrokerAuthority) (*EnclaveBroker, error) {
	if rooms == nil || rooms.clock == nil || rooms.settings == nil || rooms.settings.Enclave == nil || authority == nil {
		return nil, ErrEnclaveInvalid
	}
	records, ok := rooms.store.(enclaveDirectory)
	if !ok {
		return nil, ErrEnclaveInvalid
	}
	return &EnclaveBroker{rooms: rooms, records: records, authority: authority}, nil
}

func init() {
	registerComputeRoutes(map[string]ComputeHandler{
		ComputeRouteEnclaveCreate:       enclaveHandle,
		ComputeRouteEnclaveList:         enclaveHandle,
		ComputeRouteEnclaveGet:          enclaveHandle,
		ComputeRouteEnclaveStart:        enclaveHandle,
		ComputeRouteEnclaveStop:         enclaveHandle,
		ComputeRouteEnclaveDelete:       enclaveHandle,
		ComputeRouteEnclaveEvidenceGet:  enclaveHandle,
		ComputeRouteEnclaveEvidencePost: enclaveHandle,
		ComputeRouteEnclaveProvision:    enclaveHandle,
	})
	registerComputeApprovalKind(ComputeApprovalKindEnclaveCreate, enclaveAdmit)
}

// Guard the caller here and again at use. The signed action is checked
// against the exact request in launch, including on a conditional start.
func enclaveAdmit(req *ComputeRequest) *ComputeRefusal {
	if req.engine.deps.enclaves == nil {
		return NewComputeRefusal(ComputeRefusalUnavailable)
	}
	if !enclaveDevice(req.Caller) {
		return NewComputeRefusal(ComputeRefusalScope)
	}
	return nil
}

// A person device only. A tagged recipient has one narrower path.
func enclaveDevice(c *ComputeCaller) bool {
	return c != nil && c.NetworkId != (sidecar.Id{}) && c.SidecarId != (sidecar.Id{}) && c.MemberId != (sidecar.Id{}) &&
		!c.Tagged() && !c.EnclaveIncarnation && !c.Ephemeral && !c.ReadOnly && !c.DelegationAdmitted && (c.Community || c.Consented)
}

// The path spelling must match an opaque id exactly.
func enclavePathId(req *ComputeRequest) (sidecar.Id, bool) {
	raw := req.PathValue("id")
	data, err := hex.DecodeString(raw)
	if err != nil || len(data) != len(sidecar.Id{}) {
		return sidecar.Id{}, false
	}
	id := sidecar.Id(data)
	return id, id != (sidecar.Id{}) && sidecar.EvsKeyId(id) == raw
}

// Strict deterministic protobuf. A discarded field changes the bytes
// on projection, as do duplicate fields and other alternate encodings.
func enclaveBody(req *ComputeRequest, msg proto.Message) bool {
	body, ok := req.ReadBody()
	if !ok {
		return false
	}
	if msg == nil {
		if len(body) == 0 {
			return true
		}
	} else if (proto.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(body, msg) == nil {
		canonical, err := proto.MarshalOptions{Deterministic: true}.Marshal(msg)
		if err == nil && bytes.Equal(body, canonical) {
			return true
		}
	}
	req.RefuseCode(ComputeRefusalInvalid)
	return false
}

// The tag names a single enclave. Only its read-only state and
// incarnation are visible, even if the caller also knows an effect key.
func enclaveOwnState(c *ComputeCaller, id sidecar.Id) bool {
	if c == nil || c.Community || c.Snapshot == nil || c.Snapshot.Config == nil || !c.Tagged() || c.ReadOnly || c.DelegationAdmitted || c.Ephemeral {
		return false
	}
	admission, ok := sidecar.ConfigRowEnclaveAdmission(c.Snapshot.Config.SidecarRow(c.SidecarId))
	return ok && admission.Agents == c.EnclaveIncarnation && admission.EnclaveTagId == sidecar.EnclaveIdTagAtom(id) &&
		slices.Contains(c.TagIds, admission.EnclaveTagId) && slices.Contains(c.TagIds, sidecar.EnclaveTagAtom())
}

// Resolve authority before any effect. Caller credentials and operations
// are unrelated to a room's bearer and its own evidence poll.
func enclaveHandle(req *ComputeRequest) {
	broker := req.engine.deps.enclaves
	if broker == nil || broker.authority == nil || broker.rooms == nil || broker.records == nil {
		req.Unavailable()
		return
	}
	route := req.route.Name
	id, valid := enclavePathId(req)
	if route != ComputeRouteEnclaveCreate && route != ComputeRouteEnclaveList && !valid {
		req.RefuseCode(ComputeRefusalInvalid)
		return
	}
	if len(req.Http.Header.Values(ComputeIdempotencyKeyHeader)) > 1 ||
		(req.IdempotencyKey() != "" && route != ComputeRouteEnclaveStart && route != ComputeRouteEnclaveCreate && route != ComputeRouteEnclaveGet) ||
		(req.Http.URL.RawQuery != "" && route != ComputeRouteEnclaveStop && route != ComputeRouteEnclaveDelete && route != ComputeRouteEnclaveEvidenceGet) {
		req.RefuseCode(ComputeRefusalInvalid)
		return
	}
	if route == ComputeRouteEnclaveEvidencePost {
		broker.exchange(req, id)
		return
	}
	c := req.Caller
	selfRead := route == ComputeRouteEnclaveGet && req.IdempotencyKey() == "" && enclaveOwnState(c, id)
	if !selfRead && !enclaveDevice(c) {
		req.RefuseCode(ComputeRefusalScope)
		return
	}
	if route == ComputeRouteEnclaveCreate || route == ComputeRouteEnclaveStart {
		broker.launch(req, id)
		return
	}
	if route != ComputeRouteEnclaveProvision && !enclaveBody(req, nil) {
		return
	}
	if route == ComputeRouteEnclaveList {
		broker.list(req)
		return
	}
	row, err := broker.records.latestEnclave(req.Ctx, c.NetworkId, id)
	if err != nil || row == nil || row.Ref.NetworkId != c.NetworkId || row.Ref.EnclaveId != id {
		if errors.Is(err, ErrEnclaveNotFound) {
			req.RefuseCode(ComputeRefusalNotFound)
		} else {
			req.Unavailable()
		}
		return
	}
	if selfRead {
		if c.EnclaveIncarnation != (row.Role == protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS) || broker.authority.AuthorizeEnclave(req.Ctx, c, EnclaveBrokerCheck{Route: route, Current: row}) != nil {
			req.RefuseCode(ComputeRefusalScope)
			return
		}
		broker.seen(req, row)
		req.Reply(&protocol.EnclaveView{State: row.State, Incarnation: row.Ref.Incarnation})
		return
	}
	if route == ComputeRouteEnclaveProvision {
		broker.provision(req, row)
		return
	}
	if !broker.permit(req, row, nil) {
		if route == ComputeRouteEnclaveGet && req.IdempotencyKey() == "" && broker.tellsMember(req, row) {
			req.Reply(broker.memberView(req.Ctx, row))
			return
		}
		req.RefuseCode(ComputeRefusalScope)
		return
	}
	switch route {
	case ComputeRouteEnclaveGet:
		if key := req.IdempotencyKey(); key != "" && (row.SponsorSidecarId != c.SidecarId || row.Authorization == nil || enclaveKey(row.Authorization.EffectKey) != key) {
			req.RefuseCode(ComputeRefusalNotFound)
			return
		}
		req.Reply(broker.view(req.Ctx, row))
	case ComputeRouteEnclaveEvidenceGet:
		broker.evidence(req, row)
	case ComputeRouteEnclaveStop, ComputeRouteEnclaveDelete:
		if req.Http.URL.RawQuery != "incarnation="+strconv.FormatUint(row.Ref.Incarnation, 10) || !row.Ref.valid() {
			req.RefuseCode(ComputeRefusalInvalid)
			return
		}
		broker.end(req, row)
	default:
		req.RefuseCode(ComputeRefusalInvalid)
	}
}

// A room's read of its own state is how the broker hears that it still runs (§11.11). The room gets its answer whether or
// not the time could be kept, since that answer is also how it learns of its stop.
func (self *EnclaveBroker) seen(req *ComputeRequest, row *EnclaveRecord) {
	if !self.rooms.seenDue(row) {
		return
	}
	if err := self.rooms.Observe(req.Ctx, row.Ref); err != nil && req.Ctx.Err() == nil {
		req.engine.log.Errorf("[compute] the time a running enclave was heard from was not kept: %v", err)
	}
}

// Enforce the indexer's administrative boundary in addition to its
// independent origin check. A tagged device never manages a room.
func enclaveManager(c *ComputeCaller, role protocol.EnclaveRole) bool {
	return enclaveDevice(c) && (role == protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS ||
		(role == protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER && (c.Community || c.Role == bridge.MemberRole_MEMBER_ROLE_OWNER || c.Role == bridge.MemberRole_MEMBER_ROLE_ADMIN)))
}

// A write must also stay within the verified membership and operation.
func (self *EnclaveBroker) permit(req *ComputeRequest, row *EnclaveRecord, ready *protocol.EnclaveReadyReport) bool {
	check := EnclaveBrokerCheck{Route: req.route.Name, Current: row, Ready: ready}
	return row != nil && row.Ref.valid() && enclaveManager(req.Caller, row.Role) && row.Ref.NetworkId == req.Caller.NetworkId &&
		self.rooms.installation.permits(req.Ctx, req.Caller, check) &&
		self.authority.AuthorizeEnclave(req.Ctx, req.Caller, check) == nil
}

// Whether the caller, a device of any member of row's network, may read that row is its indexer and who runs it. It reads
// every member's incoming mail, so each member's own device tells its person of it, and holds its evidence to its
// provider before it grants a mailbox (§11.10). It is no act of management, so it needs no grant of the network's policy.
func (self *EnclaveBroker) tellsMember(req *ComputeRequest, row *EnclaveRecord) bool {
	return row.Role == protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER && enclaveDevice(req.Caller) && row.Ref.valid() && row.Ref.NetworkId == req.Caller.NetworkId &&
		self.authority.AuthorizeEnclave(req.Ctx, req.Caller, EnclaveBrokerCheck{Route: req.route.Name, Current: row}) == nil
}

// The view of tellsMember. Its shape and price are for those who manage it.
func (self *EnclaveBroker) memberView(ctx context.Context, row *EnclaveRecord) *protocol.EnclaveView {
	view := self.view(ctx, row)
	view.Shape, view.PricePerHour = "", 0
	return view
}

// A stopped row whose balance ended it, and which may start again once the network holds credit.
type enclaveBalanceDirectory interface {
	balanceRestart(context.Context, EnclaveIncarnation) (bool, error)
}

// Why an incarnation ended that nobody in the network asked to end, as a code for its card: the provider lost its
// machine, an operator's hold paused the network's compute, or the balance ran out. While a hold stands it is the answer
// for every stopped computer, since none starts before it ends, and never which class it is for (§17.3). A cause this
// can't read is left out, and a device then starts nothing on its own.
func (self *EnclaveBroker) failure(ctx context.Context, row *EnclaveRecord) string {
	switch {
	case row.State == enclaveFailed && row.StateCause == EnclaveCauseProviderLost:
		return sidecar.EnclaveFailureLost
	case row.State == enclaveStopping || row.State == enclaveStopped:
		if holds, ok := self.records.(enclaveHoldDirectory); ok && row.Role != protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER {
			if held, err := holds.holdStands(ctx, row.Ref.NetworkId); err != nil {
				return ""
			} else if held {
				return sidecar.EnclaveFailureHold
			}
		}
		if records, ok := self.records.(enclaveBalanceDirectory); ok {
			if restart, err := records.balanceRestart(ctx, row.Ref); err == nil && restart {
				return sidecar.EnclaveFailureBalance
			}
		}
	}
	return ""
}

// The management view excludes the VM id, effect and credentials, and of a cause gives only failure's codes.
func (self *EnclaveBroker) view(ctx context.Context, row *EnclaveRecord) *protocol.EnclaveView {
	return &protocol.EnclaveView{Failure: self.failure(ctx, row), EnclaveId: row.Ref.EnclaveId.Bytes(), Incarnation: row.Ref.Incarnation, State: row.State, StateMs: row.StateTime.UnixMilli(), Shape: row.ShapeId, Provider: string(row.Provider), PricePerHour: uint64(row.PricePerHourNanoUsd), Role: row.Role, BootstrapSha256: bytes.Clone(row.BootstrapSha256[:]), Unreachable: self.rooms.Unreachable(row), CreatedMs: row.CreatedTime.UnixMilli()}
}

// Recheck the read for each current row. A previous incarnation never
// supplies authority for a replacement.
func (self *EnclaveBroker) list(req *ComputeRequest) {
	ids, err := self.records.enclaveIds(req.Ctx, req.Caller.NetworkId)
	if err != nil {
		req.Unavailable()
		return
	}
	list := &protocol.EnclaveList{}
	for _, id := range ids {
		row, err := self.records.latestEnclave(req.Ctx, req.Caller.NetworkId, id)
		if err != nil {
			req.Unavailable()
			return
		}
		if row != nil && row.RemovedTime.IsZero() && row.Ref.EnclaveId == id && self.permit(req, row, nil) {
			list.Enclaves = append(list.Enclaves, self.view(req.Ctx, row))
		}
	}
	req.Reply(list)
}

// Only this separate trusted proof can classify a stop as a failed start
// (stopFailsStart). It must bind the same incarnation and provisioning
// sponsor.
type EnclaveVerificationRefusal interface {
	RefusedEnclaveEvidence(context.Context, *ComputeCaller, *EnclaveRecord) bool
}

// An attestation failure never turns into an ordinary restartable stop.
func (self *EnclaveBroker) end(req *ComputeRequest, row *EnclaveRecord) {
	var updated *EnclaveRecord
	var err error
	check, ok := self.authority.(EnclaveVerificationRefusal)
	switch {
	case req.route.Name == ComputeRouteEnclaveDelete:
		updated, err = self.rooms.Delete(req.Ctx, row.Ref)
	case row.stopFailsStart() && row.SponsorSidecarId == req.Caller.SidecarId && ok && check.RefusedEnclaveEvidence(req.Ctx, req.Caller, row):
		updated, err = self.rooms.Transition(req.Ctx, row.Ref, enclaveFailed)
		if err == nil && (updated == nil || updated.State != enclaveFailed || !updated.VmGone) {
			err = ErrEnclaveConflict
		}
	default:
		updated, err = self.rooms.Stop(req.Ctx, row.Ref)
	}
	if err != nil || updated == nil {
		req.Unavailable()
		return
	}
	self.relay.close(row.Ref)
	req.Reply(self.view(req.Ctx, updated))
}
