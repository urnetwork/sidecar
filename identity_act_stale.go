// §7.10's stale row on the device (CORE-M4-02, D-TEAM-29, D-CORE-20, FS-97): the act that admits a member's page Worker,
// signed by the member's consented device or an admin's, also signs SidecarRevoke{reason: removed} for each of that
// member's page Workers that has not run for stale_leaf_days, so closed browsers leave the list and evictions pile up
// only as the row bounds. The revocations ride the act: they add no second confirmation and no second presence check
// (D-CORE-20, owner decision 187), and the act posts them before the admission, so the room they free counts at
// config_admissions' cap (§20.7).
//
// When a Worker last ran is read from its newest ReaderKey, which every device that runs replaces within 7 days and signs
// itself (gkm_worker_use.go's view, which the clients install, InstallWorkerUseView). It is read as the act is built, and
// again before each post or retry (§5.9): a revocation whose Worker ran again is dropped unposted. The act's records keep,
// beside each pending statement, its act and place in it and, for a stale revocation, its Worker, so
// PostPendingStatements reposts the same bytes in act order and re-checks each (identity_pending.go).
//
// Who revokes what (owner decision 126): an admin's device revokes only the Workers it reads as stale and offers none,
// leaving the member's live devices to the member; the member's consented device revokes the same, and offers the
// member's other page Workers, each with its last use, to revoke through §5.6's calls. A Worker that gkm has no ReaderKey
// of is never revoked here. For an AdminSet member's Worker at k > 1, each revocation is its own AuthorityProposal
// beside the admission's, the admitting device counting as one (§7.9's counted row).
//
// With no view installed this device revokes nothing and offers every Worker: no revocation is ever signed without the
// evidence. The page Workers are the member's devices that run in a browser, the full ones (owner decision 1436's bit)
// and the read_only ones. On every leg: root Id, no connect type.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// When one page Worker last ran, as this device reads it.
type SidecarWorkerUse struct {
	WorkerId Id
	// When its newest ReaderKey was made, or it was let in where that is later. A Worker that runs makes one within 7 days.
	LastChange time.Time
	// stale_leaf_days have passed since: StaleDays, as they count here.
	Stale     bool
	StaleDays int64
}

// What says when page Workers last ran: this device's gkm client (GkmGroupClient.WorkerUses). Safe for concurrent use.
type SidecarWorkerUseView interface {
	// Reads when each of workerIds last ran. A Worker that nothing says it of has none in the answer.
	WorkerUses(ctx context.Context, workerIds []Id) ([]*SidecarWorkerUse, error)
}

// An authority that also answers §7.9's several row for a statement this device would sign, as ConfigAuthority does.
// Optional: without it, a stale revocation goes as a plain statement, which verifiers refuse where k > 1 asks for a
// proposal, so nothing is revoked.
type SidecarProposalAuthority interface {
	// Whether the statement, signed by its signer at the newest state, needs more than one counted signer, so it goes
	// as an AuthorityProposal (§7.9's several, proposal and counted rows).
	ProposalRequired(statement *SidecarStatement) bool
}

// What the act revokes and offers.
type SidecarStaleRevocations struct {
	// The page Workers revoked in the act, as the act signs them.
	Revoked []Id
	// The member's other page Workers, offered to revoke through §5.6's calls, each with its leaf's last change: only
	// on the member's own consented device, never an admin's.
	Offered []MemberDevice
}

// A stale revocation's Worker, kept beside its pending statement so each post and retry re-checks it.
type sidecarStaleRevocation struct {
	workerId Id
	memberId Id
}

// Whether a device runs in a browser: a full device of its member there, or a page that only reads (§18.8).
func sidecarRunsInPage(capabilities uint32) bool {
	return capabilities&(uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY)|configCapabilityBrowser) != 0
}

// The member's admitted page Workers: its devices that run in a browser, not revoked. Left out are the one being admitted
// and signer, the device that signs, nil for none: a browser that signs is open, though gkm may not have its new key yet,
// and one that revoked itself first would take what it signs with it.
func sidecarPageWorkers(authority SidecarAuthority, memberId Id, admittedId *Id, signer *SidecarIdentity) []*AclSidecar {
	workers := []*AclSidecar{}
	for _, device := range authority.MemberDevices(memberId) {
		row := device.Row
		if row == nil || row.GetRevokedAt() != 0 || 0 < len(device.TagIds) ||
			!sidecarRunsInPage(row.GetCapabilities()) {
			continue
		}
		sidecarId, err := IdFromBytes(row.GetSidecarId())
		if err != nil || (admittedId != nil && sidecarId == *admittedId) || (signer != nil && sidecarId == signer.SidecarId) {
			continue
		}
		workers = append(workers, device)
	}
	return workers
}

// The member's page Workers that this device reads as stale, and, on the member's own consented device, the others to
// offer. memberDevice says which this device is: the member's consented device, or an admin's, which offers none.
func (self *Sidecar) sidecarStaleWorkers(ctx context.Context, authority SidecarAuthority, memberId Id, admittedId *Id,
	memberDevice bool) ([]Id, []MemberDevice, error) {
	workers := sidecarPageWorkers(authority, memberId, admittedId, self.currentIdentity())
	if len(workers) == 0 {
		return nil, nil, nil
	}
	workerIds := make([]Id, 0, len(workers))
	for _, worker := range workers {
		sidecarId, _ := IdFromBytes(worker.Row.GetSidecarId())
		workerIds = append(workerIds, sidecarId)
	}
	uses, err := self.readWorkerUses(ctx, workerIds)
	if err != nil {
		return nil, nil, err
	}
	staleIds := []Id{}
	offered := []MemberDevice{}
	for index, workerId := range workerIds {
		use := uses[workerId]
		if use.Stale {
			staleIds = append(staleIds, workerId)
			continue
		}
		if !memberDevice {
			// an admin's device offers none, leaving the member's live devices to the member (owner decision 126)
			continue
		}
		offered = append(offered, MemberDevice{
			SidecarId: workerId, ReadOnly: sidecarIsPageWorker(workers[index].Row.GetCapabilities()), State: MemberDeviceLive, LastChange: use.LastChange,
		})
	}
	return staleIds, offered, nil
}

// The statement header Add would set, for a statement a proposal carries: this network, the act's pin, a fresh nonce
// and the act's not_after.
func (self *sidecarAct) proposedStatementBytes(statement proto.Message) ([]byte, error) {
	headerField := statement.ProtoReflect().Descriptor().Fields().ByNumber(1)
	if headerField == nil || headerField.Message() == nil ||
		headerField.Message().FullName() != (&bridge.StatementHeader{}).ProtoReflect().Descriptor().FullName() {
		return nil, fmt.Errorf("%w: the statement carries no StatementHeader", ErrSidecarSignRefused)
	}
	nonce := make([]byte, configNonceByteCount)
	if _, err := io.ReadFull(self.random, nonce); err != nil {
		return nil, fmt.Errorf("no randomness for a nonce: %w", err)
	}
	header := &bridge.StatementHeader{
		NetworkId:  self.identity.NetworkId.Bytes(),
		At:         &bridge.AuthPin{Version: self.at.GetVersion(), Chain: bytes.Clone(self.at.GetChain())},
		Nonce:      nonce,
		NotAfterMs: self.notAfterMs(),
	}
	withHeader := proto.Clone(statement)
	withHeader.ProtoReflect().Set(headerField, protoreflect.ValueOfMessage(header.ProtoReflect()))
	return proto.MarshalOptions{Deterministic: true}.Marshal(withHeader)
}

// Adds, before every statement already in the act, SidecarRevoke{reason: removed} for each of memberId's page Workers
// this device reads as stale (§7.10's stale row), admittedId being the Worker the act admits or confirms, which is never
// one of them, and only as the person was shown (identity_signs_out.go): another list than theirs is
// ErrSidecarSignsOutChanged, and a yes that says nothing of a list revokes nobody. A Worker whose revocation needs k > 1
// goes as its own AuthorityProposal. Answers what it revoked and, on the member's own consented device, what it offers. The
// act must be a person's confirmation, as an admission's is; with no view installed, or one that doesn't answer, nothing
// is revoked: no revocation is signed without the evidence.
func (self *sidecarAct) AddStaleRevocations(ctx context.Context, memberId Id, admittedId *Id) (*SidecarStaleRevocations, error) {
	if self.ran {
		return nil, ErrSidecarActState
	}
	if self.origin != SidecarActConfirmed {
		return nil, ErrSidecarActMode
	}
	memberDevice := self.sidecar.consentedFor(self.authority, memberId)
	stale, offered, err := self.sidecar.sidecarStaleWorkers(ctx, self.authority, memberId, admittedId, memberDevice)
	if err != nil {
		self.sidecar.log.Infof("[identity]no stale Worker revoked with this admission: %s", err)
		self.sidecar.forgetWorkerUsesShown()
	}
	stale, err = self.sidecar.signedOut(ctx, stale)
	if err != nil {
		return nil, err
	}
	revocations := &SidecarStaleRevocations{Offered: offered}
	// built apart, then put first, so the act posts them before what it admits; an error leaves the act as it was
	added := []*sidecarActStatement{}
	statements := self.statements
	self.statements = nil
	restore := func(err error) (*SidecarStaleRevocations, error) {
		self.statements = statements
		return nil, err
	}
	for _, workerId := range stale {
		revoke := &bridge.SidecarRevoke{
			SidecarId: workerId.Bytes(),
			Reason:    bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED,
		}
		proposal := false
		if proposals, ok := self.authority.(SidecarProposalAuthority); ok {
			body, err := proto.MarshalOptions{Deterministic: true}.Marshal(revoke)
			if err != nil {
				return restore(err)
			}
			proposal = proposals.ProposalRequired(&SidecarStatement{
				SignerId: self.identity.SidecarId,
				Type:     bridge.SignedType_SIGNED_SIDECAR_REVOKE,
				Body:     body,
			})
		}
		if proposal {
			proposedBytes, err := self.proposedStatementBytes(revoke)
			if err != nil {
				return restore(err)
			}
			err = self.Add(bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL, &protocol.AuthorityProposal{
				StatementType: uint32(bridge.SignedType_SIGNED_SIDECAR_REVOKE),
				Statement:     proposedBytes,
			})
			if err != nil {
				return restore(err)
			}
		} else if err := self.Add(bridge.SignedType_SIGNED_SIDECAR_REVOKE, revoke); err != nil {
			return restore(err)
		}
		statement := self.statements[0]
		self.statements = nil
		statement.stale = &sidecarStaleRevocation{workerId: workerId, memberId: memberId}
		added = append(added, statement)
		revocations.Revoked = append(revocations.Revoked, workerId)
	}
	self.statements = append(added, statements...)
	return revocations, nil
}

// Re-checks a stale revocation before its post or retry: its Worker, read again, has still not run for stale_leaf_days.
// post false drops it unposted, its Worker having run again; an error, a view that does not answer, leaves it pending.
func (self *Sidecar) recheckStaleRevocation(ctx context.Context, stale *sidecarStaleRevocation) (post bool, err error) {
	if self.workerUseView() == nil {
		return false, errors.New("nothing here to re-check a stale revocation against")
	}
	testHookBarrier("identity.stale.recheck.before", stale.workerId.String())
	uses, err := self.readWorkerUses(ctx, []Id{stale.workerId})
	testHookBarrier("identity.stale.recheck.after", stale.workerId.String())
	if err != nil {
		return false, err
	}
	if !uses[stale.workerId].Stale {
		if self.log.V(1).Enabled() {
			self.log.Infof("[identity]a stale revocation's Worker ran again: dropped unposted")
		}
		return false, nil
	}
	return true, nil
}
