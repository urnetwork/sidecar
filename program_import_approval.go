//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// Kind 19 is necessary for every Get, including an update or received
// reference. No setup endpoint is available directly to a daemon caller.
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Use an independent room identity, also on update. The human-facing
// program name stays in the sealed detail. The local room name depends
// only on the enclave id already committed by the signed kind 19.
func programImportSpec(id Id, size string, detail *protocol.CanonicalActionDetail5) (EnclaveLaunchSpec, error) {
	if id == (Id{}) || !slices.Contains([]string{"cpu-2", "cpu-4", "cpu-8"}, size) {
		return EnclaveLaunchSpec{}, ErrProgramImportTree
	}
	spec := EnclaveLaunchSpec{Name: programImportEnclaveName(id), Shape: size, Role: "agents", Provider: EnclaveProviderCathedral, Egress: "auto"}
	if detail != nil {
		if detail.Import == nil || detail.Import.Size != size || CheckCanonicalActionDetail5(nil, detail) != nil {
			return EnclaveLaunchSpec{}, ErrProgramImportTree
		}
		if detail.Import.Egress == "none" {
			spec.Egress = "none"
		}
	}
	return spec, nil
}

// A catalog quote discloses no pack. An actual Get retains its exact
// launcher review and model price, which must still match after approval.
func (self *programImportOwner) EnclaveOffer(ctx context.Context, size string) (*protocol.CanonicalAction, error) {
	if err := self.reviewing(ctx); err != nil {
		return nil, err
	}
	attempt, _ := ctx.Value(programImportAttemptKey{}).(*programImportAttempt)
	launcher, err := self.offerLauncher(ctx, attempt)
	if err != nil {
		return nil, err
	}
	var detail *protocol.CanonicalActionDetail5
	if attempt != nil {
		if attempt.detail == nil || attempt.review.EnclaveId != (Id{}) {
			return nil, ErrProgramImportChanged
		}
		detail = attempt.detail
	}
	id := NewEnclaveId()
	spec, err := programImportSpec(id, size, detail)
	if err != nil {
		return nil, err
	}
	review, err := launcher.plan(ctx, spec, id)
	if err != nil {
		return nil, err
	}
	if review.NetworkId != self.networkId || review.DeviceId != self.deviceId || review.MemberId != self.scope.memberId || review.Incarnation != 1 {
		return nil, ErrProgramImportChanged
	}
	clear, _, err := review.actionFields()
	if err != nil {
		return nil, err
	}
	if attempt != nil {
		price, err := importModelPrice(ctx, self, detail.Import.Model)
		if err != nil {
			return nil, err
		}
		attempt.spec = spec
		attempt.review = *review
		attempt.price = price
	}
	if err = self.reviewing(ctx); err != nil {
		return nil, err
	}
	return clear, nil
}

// Whose price an offer is. A quote for the review comes from the device's own launcher, as any enclave's does. Only the
// import provider's launcher prices a Get, since that offer is what the person's approval binds.
func (self *programImportOwner) offerLauncher(ctx context.Context, attempt *programImportAttempt) (*EnclaveLauncher, error) {
	if self.provider != nil && self.live != nil {
		return self.provider.launcher, nil
	}
	if attempt != nil && attempt.progress != nil {
		return nil, ErrProgramImportUnavailable
	}
	return self.member.EnclaveLauncher()
}

// A previous disclosure version's grace cannot authorize a fresh launch.
func programImportDisclosure(id string, v *ComputeDisclosureVerdict) bool {
	return v != nil && v.Id == id && v.Asks && v.Covered && v.Scope == ComputeDisclosureScopePerson &&
		v.Version > 0 && v.Acknowledged >= v.Version
}

// Pin the acknowledged import notice and check the provider notice against the offer.
func (self *programImportOwner) RequireDisclosure(ctx context.Context, id string) error {
	if err := self.current(ctx); err != nil {
		return err
	}
	attempt, _ := ctx.Value(programImportAttemptKey{}).(*programImportAttempt)
	if attempt == nil || attempt.progress == nil || attempt.review.Provider == "" ||
		id != "import:enclave" && id != "enclave:"+attempt.review.Provider {
		return ErrDisclosureRequired
	}
	verdict, err := self.provider.launcher.check(ctx, id, attempt.review.Label)
	if err != nil {
		return err
	}
	if verdict != nil && verdict.Page != nil && !verdict.Covered {
		return verdict.Required("")
	}
	if !programImportDisclosure(id, verdict) {
		return ErrDisclosureRequired
	}
	if id == "import:enclave" {
		if attempt.importVersion != 0 && attempt.importVersion != verdict.Version {
			return ErrDisclosureRequired
		}
		attempt.importVersion = verdict.Version
	} else if attempt.review.DisclosureVersion != verdict.Version {
		return ErrDisclosureRequired
	}
	return self.current(ctx)
}

// Seal the reviewed offer once and retain its exact bytes for the spend check.
func (self *programImportOwner) SealActionDetail5(ctx context.Context, clear *protocol.CanonicalAction, detail *protocol.CanonicalActionDetail5) (*StoredCanonicalAction, error) {
	if err := self.current(ctx); err != nil {
		return nil, err
	}
	attempt, _ := ctx.Value(programImportAttemptKey{}).(*programImportAttempt)
	if attempt == nil || attempt.progress == nil || attempt.progress.billingAgentId == (Id{}) || attempt.importVersion == 0 ||
		len(attempt.canonical) != 0 || !proto.Equal(attempt.detail, detail) || CheckCanonicalActionDetail5(clear, detail) != nil {
		return nil, ErrProgramImportChanged
	}
	expected, _, err := attempt.review.actionFields()
	if err != nil || !proto.Equal(clear, expected) {
		return nil, ErrProgramImportChanged
	}
	action, err := self.provider.launcher.seal(ctx, clear, detail)
	if err != nil {
		return nil, err
	}
	if action == nil || len(action.Bytes) == 0 {
		return nil, ErrProgramImportChanged
	}
	attempt.canonical = bytes.Clone(action.Bytes)
	return action, nil
}

// Check the stored action against its bytes before opening the sealed import details.
func (self *programImportOwner) OpenActionDetail5(action *StoredCanonicalAction) (*protocol.CanonicalActionDetail5, error) {
	if err := self.current(context.Background()); err != nil {
		return nil, err
	}
	if action == nil || len(action.Bytes) == 0 {
		return nil, ErrProgramImportChanged
	}
	stored, err := ParseStoredCanonicalAction(action.Bytes)
	if err != nil || !proto.Equal(stored.Action, action.Action) || stored.Action.Kind != uint32(SidecarActionEnclaveCreate) {
		return nil, ErrProgramImportChanged
	}
	detail, err := self.member.OpenActionDetail5(stored)
	if err != nil || detail == nil || detail.Import == nil || CheckCanonicalActionDetail5(stored.Action, detail) != nil {
		return nil, ErrProgramImportChanged
	}
	return detail, nil
}

// Refuse a duplicate program before spending. A replacement must still
// name the exact signed predecessor and its authenticated billing subject.
func (self *programImportOwner) checkImportPredecessor(ctx context.Context, a *programImportAttempt) error {
	if a.previous == nil {
		if a.detail.Import.UpdateOf != "" {
			return ErrProgramImportChanged
		}
		view, err := self.DefinitionSnapshot(ctx)
		if err != nil {
			return err
		}
		return checkNewImportName(view.Versions, a.detail.Name)
	}
	version, err := self.settings.importVersion(ctx, a.previous)
	if err != nil || version == nil || version.EntryId == (Id{}) || a.previousEntry != (Id{}) && a.previousEntry != version.EntryId ||
		a.previous.Name != a.detail.Name || a.previous.Fields.Commit != a.detail.Import.UpdateOf || a.previous.Fields.Source != a.detail.Import.Source {
		return ErrProgramImportChanged
	}
	receipt, err := self.importReceipt(ctx, version)
	if err != nil || receipt == nil || receipt.billingAgentId != a.progress.billingAgentId {
		return ErrProgramImportChanged
	}
	a.previousEntry = version.EntryId
	return nil
}

// Check the original member, terms, release, two notices and both prices
// before the prompt and again under the spend. The guest re-fetches the
// complete tree before touching its isolated workspace.
func (self *programImportOwner) checkImportApproval(ctx context.Context, attempt *programImportAttempt) error {
	if attempt == nil || attempt.detail == nil || attempt.detail.Import == nil || attempt.progress == nil ||
		attempt.progress.billingAgentId == (Id{}) || attempt.progress.programId == (Id{}) ||
		attempt.progress.billingAgentId == attempt.progress.programId || attempt.importVersion == 0 {
		return ErrProgramImportChanged
	}
	if err := self.checkImportPredecessor(ctx, attempt); err != nil {
		return err
	}
	fields := attempt.detail.Import
	if err := self.AllowProgram(ctx, attempt.detail.Name, fields.Repo, fields.BudgetMonth); err != nil {
		return err
	}
	ref := &ProgramImportReference{Name: attempt.detail.Name, Task: "build", Fields: fields}
	if _, err := featuredImportReview(self, ref); err != nil {
		return err
	}
	for _, id := range []string{"import:enclave", "enclave:" + attempt.review.Provider} {
		if err := self.RequireDisclosure(ctx, id); err != nil {
			return err
		}
	}
	model, err := self.GatewayModel(ctx, fields.Harness, "build", fields.Model)
	if err != nil || model != fields.Model {
		return ErrProgramImportChanged
	}
	price, err := importModelPrice(ctx, self, model)
	if err != nil || price != attempt.price {
		return ErrProgramImportChanged
	}
	return self.current(ctx)
}

// This effect preserves the launcher's approved-spend and label checks.
// The separate reservation cannot provision or open a guest on its own.
type programImportEffect struct {
	owner     *programImportOwner
	attempt   *programImportAttempt
	lease     programImportLease
	effectKey string
}

// Verify the approved spend and image before reserving the billing subject and launching.
func (self *programImportEffect) Run(ctx context.Context, key []byte) ([]byte, error) {
	a := self.attempt
	owner := self.owner
	spend, ok := ApprovalSpendFromContext(ctx)
	if !ok || spend.ApprovalId == (Id{}) || len(spend.Decisions) == 0 || !bytes.Equal(spend.Action, a.canonical) || self.lease != nil {
		return nil, ErrSidecarEffectNotDone
	}
	action, err := ParseStoredCanonicalAction(a.canonical)
	if err != nil {
		return nil, ErrSidecarEffectNotDone
	}
	expected := ApprovalEffectKey(spend.ApprovalId, action.ActionId(spend.ApprovalId))
	if !bytes.Equal(key, expected[:]) {
		return nil, ErrSidecarEffectNotDone
	}
	if err = owner.checkImportApproval(ctx, a); err != nil {
		return nil, errors.Join(ErrSidecarEffectNotDone, err)
	}
	provider := owner.provider
	if err = provider.launcher.recheck(ctx, a.spec, a.review); err != nil {
		return nil, errors.Join(ErrSidecarEffectNotDone, err)
	}
	image, err := provider.host.RoomImage(ctx, a.review)
	if err != nil || ProgramSha256(image.PayloadRootSha256) != provider.image.root || image.ProfileExpiresMs <= owner.member.clock.Now().UnixMilli() {
		return nil, errors.Join(ErrSidecarEffectNotDone, ErrProgramImportChanged)
	}
	claim := programImportClaim{networkId: owner.networkId, deviceId: owner.deviceId, memberId: owner.scope.memberId,
		enclaveId: a.review.EnclaveId, agentId: a.progress.billingAgentId, effectKey: ProgramSha256(expected),
		budget: a.detail.Import.BudgetMonth, image: provider.image.root, previousEntry: a.previousEntry, name: a.detail.Name, vaultId: owner.scope.vaultId}
	lease, err := provider.source.importReserve(ctx, claim)
	if err != nil {
		return nil, err
	}
	if lease == nil {
		return nil, ErrProgramImportUnavailable
	}
	self.lease = lease
	self.effectKey = enclaveWireKey(key)
	a.progress.rollback = lease.rollback
	a.progress.track.enter(programImportStepStart)
	if err = owner.current(ctx); err != nil {
		return nil, errors.Join(ErrSidecarEffectNotDone, err)
	}
	launch := &enclaveLaunchEffect{launch: provider.launcher, spec: a.spec, review: a.review, canonical: bytes.Clone(a.canonical)}
	return launch.Run(ctx, key)
}

// Never reenter setup for a replayed approval, ambiguous provider result,
// different signed bytes, or a different incarnation of the approved room.
func (self *programImportOwner) CreateImport(ctx context.Context, action *StoredCanonicalAction, run func(context.Context, Id, *StoredCanonicalAction, ProgramImportEnclave) error) (result error) {
	attempt, _ := ctx.Value(programImportAttemptKey{}).(*programImportAttempt)
	if run == nil || attempt == nil || action == nil || attempt.used || len(attempt.canonical) == 0 || !bytes.Equal(attempt.canonical, action.Bytes) {
		return ErrProgramImportChanged
	}
	attempt.used = true
	detail, err := self.OpenActionDetail5(action)
	if err != nil || !proto.Equal(detail, attempt.detail) {
		return ErrProgramImportChanged
	}
	if err = self.checkImportApproval(ctx, attempt); err != nil {
		return err
	}
	launch := self.provider.launcher
	if err = launch.recheck(ctx, attempt.spec, attempt.review); err != nil {
		return err
	}
	attempt.review.NeedsDisclosure = false
	approved, err := NewSidecarAction(action, SidecarRiskHigh, SidecarRiskNormal, nil, nil)
	if err != nil {
		return err
	}
	var decision *bridge.Signed
	turn, _ := ctx.Value(programImportTurnKey{}).(*programImportTurn)
	err = turn.during(ctx, func() error {
		answer, err := launch.host.Decide(ctx, bytes.Clone(attempt.canonical))
		decision = answer
		return err
	})
	if err != nil {
		return err
	}
	if decision == nil {
		return ErrSidecarGateDenied
	}
	effect := &programImportEffect{owner: self, attempt: attempt}
	approved.Effect = effect
	defer func() {
		if result != nil && attempt.progress.rollback != nil {
			result = errors.Join(result, self.rollbackImport(ctx, attempt.progress))
		}
	}()
	if err = self.member.Authorize(ctx, approved, decision); err != nil {
		return err
	}
	if err = enclaveLaunchOutcome(approved.Outcome); err != nil {
		return err
	}
	if effect.lease == nil {
		return ErrEnclaveLaunchPending
	}
	if err = self.checkImportApproval(ctx, attempt); err != nil {
		return err
	}
	guest, err := effect.guest(ctx)
	if err != nil {
		return err
	}
	if err = run(ctx, attempt.review.EnclaveId, action, guest); err != nil {
		return err
	}
	if attempt.progress.Phase != "ready" || attempt.progress.Reference == nil || !proto.Equal(attempt.progress.Reference.detail(), attempt.detail) {
		return ErrProgramImportChanged
	}
	return guest.current(ctx)
}

// Compensation is scoped to the provisional lease alone. Once the
// journal is signed its recovery path owns the publication hold.
func (self *programImportOwner) rollbackImport(ctx context.Context, state *ProgramImportProgress) error {
	if state == nil || state.rollback == nil || state.installedEntryId != (Id{}) {
		return ErrProgramImportChanged
	}
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), DefaultProgramImportSettings().RollbackTimeout)
	defer cancel()
	if err := state.rollback(cleanup); err != nil {
		return err
	}
	state.rollback = nil
	return nil
}
