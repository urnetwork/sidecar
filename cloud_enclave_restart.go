//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The restart of an enclave in the person's own cloud (DESIGN-COMPUTE §11.7's fresh boot, §11.10, §11.11's own-cloud
// row; QD-1542, QD-1840): every start of the VM is a new incarnation, with a B, a nonce and an invite of its own, so
// the kept credential's plain start, which boots the VM on what it already spent, is no start of an enclave. The
// person's Start on a stopped one is a restart, and so is Restart on one that runs, as after the cloud itself rebooted
// the VM for its host's maintenance.
//
// A restart is the create's steps again on the stack's own VM and data disk. The record takes the next incarnation's
// number, B and nonce first and keeps the one it replaces as Prior; the person approves a start, kind 19, that names
// the new number; and then, where create would make a VM:
//
//	retire   the enclave's standing incarnation is revoked, which ends what it could reach and rotates the keys it
//	         held (§11.11's Stop). It is this device's own signature under the person's confirmed restart. Where the
//	         log asks for more than that, a presence check or another's authority, the restart stops with the VM still
//	         running and answers CLOUD_REVOKE_FIRST: the person ends the device on their devices' screen and goes on
//	boot     the VM is stopped, its B, nonce and invite replaced (CloudVmRestarter), and started
//
// and from there on it is the first incarnation's path: the boot line, the evidence checked against the new nonce and
// the image the VM booted, the admission, the settings sealed to the new key, and the designation where it no longer
// stands. An image the policy stopped pinning does not start again.
//
// The console may still hold what earlier boots wrote. A boot writes its evidence and then its boot line, so the next
// incarnation's lines are the ones past the last boot line the console held before the start (Prior.BootSidecarId).
//
// A restart cut off after its evidence cannot go on, since the nonce is spent (QD-1669): the person restarts again,
// which takes the next number. So does one whose request no longer says what it would start, the machine resized, its
// price changed or its image unpinned while the person had not decided. A restart the person denies or withdraws while
// the enclave still runs puts the record back.
//
// The person's Stop ends the incarnation too (§11.11): it is revoked, then its VM stopped.
//
// The enclave that holds the network's store (owner decision 1620) has the network's log on its own disk, so a stopped one
// can have nothing revoked or admitted there. Its restart is therefore a reopening: B says so, nothing is revoked, and in
// place of the approval and the admission stands what an Owner's device signs once the evidence passed, by which the
// disk opens (enclave_store_reopen_device.go). Its Stop stops the VM and ends nothing, and the storage is closed until its
// next start. A store that came to the enclave, or left it, while the person decided on its restart is found before
// anything is done: CLOUD_HOLDS_STORE or CLOUD_CONFLICT, and the person's next try goes by what is so then.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Starts the stack's enclave as its next incarnation (the file's comment), waiting for the result as Create does.
func (self *CloudWizard) Restart(ctx context.Context, stackId Id) (*CloudCreateResult, error) {
	return self.labeled(self.create(ctx, &CloudCreateParams{StackId: &stackId, restart: true}, nil))
}

// Restart in the background, as BeginCreate runs a create.
func (self *CloudWizard) BeginRestart(ctx context.Context, stackId Id) (*CloudCreateResult, error) {
	return self.labeled(self.create(ctx, &CloudCreateParams{StackId: &stackId, restart: true}, func(run func(context.Context)) bool {
		go run(ctx)
		return true
	}))
}

// Whether the stack's VM runs the incarnation the record and the network's state hold. A VM the cloud booted again by
// itself, for its host's maintenance, runs and serves nothing: what it would enroll with is spent. Its console tells,
// where it reads; one that does not read leaves the VM's state to say it.
func (self *CloudWizard) enclaveRunsNow(ctx context.Context, record *CloudStackRecord, adapter CloudAdapter) (bool, error) {
	if !self.enclaveSteps(record) || record.Prior != nil || record.SidecarId == nil || record.Step != CloudStepDesignate {
		return false, nil
	}
	standing, err := self.args.Enclaves.standing(*record.EnclaveId)
	if err != nil {
		return false, err
	}
	if !slices.Contains(standing, *record.SidecarId) {
		if opened, err := self.storeOpenedUnread(record); err != nil || !opened {
			return false, err
		}
	}
	status, err := adapter.Status(ctx, record.Resources)
	if err != nil {
		return false, err
	}
	if status == nil || status.State != "running" {
		return false, nil
	}
	output, err := adapter.ReadConsole(ctx, record.Resources, self.settings.ConsoleReadMaxByteCount)
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	return err != nil || !cloudEnclaveBootedAfter(output, *record.SidecarId), nil
}

// The record of read's stack made ready for its next incarnation, before anything is asked of the person or the cloud.
// A restart that still waits for the person's decision is that same restart.
func (self *CloudWizard) prepareRestart(ctx context.Context, read *CloudStackRead) (*CloudStackRead, error) {
	record := read.Record
	if !cloudEnclaveKind(record.Kind) {
		return nil, cloudRefusal(CloudCodeInvalid, "only an enclave starts as a new incarnation: start the VM instead")
	}
	if !self.enclaveSteps(record) {
		return nil, cloudRefusal(CloudCodeNotOffered, "this device verifies no enclave")
	}
	adapter, _, err := self.adapter(record.Cloud)
	if err != nil {
		return nil, err
	}
	if _, ok := adapter.(CloudVmRestarter); !ok {
		return nil, cloudRefusal(CloudCodeNotOffered, "the cloud's adapter cannot give a VM new boot values")
	}
	if record.Resources == nil || (record.Prior == nil && (record.Step != CloudStepDesignate || record.SidecarId == nil)) {
		return nil, cloudRefusal(CloudCodeInvalid, "the enclave was never finished: go on with its create, or delete the stack and create it again")
	}
	if record.updating() {
		return nil, errCloudUpdating
	}
	if record.awaitsNext() && self.requestStands(ctx, record, adapter) {
		return read, nil
	}
	holds, err := self.holdsStore(record)
	if err != nil {
		return nil, err
	}
	if holds {
		if err := self.checkOpensStore(); err != nil {
			return nil, err
		}
	}
	bootstrap, nonce, err := self.args.Enclaves.NewBootstrap(&CloudEnclaveBootstrapArgs{
		Cloud: record.Cloud, Cpu: cloudEnclaveCpu(record), Role: cloudEnclaveRole(record.Kind), EnclaveId: *record.EnclaveId,
		Incarnation: record.incarnation() + 1, Current: record.Bootstrap, ReopensStore: holds,
	})
	if _, moves := adapter.(CloudVmMover); holds && moves && errors.Is(err, ErrCloudEnclaveImage) {
		// the image on its VM is no longer allowed, so the storage comes to a VM of the newest one
		return self.prepareUpdate(ctx, read)
	}
	if err != nil {
		return nil, cloudBootstrapRefusal(err)
	}
	if err := self.checkEnclaveRelease(ctx, record, bootstrap); err != nil {
		return nil, err
	}
	next := nextCloudIncarnation(record, bootstrap, nonce)
	if holds {
		// whichever of the person's devices opens it goes on with it
		if next.CreatorSidecarId, err = self.network.cloudWizardSidecarId(); err != nil {
			return nil, err
		}
	}
	return self.writeNext(ctx, read, next)
}

// Whether the record's next incarnation still waits for the person's decision, with nothing asked of the cloud for it.
func (self *CloudStackRecord) awaitsNext() bool {
	return self.Prior != nil && self.Step == CloudStepNone && self.InviteCount == 0
}

// Whether a review's refusal is of what the request names: the machine, price or image changed since it was made, so no
// decision on it can start the enclave any more.
func cloudRequestStale(err error) bool {
	return errors.Is(err, ErrSidecarGateDenied) || errors.Is(err, ErrCloudEnclaveEvidence)
}

// Whether the waiting request of record's next incarnation is what this device would ask for now. One that is not is
// asked anew under the next number.
func (self *CloudWizard) requestStands(ctx context.Context, record *CloudStackRecord, adapter CloudAdapter) bool {
	_, err := (&cloudCreateRun{wizard: self, adapter: adapter}).reviewEnclave(ctx, record)
	return !cloudRequestStale(err)
}

// Refuses the start of an enclave that was asked for before the network's store came to it (the file's comment).
func (self *CloudWizard) checkHoldsNoStore(record *CloudStackRecord) error {
	for _, sidecarId := range record.sidecarIds() {
		keeps, err := self.network.cloudKeepsStore(sidecarId)
		if err != nil {
			return err
		}
		if keeps {
			return cloudRefusal(CloudCodeHoldsStore, "the network's store came to the enclave since this start was asked for: ask again")
		}
	}
	return nil
}

// Refuses record's start where the network's store came to its enclave, or left it, since it was asked for.
func (self *CloudWizard) checkStoreAsAsked(record *CloudStackRecord) error {
	if !self.reopensStore(record) {
		return self.checkHoldsNoStore(record)
	}
	holds, err := self.holdsStore(record)
	if err == nil && !holds {
		return cloudRefusal(CloudCodeConflict, "the network's store left the enclave since this start was asked for: ask again")
	}
	return err
}

// Ends the enclave's standing incarnations for the person's Stop, before its VM stops. A revocation that is signed and
// whose post goes again is as good as made: the stop does not wait for the network.
func (self *CloudWizard) endForStop(ctx context.Context, record *CloudStackRecord) error {
	if holds, err := self.holdsStore(record); err != nil || holds {
		// its own log would lie on the stopped disk; the reopening removes what stood
		return err
	}
	_, _, err := self.end(ctx, record)
	return err
}

// Ends the enclave's standing incarnations under the person's confirmed act. It answers whether a revocation is signed and
// still on its way, and the log's entries of those that landed.
func (self *CloudWizard) end(ctx context.Context, record *CloudStackRecord) (bool, []*bridge.AuthPin, error) {
	self.recordEnclaveStop(ctx, record)
	pins, err := self.retire(ctx, record, Id{})
	if errors.Is(err, ErrSidecarActPending) {
		return true, pins, nil
	}
	return false, pins, err
}

// The record of record's next incarnation, which boots on bootstrap and nonce: nothing of it asked or made yet, and the
// incarnation that runs kept as Prior.
func nextCloudIncarnation(record *CloudStackRecord, bootstrap []byte, nonce []byte) *CloudStackRecord {
	next := cloneCloudStackRecord(record)
	if next.Prior == nil {
		next.Prior = &CloudStackPrior{
			Incarnation: record.Incarnation, SidecarId: *record.SidecarId, SafetyNumber: record.SafetyNumber,
			Bootstrap: bytes.Clone(record.Bootstrap), Nonce: bytes.Clone(record.Nonce), EnclaveAction: bytes.Clone(record.EnclaveAction),
			InviteCount: record.InviteCount, InviteExpiresMs: record.InviteExpiresMs, BootSidecarId: *record.SidecarId,
		}
	} else if record.SidecarId != nil {
		next.Prior.BootSidecarId = *record.SidecarId
	}
	next.Incarnation, next.Bootstrap, next.Nonce, next.EnclaveAction = record.incarnation()+1, bootstrap, nonce, nil
	next.Step, next.InviteCount, next.InviteExpiresMs = CloudStepNone, 0, 0
	next.SidecarId, next.SafetyNumber, next.ApprovalId = nil, "", nil
	return next
}

// Writes the next incarnation's record and forgets what this wizard held of the one before.
func (self *CloudWizard) writeNext(ctx context.Context, read *CloudStackRead, next *CloudStackRecord) (*CloudStackRead, error) {
	written, err := self.args.Stacks.Write(ctx, read, next)
	if err != nil {
		return nil, err
	}
	self.dropEnclaveRun(next.StackId)
	return written, nil
}

// Whether the network still admits an incarnation of the record's enclave: one the record names, or one a restart cut
// off after its admission left, which the record's later number no longer names.
func (self *CloudWizard) stillStands(record *CloudStackRecord) (bool, error) {
	if slices.ContainsFunc(record.sidecarIds(), self.network.cloudAdmitted) {
		return true, nil
	}
	if !self.enclaveSteps(record) {
		return false, nil
	}
	standing, err := self.args.Enclaves.standing(*record.EnclaveId)
	return 0 < len(standing), err
}

// The sidecars the record names: the VM's, and while a restart is under way the one it replaces.
func (self *CloudStackRecord) sidecarIds() []Id {
	sidecarIds := []Id{}
	if self.SidecarId != nil {
		sidecarIds = append(sidecarIds, *self.SidecarId)
	}
	if self.Prior != nil {
		sidecarIds = append(sidecarIds, self.Prior.SidecarId)
	}
	return sidecarIds
}

// The refusal of a next incarnation whose request can no longer be granted (cloudRequestStale).
var errCloudRequestStale = cloudRefusal(CloudCodeConflict, "the enclave's machine, price or image changed since this start was asked for: ask again")

// Puts a restart refused at step for the store that came to its enclave meanwhile back to the incarnation that runs,
// which nothing has touched. Every other refusal leaves the restart to be gone on with.
func (self *CloudWizard) undoRestart(ctx context.Context, read *CloudStackRead, step string, err error) (*CloudStackRead, error) {
	if step != CloudStepCreate || read.Record.Prior == nil || read.Record.updating() || CloudErrorCode(err) != CloudCodeHoldsStore {
		return read, nil
	}
	serves, err := self.priorServes(read.Record)
	if err != nil || !serves {
		return read, err
	}
	return self.args.Stacks.Write(ctx, read, priorCloudIncarnation(read.Record))
}

// A denied restart's or image update's record: the incarnation it would have replaced, where that one still stands and
// so runs on untouched; else the same restart without its request, so the next try asks anew.
func (self *CloudWizard) denyRestart(ctx context.Context, read *CloudStackRead, adapter CloudAdapter) (*CloudStackRead, error) {
	serves, err := self.priorServes(read.Record)
	if err != nil {
		return nil, err
	}
	if serves && read.Record.updating() {
		if mover, ok := adapter.(CloudVmMover); ok && !sameCloudStackResources(read.Record.Resources, read.Record.Prior.Resources) {
			// a VM an earlier try was cut off making may not be the kept credential's to see yet, which takes one it
			// cannot see for gone: the person's sign-in deletes it, or it would run on unseen at their cost
			if err := mover.MoveReady(read.Record.Prior.Resources); err != nil {
				return nil, err
			}
		}
		return self.abandonUpdate(ctx, read, adapter)
	}
	if serves {
		return self.args.Stacks.Write(ctx, read, priorCloudIncarnation(read.Record))
	}
	record := cloneCloudStackRecord(read.Record)
	record.ApprovalId, record.EnclaveAction = nil, nil
	return self.args.Stacks.Write(ctx, read, record)
}

// Whether the enclave still runs as the incarnation a restart or an image update replaces, on the VM that has its disk,
// and no other of its incarnations stands.
func (self *CloudWizard) priorServes(record *CloudStackRecord) (bool, error) {
	standing, err := self.args.Enclaves.standing(*record.EnclaveId)
	return slices.Equal(standing, []Id{record.Prior.SidecarId}) && !record.Prior.Taken, err
}

// The record as it was before the restart or image update under way.
func priorCloudIncarnation(record *CloudStackRecord) *CloudStackRecord {
	record = cloneCloudStackRecord(record)
	prior := record.Prior
	sidecarId := prior.SidecarId
	record.Incarnation, record.SidecarId, record.SafetyNumber = prior.Incarnation, &sidecarId, prior.SafetyNumber
	record.Bootstrap, record.Nonce, record.EnclaveAction = prior.Bootstrap, prior.Nonce, prior.EnclaveAction
	record.InviteCount, record.InviteExpiresMs = prior.InviteCount, prior.InviteExpiresMs
	if prior.Resources != nil {
		record.Resources = prior.Resources
	}
	record.Step, record.Prior, record.ApprovalId = CloudStepDesignate, nil, nil
	return record
}

// The create step of a restart (the file's comment): the standing incarnation retired, then the VM stopped, given its
// new boot values and started. A run that lost its invite with its memory mints another, within the count, and starts
// the VM again, since no one can tell what the VM last booted with.
func (self *cloudCreateRun) restartVm(ctx context.Context, record *CloudStackRecord) error {
	wizard := self.wizard
	restarter, ok := self.adapter.(CloudVmRestarter)
	if !ok || !wizard.enclaveSteps(record) || record.Resources == nil {
		return cloudRefusal(CloudCodeNotOffered, "the cloud's adapter cannot give a VM new boot values")
	}
	if self.invite == nil || !wizard.args.Now().Before(self.invite.expiresAt) {
		if err := self.mintInvite(ctx, record); err != nil {
			return err
		}
	}
	if err := wizard.checkStoreAsAsked(record); err != nil {
		return err
	}
	// a stopped VM may have no console to read; the boot line known already then stands
	output, err := self.adapter.ReadConsole(ctx, record.Resources, wizard.settings.ConsoleReadMaxByteCount)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err == nil {
		if sidecarId, found := lastCloudBootSidecar(output); found {
			record.Prior.BootSidecarId = sidecarId
		}
	}
	if !wizard.reopensStore(record) {
		wizard.recordEnclaveStop(ctx, record)
		if _, err := wizard.retire(ctx, record, Id{}); err != nil {
			return err
		}
	}
	err = restarter.RestartVm(ctx, record.Resources, &CloudVmBoot{
		Bootstrap: bytes.Clone(record.Bootstrap), Nonce: bytes.Clone(record.Nonce), Invite: self.invite.text,
	})
	// the invite is the VM's now, whatever the answer
	self.invite.erase()
	return err
}

// Revokes the enclave's standing incarnations but keep under the person's confirmed act; CLOUD_REVOKE_FIRST where the
// log wants more than that act for it.
func (self *CloudWizard) retire(ctx context.Context, record *CloudStackRecord, keep Id) ([]*bridge.AuthPin, error) {
	pins, err := self.args.Enclaves.Retire(ctx, record.Bootstrap, keep, SidecarActConfirmed, nil)
	if errors.Is(err, ErrSidecarActPresence) || errors.Is(err, ErrSidecarActRefused) {
		return nil, cloudRefusal(CloudCodeRevokeFirst, "this device cannot end the enclave's earlier incarnation by itself: revoke that device, then go on")
	}
	return pins, err
}

// The VM's console as record's incarnation wrote it: without what the boots before a restart wrote.
func cloudRecordConsole(record *CloudStackRecord, output []byte) []byte {
	if record.Prior == nil || record.updating() {
		return output
	}
	return cloudConsoleAfterBoot(output, record.Prior.BootSidecarId)
}

// Revokes every standing incarnation of the enclave B names but keep, the zero id keeping none. The revocation is the
// confirmed act's; one the log wants a presence check or another's authority for is refused. ErrSidecarActPending says
// that all are signed and the post of one or more goes again. The answer names the log's entries of those that landed,
// which this device's own state may still have to read.
func (self *CloudEnclaveProvider) Retire(ctx context.Context, bootstrapBytes []byte, keep Id, origin SidecarActOrigin, check SidecarPresenceCheck) ([]*bridge.AuthPin, error) {
	bootstrap, err := ParseEnclaveBootstrap(bootstrapBytes, self.settings.Formats)
	if err != nil || bootstrap.GetCloud() == "" {
		return nil, fmt.Errorf("%w: B", ErrCloudEnclaveInvalid)
	}
	enclaveId, err := IdFromBytes(bootstrap.GetEnclaveId())
	if err != nil {
		return nil, fmt.Errorf("%w: enclave_id", ErrCloudEnclaveInvalid)
	}
	standing, err := self.standing(enclaveId)
	if err != nil {
		return nil, err
	}
	var pending error
	landed := []*bridge.AuthPin{}
	for _, sidecarId := range standing {
		if sidecarId == keep {
			continue
		}
		act, err := self.args.Sidecar.newAct(origin)
		if err != nil {
			return nil, err
		}
		if err := act.Add(bridge.SignedType_SIGNED_SIDECAR_REVOKE, &bridge.SidecarRevoke{
			SidecarId: sidecarId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED,
		}); err != nil {
			return nil, err
		}
		testHookBarrier("cloud.enclave.retire.before", sidecarId.String())
		pins, err := act.Run(ctx, check)
		testHookBarrier("cloud.enclave.retire.after", sidecarId.String())
		if errors.Is(err, ErrSidecarActPending) {
			pending = err
			continue
		}
		if err != nil {
			return nil, err
		}
		landed = append(landed, pins...)
	}
	return landed, pending
}

// The enclave's incarnations the newest verified state admits and nothing has revoked.
func (self *CloudEnclaveProvider) standing(enclaveId Id) ([]Id, error) {
	state, err := self.args.Sidecar.verifiedConfigState()
	if err != nil {
		return nil, err
	}
	return state.EnclaveIncarnations(EnclaveIdTagAtom(enclaveId)), nil
}

// Whether the network's indexer designation names the enclave, so a new incarnation serves under it as it stands.
func (self *CloudEnclaveProvider) Designated(enclaveId Id) (bool, error) {
	state, err := self.args.Sidecar.verifiedConfigState()
	if err != nil {
		return false, err
	}
	standing, ok := state.EnclaveIndexer(self.clock.Now().UnixMilli(), 0, nil)
	return ok && standing.EnclaveId == enclaveId, nil
}
