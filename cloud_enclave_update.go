//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The image update of an enclave in the person's own cloud (DESIGN-COMPUTE §11.3's D-ENC-22, §11.10, §11.11's own-cloud
// row; owner decision 817): a planned move, make before break. A package changed in place would leave the measured
// image, so the enclave's next incarnation boots the newest image on a VM of its own beside the one that runs, and
// takes over the stack's data disk once this device verified and admitted it.
//
// It is the restart's record and approval (cloud_enclave_restart.go): the next number, B and nonce first, B naming the
// newest image the policy pins, the incarnation that runs kept as Prior with its VM's name, and a kind 19 approval of
// the new number. Then, in the create's steps:
//
//	create     the next VM made under the person's sign-in for the stack (CloudVmMover), since the kept credential makes
//	           nothing; it has no data disk yet, and its name goes to the record before it is made
//	boot, enroll, evidence
//	           the first incarnation's, on the next VM's own console. A refusal here deletes the next VM alone and puts
//	           the record back: the enclave runs on where it was, untouched
//	admit      admitted beside the one that runs, which the network's readers keep as the enclave's running one. Then
//	           Prior.Taken is written, and only then is the VM that ran stopped and the disk moved, before the settings
//	           go, since the guest mounts its disk once, as it takes them
//	designate  the earlier incarnation revoked and its VM deleted, the last of it
//
// An update cut off after its evidence cannot go on, since the nonce is spent (QD-1669): the person updates again,
// which takes the next number and deletes the VM the cut off one made. Stop, start and resize wait for the update, and
// a delete revokes each incarnation that stands and takes both VMs, on any device of the person's.
//
// An update also takes over from a restart that cannot end because the policy stopped pinning the VM's image: the VM
// that restart left, which has the data disk, is then the one the update gives up.
//
// Google Cloud alone moves. On AWS the design has the person approve a stack update in their console, and it is not
// built: CloudFormation has no console link that fills an update in, a volume attachment is not replaced while the
// volume is in use, and the kept role may neither attach nor detach one. A plain indexer's update, which has no
// evidence to check, is not this file's either. The enclave that holds the network's store moves too, and its next one
// opens the disk by the person's yes, as after a restart (enclave_store_reopen_device.go): the storage is closed from the
// disk's move until then.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
)

// An act on a stack whose image update has not ended.
var errCloudUpdating = cloudRefusal(CloudCodeConflict, "the enclave's image update is under way: go on with it first")

// Moves the stack's enclave to a VM of the newest image (the file's comment), waiting for the result as Create does.
func (self *CloudWizard) Update(ctx context.Context, stackId Id) (*CloudCreateResult, error) {
	return self.labeled(self.create(ctx, &CloudCreateParams{StackId: &stackId, update: true}, nil))
}

// Update in the background, as BeginCreate runs a create.
func (self *CloudWizard) BeginUpdate(ctx context.Context, stackId Id) (*CloudCreateResult, error) {
	return self.labeled(self.create(ctx, &CloudCreateParams{StackId: &stackId, update: true}, func(run func(context.Context)) bool {
		go run(ctx)
		return true
	}))
}

// Whether an image update of the record's enclave is under way.
func (self *CloudStackRecord) updating() bool {
	return self.Prior != nil && self.Prior.Resources != nil
}

// Whether two resources name the same VM and all else alike.
func sameCloudStackResources(a *CloudStackResources, b *CloudStackResources) bool {
	return a != nil && b != nil && a.StackId == b.StackId && a.Cloud == b.Cloud && a.Account == b.Account && a.Region == b.Region &&
		maps.Equal(a.Names, b.Names)
}

// The record of read's stack made ready for its move, before anything is asked of the person or the cloud. An update
// that still waits for the person's decision is that same update.
func (self *CloudWizard) prepareUpdate(ctx context.Context, read *CloudStackRead) (*CloudStackRead, error) {
	record := read.Record
	selfId, err := self.network.cloudWizardSidecarId()
	if err != nil {
		return nil, err
	}
	if !cloudEnclaveKind(record.Kind) {
		return nil, cloudRefusal(CloudCodeNotOffered, "only an enclave is moved to a newer image by the wizard")
	}
	if !self.enclaveSteps(record) {
		return nil, cloudRefusal(CloudCodeNotOffered, "this device verifies no enclave")
	}
	adapter, _, err := self.adapter(record.Cloud)
	if err != nil {
		return nil, err
	}
	mover, ok := adapter.(CloudVmMover)
	if !ok {
		return nil, cloudRefusal(CloudCodeNotOffered, "an enclave's image update is offered on Google Cloud alone: elsewhere, create an enclave on the newest image and delete this one")
	}
	if err := self.checkEnclaveAdapter(record.Kind, adapter); err != nil {
		return nil, err
	}
	if record.Resources == nil || (record.Prior == nil && (record.Step != CloudStepDesignate || record.SidecarId == nil)) {
		return nil, cloudRefusal(CloudCodeInvalid, "the enclave was never finished: go on with its create, or delete the stack and create it again")
	}
	if record.updating() && record.awaitsNext() && self.requestStands(ctx, record, adapter) {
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
	if !record.updating() {
		newest, err := self.args.Enclaves.onNewestImage(record)
		if err != nil {
			return nil, cloudBootstrapRefusal(err)
		}
		switch {
		case record.Prior != nil && (newest || record.Step == CloudStepAdmit):
			return nil, cloudRefusal(CloudCodeConflict, "the enclave's restart is under way: go on with it first")
		case newest:
			return nil, cloudRefusal(CloudCodeInvalid, "the enclave runs the newest image already")
		}
	}
	if err := mover.MoveReady(record.Resources); err != nil {
		return nil, err
	}
	bootstrap, nonce, err := self.args.Enclaves.NewBootstrap(&CloudEnclaveBootstrapArgs{
		Cloud: record.Cloud, Cpu: cloudEnclaveCpu(record), Role: cloudEnclaveRole(record.Kind), EnclaveId: *record.EnclaveId,
		Incarnation: record.incarnation() + 1, ReopensStore: holds,
	})
	if err != nil {
		return nil, cloudBootstrapRefusal(err)
	}
	if err := self.checkEnclaveRelease(ctx, record, bootstrap); err != nil {
		return nil, err
	}
	next := nextCloudIncarnation(record, bootstrap, nonce)
	if holds {
		next.CreatorSidecarId = selfId
	}
	if !record.updating() {
		next.Prior.Resources = cloneCloudStackResources(record.Resources)
	}
	return self.writeNext(ctx, read, next)
}

// Whether record's B names the newest image an enclave may boot on its machine (CloudEnclaveProvider.image).
func (self *CloudEnclaveProvider) onNewestImage(record *CloudStackRecord) (bool, error) {
	bootstrap, err := ParseEnclaveBootstrap(record.Bootstrap, self.settings.Formats)
	if err != nil {
		return false, fmt.Errorf("%w: B: %w", ErrCloudEnclaveInvalid, err)
	}
	newest, err := self.image(bootstrap.GetCloud(), cloudEnclaveCpu(record), nil)
	if err != nil {
		return false, err
	}
	return newest.namedBy(bootstrap), nil
}

// Whether this device may offer the person the move of record's enclave: one it made and finished, on a cloud whose
// adapter moves VMs, whose image is older than the policy's newest. A restart under way that Update would take over from
// is such a one too. What it cannot tell it does not offer.
func (self *CloudWizard) updateOffered(record *CloudStackRecord, adapter CloudAdapter) bool {
	if _, ok := adapter.(CloudVmMover); !ok || !self.enclaveSteps(record) || record.updating() {
		return false
	}
	if record.Prior == nil && record.Step != CloudStepDesignate || record.Prior != nil && record.Step == CloudStepAdmit {
		return false
	}
	selfId, err := self.network.cloudWizardSidecarId()
	if err != nil || selfId != record.CreatorSidecarId {
		return false
	}
	newest, err := self.args.Enclaves.onNewestImage(record)
	return err == nil && !newest
}

// The adapter as the stack's update needs it.
func (self *cloudCreateRun) mover(record *CloudStackRecord) (CloudVmMover, error) {
	mover, ok := self.adapter.(CloudVmMover)
	if !ok || !self.wizard.enclaveSteps(record) || record.Resources == nil {
		return nil, cloudRefusal(CloudCodeNotOffered, "the cloud's adapter cannot move an enclave to another VM")
	}
	return mover, nil
}

// The create step of an update (the file's comment): what an update cut off before this one left is ended, then the
// next VM made. The record names that VM first, so a delete finds it whatever happens here.
func (self *cloudCreateRun) makeNextVm(ctx context.Context, record *CloudStackRecord) error {
	mover, err := self.mover(record)
	if err != nil {
		return err
	}
	if err := self.wizard.checkStoreAsAsked(record); err != nil {
		return err
	}
	if err := mover.MoveReady(record.Prior.Resources); err != nil {
		return err
	}
	next, err := mover.NextVm(record.Prior.Resources, record.incarnation())
	if err != nil {
		return err
	}
	if !sameCloudStackResources(record.Resources, next) {
		if !sameCloudStackResources(record.Resources, record.Prior.Resources) {
			if err := deleteCloudVm(ctx, self.adapter, record.Resources); err != nil {
				return err
			}
		}
		record.Resources = next
		if err := self.persist(ctx, record); err != nil {
			return err
		}
	}
	if !self.wizard.reopensStore(record) {
		if _, err := self.wizard.retire(ctx, record, record.Prior.SidecarId); err != nil {
			return err
		}
	}
	if self.invite == nil || !self.wizard.args.Now().Before(self.invite.expiresAt) {
		if err := self.mintInvite(ctx, record); err != nil {
			return err
		}
	}
	err = mover.MakeNextVm(ctx, &CloudNextVmArgs{
		Next: next, Kind: record.Kind, MachineType: record.MachineType,
		Boot: &CloudVmBoot{Bootstrap: bytes.Clone(record.Bootstrap), Nonce: bytes.Clone(record.Nonce), Invite: self.invite.text},
	})
	// the invite is the VM's now, whatever the answer
	self.invite.erase()
	return err
}

// The data disk's move to the admitted incarnation's VM: written to the record first, since from then on the enclave
// does not run on the VM it had.
func (self *cloudCreateRun) takeDataDisk(ctx context.Context, record *CloudStackRecord) error {
	mover, err := self.mover(record)
	if err != nil {
		return err
	}
	if !record.Prior.Taken {
		if err := self.wizard.checkStoreAsAsked(record); err != nil {
			return err
		}
		if err := mover.MoveReady(record.Prior.Resources); err != nil {
			return err
		}
		record.Prior.Taken = true
		if err := self.persist(ctx, record); err != nil {
			return err
		}
	}
	testHookBarrier("cloud.update.disk", record.StackId.String())
	return mover.MoveDataDisk(ctx, record.Prior.Resources, record.Resources)
}

// The end of the incarnation an update replaced: revoked, then its VM deleted.
func (self *cloudCreateRun) endPriorVm(ctx context.Context, record *CloudStackRecord) error {
	if _, err := self.wizard.retire(ctx, record, *record.SidecarId); err != nil {
		return err
	}
	return deleteCloudVm(ctx, self.adapter, record.Prior.Resources)
}

// Deletes the VM resources name alone, its data disk and the stack's identities kept.
func deleteCloudVm(ctx context.Context, adapter CloudAdapter, resources *CloudStackResources) error {
	deleter, ok := adapter.(CloudVmDeleter)
	if !ok {
		return cloudRefusal(CloudCodeNotOffered, "the cloud's adapter cannot delete an enclave's VM alone")
	}
	return deleter.DeleteVm(ctx, resources)
}

// Whether err at step ends record's update for good, its earlier incarnation still running: a refusal of the next VM
// before it was admitted. A sign-in to renew, a credential the console took back and a call that got no answer leave the
// update to be gone on with.
func cloudUpdateFailed(record *CloudStackRecord, step string, err error) bool {
	if !record.updating() || record.Prior.Taken || cloudStepIndex(CloudStepEvidence) < cloudStepIndex(step) {
		return false
	}
	var refusal *CloudError
	if !errors.As(err, &refusal) {
		return false
	}
	switch refusal.Code {
	case CloudCodeSignIn, CloudCodeAccessRemoved, CloudCodeRevokeFirst, CloudCodeUnavailable:
		return false
	}
	return true
}

// Ends an update before its takeover: the VM it made deleted, and the record as it was, on the VM that runs. Where the
// enclave does not run as the replaced incarnation alone, the update stays under way and the person updates again.
func (self *CloudWizard) abandonUpdate(ctx context.Context, read *CloudStackRead, adapter CloudAdapter) (*CloudStackRead, error) {
	serves, err := self.priorServes(read.Record)
	if err != nil || !serves {
		return read, err
	}
	ctx, cancel := context.WithTimeout(ctx, self.settings.StepTimeout)
	defer cancel()
	if !sameCloudStackResources(read.Record.Resources, read.Record.Prior.Resources) {
		if err := deleteCloudVm(ctx, adapter, read.Record.Resources); err != nil {
			return nil, err
		}
	}
	self.dropEnclaveRun(read.Record.StackId)
	return self.args.Stacks.Write(ctx, read, priorCloudIncarnation(read.Record))
}
