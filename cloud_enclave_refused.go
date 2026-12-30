//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// What a cloud enclave whose evidence was refused leaves in the person's cloud (D-ENC-19). Its VM is deleted, so that a
// machine nobody may use costs nothing more. Its data disk goes with it only where it is the empty one that this very
// start made, which takes both of these together:
//
//	record  the disk's id as the cloud gave it to this create's own insert (CloudNameMadeDisk), a start that never came
//	        past its evidence, and a sidecar that was never admitted, so that nothing sent it settings
//	cloud   what the cloud says of the disk before the VM is deleted: that id, the stack's label, made from no image,
//	        snapshot or disk, on the stack's VM alone and never taken off a machine; and after: the same disk, attached
//	        to nothing, with no other attachment in between
//
// Anything else keeps it: a disk that was there before, an answer that doesn't read, an adapter that can't tell. Then the
// person is told what is left and where (CloudStackStatus.Left), and deleting the stack takes it away.

package sidecar

import (
	"context"
)

// What of a refused enclave still stands in the person's cloud, or what of a making that was cut off may, and may cost
// money until the stack is deleted.
type CloudStackLeft struct {
	Cloud string `json:"cloud"`
	// The Google Cloud project or the AWS account, empty where only a finished stack tells it (AWS).
	Account string `json:"account"`
	Region  string `json:"region"`
	// The VM's name where it could not be deleted, and the data disk's.
	Vm   string `json:"vm,omitempty"`
	Disk string `json:"disk"`
	// The CloudFormation stack's name, where the person may have approved it in the AWS console.
	Stack string `json:"stack,omitempty"`
}

// What the refusal that record keeps left standing, or its making that was cut off may have, nil for a record with
// neither, or whose VM and disk are both gone.
func cloudStackLeft(record *CloudStackRecord) *CloudStackLeft {
	if record == nil {
		return nil
	}
	if planned := record.Planned; planned != nil {
		return &CloudStackLeft{Cloud: planned.Cloud, Account: planned.Account, Region: planned.Region, Vm: planned.Names[CloudNameInstance],
			Disk: planned.Names[CloudNameDisk], Stack: planned.Names[cloudAwsNameStack]}
	}
	if record.Resources == nil {
		return nil
	}
	resources := record.Resources
	left := &CloudStackLeft{Cloud: resources.Cloud, Account: resources.Account, Region: resources.Region, Disk: resources.Names[CloudNameDisk]}
	switch resources.Names[CloudNameLeft] {
	case CloudLeftVm:
		left.Vm = resources.Names[CloudNameInstance]
		return left
	case CloudLeftDisk:
		return left
	}
	return nil
}

// The refusal of record's enclave as the person reads it, once CloudNameLeft says what is left and CloudNameRefusedBy what
// refused it. The account is CloudStackLeft's alone: a refusal's words never name one (I-13).
func cloudEnclaveRefused(record *CloudStackRecord) error {
	left := cloudStackLeft(record)
	refused := "the VM's evidence was refused" + record.Resources.Names[CloudNameRefusedBy]
	switch {
	case record.updating():
		// the enclave runs on where it was, and its stack is not to be deleted for the VM of its newer image
		if left != nil && left.Vm != "" {
			return cloudRefusal(CloudCodeEvidence, refused+" and its VM could not be deleted: update the enclave again")
		}
		return cloudRefusal(CloudCodeEvidence, refused+": its VM was deleted, its data disk kept")
	case left == nil:
		return cloudRefusal(CloudCodeEvidence, refused+": its VM and the empty data disk made with it were deleted")
	case left.Vm != "":
		return cloudRefusal(CloudCodeEvidence, refused+" and its VM could not be deleted: the VM "+left.Vm+" and its data disk "+
			left.Disk+" are still in "+cloudPersonName(left.Cloud)+", region "+left.Region+", and may cost money: delete the stack")
	}
	return cloudRefusal(CloudCodeEvidence, refused+": its VM was deleted, and its data disk "+left.Disk+" is still in "+
		cloudPersonName(left.Cloud)+", region "+left.Region+", and may cost money: delete the stack")
}

// The cloud's name as a person knows it.
func cloudPersonName(cloud string) string {
	switch cloud {
	case CloudGcp:
		return "Google Cloud"
	case CloudAws:
		return "AWS"
	}
	return cloud
}

// Keeps in record what the refusal of its enclave left, and the checks that refused it (cloudEvidenceChecks).
func (self *CloudStackRecord) keepLeft(left string, checks string) {
	if self.Resources.Names == nil {
		self.Resources.Names = map[string]string{}
	}
	self.Resources.Names[CloudNameLeft] = left
	if checks == "" {
		delete(self.Resources.Names, CloudNameRefusedBy)
		return
	}
	self.Resources.Names[CloudNameRefusedBy] = checks
}

// Takes the mark of the disk this start made out of record: from its passed evidence on the disk may hold the person's
// data, and no later refusal takes it away.
func (self *CloudStackRecord) dropMadeDisk() {
	delete(self.Resources.Names, CloudNameMadeDisk)
	delete(self.Resources.Names, CloudNameLeft)
	delete(self.Resources.Names, CloudNameRefusedBy)
}

// See CloudEnclaveVm: the VM, and its data disk where the file's comment lets it go. An error means the VM stands.
func (self *cloudEnclaveStackVm) DeleteVm(ctx context.Context) error {
	if self.stops {
		return self.adapter.Stop(ctx, self.record.Resources)
	}
	disks, made := self.madeDisk(ctx)
	if err := self.deleter.DeleteVm(ctx, self.record.Resources); err != nil {
		return err
	}
	self.left = CloudLeftDisk
	if made == nil {
		return nil
	}
	disk, err := disks.DataDisk(ctx, self.record.Resources)
	if err != nil || disk == nil || disk.Id != made.Id || !disk.IsLabelled || !disk.IsMadeEmpty || disk.IsOnVm || disk.IsOnOther ||
		!disk.AttachedAt.Equal(made.AttachedAt) {
		return nil
	}
	if err := disks.DeleteDataDisk(ctx, self.record.Resources, made.Id); err != nil {
		return nil
	}
	self.left = CloudLeftNothing
	return nil
}

// The data disk that this start made and nothing used, as the cloud describes it while the VM stands, and the adapter
// that can delete it; nil where any part of that is in doubt.
func (self *cloudEnclaveStackVm) madeDisk(ctx context.Context) (CloudMadeDiskDeleter, *CloudDataDisk) {
	disks, ok := self.adapter.(CloudMadeDiskDeleter)
	madeId := self.record.Resources.Names[CloudNameMadeDisk]
	if !ok || madeId == "" || !self.neverAdmitted() {
		return nil, nil
	}
	disk, err := disks.DataDisk(ctx, self.record.Resources)
	if err != nil || disk == nil || disk.Id != madeId || !disk.IsLabelled || !disk.IsMadeEmpty || !disk.IsOnVm || disk.IsOnOther ||
		disk.WasDetached || disk.AttachedAt.IsZero() {
		return nil, nil
	}
	return disks, disk
}

// Whether the record's start never came past its evidence and no state admits the sidecar its VM enrolled as. A later
// incarnation takes over the disk of the one before, which was admitted.
func (self *cloudEnclaveStackVm) neverAdmitted() bool {
	record, wizard := self.record, self.wizard
	if record.Prior != nil || record.SidecarId == nil || cloudStepIndex(CloudStepEvidence) <= cloudStepIndex(record.Step) || wizard.enclaveRun(record.StackId) != nil {
		return false
	}
	admitted, err := wizard.args.Enclaves.Admitted(*record.SidecarId)
	return err == nil && !admitted && !wizard.network.cloudAdmitted(*record.SidecarId)
}
