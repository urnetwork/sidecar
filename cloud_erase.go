//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// Deleting a stack whole, so that a person never pays for something that they can't see or end from the app. A delete has
// two halves, and the record says when the first is over:
//
//	paid  the VM with its own disks and address, while an image update runs both VMs, then the data disk: all that the
//	      cloud bills for. The half ends only once
//	      the cloud itself answered that none of it is there, and the record then says so (CloudErasePaid)
//	rest  the network, what let the devices in, and the cloud's own entry of the stack: free, each of them. On Google
//	      Cloud it takes the person's sign-in. On AWS it ends this device's own access, so a run that was cut off can't
//	      look again: by then nothing that costs money is there
//
// Either half may be run again after any failure. What the second half can't take away is told to the person, part by part.

package sidecar

import (
	"context"
	"maps"
	"time"
)

// An adapter that deletes a stack in the two halves above.
type CloudStackEraser interface {
	// Deletes everything of stack that the cloud bills for. Nil only where the cloud answered that none of it is there. Of
	// a stack that is only planned, any part may stand or none.
	ErasePaid(ctx context.Context, stack *CloudStackResources) error
	// Deletes everything else, after ErasePaid's nil, and answers what still stands, none of which costs money. devices
	// are the record's.
	EraseRest(ctx context.Context, stack *CloudStackResources, devices []CloudStackDevice) ([]CloudStackPart, error)
}

// What a delete ended with: the free parts that this device couldn't take away, for the person to see with their pages.
type CloudErased struct {
	Left []CloudStackPart `json:"left,omitempty"`
	// The network still names the deleted enclave as its mail computer, which an Owner or Admin alone can end.
	IndexerStands bool `json:"indexer_stands,omitempty"`
}

// Deletes the stack as the person confirmed it (args), and answers what the delete left.
func (self *CloudWizard) Erase(ctx context.Context, args *CloudDeleteArgs) (*CloudErased, error) {
	return self.deleteConfirmed(ctx, args)
}

// Deletes resources, read's or a claimed stack's, by both halves, from the one that the record says is next. It answers
// read as it then is: a mark that couldn't be written stops the delete before the half that can't be looked at again.
func (self *CloudWizard) eraseStack(ctx context.Context, read *CloudStackRead, adapter CloudAdapter, resources *CloudStackResources) (*CloudErased, *CloudStackRead, error) {
	isPaid := read.Record == nil || !read.Record.isErasedOfPaid()
	if replaced := read.Record.replacedVm(); isPaid && replaced != nil {
		// both VMs of an image update, before the disk that one of them has
		if err := deleteCloudVm(ctx, adapter, replaced); err != nil {
			return nil, read, err
		}
	}
	eraser, ok := adapter.(CloudStackEraser)
	if !ok {
		return &CloudErased{}, read, adapter.Delete(ctx, resources)
	}
	devices := []CloudStackDevice{}
	if record := read.Record; record != nil {
		devices = record.Devices
	}
	if isPaid {
		if err := eraser.ErasePaid(ctx, resources); err != nil {
			return nil, read, err
		}
		marked, err := self.markErasedOfPaid(ctx, read)
		if err != nil {
			return nil, read, err
		}
		read = marked
	}
	left, err := eraser.EraseRest(ctx, resources, devices)
	if err != nil {
		return nil, read, err
	}
	return &CloudErased{Left: left}, read, nil
}

// The VM that record's image update replaces, nil where none is under way or its next VM has no name of its own so far.
func (self *CloudStackRecord) replacedVm() *CloudStackResources {
	if self == nil || !self.updating() || sameCloudStackResources(self.place(), self.Prior.Resources) {
		return nil
	}
	return self.Prior.Resources
}

// Writes into read's record that nothing of the stack costs money any more. A claim has no record to write to.
func (self *CloudWizard) markErasedOfPaid(ctx context.Context, read *CloudStackRead) (*CloudStackRead, error) {
	if read.Record == nil || read.isRemoved {
		return read, nil
	}
	record := *read.Record
	place := *record.place()
	place.Names = maps.Clone(place.Names)
	if place.Names == nil {
		place.Names = map[string]string{}
	}
	place.Names[CloudNameErase] = CloudErasePaid
	if record.Resources != nil {
		record.Resources = &place
	} else {
		record.Planned = &place
	}
	return self.args.Stacks.Write(ctx, read, &record)
}

// Waits delay, or until ctx ends.
func cloudEraseWait(ctx context.Context, delay time.Duration) error {
	if delay <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
