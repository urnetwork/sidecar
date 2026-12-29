package cli

// The question about a device that URnetwork's servers know as the one with the network's storage, and that this one doesn't
// know (sidecar's storage_holder_other.go; owner decision 1661). It comes where a full copy was to take the lost holder's
// place, where a restore was to end, and where a cloud computer was to open the storage, each after the person's first yes. A yes
// to it signs that device out for good, and the first yes goes again.

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/urnetwork/sidecar"
)

// How many such devices one command asks about, one after the other.
const urStorageOtherHolderAsks = 4

// What was refused for it, before the person is asked.
var errUrStorageOtherHolder = errors.New(urStorageOtherHolderText)

const urStorageOtherHolderText = "URnetwork's servers know another device as the one with your network's storage, so nothing changed. Run the same command again, and say whether you still have that device"

// The person said yes, and URnetwork's servers didn't let this computer sign that device out.
var errUrStorageOtherHolderStands = errors.New("URnetwork's servers didn't let this computer sign that device out")

// Runs try, and as long as our servers refuse it by such a device asks whether it is to be signed out and runs it again. A no
// changes nothing.
func (self *urCli) withUrStorageOtherHolder(ctx context.Context, network string, try func() error) error {
	copies := newUrStorageCopies(self, network)
	for range urStorageOtherHolderAsks {
		if err := try(); !errors.Is(err, errUrStorageOtherHolder) {
			return err
		}
		lost, err := copies.askOtherHolder(ctx)
		if err != nil {
			return err
		}
		if !lost {
			self.printf("nothing changed\n")
			return nil
		}
	}
	return errUrStorageOtherHolder
}

// Asks about the device, and signs it out for good on a yes.
func (self *urStorageCopies) askOtherHolder(ctx context.Context) (lost bool, returnErr error) {
	page, err := self.page(ctx)
	if err != nil {
		return false, err
	}
	if page.OtherHolderId == nil {
		// it was ended meanwhile
		return true, nil
	}
	name := urStorageOtherHolderName(page)
	since := ""
	if 0 < page.OtherHolderSinceMs {
		since = ", which joined your network on " + urStorageRestoreTime(page.OtherHolderSinceMs)
	}
	self.cli.printf("URnetwork's servers know another device as the one with your network's storage: %s%s. This device didn't know that, so your storage probably moved there later.\n", name, since)
	self.cli.printf("If you still have it, answer no and use it instead: your storage is there, with everything newer.\n")
	self.cli.printf("If it is lost, or you don't know it, you can sign it out for good and go on here. What was saved only there stays on it.\n")
	confirmed, err := confirmOnTty(self.cli, fmt.Sprintf("Sign out %s for good, and go on here?", name))
	if err != nil || !confirmed {
		return false, err
	}
	err = self.act(ctx, sidecar.StorageCopiesAct{Act: sidecar.StorageCopiesActHolderLost, SidecarId: page.OtherHolderId})
	if errors.Is(err, errUrStorageOtherHolderStands) {
		return false, fmt.Errorf("URnetwork's servers didn't let this computer sign out %s, which has your newer storage, so nothing changed. "+
			"Remove it from your devices at ur.io, then run the same command again", name)
	}
	return true, err
}

// Its own name, else the beginning of its id, which ur.io's list of devices has too.
func urStorageOtherHolderName(page *sidecar.StorageCopies) string {
	if name := urLastingName(page.OtherHolderName); name != "" {
		return name
	}
	id := page.OtherHolderId.String()
	return fmt.Sprintf("a device without a name (%s)", id[:min(8, len(id))])
}

// err as the question's where refusal is by such a device, or by one that stands after the yes.
func urStorageOtherHolderRefusal(refusal *sidecar.DaemonStorageRefusal, err error) error {
	switch {
	case refusal == nil:
		return err
	case strings.EqualFold(refusal.Code, sidecar.StorageRefusalOtherHolder):
		return errUrStorageOtherHolder
	case strings.EqualFold(refusal.Code, sidecar.StorageRefusalOtherHolderStands):
		return errUrStorageOtherHolderStands
	}
	return err
}
