//go:build !ios_extension && !sidecar_http

// Burner addresses made ahead (§15.9; Q-UI-127). Apple's AutoFill extension runs in a process of its own, where no
// Sidecar can: it can't draw a label, or write the record that a reader honors. So the app makes a few labels before they
// are wanted, and the extension gives one out.
//
//	format   MailBurner.spare is the sidecar_id of the device that may give the label out. Two devices of one member each
//	         have labels of their own, so no two sites get one label. It may be cleared once, and is never set again
//	made     as every burner is, by the action mail_alias_create, whose site reads "a site to come": the person who turns
//	         filling on starts it, and an agent never does. No vault entry, since it has no site
//	taken    by what the extension saved (mail_fill_save.go): the label is a category's from then on, and its entry is the
//	         one that CreateBurner would have written
//	seen     in no list of burners until then. The plan's limits hold a device to them, and they keep no category from being
//	         made (checkBurnerLimits)

package sidecar

import (
	"context"
	"errors"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// What an approver and the record read as the site of a label that was made ahead.
const mailBurnerSpareSite = "a site to come"

// Whether a record's spare names a device or nobody.
func mailBurnerSpareValid(burner *protocol.MailBurner) bool {
	spare := burner.GetSpare()
	return len(spare) == 0 || len(spare) == len(Id{}) && mailBurnerSpareOf(burner) != (Id{})
}

// Whether next's spare may follow record's: the same, or none.
func mailBurnerSpareChangeAllowed(record *protocol.MailBurner, next *protocol.MailBurner) bool {
	return len(next.GetSpare()) == 0 || mailBurnerSpareOf(record) == mailBurnerSpareOf(next)
}

// The device that may give the label out, zero for none.
func mailBurnerSpareOf(burner *protocol.MailBurner) Id {
	id, err := IdFromBytes(burner.GetSpare())
	if err != nil {
		return Id{}
	}
	return id
}

// The device that a label is made ahead for: the paired device whose call this is, else this one. Zero where spare is
// false.
func (self *MailClient) spareOwner(ctx context.Context, spare bool) Id {
	if !spare {
		return Id{}
	}
	if peer, ok := StoragePeerOf(ctx); ok && peer.SidecarId != (Id{}) {
		return peer.SidecarId
	}
	return self.sidecarId
}

// The live labels made ahead for deviceId, of this member's mailbox.
func (self *MailClient) spareLabels(ctx context.Context, deviceId Id) ([]string, error) {
	mailboxId, err := self.mailboxId()
	if err != nil {
		return nil, err
	}
	config, err := self.syncedConfig(ctx)
	if err != nil {
		return nil, err
	}
	burners, err := config.Burners()
	if err != nil {
		return nil, err
	}
	labels := []string{}
	for _, burner := range burners {
		if burner.MailboxRepoId == mailboxId && burner.SpareOf == deviceId && deviceId != (Id{}) &&
			burner.State == protocol.MailBurnerState_MAIL_BURNER_LIVE {
			labels = append(labels, burner.Label)
		}
	}
	return labels, nil
}

// Gives a label that was made ahead to a site. One that a site has already is left as it is, so a second run changes
// nothing. ErrMailConfigAddressAbsent or ErrMailConfigBurned for one that takes no mail any more.
func (self *MailClient) takeSpareBurner(ctx context.Context, label string) error {
	config, err := self.syncedConfig(ctx)
	if err != nil {
		return err
	}
	return config.takeSpareBurner(ctx, label)
}

func (self *MailConfig) takeSpareBurner(ctx context.Context, label string) error {
	name, ok := mailConfigBurnerName(label)
	if !ok {
		return ErrMailConfigAddressAbsent
	}
	return self.updateRecord(ctx, name, nil, func(record *mailConfigRecord) (proto.Message, error) {
		switch {
		case record.burner.GetState() == protocol.MailBurnerState_MAIL_BURNER_BURNED:
			return nil, ErrMailConfigBurned
		case len(record.burner.GetSpare()) == 0:
			return nil, nil
		}
		burner := proto.Clone(record.burner).(*protocol.MailBurner)
		burner.Spare = nil
		return burner, nil
	})
}

// Whether err says that a label is gone for good, so that what was saved with it is kept without it.
func mailBurnerSpareGone(err error) bool {
	return errors.Is(err, ErrMailConfigAddressAbsent) || errors.Is(err, ErrMailConfigBurned) || errors.Is(err, ErrMailConfigNotOwner)
}
