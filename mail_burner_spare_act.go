//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// What an approver and the record read as the site of a label that was made ahead.
const mailBurnerSpareSite = "a site to come"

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

// Takes a label that was made ahead into use, so that it is no longer listed as spare.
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
