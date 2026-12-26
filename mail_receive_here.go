//go:build !sidecar_http && !ios_extension

// Receiving the network's mail on this one device, as ur.io's page shows and offers it (D-SOCK-18; owner decision 1150):
// where it stands, and a person's press to receive here. The press turns nothing on for the network, so a page that is
// behind can't bring back mail an admin turned off, and moves no mail between a Community network's stores.

package sidecar

import (
	"context"
	"errors"
	"fmt"

	"github.com/urnetwork/sidecar/protocol"
)

var (
	// The network has no mail on, so there is nothing to receive.
	ErrMailReceiveNetworkOff = errors.New("mail: off for the network")
	// Policy takes no request of this device to receive, or on Community another device holds the store.
	ErrMailReceiveNotAllowed = errors.New("mail: this device may not receive the network's mail")
)

// Where receiving stands, for this device.
type MailReceiving struct {
	// The network has mail, by its status as this read it. Without it nothing below is read.
	NetworkEnabled bool
	// The first of this member's own addresses, burners apart, "" for none, and how many addresses and live burners
	// they have.
	Address      string
	AddressCount int
	// This device's receiver.
	Receiver MailClientReceiverStatus
	// ReceiveHere would receive here, or ask a person to let it.
	CanReceive bool
	// Whether another device of the network receives now, and its name where one is known to.
	Others    MailOtherReceivers
	OtherName string
	// This device receives only while no other that stays on does (mail_receiver_yield.go): a page of a hosted network.
	TakesTurns bool
}

// Reads where receiving stands. A list of the other devices that can't be read leaves Others unknown.
func (self *MailClient) Receiving(ctx context.Context) (*MailReceiving, error) {
	binding, _, err := self.bound()
	if err != nil {
		return nil, err
	}
	if binding.Api == nil {
		return nil, ErrMailUnbound
	}
	network, err := self.networkStatus(ctx, binding.Api)
	if err != nil {
		return nil, err
	}
	receiving := &MailReceiving{NetworkEnabled: network.Enabled}
	if !network.Enabled {
		return receiving, nil
	}
	if receiving.Address, receiving.AddressCount, err = self.ownAddresses(ctx); err != nil {
		return nil, err
	}
	receiving.Receiver = func() MailClientReceiverStatus {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.receiverStatus
	}()
	receiving.CanReceive = self.canReceiveHere(binding)
	receiving.TakesTurns = self.Profile().YieldsToReceivers() && !mailCommunityStorage(self.storageState())
	others, other, _ := self.otherReceiver(ctx)
	receiving.Others = others
	if other != nil && self.sidecar != nil {
		receiving.OtherName = self.sidecar.deviceNames()[other.SidecarId]
	}
	return receiving, nil
}

// Calls changed at once, and then each time this device's receiver says something new of itself, until ctx ends. What
// other devices do is not told: Receiving reads it.
func (self *MailClient) FollowReceiving(ctx context.Context, changed func()) {
	for {
		_, wake := self.receivingHints.Get()
		changed()
		select {
		case <-ctx.Done():
			return
		case <-wake:
		}
	}
}

// Whether a person chose this device to receive, so a host starts its mail with it and not at its first use.
func (self *MailClient) EnabledHere() bool {
	self.loadEnabled()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.enabledLocally && !self.disabledLocally
}

// A person's press to receive the network's mail on this device. Where nobody allowed it yet the receiver then asks,
// again too after a no or a request that nobody answered; Receiving says what became of it. ErrMailReceiveNetworkOff and
// ErrMailReceiveNotAllowed change nothing, nor does ErrMailOnReceiver, whose mail another store of a Community network
// has.
func (self *MailClient) ReceiveHere(ctx context.Context) error {
	binding, _, err := self.bound()
	if err != nil {
		return err
	}
	if binding.Api == nil {
		return ErrMailUnbound
	}
	if !self.canReceiveHere(binding) {
		return ErrMailReceiveNotAllowed
	}
	if mailCommunityStorage(self.storageState()) {
		if holds, err := self.holdsMailRepos(); err != nil {
			return err
		} else if !holds {
			return ErrMailOnReceiver
		}
	}
	network, err := self.networkStatus(ctx, binding.Api)
	if err != nil {
		return err
	}
	if !network.Enabled {
		return ErrMailReceiveNetworkOff
	}
	now := self.clock.Now()
	if err := self.receiverAsks.askAgain(now, self.unansweredAskTimeout()); err != nil {
		return fmt.Errorf("mail: the last answer was not taken back: %w", err)
	}
	return self.setEnabledLocally(now)
}

// Whether policy lets this device receive or ask to, and on Community it holds the store.
func (self *MailClient) canReceiveHere(binding *MailBinding) bool {
	state := binding.Engine.State()
	if state == nil || self.settings.Receive == nil || !self.settings.Receive.Enabled || !self.receiverEligible(binding) {
		return false
	}
	if storage := self.storageState(); mailCommunityStorage(storage) && !storage.HolderThis {
		return false
	}
	return self.mayReceive(binding) || self.mayRequestToReceive(state, self.clock.Now())
}

// The first of the member's own addresses, burners apart, and how many addresses and live burners deliver to them; none
// where they have no mailbox here.
func (self *MailClient) ownAddresses(ctx context.Context) (first string, count int, err error) {
	mailboxId, err := self.mailboxId()
	if err != nil {
		if errors.Is(err, ErrMailNoMailbox) {
			return "", 0, nil
		}
		return "", 0, err
	}
	config, err := self.syncedConfig(ctx)
	if err != nil {
		if errors.Is(err, ErrMailNoConfig) {
			return "", 0, nil
		}
		return "", 0, err
	}
	addresses, err := config.Addresses()
	if err != nil {
		return "", 0, err
	}
	for _, address := range addresses {
		if !address.Known || address.MailboxRepoId != mailboxId || address.Kind == protocol.MailAddressKind_MAIL_ADDRESS_BURNER {
			continue
		}
		if first == "" {
			first = address.Address
		}
		count += 1
	}
	burners, err := config.Burners()
	if err != nil {
		return "", 0, err
	}
	for _, burner := range burners {
		if burner.MailboxRepoId == mailboxId && burner.State == protocol.MailBurnerState_MAIL_BURNER_LIVE {
			count += 1
		}
	}
	return first, count, nil
}
