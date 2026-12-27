//go:build !sidecar_http && !ios_extension

// What a person does with their mailbox's forwarding beside the code (mail_forward.go): sees it, changes whose mail goes
// on, drops a code that is pending, and ends it. A code proves the target's word alone, so a change of the member's own
// sources asks for none; another target, or the same one after a pause, takes a new code. Ending removes the entry, and
// from then on nothing goes, the relays of the target's answers included.
//
// On a paired device the entry is the receiver's (mail_forward_remote.go) and the code this device's own: it draws it,
// mails it through its own gate as any message of its person, and hands the receiver what the code confirmed.
//
// No agent's tool reaches any of it. Nothing here logs an address or a label (I-13).

package sidecar

import (
	"context"
	"errors"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// What one write of the forward entry is for.
type mailForwardActKind string

const (
	mailForwardActConfirm mailForwardActKind = "confirm"
	mailForwardActChange  mailForwardActKind = "change"
	mailForwardActEnd     mailForwardActKind = "end"
)

// One write of the forward entry, as it crosses to a receiver.
type mailForwardAct struct {
	Kind mailForwardActKind `json:"kind"`
	// The confirmed address, a confirm's alone.
	Address string `json:"address,omitempty"`
	// The sources after it, none for an end.
	Burners   []string `json:"burners,omitempty"`
	Addresses []string `json:"addresses,omitempty"`
}

// The mailbox's forwarding, its possible sources, and this device's pending code.
func (self *MailClient) ForwardStatus(ctx context.Context) (*MailForwardStatus, error) {
	remote, err := self.remoteFor(ctx)
	if err != nil {
		return nil, err
	}
	var status *MailForwardStatus
	if remote != nil {
		status, err = remote.forwardStatus(ctx)
	} else {
		status, err = self.forwardStatusHere(ctx)
	}
	if err != nil {
		return nil, err
	}
	pending, err := self.forwardPending()
	if err != nil {
		return nil, err
	}
	settings := self.forwardSettings()
	if pending != nil && pending.Attempts < settings.CodeAttemptMaxCount {
		if ends := time.UnixMilli(pending.SentMillis).Add(settings.CodeLifetime); self.clock.Now().Before(ends) {
			status.Code = &MailForwardCode{
				Address: pending.Address, Burners: pending.Burners, Addresses: pending.Addresses,
				ExpiresMillis: ends.UnixMilli(), TriesLeft: settings.CodeAttemptMaxCount - pending.Attempts,
			}
		}
	}
	return status, nil
}

// ForwardStatus from this device's own store, with no code.
func (self *MailClient) forwardStatusHere(ctx context.Context) (*MailForwardStatus, error) {
	mailboxId, err := self.mailboxId()
	if err != nil {
		return nil, err
	}
	_, parts, err := self.bound()
	if err != nil {
		return nil, err
	}
	store := parts.store(mailboxId)
	forward, _, err := mailForwardRead(ctx, store, self.outboxSettings())
	if err != nil {
		return nil, err
	}
	now := self.clock.Now()
	today := mailForwardDay(now)
	status := &MailForwardStatus{
		DayMaxCount:  self.forwardDayMaxCount(ctx),
		DayEndMillis: (int64(today) + 1) * (24 * time.Hour).Milliseconds(),
		Sources:      []*MailForwardSource{},
	}
	if forward != nil {
		status.Address, status.VerifiedMillis = forward.GetAddress(), int64(forward.GetVerifiedTimeMs())
		count, left := mailForwardDayCounts(forward, today)
		status.DayCount, status.DayLeftCount = int64(count), int64(left)
		switch forward.GetPause() {
		case protocol.MailForwardPause_MAIL_FORWARD_PAUSE_UNSPECIFIED:
			// the entry says so once the next message comes, and the person sees it before
			refused, err := self.forwardsRefused(ctx, store, forward)
			if err != nil {
				return nil, err
			}
			if refused {
				status.Pause = MailForwardPausedRefused
			}
		case protocol.MailForwardPause_MAIL_FORWARD_PAUSE_STOPPED:
			status.Pause, status.PauseMillis = MailForwardPausedStopped, int64(forward.GetPauseTimeMs())
		default:
			status.Pause, status.PauseMillis = MailForwardPausedRefused, int64(forward.GetPauseTimeMs())
		}
	}
	addresses, err := self.forwardOwnAddresses(ctx)
	if err != nil {
		return nil, err
	}
	row := self.forwardRow()
	for _, address := range addresses {
		recipient, ok := mailForwardRecipient(row, address)
		status.Sources = append(status.Sources, &MailForwardSource{
			Kind: MailForwardSourceAddress, Address: address, On: ok && mailForwardNamesAddress(row.Root, forward.GetAddresses(), recipient),
		})
	}
	burners, err := self.Burners(ctx)
	if err != nil {
		return nil, err
	}
	for _, burner := range burners {
		if burner.State != protocol.MailBurnerState_MAIL_BURNER_LIVE || burner.Successor != "" {
			// a rotated label's mail goes on with its category, which its successor stands for
			continue
		}
		address := self.burnerDomain(burner.Label)
		if burner.Name != "" {
			address = burner.Name + "@" + address
		}
		status.Sources = append(status.Sources, &MailForwardSource{
			Kind: MailForwardSourceCategory, Address: address, Label: burner.Label, On: mailForwardNamedLabel(forward.GetBurners(), burners, burner.Label),
		})
	}
	return status, nil
}

// Changes whose mail goes on to the confirmed address: burners and addresses replace what stood, at least one between
// them. ErrMailForwardNone where no address is confirmed.
func (self *MailClient) ChangeForward(ctx context.Context, burners []string, addresses []string) error {
	return self.actForward(ctx, &mailForwardAct{Kind: mailForwardActChange, Burners: burners, Addresses: addresses})
}

// Ends forwarding, and drops a code still pending here. Nothing standing is no error.
func (self *MailClient) EndForward(ctx context.Context) error {
	if err := self.actForward(ctx, &mailForwardAct{Kind: mailForwardActEnd}); err != nil {
		return err
	}
	return self.DropForwardCode()
}

// Drops the code pending here, and one not sent. A forwarding that stands goes on.
func (self *MailClient) DropForwardCode() error {
	return errors.Join(self.store.Remove(mailForwardUnsentFileName), self.putForwardPending(nil))
}

// One write of the forward entry where the mailbox is.
func (self *MailClient) actForward(ctx context.Context, act *mailForwardAct) error {
	if err := self.awaitSeat(ctx, mailSeatConfig); err != nil {
		return err
	}
	remote, err := self.remoteFor(ctx)
	if err != nil {
		return err
	}
	if remote != nil {
		return remote.actForward(ctx, act)
	}
	return self.actForwardHere(ctx, act)
}

// actForward on this device's own store, act's sources held to this member's.
func (self *MailClient) actForwardHere(ctx context.Context, act *mailForwardAct) error {
	burners, addresses := []string{}, []string{}
	switch act.Kind {
	case mailForwardActEnd:
	case mailForwardActConfirm, mailForwardActChange:
		if act.Kind == mailForwardActConfirm && !self.forwardTargetAllowed(ctx, act.Address) {
			return ErrMailForwardAddressRefused
		}
		var err error
		if burners, addresses, err = self.forwardSources(ctx, act.Burners, act.Addresses); err != nil {
			return err
		}
	default:
		return ErrMailClientInvalid
	}
	mailboxId, err := self.mailboxId()
	if err != nil {
		return err
	}
	_, parts, err := self.bound()
	if err != nil {
		return err
	}
	now := uint64(max(self.clock.Now().UnixMilli(), 0))
	_, err = self.changeForward(ctx, parts.store(mailboxId), func(standing *protocol.MailForward) (*protocol.MailForward, bool, error) {
		switch act.Kind {
		case mailForwardActEnd:
			return nil, true, nil
		case mailForwardActChange:
			if standing == nil {
				return nil, false, ErrMailForwardNone
			}
			next := proto.Clone(standing).(*protocol.MailForward)
			next.Burners, next.Addresses = burners, addresses
			return next, true, nil
		}
		next := &protocol.MailForward{Address: act.Address, Burners: slices.Clone(burners), Addresses: slices.Clone(addresses), VerifiedTimeMs: now}
		if standing != nil {
			// the day's count is the mailbox's, so a new code brings no new day
			next.Day, next.DayCount, next.DayLeftCount = standing.GetDay(), standing.GetDayCount(), standing.GetDayLeftCount()
		}
		return next, true, nil
	})
	return err
}
