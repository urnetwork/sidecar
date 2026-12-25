//go:build !ios_extension

// Turning this device's mail off (§15.5; owner decision 1152): the permission to receive lasts until a person turns
// mail off, so off ends the listening at once and gives that permission back.
//
//	off      kept in the store before anything else, over the device's own enable and the network's status: mail that
//	         another device receives stays off here until a person turns it on here (Enable, ChooseReceiverHere)
//	stop     the receiver ends, and with it the MTA-STS publish and the sender; what waits in the outbox stays, to be
//	         sent by another computer or taken back (CancelSend)
//	revoke   the grants a person's yes gave this device to receive with, so turning mail on asks again. A device that
//	         can't reach the log then has stopped all the same, and each later pass tries again
//
// Mail stays on for the network: its other devices receive as before, and its MX still names the edge. With no other
// receiver, senders get a temporary refusal and try again for some days, as when an app is closed.
//
// Mail turned off for the whole network (POST /mail/disable, a person's act that no device's token can make; owner
// decision 1166) reaches each device by GET /mail/status, over the device's own enable: its receiver, its MTA-STS publish
// and its sender end with the pass that reads it, and it gives its permission back. What a receiver accepted before that
// is filed as ever, since filing asks nothing of whether mail is on. The device stays chosen, so once mail is on again it
// asks a person again and receives at the same addresses. No device turns it on again meanwhile, this one's Enable
// included (ErrMailTurnedOff): that is an Owner's or Admin's act, as turning it off was (owner decision 1257).

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Turns mail off on this device. An error after it is off here says that its permission to receive still stands in the
// log, which the component gives back once it can.
func (self *MailClient) Disable(ctx context.Context) error {
	if err := self.writeEnabled(&mailEnabledRecord{OffTimeMillis: self.clock.Now().UnixMilli()}); err != nil {
		return err
	}
	self.stateLock.Lock()
	self.enabledLoaded, self.enabledLocally, self.disabledLocally = true, false, true
	self.notifyWithLock()
	self.stateLock.Unlock()
	self.stopComponentReceiver()
	return errors.Join(self.receiverAsks.forgetGranted(), self.revokeReceiverGrants(ctx))
}

// Whether a person turned mail off on this device, whatever the network's status says.
func (self *MailClient) DisabledHere() bool {
	self.loadEnabled()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.disabledLocally
}

// Whether the network has mail, as this device last read it, though it be off here.
func (self *MailClient) networkHasMail() bool {
	self.loadEnabled()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return !self.networkOff && (self.enabledLocally || self.enabledNetwork)
}

// Gives this device's permission to receive back where a person turned mail off, tried again by each pass until the log
// took it. For the whole network, that is what a person allowed this device's receiver: a listen granted otherwise is
// not its to give.
func (self *MailClient) giveBackReceiving(ctx context.Context) error {
	if self.DisabledHere() {
		return self.revokeReceiverGrants(ctx)
	}
	if !self.readsNetworkOff() {
		return nil
	}
	if granted, err := self.receiverAsks.anyGranted(); err != nil || !granted {
		return err
	}
	if err := self.revokeReceiverGrants(ctx); err != nil {
		return err
	}
	return self.receiverAsks.forgetGranted()
}

// Gives back every grant in force that is this device's listen for mail and nothing else.
func (self *MailClient) revokeReceiverGrants(ctx context.Context) error {
	binding, _, err := self.bound()
	if errors.Is(err, ErrMailUnbound) {
		return nil
	}
	if err != nil {
		return err
	}
	grants := self.grantsOverride
	if grants == nil {
		if self.sidecar == nil {
			return nil
		}
		grants = NewAclGrantFiler(self.sidecar, binding.Engine)
	}
	var revokeErr error
	for _, grantId := range mailReceiverGrantIds(binding.Engine, self.sidecarId, self.clock.Now()) {
		if err := grants.Revoke(ctx, grantId, SidecarActConfirmed, nil); err != nil {
			revokeErr = errors.Join(revokeErr, err)
		}
	}
	return revokeErr
}

// The IDs of a sidecar's rule-made listen grants whose targets are all names of the mail receiver.
func mailReceiverGrantIds(engine *AclEngine, sidecarId Id, now time.Time) [][]byte {
	grantIds := [][]byte{}
	for _, grant := range engine.Grants(AclSidecarSubject(sidecarId), now) {
		if len(grant.SourceRuleId) == 0 || !slices.Equal(grant.Actions, []protocol.AclAction{protocol.AclAction_ACL_ACTION_LISTEN}) || len(grant.Targets) == 0 {
			continue
		}
		if !slices.ContainsFunc(grant.Targets, func(target *protocol.AclTarget) bool {
			name := target.GetPublicName()
			return name != aclMailReceiverName && !strings.HasPrefix(name, aclMailReceiverName+".")
		}) {
			grantIds = append(grantIds, grant.GrantId)
		}
	}
	return grantIds
}
