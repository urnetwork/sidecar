//go:build !sidecar_http && !ios_extension

// A page's receiver gives way (owner decision 1440). A browser receives its network's mail while its page is open, and a
// device that stays on receives it better. So on a hosted network, whose receivers otherwise share the name, a receiver
// made with MailReceiverArgs.YieldsToReceivers, as a page's is, holds itself to the listeners list of its name, before
// each listen, each SettleInterval while it listens, and once more right before it first serves:
//
//	others     a device that is no browser goes first as soon as it serves. One that is listed and has no live key yet
//	           takes no mail, so the page receives until it does. A listener that drains takes none either
//	pages      of two, the one that serves goes on; of two that both do, or neither, the one with the lower sidecar_id
//	           bytewise, which each reads alike from the list
//	ask        a page that a person has not let receive yet asks them at once, whoever receives: they are looking at it
//	give way   the registration takes no more streams, those it has end first (SocketListener.Drain), and the listener
//	           closes. A stream is one listener's alone, so no message is answered by both
//	again      nothing is written down: the page looks at the list each SettleInterval, and listens again once nobody on
//	           it goes first. A device whose program was killed leaves the list with its lease, 45 s after its last
//	           heartbeat
//
// A list that did not read whole lets no listen begin and no key serve, and ends nothing that serves. A Community
// network's receiver is its store's holder and no other device (mail_receiver_community.go): there this rule adds
// nothing.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
)

// Another device of the network goes first, so the page's receiver asks no listen: the receiver's Problem says so.
var ErrMailReceiverGivesWay = errors.New("mail receiver: another device of the network receives")

// Whether the receiver gives way to a device on the list of its name.
func (self *MailReceiver) yields(ctx context.Context, serving bool) (bool, error) {
	others, err := self.communityListed(ctx)
	if err != nil {
		return false, err
	}
	community := self.args.Community
	return slices.ContainsFunc(others, func(other *SocketListenerInfo) bool {
		switch {
		case other.Draining:
			return false
		case community.InBrowser == nil || !community.InBrowser(other.SidecarId):
			return other.Serving
		case other.Serving != serving:
			return other.Serving
		}
		return bytes.Compare(other.SidecarId[:], community.SidecarId[:]) < 0
	}), nil
}

// The rule's admission of a listen.
func (self *MailReceiver) yieldAdmit(ctx context.Context) error {
	yields, err := self.yields(ctx, false)
	switch {
	case err != nil:
		return fmt.Errorf("the network's receivers could not be read: %w", err)
	case yields:
		return ErrMailReceiverGivesWay
	}
	return nil
}

// The last look right before the held listen first serves (keyPass): false where it gave way, or the list did not read.
func (self *MailReceiver) yieldMayServe(ctx context.Context, listener MailReceiverListener) bool {
	yields, err := self.yields(ctx, false)
	if yields {
		self.giveWay(ctx, listener)
	}
	return err == nil && !yields
}

// The held listen's look at the list, until ctx ends or it gives way.
func (self *MailReceiver) runYield(ctx context.Context, listener MailReceiverListener) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-self.clock.After(self.communitySettings().SettleInterval):
		}
		serving, ended := func() (bool, bool) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return self.served != nil, self.communityEnded
		}()
		if ended {
			return
		}
		if yields, err := self.yields(ctx, serving); err == nil && yields {
			self.giveWay(ctx, listener)
			return
		}
	}
}

// Ends the held listen for another device: it takes no more streams, and closes once those it has have ended.
func (self *MailReceiver) giveWay(ctx context.Context, listener MailReceiverListener) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.communityEnded = true
		self.served = nil
		self.problem = ErrMailReceiverGivesWay.Error()
	}()
	listener.SetServing(false)
	self.tellChanged()
	self.log.Infof("[mail]the receiver gives way to another device of the network")
	if drainer, ok := listener.(interface {
		Drain(ctx context.Context) error
	}); ok {
		drainer.Drain(ctx)
		return
	}
	listener.Close()
}
