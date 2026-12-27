//go:build !sidecar_http && !js && !ios_extension

// The parts of a receiver that a page has none of (mail_component_receive_js.go): connect's DohCache as its resolver,
// the records' lookups, and the public TCP 25 of a Team's direct MX.

package sidecar

import (
	"context"
	"net"
	"net/netip"

	"github.com/urnetwork/connect"
)

// connect's own cache is what a receiver asks by default.
var _ MailReceiverDoh = (*connect.DohCache)(nil)

// A resolver of one receiver's own over connect's default resolvers.
func newMailReceiverDoh() *MailReceiverResolver {
	cache := connect.NewDohCache(connect.DefaultDohSettings())
	return &MailReceiverResolver{Doh: cache, Close: cache.Close}
}

// The lookups of the network's own mail records that this receiver checks its keys by.
func mailReceiverRecordLookup(root string, lookups *mailReceiverLookups, clock Clock) mailKeyLookup {
	return lookups.authority(root).lookup
}

// The receiver's own record as the root's name servers serve it, never as a public resolver holds it.
func (self *mailReceiverLookups) authority(root string) *mailAuthority {
	authority := newMailAuthority(root, self.doh, self.clock, DefaultDnsWatchStrictSettings().LookupTimeout)
	if self.dialAuthority != nil {
		authority.exchange = mailAuthorityExchange(self.dialAuthority)
	}
	return authority
}

// Answers the addresses the server assigns this receiver as the network's direct MX, while it may be one.
func serveMailReceiverDirect(receiver *MailReceiver, sessions *MailSessionServer, config *MailConfig, args *mailReceiverFactoryArgs) {
	if args.DirectMxEligible == nil {
		return
	}
	receiver.runDirect = func(ctx context.Context) {
		// A receiver can start before its zone arrives. Its public greeting uses the assigned MX name.
		var zone MailZone
		var err error
		for {
			zone, _, err = config.zone()
			if err == nil {
				break
			}
			select {
			case <-ctx.Done():
				return
			case <-sessions.clock.After(sessions.settings.StatusInterval):
			}
		}
		direct, err := NewMailDirectListener(&MailDirectListenerArgs{
			Receiver: receiver, Sessions: sessions, HostName: "mx." + zone.Domain(),
			Clock: args.Clock, Log: args.Log, Settings: args.Settings.Direct,
		})
		if err != nil {
			sessions.log.Warningf("[mail]direct MX listener settings: %v", err)
			return
		}
		listen := (&net.ListenConfig{}).Listen
		if args.Settings.Direct != nil && args.Settings.Direct.Listen != nil {
			listen = args.Settings.Direct.Listen
		}
		direct.runAssigned(ctx, sessions.settings.StatusInterval, func(ctx context.Context) []netip.Addr {
			if !args.DirectMxEligible() {
				return nil
			}
			status, err := sessions.networkStatus(ctx)
			if err != nil || !status.Enabled {
				return nil
			}
			return status.DirectMxAddresses
		}, listen)
	}
}
