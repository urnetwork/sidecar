//go:build !sidecar_http && !js && !ios_extension

// The receiver the mail component starts over a Sidecar (MAIL-M7-17; §15.5): MailReceiver on Sidecar.Listen, the
// device's TLS key and POST /dns/key-record through the network's DnsClient, its sessions on mailcfg's Resolve and the
// mail routes, its reception-time checks and mail.strict's chain over a resolver of its own (mail_receiver_resolver.go;
// CODESTYLE's DoH rule: one owner, one cache), and its deposits through the network's EvsClient. Off the js leg, where
// mox's resolver does not build, so a js host runs no receiver; the component there reads mail and ingests it as any
// device does.
//
// On Community the receiver holds itself to §15.4's one receiver (mail_receiver_community.go) over the Sidecar's
// listeners list, storage status and mail repos, its sessions' full check reads the holder's cap, its deposits tell it
// of its mail repos' move, and it registers its hook with the Sidecar's migration engine (mail_receiver_move.go).
//
// The resolver is what MailReceiveSettings.ResolverFactory builds, else a DohCache over connect's default resolvers,
// public ones (§2.8 ext-3). In a test binary that default is refused before any part is built
// (ErrMailReceiverPublicResolver): testing.Testing reads true only in a binary go test linked, so production's
// receivers ask what they always have, while a test that would query public resolvers from the test host gets no
// receiver and fails, the e2e world's included, until it names its own DNS.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/urnetwork/connect"
)

// connect's own cache is what a receiver asks by default.
var _ MailReceiverDoh = (*connect.DohCache)(nil)

// The component builds its receivers here on the legs whose sessions build.
func init() {
	mailSidecarReceiverFactory = newMailSidecarReceiverFactory
}

// A receiver's lookups as its composition builds them, every one over the receiver's one resolver: the reception-time
// checks through their stub, mail.strict's chain where no zone watch holds it, and what releases the resolver once the
// receiver has ended. Safe for concurrent use.
type mailReceiverLookups struct {
	doh       MailReceiverDoh
	checker   *MailAuthChecker
	validator DnsWatchStrictValidator
	// URnetwork's own zones, beside the zone's root, which hold no customer-signed chain
	platformZones []string
	// how the operator's name servers are reached, nil for the device's own dialer
	dialAuthority MailAuthorityDial
	clock         Clock
	close         func()
}

// The resolver a receiver on settings asks: settings' ResolverFactory's, else a DohCache of the receiver's own over
// connect's default resolvers. inTest, a test binary's, refuses that default with ErrMailReceiverPublicResolver before
// anything is built. A factory's error comes back as it was given, and a resolver without its Doh is refused, released
// first.
func newMailReceiverResolver(settings *MailReceiveSettings, inTest bool) (*MailReceiverResolver, error) {
	if settings.ResolverFactory != nil {
		resolver, err := settings.ResolverFactory()
		if err != nil {
			return nil, err
		}
		if resolver == nil || resolver.Doh == nil {
			if resolver != nil && resolver.Close != nil {
				resolver.Close()
			}
			return nil, fmt.Errorf("%w: a resolver with no Doh", ErrMailReceiverInvalid)
		}
		return resolver, nil
	}
	if inTest {
		return nil, ErrMailReceiverPublicResolver
	}
	cache := connect.NewDohCache(connect.DefaultDohSettings())
	return &MailReceiverResolver{Doh: cache, Close: cache.Close}, nil
}

// A receiver's lookups on settings over newMailReceiverResolver's resolver, their time on clock, real time when nil.
func newMailReceiverLookups(settings *MailReceiveSettings, clock Clock, inTest bool) (*mailReceiverLookups, error) {
	resolver, err := newMailReceiverResolver(settings, inTest)
	if err != nil {
		return nil, err
	}
	clock = clockOrReal(clock)
	stub := NewMailDnsStub(resolver.Doh, clock, settings.Auth)
	return &mailReceiverLookups{doh: resolver.Doh,
		checker:       NewMailAuthChecker(stub, clock, settings.Auth),
		validator:     NewDnsWatchStrictValidator(resolver.Doh, resolver.Anchors, nil),
		platformZones: DefaultDnsWatchSettings().UrnetworkZones,
		dialAuthority: resolver.DialAuthority,
		clock:         clock,
		close: func() {
			if resolver.Close != nil {
				resolver.Close()
			}
		},
	}, nil
}

// mail.strict's chain where no zone watch holds it, for the zone's root as it stands now: true only when the
// resolver's DNSSEC-OK answers validate to its anchors for every MX host of every recipient domain and for the SNI
// host's TLSA with this key, in zones outside URnetwork's (dnsWatchStrictChain).
func (self *mailReceiverLookups) strictChain(ctx context.Context, root string, sniHost string, recipientDomains []string, spkiSha256 []byte) bool {
	return dnsWatchStrictChain(ctx, self.validator, self.platformZones, root, self.clock, sniHost, recipientDomains, spkiSha256)
}

// The receiver's own record as the root's name servers serve it, never as a public resolver holds it.
func (self *mailReceiverLookups) authority(root string) *mailAuthority {
	authority := newMailAuthority(root, self.doh, self.clock, DefaultDnsWatchStrictSettings().LookupTimeout)
	if self.dialAuthority != nil {
		authority.exchange = mailAuthorityExchange(self.dialAuthority)
	}
	return authority
}

// A receiver factory over sidecar.
func newMailSidecarReceiverFactory(sidecar *Sidecar) mailReceiverFactory {
	return func(args *mailReceiverFactoryArgs) (*MailReceiver, func(), error) {
		receive := args.Settings
		if args.Evs == nil || args.Config == nil || args.Api == nil || receive == nil {
			return nil, nil, errors.New("a receiver needs the network's evs, mailcfg and api")
		}
		identity := sidecar.Identity()
		if identity == nil {
			return nil, nil, ErrSidecarNoIdentity
		}
		dns, err := sidecar.Dns()
		if err != nil {
			return nil, nil, err
		}
		// the one guarded resolver every lookup of this receiver asks, which a test binary must name
		lookups, err := newMailReceiverLookups(receive, args.Clock, testing.Testing())
		if err != nil {
			return nil, nil, err
		}
		closeParts := lookups.close
		// the receiver, once made, which a deposit refused for its repo's move tells (mail_receiver_move.go)
		var made atomic.Pointer[MailReceiver]
		depositor, err := NewMailDepositor(&MailDepositorArgs{
			Repo:              args.Evs.Repo,
			ReceiverSidecarId: identity.SidecarId,
			Moved: func(repoId Id, err error) {
				if receiver := made.Load(); receiver != nil {
					receiver.depositMoved(repoId, err)
				}
			},
			Log:      args.Log,
			Settings: receive.Session,
		})
		if err != nil {
			closeParts()
			return nil, nil, err
		}
		config := args.Config
		root := func() string {
			zone, _, _ := config.zone()
			return zone.Root
		}
		strict := NewMailStrictPolicy(&MailStrictPolicyArgs{
			Strict: func() bool {
				state, err := sidecar.configState()
				if err != nil {
					return false
				}
				settings, known := state.HeadSettings()
				return known && MailStrictSetting(settings)
			},
			Root: root,
			Chain: func(ctx context.Context, sniHost string, recipientDomains []string, spkiSha256 []byte) bool {
				if watch := sidecar.mailDnsWatch(); watch != nil && watch.strict != nil {
					return watch.StrictChain(ctx, sniHost, recipientDomains, spkiSha256)
				}
				return lookups.strictChain(ctx, root(), sniHost, recipientDomains, spkiSha256)
			},
		})
		sessions, err := NewMailSessionServer(&MailSessionArgs{
			blocks: func(mailbox Id) *mailBlockSet {
				if client, ok := sidecar.mail.Load().(*MailClient); ok {
					return client.blocks.active(mailbox)
				}
				return nil
			},
			ReceiverSidecarId: identity.SidecarId,
			mailConfig:        config,
			// a bare RCPT TO:<Postmaster> with no SNI: this network receiver's own zone, <label>.<root>, under the root
			// Resolve parses with, from GET /dns/zone as the certificate's names are (owner decision 446)
			PostmasterDomain: func(ctx context.Context) (string, error) {
				zone, err := dns.Zone(ctx)
				if err != nil {
					return "", err
				}
				if zone.Label == "" {
					return "", nil
				}
				return MailZone{Root: canonicalNetworkLabelRoot(zone.Root), Net: zone.Label}.Domain(), nil
			},
			Status: args.Api.MailStatus,
			// on Community the store's bytes are its holder's: its cap answers full (D-MAIL-18)
			StoreFull: func() bool {
				state := sidecar.StorageStatus()
				return mailCommunityStorage(state) && state.Full
			},
			// the holder's cap alone once the mail repos are its store's: api's storage_full is the hosted store's,
			// true in a chosen downgrade's grace for the repos it holds read-only (mail_grace.go)
			StoreOwnsFull: func() bool {
				evs := sidecar.EvsClient()
				return mailCommunityStorage(sidecar.StorageStatus()) && evs != nil && !evs.ReachesHostedStore()
			},
			Limits:      args.Api.Limits,
			Checker:     lookups.checker,
			Slots:       NewMailAuthSlots(receive.Auth),
			Depositor:   depositor,
			SpoolStore:  args.Store,
			StrictChain: strict.StrictChain,
			Clock:       args.Clock,
			Log:         args.Log,
			Settings:    receive.Session,
		})
		if err != nil {
			closeParts()
			return nil, nil, err
		}
		networkId := identity.NetworkId
		receiver, err := NewMailReceiver(&MailReceiverArgs{
			Host: "mx", Indexer: args.Indexer,
			Listen: func(ctx context.Context, address string, settings *SocketListenSettings) (MailReceiverListener, error) {
				listener, err := sidecar.Listen(ctx, address, settings)
				if err != nil {
					return nil, err
				}
				return listener, nil
			},
			Keys:      sidecar.MailReceiverKeys(),
			Publisher: newMailReceiverDnsPublisher(dns, sidecar.Sign, networkId, identity.SidecarId, args.Clock),
			Names: func(ctx context.Context) ([]string, error) {
				return mailReceiverZoneNames(ctx, dns)
			},
			Store: args.Store,
			Watch: func(host string, spkiSha256 []byte) {
				select {
				case args.recordsWake <- struct{}{}:
				default:
				}
				if watch := sidecar.mailDnsWatch(); watch != nil {
					if err := watch.WatchMailHost(host, spkiSha256); err != nil {
						args.Log.Warningf("[mail]the zone watch did not take the mail host: %v", err)
					}
				}
			},
			Serve: sessions.Serve,
			Admit: func(ctx context.Context, metadata []byte, spkiSha256 []byte) bool {
				return strict.AdmitMetadata(ctx, metadata, receive.Session.IngressMaxByteCount, spkiSha256)
			},
			Community:   newMailSidecarReceiverCommunity(sidecar, identity.SidecarId),
			TlsSettings: sidecar.settings.Tls,
			Clock:       args.Clock,
			Log:         args.Log,
			Settings:    receive.Receiver,
		})
		if err != nil {
			closeParts()
			return nil, nil, err
		}
		receiver.recordLookup = lookups.authority(root()).lookup
		made.Store(receiver)
		if engine := sidecar.StorageMigrations(); engine != nil {
			removeHook := engine.RegisterStorageMigrationHook("mail-receiver", receiver.migrationHook(identity.SidecarId))
			closeLookups := closeParts
			closeParts = func() {
				removeHook()
				closeLookups()
			}
		}
		if args.DirectMxEligible != nil {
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
					Clock: args.Clock, Log: args.Log, Settings: receive.Direct,
				})
				if err != nil {
					sessions.log.Warningf("[mail]direct MX listener settings: %v", err)
					return
				}
				listen := (&net.ListenConfig{}).Listen
				if receive.Direct != nil && receive.Direct.Listen != nil {
					listen = receive.Direct.Listen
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
		return receiver, closeParts, nil
	}
}

// §15.4's one receiver over sidecar (mail_receiver_community.go): its listeners list, its storage status, and whether
// its current store holds the mail repos, which reads the network's mailcfg in the verified state and the migration
// engine's records of a cut-over out of that store (mailMovedOutOf).
func newMailSidecarReceiverCommunity(sidecar *Sidecar, sidecarId Id) *MailReceiverCommunity {
	var settings *MailCommunitySettings
	if client, ok := sidecar.mail.Load().(*MailClient); ok {
		settings = client.settings.Community
	}
	return &MailReceiverCommunity{
		SidecarId: sidecarId,
		ListListeners: func(ctx context.Context, address string) (*SocketListeners, error) {
			return sidecar.ListSocketListeners(ctx, &SocketAddress{Name: address})
		},
		Holder: sidecar.StorageStatus,
		Store: func(ctx context.Context) (*MailCommunityStore, error) {
			current, _ := sidecar.StorageStoreRefs()
			key := mailCommunityStoreKey(current)
			if key == "" {
				return nil, errors.New("the current store is not known yet")
			}
			client, ok := sidecar.mail.Load().(*MailClient)
			if !ok {
				return nil, ErrMailUnbound
			}
			repos, _, err := client.mailRepos()
			if err != nil {
				return nil, err
			}
			_, holds := repos.MailConfigRepo()
			if holds {
				if engine := sidecar.StorageMigrations(); engine != nil {
					migrations, err := engine.List()
					if err != nil {
						return nil, err
					}
					holds = !mailMovedOutOf(migrations, current)
				}
			}
			return &MailCommunityStore{HoldsMail: holds, Key: key}, nil
		},
		Alarm: func(reason SidecarMailReceiverAlarm, sidecarId Id) {
			sidecar.emitEvent(SidecarEvent{Kind: SidecarEventMailReceiverAlarm, SidecarId: &sidecarId, MailReceiverAlarm: reason})
		},
		Settings: settings,
	}
}
