// The CLI's TLS publisher and custom-domain ordering desktop (§13.8–§13.10).
package cli

import (
	"context"
	"net"
	"path/filepath"
	"slices"
	"strconv"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/tlsacme"
)

// Starts TLS after enrollment and after this network's config follower has verified its state.
// Published listeners and the ordering desktop outlive transport reconnects and end when the Sidecar closes, or at the
// answer, nil where nothing started. They serve over follower alone: another one's are started anew (urFollowedParts).
func startUrDesktopTls(ctx context.Context, running *sidecar.Sidecar, follower *sidecar.SidecarConfigFollower, stateDirectory string, network *urDaemonNetwork, log sidecar.Logger) func() {
	ctx, cancel := context.WithCancel(ctx)
	service := &urDesktopTls{
		running: running, follower: follower, stateDirectory: stateDirectory, network: network, cancel: cancel, done: make(chan struct{}),
	}
	remove, err := running.AddComponent(service)
	if err != nil {
		cancel()
		log.Warningf("[ur]starting the desktop TLS service: %s", err)
		return nil
	}
	go service.run(ctx, log)
	return remove
}

type urDesktopTls struct {
	running        *sidecar.Sidecar
	follower       *sidecar.SidecarConfigFollower
	stateDirectory string
	network        *urDaemonNetwork
	cancel         context.CancelFunc
	done           chan struct{}
	// orders the network's own hosts, nil with no CA directory
	own *tlsacme.Own
}

func (self *urDesktopTls) Name() string { return "desktop-tls" }

func (self *urDesktopTls) Attach(env *sidecar.SidecarEnv) error { return nil }

func (self *urDesktopTls) Close() {
	self.cancel()
	<-self.done
}

func (self *urDesktopTls) run(ctx context.Context, log sidecar.Logger) {
	defer close(self.done)
	self.throughPanics(ctx, log, "TLS is", func() {
		// what this serve put up goes with it, however it ends
		serveCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		self.serve(serveCtx, log)
	})
}

// Runs serve until it returns, and again IdlePollInterval after each time it panicked, until ctx ends: it takes in what a
// certificate authority and DNS answer, and the daemon serves more than TLS. A follower is replaced once in most daemons'
// lives or never, so waiting for the next would leave this network's certificates to run out. what is what the log says is
// not served meanwhile.
func (self *urDesktopTls) throughPanics(ctx context.Context, log sidecar.Logger, what string, serve func()) {
	settings := self.network.tlsSettings
	if settings == nil {
		settings = sidecar.DefaultTlsCustomSettings()
	}
	for ctx.Err() == nil {
		panicked := false
		connect.HandleError(serve, func(err error) {
			panicked = true
			if ctx.Err() == nil {
				log.Warningf("[ur]%s not served for %s, then ur tries again: %v", what, settings.IdlePollInterval, err)
			}
		})
		if !panicked {
			return
		}
		select {
		case <-ctx.Done():
		case <-time.After(settings.IdlePollInterval):
		}
	}
}

// Publishes and orders over the follower until ctx ends, and takes down what it put up. A panic over a customer's domain
// leaves what is published standing.
func (self *urDesktopTls) serve(ctx context.Context, log sidecar.Logger) {
	if _, err := self.follower.WaitStanding(ctx); err != nil {
		return
	}
	settings := self.network.tlsSettings
	if settings == nil {
		return
	}
	if own, err := tlsacme.NewOwn(&tlsacme.OwnArgs{Running: self.running, Settings: settings, Wait: settings.IdlePollInterval,
		Evs: func() (*sidecar.EvsClient, error) { return urTlsEvsClient(self.running) }}); err == nil {
		self.own = own
		defer own.Close()
	}
	for ctx.Err() == nil {
		remove, err := self.install(ctx, log)
		if err == nil {
			defer remove()
			break
		}
		if log.V(1).Enabled() {
			log.Infof("[ur]TLS is waiting for its verified state and keys: %s", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(settings.IdlePollInterval):
		}
	}
	if self.own == nil {
		<-ctx.Done()
		return
	}
	self.throughPanics(ctx, log, "custom domains are", func() {
		self.own.Run(ctx)
	})
}

// The publisher uses the same verified names, device key, approval filer and socket path as the rest of the daemon.
func (self *urDesktopTls) install(ctx context.Context, log sidecar.Logger) (func(), error) {
	engine := self.follower.AclEngine()
	if engine == nil {
		return nil, sidecar.ErrTlsPublishUnavailable
	}
	args, err := self.running.TlsComponentArgs()
	if err != nil {
		return nil, err
	}
	grants := sidecar.NewAclGrantFiler(self.running, engine)
	args.Publish = &sidecar.TlsPublishArgs{
		Grants:      grants,
		ClientNames: func() ([]string, error) { return self.follower.ClientNames(ctx) },
		DaemonPorts: func() []int { return urTlsDaemonPorts(self.network.localListeners()) },
		RecordProbeRefusal: func(reason sidecar.TlsProbeRefusal) {
			log.Warningf("[ur]TLS publish target refused: %s", reason)
		},
	}
	if self.own != nil && self.own.ReadsRecords() {
		args.Publish.Own = self.own
	}
	if self.stateDirectory != "" {
		args.Publish.ClientCertificateDirectory = filepath.Join(self.stateDirectory, "tls", args.Manager.NetworkId.String())
	}
	component, err := sidecar.NewTlsComponent(ctx, args)
	if err != nil {
		if args.CloseCtSources != nil {
			args.CloseCtSources()
		}
		return nil, err
	}
	remove, err := self.running.AddComponent(component)
	if err != nil {
		component.Close()
		return nil, err
	}
	unregister := self.running.RegisterEffectLookup(sidecar.SidecarActionPublish, grants.Lookup)
	return func() {
		unregister()
		remove()
	}, nil
}

// A publish target cannot be any of the daemon's bound ports, including its IPv6 listeners.
func urTlsDaemonPorts(listeners []sidecar.DaemonLocalListenerStatus) []int {
	var ports []int
	for _, listener := range listeners {
		for _, address := range listener.Addresses {
			_, port, err := net.SplitHostPort(address)
			if err != nil {
				continue
			}
			value, err := strconv.Atoi(port)
			if err == nil {
				ports = append(ports, value)
			}
		}
	}
	slices.Sort(ports)
	return slices.Compact(ports)
}
