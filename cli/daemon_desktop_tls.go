// The CLI's TLS publisher and custom-domain ordering desktop (§13.8–§13.10).
package main

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
)

// Starts TLS after enrollment and after this network's config follower has verified its state.
// Published listeners and the ordering desktop outlive transport reconnects and end when the Sidecar closes. The answer
// hears of each follower that replaces this one (follow), nil where none started.
func startUrDesktopTls(ctx context.Context, running *sidecar.Sidecar, follower *sidecar.SidecarConfigFollower, stateDirectory string, network *urDaemonNetwork, log sidecar.Logger) *urDesktopTls {
	ctx, cancel := context.WithCancel(ctx)
	service := &urDesktopTls{
		running: running, stateDirectory: stateDirectory, network: network, cancel: cancel, done: make(chan struct{}),
		follower: follower, replaced: make(chan struct{}),
	}
	if _, err := running.AddComponent(service); err != nil {
		cancel()
		log.Warningf("[ur]starting the desktop TLS service: %s", err)
		return nil
	}
	go service.run(ctx, log)
	return service
}

type urDesktopTls struct {
	running        *sidecar.Sidecar
	stateDirectory string
	network        *urDaemonNetwork
	cancel         context.CancelFunc
	done           chan struct{}

	stateLock sync.Mutex
	follower  *sidecar.SidecarConfigFollower
	// closed once another follower takes this one's place
	replaced chan struct{}
}

func (self *urDesktopTls) Name() string { return "desktop-tls" }

func (self *urDesktopTls) Attach(env *sidecar.SidecarEnv) error { return nil }

func (self *urDesktopTls) Close() {
	self.cancel()
	<-self.done
}

// Serves over follower from now on, as when the device joins its network's own store, which closes the follower it had
// with the state and the grants a publish was judged on. Nothing on a nil receiver.
func (self *urDesktopTls) follow(follower *sidecar.SidecarConfigFollower) {
	if self == nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.follower == follower {
		return
	}
	self.follower = follower
	close(self.replaced)
	self.replaced = make(chan struct{})
}

// The follower served over, and what closes once another takes its place.
func (self *urDesktopTls) following() (*sidecar.SidecarConfigFollower, <-chan struct{}) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.follower, self.replaced
}

func (self *urDesktopTls) run(ctx context.Context, log sidecar.Logger) {
	defer close(self.done)
	for ctx.Err() == nil {
		follower, replaced := self.following()
		serveCtx, cancel := context.WithCancel(ctx)
		served := make(chan struct{})
		go func() {
			defer close(served)
			self.throughPanics(serveCtx, log, "TLS is", func() {
				self.serve(serveCtx, follower, log)
			})
		}()
		select {
		case <-replaced:
		case <-ctx.Done():
		}
		cancel()
		<-served
	}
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

// Publishes and orders over follower until ctx ends, and takes down what it put up. A panic over a customer's domain
// leaves what is published standing.
func (self *urDesktopTls) serve(ctx context.Context, follower *sidecar.SidecarConfigFollower, log sidecar.Logger) {
	if _, err := follower.WaitStanding(ctx); err != nil {
		return
	}
	settings := self.network.tlsSettings
	if settings == nil {
		return
	}
	for ctx.Err() == nil {
		remove, err := self.install(ctx, follower, log)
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
	if settings.DirectoryUrl == "" {
		<-ctx.Done()
		return
	}
	for ctx.Err() == nil {
		host, err := newUrTlsCustomHost(ctx, self.running, settings)
		if err == nil {
			self.throughPanics(ctx, log, "custom domains are", func() {
				host.orderer.Run(ctx, nil)
			})
			return
		}
		// DNS and the secret repo may become available after publication starts.
		select {
		case <-ctx.Done():
			return
		case <-time.After(settings.IdlePollInterval):
		}
	}
}

// The publisher uses the same verified names, device key, approval filer and socket path as the rest of the daemon.
func (self *urDesktopTls) install(ctx context.Context, follower *sidecar.SidecarConfigFollower, log sidecar.Logger) (func(), error) {
	engine := follower.AclEngine()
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
		ClientNames: func() ([]string, error) { return urTlsClientNames(ctx, follower) },
		DaemonPorts: func() []int { return urTlsDaemonPorts(self.network.localListeners()) },
		RecordProbeRefusal: func(reason sidecar.TlsProbeRefusal) {
			log.Warningf("[ur]TLS publish target refused: %s", reason)
		},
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

// Names reserved by §7.7 at the exact config head this follower verified.
func urTlsClientNames(ctx context.Context, follower *sidecar.SidecarConfigFollower) ([]string, error) {
	state := follower.VerifiedState()
	heads := follower.Heads()
	if state == nil || follower.AclEngine() == nil || heads == nil || state.Base() == nil {
		return nil, errors.New("the verified client names are unavailable")
	}
	base := state.Base()
	head, err := heads.ReadConfigHead(ctx, base.GetConfigVersion(), base.GetConfigHeadSha256())
	if err != nil {
		return nil, err
	}
	if head == nil {
		return nil, errors.New("the verified config head is unavailable")
	}
	table, err := head.Names()
	if err != nil {
		return nil, err
	}
	scopes := state.TeamScopeLabels()
	names, err := sidecar.ConfigNames(table, state.Rows().GetSidecars(), scopes)
	if err != nil {
		return nil, err
	}
	reserved := slices.Clone(scopes)
	for _, name := range names {
		reserved = append(reserved, name)
	}
	slices.Sort(reserved)
	return slices.Compact(reserved), nil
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
