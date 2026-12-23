//go:build linux && (ur_enclave || sidecar_testhooks) && !ios_extension && !sidecar_http && !sdk_mobile_bind && !android

// Measured boot is the sole owner of the daemon's enclave profile. A test
// build has it too, so a world's room runs this harness.
package sidecar

import (
	"context"
)

// Reserve the profile before constructing the Sidecar, even before
// the daemon knows which role the verified bootstrap names. An indexer
// never activates it and no local-profile tools become accessible.
func (self *HarnessSettings) ReserveEnclaveProfile() error {
	if self == nil || self.container != nil {
		return ErrHarnessContainerUnavailable
	}
	self.container = &enclaveHarnessRole{}
	return nil
}

// Build the socket's dispatcher in process for the admitted network.
// The caller adds MCP and its hooks beside scoped git.run. The dispatcher
// is never served as a daemon and has no listener of its own.
func (self *EnclaveSshBinding) ContainerDispatcher(ctx context.Context) (*Daemon, error) {
	if self == nil || self.bridge == nil || ctx.Err() != nil {
		return nil, ErrEnclaveDaemonUnavailable
	}
	owner := self.bridge.owner
	settings := owner.settings
	if settings == nil || settings.LocalSettings == nil || settings.Harness == nil || settings.Harness.container == nil {
		return nil, ErrHarnessContainerUnavailable
	}
	daemon := newDaemonOn(ctx, &DaemonSettings{
		Local: settings.LocalSettings, Version: Version, Clock: owner.clock, Log: settings.Log,
	}, nil, nil)
	if err := daemon.AddSidecar(self.host.network, owner); err != nil {
		daemon.cancel()
		return nil, err
	}
	if err := daemon.RegisterMethod(owner.gitContainerMethod()); err != nil {
		daemon.cancel()
		return nil, err
	}
	return daemon, nil
}

// Start one agents' role, just after the socket and the container.
func (self *EnclaveSshBinding) StartHarness(ctx context.Context, container *EnclaveContainer,
	read func(context.Context) (*EnclaveDaemonSponsorSettings, error), mark func()) (*EnclaveDaemonService, error) {
	if self == nil || container == nil || read == nil || mark == nil || ctx.Err() != nil {
		return nil, ErrHarnessContainerUnavailable
	}
	self.stateLock.Lock()
	local := self.local
	self.stateLock.Unlock()
	if local == nil || !local.active() {
		return nil, ErrEnclaveDaemonUnavailable
	}
	verified := func(ctx context.Context) (*EnclaveDaemonSponsorSettings, error) {
		if !local.active() || !self.host.matchesKey(local.registry, local.device, local.signer.PublicKey()) {
			return nil, ErrSshDeviceKeyRefused
		}
		settings, err := read(ctx)
		if err != nil {
			return nil, err
		}
		if err := self.host.checkSponsorSettings(settings); err != nil {
			return nil, err
		}
		return settings, nil
	}
	observe := func(ctx context.Context) (*harnessCrossingView, error) {
		settings, err := verified(ctx)
		if err != nil {
			return nil, err
		}
		view, err := self.bridge.owner.crossingView(ctx, settings.Enclave, self.host.device)
		if err != nil {
			return nil, err
		}
		view.read = settings.enclaveRead
		return view, nil
	}
	current := func(ctx context.Context) (*MemberHarnessConfigRead, error) {
		settings, err := verified(ctx)
		if err != nil {
			return nil, err
		}
		return settings.Harness, nil
	}
	check := func(ctx context.Context) error {
		_, err := current(ctx)
		return err
	}
	if err := check(ctx); err != nil {
		return nil, err
	}
	if _, err := container.runningLeader(); err != nil {
		return nil, err
	}
	harness, err := self.bridge.owner.Harness()
	if err != nil {
		return nil, err
	}
	role, ok := harness.container.(*enclaveHarnessRole)
	if !ok || role == nil {
		return nil, ErrHarnessContainerUnavailable
	}
	serve, cancel := context.WithCancel(ctx)
	// before the role takes its first run, whose outward acts are refused where no gate stands
	removeGate, err := self.bridge.owner.installEnclaveAgentsGate(serve)
	if err != nil {
		cancel()
		return nil, err
	}
	stop, err := role.start(&enclaveHarnessService{ctx: serve, container: container, measured: true, mark: mark, check: check, read: current, observe: observe})
	if err != nil {
		cancel()
		removeGate()
		return nil, err
	}
	return &EnclaveDaemonService{
		Done: serve.Done(),
		Close: func() {
			cancel()
			stop()
			harness.Close()
			removeGate()
		},
	}, nil
}

// TakeOverImportCards is TakeOverCards for an import's enclave (§43.7): the import's agent keeps its name and its threads
// from one start to the next, which a new incarnation would else register beside its own old card. No former run of it
// opens again, since a start brings back what the person approved and no conversation.
func (self *EnclaveSshBinding) TakeOverImportCards(ctx context.Context) error {
	if self == nil || self.bridge == nil || self.bridge.owner == nil || ctx.Err() != nil {
		return ErrEnclaveDaemonUnavailable
	}
	agents, err := self.bridge.owner.AgentsClient()
	if err != nil {
		return err
	}
	_, err = agents.TakeOverEnclaveCards(ctx)
	return err
}

// Step 8 transfers cards immediately. Waiting for old lease terms must
// neither hold up readiness nor outlive this exact measured service.
// The join calls this again while a key is missing.
func (self *EnclaveSshBinding) TakeOverCards(ctx context.Context) error {
	if self == nil || self.bridge == nil || self.bridge.owner == nil || ctx.Err() != nil {
		return ErrEnclaveDaemonUnavailable
	}
	owner := self.bridge.owner
	harness, err := owner.Harness()
	if err != nil {
		return err
	}
	role, ok := harness.container.(*enclaveHarnessRole)
	if !ok || role == nil {
		return ErrHarnessContainerUnavailable
	}
	agents, err := owner.AgentsClient()
	if err != nil {
		return err
	}
	transfers, err := self.cards.take(ctx, agents)
	if err != nil {
		return err
	}
	if len(transfers) == 0 {
		return nil
	}
	role.stateLock.Lock()
	defer role.stateLock.Unlock()
	service := role.active
	if service == nil || service.ctx.Err() != nil || ctx.Err() != nil {
		return ErrHarnessContainerUnavailable
	}
	service.reopening.Add(1)
	go func() {
		defer service.reopening.Done()
		harness.reopenEnclaveRuns(service.ctx, role, agents, transfers)
	}()
	return nil
}
