//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// The daemon owns the Harness in the guest's root namespace. It starts
// the agents' processes only through the verified container and retains
// the run's taint and credential custody outside the container.
package sidecar

import (
	"bytes"
	"context"
	"fmt"
	"sync"
)

// The profile is fixed when the in-memory Sidecar is created. Only
// the agents' daemon supplies a live container after joining.
type enclaveHarnessRole struct {
	stateLock sync.Mutex
	active    *enclaveHarnessService
}

// A single lifetime under the measured daemon. No control socket, TCP
// listener or instance lock is opened for the container dispatcher.
type enclaveHarnessService struct {
	// Added under the role lock, joined after the role is detached.
	reopening sync.WaitGroup
	ctx       context.Context
	container HarnessContainer
	// The container runs the measured image, whose read-only ur holds the thread scan's worker.
	measured bool
	check    func(context.Context) error
	read     func(context.Context) (*MemberHarnessConfigRead, error)
	mark     func()
	observe  func(context.Context) (*harnessCrossingView, error)
}

// Refuse before startup, on shutdown, or when the sponsor's settings
// or admission no longer identify this running incarnation.
func (self *enclaveHarnessRole) Exec(ctx context.Context, spec *EnclaveContainerExec) (EnclaveContainerProcess, error) {
	self.stateLock.Lock()
	service := self.active
	self.stateLock.Unlock()
	if service == nil || service.ctx.Err() != nil || ctx.Err() != nil {
		return nil, ErrHarnessContainerUnavailable
	}
	if err := service.check(ctx); err != nil {
		return nil, err
	}
	// The calling tool has already persisted the run's taint.
	service.mark()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.active != service || service.ctx.Err() != nil || ctx.Err() != nil {
		return nil, ErrHarnessContainerUnavailable
	}
	return service.container.Exec(ctx, spec)
}

// Counts a run's taint as input of the enclave's own (§7.10): a tainted prompt it took, or a read's answer.
func (self *enclaveHarnessRole) noteTaint() {
	self.stateLock.Lock()
	service := self.active
	self.stateLock.Unlock()
	if service != nil {
		service.mark()
	}
}

// The container of the running incarnation, nil while none serves.
func (self *enclaveHarnessRole) served() HarnessContainer {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.active == nil {
		return nil
	}
	return self.active.container
}

// Activate only on an otherwise unused profile. Closing an older role
// cannot detach a different owner.
func (self *enclaveHarnessRole) start(service *enclaveHarnessService) (func(), error) {
	if service == nil || service.ctx == nil || service.ctx.Err() != nil || service.container == nil ||
		service.mark == nil || service.check == nil {
		return nil, ErrHarnessContainerUnavailable
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.active != nil {
		return nil, ErrHarnessContainerUnavailable
	}
	self.active = service
	return func() {
		self.stateLock.Lock()
		if self.active == service {
			self.active = nil
		}
		self.stateLock.Unlock()
		service.reopening.Wait()
	}, nil
}

// Both sources are trusted readings of the sponsor's own vault.
// The named role, latest incarnation and admitted writer must still agree.
func (self *sshEnclaveInstance) checkSponsorSettings(settings *EnclaveDaemonSponsorSettings) error {
	if self == nil || settings == nil || settings.Enclave == nil || settings.Harness == nil ||
		settings.Enclave.Role != "agents" || settings.Enclave.EnclaveId != self.id || len(settings.Enclave.Incarnations) == 0 {
		return ErrEnclaveSettingsUnavailable
	}
	switch settings.Harness.Source {
	case MemberHarnessConfigSourceFile, MemberHarnessConfigSourceMissing:
	default:
		return ErrHarnessConfigUnavailable
	}
	last := settings.Enclave.Incarnations[len(settings.Enclave.Incarnations)-1]
	if last == nil || last.Incarnation != self.incarnation || last.SidecarId == nil || *last.SidecarId != self.device ||
		len(self.bootstrap) == 0 || !bytes.Equal(last.Bootstrap, self.bootstrap) {
		return ErrEnclaveSettingsUnavailable
	}
	return nil
}

// The sponsor's settings as read gives them now, to the enclave local runs in
// alone, whose own key must stand first. Every run's model call, command and
// file change reads them, so one that comes as another device changes the
// network waits for that change and is not refused (verifyOwnKey).
func (self *sshEnclaveInstance) sponsorSettings(ctx context.Context, local *sshDeviceIdentity,
	read func(context.Context) (*EnclaveDaemonSponsorSettings, error)) (*EnclaveDaemonSponsorSettings, error) {
	if err := self.verifyOwnKey(ctx, local); err != nil {
		return nil, err
	}
	settings, err := read(ctx)
	if err != nil {
		return nil, err
	}
	if err := self.checkSponsorSettings(settings); err != nil {
		return nil, err
	}
	return settings, nil
}

// Inference can read the two settings covered by the current sponsor.
// The role supplies no member store and exposes no write operation.
// The steps of one check share its read (withModelEnclaveConfigCheck), and
// each of them asks anew whether the service that read it still serves.
func (self *enclaveHarnessRole) sponsorConfig(ctx context.Context) (*MemberHarnessConfigRead, error) {
	var readSettings func(context.Context) (*MemberHarnessConfigRead, error)
	self.stateLock.Lock()
	service := self.active
	if service != nil {
		readSettings = service.read
	}
	self.stateLock.Unlock()
	if readSettings == nil || service.ctx.Err() != nil || ctx.Err() != nil {
		return nil, ErrHarnessConfigUnavailable
	}
	read, err := modelEnclaveConfigServed(ctx, service, readSettings)
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.active != service || service.ctx.Err() != nil || ctx.Err() != nil || read == nil ||
		(read.Source != MemberHarnessConfigSourceFile && read.Source != MemberHarnessConfigSourceMissing) {
		return nil, ErrHarnessConfigUnavailable
	}
	return read, nil
}

// Re-read the active incarnation after the observation, so that a stop
// or a new daemon cannot stand in for a pending crossing.
func (self *enclaveHarnessRole) crossingView(ctx context.Context) (*harnessCrossingView, error) {
	self.stateLock.Lock()
	service := self.active
	self.stateLock.Unlock()
	if service == nil || service.ctx.Err() != nil || service.observe == nil {
		return nil, ErrConnectionPrivateContainer
	}
	view, err := service.observe(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrConnectionPrivateContainer, err)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.active != service || service.ctx.Err() != nil || ctx.Err() != nil {
		return nil, ErrConnectionPrivateContainer
	}
	return view, nil
}
