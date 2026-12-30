//go:build !ios_extension && !sidecar_http

// The enclave daemon continues measured boot with the enrolled Sidecar (DESIGN-COMPUTE §11.4, §11.6, §11.10, §11.11).
package sidecar

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// ErrEnclaveDaemonUnavailable means a required part of this incarnation's daemon could not start.
var ErrEnclaveDaemonUnavailable = errors.New("enclave daemon is unavailable")

// The daemon's bounds for joining, observing a stop and serving its SSH key.
type EnclaveDaemonSettings struct {
	JoiningTimeout          time.Duration
	ReadinessPollInterval   time.Duration
	LivenessInterval        time.Duration
	LivenessTimeout         time.Duration
	StopTimeout             time.Duration
	StopRetryInterval       time.Duration
	HostKeySocketTimeout    time.Duration
	HostKeySignMaxByteCount int
}

// The defaults: the enclave's joining bound and the broker's minute liveness interval.
func DefaultEnclaveDaemonSettings() *EnclaveDaemonSettings {
	enclave := DefaultEnclaveSettings()
	return &EnclaveDaemonSettings{
		JoiningTimeout: enclave.JoiningTimeout, ReadinessPollInterval: enclave.ReadinessPollInterval,
		LivenessInterval: time.Minute, LivenessTimeout: 30 * time.Second,
		StopTimeout: 30 * time.Second, StopRetryInterval: time.Second,
		HostKeySocketTimeout: 5 * time.Second, HostKeySignMaxByteCount: 1024,
	}
}

// Holds the incarnation's SSH host key inside the daemon.
type EnclaveHostKeySigner struct {
	lock   sync.Mutex
	key    ed25519.PrivateKey
	public ed25519.PublicKey
}

// Consumes the guest's SSH key and keeps its own memory until Close.
func NewEnclaveHostKeySigner(key ed25519.PrivateKey) (*EnclaveHostKeySigner, error) {
	defer clear(key)
	if len(key) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: no SSH host key", ErrEnclaveDaemonUnavailable)
	}
	copyKey := ed25519.NewKeyFromSeed(key[:ed25519.SeedSize])
	if !bytes.Equal(key, copyKey) {
		clear(copyKey)
		return nil, fmt.Errorf("%w: inconsistent SSH host key", ErrEnclaveDaemonUnavailable)
	}
	testHookSecret("enclave.daemon.ssh_host", copyKey)
	return &EnclaveHostKeySigner{key: copyKey, public: copyKey.Public().(ed25519.PublicKey)}, nil
}

// A copy of the public key used in EVIDENCE and KeyRegister.
func (self *EnclaveHostKeySigner) PublicKey() ed25519.PublicKey {
	return bytes.Clone(self.public)
}

// What the daemon's isolated signing channel signs with.
func (self *EnclaveHostKeySigner) sign(transcript []byte) ([]byte, error) {
	self.lock.Lock()
	defer self.lock.Unlock()
	if self.key == nil {
		return nil, ErrEnclaveDaemonUnavailable
	}
	return ed25519.Sign(self.key, transcript), nil
}

// Wipes the key and ends future signing.
func (self *EnclaveHostKeySigner) Close() {
	self.lock.Lock()
	defer self.lock.Unlock()
	clear(self.key)
	self.key = nil
}

// A role service that became ready before its start returned. Done closes when it
// stops serving, and Close cancels and joins it. Close must be safe after the service stopped on its own.
type EnclaveDaemonService struct {
	Done  <-chan struct{}
	Close func()
	// Dependencies are the underlying processes or transports whose exit withdraws readiness immediately.
	Dependencies []<-chan struct{}
}

// The two read-only vault results the agents' role consumes.
type EnclaveDaemonSponsorSettings struct {
	enclaveRead *EnclaveSettingsRead
	Enclave     *EnclaveSettingsFile
	Harness     *MemberHarnessConfigRead
}

// The agents' service dependencies. The settings callback remains the
// Harness's source after startup, so each read can check the newest allowed vault versions.
type EnclaveDaemonAgents struct {
	ReadSettings    func(context.Context) (*EnclaveDaemonSponsorSettings, error)
	RegisterHostKey func(context.Context, ed25519.PublicKey) error
	StartSSH        func(context.Context, netip.Addr, *EnclaveHostKeySigner) (*EnclaveDaemonService, error)
	StartHarness    func(context.Context, netip.Addr, func(context.Context) (*EnclaveDaemonSponsorSettings, error)) (*EnclaveDaemonService, error)
	TakeOverCards   func(context.Context) error
	// The daemon's own data-class listener, never installed for an indexer.
	StartModelRelay func(context.Context, Id) error
}

// The indexer's service and its own mail and search health sources.
type EnclaveDaemonIndexer struct {
	Service *EnclaveDaemonService
	// The indexer's own fields alone; what else it says is left out.
	Health func() EnclaveReadiness
}

// What wires one enrolled guest to its network and role.
type EnclaveDaemonArgs struct {
	Joined   *EnclaveGuestJoined
	Formats  *EnclaveFormatSettings
	Settings *EnclaveDaemonSettings
	Clock    Clock
	Support  SupportLogWriter
	// JoinNetwork verifies the running incarnation's admission, claims its address and starts the tun.
	JoinNetwork       func(context.Context) (netip.Addr, error)
	AttachEvidence    func(*EnclaveEvidenceServer) (remove func(), err error)
	Quote             func(context.Context, []byte) (*protocol.EnclaveEvidenceAnswer, error)
	AuthorizeEvidence func(Id) bool
	Logout            func(context.Context) error
	// ReleaseAuthority ends the retained enrollment after the last lifecycle read or stop revocation.
	ReleaseAuthority func()
	// OwnerOperated is set only by the owner's authenticated cloud launch path, which has no broker.
	OwnerOperated bool
	// Reads only this incarnation's authenticated managed state and returns when its context ends: its own row, read
	// with its admitted identity (Sidecar.EnclaveIncarnationLifecycle; QD-1808). Stopping or deleting is its stop; a
	// failed read is none.
	Lifecycle    func(context.Context) (protocol.EnclaveState, error)
	Agents       *EnclaveDaemonAgents
	StartIndexer func(context.Context, netip.Addr) (*EnclaveDaemonIndexer, error)
	// The agents' role's watch of its offline input, nil for the indexer's.
	Input *EnclaveInputWatch
	// What this incarnation says of its egress now (EnclaveEgressFollower.Report), nil before it follows one.
	Egress func() *EnclaveEgressReport
	// Whether a peer is a device of this enclave's sponsor's (Sidecar.EnclaveSponsorPeer), the one that a report on its
	// offline input or its egress answers. Nil answers none.
	SponsorPeer func(Id) bool
}

// Runs one incarnation. Its readiness may be read by the running RPC component.
type EnclaveDaemon struct {
	args      EnclaveDaemonArgs
	bootstrap *protocol.EnclaveBootstrap
	settings  EnclaveDaemonSettings
	clock     Clock
	support   SupportLogWriter
	started   atomic.Bool
	stopping  atomic.Bool
	lock      sync.Mutex
	ssh       *EnclaveDaemonService
	harness   *EnclaveDaemonService
	cards     bool
	indexer   *EnclaveDaemonIndexer
}

// Binds the daemon to the guest's measured bootstrap and role.
func NewEnclaveDaemon(args *EnclaveDaemonArgs) (*EnclaveDaemon, error) {
	if args == nil || args.Joined == nil || args.Joined.SidecarId == (Id{}) ||
		args.JoinNetwork == nil || args.AttachEvidence == nil || args.Quote == nil ||
		args.AuthorizeEvidence == nil || args.Logout == nil {
		return nil, ErrEnclaveDaemonUnavailable
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultEnclaveDaemonSettings()
	}
	if args.OwnerOperated == (args.Lifecycle != nil) {
		return nil, fmt.Errorf("%w: the launch needs an owner-operated or managed lifecycle", ErrEnclaveDaemonUnavailable)
	}
	if settings.JoiningTimeout <= 0 || settings.ReadinessPollInterval <= 0 || settings.LivenessInterval <= 0 || settings.LivenessTimeout <= 0 ||
		settings.StopTimeout <= 0 || settings.StopRetryInterval <= 0 || settings.HostKeySocketTimeout <= 0 ||
		settings.HostKeySignMaxByteCount <= 0 {
		return nil, fmt.Errorf("%w: invalid daemon settings", ErrEnclaveDaemonUnavailable)
	}
	formats := args.Formats
	if formats == nil {
		formats = DefaultEnclaveFormatSettings()
	}
	bootstrap, err := ParseEnclaveBootstrap(args.Joined.BootstrapBytes, formats)
	if err != nil {
		return nil, err
	}
	if !proto.Equal(bootstrap, args.Joined.Bootstrap) {
		return nil, ErrEnclaveBootstrapInvalid
	}
	held := *args
	joined := *args.Joined
	joined.BootstrapBytes = bytes.Clone(joined.BootstrapBytes)
	held.Joined = &joined
	formatsCopy := *formats
	held.Formats = &formatsCopy
	return &EnclaveDaemon{
		args: held, bootstrap: bootstrap, settings: *settings, clock: clockOrReal(args.Clock),
		support: SupportLogOrNone(args.Support),
	}, nil
}

// Starts the role and serves evidence until the incarnation stops or cannot serve its role.
func (self *EnclaveDaemon) Run(ctx context.Context) (runErr error) {
	if !self.started.CompareAndSwap(false, true) {
		return ErrEnclaveDaemonUnavailable
	}
	defer clear(self.args.Joined.SshHostKey)
	defer func() {
		if runErr != nil && ctx.Err() == nil {
			self.support.Event(SupportLogCodeEnclaveDaemonFailed)
		}
	}()

	serviceCtx, cancelServices := context.WithCancel(ctx)
	joinCtx, cancelJoin := context.WithTimeout(serviceCtx, self.settings.JoiningTimeout)
	defer cancelJoin()
	stopJoinCancellation := context.AfterFunc(joinCtx, cancelServices)
	defer stopJoinCancellation()
	joined := make(chan struct{})
	var lifecycleResult <-chan error
	var evidence *EnclaveEvidenceServer
	var removeEvidence func()
	var signer *EnclaveHostKeySigner
	var services []*EnclaveDaemonService
	defer func() {
		cancelServices()
		self.clearReadiness()
		if evidence != nil {
			evidence.Close()
		}
		if signer != nil {
			signer.Close()
		}
		if lifecycleResult != nil {
			for stopErr := range lifecycleResult {
				runErr = stopErr
			}
		} else if self.args.ReleaseAuthority != nil {
			self.args.ReleaseAuthority()
		}
		for i := len(services) - 1; i >= 0; i-- {
			if services[i] != nil && services[i].Close != nil {
				services[i].Close()
			}
		}
		if removeEvidence != nil {
			removeEvidence()
		}
	}()
	if self.args.Lifecycle != nil {
		stop := func() error {
			self.stopping.Store(true)
			cancelServices()
			return self.revokeOnStop(ctx)
		}
		poll := self.clock.After(self.settings.LivenessInterval)
		if self.readStopping(joinCtx) {
			return stop()
		}
		lifecycleResult = self.watchLifecycle(serviceCtx, joinCtx, joined, poll, stop)
	}
	if err := joinCtx.Err(); err != nil {
		return err
	}
	var address netip.Addr
	err := self.awaitKeys(joinCtx, func(ctx context.Context) (err error) {
		address, err = self.args.JoinNetwork(ctx)
		return err
	})
	if err != nil {
		return err
	}
	if err := joinCtx.Err(); err != nil {
		return err
	}
	if !address.Is4() || address.IsUnspecified() || address.IsLoopback() || address.IsMulticast() {
		return fmt.Errorf("%w: no overlay address", ErrEnclaveDaemonUnavailable)
	}
	evidence, err = NewEnclaveEvidenceServer(&EnclaveEvidenceServerArgs{
		Bootstrap: self.args.Joined.BootstrapBytes, Formats: self.args.Formats,
		Quote: self.args.Quote, Readiness: self.Readiness, room: self.args.Joined.room,
		Authorize: func(peerId Id) bool {
			return serviceCtx.Err() == nil && !self.stopping.Load() && self.args.AuthorizeEvidence(peerId)
		},
		OfflineInput: self.offlineInput, Egress: self.egress,
	})
	if err != nil {
		return err
	}
	removeEvidence, err = self.args.AttachEvidence(evidence)
	if err != nil {
		return err
	}
	if err := joinCtx.Err(); err != nil {
		return err
	}

	switch self.bootstrap.GetRole() {
	case protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS:
		signer, err = NewEnclaveHostKeySigner(self.args.Joined.SshHostKey)
		if err != nil {
			return err
		}
		services, err = self.startAgents(joinCtx, serviceCtx, address, signer)
		if err != nil {
			return err
		}
	case protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER:
		if self.args.StartIndexer == nil {
			return fmt.Errorf("%w: no indexer services", ErrEnclaveDaemonUnavailable)
		}
		indexer, err := self.args.StartIndexer(serviceCtx, address)
		if indexer != nil {
			services = append(services, indexer.Service)
		}
		if err != nil {
			return err
		}
		if err := joinCtx.Err(); err != nil {
			return err
		}
		if indexer == nil || indexer.Health == nil || !enclaveDaemonServiceRunning(indexer.Service) {
			return fmt.Errorf("%w: no indexer health source", ErrEnclaveDaemonUnavailable)
		}
		self.lock.Lock()
		self.indexer = indexer
		self.lock.Unlock()
	}
	joining := joinCtx.Done()
	finishJoin := func() error {
		if !stopJoinCancellation() {
			return joinCtx.Err()
		}
		if err := joinCtx.Err(); err != nil {
			return err
		}
		joining = nil
		close(joined)
		cancelJoin()
		self.support.Event(SupportLogCodeEnclaveDaemonServing)
		return nil
	}
	roleReady := func() bool {
		return self.Readiness().RoleReady(self.bootstrap.GetRole())
	}
	var readinessCheck <-chan time.Time
	if roleReady() {
		if err := finishJoin(); err != nil {
			return err
		}
	} else {
		readinessCheck = self.clock.After(self.settings.ReadinessPollInterval)
	}

	first := services[0].Done
	var second <-chan struct{}
	if len(services) > 1 {
		second = services[1].Done
	}
	for {
		select {
		case <-serviceCtx.Done():
			if ctx.Err() != nil || self.stopping.Load() {
				return nil
			}
			return joinCtx.Err()
		case <-joining:
			return joinCtx.Err()
		case <-first:
			return fmt.Errorf("%w: a role service ended", ErrEnclaveDaemonUnavailable)
		case <-second:
			return fmt.Errorf("%w: a role service ended", ErrEnclaveDaemonUnavailable)
		case <-readinessCheck:
			if roleReady() {
				if err := finishJoin(); err != nil {
					return err
				}
				readinessCheck = nil
			} else {
				readinessCheck = self.clock.After(self.settings.ReadinessPollInterval)
			}
		}
	}
}

// Publishes the host key before starting SSH and takes over cards only once the Harness is serving.
func (self *EnclaveDaemon) startAgents(joinCtx, serviceCtx context.Context, address netip.Addr, signer *EnclaveHostKeySigner) ([]*EnclaveDaemonService, error) {
	agents := self.args.Agents
	if agents == nil || agents.ReadSettings == nil || agents.RegisterHostKey == nil ||
		agents.StartSSH == nil || agents.StartHarness == nil || agents.TakeOverCards == nil {
		return nil, fmt.Errorf("%w: no agents services", ErrEnclaveDaemonUnavailable)
	}
	if err := joinCtx.Err(); err != nil {
		return nil, err
	}
	var settings *EnclaveDaemonSponsorSettings
	if err := self.awaitKeys(joinCtx, func(ctx context.Context) (err error) {
		settings, err = agents.ReadSettings(ctx)
		return err
	}); err != nil {
		return nil, err
	}
	if settings == nil || settings.Enclave == nil || settings.Harness == nil {
		return nil, ErrEnclaveSettingsUnavailable
	}
	if err := joinCtx.Err(); err != nil {
		return nil, err
	}
	if err := agents.RegisterHostKey(joinCtx, signer.PublicKey()); err != nil {
		return nil, err
	}
	if err := joinCtx.Err(); err != nil {
		return nil, err
	}
	ssh, err := agents.StartSSH(serviceCtx, address, signer)
	if err != nil {
		return []*EnclaveDaemonService{ssh}, err
	}
	if !enclaveDaemonServiceRunning(ssh) {
		return []*EnclaveDaemonService{ssh}, fmt.Errorf("%w: SSH did not start", ErrEnclaveDaemonUnavailable)
	}
	if err := joinCtx.Err(); err != nil {
		return []*EnclaveDaemonService{ssh}, err
	}
	harness, err := agents.StartHarness(serviceCtx, address, agents.ReadSettings)
	services := []*EnclaveDaemonService{ssh, harness}
	if err != nil {
		return services, err
	}
	if !enclaveDaemonServiceRunning(harness) {
		return services, fmt.Errorf("%w: Harness did not start", ErrEnclaveDaemonUnavailable)
	}
	if err := joinCtx.Err(); err != nil {
		return services, err
	}
	self.lock.Lock()
	self.ssh, self.harness = ssh, harness
	self.lock.Unlock()
	if agents.StartModelRelay != nil {
		if err := agents.StartModelRelay(serviceCtx, self.args.Joined.SidecarId); err != nil {
			return services, err
		}
	}
	if err := self.awaitKeys(joinCtx, agents.TakeOverCards); err != nil {
		return services, err
	}
	if err := joinCtx.Err(); err != nil {
		return services, err
	}
	testHookBarrier("enclave.daemon.cards_taken_over", self.args.Joined.SidecarId.String())
	self.lock.Lock()
	self.cards = true
	self.lock.Unlock()
	return services, nil
}

// Runs a step of the join again while this incarnation holds no key the step can use. Another device of the network
// delivers its first wraps once it has seen the admission, which the enclave's own enrollment can outrun. A start right
// after a stop outruns the rotation the last incarnation's revocation asks for, which a device commits and an enclave
// can't, and nothing is sealed to the config key before it.
func (self *EnclaveDaemon) awaitKeys(ctx context.Context, step func(context.Context) error) error {
	for {
		err := step(ctx)
		if !errors.Is(err, ErrGkmUnavailable) && !errors.Is(err, ErrGkmWait) && !errors.Is(err, ErrGkmKeyMissing) && !errors.Is(err, ErrGkmAuthAhead) {
			return err
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%w: %w", ctx.Err(), err)
		case <-self.clock.After(self.settings.ReadinessPollInterval):
		}
	}
}

// Checks the service's end without waiting.
func enclaveDaemonServiceRunning(service *EnclaveDaemonService) bool {
	if service == nil || service.Close == nil || service.Done == nil {
		return false
	}
	select {
	case <-service.Done:
		return false
	default:
	}
	for _, dependency := range service.Dependencies {
		if dependency == nil {
			return false
		}
		select {
		case <-dependency:
			return false
		default:
		}
	}
	return true
}

// This role's live status. SSH loss also withdraws the agents' readiness.
func (self *EnclaveDaemon) Readiness() EnclaveReadiness {
	if self.stopping.Load() {
		return EnclaveReadiness{}
	}
	self.lock.Lock()
	ssh, harness, cards, indexer := self.ssh, self.harness, self.cards, self.indexer
	self.lock.Unlock()
	if indexer != nil && enclaveDaemonServiceRunning(indexer.Service) {
		health := indexer.Health()
		if self.stopping.Load() {
			return EnclaveReadiness{}
		}
		return EnclaveReadiness{MailReceiverUp: health.MailReceiverUp, MailReceiving: health.MailReceiving, SearchUp: health.SearchUp}
	}
	serving := enclaveDaemonServiceRunning(ssh) && enclaveDaemonServiceRunning(harness) && !self.stopping.Load()
	return EnclaveReadiness{HarnessServing: serving, CardsTakenOver: serving && cards}
}

// Withdraws the health attached to future evidence replies during shutdown.
func (self *EnclaveDaemon) clearReadiness() {
	self.lock.Lock()
	defer self.lock.Unlock()
	self.ssh, self.harness, self.cards, self.indexer = nil, nil, false, nil
}

// What peerId reads of this incarnation's offline input (QD-1991): no report where it is no device of the sponsor's.
func (self *EnclaveDaemon) offlineInput(peerId Id) protocol.EnclaveOfflineInput {
	if self.args.SponsorPeer == nil || !self.args.SponsorPeer(peerId) {
		return protocol.EnclaveOfflineInput_ENCLAVE_OFFLINE_INPUT_UNSPECIFIED
	}
	return self.args.Input.Report()
}

// What peerId reads of this incarnation's egress: no report where it is no device of the sponsor's.
func (self *EnclaveDaemon) egress(peerId Id) *EnclaveEgressReport {
	if self.args.Egress == nil || self.args.SponsorPeer == nil || !self.args.SponsorPeer(peerId) {
		return nil
	}
	return self.args.Egress()
}

// Whether this incarnation's authenticated lifecycle source affirms its stop: stopping or deleting, a newer
// incarnation's row reading as stopping (QD-1808). A failed read revokes nothing, so a broker outage stops no enclave
// (§11.11).
func (self *EnclaveDaemon) readStopping(ctx context.Context) bool {
	if ctx.Err() != nil {
		return false
	}
	readCtx, cancel := context.WithTimeout(ctx, self.settings.LivenessTimeout)
	defer cancel()
	state, err := self.args.Lifecycle(readCtx)
	return err == nil &&
		(state == protocol.EnclaveState_ENCLAVE_STATE_STOPPING || state == protocol.EnclaveState_ENCLAVE_STATE_DELETING)
}

// Polls while joining or serving and owns the retained authority until a witnessed stop has posted.
func (self *EnclaveDaemon) watchLifecycle(ctx, joinCtx context.Context, joined <-chan struct{}, poll <-chan time.Time, stop func() error) <-chan error {
	deadline, _ := joinCtx.Deadline()
	result := make(chan error, 1)
	go func() {
		defer close(result)
		if self.args.ReleaseAuthority != nil {
			defer self.args.ReleaseAuthority()
		}
		for ctx.Err() == nil {
			select {
			case <-ctx.Done():
				return
			case <-poll:
			}
			if ctx.Err() != nil {
				return
			}
			// Schedule the next read from this read's start, while allowing only one in flight.
			poll = self.clock.After(self.settings.LivenessInterval)
			readCtx := ctx
			cancel := func() {}
			select {
			case <-joined:
			default:
				readCtx, cancel = context.WithDeadline(ctx, deadline)
			}
			stopping := self.readStopping(readCtx)
			cancel()
			if stopping {
				result <- stop()
				return
			}
		}
	}()
	return result
}

// Keeps the Sidecar alive until Logout has sequenced its self-revocation, allowing pending retries.
func (self *EnclaveDaemon) revokeOnStop(ctx context.Context) error {
	// A concurrent process cancellation must not interrupt the bounded sign-out after stopping was observed.
	revokeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), self.settings.StopTimeout)
	defer cancel()
	testHookBarrier("enclave.daemon.revoke.before", self.args.Joined.SidecarId.String())
	for {
		err := self.args.Logout(revokeCtx)
		if err == nil {
			testHookBarrier("enclave.daemon.revoke.after", self.args.Joined.SidecarId.String())
			self.support.Event(SupportLogCodeEnclaveDaemonRevoked)
			return nil
		}
		if !errors.Is(err, ErrSidecarLogoutPending) && !errors.Is(err, ErrSidecarLogoutUnverified) {
			return fmt.Errorf("enclave self-revocation: %w", err)
		}
		select {
		case <-revokeCtx.Done():
			return fmt.Errorf("enclave self-revocation: %w", errors.Join(err, revokeCtx.Err()))
		case <-self.clock.After(self.settings.StopRetryInterval):
		}
	}
}

// Reads one SSH transcript and returns only its fixed-size signature.
func serveEnclaveHostKey(stream io.ReadWriter, signer *EnclaveHostKeySigner, maxByteCount int) error {
	var header [4]byte
	if _, err := io.ReadFull(stream, header[:]); err != nil {
		return err
	}
	byteCount := uint64(binary.BigEndian.Uint32(header[:]))
	if maxByteCount <= 0 || byteCount == 0 || uint64(maxByteCount) < byteCount {
		return ErrEnclaveDaemonUnavailable
	}
	transcript := make([]byte, int(byteCount))
	if _, err := io.ReadFull(stream, transcript); err != nil {
		return err
	}
	signature, err := signer.sign(transcript)
	if err != nil {
		return err
	}
	_, err = io.Copy(stream, bytes.NewReader(signature))
	return err
}

// The other end of the daemon-local signing exchange.
func requestEnclaveHostKeySignature(stream io.ReadWriter, transcript []byte, maxByteCount int) ([]byte, error) {
	if len(transcript) == 0 || maxByteCount < len(transcript) || uint64(len(transcript)) > uint64(^uint32(0)) {
		return nil, ErrEnclaveDaemonUnavailable
	}
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(transcript)))
	if _, err := io.Copy(stream, bytes.NewReader(header[:])); err != nil {
		return nil, err
	}
	if _, err := io.Copy(stream, bytes.NewReader(transcript)); err != nil {
		return nil, err
	}
	signature := make([]byte, ed25519.SignatureSize)
	if _, err := io.ReadFull(stream, signature); err != nil {
		return nil, err
	}
	return signature, nil
}

// The SSH server's crypto.Signer over the daemon's signing channel. It holds the
// public key and a way to reach the channel, never the private key.
type enclaveHostKeyClient struct {
	dial         func(context.Context) (net.Conn, error)
	public       ed25519.PublicKey
	timeout      time.Duration
	maxByteCount int
}

// A signer over the channel's dial: the Linux daemon's private socket (NewEnclaveHostKeyClient).
func newEnclaveHostKeyClient(dial func(context.Context) (net.Conn, error), public ed25519.PublicKey, settings *EnclaveDaemonSettings) (*enclaveHostKeyClient, error) {
	if settings == nil {
		settings = DefaultEnclaveDaemonSettings()
	}
	if dial == nil || len(public) != ed25519.PublicKeySize ||
		settings.HostKeySocketTimeout <= 0 || settings.HostKeySignMaxByteCount <= 0 {
		return nil, ErrEnclaveDaemonUnavailable
	}
	return &enclaveHostKeyClient{
		dial: dial, public: bytes.Clone(public), timeout: settings.HostKeySocketTimeout,
		maxByteCount: settings.HostKeySignMaxByteCount,
	}, nil
}

// The SSH public key, typed as ed25519.PublicKey: crypto.Signer's users switch on the key's type, and an
// untyped []byte is no key to them (ssh.NewSignerFromSigner refuses it).
func (self *enclaveHostKeyClient) Public() crypto.PublicKey {
	return ed25519.PublicKey(bytes.Clone(self.public))
}

// Requests ordinary SSH Ed25519 signing of the supplied transcript.
func (self *enclaveHostKeyClient) Sign(_ io.Reader, transcript []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts == nil || opts.HashFunc() != crypto.Hash(0) {
		return nil, ErrEnclaveDaemonUnavailable
	}
	if edOpts, ok := opts.(*ed25519.Options); ok && edOpts.Context != "" {
		return nil, ErrEnclaveDaemonUnavailable
	}
	ctx, cancel := context.WithTimeout(context.Background(), self.timeout)
	defer cancel()
	conn, err := self.dial(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	signature, err := requestEnclaveHostKeySignature(conn, transcript, self.maxByteCount)
	if err != nil {
		return nil, err
	}
	if !ed25519.Verify(self.public, transcript, signature) {
		return nil, errors.New("enclave SSH signature does not match its public key")
	}
	return signature, nil
}

// Files the one purpose-ssh key for this measured agents' admission, once: a call that finds it live files nothing.
func (self *Sidecar) RegisterEnclaveHostKey(ctx context.Context, enclaveId Id, sidecarId Id, public ed25519.PublicKey) error {
	follower := self.ConfigFollower()
	identity := self.Identity()
	if follower == nil || identity == nil || identity.SidecarId != sidecarId || len(public) != ed25519.PublicKeySize {
		return ErrEnclaveDaemonUnavailable
	}
	client, err := follower.WaitStanding(ctx)
	if err != nil {
		return err
	}
	state := client.State()
	if state == nil || client.Fork() != nil {
		return ErrEnclaveDaemonUnavailable
	}
	now := self.clock.Now().UnixMilli()
	row, standing := state.standingSidecar(sidecarId, now)
	admission, ok := ConfigRowEnclaveAdmission(row)
	if !standing || !ok || !admission.Agents || admission.EnclaveTagId != EnclaveIdTagAtom(enclaveId) ||
		state.Suspended(sidecarId) || configRowReadOnly(row) {
		return ErrEnclaveDaemonUnavailable
	}

	// The log refuses a key_id registered before, whatever became of it, so a held one is never filed again: this
	// incarnation's live ssh key is done, and anything else under its id refuses. LiveKeys answers presence keys alone.
	keyId := sha256.Sum256(public)
	if key := state.RegisteredKey(keyId[:]); key != nil {
		if key.GetPurpose() == bridge.KeyPurpose_KEY_PURPOSE_SSH && bytes.Equal(key.GetSigner(), sidecarId.Bytes()) &&
			bytes.Equal(key.GetPublicKey(), public) && key.GetRevokedAt() == 0 && now < key.GetNotAfter() &&
			!state.CascadeVoids(key.GetSigner(), key.GetAt()) {
			return nil
		}
		return ErrEnclaveDaemonUnavailable
	}
	// As with the self-revocation path, this internal act only builds the one statement it is permitted
	// to file. It supplies no presence evidence and cannot run a caller-provided act.
	act, err := self.newAct(SidecarActConfirmed)
	if err != nil {
		return err
	}
	register := &protocol.KeyRegister{
		MemberId: admission.MemberId.Bytes(), Purpose: bridge.KeyPurpose_KEY_PURPOSE_SSH,
		KeyId: keyId[:], Alg: bridge.KeyAlg_KEY_ALG_SSH_ED25519, PublicKey: bytes.Clone(public),
		NotAfter: row.GetNotAfter(),
	}
	if err := act.Add(bridge.SignedType_SIGNED_KEY_REGISTER, register); err != nil {
		return err
	}
	pins, err := act.Run(ctx, nil)
	if err != nil {
		return err
	}
	if len(pins) != 1 || pins[0] == nil {
		return ErrEnclaveDaemonUnavailable
	}
	_, err = client.WaitFor(ctx, pins[0].GetVersion())
	return err
}

// Gives this incarnation the sponsor named by its verified admission.
// The ordinary writer predicate continues to require an untagged, consented device of that sponsor.
type enclaveDaemonSponsorAuthority struct {
	MemberHarnessConfigAuthority
	sidecarId Id
	sponsorId Id
}

// Maps only this incarnation to its sponsor for locating the vault.
func (self *enclaveDaemonSponsorAuthority) Member(sidecarId Id) (Id, bool) {
	if sidecarId == self.sidecarId {
		return self.sponsorId, true
	}
	return self.MemberHarnessConfigAuthority.Member(sidecarId)
}

// The two read-only vault sources bound to an agents' incarnation, which the role reads before each of its steps: a read
// that the vault's other writers overtook is made again (readSponsorVaultAgain). The steps of one check share one read
// (withModelEnclaveConfigCheck).
func (self *Sidecar) EnclaveDaemonSponsorReader(enclaveId Id, sidecarId Id) (func(context.Context) (*EnclaveDaemonSponsorSettings, error), error) {
	read, err := self.enclaveDaemonSponsorReadOnce(enclaveId, sidecarId)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context) (*EnclaveDaemonSponsorSettings, error) {
		return self.enclaveSponsorSettingsOnce(ctx, enclaveId, sidecarId, func() (*EnclaveDaemonSponsorSettings, error) {
			return readSponsorVaultAgain(ctx, self.settings.ModelsKey, func() (*EnclaveDaemonSponsorSettings, error) { return read(ctx) })
		})
	}, nil
}

// EnclaveDaemonSponsorReader's one try, for a caller that makes a longer read again as a whole.
func (self *Sidecar) enclaveDaemonSponsorReadOnce(enclaveId Id, sidecarId Id) (func(context.Context) (*EnclaveDaemonSponsorSettings, error), error) {
	stores, err := self.enclaveSponsorStores(enclaveId, sidecarId)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context) (*EnclaveDaemonSponsorSettings, error) {
		return readEnclaveDaemonSponsorSettings(ctx, enclaveId, stores.enclave, stores.harness)
	}, nil
}

// The stores through which an agents' incarnation reads its sponsor's vault. Every read asks who stands and which
// version is newest, and the stores hold the rest from one read to the next: how far they walked a file's versions, and
// the Harness file's newest content, which a program's run would else fetch at each of its steps (TMPL-3).
type enclaveSponsorStores struct {
	enclaveId Id
	sidecarId Id
	enclave   *EnclaveSettingsStore
	harness   *MemberHarnessConfig
}

// The stores of this enclave and incarnation, made at their first use. The Sidecar keeps the last ones asked for: an
// incarnation serves one enclave.
func (self *Sidecar) enclaveSponsorStores(enclaveId Id, sidecarId Id) (*enclaveSponsorStores, error) {
	self.enclaveSponsor.lock.Lock()
	defer self.enclaveSponsor.lock.Unlock()
	if held, ok := self.enclaveSponsor.value.(*enclaveSponsorStores); ok && held.enclaveId == enclaveId && held.sidecarId == sidecarId {
		return held, nil
	}
	stores, err := self.newEnclaveSponsorStores(enclaveId, sidecarId)
	if err != nil {
		return nil, err
	}
	self.enclaveSponsor.value = stores
	return stores, nil
}

// See enclaveSponsorStores.
func (self *Sidecar) newEnclaveSponsorStores(enclaveId Id, sidecarId Id) (*enclaveSponsorStores, error) {
	selfId := func() (Id, error) {
		identity := self.Identity()
		if identity == nil || identity.SidecarId != sidecarId {
			return Id{}, ErrSidecarNoIdentity
		}
		return sidecarId, nil
	}
	authority := func() (MemberHarnessConfigAuthority, error) {
		state, err := self.enclaveDaemonState()
		if err != nil {
			return nil, err
		}
		row, standing := state.standingSidecar(sidecarId, self.clock.Now().UnixMilli())
		admission, ok := ConfigRowEnclaveAdmission(row)
		if !standing || !ok || !admission.Agents || admission.EnclaveTagId != EnclaveIdTagAtom(enclaveId) ||
			state.Suspended(sidecarId) {
			return nil, ErrEnclaveSettingsUnavailable
		}
		base, err := NewMemberHarnessConfigAuthority(state)
		if err != nil {
			return nil, err
		}
		return &enclaveDaemonSponsorAuthority{MemberHarnessConfigAuthority: base, sidecarId: sidecarId, sponsorId: admission.MemberId}, nil
	}
	vault := func(repoId Id) MemberHarnessConfigVault {
		client := self.EvsClient()
		if client == nil {
			return nil
		}
		return client.Repo(repoId)
	}
	alarm := func(alarm *RecordAlarm) {
		logId := alarm.LogId
		self.emitEvent(SidecarEvent{Kind: SidecarEventRecordAlarm, RepoId: &logId, SidecarId: alarm.SidecarId, RecordAlarm: alarm.Reason})
	}
	enclave, err := NewEnclaveSettingsStore(&EnclaveSettingsStoreArgs{
		Self: selfId, Authority: authority, Vault: vault, Alarm: alarm, Settings: self.settings.Enclave,
	})
	if err != nil {
		return nil, err
	}
	harness, err := NewMemberHarnessConfig(&MemberHarnessConfigArgs{
		Self: selfId, Authority: authority, Vault: vault, Alarm: alarm, Clock: self.clock, Settings: self.settings.ModelsKey,
	})
	if err != nil {
		return nil, err
	}
	return &enclaveSponsorStores{enclaveId: enclaveId, sidecarId: sidecarId, enclave: enclave, harness: harness}, nil
}

// Takes the settings only after both trusted store reads succeeded.
func readEnclaveDaemonSponsorSettings(ctx context.Context, enclaveId Id, enclave *EnclaveSettingsStore, harness *MemberHarnessConfig) (*EnclaveDaemonSponsorSettings, error) {
	enclaveRead, err := enclave.Read(ctx, enclaveId)
	if err != nil {
		return nil, err
	}
	if enclaveRead.File == nil || enclaveRead.File.Role != "agents" {
		return nil, ErrEnclaveSettingsUnavailable
	}
	harnessRead, err := readSponsorHarnessConfig(ctx, harness)
	if err != nil {
		return nil, err
	}
	return &EnclaveDaemonSponsorSettings{Enclave: enclaveRead.File, Harness: harnessRead, enclaveRead: enclaveRead}, nil
}

// The sponsor's Harness file, which reads as missing where they wrote none.
func readSponsorHarnessConfig(ctx context.Context, harness *MemberHarnessConfig) (*MemberHarnessConfigRead, error) {
	read, err := harness.Read(ctx)
	if err != nil {
		return nil, err
	}
	switch read.Source {
	case MemberHarnessConfigSourceFile, MemberHarnessConfigSourceMissing:
		return read, nil
	default:
		return nil, ErrHarnessConfigUnavailable
	}
}

// The follower's current, un-forked verified state.
func (self *Sidecar) enclaveDaemonState() (*ConfigState, error) {
	follower := self.ConfigFollower()
	if follower == nil {
		return nil, ErrEnclaveDaemonUnavailable
	}
	client := follower.Client()
	if client == nil || client.Fork() != nil {
		return nil, ErrEnclaveDaemonUnavailable
	}
	state := client.State()
	if state == nil {
		return nil, ErrEnclaveDaemonUnavailable
	}
	return state, nil
}

// Whether a live untagged device still has its member's consent.
func (self *Sidecar) EnclaveEvidencePeer(peerId Id) bool {
	state, err := self.enclaveDaemonState()
	if err != nil {
		return false
	}
	row, standing := state.standingSidecar(peerId, self.clock.Now().UnixMilli())
	memberId, isMember := configRowMember(row)
	if !standing || !isMember || row.GetEphemeral() || configRowEnclave(row) || state.Suspended(peerId) {
		return false
	}
	acl, err := state.Acl()
	return err == nil && acl.ConsentedFor(peerId, memberId)
}

// Whether a peer EnclaveEvidencePeer admits is a device of the member who sponsors this agents' enclave.
func (self *Sidecar) EnclaveSponsorPeer(peerId Id) bool {
	if !self.EnclaveEvidencePeer(peerId) {
		return false
	}
	state, err := self.enclaveDaemonState()
	identity := self.currentIdentity()
	if err != nil || identity == nil {
		return false
	}
	admission, ok := ConfigRowEnclaveAdmission(state.SidecarRow(identity.SidecarId))
	memberId, isMember := configRowMember(state.SidecarRow(peerId))
	return ok && admission.Agents && isMember && memberId != (Id{}) && memberId == admission.MemberId
}

// A lifecycle read whose row names an incarnation older than this one: the broker has not taken this incarnation in, so
// the read says nothing of it (QD-1808).
var ErrEnclaveIncarnationUnknown = errors.New("enclave: the broker's row predates this incarnation")

// A reader of this incarnation's own row, with the identity it enrolled (QD-1808): GET compute/v1/enclaves/{id} at the
// broker B names, which admits the enclave's own sidecar by its capability and its enclave's tag, with this Sidecar's
// service token for that broker and its ClientKey's proof of each request, over client, the measured boot's marked
// transport, here following no redirect. Each read answers the row's state; a newer incarnation's row reads as
// stopping, since this incarnation is then over, and a row older than this incarnation is ErrEnclaveIncarnationUnknown.
// The daemon takes any error as no stop (§11.11).
func (self *Sidecar) EnclaveIncarnationLifecycle(bootstrap *protocol.EnclaveBootstrap, client *http.Client) (func(context.Context) (protocol.EnclaveState, error), error) {
	if bootstrap == nil {
		return nil, ErrEnclaveDaemonUnavailable
	}
	credentials := &computeServiceSidecarCredentials{sidecar: self, resource: strings.TrimSuffix(bootstrap.GetBrokerUrl(), "/")}
	return newEnclaveIncarnationLifecycle(bootstrap, client, credentials, self.settings, self.clock, self.log)
}

// The reader EnclaveIncarnationLifecycle returns, over credentials for B's broker, the Sidecar's or a test's.
func newEnclaveIncarnationLifecycle(bootstrap *protocol.EnclaveBootstrap, client *http.Client, credentials computeServiceCredentials, settings *SidecarSettings, clock Clock, log Logger) (func(context.Context) (protocol.EnclaveState, error), error) {
	if bootstrap == nil || client == nil || credentials == nil || settings == nil {
		return nil, ErrEnclaveDaemonUnavailable
	}
	enclaveId, err := IdFromBytes(bootstrap.GetEnclaveId())
	incarnation := bootstrap.GetIncarnation()
	if err != nil || enclaveId == (Id{}) || incarnation == 0 {
		return nil, ErrEnclaveDaemonUnavailable
	}
	inferSettings := settings.Infer
	if inferSettings == nil {
		inferSettings = DefaultInferSettings()
	}
	enclaveSettings := settings.Enclave
	if enclaveSettings == nil {
		enclaveSettings = DefaultEnclaveSettings()
	}
	// a broker that redirects is not answering, and its redirect would carry the proof elsewhere
	noRedirect := *client
	noRedirect.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	compute, err := newComputeServiceClient(&computeServiceClientArgs{
		BaseUrl:     bootstrap.GetBrokerUrl(),
		Credentials: credentials,
		Settings:    inferSettings,
		HttpClient:  &noRedirect,
		Clock:       clock,
		Log:         log,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEnclaveDaemonUnavailable, err)
	}
	enclaveClient := newEnclaveClient(&enclaveClientArgs{
		Compute: func() (*ComputeServiceClient, error) { return compute, nil },
		Formats: enclaveSettings.Formats, Settings: enclaveSettings.Client,
	})
	return func(ctx context.Context) (protocol.EnclaveState, error) {
		view, err := enclaveClient.incarnationState(ctx, enclaveId)
		if err != nil {
			return protocol.EnclaveState_ENCLAVE_STATE_UNSPECIFIED, err
		}
		switch {
		case incarnation < view.GetIncarnation():
			return protocol.EnclaveState_ENCLAVE_STATE_STOPPING, nil
		case view.GetIncarnation() < incarnation:
			return protocol.EnclaveState_ENCLAVE_STATE_UNSPECIFIED, ErrEnclaveIncarnationUnknown
		}
		return view.GetState(), nil
	}, nil
}
