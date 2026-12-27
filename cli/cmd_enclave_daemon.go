//go:build linux && ur_enclave

// Measured boot's daemon composition. The incarnation keeps the same process, memory Sidecar and firewall.
package cli

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// One Harness hosted outside the agents' container, with the port the container reaches through its own socket.
type urEnclaveHarness struct {
	Host       sidecar.EnclaveContainerSocketHost
	Gateway    sidecar.EnclaveContainerGateway
	InboxGuard sidecar.EnclaveContainerInboxGuard
	Serve      func(context.Context, netip.Addr) (*sidecar.EnclaveDaemonService, error)
	Close      func()
}

func init() {
	urEnclaveBootJoin = runUrEnclaveDaemon
	urContainerSocketPath = sidecar.DefaultEnclaveContainerSocketSettings().MountPath
	urEnclaveControlPath = sidecar.DefaultEnclaveSettings().ControlSocketPath
	// the incarnation's own row, read with its admitted identity over the boot's marked client (QD-1808)
	urEnclaveBootManagedLifecycle = (*sidecar.Sidecar).EnclaveIncarnationLifecycle
}

// runUrEnclaveDaemon takes over after enrollment and keeps everything under the private, volatile runtime directory.
func runUrEnclaveDaemon(ctx context.Context, cli *urCli, boot *urEnclaveBootState, joined *sidecar.EnclaveGuestJoined) error {
	defer clear(joined.SshHostKey)
	if boot.Guest == nil || boot.AuthorityContext == nil || boot.ReleaseAuthority == nil || boot.ImportWrites == nil || boot.OwnerOperated == (boot.Lifecycle != nil) {
		return fmt.Errorf("%w: no authenticated lifecycle for this launch", sidecar.ErrEnclaveDaemonUnavailable)
	}
	running := boot.Sidecar
	bootstrap := joined.Bootstrap
	networkId, err := sidecar.IdFromBytes(bootstrap.GetNetworkId())
	if err != nil {
		return err
	}
	enclaveId, err := sidecar.IdFromBytes(bootstrap.GetEnclaveId())
	if err != nil {
		return err
	}
	identity := running.Identity()
	if identity == nil || identity.NetworkId != networkId || identity.SidecarId != joined.SidecarId {
		return sidecar.ErrSidecarNoIdentity
	}

	runtime, err := os.MkdirTemp("/run", "ur-enclave-daemon-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(runtime)

	// Install the plan before following config. Both roles then refuse fetches before and after applying none.
	egressTun := &urEnclaveEgressTun{networkId: networkId, running: running, forward: func(tunInterface string, direct bool) error {
		return sidecar.EnclaveEgressForward(boot.Settings.Enclave.Egress, tunInterface, direct)
	}}
	egress, err := sidecar.NewEnclaveEgressPlan(&sidecar.EnclaveEgressPlanArgs{
		Settings: boot.Settings.Enclave.Egress, Firewall: boot.Firewall, Log: boot.Settings.Log, Tun: egressTun,
	})
	if err != nil {
		return err
	}
	removeEgress, err := running.InstallWebFetchEnclaveEgress(egress)
	if err != nil {
		return err
	}
	defer removeEgress()

	// This follower uses the bundle's enrollment anchor. The normal daemon starts additional host roles that the
	// measured process does not have, including a genesis bootstrap, a SCIM signer and its platform sockets.
	follower := boot.Follower
	if boot.OwnerOperated {
		if !sidecar.EnclaveCloudKnown(bootstrap.GetCloud()) || follower == nil || running.ConfigFollower() != follower ||
			running.CheckEnclaveCloudAdmission(ctx, bootstrap, joined.SidecarId) != nil {
			return sidecar.ErrEnclaveDaemonUnavailable
		}
	} else {
		if follower != nil || bootstrap.GetCloud() != "" {
			return sidecar.ErrEnclaveDaemonUnavailable
		}
		follower, err = followUrEnclaveConfig(running)
		if err != nil {
			return err
		}
		defer follower.Close()
	}

	var sshBinding *sidecar.EnclaveSshBinding
	if bootstrap.GetRole() == protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS {
		sshBinding, err = running.NewEnclaveSshBinding(ctx, boot.Guest, joined)
		if err != nil {
			return err
		}
		defer sshBinding.Close()
	} else {
		boot.ImportWrites.Release()
	}

	// The mode in force follows the config's rows and, for the agents' role, the sponsor's settings, from the join on.
	var readSettings func(context.Context) (*sidecar.EnclaveDaemonSponsorSettings, error)
	// what the agents' role took in while its egress was none, which its sponsor asks before it moves off none
	var input *sidecar.EnclaveInputWatch
	if bootstrap.GetRole() == protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS {
		input = sidecar.NewEnclaveInputWatch(func() (sidecar.EnclaveEgressMode, error) {
			firewall, err := boot.Firewall.Installed()
			if err != nil {
				return "", err
			}
			return firewall.Mode, nil
		})
		if readSettings, err = running.EnclaveDaemonSponsorReader(enclaveId, joined.SidecarId); err != nil {
			return err
		}
	}
	follow := &urEnclaveEgressFollow{
		ctx: ctx, running: running, follower: follower, egress: egress, settings: boot.Settings,
		enclaveId: enclaveId, incarnationId: joined.SidecarId, readSettings: readSettings, input: input,
	}

	bridgeArgs := urBridgeDaemonArgsOf(cli.instance, boot.Settings.Log)
	// The firewall passes the daemon's own sockets by this mark alone, so it stays on them as the tun's routes go.
	bridgeArgs.Settings.ExitsMark = boot.Settings.Enclave.Firewall.TransportMark
	bridgeArgs.Settings.StandingMark = boot.Settings.Enclave.Firewall.TransportMark
	bridgeArgs.Build = func(ctx context.Context, networkId sidecar.Id, running *sidecar.Sidecar) (*urBridgeNetwork, error) {
		client := follower.Client()
		if client == nil || client.Fork() != nil {
			return nil, errUrBridgeNotFollowing
		}
		wire, err := newUrBridgeWire(ctx, &urBridgeWireArgs{
			NetworkId: networkId, Sidecar: running, Config: client, Heads: follower.Heads(),
			Rows: follower.Rows(), RepoKeyAt: follower.RepoKeyAt, AclLocal: follower.AclLocal, AclLocalChanged: follower.AclLocalChanged,
			StateDirectory: runtime, SidecarSettings: boot.Settings, Log: boot.Settings.Log, EnclaveEgressNone: true, EnclaveSsh: sshBinding.Endpoint(),
			EnclaveExit: func() string {
				route, err := egress.EnclaveEgressRoute()
				if err != nil || route.Mode != sidecar.WebFetchEnclaveModeExits {
					return ""
				}
				return route.Exit
			},
		})
		if err != nil {
			return nil, err
		}
		network, err := newUrEnclaveBridgeNetwork(wire, running, follower, client)
		if err != nil {
			return nil, err
		}
		// a state that moves the enclave's rules closed the bridge's gate already: the pass opens the mode it names
		network.bridge.AddChangeCallback(follow.wake)
		return network, nil
	}
	bridgeCtx, cancelBridge := context.WithCancel(ctx)
	defer cancelBridge()
	bridges := newUrBridgeDaemon(bridgeCtx, bridgeArgs)
	defer bridges.close()
	// the egress closes before the bridges it is closed on go
	defer follow.close()
	egressTun.setBridges(bridges)
	settings := sidecar.DefaultEnclaveDaemonSettings()
	settings.JoiningTimeout = boot.Settings.Enclave.JoiningTimeout
	settings.ReadinessPollInterval = boot.Settings.Enclave.ReadinessPollInterval
	args := &sidecar.EnclaveDaemonArgs{
		Joined: joined, Formats: boot.Settings.Enclave.Formats, Settings: settings,
		Clock: boot.Settings.Clock, Support: boot.Settings.SupportLog,
		OwnerOperated: boot.OwnerOperated, Lifecycle: boot.Lifecycle,
		ReleaseAuthority: boot.ReleaseAuthority,
		JoinNetwork: func(ctx context.Context) (netip.Addr, error) {
			// Cancel the bridge's initial TUN work if joining ends before the bridge is ready.
			stopJoinCancellation := context.AfterFunc(ctx, cancelBridge)
			defer stopJoinCancellation()
			address, filer, err := joinUrEnclaveNetwork(ctx, running, follower, bridges, joined, networkId, enclaveId, boot.Settings.ClockOrReal())
			if err != nil {
				return netip.Addr{}, err
			}
			// none until the sponsor's settings read, which the agents' role waits for its keys to do
			if err := egress.Apply(ctx, &sidecar.EnclaveEgressState{Mode: sidecar.EnclaveEgressNone}); err != nil {
				return netip.Addr{}, err
			}
			stopJoinCancellation()
			if err := ctx.Err(); err != nil {
				return netip.Addr{}, err
			}
			if err := follow.start(filer); err != nil {
				return netip.Addr{}, err
			}
			return address, nil
		},
		Quote: boot.Guest.Evidence, AuthorizeEvidence: running.EnclaveEvidencePeer, Logout: running.Logout,
		AttachEvidence: func(evidence *sidecar.EnclaveEvidenceServer) (func(), error) {
			return running.AddComponent(evidence)
		},
		Input: input, SponsorPeer: running.EnclaveSponsorPeer,
		Egress: follow.report,
	}
	var imported atomic.Bool
	if bootstrap.GetRole() == protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS && sshBinding != nil {
		args.Agents = &sidecar.EnclaveDaemonAgents{
			ReadSettings:    readSettings,
			StartModelRelay: running.StartEnclaveModelRelay,
			RegisterHostKey: func(ctx context.Context, public ed25519.PublicKey) error {
				return running.RegisterEnclaveHostKey(ctx, enclaveId, joined.SidecarId, public)
			},
			StartSSH: func(ctx context.Context, address netip.Addr, signer *sidecar.EnclaveHostKeySigner) (*sidecar.EnclaveDaemonService, error) {
				return startUrEnclaveSsh(ctx, sshBinding, address, signer, settings)
			},
			StartHarness: func(ctx context.Context, address netip.Addr, readSettings func(context.Context) (*sidecar.EnclaveDaemonSponsorSettings, error)) (*sidecar.EnclaveDaemonService, error) {
				read, err := readSettings(ctx)
				if err != nil {
					return nil, err
				}
				start := func(ctx context.Context) (*sidecar.EnclaveContainer, *sidecar.EnclaveDaemonService, error) {
					return startUrEnclaveHarness(ctx, boot, sshBinding, bridges, cli.instance, runtime, address, readSettings, input)
				}
				// An import's enclave holds that import alone: its owner's device sets it up, and its container starts
				// no sooner (DESIGN-COMPUTE 43.7).
				if sidecar.ProgramImportEnclaveSettings(read.Enclave) {
					imported.Store(true)
					return startUrEnclaveImport(ctx, boot, sshBinding, enclaveId, bootstrap.GetIncarnation(), input, start)
				}
				boot.ImportWrites.Release()
				_, service, err := start(ctx)
				if err != nil {
					return nil, err
				}
				startUrEnclaveMail(boot)
				if err := sshBinding.Enable(); err != nil {
					service.Close()
					return nil, err
				}
				stopHarness := service.Close
				service.Close = func() {
					sshBinding.Close()
					stopHarness()
				}
				// The daemon, outside the container, owns both components.
				remove, err := running.HostEnclavePrograms(ctx, enclaveId)
				if err != nil {
					// A missing sponsor grant disarms only these private
					// services. The attached Harness keeps its usual checks.
					if boot.Settings.Log != nil {
						boot.Settings.Log.Info("[enclave] program services unavailable")
					}
					return service, nil
				}
				closeHarness := service.Close
				service.Close = func() {
					remove()
					closeHarness()
				}
				return service, nil
			},
			TakeOverCards: func(ctx context.Context) error {
				if imported.Load() {
					return sshBinding.TakeOverImportCards(ctx)
				}
				return sshBinding.TakeOverCards(ctx)
			},
		}
	}
	bindUrEnclaveIndexer(args, running)
	daemon, err := sidecar.NewEnclaveDaemon(args)
	if err != nil {
		return err
	}
	return daemon.Run(ctx)
}

// The incarnation's egress follower (sidecar.EnclaveEgressFollower), started once it joined.
type urEnclaveEgressFollow struct {
	ctx           context.Context
	running       *sidecar.Sidecar
	follower      *sidecar.SidecarConfigFollower
	egress        *sidecar.EnclaveEgressPlan
	settings      *sidecar.SidecarSettings
	enclaveId     sidecar.Id
	incarnationId sidecar.Id
	// the sponsor's settings, nil for the indexer's role, which reads none
	readSettings func(context.Context) (*sidecar.EnclaveDaemonSponsorSettings, error)
	// nil for the indexer's role
	input *sidecar.EnclaveInputWatch

	stateLock sync.Mutex
	started   *sidecar.EnclaveEgressFollower
	cancel    context.CancelFunc
	done      chan struct{}
}

// Follows from here on, reading the config's rows through filer. A second start is the first's.
func (self *urEnclaveEgressFollow) start(filer *sidecar.BridgeFiler) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.started != nil {
		return nil
	}
	args := &sidecar.EnclaveEgressFollowerArgs{
		Settings: self.settings.Enclave.Egress, EnclaveId: self.enclaveId, IncarnationId: self.incarnationId,
		Specs: filer.EgressSpecs, Plan: self.egress, Input: self.input, Clock: self.settings.Clock, Log: self.settings.Log,
	}
	if self.readSettings != nil {
		args.File = func(ctx context.Context) (*sidecar.EnclaveSettingsFile, error) {
			read, err := self.readSettings(ctx)
			if err != nil {
				return nil, err
			}
			return read.Enclave, nil
		}
	}
	started, err := sidecar.NewEnclaveEgressFollower(args)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(self.ctx)
	self.started, self.cancel, self.done = started, cancel, make(chan struct{})
	go func() {
		defer close(self.done)
		started.Run(ctx)
	}()
	return nil
}

// Asks for a pass now, never blocking: the bridge's change callback.
func (self *urEnclaveEgressFollow) wake() {
	started := func() *sidecar.EnclaveEgressFollower {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.started
	}()
	if started != nil {
		started.Wake()
	}
}

// What the incarnation says of its egress, nil before it follows one.
func (self *urEnclaveEgressFollow) report() *sidecar.EnclaveEgressReport {
	started := func() *sidecar.EnclaveEgressFollower {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.started
	}()
	if started == nil {
		return nil
	}
	return started.Report()
}

// Ends the follower, joined, with none in force, before the daemon's bridges go.
func (self *urEnclaveEgressFollow) close() {
	cancel, done := func() (context.CancelFunc, chan struct{}) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.cancel, self.done
	}()
	if cancel != nil {
		cancel()
		<-done
	}
}

// Checks the boot's own admission and only files that sidecar's address. It answers the address and
// the filer whose view the egress follows.
func joinUrEnclaveNetwork(ctx context.Context, running *sidecar.Sidecar, follower *sidecar.SidecarConfigFollower, bridges *urBridgeDaemon, joined *sidecar.EnclaveGuestJoined, networkId sidecar.Id, enclaveId sidecar.Id, clock sidecar.Clock) (netip.Addr, *sidecar.BridgeFiler, error) {
	client, err := follower.WaitStanding(ctx)
	if err != nil {
		return netip.Addr{}, nil, err
	}
	state := client.State()
	identity := running.Identity()
	if state == nil || client.Fork() != nil || client.NetworkId() != networkId ||
		identity == nil || identity.SidecarId != joined.SidecarId ||
		!state.AuthFeatureOn(sidecar.AuthFeatureEnclaves) {
		return netip.Addr{}, nil, sidecar.ErrEnclaveDaemonUnavailable
	}
	row := state.SidecarRow(joined.SidecarId)
	admission, ok := sidecar.ConfigRowEnclaveAdmission(row)
	wantAgents := joined.Bootstrap.GetRole() == protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS
	if !ok || admission.Agents != wantAgents || admission.EnclaveTagId != sidecar.EnclaveIdTagAtom(enclaveId) ||
		!state.IdentityKeyMatches(joined.SidecarId, identity.IdentityPublicKey) ||
		row.GetRevokedAt() != 0 || row.GetEphemeral() ||
		row.GetNotAfter() <= clock.Now().UnixMilli() ||
		state.Parked(joined.SidecarId) || state.Suspended(joined.SidecarId) {
		return netip.Addr{}, nil, fmt.Errorf("%w: the incarnation's admission does not match its boot", sidecar.ErrEnclaveDaemonUnavailable)
	}
	filer, err := sidecar.NewBridgeFiler(&sidecar.BridgeFilerArgs{
		Sidecar: running, Config: client, Heads: follower.Heads(), AclLocal: follower.AclLocal,
	})
	if err != nil {
		return netip.Addr{}, nil, err
	}
	if err := ctx.Err(); err != nil {
		return netip.Addr{}, nil, err
	}
	filing, err := filer.ClaimAddress(ctx, &sidecar.BridgeFileOrigin{Act: sidecar.SidecarActUnconfirmed}, netip.Addr{})
	if err != nil {
		return netip.Addr{}, nil, err
	}
	if err := ctx.Err(); err != nil {
		return netip.Addr{}, nil, err
	}
	// Keep the measured init's firewall in none: the follower opens the enclave's mode, its routes with it.
	off := false
	tun, err := bridges.tunUp(networkId, running, &urTunChoiceChange{DefaultEgress: &off, RouteLocal: &off})
	if err != nil {
		return netip.Addr{}, nil, err
	}
	if !filing.Address.IsValid() || !slices.Contains(tun.Addresses, filing.Address.String()) || tun.DefaultRoute {
		return netip.Addr{}, nil, fmt.Errorf("%w: the tun did not apply its own overlay address", sidecar.ErrEnclaveDaemonUnavailable)
	}
	return filing.Address, filer, nil
}

// startUrEnclaveSsh gives the outside SSH server signing access and closes the channel with that server.
func startUrEnclaveSsh(ctx context.Context, binding *sidecar.EnclaveSshBinding, address netip.Addr, signer *sidecar.EnclaveHostKeySigner, settings *sidecar.EnclaveDaemonSettings) (*sidecar.EnclaveDaemonService, error) {
	if !address.IsValid() || binding == nil {
		return nil, sidecar.ErrEnclaveDaemonUnavailable
	}
	socket, err := sidecar.ListenEnclaveHostKey(ctx, signer, settings)
	if err != nil {
		return nil, err
	}
	client, err := sidecar.NewEnclaveHostKeyClient(socket.Path, socket.PublicKey, settings)
	if err != nil {
		socket.Close()
		return nil, err
	}
	ssh, err := binding.Start(ctx, client)
	if ssh == nil || ssh.Close == nil {
		socket.Close()
		return nil, errors.Join(err, sidecar.ErrEnclaveDaemonUnavailable)
	}
	return &sidecar.EnclaveDaemonService{
		Done: ssh.Done, Dependencies: ssh.Dependencies,
		Close: func() {
			ssh.Close()
			socket.Close()
		},
	}, err
}

// Its Harness reads its sponsor's mail as their other devices do (DESIGN-COMPUTE 11.4), once the component has bound;
// without it the mail tools alone say they are not ready.
func startUrEnclaveMail(boot *urEnclaveBootState) {
	if _, err := boot.Sidecar.StartMail(); err != nil && boot.Settings.Log != nil {
		boot.Settings.Log.Info("[enclave] mail unavailable")
	}
}

// The daemon's resolver at the agents' container's gateway, with its listener.
type urEnclaveDns struct {
	done  <-chan struct{}
	close func()
}

// Answers container's names: private ones by the overlay's resolver on the daemon's tun, public
// ones by the mode in force alone (sidecar.EnclaveResolver). It listens at the veth's host address, which container
// has once it started, and answers nothing but the container.
func startUrEnclaveDns(ctx context.Context, running *sidecar.Sidecar, bridges *urBridgeDaemon, container *sidecar.EnclaveContainer) (*urEnclaveDns, error) {
	resolver, err := running.NewEnclaveResolver(func() *sidecar.EnclaveResolverPrivate {
		return urEnclavePrivateNames(bridges.tunStatus())
	})
	if err != nil {
		return nil, err
	}
	network := container.Plan().Network
	service, err := resolver.Listen(ctx, netip.AddrPortFrom(network.HostPrefix.Addr(), uint16(network.DnsPort)), network.ContainerAddress)
	if err != nil {
		resolver.Close()
		return nil, err
	}
	return &urEnclaveDns{done: service.Done, close: func() {
		service.Close()
		resolver.Close()
	}}, nil
}

// wire's network with what root's control route files through: this enclave's own signer
// over its verified log, and the expose's lookup alone, so its gate reserves no other kind here.
func newUrEnclaveBridgeNetwork(wire *urBridgeWire, running *sidecar.Sidecar, follower *sidecar.SidecarConfigFollower, client *sidecar.ConfigClient) (*urBridgeNetwork, error) {
	identity := running.Identity()
	if identity == nil {
		wire.close()
		return nil, sidecar.ErrSidecarNoIdentity
	}
	filerSettings := sidecar.DefaultBridgeFilerSettings()
	filerSettings.DeviceSshPort = wire.deviceSshPort
	filer, err := sidecar.NewBridgeFiler(&sidecar.BridgeFilerArgs{
		Sidecar: running, Config: client, Heads: follower.Heads(), AclLocal: follower.AclLocal, Settings: filerSettings,
	})
	if err != nil {
		wire.close()
		return nil, err
	}
	network := wire.network()
	network.config = &urBridgeConfig{SidecarId: identity.SidecarId, Filer: filer}
	removeExpose := running.RegisterEffectLookup(sidecar.SidecarActionExpose, filer.Lookup)
	network.close = func() {
		removeExpose()
		wire.close()
	}
	return network, nil
}

// Lists the enclave's listeners and its agents' container's for its sponsor (DESIGN-COMPUTE
// §26.4) and opens root's control route, which maps one. The answer's close ends both.
func startUrEnclaveListeners(ctx context.Context, boot *urEnclaveBootState, bridges *urBridgeDaemon, container *sidecar.EnclaveContainer, instance string, runtime string) (*urEnclaveControl, error) {
	running := boot.Sidecar
	identity := running.Identity()
	if identity == nil {
		return nil, sidecar.ErrSidecarNoIdentity
	}
	network, err := bridges.bridgeNetwork(identity.NetworkId, running)
	if err != nil {
		return nil, err
	}
	bridge, ok := network.bridge.(urListenersBridge)
	if !ok {
		return nil, sidecar.ErrEnclaveDaemonUnavailable
	}
	control, err := startUrEnclaveControl(ctx, &urEnclaveControlArgs{
		Instance: instance, NetworkId: identity.NetworkId, Sidecar: running, Bridges: bridges,
		Container: container.Plan().Network.ContainerAddress, SocketPath: boot.Settings.Enclave.ControlSocketPath,
		StateDirectory: filepath.Join(runtime, "control"), Local: boot.Settings.LocalSettings,
		Clock: boot.Settings.Clock, Log: boot.Settings.Log,
	})
	if err != nil {
		return nil, err
	}
	unbind := startUrListeners(&urListenersArgs{
		Running: running, Bridge: bridge, Settings: boot.Settings.Listeners, Log: boot.Settings.Log,
		Container: sidecar.ListenersContainerOf(container), SshServer: true,
	})
	return &urEnclaveControl{done: control.done, close: func() {
		unbind()
		control.close()
	}}, nil
}

// startUrEnclaveHarness mounts just the established container socket before starting the agents' container.
func startUrEnclaveHarness(ctx context.Context, boot *urEnclaveBootState, binding *sidecar.EnclaveSshBinding, bridges *urBridgeDaemon, instance string, runtime string, address netip.Addr, readSettings func(context.Context) (*sidecar.EnclaveDaemonSponsorSettings, error), input *sidecar.EnclaveInputWatch) (*sidecar.EnclaveContainer, *sidecar.EnclaveDaemonService, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	containerSettings := *boot.Settings.Enclave.Container
	socketSettings := *containerSettings.Socket
	socketSettings.Path = filepath.Join(runtime, "container", "ur.sock")
	containerSettings.Socket = &socketSettings
	container, err := sidecar.NewEnclaveContainer(&sidecar.EnclaveContainerArgs{
		Settings: &containerSettings, Role: sidecar.EnclaveContainerRoleAgents, Firewall: boot.Firewall, Input: input,
		Clock: boot.Settings.Clock, Log: boot.Settings.Log,
	})
	if err != nil {
		return nil, nil, err
	}
	harness, err := buildUrEnclaveHarness(ctx, boot, binding, container, readSettings, input.Mark)
	if err != nil {
		return nil, nil, err
	}
	handed := false
	defer func() {
		if !handed {
			harness.Close()
		}
	}()
	socket, err := sidecar.NewEnclaveContainerSocket(&sidecar.EnclaveContainerSocketArgs{
		Settings: containerSettings.Socket, Local: boot.Settings.LocalSettings, Ingest: boot.Settings.Ingest,
		Version: sidecar.Version, Container: container, Host: harness.Host, Gateway: harness.Gateway,
		InboxGuard: harness.InboxGuard, Log: boot.Settings.Log,
	})
	if err != nil {
		return nil, nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	listener, err := socket.Listen()
	if err != nil {
		return nil, nil, err
	}
	if err := container.Start(ctx); err != nil {
		listener.Close()
		return nil, nil, err
	}
	supervisorDone, err := container.SupervisorDone()
	var resolver *urEnclaveDns
	if err == nil {
		// the container's one nameserver, at the gateway its veth just took
		resolver, err = startUrEnclaveDns(ctx, boot.Sidecar, bridges, container)
	}
	if err != nil {
		listener.Close()
		stopCtx, cancel := context.WithTimeout(context.Background(), containerSettings.StopTimeout)
		defer cancel()
		return nil, nil, errors.Join(err, container.Stop(stopCtx))
	}
	listeners, err := startUrEnclaveListeners(ctx, boot, bridges, container, instance, runtime)
	if err != nil {
		resolver.close()
		listener.Close()
		stopCtx, cancel := context.WithTimeout(context.Background(), containerSettings.StopTimeout)
		defer cancel()
		return nil, nil, errors.Join(err, container.Stop(stopCtx))
	}
	socketCtx, cancel := context.WithCancel(ctx)
	socketDone := make(chan struct{})
	go func() {
		defer close(socketDone)
		_ = socket.Serve(socketCtx, listener)
	}()
	endNames := startUrEnclaveNames(socketCtx, boot.Sidecar, container, runtime, boot.Settings.Log)
	var service *sidecar.EnclaveDaemonService
	stop := func() {
		cancel()
		listeners.close()
		resolver.close()
		<-socketDone
		endNames()
		harness.Close()
		if service != nil && service.Close != nil {
			service.Close()
		}
		stopCtx, stopCancel := context.WithTimeout(context.Background(), containerSettings.StopTimeout)
		defer stopCancel()
		if err := container.Stop(stopCtx); err != nil {
			boot.Settings.Log.Warningf("[enclave]the agents' container did not stop: %v", err)
		}
	}
	if err := ctx.Err(); err != nil {
		stop()
		return nil, nil, err
	}
	if err := binding.InstallCommands(container, input.Mark); err != nil {
		stop()
		return nil, nil, err
	}
	service, err = harness.Serve(ctx, address)
	if err != nil || service == nil || service.Done == nil || service.Close == nil {
		stop()
		return nil, nil, errors.Join(err, sidecar.ErrEnclaveDaemonUnavailable)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		select {
		case <-supervisorDone:
		case <-socketDone:
		case <-resolver.done:
		case <-listeners.done:
		case <-service.Done:
		case <-socketCtx.Done():
		}
	}()
	handed = true
	dependencies := append([]<-chan struct{}{supervisorDone, service.Done, socketDone, resolver.done, listeners.done}, service.Dependencies...)
	return container, &sidecar.EnclaveDaemonService{
		Done: done, Close: stop, Dependencies: dependencies,
	}, nil
}
