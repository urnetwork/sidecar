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
	// the incarnation's own row, read with its admitted identity over the boot's marked client (QD-1808)
	urEnclaveBootManagedLifecycle = (*sidecar.Sidecar).EnclaveIncarnationLifecycle
}

// runUrEnclaveDaemon takes over after enrollment and keeps everything under the private, volatile runtime directory.
func runUrEnclaveDaemon(ctx context.Context, cli *urCli, boot *urEnclaveBootState, joined *sidecar.EnclaveGuestJoined) error {
	defer clear(joined.SshHostKey)
	if boot.Guest == nil || boot.AuthorityContext == nil || boot.ReleaseAuthority == nil || boot.OwnerOperated == (boot.Lifecycle != nil) {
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

	// what the mode turns on and off beside the bridge and its tun
	destination := running.NewEnclaveEgressDestination(ctx, boot.Settings.Enclave.Egress)
	defer destination.Close()
	resolver := sidecar.NewEnclaveDnsUpstream(nil)
	defer resolver.SetOn(false)
	egressTun := &urEnclaveEgressTun{
		destination: destination, resolver: resolver, forward: func(tunInterface string, direct bool) error {
			return sidecar.EnclaveEgressForward(boot.Settings.Enclave.Egress, tunInterface, direct)
		},
	}
	// Install the plan before following config. Both roles then refuse fetches until a mode with an internet is applied.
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
	}

	bridgeArgs := urBridgeDaemonArgsOf(cli.instance, boot.Settings.Log)
	bridgeArgs.Build = func(ctx context.Context, networkId sidecar.Id, running *sidecar.Sidecar) (*urBridgeNetwork, error) {
		client := follower.Client()
		if client == nil || client.Fork() != nil {
			return nil, errUrBridgeNotFollowing
		}
		wire, err := newUrBridgeWire(ctx, &urBridgeWireArgs{
			NetworkId: networkId, Sidecar: running, Config: client, Heads: follower.Heads(),
			Rows: follower.Rows(), RepoKeyAt: follower.RepoKeyAt, AclLocal: follower.AclLocal,
			StateDirectory: runtime, SidecarSettings: boot.Settings, Log: boot.Settings.Log, EnclaveSsh: sshBinding.Endpoint(),
			EnclaveEgressNone: true, EnclaveResolver: resolver.Exchange, EnclaveDestination: destination,
		})
		if err != nil {
			return nil, err
		}
		// auto's replies are written into the tun as every link's are, and dropped while there is none
		destination.SetReceive(wire.host.received)
		return wire.network(), nil
	}
	bridgeCtx, cancelBridge := context.WithCancel(ctx)
	defer cancelBridge()
	bridges := newUrBridgeDaemon(bridgeCtx, bridgeArgs)
	defer bridges.close()
	egressTun.tunUp = func(change *urTunChoiceChange) (*urTunStatus, error) {
		return bridges.tunUp(networkId, running, change)
	}
	egressTun.bridge = func() (urEnclaveEgressBridge, error) {
		network, err := bridges.bridgeNetwork(networkId, running)
		if err != nil {
			return nil, err
		}
		bridge, ok := network.bridge.(urEnclaveEgressBridge)
		if !ok {
			return nil, errUrBridgeUnwired
		}
		return bridge, nil
	}
	// an indexer reads no vault of its sponsor's, so it keeps the mode that it was made with, and never direct
	var readSettings func(context.Context) (*sidecar.EnclaveDaemonSponsorSettings, error)
	if bootstrap.GetRole() == protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS {
		if readSettings, err = running.EnclaveDaemonSponsorReader(enclaveId, joined.SidecarId); err != nil {
			return err
		}
	}
	// what follows the egress mode ends before the bridge that it changes
	var egressDone <-chan struct{}
	defer func() {
		cancelBridge()
		if egressDone != nil {
			<-egressDone
		}
	}()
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
			// closed as a whole before the mode in force is read, which the agents start under
			if err := egress.Apply(ctx, &sidecar.EnclaveEgressState{Mode: sidecar.EnclaveEgressNone}); err != nil {
				return netip.Addr{}, err
			}
			follow := &sidecar.EnclaveEgressFollowArgs{
				EnclaveId: enclaveId, IncarnationId: joined.SidecarId, Plan: egress, Specs: filer.EgressSpecs,
				Stands:   func(mode sidecar.EnclaveEgressMode) bool { return urEnclaveEgressStands(bridges.tunStatus(), mode) },
				Settings: boot.Settings.Enclave.Egress, Clock: boot.Settings.Clock, Log: boot.Settings.Log,
			}
			follow.File = func(ctx context.Context) (*sidecar.EnclaveSettingsFile, error) {
				if readSettings == nil {
					return sidecar.EnclaveIndexerEgressFile(joined, boot.Settings.Enclave)
				}
				sponsor, err := readSettings(ctx)
				if err != nil {
					return nil, err
				}
				return sponsor.Enclave, nil
			}
			if egressDone, err = sidecar.FollowEnclaveEgress(bridgeCtx, follow); err != nil {
				return netip.Addr{}, err
			}
			stopJoinCancellation()
			if err := ctx.Err(); err != nil {
				return netip.Addr{}, err
			}
			return address, nil
		},
		Quote: boot.Guest.Evidence, AuthorizeEvidence: running.EnclaveEvidencePeer, Logout: running.Logout,
		AttachEvidence: func(evidence *sidecar.EnclaveEvidenceServer) (func(), error) {
			return running.AddComponent(evidence)
		},
	}
	var daemon *sidecar.EnclaveDaemon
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
				service, err := startUrEnclaveHarness(ctx, boot, sshBinding, runtime, address, readSettings, urEnclaveContainerDns(bridges), func() {
					firewall, err := boot.Firewall.Installed()
					if err != nil || firewall.Mode == sidecar.EnclaveEgressNone {
						daemon.MarkTaintedInput(sidecar.EnclaveEgressNone)
					}
				})
				if err != nil {
					return nil, err
				}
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
			TakeOverCards: sshBinding.TakeOverCards,
		}
	}
	bindUrEnclaveIndexer(args, running)
	daemon, err = sidecar.NewEnclaveDaemon(args)
	if err != nil {
		return err
	}
	return daemon.Run(ctx)
}

// joinUrEnclaveNetwork checks the boot's own admission and only files that sidecar's address. The answer's filer reads the
// network's egress rows.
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
	// The tun comes up closed, as the measured init's firewall is; the enclave's own mode is applied after it.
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

// startUrEnclaveHarness mounts just the established container socket before starting the agents' container.
func startUrEnclaveHarness(ctx context.Context, boot *urEnclaveBootState, binding *sidecar.EnclaveSshBinding, runtime string, address netip.Addr, readSettings func(context.Context) (*sidecar.EnclaveDaemonSponsorSettings, error), answerDns sidecar.EnclaveContainerDnsAnswer, markTaintedInput func()) (*sidecar.EnclaveDaemonService, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	containerSettings := *boot.Settings.Enclave.Container
	socketSettings := *containerSettings.Socket
	socketSettings.Path = filepath.Join(runtime, "container", "ur.sock")
	containerSettings.Socket = &socketSettings
	container, err := sidecar.NewEnclaveContainer(&sidecar.EnclaveContainerArgs{
		Settings: &containerSettings, Role: sidecar.EnclaveContainerRoleAgents, Firewall: boot.Firewall,
		Clock: boot.Settings.Clock, Log: boot.Settings.Log,
	})
	if err != nil {
		return nil, err
	}
	harness, err := buildUrEnclaveHarness(ctx, boot, binding, container, readSettings, markTaintedInput)
	if err != nil {
		return nil, err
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
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	listener, err := socket.Listen()
	if err != nil {
		return nil, err
	}
	if err := container.Start(ctx); err != nil {
		listener.Close()
		return nil, err
	}
	supervisorDone, err := container.SupervisorDone()
	if err != nil {
		listener.Close()
		stopCtx, cancel := context.WithTimeout(context.Background(), containerSettings.StopTimeout)
		defer cancel()
		return nil, errors.Join(err, container.Stop(stopCtx))
	}
	socketCtx, cancel := context.WithCancel(ctx)
	dnsDone, err := container.ServeDns(socketCtx, nil, answerDns)
	if err != nil {
		cancel()
		listener.Close()
		stopCtx, stopCancel := context.WithTimeout(context.Background(), containerSettings.StopTimeout)
		defer stopCancel()
		return nil, errors.Join(err, container.Stop(stopCtx))
	}
	socketDone := make(chan struct{})
	go func() {
		defer close(socketDone)
		_ = socket.Serve(socketCtx, listener)
	}()
	endNames := startUrEnclaveNames(socketCtx, boot.Sidecar, container, runtime, boot.Settings.Log)
	var service *sidecar.EnclaveDaemonService
	stop := func() {
		cancel()
		<-socketDone
		<-dnsDone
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
		return nil, err
	}
	if err := binding.InstallCommands(container, markTaintedInput); err != nil {
		stop()
		return nil, err
	}
	service, err = harness.Serve(ctx, address)
	if err != nil || service == nil || service.Done == nil || service.Close == nil {
		stop()
		return nil, errors.Join(err, sidecar.ErrEnclaveDaemonUnavailable)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		select {
		case <-supervisorDone:
		case <-socketDone:
		case <-dnsDone:
		case <-service.Done:
		case <-socketCtx.Done():
		}
	}()
	handed = true
	dependencies := append([]<-chan struct{}{supervisorDone, service.Done, socketDone, dnsDone}, service.Dependencies...)
	return &sidecar.EnclaveDaemonService{
		Done: done, Close: stop, Dependencies: dependencies,
	}, nil
}
