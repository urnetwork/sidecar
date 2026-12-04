//go:build linux && ur_enclave

// ur enclave boot (DESIGN-COMPUTE §11.5, §11.7, §11.8, §11.9; R-ENC-2, R-ENC-3, R-ENC-6; ENC-M14-10, ENC-M14-11): the
// enclave build's first service, its measured init, which ur-enclave's unit runs as root (ENC-M14-16) and nothing else
// runs before:
//
//	ur enclave boot [--launch=<source>] [--evidence=<source>] [--scratch=<device>]
//
//	--launch     where B and the per-VM token come from: dir:<path>, the launch directory the image mounts from the
//	             provider's launch input (the settings' by default), or env, a room's environment (Cathedral as
//	             offered), which carries the token with the enclave's id and broker's url, B then coming from the
//	             broker (QD-1703)
//	--evidence   tee, this TEE's own quotes (configfs-tsm, then the guest devices), the default; or none, a room's, whose
//	             provider gives it no TEE interface: its answers carry its keys alone (CO-54)
//	--scratch    the VM's scratch disk, formatted under dm-integrity and dm-crypt at each incarnation (the settings' by
//	             default), or none, a room's, whose disk is the provider's
//
// The process first takes itself out of core dumps and other users' ptrace, and puts the transport mark on every socket
// connect makes (connect.SetEgressMark), which the host firewall's table passes: the evidence route's client dials
// through connect's strategy, so it carries the mark and resolves off the tun as the daemon does. Then the guest
// (sidecar.EnclaveGuest) runs §11.7's enclave side: B, the firewall, the scratch volume, the keys, the evidence long
// poll, the bundle, and the enrollment, into a Sidecar on a memory instance whose keychain never reaches a disk, as an
// ephemeral daemon's.
//
// What follows enrollment is the daemon's enclave mode's (ENC-M14-15): the overlay address's claim, ur tun up with the
// incarnation's settings, the SSH host key kept in the daemon, EVIDENCE answered through the guest, and the role's
// services. It joins through urEnclaveBootJoin, which that task sets; until it does, the boot ends, failed, once
// enrolled, so no incarnation runs half-joined and its device's readiness check fails it at joining's timeout (§11.6).

package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// The launch and evidence sources' words, and the scratch's none: identifiers of the command line's.
const (
	urEnclaveBootLaunchDirPrefix = "dir:"
	urEnclaveBootLaunchEnv       = "env"
	urEnclaveBootEvidenceTee     = "tee"
	urEnclaveBootEvidenceNone    = "none"
	urEnclaveBootScratchNone     = "none"
)

// What the boot hands the daemon's enclave mode once enrolled: the memory instance and the Sidecar on it, the guest,
// whose Evidence answers EVIDENCE, the host firewall, whose table the egress plan switches, and the settings.
type urEnclaveBootState struct {
	Instance *sidecar.SidecarInstance
	Sidecar  *sidecar.Sidecar
	Guest    *sidecar.EnclaveGuest
	Firewall *sidecar.EnclaveHostFirewall
	Settings *sidecar.SidecarSettings
	// AuthorityContext keeps the enrolled Sidecar alive for bounded stop cleanup.
	AuthorityContext context.Context
	// The trusted own-cloud boot path selects OwnerOperated; the broker launch requires its authenticated lifecycle.
	OwnerOperated bool
	Lifecycle     func(context.Context) (protocol.EnclaveState, error)
}

// The daemon's enclave mode's join (ENC-M14-15): claims the overlay address, brings ur tun up, keeps the SSH host key
// and serves the role on state's Sidecar until ctx ends. Nil until that task sets it, and the boot then fails once
// enrolled.
var urEnclaveBootJoin func(ctx context.Context, cli *urCli, state *urEnclaveBootState, joined *sidecar.EnclaveGuestJoined) error

// urEnclaveBootManagedLifecycle is installed by the broker lifecycle integration. It constructs the status
// reader for the same target and per-VM credential as this boot's evidence exchange.
var urEnclaveBootManagedLifecycle func(*sidecar.EnclaveGuestBrokerTarget, []byte, *http.Client) (func(context.Context) (protocol.EnclaveState, error), error)

// Registers ur enclave boot.
func init() {
	registerUrEnclaveSubcommand(&urEnclaveSubcommand{
		words: []string{"boot"},
		usage: "  ur enclave boot [--launch=<source>] [--evidence=<source>] [--scratch=<device>]",
		run:   runUrEnclaveBoot,
	})
}

// See the file header.
func runUrEnclaveBoot(ctx context.Context, cli *urCli, options docopt.Opts) error {
	if urEnclaveBootManagedLifecycle == nil {
		return fmt.Errorf("%w: the managed boot has no authenticated lifecycle reader", sidecar.ErrEnclaveDaemonUnavailable)
	}
	log := newUrStderrLogger(cli.stderr)
	if err := sidecar.EnclaveGuestHarden(); err != nil {
		return err
	}
	settings := sidecar.DefaultSidecarSettings()
	settings.Instance = cli.instance
	settings.Log = log
	if err := cli.serviceUrls(settings); err != nil {
		return err
	}
	enclaveSettings := settings.Enclave
	guestSettings := enclaveSettings.Guest

	launch, err := urEnclaveBootLaunch(urOptionString(options, "--launch"), guestSettings)
	if err != nil {
		return err
	}
	var quoter sidecar.EnclaveGuestQuoter
	var image *sidecar.EnclaveGuestImage
	switch evidence := urOptionString(options, "--evidence"); evidence {
	case "", urEnclaveBootEvidenceTee:
		if quoter, err = sidecar.EnclaveGuestBuildQuoter(guestSettings); err != nil {
			return err
		}
		// what was measured with the image names the B it boots (EPC-1's first form)
		if image, err = sidecar.EnclaveGuestImageOf(sidecar.Version); err != nil {
			return err
		}
	case urEnclaveBootEvidenceNone:
		// a room: no TEE of its own, and no measured image to hold B to (CO-54)
		quoter = sidecar.EnclaveGuestUnattested{}
	default:
		return fmt.Errorf("--evidence takes %s or %s", urEnclaveBootEvidenceTee, urEnclaveBootEvidenceNone)
	}
	var scratch *sidecar.EnclaveScratchVolume
	switch device := urOptionString(options, "--scratch"); device {
	case urEnclaveBootScratchNone:
	default:
		scratchSettings := *enclaveSettings.Scratch
		if device != "" {
			scratchSettings.DevicePath = device
		}
		scratch = sidecar.NewEnclaveScratchVolume(&sidecar.EnclaveScratchVolumeArgs{Settings: &scratchSettings, Log: log})
	}

	// every socket connect makes carries the mark the firewall passes, the evidence route's among them
	connect.SetEgressMark(enclaveSettings.Firewall.TransportMark)
	strategy := connect.NewClientStrategy(ctx, connect.DefaultClientStrategySettings())
	brokerClient := urEnclaveBootBrokerClient(strategy)
	firewall := sidecar.NewEnclaveHostFirewall(&sidecar.EnclaveHostFirewallArgs{Settings: enclaveSettings.Firewall, Log: log})

	// the enrollment's Sidecar, on an instance in memory alone, as an ephemeral daemon's
	authorityCtx, releaseAuthority := context.WithCancel(context.WithoutCancel(ctx))
	authorityDone := make(chan struct{})
	stopAuthorityTimeout := context.AfterFunc(ctx, func() {
		defer close(authorityDone)
		// Work still follows ctx. Keep only the enrolled client and its config authority while a witnessed stop posts.
		timeoutCtx, cancel := context.WithTimeout(authorityCtx, sidecar.DefaultEnclaveDaemonSettings().StopTimeout)
		defer cancel()
		<-timeoutCtx.Done()
		releaseAuthority()
	})
	defer func() {
		releaseAuthority()
		if !stopAuthorityTimeout() {
			<-authorityDone
		}
	}()

	keyStore := sidecar.NewSidecarMemoryKeyStore()
	instance, err := sidecar.NewSidecarInstance(authorityCtx, &sidecar.SidecarInstanceArgs{
		Backend:  sidecar.NewSidecarMemoryBackend(),
		KeyStore: keyStore,
		Settings: settings,
	})
	if err != nil {
		return err
	}
	defer instance.Close()
	if err := instance.Unlock(nil); err != nil {
		return err
	}
	running, err := sidecar.NewSidecar(authorityCtx, &urSidecarHost{store: instance.Store(nil), keyStore: keyStore}, nil, settings)
	if err != nil {
		return err
	}
	defer func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), cli.settings.CloseTimeout)
		defer cancel()
		running.CloseAndWait(closeCtx)
	}()

	state := &urEnclaveBootState{
		Instance: instance, Sidecar: running, Firewall: firewall, Settings: settings,
		AuthorityContext: authorityCtx,
	}
	guest, err := sidecar.NewEnclaveGuest(&sidecar.EnclaveGuestArgs{
		Settings: guestSettings,
		Image:    image,
		Launch:   launch,
		Quoter:   quoter,
		Broker: func(target *sidecar.EnclaveGuestBrokerTarget, vmToken []byte) (sidecar.EnclaveGuestBroker, error) {
			broker, err := sidecar.NewEnclaveGuestBrokerHttp(target, vmToken, brokerClient, guestSettings)
			if err != nil {
				return nil, err
			}
			state.Lifecycle, err = urEnclaveBootManagedLifecycle(target, vmToken, brokerClient)
			if err != nil {
				return nil, err
			}
			if state.Lifecycle == nil {
				return nil, sidecar.ErrEnclaveDaemonUnavailable
			}
			return broker, nil
		},
		Firewall:     firewall,
		TunInterface: urTunDeviceName(cli.instance, defaultUrTunSettings().DeviceNameByteCount),
		Scratch:      scratch,
		Enroll:       running.Enroll,
		Join: func(ctx context.Context, joined *sidecar.EnclaveGuestJoined) error {
			if urEnclaveBootJoin == nil {
				return errors.New("the daemon's enclave mode is not built (ENC-M14-15), so nothing joins the network")
			}
			return urEnclaveBootJoin(ctx, cli, state, joined)
		},
		Log: log,
	})
	if err != nil {
		return err
	}
	state.Guest = guest
	return guest.Boot(ctx)
}

// The launch source --launch names: dir:<path>, env, or by default the settings' directory.
func urEnclaveBootLaunch(source string, settings *sidecar.EnclaveGuestSettings) (sidecar.EnclaveLaunchSource, error) {
	switch {
	case source == "":
		return &sidecar.EnclaveLaunchDirectory{Path: settings.LaunchPath, Settings: settings}, nil
	case source == urEnclaveBootLaunchEnv:
		environ := os.Environ()
		// read once: nothing the daemon starts inherits the token or the enclave's id
		for _, variable := range environ {
			if name, _, _ := strings.Cut(variable, "="); strings.HasPrefix(name, sidecar.EnclaveLaunchVariablePrefix) {
				if err := os.Unsetenv(name); err != nil {
					return nil, err
				}
			}
		}
		return &sidecar.EnclaveLaunchEnvironment{Environ: environ, Settings: settings}, nil
	case strings.HasPrefix(source, urEnclaveBootLaunchDirPrefix) && len(source) > len(urEnclaveBootLaunchDirPrefix):
		return &sidecar.EnclaveLaunchDirectory{Path: strings.TrimPrefix(source, urEnclaveBootLaunchDirPrefix), Settings: settings}, nil
	}
	return nil, fmt.Errorf("--launch takes %s<path> or %s", urEnclaveBootLaunchDirPrefix, urEnclaveBootLaunchEnv)
}

// The evidence route's client: connect's strategy's dial, so its sockets carry the transport mark and its names
// resolve as the daemon's do, and the strategy's TLS roots and timeouts, never the environment's proxy.
func urEnclaveBootBrokerClient(strategy *connect.ClientStrategy) *http.Client {
	connectSettings := strategy.ConnectSettings()
	transport := &http.Transport{
		Proxy:               nil,
		DialContext:         connectSettings.DialContext,
		TLSHandshakeTimeout: connectSettings.TlsTimeout,
		IdleConnTimeout:     connectSettings.IdleConnTimeout,
		ForceAttemptHTTP2:   true,
	}
	if connectSettings.TlsConfig != nil {
		transport.TLSClientConfig = connectSettings.TlsConfig.Clone()
	}
	return &http.Client{Transport: transport}
}
