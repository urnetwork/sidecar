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
//	             broker (QD-1703). The measured own-cloud variants use cloud:gcp or cloud:aws only (QD-2183).
//	--evidence   tee, this TEE's own quotes (configfs-tsm, then the guest devices), the default; or none, a room's, whose
//	             provider gives it no TEE interface: its answers carry its keys alone (QD-1632)
//	--scratch    the VM's scratch disk, formatted under dm-integrity and dm-crypt at each incarnation (the settings' by
//	             default), or none, a room's, whose disk is the provider's
//
// The process first takes itself out of core dumps and other users' ptrace, bounds Go's memory by the machine's
// (sidecar.SetEnclaveGoMemoryLimit), and puts the transport mark on every socket connect makes (connect.SetEgressMark),
// which the host firewall's table passes: the evidence route's client dials through connect's strategy, so it carries
// the mark and resolves off the tun as the daemon does. Then the guest (sidecar.EnclaveGuest) runs §11.7's enclave
// side: B, the firewall, the scratch volume, the keys, the evidence long poll, the bundle, and the enrollment, into a
// Sidecar on a memory instance whose keychain never reaches a disk, as an ephemeral daemon's.
//
// What follows enrollment is the daemon's enclave mode's (ENC-M14-15): the overlay address's claim, ur tun up with the
// incarnation's settings, the SSH host key kept in the daemon, EVIDENCE answered through the guest, and the role's
// services. It joins through urEnclaveBootJoin, which cmd_enclave_daemon.go sets in a Linux build with the tag
// ur_enclave, as the enclave image's ur has it. In any other build the boot ends, failed, once enrolled, so no
// incarnation runs half-joined and its device's readiness check fails it at joining's timeout (§11.6).

package cli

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
	"github.com/urnetwork/sidecar/filedoc"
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
	Guest    sidecar.EnclaveEvidenceSource
	// The one follower that authenticated the own-cloud settings exchange.
	Follower *sidecar.SidecarConfigFollower
	Firewall *sidecar.EnclaveHostFirewall
	Settings *sidecar.SidecarSettings
	// Holds the container to an import's scope until its settings say that it is none's (DESIGN-COMPUTE 43.8).
	ImportWrites *sidecar.ProgramImportWritesHolder
	// AuthorityContext keeps the enrolled Sidecar alive for bounded stop cleanup.
	AuthorityContext context.Context
	ReleaseAuthority context.CancelFunc
	// The trusted own-cloud boot path selects OwnerOperated; the broker launch requires its authenticated lifecycle.
	OwnerOperated bool
	Lifecycle     func(context.Context) (protocol.EnclaveState, error)
}

// The daemon's enclave mode's join (ENC-M14-15): claims the overlay address, brings ur tun up, keeps the SSH host key
// and serves the role on state's Sidecar until ctx ends. Nil in a build without the tag ur_enclave, whose boot fails
// once enrolled.
var urEnclaveBootJoin func(ctx context.Context, cli *urCli, state *urEnclaveBootState, joined *sidecar.EnclaveGuestJoined) error

// Builds the incarnation's status reader once B is in and the Sidecar enrolled: its own row, read with the running
// Sidecar's admitted identity over the boot's marked client (QD-1808), since the per-VM token is good only until
// running. The daemon's enclave mode installs it (Sidecar.EnclaveIncarnationLifecycle); nil refuses the boot at its
// start.
var urEnclaveBootManagedLifecycle func(*sidecar.Sidecar, *protocol.EnclaveBootstrap, *http.Client) (func(context.Context) (protocol.EnclaveState, error), error)

// Registers ur enclave boot.
func init() {
	registerUrEnclaveSubcommand(&urEnclaveSubcommand{
		words: []string{"boot"},
		usage: urEnclaveBootUsage,
		run:   runUrEnclaveBoot,
	})
}

// See the file header.
func runUrEnclaveBoot(ctx context.Context, cli *urCli, options docopt.Opts) error {
	cloud, err := urEnclaveCloudSelection(options, os.Environ())
	if err != nil {
		return err
	}
	if cloud == "" && urEnclaveBootManagedLifecycle == nil {
		return fmt.Errorf("%w: the managed boot has no authenticated lifecycle reader", sidecar.ErrEnclaveDaemonUnavailable)
	}
	log := newUrStderrLogger(cli.stderr)
	defer sidecar.SetProcessLogger(log)()
	if err := sidecar.EnclaveGuestHarden(); err != nil {
		return err
	}
	settings, err := urEnclaveBootSettings(cli, log)
	if err != nil {
		return err
	}
	enclaveSettings := settings.Enclave
	sidecar.SetEnclaveGoMemoryLimit(enclaveSettings.Memory, os.Environ(), nil, log)
	guestSettings := enclaveSettings.Guest

	var launch sidecar.EnclaveLaunchSource
	if cloud == "" {
		launch, err = urEnclaveBootLaunch(urOptionString(options, "--launch"), guestSettings)
		if err != nil {
			return err
		}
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
		// a room: no TEE of its own, and no measured image to hold B to (QD-1632)
		quoter = sidecar.EnclaveGuestUnattested{}
	default:
		return fmt.Errorf("--evidence takes %s or %s", urEnclaveBootEvidenceTee, urEnclaveBootEvidenceNone)
	}
	var scratch *sidecar.EnclaveScratchVolume
	if cloud == "" {
		switch device := urOptionString(options, "--scratch"); device {
		case urEnclaveBootScratchNone:
		default:
			scratchSettings := *enclaveSettings.Scratch
			if device != "" {
				scratchSettings.DevicePath = device
			}
			scratch = sidecar.NewEnclaveScratchVolume(&sidecar.EnclaveScratchVolumeArgs{Settings: &scratchSettings, Log: log})
		}

	}

	// every socket connect makes carries the mark the firewall passes, the evidence route's among them
	connect.SetEgressMark(enclaveSettings.Firewall.TransportMark)
	firewall := sidecar.NewEnclaveHostFirewall(&sidecar.EnclaveHostFirewallArgs{Settings: enclaveSettings.Firewall, Log: log})

	// the enrollment's Sidecar, on an instance in memory alone, as an ephemeral daemon's
	authorityCtx, releaseAuthority := context.WithCancel(context.WithoutCancel(ctx))
	releaseOnBootCancellation := context.AfterFunc(ctx, releaseAuthority)
	defer func() {
		releaseOnBootCancellation()
		releaseAuthority()
	}()

	if err := settings.Harness.ReserveEnclaveProfile(); err != nil {
		return err
	}
	settings.FileDocuments = filedoc.NewTools(nil)
	importWrites, err := settings.Program.ReserveProgramImport(settings.ClockOrReal())
	if err != nil {
		return err
	}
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
	if cloud != "" {
		state := &urEnclaveBootState{Instance: instance, Firewall: firewall, Settings: settings, ImportWrites: importWrites,
			AuthorityContext: authorityCtx, ReleaseAuthority: releaseAuthority}
		return runUrEnclaveCloudGuest(ctx, cli, state, &urEnclaveCloudBoot{
			cloud: cloud, image: image, quoter: quoter, keyStore: keyStore, detach: releaseOnBootCancellation,
		})
	}
	strategy := connect.NewClientStrategy(ctx, connect.DefaultClientStrategySettings())
	brokerClient := urEnclaveBootBrokerClient(ctx, strategy, settings.ServiceKeyExchange)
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
		Instance: instance, Sidecar: running, Firewall: firewall, Settings: settings, ImportWrites: importWrites,
		AuthorityContext: authorityCtx, ReleaseAuthority: releaseAuthority,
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
			// the incarnation's own row, read with the identity it has just enrolled (QD-1808)
			lifecycle, err := urEnclaveBootManagedLifecycle(running, joined.Bootstrap, brokerClient)
			if err == nil && lifecycle == nil {
				err = sidecar.ErrEnclaveDaemonUnavailable
			}
			if err != nil {
				clear(joined.SshHostKey)
				return err
			}
			state.Lifecycle = lifecycle
			// The enrolled daemon takes ownership until its lifecycle reader and bounded revoke finish.
			if !releaseOnBootCancellation() {
				clear(joined.SshHostKey)
				return ctx.Err()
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

// The settings the enclave's Sidecar runs with. An enclave takes nothing inbound but over the overlay, a cloud VM's as a
// managed room's (DESIGN-COMPUTE §11.8, D-ENC-22), so it opens no port of its own to the internet.
func urEnclaveBootSettings(cli *urCli, log sidecar.Logger) (*sidecar.SidecarSettings, error) {
	settings := sidecar.DefaultSidecarSettings()
	settings.Instance = cli.instance
	settings.Log = log
	settings.LocalSettings.EgressOnly = true
	// the computer that it runs on stands wherever its provider has it
	settings.DeviceTimeZone = func() string { return "UTC" }
	// its person's templates are installed and checked here, by the same offer as their devices show
	settings.Enclave.Client.Provision = sidecar.EnclaveBrokerProvision
	if err := cli.serviceUrls(settings); err != nil {
		return nil, err
	}
	return settings, nil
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

// The evidence route's client until ctx ends: connect's strategy's dial, so its sockets carry the transport mark and
// its names resolve as the daemon's do, and the strategy's TLS roots and timeouts, never the environment's proxy. The
// broker is a compute host, URnetwork's, so its TLS is §6.9's under serviceKeyExchange (sidecar.NewServiceTransport):
// TLS 1.3, X25519MLKEM768 alone and a chain of RSA or P-384 keys, a broker that falls short reported as UNAVAILABLE
// with the reason (sidecar.ErrServiceTlsUnavailable) and sent nothing.
func urEnclaveBootBrokerClient(ctx context.Context, strategy *connect.ClientStrategy, serviceKeyExchange *sidecar.ServiceKeyExchangeSettings) *http.Client {
	return &http.Client{Transport: sidecar.NewServiceTransport(ctx, strategy, serviceKeyExchange)}
}
