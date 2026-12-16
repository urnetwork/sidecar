// A cloud VM's first start (D-CORE-26, D-TEAM-40): `ur daemon --cloud-boot=gcp|aws` reads the wizard's invite from the
// cloud's metadata (cloud_boot_metadata.go) only while the instance records no network, enrolls with it from memory
// as `ur connect --token` does, and writes the serial record of that first enrollment. Only the enrolling daemon
// may publish it, before it starts accepting commands. The wizard verifies the identity binding and decides
// admission separately, and the daemon serves on enrolled and unadmitted until a member device admits it.

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"path"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	errCloudBootConsoleIdentity = errors.New("cloud boot requires the first enrollment bound to its invite")
	errCloudBootConsoleDevice   = errors.New("cloud boot requires a serial device")
	errCloudBootConsoleWrite    = errors.New("could not write the cloud boot record")
	errCloudBootConsoleClaimed  = errors.New("the cloud boot record was already attempted")

	errCloudBootHost      = errors.New("--cloud-boot runs only on a cloud VM's Linux image, which has a serial console")
	errCloudBootEphemeral = errors.New("--cloud-boot keeps its state on disk and never idles out: it takes neither --ephemeral nor --auto-spawned")
	errCloudBootListen    = errors.New("--cloud-boot needs --listen naming loopback addresses alone")
	errCloudBootRoot      = errors.New("--cloud-boot runs as an unprivileged user, never as root")
	errCloudBootReady     = errors.New("the daemon's sidecar did not stand ready to enroll")
)

// A first start's bounds: the metadata exchange's and the serial record's.
type cloudBootSettings struct {
	Metadata *cloudBootMetadataSettings
	Console  *cloudBootConsoleSettings
	// How long the first start waits, before it reads the metadata, for the Sidecar its enrollment takes to read the
	// instance's keychain and stand unenrolled: 30 s. Non-positive refuses the start.
	ReadyWait time.Duration
}

// The metadata's and the console's defaults.
func defaultCloudBootSettings() *cloudBootSettings {
	return &cloudBootSettings{
		Metadata:  defaultCloudBootMetadataSettings(),
		Console:   defaultCloudBootConsoleSettings(),
		ReadyWait: 30 * time.Second,
	}
}

// What a first start reads and writes through: the metadata service's transport, nil for a direct connection, and the
// serial port's write, nil on a host with none. A test stands its fake VM's in (sidecartest.FakeCloudVm).
type cloudBootHost struct {
	Transport http.RoundTripper
	Write     func(device string, line []byte) (int, error)
}

// The cloud --cloud-boot names, or empty without it. A VM's daemon keeps its state on disk, never idles out, binds its
// local services to loopback alone and runs as an unprivileged user (D-CORE-26), so the option refuses anything else
// before the daemon starts, as it refuses a host with no serial port to write the record to. euid is the process's.
func urCloudBootProvider(options docopt.Opts, euid int, serialWrite func(string, []byte) (int, error)) (cloudBootProvider, error) {
	if options["--cloud-boot"] == nil {
		return "", nil
	}
	value, _ := options.String("--cloud-boot")
	provider := cloudBootProvider(value)
	if provider != cloudBootGcp && provider != cloudBootAws {
		return "", errCloudBootMetadataProvider
	}
	if serialWrite == nil {
		return "", errCloudBootHost
	}
	ephemeral, _ := options.Bool("--ephemeral")
	autoSpawned, _ := options.Bool("--auto-spawned")
	if ephemeral || autoSpawned {
		return "", errCloudBootEphemeral
	}
	listen, _ := options["--listen"].([]string)
	if len(listen) == 0 {
		return "", errCloudBootListen
	}
	for _, each := range listen {
		address, err := netip.ParseAddr(each)
		if err != nil || !address.IsLoopback() {
			return "", errCloudBootListen
		}
	}
	if euid == 0 {
		return "", errCloudBootRoot
	}
	return provider, nil
}

// The first start: with no network recorded, reads the invite from provider's metadata, enrolls with it from memory as
// `ur connect --token` does (urDaemonNetwork.enroll, which spends and erases the key), and writes the serial record of
// that enrollment; with one recorded, reads nothing, so the metadata is never read again once the VM has enrolled,
// while a start that ended before enrolling reads it anew and so takes an invite the wizard replaced. Answers whether
// this start enrolled. An error before enrolling leaves no state; one from the record leaves the VM enrolled and
// unadmitted with nothing for the wizard to match, which the wizard reports, and no later start writes it again.
func (self *urDaemonNetwork) cloudBoot(ctx context.Context, provider cloudBootProvider, settings *cloudBootSettings, host *cloudBootHost) (bool, error) {
	if self == nil || self.instance == nil || host == nil || host.Write == nil {
		return false, errCloudBootHost
	}
	if settings == nil {
		settings = defaultCloudBootSettings()
	}
	if 0 < len(self.instance.Networks()) {
		return false, nil
	}
	if self.start == nil {
		return false, fmt.Errorf("no sidecar runs: %s", self.noSidecar)
	}
	// the invite is read only once the Sidecar the enrollment takes can spend it
	further, err := self.furtherSidecar()
	if err != nil {
		return false, err
	}
	if err := awaitCloudBootUnenrolled(ctx, further, settings.ReadyWait); err != nil {
		return false, err
	}
	invite, err := readCloudBootMetadataInvite(ctx, provider, settings.Metadata, host.Transport)
	if err != nil {
		return false, err
	}
	// the enrollment erases the bearer on every path; erased here as well, the anchor kept for the record's check
	_, err = self.enroll(ctx, invite.credential, "")
	invite.credential.Erase()
	if err != nil {
		return false, err
	}
	return true, self.reportCloudBoot(ctx, invite, settings.Console, host.Write)
}

// Waits, at most wait, for the Sidecar an enrollment takes to stand unenrolled, opening U by the key store's wrap when
// it is still locked, as the daemon's unlock does for its hosted Sidecars: a VM keeps U under its key file (§5.9) and
// no person types a pass there, so a pass the instance needs ends the start.
func awaitCloudBootUnenrolled(ctx context.Context, further *sidecar.Sidecar, wait time.Duration) error {
	if wait <= 0 {
		return errCloudBootReady
	}
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	changed := make(chan struct{}, 1)
	remove := further.AddEventCallback(func(event sidecar.SidecarEvent) {
		if event.Kind == sidecar.SidecarEventState {
			select {
			case changed <- struct{}{}:
			default:
			}
		}
	})
	defer remove()
	unlocked := false
	for {
		switch state := further.Status().State; state {
		case sidecar.SidecarStateUnenrolled:
			return nil
		case sidecar.SidecarStateLocked:
			if !unlocked {
				unlocked = true
				if err := further.Unlock(nil); err != nil {
					return fmt.Errorf("%w: %w", errCloudBootReady, err)
				}
				continue
			}
		case "":
		default:
			return fmt.Errorf("%w: it is %s", errCloudBootReady, state)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%w: %w", errCloudBootReady, ctx.Err())
		case <-changed:
		}
	}
}

// The first-start caller has just enrolled the invite through the daemon. Resolve that single
// hosted Sidecar, without starting another one or reading metadata again.
func (self *urDaemonNetwork) reportCloudBoot(ctx context.Context, invite *cloudBootMetadataInvite, settings *cloudBootConsoleSettings,
	write func(string, []byte) (int, error)) error {
	if self == nil || self.instance == nil {
		return errCloudBootConsoleIdentity
	}
	records := self.instance.Networks()
	hosted := self.hosted()
	if len(records) != 1 || len(hosted) != 1 || records[0].NetworkId != hosted[0].NetworkId || hosted[0].Sidecar == nil {
		return errCloudBootConsoleIdentity
	}
	return invite.writeCloudBootConsole(ctx, hosted[0].Sidecar, records[0], settings, write)
}

// The daemon's first start on a cloud VM, before it serves. A failure before enrolling ends the daemon, so its unit
// starts it again and that start reads the metadata anew; once enrolled it serves on, a failed record logged.
func runUrCloudBoot(ctx context.Context, network *urDaemonNetwork, provider cloudBootProvider, settings *cloudBootSettings,
	host *cloudBootHost, log sidecar.Logger) error {
	enrolled, err := network.cloudBoot(ctx, provider, settings, host)
	switch {
	case !enrolled && err != nil:
		return fmt.Errorf("cloud boot: %w", err)
	case err != nil:
		log.Warningf("[ur]cloud boot: enrolled, and no boot record was written: %s", err)
	case enrolled:
		log.Infof("[ur]cloud boot: enrolled from the %s invite and wrote the boot record", provider)
	}
	return nil
}

// The image names its serial port. Only a direct entry in /dev is accepted.
type cloudBootConsoleSettings struct {
	DevicePath string
	// Bound on the run loop adopting the persisted identity. Non-positive refuses the write.
	IdentityWait time.Duration
}

// The first serial port on the standard Linux image.
func defaultCloudBootConsoleSettings() *cloudBootConsoleSettings {
	return &cloudBootConsoleSettings{
		DevicePath:   "/dev/ttyS0",
		IdentityWait: 30 * time.Second,
	}
}

// The public identity and lifecycle of the daemon's newly enrolled Sidecar.
type cloudBootConsoleTarget interface {
	AddEventCallback(sidecar.SidecarEventFunction) func()
	Status() sidecar.SidecarStatus
	Identity() *sidecar.SidecarIdentity
	Anchor() (*sidecar.SidecarAnchor, error)
	Admitted() bool
}

// The parser takes the id without dashes and the ungrouped digits returned by SafetyNumber.
func cloudBootConsoleLine(id sidecar.Id, safety string) []byte {
	return []byte("ur-cloud-v1 boot sidecar_id=" + hex.EncodeToString(id[:]) + " safety=" + safety + "\n")
}

// Called after a successful enrollment has erased the bearer. Require the persisted invite anchor,
// including its head, and derive both fields from the same identity snapshot.
func (self *cloudBootMetadataInvite) writeCloudBootConsole(ctx context.Context, target cloudBootConsoleTarget, record sidecar.SidecarNetworkRecord,
	settings *cloudBootConsoleSettings, write func(string, []byte) (int, error)) error {
	if self == nil || self.credential == nil || self.credential.AuthKey != "" || self.credential.Anchor == nil || target == nil {
		return errCloudBootConsoleIdentity
	}
	if self.consoleClaimed.Load() {
		return errCloudBootConsoleClaimed
	}
	if settings == nil {
		settings = defaultCloudBootConsoleSettings()
	}
	device := settings.DevicePath
	if settings.IdentityWait <= 0 || write == nil || path.Dir(device) != "/dev" ||
		path.Clean(device) != device || strings.ContainsRune(device, 0) {
		return errCloudBootConsoleDevice
	}

	if record.Generation != 1 || record.Child || record.ReplaceRequired || record.ParentClientId != (sidecar.Id{}) ||
		record.SidecarId == (sidecar.Id{}) || record.NetworkId == (sidecar.Id{}) || record.ClientId == (sidecar.Id{}) {
		return errCloudBootConsoleIdentity
	}

	// Enroll wakes the run loop after persisting the record. Subscribe before checking to catch
	// that transition even when it races the first status read. An offline client suffices.
	ctx, cancel := context.WithTimeout(ctx, settings.IdentityWait)
	defer cancel()
	changed := make(chan struct{}, 1)
	remove := target.AddEventCallback(func(event sidecar.SidecarEvent) {
		if event.Kind == sidecar.SidecarEventState {
			select {
			case changed <- struct{}{}:
			default:
			}
		}
	})
	defer remove()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		status := target.Status()
		if status.State == sidecar.SidecarStateOffline || status.State == sidecar.SidecarStateOnline {
			if status.Generation != record.Generation {
				return errCloudBootConsoleIdentity
			}
			break
		}
		if status.State != sidecar.SidecarStateUnenrolled || status.Reason != "" {
			return errCloudBootConsoleIdentity
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-changed:
		}
	}
	identity := target.Identity()
	// the key's hash takes any bytes, so its length is checked here (bridge.SigningKeyHash)
	if identity == nil || identity.Generation != record.Generation || identity.SidecarId != record.SidecarId ||
		identity.NetworkId != record.NetworkId || identity.ClientId != record.ClientId ||
		len(identity.IdentityPublicKey) != bridge.SigningPublicKeySize {
		return errCloudBootConsoleIdentity
	}
	pin := self.credential.Anchor
	anchor, err := target.Anchor()
	if err != nil || anchor == nil || anchor.Head == nil || anchor.Source != sidecar.SidecarAnchorInvite ||
		!bytes.Equal(anchor.GenesisSha256, pin.GenesisSha256) || pin.HeadVersion == 0 ||
		anchor.Head.GetVersion() != pin.HeadVersion || len(pin.HeadChain) != sha256.Size ||
		!bytes.Equal(anchor.Head.GetChain(), pin.HeadChain) {
		return errCloudBootConsoleIdentity
	}
	// The wizard's admitter hashes the binding's key the same way (OpenCloudIndexerAdmission).
	safety, err := sidecar.SafetyNumber(anchor.GenesisSha256, bridge.SigningKeyHash(identity.IdentityPublicKey))
	if err != nil {
		return errCloudBootConsoleIdentity
	}

	status := target.Status()
	if status.Generation != record.Generation || target.Admitted() ||
		(status.State != sidecar.SidecarStateOffline && status.State != sidecar.SidecarStateOnline) {
		return errCloudBootConsoleIdentity
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	line := cloudBootConsoleLine(identity.SidecarId, safety)
	if !self.consoleClaimed.CompareAndSwap(false, true) {
		return errCloudBootConsoleClaimed
	}
	if count, err := write(device, line); err != nil || count != len(line) {
		return errCloudBootConsoleWrite
	}
	return nil
}
