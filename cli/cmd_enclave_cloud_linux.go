//go:build linux && ur_enclave

// The measured own-cloud command has no broker dependencies. Its two
// public records go to the same image-selected serial terminal only.
package cli

import (
	"context"
	"net"
	"syscall"
	"time"

	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/linuxtpm"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// These resources belong to the measured boot, before any launch read.
type urEnclaveCloudBoot struct {
	cloud    string
	image    *sidecar.EnclaveGuestImage
	quoter   sidecar.EnclaveGuestQuoter
	keyStore sidecar.SidecarKeyStore
	detach   func() bool
}

// Set the same transport mark as the rest of the daemon. Failure to
// install it is final, even if the VM would permit an unmarked dial.
func urEnclaveMarkedMetadata(mark uint32) func(context.Context, string, string) (net.Conn, error) {
	if mark == 0 {
		return nil
	}
	dialer := &net.Dialer{Control: func(_, _ string, conn syscall.RawConn) error {
		var markErr error
		if err := conn.Control(func(fd uintptr) { markErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(mark)) }); err != nil {
			return err
		}
		return markErr
	}}
	return dialer.DialContext
}

// Serialize to a real terminal without following links. Wait for
// writability within one budget, then send only an unsent suffix.
func writeUrEnclaveSerial(ctx context.Context, device string, record []byte) (int, error) {
	settings := defaultCloudBootConsoleSettings()
	if ctx.Err() != nil || device != settings.DevicePath || len(record) == 0 {
		return 0, errCloudBootConsoleWrite
	}
	ctx, cancel := context.WithTimeout(ctx, settings.IdentityWait)
	defer cancel()
	fd, err := unix.Open(device, unix.O_WRONLY|unix.O_NOCTTY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return 0, errCloudBootConsoleWrite
	}
	if _, err := unix.IoctlGetTermios(fd, unix.TCGETS); err != nil {
		unix.Close(fd)
		return 0, errCloudBootConsoleWrite
	}
	deadline, _ := ctx.Deadline()
	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLOUT}}
	count, err := writeUrEnclaveRecord(ctx, record, func(ctx context.Context, remaining []byte) (int, error) {
		for ctx.Err() == nil {
			left := time.Until(deadline)
			if left <= 0 {
				break
			}
			n, err := unix.Poll(poll, int((left+time.Millisecond-1)/time.Millisecond))
			if err == unix.EINTR {
				continue
			}
			if err != nil || n != 1 || poll[0].Revents != unix.POLLOUT || ctx.Err() != nil || time.Until(deadline) <= 0 {
				break
			}
			return unix.Write(fd, remaining)
		}
		return 0, errCloudBootConsoleWrite
	})
	if unix.Close(fd) != nil || ctx.Err() != nil || err != nil {
		return count, errCloudBootConsoleWrite
	}
	return count, nil
}

// Construct the memory-only device after verifying the launch role.
// The network store remains closed even on an indexer until the exact
// mounted volume and signed assignment are independently present.
func runUrEnclaveCloudGuest(ctx context.Context, cli *urCli, state *urEnclaveBootState, boot *urEnclaveCloudBoot) error {
	if !sidecar.EnclaveCloudKnown(boot.cloud) || boot.image == nil || urEnclaveBootJoin == nil || boot.detach == nil ||
		state.Sidecar != nil || state.Follower != nil || state.Lifecycle != nil || state.OwnerOperated {
		return sidecar.ErrEnclaveBootRefused
	}
	settings := state.Settings
	scratch, disk, err := sidecar.NewEnclaveCloudVolumes(boot.cloud, settings.Log)
	if err != nil {
		return err
	}
	enclave := settings.Enclave
	options := sidecar.DefaultEnclaveGuestCloudSettings()
	console := &urEnclaveCloudConsole{framing: options.GcpEvidence, write: writeUrEnclaveSerial}
	if boot.cloud == sidecar.EnclaveProviderAws {
		console.framing = options.AwsEvidence
	}
	metadata := &sidecar.EnclaveCloudMetadata{Cloud: boot.cloud, Settings: options, Formats: enclave.Formats,
		Client: urEnclaveMetadataClient(boot.cloud, options, urEnclaveMarkedMetadata(enclave.Firewall.TransportMark))}
	source := &urEnclaveCloudSource{cloud: boot.cloud, metadata: metadata, image: boot.image}
	// the Shielded VM's vTPM, which only a Google SEV-SNP boot opens
	vtpm := sidecar.NewEnclaveGuestVtpmDevice(func() (transport.TPMCloser, error) { return linuxtpm.Open(options.VtpmDevicePath) })
	var guestId sidecar.Id
	var remove func()
	var volume *sidecar.EnclaveCloudStore
	defer func() {
		if remove != nil {
			remove()
		}
		if state.Follower != nil {
			state.Follower.Close()
		}
		if state.Sidecar != nil {
			closeCtx, cancel := context.WithTimeout(context.Background(), cli.settings.CloseTimeout)
			defer cancel()
			state.Sidecar.CloseAndWait(closeCtx)
		}
	}()
	current := func(ctx context.Context) error {
		if state.Sidecar == nil || state.Follower == nil || state.Sidecar.ConfigFollower() != state.Follower {
			return sidecar.ErrEnclaveBootRefused
		}
		return state.Sidecar.CheckEnclaveCloudAdmission(ctx, source.bootstrap, guestId)
	}
	guest, err := sidecar.NewEnclaveGuestCloud(&sidecar.EnclaveGuestCloudArgs{
		Settings: enclave.Guest, Cloud: options, Image: boot.image, Launch: source, Quoter: boot.quoter,
		Firewall: state.Firewall, TunInterface: urTunDeviceName(cli.instance, defaultUrTunSettings().DeviceNameByteCount),
		Scratch: scratch, Log: settings.Log, Clock: settings.Clock, GcpVtpm: vtpm,
		Console: func(framed []byte) error { return console.frames(ctx, framed) },
		Enroll: func(ctx context.Context, credential *sidecar.SidecarEnrollCredential) error {
			if source.bootstrap == nil || state.Sidecar != nil || credential == nil || credential.AttestedKeys == nil || credential.Anchor == nil ||
				len(state.Instance.Networks()) != 0 {
				return sidecar.ErrEnclaveBootRefused
			}
			network, err := sidecar.IdFromBytes(source.bootstrap.GetNetworkId())
			guestId = credential.AttestedKeys.SidecarId
			if err != nil || network == (sidecar.Id{}) || guestId == (sidecar.Id{}) {
				return sidecar.ErrEnclaveBootRefused
			}
			device, store, err := urEnclaveCloudDeviceSettings(settings, source.bootstrap, disk)
			if err != nil {
				return err
			}
			volume = store
			running, err := sidecar.NewSidecar(state.AuthorityContext, &urSidecarHost{store: state.Instance.Store(nil), keyStore: boot.keyStore}, nil, device)
			if err != nil {
				return err
			}
			state.Sidecar = running
			if err := awaitCloudBootUnenrolled(ctx, running, defaultCloudBootConsoleSettings().IdentityWait); err != nil {
				return err
			}
			if err := running.Enroll(ctx, credential); err != nil {
				return err
			}
			return console.enrolled(ctx, running, credential, network, guestId, state.Instance.Networks())
		},
		Serve: func(ctx context.Context, server *sidecar.EnclaveSettingsServer) error {
			if state.Sidecar == nil || state.Follower != nil || server == nil || ctx.Err() != nil {
				return sidecar.ErrEnclaveBootRefused
			}
			follower, err := followUrEnclaveConfig(state.Sidecar)
			if err != nil {
				return err
			}
			state.Follower = follower
			remove, err = state.Sidecar.AddComponent(server)
			return err
		},
		Current: current,
		MountDataDisk: func(ctx context.Context, bootstrap *protocol.EnclaveBootstrap) error {
			if !proto.Equal(source.bootstrap, bootstrap) || current(ctx) != nil {
				return sidecar.ErrEnclaveBootRefused
			}
			if bootstrap.GetRole() == protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS && volume == nil {
				return nil
			}
			if volume == nil || bootstrap.GetRole() != protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER {
				return sidecar.ErrEnclaveBootRefused
			}
			return volume.Mount(ctx, state.Sidecar, bootstrap)
		},
		Reopen: func(ctx context.Context, reopening *sidecar.EnclaveStoreReopening) (*protocol.EnclaveProvisionBundle, error) {
			if state.Sidecar == nil || state.Follower != nil || volume == nil || ctx.Err() != nil || reopening.SidecarId != guestId {
				return nil, sidecar.ErrEnclaveBootRefused
			}
			opener, err := sidecar.NewEnclaveStoreOpener(ctx, &sidecar.EnclaveStoreOpenerArgs{
				Reopening: reopening, Running: state.Sidecar, Store: volume, Formats: enclave.Formats,
				Follow: func(ctx context.Context) error {
					if state.Follower != nil {
						return nil
					}
					follower, err := followUrEnclaveConfig(state.Sidecar)
					if err == nil {
						state.Follower = follower
					}
					return err
				},
			})
			if err != nil {
				return nil, err
			}
			// it goes on answering the yes it took, whose first answer may have been lost
			if remove, err = state.Sidecar.AddComponent(opener); err != nil {
				return nil, err
			}
			bundle, err := opener.Wait(ctx)
			if err != nil {
				return nil, err
			}
			clock := settings.Clock
			if clock == nil {
				clock = sidecar.RealClock{}
			}
			// the follower reads the log from the store that this computer now serves
			for current(ctx) != nil {
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-clock.After(enclave.ReadinessPollInterval):
				}
			}
			return bundle, nil
		},
		Join: func(ctx context.Context, joined *sidecar.EnclaveGuestJoined) error {
			if joined == nil {
				return sidecar.ErrEnclaveBootRefused
			}
			defer clear(joined.SshHostKey)
			if !proto.Equal(source.bootstrap, joined.Bootstrap) || joined.SidecarId != guestId || current(ctx) != nil || !boot.detach() {
				return sidecar.ErrEnclaveBootRefused
			}
			state.OwnerOperated = true
			return urEnclaveBootJoin(ctx, cli, state, joined)
		},
	})
	if err != nil {
		return err
	}
	state.Guest = guest
	return guest.Boot(ctx)
}
