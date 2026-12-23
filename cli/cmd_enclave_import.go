//go:build linux && ur_enclave

// An import's enclave (DESIGN-COMPUTE 43.7): its daemon hosts the import's room in the place of the agents' Harness.
// Nothing of the pack runs before the person's own device sets it up or restores it, and the container the import then
// runs in is the enclave's one, with the same socket, Harness and limits as any other's.
package main

import (
	"context"
	"path/filepath"

	"github.com/urnetwork/sidecar"
)

// urEnclaveImportDriver makes the driver of an import's harness from the running daemon. Nil until this release has
// one, and a room without one refuses every setup and restore.
var urEnclaveImportDriver func(boot *urEnclaveBootState) (sidecar.ProgramImportDriver, error)

// startUrEnclaveImport hosts the room and answers it as the service the daemon watches: the room ends with its
// container, and the enclave with the room. start starts the agents' container with its socket and Harness.
func startUrEnclaveImport(ctx context.Context, boot *urEnclaveBootState, binding *sidecar.EnclaveSshBinding, enclaveId sidecar.Id, incarnation uint64, input *sidecar.EnclaveInputWatch,
	start func(ctx context.Context) (*sidecar.EnclaveContainer, *sidecar.EnclaveDaemonService, error)) (*sidecar.EnclaveDaemonService, error) {
	settings := boot.Settings.Enclave.Container
	plan, err := sidecar.NewEnclaveContainerPlan(settings, sidecar.EnclaveContainerRoleAgents, "")
	if err != nil {
		return nil, err
	}
	var driver sidecar.ProgramImportDriver
	if urEnclaveImportDriver != nil {
		if driver, err = urEnclaveImportDriver(boot); err != nil {
			return nil, err
		}
	}
	room, err := boot.Sidecar.HostProgramImportRoom(ctx, sidecar.ProgramImportRoomArgs{
		Settings: sidecar.DefaultProgramImportRoomSettings(), EnclaveId: enclaveId, Incarnation: incarnation,
		// the changed files of the container are on the scratch volume, and an archive of them beside
		LayerPath: plan.UpperPath, ScratchPath: filepath.Join(plan.StatePath, "import"), ResolverAddress: settings.SetupResolverAddress,
		StartSetup: func(ctx context.Context) (sidecar.ProgramImportRoomContainer, error) {
			container, err := sidecar.NewEnclaveContainer(&sidecar.EnclaveContainerArgs{
				Settings: settings, Role: sidecar.EnclaveContainerRoleSetup, Firewall: boot.Firewall, Input: input, Clock: boot.Settings.Clock, Log: boot.Settings.Log,
			})
			if err != nil {
				return nil, err
			}
			if err := container.Start(ctx); err != nil {
				return nil, err
			}
			return container, nil
		},
		StartAgents: func(ctx context.Context) (sidecar.ProgramImportRoomContainer, *sidecar.EnclaveDaemonService, error) {
			container, service, err := start(ctx)
			if err != nil {
				return nil, nil, err
			}
			// a read of the person's mail there is theirs to allow, each time (43.8)
			startUrEnclaveMail(boot)
			if err := binding.Enable(); err != nil {
				service.Close()
				return nil, nil, err
			}
			return container, service, nil
		},
		Driver: driver, Writes: boot.ImportWrites, Log: boot.Settings.Log,
		Egress: func() sidecar.EnclaveEgressMode {
			installed, err := boot.Firewall.Installed()
			if err != nil {
				return ""
			}
			return installed.Mode
		},
	})
	if err != nil {
		return nil, err
	}
	return &sidecar.EnclaveDaemonService{Done: room.Done(), Close: func() {
		binding.Close()
		room.Close()
	}}, nil
}
