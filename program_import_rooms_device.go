//go:build !ios_extension && !sidecar_http && !js

// How a person's device comes to host imports: whatever source launches its enclaves (EnclaveClientSettings.Provision)
// gets the rooms around it where it says which room image an import would start from, and nothing else turns them on.
package sidecar

import "context"

// A provision source whose enclaves may hold imports.
type ProgramImportRoomsSource interface {
	// The image an import's enclave would start from now and the skills it holds, from the signed policy alone. Nil where
	// the policy says neither, and then no import is offered.
	ImportRoomsImage() *ProgramImportRoomsImage
}

// The rooms around source for device, or source itself where it hosts imports already or says nothing of its image.
func programImportRoomsAround(device *Sidecar, source EnclaveProvisionSource) (EnclaveProvisionSource, error) {
	if _, ok := source.(programImportProvisionSource); ok {
		return source, nil
	}
	images, ok := enclaveProvisionSourceAs[ProgramImportRoomsSource](source)
	if !ok {
		return source, nil
	}
	rooms, err := NewProgramImportRooms(&ProgramImportRoomsArgs{
		Settings: DefaultProgramImportRoomsSettings(), Device: device, Source: source, Image: images.ImportRoomsImage,
	})
	if err != nil {
		return nil, err
	}
	return rooms, nil
}

// How a run's message to a stopped import of harness's device starts it, nil for a Harness with no device.
func newHarnessImportWakes(harness *Harness) *harnessImportWakes {
	runs, ok := harness.runs.(*harnessSidecarRuns)
	if !ok || runs == nil || runs.sidecar == nil {
		return nil
	}
	keeper := func() *programImportKeeper {
		keeper, err := sidecarComputeComponent[programImportKeeper](runs.sidecar, programImportKeeperComponent)
		if err != nil {
			return nil
		}
		return keeper
	}
	return &harnessImportWakes{
		any: func() bool {
			keeper := keeper()
			return keeper != nil && keeper.any()
		},
		stopped: func(ctx context.Context, enclaveId Id) string {
			if keeper := keeper(); keeper != nil {
				return keeper.stoppedImport(ctx, enclaveId)
			}
			return ""
		},
		start: func(ctx context.Context, call *HarnessCall, name string) (*HarnessAuthorizeRequest, error) {
			return harness.enclaveLaunchRequest(ctx, call, func(tools *EnclaveTools) (*HarnessAuthorizeRequest, error) { return tools.Start(ctx, name) })
		},
		look: func() {
			if keeper := keeper(); keeper != nil {
				keeper.look()
			}
		},
	}
}
