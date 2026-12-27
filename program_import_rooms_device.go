//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// How a person's device comes to host imports: whatever source launches its enclaves (EnclaveClientSettings.Provision)
// gets the rooms around it where it says which room image an import would start from, and nothing else turns them on.
package sidecar

import (
	"context"
	"slices"
)

// A provision source whose enclaves may hold imports.
type ProgramImportRoomsSource interface {
	// The image an import's enclave would start from now and the skills it holds, from the signed policy alone. Nil where
	// the policy says neither, and then no import is offered.
	ImportRoomsImage() *ProgramImportRoomsImage
}

// What an import would start from at nowMs, which is what a new room is made of. Nil where that image says nothing of
// imports: a later one that does is not taken in its place, since the room would not be made of it.
func (self *EnclaveCathedralPins) importsImage(nowMs int64) *ProgramImportRoomsImage {
	made, err := self.RoomImage(nowMs)
	if err != nil {
		return nil
	}
	for _, image := range self.RoomImages {
		if image != nil && image.Version == made.Version && image.Imports != nil {
			return &ProgramImportRoomsImage{Root: made.PayloadRootSha256, Skills: slices.Clone(image.Imports.Skills)}
		}
	}
	return nil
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
	limits := DefaultProgramImportRoomsSettings()
	if settings := device.settings; settings != nil && settings.Program != nil && settings.Program.ImportRooms != nil {
		limits = settings.Program.ImportRooms
	}
	rooms, err := NewProgramImportRooms(&ProgramImportRoomsArgs{Settings: limits, Device: device, Source: source, Image: images.ImportRoomsImage})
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
		stopped: func(ctx context.Context, enclave *AgentsEnclave) string {
			if keeper := keeper(); keeper != nil {
				return keeper.stoppedImport(ctx, enclave)
			}
			return ""
		},
		start: func(ctx context.Context, call *HarnessCall, name string) (*HarnessAuthorizeRequest, error) {
			return harness.enclaveStartRequest(ctx, call, name)
		},
		look: func() {
			if keeper := keeper(); keeper != nil {
				keeper.look()
			}
		},
	}
}
