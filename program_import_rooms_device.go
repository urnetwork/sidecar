//go:build !ios_extension && !sidecar_http && !js

// How a person's device comes to host imports: whatever source launches its enclaves (EnclaveClientSettings.Provision)
// gets the rooms around it where it says which room image an import would start from, and nothing else turns them on.
package sidecar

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
