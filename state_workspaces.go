// What an installation remembers of the folders its agents worked in (harness_workspace_folder.go; DESIGN-COMPUTE §7.5;
// owner decision 1177). The folders stand outside its state, among those of other installations, so each names whose it
// is by hashes only this installation can make again: of the installation itself, of a network, and of the device it was
// in that network as, which a later enrollment there is not.
//
//	workspaces.json  in the state directory beside sidecar.json, which an older build refuses with a field it doesn't know
//	former           the installations it was before its keys were lost for good (ConfirmNewDevice): their folders are
//	                 still this person's to look at
//	erased           the devices a person signed out of or erased here. It is written before anything of the network is
//	                 removed, so a start after a kill finishes with the folders, and it stays, since a folder may stand
//	                 where only a later start looks

package sidecar

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
)

const stateWorkspacesPath = "workspaces.json"

const (
	stateWorkspacesFormat = 1
	// The most the file may hold: more is none of ours.
	stateWorkspacesMaxByteCount = 64 * 1024
	// The newest names kept of each kind.
	stateWorkspacesNameCount = 256
	// What is left of the hash a folder's owner is named by.
	harnessWorkspaceOwnerByteCount = 16
)

// workspaces.json.
type sidecarWorkspacesDocument struct {
	Format int      `json:"format"`
	Former []string `json:"former,omitempty"`
	Erased []string `json:"erased,omitempty"`
}

// How a workspace's folder names what id stands for in the installation instanceId: a network, a device in it, or the
// installation itself for the zero id.
func workspaceOwnerName(instanceId Id, id Id) string {
	sum := sha256.Sum256(slices.Concat([]byte("ur workspace owner v1"), instanceId[:], id[:]))
	return hex.EncodeToString(sum[:harnessWorkspaceOwnerByteCount])
}

// The file as it stands, empty for none. One that doesn't read as ours says nothing.
func (self *SidecarInstance) workspacesDocument() (*sidecarWorkspacesDocument, error) {
	none := &sidecarWorkspacesDocument{Format: stateWorkspacesFormat}
	encoded, err := readBackendFile(self.backend, stateWorkspacesPath, stateWorkspacesMaxByteCount)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return none, nil
	}
	if err != nil {
		return none, err
	}
	document := &sidecarWorkspacesDocument{}
	if err := json.Unmarshal(encoded, document); err != nil || document.Format != stateWorkspacesFormat {
		return none, nil
	}
	return document, nil
}

// Adds a name to one of the file's lists, on the disk before it returns.
func (self *SidecarInstance) nameWorkspacesWithLock(name string, list func(document *sidecarWorkspacesDocument) *[]string) error {
	document, err := self.workspacesDocument()
	if err != nil {
		return err
	}
	names := list(document)
	if slices.Contains(*names, name) {
		return nil
	}
	*names = append(*names, name)
	*names = (*names)[max(0, len(*names)-stateWorkspacesNameCount):]
	encoded, err := json.Marshal(document)
	if err != nil {
		return storeFault(err)
	}
	return writeBackendFile(self.backend, stateWorkspacesPath, encoded)
}

// Keeps the installation's name for the folders its agents left. The start over of a whole installation calls it before
// the installation takes another id: what isn't saved in those folders is still the person's.
func (self *SidecarInstance) keepFormerWorkspacesWithLock() error {
	document := self.currentDocument()
	if document == nil {
		return nil
	}
	former := workspaceOwnerName(document.InstanceId, Id{})
	return self.nameWorkspacesWithLock(former, func(document *sidecarWorkspacesDocument) *[]string { return &document.Former })
}

// Says that every folder of this device in networkId goes, by an act the person confirmed here.
func (self *SidecarInstance) eraseWorkspaces(networkId Id) error {
	self.operationLock.Lock()
	defer self.operationLock.Unlock()
	return self.eraseWorkspacesWithLock(networkId)
}

// See eraseWorkspaces. The old devices that a start over keeps go with the network, and so do their folders, and those of
// each earlier device that no record names any more. A later enrollment in the network is another device, so its folders
// stay.
func (self *SidecarInstance) eraseWorkspacesWithLock(networkId Id) error {
	document := self.currentDocument()
	if document == nil {
		return ErrSidecarStoreFailed
	}
	for _, device := range slices.Concat(self.workspaceDevicesStanding(document, networkId), document.workspaceDevices(networkId)) {
		if err := self.nameWorkspacesWithLock(device, func(document *sidecarWorkspacesDocument) *[]string { return &document.Erased }); err != nil {
			return err
		}
	}
	return nil
}

// How a folder names the device this installation is in networkId, "" where it is none. A network being erased has no
// record any more, and its mark names the device, unless it never was one (identity_erase.go).
func (self *sidecarStateDocument) workspaceDevice(networkId Id) string {
	for _, erasing := range self.ErasingNetworks {
		if erasing.NetworkId == networkId && erasing.SidecarId != (Id{}) {
			return workspaceOwnerName(self.InstanceId, erasing.SidecarId)
		}
	}
	for _, record := range self.NetworkRecords {
		if record.NetworkId == networkId {
			return workspaceOwnerName(self.InstanceId, record.SidecarId)
		}
	}
	return ""
}

// Every device whose folders go with networkId, as folders name them: the old ones that its start overs keep, and last the
// one this installation is in it.
func (self *sidecarStateDocument) workspaceDevices(networkId Id) []string {
	devices := []string{}
	for _, retained := range self.RetainedNetworks {
		if retained.NetworkId == networkId {
			devices = append(devices, workspaceOwnerName(self.InstanceId, retained.OldSidecarId))
		}
	}
	if device := self.workspaceDevice(networkId); device != "" {
		devices = append(devices, device)
	}
	return devices
}

// Whether the person had everything of this device in networkId erased here, which a kill may have cut short.
func (self *SidecarInstance) workspacesErased(networkId Id) bool {
	document := self.currentDocument()
	if document == nil {
		return false
	}
	device := document.workspaceDevice(networkId)
	if device == "" {
		return false
	}
	workspaces, err := self.workspacesDocument()
	return err == nil && slices.Contains(workspaces.Erased, device)
}
