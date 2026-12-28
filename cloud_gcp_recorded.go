//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The machine at Google that the release's builder records a boot of the enclave image on (enclave_recorded_boot.go;
// cmd/ur-enclave-record): the very one that the apps make, from the same function, since Google's firmware measures how
// a machine is set up. Only what is around it differs. It starts from the one private image, its data disk is blank and
// goes with it, and it stands in a network of the builder's project.

package sidecar

import (
	"encoding/json"
	"fmt"
	"regexp"
)

// What the machine is made of.
type CloudGcpRecordedMachine struct {
	Project     string
	Zone        string
	MachineType string
	// The machine's own name, which its disks' names start with.
	Name string
	// The image's name in Project.
	Image string
	// The name of a network in Project that has a subnetwork by itself in every region.
	Network string
	Launch  *EnclaveRecordedLaunch
}

var cloudGcpRecordedNamePattern = regexp.MustCompile(`^[a-z]([-a-z0-9]{0,50}[a-z0-9])?$`)

// The machine as Google's instances.insert takes it.
func (self *CloudGcpRecordedMachine) Body() ([]byte, error) {
	for _, name := range []string{self.Project, self.Zone, self.MachineType, self.Name, self.Network} {
		if !cloudGcpRecordedNamePattern.MatchString(name) {
			return nil, fmt.Errorf("%w: %q is no name at Google", ErrEnclaveRecordedBoot, name)
		}
	}
	if self.Launch == nil || self.Launch.Cloud != EnclaveProviderGcp {
		return nil, fmt.Errorf("%w: no launch at Google", ErrEnclaveRecordedBoot)
	}
	settings := DefaultCloudGcpSettings()
	settings.KindImages = map[string]string{CloudKindAgentsEnclave: "projects/" + self.Project + "/global/images/" + self.Image}
	api := &cloudGcpApi{settings: settings}
	body, err := api.instanceBody(&cloudGcpCreateArgs{
		Stack: &cloudGcpStack{StackId: NewId(), Project: self.Project, Zone: self.Zone, Instance: self.Name}, Kind: CloudKindAgentsEnclave, MachineType: self.MachineType,
		Invite: self.Launch.Metadata[EnclaveCloudMetadataInvite], Bootstrap: self.Launch.Metadata[EnclaveCloudMetadataBootstrap], Nonce: self.Launch.Metadata[EnclaveCloudMetadataNonce],
	})
	if err != nil {
		return nil, err
	}
	_, _, dataDiskType, _, err := api.vmShape(CloudKindAgentsEnclave, self.MachineType)
	if err != nil {
		return nil, err
	}
	for _, disk := range body["disks"].([]map[string]any) {
		if disk["deviceName"] == cloudGcpDataDeviceName {
			delete(disk, "source")
			disk["autoDelete"] = true
			disk["initializeParams"] = map[string]any{"diskName": self.Name + "-data", "diskSizeGb": "10", "diskType": "zones/" + self.Zone + "/diskTypes/" + dataDiskType}
		}
	}
	for _, card := range body["networkInterfaces"].([]map[string]any) {
		card["network"] = "projects/" + self.Project + "/global/networks/" + self.Network
		delete(card, "subnetwork")
	}
	return json.Marshal(body)
}
