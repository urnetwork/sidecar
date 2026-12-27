//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// What a stack consists of in the person's cloud, part by part, so that they see each thing that costs money while it
// stands and what is left once they deleted it. It is read from the stack's record alone: it names what was made and what a
// delete has proven gone, asks no cloud, and so also answers while the cloud can't be read.

package sidecar

import (
	"cmp"
	"net/url"
	"strings"
)

// CloudStackPart.Kind.
const (
	CloudPartVm = "vm"
	// the data disk
	CloudPartDisk = "disk"
	// the machine's own disk, which its cloud makes and deletes with it
	CloudPartBootDisk = "boot_disk" // the VM's own disks: an enclave's scratch disk too
	// the public address, likewise
	CloudPartAddress = "address"
	CloudPartNetwork = "network"
	// what lets the person's devices in: a service account, roles and a pool, or a role, a profile and trust anchors
	CloudPartAccess = "access"
	// CloudFormation's own entry
	CloudPartStack = "stack"
)

// CloudStackPart.State.
const (
	CloudPartThere = "there"
	CloudPartGone  = "gone"
	// its making or its delete was cut off: any part may stand
	CloudPartMaybe = "maybe"
)

// One thing in the person's cloud.
type CloudStackPart struct {
	Kind string `json:"kind"`
	// Its name or id there, empty where the cloud gives none.
	Name  string `json:"name,omitempty"`
	State string `json:"state"`
	// The cloud bills for it while it stands.
	Costs bool `json:"costs,omitempty"`
	// Its page in the cloud's console, empty where it has none of its own.
	Url string `json:"url,omitempty"`
}

// How far a delete of the stack has come, among CloudStackResources.Names, and its value once every part that costs money
// is proven gone (cloud_erase.go). Absent before.
const (
	CloudNameErase = "erase"
	CloudErasePaid = "paid"
)

// The resources that record names, else those that its making was going to have.
func (self *CloudStackRecord) place() *CloudStackResources {
	return cmp.Or(self.Resources, self.Planned)
}

// Whether a delete of the stack has proven gone everything that costs money, and something free may still stand.
func (self *CloudStackRecord) isErasedOfPaid() bool {
	place := self.place()
	return place != nil && place.Names[CloudNameErase] == CloudErasePaid
}

// The parts of record's stack, those that cost money first, nil where nothing was begun in the cloud.
func cloudStackParts(record *CloudStackRecord) []CloudStackPart {
	if record == nil || record.place() == nil {
		return nil
	}
	place := record.place()
	vm, disk, rest := CloudPartThere, CloudPartThere, CloudPartThere
	switch place.Names[CloudNameLeft] {
	case CloudLeftDisk:
		vm = CloudPartGone
	case CloudLeftNothing:
		vm, disk = CloudPartGone, CloudPartGone
	}
	if record.Resources == nil {
		vm, disk, rest = CloudPartMaybe, CloudPartMaybe, CloudPartMaybe
	}
	if record.isErasedOfPaid() {
		vm, disk, rest = CloudPartGone, CloudPartGone, CloudPartMaybe
	}
	parts := []CloudStackPart{
		{Kind: CloudPartVm, State: vm, Costs: true},
		{Kind: CloudPartDisk, State: disk, Costs: true},
		{Kind: CloudPartBootDisk, State: vm, Costs: true},
		{Kind: CloudPartAddress, State: vm, Costs: true},
		{Kind: CloudPartNetwork, State: rest},
		{Kind: CloudPartAccess, State: rest},
	}
	switch place.Cloud {
	case CloudGcp:
		cloudGcpNameParts(place, parts)
	case CloudAws:
		parts = append(parts, CloudStackPart{Kind: CloudPartStack, State: rest})
		cloudAwsNameParts(place, parts)
	}
	if replaced := record.replacedVm(); replaced != nil && place.Cloud == CloudGcp && !record.isErasedOfPaid() {
		// an image update runs both VMs until the last of it, and the next one stands from its create on
		if cloudStepIndex(record.Step) < cloudStepIndex(CloudStepCreate) {
			for i := range parts {
				if parts[i].Kind != CloudPartDisk && parts[i].Costs {
					parts[i].State = CloudPartMaybe
				}
			}
		}
		earlier := []CloudStackPart{
			{Kind: CloudPartVm, State: CloudPartThere, Costs: true},
			{Kind: CloudPartBootDisk, State: CloudPartThere, Costs: true},
			{Kind: CloudPartAddress, State: CloudPartThere, Costs: true},
		}
		cloudGcpNameParts(replaced, earlier)
		parts = append(earlier, parts...)
	}
	return parts
}

// The parts of record's stack that cost money, each as one that nobody could look at: for a person who deleted the stack
// themselves. CloudFormation deletes a stack without its data volume, which goes on costing money.
func cloudMaybeLeft(record *CloudStackRecord) []CloudStackPart {
	parts := []CloudStackPart{}
	for _, part := range cloudStackParts(record) {
		if part.Costs && part.State != CloudPartGone {
			part.State = CloudPartMaybe
			parts = append(parts, part)
		}
	}
	return parts
}

// Google's console, which takes a project's name as a query.
const cloudGcpConsoleUrl = "https://console.cloud.google.com"

// Fills in the names and pages of a Google Cloud stack's parts.
func cloudGcpNameParts(place *CloudStackResources, parts []CloudStackPart) {
	stack, err := cloudGcpStackOf(place)
	if err != nil {
		return
	}
	page := func(path string) string {
		return cloudGcpConsoleUrl + path + "?project=" + url.QueryEscape(stack.Project)
	}
	zone := "/zones/" + url.PathEscape(stack.Zone)
	for i := range parts {
		part := &parts[i]
		switch part.Kind {
		case CloudPartVm:
			part.Name, part.Url = stack.Instance, page("/compute/instancesDetail"+zone+"/instances/"+url.PathEscape(stack.Instance))
		case CloudPartDisk:
			part.Name, part.Url = stack.Disk, page("/compute/disksDetail"+zone+"/disks/"+url.PathEscape(stack.Disk))
		case CloudPartNetwork:
			part.Name, part.Url = stack.Network, page("/networking/networks/details/"+url.PathEscape(stack.Network))
		case CloudPartAccess:
			part.Name, part.Url = stack.ServiceAccountEmail(), page("/iam-admin/serviceaccounts")
		}
	}
}

// Fills in the names and pages of an AWS stack's parts.
func cloudAwsNameParts(place *CloudStackResources, parts []CloudStackPart) {
	if !cloudAwsRegionPattern.MatchString(place.Region) {
		return
	}
	stackName := cloudAwsStackName(place.StackId)
	console := "https://" + place.Region + ".console.aws.amazon.com/"
	for i := range parts {
		part := &parts[i]
		switch part.Kind {
		case CloudPartVm:
			if id := place.Names[cloudAwsNameInstance]; cloudAwsInstanceIdPattern.MatchString(id) {
				part.Name, part.Url = id, console+"ec2/home?region="+place.Region+"#InstanceDetails:instanceId="+id
			}
		case CloudPartDisk:
			if id := place.Names[cloudAwsNameVolume]; cloudAwsVolumeIdPattern.MatchString(id) {
				part.Name, part.Url = id, console+"ec2/home?region="+place.Region+"#VolumeDetails:volumeId="+id
			}
		case CloudPartNetwork:
			part.Url = console + "vpcconsole/home?region=" + place.Region + "#vpcs:tag:" + strings.ReplaceAll(cloudAwsStackTag, ":", "%3A") + "=" + place.StackId.String()
		case CloudPartAccess:
			*part = cloudAwsRolePart(stackName, part.State)
		case CloudPartStack:
			part.Name, part.Url = stackName, console+"cloudformation/home?region="+place.Region+"#/stacks/outputs?stackId="+stackName
		}
	}
}

// The role that a stack's devices act under. Without the policy inside it, it can do nothing, and AWS bills for no role.
func cloudAwsRolePart(stackName string, state string) CloudStackPart {
	role := cloudAwsRoleName(stackName)
	return CloudStackPart{Kind: CloudPartAccess, Name: role, State: state, Url: "https://console.aws.amazon.com/iam/home#/roles/details/" + role}
}

// The name that the template gives that role.
func cloudAwsRoleName(stackName string) string {
	return stackName + "-devices"
}
