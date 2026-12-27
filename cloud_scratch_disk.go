//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The scratch disk of an enclave in the person's own cloud: a disk of its own beside the boot disk and the data disk,
// made and deleted with the machine, on which the agents' containers and their work lie under keys that only the
// running machine has (enclave_scratch.go). The guest finds it by the name given here (enclave_cloud_disk_names.go).
// The plain indexer is no enclave and has none.

package sidecar

import "strconv"

const (
	// Its size on every machine type. The guest wipes it before its first start, at the 125 MB/s of the slower cloud's
	// disk in under 5 minutes, and it holds nothing that has to last.
	CloudEnclaveScratchGiB = 32
	// Its device name at Google; at AWS it is /dev/sdg (cloud_aws_stack.json).
	cloudGcpScratchDeviceName = "ur-scratch"
)

// Google's scratch disk for stack's enclave: blank, and gone with the VM.
func cloudGcpScratchDisk(stack *cloudGcpStack, diskType string) map[string]any {
	return map[string]any{
		"boot":       false,
		"autoDelete": true,
		"type":       "PERSISTENT",
		"interface":  "NVME",
		"deviceName": cloudGcpScratchDeviceName,
		"initializeParams": map[string]any{
			"diskName":   stack.Instance + "-scratch",
			"diskType":   "zones/" + stack.Zone + "/diskTypes/" + diskType,
			"diskSizeGb": strconv.Itoa(CloudEnclaveScratchGiB),
			"labels":     map[string]string{cloudGcpStackLabel: stack.label()},
		},
	}
}
