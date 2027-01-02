//go:build (linux || darwin || windows) && !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension && !sidecar_page

package sidecar

import (
	"errors"
	"os"
	"strings"
	"testing"
)

// A disk whose identify answer holds text at offset, as Google (384) and AWS (3072) lay it out.
func testCloudNvmeDisk(path string, model string, offset int, text string) *enclaveCloudNvmeDisk {
	return &enclaveCloudNvmeDisk{path: path, model: model + "   \n", identify: func() ([]byte, error) {
		answer := make([]byte, enclaveCloudIdentifyByteCount)
		answer[0], answer[1] = 0x0f, 0x1d
		copy(answer[24:64], model+strings.Repeat(" ", 40-len(model)))
		copy(answer[offset:], text)
		return answer, nil
	}}
}

// Each of the guest's two names finds its own disk wherever the machine lists it, in both forms AWS gives.
func TestEnclaveCloudDiskByName(t *testing.T) {
	skipEnclaveDisksOnWindows(t)
	google := []*enclaveCloudNvmeDisk{
		testCloudNvmeDisk("/dev/nvme0n3", enclaveCloudGcpDiskModel, 384, `{"device_name":"ur-scratch","disk_type":"PERSISTENT"}`),
		testCloudNvmeDisk("/dev/nvme0n1", enclaveCloudGcpDiskModel, 384, `{"device_name":"persistent-disk-0","disk_type":"PERSISTENT"}`),
		testCloudNvmeDisk("/dev/nvme0n2", enclaveCloudGcpDiskModel, 384, `{"device_name":"ur-data","disk_type":"PERSISTENT"}`),
		{path: "/dev/nvme1n1", model: "nvme_card", identify: func() ([]byte, error) { return nil, errors.New("a local disk is asked") }},
	}
	amazon := []*enclaveCloudNvmeDisk{
		testCloudNvmeDisk("/dev/nvme0n1", enclaveCloudAwsDiskModel, 3072, "/dev/xvda"),
		testCloudNvmeDisk("/dev/nvme1n1", enclaveCloudAwsDiskModel, 3072, "sdg"+strings.Repeat(" ", 29)),
		testCloudNvmeDisk("/dev/nvme2n1", enclaveCloudAwsDiskModel, 3072, "/dev/sdf"),
	}
	data := enclaveCloudDiskSettings()
	for name, want := range map[string]string{data.GcpDevicePath: "/dev/nvme0n2", enclaveCloudGcpScratchPath: "/dev/nvme0n3"} {
		if path, err := enclaveCloudDiskByName(name, google); err != nil || path != want {
			t.Errorf("%s: %q %v", name, path, err)
		}
		if _, err := enclaveCloudDiskByName(name, amazon); err == nil {
			t.Errorf("%s found one of AWS's disks", name)
		}
	}
	for name, want := range map[string]string{data.AwsDevicePath: "/dev/nvme2n1", enclaveCloudAwsScratchPath: "/dev/nvme1n1"} {
		if path, err := enclaveCloudDiskByName(name, amazon); err != nil || path != want {
			t.Errorf("%s: %q %v", name, path, err)
		}
	}

	refused := map[string][]*enclaveCloudNvmeDisk{
		"two of the name":            append(google[:3:3], testCloudNvmeDisk("/dev/nvme0n4", enclaveCloudGcpDiskModel, 384, `{"device_name":"ur-data"}`)),
		"none":                       google[:2],
		"a disk that gives no name":  append(google[:3:3], testCloudNvmeDisk("/dev/nvme0n4", enclaveCloudGcpDiskModel, 384, "")),
		"a disk that doesn't answer": append(google[:3:3], &enclaveCloudNvmeDisk{path: "/dev/nvme0n4", model: enclaveCloudGcpDiskModel, identify: func() ([]byte, error) { return nil, errors.New("synthetic") }}),
	}
	for name, disks := range refused {
		// only a disk that isn't there may still come
		if path, err := enclaveCloudDiskByName(data.GcpDevicePath, disks); err == nil || errors.Is(err, errEnclaveCloudDiskAbsent) != (name == "none") {
			t.Errorf("%s: %s %v", name, path, err)
		}
	}
	for _, name := range []string{"/dev/disk/by-label/ur-scratch", "/dev/nvme0n2", "/dev/sdf1", ""} {
		if path, err := enclaveCloudDiskByName(name, append(google[:3:3], amazon...)); err == nil {
			t.Errorf("%q: %s", name, path)
		}
	}
}

// Only an empty disk or one that was scratch before is wiped; the person's data disk never is.
func TestEnclaveCloudScratchFresh(t *testing.T) {
	disk := func(offset int, text string) []byte {
		start := make([]byte, enclaveCloudFreshByteCount)
		copy(start[offset:], text)
		return start
	}
	if !isEnclaveCloudScratchFresh(disk(0, "")) || !isEnclaveCloudScratchFresh(disk(0, "integrt\x00\x01")) {
		t.Error("an empty disk or earlier scratch is refused")
	}
	for name, start := range map[string][]byte{
		"ext4":      disk(1024+0x38, "\x53\xef"),
		"a table":   disk(512, "EFI PART"),
		"LUKS":      disk(0, "LUKS\xba\xbe"),
		"the end":   disk(enclaveCloudFreshByteCount-1, "x"),
		"cut":       disk(0, "")[:4096],
		"near name": disk(0, "integrty"),
	} {
		if isEnclaveCloudScratchFresh(start) {
			t.Errorf("%s would be wiped", name)
		}
	}
}

// The guest's names are the ones that Google's machine and AWS's template give, each disk of the size that is priced,
// and it goes with the machine.
func TestCloudEnclaveScratchDisk(t *testing.T) {
	disk := cloudGcpScratchDisk(&cloudGcpStack{Instance: "ur-synthetic", Zone: "synthetic-1a"}, "pd-balanced")
	parameters := disk["initializeParams"].(map[string]any)
	if "/dev/disk/by-id/google-"+disk["deviceName"].(string) != enclaveCloudGcpScratchPath || disk["autoDelete"] != true || disk["interface"] != "NVME" ||
		parameters["diskSizeGb"] != "32" || parameters["diskName"] != "ur-synthetic-scratch" {
		t.Error(disk)
	}
	template, err := os.ReadFile("cloud_aws_stack.json")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(template), `{"Fn::If": ["Plain", {"Ref": "AWS::NoValue"}, {"DeviceName": "`+enclaveCloudAwsScratchPath+`", "Ebs": {"VolumeSize": 32, "VolumeType": "gp3", "DeleteOnTermination": true}}]}`) {
		t.Error("AWS's template makes no scratch disk of an enclave's")
	}
}
