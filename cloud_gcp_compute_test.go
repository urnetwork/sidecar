//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The stack's Compute Engine resources against FakeGcp (STORAGE-814 T66; D-ENC-22; DESIGN-COMPUTE.md §11.3): no
// ingress, the confidential configuration per family, the serial console read by its offset, and the kept acts.

package sidecar_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The value at a path of nested maps and lists, as a decoded JSON body holds it.
func testCloudGcpAt(value any, path ...any) any {
	for _, step := range path {
		switch key := step.(type) {
		case string:
			object, _ := value.(map[string]any)
			value = object[key]
		case int:
			list, _ := value.([]any)
			if len(list) <= key {
				return nil
			}
			value = list[key]
		}
	}
	return value
}

// value as JSON.
func testCloudGcpJson(t *testing.T, value any) string {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// value through JSON, as the fake decodes a body.
func testCloudGcpDecode(t *testing.T, value any) any {
	t.Helper()
	var decoded any
	if err := json.Unmarshal([]byte(testCloudGcpJson(t, value)), &decoded); err != nil {
		t.Fatal(err)
	}
	return decoded
}

func TestCloudGcpNoIngressRule(t *testing.T) {
	world := newTestCloudGcpWorld(t)
	world.create(t, "indexer", "n2d-standard-2")
	network := world.fake.Network(world.stack.Network)
	if network == nil || network["autoCreateSubnetworks"] != false {
		t.Fatalf("network %v", network)
	}
	for _, resource := range world.fake.Resources() {
		if strings.HasPrefix(resource, "firewall:") {
			t.Errorf("a firewall rule was made: %s", resource)
		}
	}
	body, state := world.fake.Instance(world.stack.Instance)
	if state != "RUNNING" {
		t.Errorf("state %q", state)
	}
	// egress by its own ephemeral address; nothing lets anything in
	if got := testCloudGcpAt(body, "networkInterfaces", 0, "accessConfigs", 0, "type"); got != "ONE_TO_ONE_NAT" {
		t.Errorf("access config %v", got)
	}
	if got := testCloudGcpAt(body, "networkInterfaces", 0, "accessConfigs", 0, "natIP"); got != nil {
		t.Errorf("a reserved address %v", got)
	}
	// the VM holds no credential of the cloud's: no service account, and metadata of the invite alone (FI-35)
	if accounts, _ := body["serviceAccounts"].([]any); len(accounts) != 0 {
		t.Errorf("service accounts %v", accounts)
	}
	metadata := world.fake.InstanceMetadata(world.stack.Instance)
	if len(metadata) != 1 || metadata["ur-invite"] != "ur-authkey-test-invite#bundle" {
		t.Errorf("metadata %v", metadata)
	}
	for _, token := range world.fake.IssuedTokens() {
		if strings.Contains(testCloudGcpJson(t, body), token) {
			t.Error("a token reached the VM's body")
		}
	}
}

func TestCloudGcpConfidentialConfig(t *testing.T) {
	world := newTestCloudGcpWorld(t)
	// SEV-SNP on n2d: AMD Milan, maintenance stops the VM, the vTPM on, gVNIC, both disks on NVMe
	body, err := world.gcp.InstanceBody(world.createArgs("indexer_enclave", "n2d-standard-4"))
	if err != nil {
		t.Fatal(err)
	}
	checks := map[string][]any{
		"SEV_SNP":   {"confidentialInstanceConfig", "confidentialInstanceType"},
		"AMD Milan": {"minCpuPlatform"},
		"TERMINATE": {"scheduling", "onHostMaintenance"},
		"GVNIC":     {"networkInterfaces", 0, "nicType"},
		"NVME":      {"disks", 0, "interface"},
		"zones/" + testCloudGcpZone + "/machineTypes/n2d-standard-4": {"machineType"},
		"projects/ur-images-test/global/images/family/ur-enclave":    {"disks", 0, "initializeParams", "sourceImage"},
	}
	for want, path := range checks {
		if got := testCloudGcpAt(testCloudGcpDecode(t, body), path...); got != want {
			t.Errorf("%v: %v, want %q", path, got, want)
		}
	}
	decoded := testCloudGcpDecode(t, body)
	if testCloudGcpAt(decoded, "shieldedInstanceConfig", "enableVtpm") != true ||
		testCloudGcpAt(decoded, "shieldedInstanceConfig", "enableSecureBoot") != true {
		t.Error("an enclave's VM without a vTPM or without Secure Boot")
	}
	// the data disk outlives the VM, attached on NVMe by its own name
	if testCloudGcpAt(decoded, "disks", 1, "autoDelete") != false || testCloudGcpAt(decoded, "disks", 1, "interface") != "NVME" ||
		!strings.HasSuffix(testCloudGcpAt(decoded, "disks", 1, "source").(string), "/disks/"+world.stack.Disk) {
		t.Errorf("data disk %v", testCloudGcpAt(decoded, "disks", 1))
	}
	// an enclave has a scratch disk of its own, blank and gone with the VM
	if testCloudGcpAt(decoded, "disks", 2, "deviceName") != "ur-scratch" || testCloudGcpAt(decoded, "disks", 2, "autoDelete") != true ||
		testCloudGcpAt(decoded, "disks", 2, "initializeParams", "sourceImage") != nil {
		t.Errorf("scratch disk %v", testCloudGcpAt(decoded, "disks", 2))
	}
	// TDX on c3, no CPU platform asked
	body, err = world.gcp.InstanceBody(world.createArgs("agents_enclave", "c3-standard-4"))
	if err != nil {
		t.Fatal(err)
	}
	decoded = testCloudGcpDecode(t, body)
	if testCloudGcpAt(decoded, "confidentialInstanceConfig", "confidentialInstanceType") != "TDX" ||
		testCloudGcpAt(decoded, "minCpuPlatform") != nil || testCloudGcpAt(decoded, "scheduling", "onHostMaintenance") != "TERMINATE" {
		t.Errorf("c3 %v", decoded)
	}
	// c4 takes Hyperdisk alone (vendor detail 5): its boot disk's type follows the setting
	body, err = world.gcp.InstanceBody(world.createArgs("agents_enclave", "c4-standard-4"))
	if err != nil {
		t.Fatal(err)
	}
	if got := testCloudGcpAt(testCloudGcpDecode(t, body), "disks", 0, "initializeParams", "diskType"); got !=
		"zones/"+testCloudGcpZone+"/diskTypes/hyperdisk-balanced" {
		t.Errorf("c4 boot disk %v", got)
	}
	// the plain indexer is no confidential VM
	body, err = world.gcp.InstanceBody(world.createArgs("indexer", "n2d-standard-2"))
	if err != nil {
		t.Fatal(err)
	}
	decoded = testCloudGcpDecode(t, body)
	if testCloudGcpAt(decoded, "confidentialInstanceConfig") != nil || testCloudGcpAt(decoded, "minCpuPlatform") != nil ||
		testCloudGcpAt(decoded, "disks", 0, "initializeParams", "sourceImage") != "projects/ur-images-test/global/images/family/ur-indexer" {
		t.Errorf("indexer %v", decoded)
	}
	// a family with no confidential type runs no enclave
	if _, err := world.gcp.InstanceBody(world.createArgs("indexer_enclave", "e2-standard-2")); sidecar.CloudGcpErrorForTest(err) != "not_offered" {
		t.Errorf("e2 enclave: %v", err)
	}
}

func TestCloudGcpSerialPaging(t *testing.T) {
	world := newTestCloudGcpWorldOf(t, 64, 256)
	world.create(t, "indexer", "n2d-standard-2")
	kept := world.kept(t)
	boot := "ur-cloud-v1 boot sidecar_id=" + strings.Repeat("a", 32) + " safety=" + strings.Repeat("1", 60) + "\n"
	if err := world.fake.WriteSerial(world.stack.Instance, "booting\n"+boot); err != nil {
		t.Fatal(err)
	}
	// 8 + 128 bytes in pages of 64, read by each page's next offset
	output, err := kept.ReadSerial(t.Context(), 1024)
	if err != nil || string(output) != "booting\n"+boot {
		t.Fatalf("output %q: %v", output, err)
	}
	// the port keeps its latest 256 bytes; a read starts at the oldest kept
	if err := world.fake.WriteSerial(world.stack.Instance, strings.Repeat("x", 200)); err != nil {
		t.Fatal(err)
	}
	output, err = kept.ReadSerial(t.Context(), 1024)
	if err != nil || len(output) != 256 || !strings.HasSuffix(string(output), strings.Repeat("x", 200)) {
		t.Fatalf("after the drop %d bytes: %v", len(output), err)
	}
	// past the caller's bound the read is refused whole
	if _, err := kept.ReadSerial(t.Context(), 255); sidecar.CloudGcpErrorForTest(err) != "response" {
		t.Errorf("past the bound: %v", err)
	}
	// past the settings' pages too
	world.settings.SerialPageMaxCount = 2
	if _, err := kept.ReadSerial(t.Context(), 1024); sidecar.CloudGcpErrorForTest(err) != "response" {
		t.Errorf("past the pages: %v", err)
	}
}

func TestCloudGcpStopResizeStartAndStatus(t *testing.T) {
	world := newTestCloudGcpWorld(t)
	world.create(t, "indexer", "n2d-standard-2")
	kept := world.kept(t)
	state, machineType, diskGiB, err := kept.Status(t.Context())
	if err != nil || state != "running" || machineType != "n2d-standard-2" || diskGiB != 100 {
		t.Fatalf("status %q %q %d: %v", state, machineType, diskGiB, err)
	}
	// a running VM's machine type does not change
	if err := kept.Resize(t.Context(), "n2d-standard-4", 0); sidecar.CloudGcpErrorForTest(err) != "refused" {
		t.Errorf("resize while running: %v", err)
	}
	if err := kept.Stop(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := kept.Resize(t.Context(), "n2d-standard-4", 200); err != nil {
		t.Fatal(err)
	}
	// a disk never shrinks, and a resize keeps the family
	if err := kept.Resize(t.Context(), "", 150); sidecar.CloudGcpErrorForTest(err) != "not_offered" {
		t.Errorf("shrink: %v", err)
	}
	if err := kept.Resize(t.Context(), "c3-standard-4", 0); sidecar.CloudGcpErrorForTest(err) != "not_offered" {
		t.Errorf("another family: %v", err)
	}
	if err := kept.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	state, machineType, diskGiB, err = kept.Status(t.Context())
	if err != nil || state != "running" || machineType != "n2d-standard-4" || diskGiB != 200 {
		t.Fatalf("status %q %q %d: %v", state, machineType, diskGiB, err)
	}
}

func TestCloudGcpReplaceInviteKeepsOtherItems(t *testing.T) {
	world := newTestCloudGcpWorld(t)
	args := world.createArgs("indexer_enclave", "n2d-standard-2")
	args.Nonce = "test-nonce"
	if err := world.gcp.CreateStack(t.Context(), world.fake.OwnerToken(), args, world.device.caDer, world.device.sha256); err != nil {
		t.Fatal(err)
	}
	kept := world.kept(t)
	if err := kept.ReplaceInvite(t.Context(), "ur-authkey-test-second#bundle"); err != nil {
		t.Fatal(err)
	}
	metadata := world.fake.InstanceMetadata(world.stack.Instance)
	if len(metadata) != 2 || metadata["ur-invite"] != "ur-authkey-test-second#bundle" || metadata["ur-nonce"] != "test-nonce" {
		t.Errorf("metadata %v", metadata)
	}
	if err := kept.ReplaceInvite(t.Context(), ""); sidecar.CloudGcpErrorForTest(err) != "settings" {
		t.Errorf("an empty invite: %v", err)
	}
}

func TestCloudGcpOperationsAreFollowed(t *testing.T) {
	world := newTestCloudGcpWorld(t)
	world.fake.SetOperationReads(2)
	world.create(t, "indexer", "n2d-standard-2")
	kept := world.kept(t)
	if err := kept.Stop(t.Context()); err != nil {
		t.Fatal(err)
	}
	// an operation still running past the settings' reads does not complete
	world.settings.OperationPollMaxCount = 1
	if err := kept.Start(t.Context()); sidecar.CloudGcpErrorForTest(err) != "operation" {
		t.Errorf("past the reads: %v", err)
	}
}

func TestCloudGcpDeleteLeavesNothing(t *testing.T) {
	world := newTestCloudGcpWorld(t)
	world.create(t, "indexer", "n2d-standard-2")
	kept := world.kept(t)
	if err := kept.RemoveProvider(t.Context(), world.device.sha256); err != nil {
		t.Fatal(err)
	}
	// the token fetched before the provider went still acts until it lapses
	if err := kept.DeleteCompute(t.Context()); err != nil {
		t.Fatal(err)
	}
	// what the kept credential cannot delete goes with a fresh sign-in
	if err := world.gcp.DeleteSetup(t.Context(), world.fake.OwnerToken(), world.stack); err != nil {
		t.Fatal(err)
	}
	if resources := world.fake.Resources(); len(resources) != 0 {
		t.Errorf("left %q", resources)
	}
}
