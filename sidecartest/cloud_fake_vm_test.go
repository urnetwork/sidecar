//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// FakeCloudVm's own behavior: GCE's metadata server answers only a request carrying Metadata-Flavor: Google, with the
// header on its answer and none to a forwarded request; EC2's user data needs an IMDSv2 token the service issued unless
// the instance takes IMDSv1; each answered read is counted; the serial port takes only its own device and the console
// output keeps the boot log before what was written; and a reboot keeps the instance's durable state.

package sidecartest

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"testing"
)

// One request through the VM's metadata transport, its status and body.
func fakeCloudVmTestDo(t *testing.T, vm *FakeCloudVm, method string, url string, header http.Header) (int, http.Header, string) {
	t.Helper()
	request, err := http.NewRequestWithContext(t.Context(), method, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, values := range header {
		request.Header[name] = values
	}
	response, err := vm.MetadataTransport().RoundTrip(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	return response.StatusCode, response.Header, string(body)
}

// GCE answers the invite only with the flavor header, sets it on its answer, refuses a forwarded request, and resolves
// no other host.
func TestFakeCloudVmGceMetadataNeedsFlavor(t *testing.T) {
	net := NewNet(t.Context(), nil)
	defer net.Close()
	vm, err := net.StartFakeCloudVm("vm", FakeCloudVmGcp, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer vm.Close()
	const url = "http://metadata.google.internal/computeMetadata/v1/instance/attributes/ur-invite"
	flavor := http.Header{"Metadata-Flavor": {"Google"}}
	if status, _, _ := fakeCloudVmTestDo(t, vm, http.MethodGet, url, flavor); status != http.StatusNotFound {
		t.Fatalf("no invite set: %d", status)
	}
	vm.SetInvite("synthetic-invite")
	if status, _, _ := fakeCloudVmTestDo(t, vm, http.MethodGet, url, nil); status != http.StatusForbidden {
		t.Fatalf("no flavor header: %d", status)
	}
	forwarded := http.Header{"Metadata-Flavor": {"Google"}, "X-Forwarded-For": {"192.0.2.1"}}
	if status, _, _ := fakeCloudVmTestDo(t, vm, http.MethodGet, url, forwarded); status != http.StatusForbidden {
		t.Fatalf("a forwarded request: %d", status)
	}
	status, header, body := fakeCloudVmTestDo(t, vm, http.MethodGet, url, flavor)
	if status != http.StatusOK || header.Get("Metadata-Flavor") != "Google" || body != "synthetic-invite" {
		t.Fatalf("the invite: %d %v %q", status, header, body)
	}
	if vm.MetadataReads() != 1 || len(vm.MetadataRequests()) != 4 {
		t.Fatalf("%d reads of %d requests", vm.MetadataReads(), len(vm.MetadataRequests()))
	}
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://169.254.169.254/latest/user-data", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vm.MetadataTransport().RoundTrip(request); !errors.Is(err, ErrFakeCloudVmHost) {
		t.Fatalf("EC2's host on a GCE VM: %v", err)
	}
}

// EC2's user data needs a token from PUT /latest/api/token with a TTL in range, one the service issued, unless the
// instance takes IMDSv1.
func TestFakeCloudVmImdsNeedsSessionToken(t *testing.T) {
	net := NewNet(t.Context(), nil)
	defer net.Close()
	vm, err := net.StartFakeCloudVm("vm", FakeCloudVmAws, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer vm.Close()
	vm.SetInvite("synthetic-user-data")
	const tokenUrl = "http://169.254.169.254/latest/api/token"
	const userDataUrl = "http://169.254.169.254/latest/user-data"
	if status, _, _ := fakeCloudVmTestDo(t, vm, http.MethodGet, userDataUrl, nil); status != http.StatusUnauthorized {
		t.Fatalf("IMDSv1 on an IMDSv2-only VM: %d", status)
	}
	for _, ttl := range []string{"", "0", "21601"} {
		if status, _, _ := fakeCloudVmTestDo(t, vm, http.MethodPut, tokenUrl, http.Header{"X-Aws-Ec2-Metadata-Token-Ttl-Seconds": {ttl}}); status != http.StatusBadRequest {
			t.Fatalf("a token for TTL %q: %d", ttl, status)
		}
	}
	if status, _, _ := fakeCloudVmTestDo(t, vm, http.MethodGet, userDataUrl, http.Header{"X-Aws-Ec2-Metadata-Token": {"not-issued"}}); status != http.StatusUnauthorized {
		t.Fatalf("a token never issued: %d", status)
	}
	status, _, token := fakeCloudVmTestDo(t, vm, http.MethodPut, tokenUrl, http.Header{"X-Aws-Ec2-Metadata-Token-Ttl-Seconds": {"60"}})
	if status != http.StatusOK || token == "" {
		t.Fatalf("the token: %d", status)
	}
	status, _, body := fakeCloudVmTestDo(t, vm, http.MethodGet, userDataUrl, http.Header{"X-Aws-Ec2-Metadata-Token": {token}})
	if status != http.StatusOK || body != "synthetic-user-data" {
		t.Fatalf("the user data: %d %q", status, body)
	}
	vm.AllowImdsV1(true)
	if status, _, _ := fakeCloudVmTestDo(t, vm, http.MethodGet, userDataUrl, nil); status != http.StatusOK {
		t.Fatalf("IMDSv1 allowed: %d", status)
	}
	if vm.MetadataReads() != 2 {
		t.Fatalf("%d reads", vm.MetadataReads())
	}
}

// The serial port takes only its own device, and the console output keeps the boot log before each write; a reboot
// keeps the instance's durable state and the console.
func TestFakeCloudVmSerialAndReboot(t *testing.T) {
	net := NewNet(t.Context(), nil)
	defer net.Close()
	vm, err := net.StartFakeCloudVm("vm", FakeCloudVmGcp, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer vm.Close()
	if _, err := vm.WriteSerial("/dev/ttyS1", []byte("x\n")); !errors.Is(err, ErrFakeCloudVmSerialDevice) {
		t.Fatalf("another device: %v", err)
	}
	line := []byte("ur-cloud-v1 boot sidecar_id=00 safety=00\n")
	if count, err := vm.WriteSerial("/dev/ttyS0", line); err != nil || count != len(line) {
		t.Fatalf("the write: %d %v", count, err)
	}
	output := vm.ConsoleOutput()
	if !bytes.HasSuffix(output, line) || len(output) == len(line) || vm.SerialWrites() != 1 {
		t.Fatalf("the console: %q", output)
	}
	if lines := vm.ConsoleLines("ur-cloud-v1 boot"); len(lines) != 1 || lines[0] != string(line) {
		t.Fatalf("the boot lines: %q", lines)
	}
	instance := vm.Instance().Instance()
	if err := vm.Reboot(); err != nil {
		t.Fatal(err)
	}
	if vm.Instance().Instance() == instance || !bytes.Equal(vm.ConsoleOutput(), output) {
		t.Fatal("the reboot kept the running instance or lost the console")
	}
	running, err := vm.StartSidecar(nil)
	if err != nil || running == nil {
		t.Fatalf("a Sidecar after the reboot: %v", err)
	}
}
