//go:build (linux || darwin || windows) && !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension && !sidecar_page

// The measured launch contract on memory-only records and synthetic
// metadata. No network, real block device or terminal is touched.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"net"
	"net/http"
	"os/exec"
	"strings"
	"testing"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// An explicit cloud is the only way to take this path.
func TestUrEnclaveCloudSelection(t *testing.T) {
	for _, c := range []struct {
		launch string
		cloud  string
		refuse bool
	}{
		{launch: ""}, {launch: "dir:/run/ur-enclave/launch"}, {launch: "env"},
		{launch: "cloud:gcp", cloud: "gcp"}, {launch: "cloud:aws", cloud: "aws"},
		{launch: "cloud", refuse: true}, {launch: "cloud:", refuse: true}, {launch: "cloud:AWS", refuse: true},
		{launch: "cloud:aws:env", refuse: true}, {launch: "cloud:unknown", refuse: true},
	} {
		got, err := urEnclaveCloudSelection(docopt.Opts{"--launch": c.launch}, nil)
		if got != c.cloud || (err != nil) != c.refuse {
			t.Fatal(c.launch, got, err)
		}
	}
	for _, name := range []string{"--scratch", "--evidence"} {
		for _, value := range []string{"", "none", "tee", "/dev/test"} {
			if _, err := urEnclaveCloudSelection(docopt.Opts{"--launch": "cloud:aws", name: value}, nil); err == nil {
				t.Fatal(name, value)
			}
		}
	}
	if _, err := urEnclaveCloudSelection(docopt.Opts{"--launch": "cloud:gcp"}, []string{sidecar.EnclaveLaunchVariablePrefix + "TOKEN="}); err == nil {
		t.Fatal("mixed launch authority")
	}
}

// Use the transport's real routing decision with an injected refusal
// in place of the marked socket. A refused destination is never dialed.
func TestUrEnclaveCloudMetadata(t *testing.T) {
	refused := errors.New("synthetic marked dial")
	for _, cloud := range []string{sidecar.EnclaveProviderAws, sidecar.EnclaveProviderGcp} {
		calls := 0
		client := urEnclaveMetadataClient(cloud, sidecar.DefaultEnclaveGuestCloudSettings(), func(_ context.Context, network, address string) (net.Conn, error) {
			calls++
			if network != "tcp4" || address != "169.254.169.254:80" {
				t.Fatal(network, address)
			}
			return nil, refused
		})
		transport := client.Transport.(*http.Transport)
		if transport.Proxy != nil || client.CheckRedirect(nil, nil) != http.ErrUseLastResponse || client.Timeout <= 0 || !transport.DisableCompression {
			t.Fatal("metadata transport")
		}
		for _, host := range []string{"metadata.google.internal:80", "169.254.169.254:80", "metadata.google.internal:443", "127.0.0.1:80", "example.com:80"} {
			_, err := transport.DialContext(t.Context(), "tcp", host)
			want := cloud == "gcp" && host == "metadata.google.internal:80" || cloud == "aws" && host == "169.254.169.254:80"
			if err == nil || errors.Is(err, refused) != want {
				t.Fatal(cloud, host, err)
			}
		}
		if calls != 1 {
			t.Fatal("unexpected dials", calls)
		}
	}
}

// A single in-memory delivery of a previously selected launch.
type testUrEnclaveCloudLaunch struct {
	calls  int
	launch *sidecar.EnclaveCloudLaunch
}

// Count even failed reads.
func (self *testUrEnclaveCloudLaunch) ReadCloudLaunch(context.Context) (*sidecar.EnclaveCloudLaunch, error) {
	self.calls++
	return self.launch, nil
}

// Reject mixed providers, stale releases, wrong payloads and retries.
func TestUrEnclaveCloudSource(t *testing.T) {
	hash := sha256.Sum256([]byte("synthetic measured root"))
	for _, name := range []string{"valid", "other cloud", "other image", "wrong hash", "corrupt", "missing"} {
		args := &sidecar.EnclaveBootstrapArgs{EnclaveId: sidecar.NewEnclaveId(), Incarnation: 1, NetworkId: sidecar.NewId(), Role: protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER, ImageVersion: "fixture", PayloadRootSha256: hash[:], SidecarId: sidecar.NewId(), Cloud: sidecar.EnclaveProviderGcp}
		switch name {
		case "other cloud":
			args.Cloud = sidecar.EnclaveProviderAws
		case "other image":
			args.ImageVersion = "other"
		case "wrong hash":
			args.PayloadRootSha256 = make([]byte, sha256.Size)
		}
		encoded, err := sidecar.NewEnclaveBootstrap(args, sidecar.DefaultEnclaveFormatSettings())
		if err != nil {
			t.Fatal(err)
		}
		if name == "corrupt" {
			encoded = append(encoded, 0)
		}
		metadata := &testUrEnclaveCloudLaunch{launch: &sidecar.EnclaveCloudLaunch{Cloud: sidecar.EnclaveProviderGcp, Bootstrap: encoded}}
		if name == "missing" {
			metadata.launch = nil
		}
		source := &urEnclaveCloudSource{cloud: sidecar.EnclaveProviderGcp, metadata: metadata, image: &sidecar.EnclaveGuestImage{Version: "fixture", PayloadRootSha256: hash[:]}}
		launch, err := source.ReadCloudLaunch(t.Context())
		if (err == nil) != (name == "valid") || (launch != nil) != (name == "valid") || (source.bootstrap != nil) != (name == "valid") {
			t.Fatal(name, err)
		}
		if _, err := source.ReadCloudLaunch(t.Context()); err == nil || metadata.calls != 1 {
			t.Fatal("retried", name)
		}
	}
}

// Require exactly the evidence followed by the bound enrollment. The
// legacy boot parser supplies the real safety-number and anchor checks.
func TestUrEnclaveCloudConsole(t *testing.T) {
	for _, framing := range []sidecar.CloudEnclaveEvidenceSettings{sidecar.DefaultEnclaveGuestCloudSettings().GcpEvidence, sidecar.DefaultEnclaveGuestCloudSettings().AwsEvidence} {
		framed, err := sidecar.FrameCloudEnclaveEvidence(bytes.Repeat([]byte("x"), framing.EvidenceMaxByteCount), framing)
		if err != nil {
			t.Fatal(err)
		}
		f := newCloudBootConsoleFixture(t)
		var records [][]byte
		console := &urEnclaveCloudConsole{framing: framing, write: func(ctx context.Context, name string, b []byte) (int, error) {
			if name != defaultCloudBootConsoleSettings().DevicePath {
				t.Fatal(name)
			}
			records = append(records, bytes.Clone(b))
			return len(b), nil
		}}
		enroll := func() error {
			return console.enrolled(t.Context(), f, f.invite.credential, f.record.NetworkId, f.record.SidecarId, []sidecar.SidecarNetworkRecord{f.record})
		}
		if enroll() == nil || len(records) != 0 {
			t.Fatal("boot record before evidence")
		}
		if err := console.frames(t.Context(), framed); err != nil {
			t.Fatal(err)
		}
		if console.frames(t.Context(), framed) == nil {
			t.Fatal("repeated evidence")
		}
		f.identity.Generation++
		if enroll() == nil {
			t.Fatal("different generation accepted")
		}
		f.identity.Generation--
		if err := enroll(); err != nil {
			t.Fatal(err)
		}
		if enroll() == nil || len(records) != 2 || !bytes.Equal(records[0], framed) || !bytes.Equal(records[1], cloudBootConsoleLine(f.record.SidecarId, cloudBootConsoleTestSafety)) {
			t.Fatal("serial record order")
		}
	}
}

// Partial progress resumes at the suffix. An ambiguous record never
// reopens the channel, including after cancellation.
func TestUrEnclaveCloudConsoleIncomplete(t *testing.T) {
	framing := sidecar.DefaultEnclaveGuestCloudSettings().GcpEvidence
	framed, err := sidecar.FrameCloudEnclaveEvidence([]byte("evidence"), framing)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"partial", "stall", "cancel", "uncertain", "garbage"} {
		ctx, cancel := context.WithCancel(t.Context())
		var output []byte
		attempts := 0
		console := &urEnclaveCloudConsole{framing: framing, write: func(ctx context.Context, _ string, record []byte) (int, error) {
			attempts++
			return writeUrEnclaveRecord(ctx, record, func(_ context.Context, b []byte) (int, error) {
				if name == "stall" {
					return 0, nil
				}
				n := min(3, len(b))
				output = append(output, b[:n]...)
				if name == "cancel" {
					cancel()
				}
				if name == "uncertain" {
					return n, context.Canceled
				}
				return n, nil
			})
		}}
		data := framed
		if name == "garbage" {
			data = append([]byte("unrelated message\n"), framed...)
		}
		err := console.frames(ctx, data)
		cancel()
		if (err == nil) != (name == "partial") || console.frames(t.Context(), framed) == nil || attempts > 1 {
			t.Fatal(name, err)
		}
		if name == "partial" && !bytes.Equal(output, framed) || name != "partial" && len(output) > 3 || name == "garbage" && attempts != 0 {
			t.Fatal("unexpected output", name)
		}
	}
}

// Only an indexer's own settings may contain the restricted store.
// Installing the filesystem must not mutate the parent instance.
func TestUrEnclaveCloudDeviceSettings(t *testing.T) {
	settings := sidecar.DefaultSidecarSettings()
	boot := &protocol.EnclaveBootstrap{Cloud: sidecar.EnclaveProviderAws, Role: protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER, Incarnation: 1}
	device, volume, err := urEnclaveCloudDeviceSettings(settings, boot, &sidecar.EnclaveCloudStore{})
	if err != nil || volume == nil || device.Connect.StorageEngines == nil || device.Connect.StorageFs != volume || settings.Connect.StorageEngines != nil || settings.Connect.StorageFs != nil {
		t.Fatal("indexer", err)
	}
	if _, err := volume.OpenStorageRoot("other"); err == nil {
		t.Fatal("unmounted store")
	}
	if _, _, err := urEnclaveCloudDeviceSettings(device, boot, &sidecar.EnclaveCloudStore{}); err == nil {
		t.Fatal("inherited storage host")
	}
	boot.Role = protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS
	device, volume, err = urEnclaveCloudDeviceSettings(settings, boot, &sidecar.EnclaveCloudStore{})
	if err != nil || volume != nil || device.Connect.StorageEngines != nil || device.Connect.StorageFs != nil {
		t.Fatal("agent store", err)
	}
	boot.BrokerUrl = "https://broker.example"
	if _, _, err := urEnclaveCloudDeviceSettings(settings, boot, &sidecar.EnclaveCloudStore{}); err == nil {
		t.Fatal("broker accepted")
	}
}

// The service selected by the build must match the measured command's
// real grammar. Parse its exact ExecStart without ever running it.
func TestUrEnclaveCloudImageCommand(t *testing.T) {
	for _, cloud := range []string{"gcp", "aws"} {
		dist := "debian"
		if cloud == "aws" {
			dist = "ubuntu"
		}
		unit, err := exec.CommandContext(t.Context(), "sh", "../enclave/image/boot-unit.sh", dist, "cloud:"+cloud).Output()
		if err != nil {
			t.Fatal(err)
		}
		_, start, ok := strings.Cut(string(unit), "ExecStart=/usr/bin/ur ")
		line, _, end := strings.Cut(start, "\n")
		if !ok || !end {
			t.Fatal("missing start")
		}
		parser := &docopt.Parser{HelpHandler: docopt.NoHelpHandler, SkipHelpFlags: true}
		usage := "Usage:\n" + urEnclaveBootUsage + "\n"
		options, err := parser.ParseArgs(usage, strings.Fields(line), "")
		if err != nil {
			t.Fatal(cloud, err)
		}
		if got, err := urEnclaveCloudSelection(options, nil); err != nil || got != cloud {
			t.Fatal(cloud, got, err)
		}
		for _, extra := range []string{"--scratch=none", "--evidence=none", "--launch=env"} {
			options, err := parser.ParseArgs(usage, append(strings.Fields(line), extra), "")
			if err == nil {
				if _, err := urEnclaveCloudSelection(options, nil); err == nil {
					t.Fatal("accepted conflicting option", extra)
				}
			}
		}
	}
}
