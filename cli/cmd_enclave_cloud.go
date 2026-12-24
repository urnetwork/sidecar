//go:build (linux || darwin || windows) && !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension && !sidecar_page

// The measured command's own-cloud contracts. The launch selector is
// explicit in the image. No failure changes origin or tries another cloud.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"net"
	"net/http"
	"strings"
	"sync"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/storageengines"
)

// Only the measured Linux binary registers this command.
const urEnclaveBootUsage = "  ur enclave boot [--launch=<source>] [--evidence=<source>] [--scratch=<device>]"

// A missing launch file is always a failure of the selected broker path.
func urEnclaveCloudSelection(options docopt.Opts, environment []string) (string, error) {
	value := urOptionString(options, "--launch")
	if !strings.HasPrefix(value, "cloud") {
		return "", nil
	}
	cloud, found := strings.CutPrefix(value, "cloud:")
	if !found || !sidecar.EnclaveCloudKnown(cloud) || options["--evidence"] != nil || options["--scratch"] != nil {
		return "", sidecar.ErrEnclaveBootRefused
	}
	for _, variable := range environment {
		if strings.HasPrefix(variable, sidecar.EnclaveLaunchVariablePrefix) {
			return "", sidecar.ErrEnclaveBootRefused
		}
	}
	return cloud, nil
}

// Retain only the public, canonical bootstrap. Prevent a provider or
// image mismatch from reaching the serial channel or the enrollment.
type urEnclaveCloudSource struct {
	cloud     string
	metadata  sidecar.EnclaveCloudLaunchSource
	image     *sidecar.EnclaveGuestImage
	tried     bool
	bootstrap *protocol.EnclaveBootstrap
}

// The same measured payload, variant and release are required on B.
func (self *urEnclaveCloudSource) ReadCloudLaunch(ctx context.Context) (*sidecar.EnclaveCloudLaunch, error) {
	if self.tried || self.bootstrap != nil || self.image == nil || self.image.Version == "" || len(self.image.PayloadRootSha256) != sha256.Size ||
		self.metadata == nil || !sidecar.EnclaveCloudKnown(self.cloud) || ctx.Err() != nil {
		return nil, sidecar.ErrEnclaveBootRefused
	}
	self.tried = true
	launch, err := self.metadata.ReadCloudLaunch(ctx)
	if err != nil || launch == nil || launch.Cloud != self.cloud {
		return nil, sidecar.ErrEnclaveBootRefused
	}
	boot, err := sidecar.ParseEnclaveBootstrap(launch.Bootstrap, sidecar.DefaultEnclaveFormatSettings())
	if err != nil || boot.GetCloud() != self.cloud || boot.GetBrokerUrl() != "" ||
		boot.GetImageVersion() != self.image.Version || !bytes.Equal(boot.GetPayloadRootSha256(), self.image.PayloadRootSha256) ||
		ctx.Err() != nil {
		return nil, sidecar.ErrEnclaveBootRefused
	}
	self.bootstrap = boot
	return launch, nil
}

// Both providers' metadata endpoints are link-local. Retain GCP's
// original Host header but never resolve a metadata name off the guest.
func urEnclaveMetadataClient(cloud string, settings *sidecar.EnclaveGuestCloudSettings, marked func(context.Context, string, string) (net.Conn, error)) *http.Client {
	const endpoint = "169.254.169.254:80"
	if marked == nil || settings == nil || settings.MetadataTimeout <= 0 || settings.MetadataResponseHeaderMaxByteCount <= 0 || !sidecar.EnclaveCloudKnown(cloud) {
		return nil
	}
	return &http.Client{Transport: &http.Transport{
		DisableCompression: true, DisableKeepAlives: true, MaxResponseHeaderBytes: settings.MetadataResponseHeaderMaxByteCount,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			want := endpoint
			if cloud == sidecar.EnclaveProviderGcp {
				want = "metadata.google.internal:80"
			}
			if network != "tcp" || address != want || ctx.Err() != nil {
				return nil, sidecar.ErrEnclaveBootRefused
			}
			return marked(ctx, "tcp4", endpoint)
		},
	}, Timeout: settings.MetadataTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// The two public records share one terminal. Every write, including a
// partial write or an uncertain close, is final for that phase.
type urEnclaveCloudConsole struct {
	stateLock sync.Mutex
	tried     bool
	evidence  bool
	finished  bool
	framing   sidecar.CloudEnclaveEvidenceSettings
	write     func(context.Context, string, []byte) (int, error)
}

// Emit only complete frames in the canonical encoding.
func (self *urEnclaveCloudConsole) frames(ctx context.Context, framed []byte) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.tried || self.write == nil || ctx.Err() != nil {
		return errCloudBootConsoleWrite
	}
	self.tried = true
	data, ok, err := sidecar.ParseCloudEnclaveEvidenceConsole(framed, self.framing)
	if err != nil || !ok {
		return errCloudBootConsoleWrite
	}
	defer clear(data)
	exact, err := sidecar.FrameCloudEnclaveEvidence(data, self.framing)
	if err != nil || !bytes.Equal(framed, exact) {
		return errCloudBootConsoleWrite
	}
	count, err := self.write(ctx, defaultCloudBootConsoleSettings().DevicePath, framed)
	if err != nil || count != len(framed) || ctx.Err() != nil {
		return errCloudBootConsoleWrite
	}
	self.evidence = true
	return nil
}

// Consume the boot-line opportunity before any bytes leave this process.
func (self *urEnclaveCloudConsole) bootLine(ctx context.Context, device string, line []byte) (int, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if ctx.Err() != nil || !self.evidence || self.finished || device != defaultCloudBootConsoleSettings().DevicePath {
		return 0, errCloudBootConsoleWrite
	}
	self.finished = true
	return self.write(ctx, device, line)
}

// Every write stays on the one already opened console. Never replay
// a prefix or hand a partial failure to an automatic retry.
func writeUrEnclaveRecord(ctx context.Context, line []byte, write func(context.Context, []byte) (int, error)) (int, error) {
	if write == nil {
		return 0, errCloudBootConsoleWrite
	}
	count := 0
	for count < len(line) {
		if ctx.Err() != nil {
			return count, errCloudBootConsoleWrite
		}
		n, err := write(ctx, line[count:])
		if n < 0 || n > len(line)-count {
			return count, errCloudBootConsoleWrite
		}
		count += n
		if err != nil || n == 0 {
			return count, errCloudBootConsoleWrite
		}
	}
	if count == 0 || ctx.Err() != nil {
		return count, errCloudBootConsoleWrite
	}
	return count, nil
}

// Only the registered first enrollment can report the identity bound to B.
func (self *urEnclaveCloudConsole) enrolled(ctx context.Context, target cloudBootConsoleTarget, credentials *sidecar.SidecarEnrollCredential, network, guest sidecar.Id, records []sidecar.SidecarNetworkRecord) error {
	if target == nil || credentials == nil || len(records) != 1 || guest == (sidecar.Id{}) || network == (sidecar.Id{}) || records[0].NetworkId != network || records[0].SidecarId != guest {
		return errCloudBootConsoleIdentity
	}
	invite := &cloudBootMetadataInvite{credential: credentials}
	return invite.writeCloudBootConsole(ctx, target, records[0], defaultCloudBootConsoleSettings(), func(name string, line []byte) (int, error) { return self.bootLine(ctx, name, line) })
}

// Require the follower that authenticated settings. The broker path
// calls this only after its own encrypted bundle has been accepted.
func followUrEnclaveConfig(running *sidecar.Sidecar) (*sidecar.SidecarConfigFollower, error) {
	if running == nil {
		return nil, sidecar.ErrEnclaveDaemonUnavailable
	}
	gkm, err := urNetworkGkmClient(running)
	if err != nil {
		return nil, err
	}
	settings := urConfigFollowerSettings()
	settings.TrustFirstUse = false
	return running.FollowConfig(&sidecar.SidecarConfigFollowerArgs{
		Gkm: gkm, Heads: urNetworkConfigHeadReader(running), Settings: settings,
		RecordEvs: func() (*sidecar.EvsClient, error) {
			clients, err := urNetworkClientsOf(running)
			if err != nil {
				return nil, err
			}
			return clients.evsClient()
		},
	})
}

// A cloud invocation never inherits another storage host. The network
// designation is checked inside the engine's restricted filesystem.
func urEnclaveCloudDeviceSettings(settings *sidecar.SidecarSettings, bootstrap *protocol.EnclaveBootstrap, store *sidecar.EnclaveCloudStore) (*sidecar.SidecarSettings, *sidecar.EnclaveCloudStore, error) {
	if settings == nil || settings.Connect == nil || settings.Connect.StorageFs != nil || settings.Connect.StorageEngines != nil ||
		!sidecar.EnclaveCloudKnown(bootstrap.GetCloud()) || bootstrap.GetBrokerUrl() != "" || bootstrap.GetIncarnation() == 0 {
		return nil, nil, sidecar.ErrEnclaveBootRefused
	}
	device := *settings
	transport := *settings.Connect
	device.Connect = &transport
	switch bootstrap.GetRole() {
	case protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS:
		return &device, nil, nil
	case protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER:
		if store == nil {
			return nil, nil, sidecar.ErrEnclaveBootRefused
		}
		transport.StorageFs = store
		transport.StorageEngines = storageengines.New(settings.Storage)
		return &device, store, nil
	default:
		return nil, nil, sidecar.ErrEnclaveBootRefused
	}
}
