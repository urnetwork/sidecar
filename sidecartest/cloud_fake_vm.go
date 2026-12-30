//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// A cloud VM as `ur daemon --cloud-boot` meets it at its first start (D-CORE-26, FS-143): its cloud's metadata service
// holding the wizard's invite, GCE's metadata server or EC2's instance metadata service, its serial port and the
// console output its cloud's API reads back from it, and an instance whose durable state outlives a reboot, as the
// VM's persistent disk does. The cli's first start reads the metadata through MetadataTransport, writes its boot
// record through WriteSerial and starts its Sidecars on the instance through StartSidecar.
//
// The metadata service answers as each cloud documents its own: GCE's only to a request carrying Metadata-Flavor:
// Google, with that header on every answer, and to none forwarded through a proxy; EC2's user data only with an
// IMDSv2 session token from PUT /latest/api/token, whose TTL header must name 1 to 21,600 seconds, a launch template
// requiring IMDSv2 as the image's does, unless AllowImdsV1 says the instance takes IMDSv1 too. They are not responses
// recorded from the clouds (D-TEST-21's recordings), which only a test account can take. Anything else is answered
// 404, and a host other than the cloud's metadata host does not resolve. Every request is kept for a test to read.
//
// Safe for concurrent use.

package sidecartest

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/urnetwork/sidecar"
)

// The clouds a FakeCloudVm stands for, as --cloud-boot names them.
const (
	FakeCloudVmGcp = "gcp"
	FakeCloudVmAws = "aws"
)

// The metadata service's fixed names, as each cloud documents them.
const (
	fakeCloudVmGceHost           = "metadata.google.internal"
	fakeCloudVmGceInvitePath     = "/computeMetadata/v1/instance/attributes/ur-invite"
	fakeCloudVmGceFlavorHeader   = "Metadata-Flavor"
	fakeCloudVmGceFlavor         = "Google"
	fakeCloudVmImdsHost          = "169.254.169.254"
	fakeCloudVmImdsTokenPath     = "/latest/api/token"
	fakeCloudVmImdsUserDataPath  = "/latest/user-data"
	fakeCloudVmImdsTtlHeader     = "X-Aws-Ec2-Metadata-Token-Ttl-Seconds"
	fakeCloudVmImdsTokenHeader   = "X-Aws-Ec2-Metadata-Token"
	fakeCloudVmForwardedHeader   = "X-Forwarded-For"
	fakeCloudVmSerialDevice      = "/dev/ttyS0"
	fakeCloudVmImdsTtlMaxSeconds = 21600
)

// A host other than the VM's cloud's metadata host, which the VM cannot resolve.
var ErrFakeCloudVmHost = errors.New("no such metadata host")

// A write to a serial device the VM has none of.
var ErrFakeCloudVmSerialDevice = errors.New("no such serial device")

// One cloud VM (the file's comment).
type FakeCloudVm struct {
	// FakeCloudVmGcp or FakeCloudVmAws.
	Cloud string

	instance *TestInstance

	stateLock sync.Mutex
	// the instance attribute ur-invite on GCE, the user data on EC2; nil for none
	metadata []byte
	imdsV1   bool
	tokens   map[string]bool
	// how many times the invite or user data was answered
	metadataReads int
	requests      []string
	// what the serial port holds, as the cloud's console output reads it
	serial       bytes.Buffer
	serialWrites int
}

// A VM of cloud whose instance, on its own memory backend and key store, hosts no network yet, its console holding a
// boot log's first lines. args are the instance's, as StartInstance takes them, and may be nil.
func (self *Net) StartFakeCloudVm(name string, cloud string, args *TestInstanceArgs) (*FakeCloudVm, error) {
	if cloud != FakeCloudVmGcp && cloud != FakeCloudVmAws {
		return nil, fmt.Errorf("no such cloud: %q", cloud)
	}
	instance, err := self.StartInstance(name, args)
	if err != nil {
		return nil, err
	}
	vm := &FakeCloudVm{Cloud: cloud, instance: instance, tokens: map[string]bool{}}
	vm.serial.WriteString("[    0.000000] Linux version 6.8.0 (synthetic fake cloud boot log)\n")
	vm.serial.WriteString("[    1.000000] systemd[1]: Reached target multi-user.target.\n")
	return vm, nil
}

// The VM's instance.
func (self *FakeCloudVm) Instance() *TestInstance {
	return self.instance
}

// Sets what the wizard put in the VM's metadata: GCE's ur-invite attribute or EC2's user data. Empty removes it.
func (self *FakeCloudVm) SetInvite(invite string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if invite == "" {
		self.metadata = nil
		return
	}
	self.metadata = []byte(invite)
}

// Lets an EC2 VM's user data answer a request with no session token, as an instance whose HttpTokens is optional does.
func (self *FakeCloudVm) AllowImdsV1(allow bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.imdsV1 = allow
}

// How many times the metadata service answered with the invite or user data.
func (self *FakeCloudVm) MetadataReads() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.metadataReads
}

// Every metadata request so far, each its method and url.
func (self *FakeCloudVm) MetadataRequests() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append([]string{}, self.requests...)
}

// The VM's metadata service, reached in process.
func (self *FakeCloudVm) MetadataTransport() http.RoundTripper {
	return fakeCloudVmTransport(self.roundTrip)
}

// A RoundTripper of a function.
type fakeCloudVmTransport func(*http.Request) (*http.Response, error)

// Calls the function.
func (self fakeCloudVmTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return self(request)
}

// One exchange with the metadata service.
func (self *FakeCloudVm) roundTrip(request *http.Request) (*http.Response, error) {
	if request.Body != nil {
		request.Body.Close()
	}
	if err := request.Context().Err(); err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.requests = append(self.requests, request.Method+" "+request.URL.String())
	if request.URL.Scheme != "http" {
		return nil, ErrFakeCloudVmHost
	}
	switch self.Cloud {
	case FakeCloudVmGcp:
		if request.URL.Host != fakeCloudVmGceHost {
			return nil, ErrFakeCloudVmHost
		}
		return self.gceWithLock(request), nil
	default:
		if request.URL.Host != fakeCloudVmImdsHost {
			return nil, ErrFakeCloudVmHost
		}
		return self.imdsWithLock(request), nil
	}
}

// GCE's metadata server: the flavor header both ways, and no forwarded request.
func (self *FakeCloudVm) gceWithLock(request *http.Request) *http.Response {
	header := http.Header{fakeCloudVmGceFlavorHeader: {fakeCloudVmGceFlavor}}
	switch {
	case request.Header.Get(fakeCloudVmGceFlavorHeader) != fakeCloudVmGceFlavor || request.Header.Get(fakeCloudVmForwardedHeader) != "":
		return fakeCloudVmResponse(request, http.StatusForbidden, header, nil)
	case request.Method != http.MethodGet || request.URL.Path != fakeCloudVmGceInvitePath || request.URL.RawQuery != "":
		return fakeCloudVmResponse(request, http.StatusNotFound, header, nil)
	case self.metadata == nil:
		return fakeCloudVmResponse(request, http.StatusNotFound, header, nil)
	}
	self.metadataReads += 1
	return fakeCloudVmResponse(request, http.StatusOK, header, self.metadata)
}

// EC2's instance metadata service: a session token for a TTL in range, then user data for a token it issued.
func (self *FakeCloudVm) imdsWithLock(request *http.Request) *http.Response {
	if request.Header.Get(fakeCloudVmForwardedHeader) != "" {
		return fakeCloudVmResponse(request, http.StatusForbidden, nil, nil)
	}
	switch {
	case request.URL.Path == fakeCloudVmImdsTokenPath && request.Method == http.MethodPut:
		ttl, err := strconv.Atoi(request.Header.Get(fakeCloudVmImdsTtlHeader))
		if err != nil || ttl < 1 || fakeCloudVmImdsTtlMaxSeconds < ttl {
			return fakeCloudVmResponse(request, http.StatusBadRequest, nil, nil)
		}
		token := make([]byte, 32)
		rand.Read(token)
		text := hex.EncodeToString(token)
		self.tokens[text] = true
		return fakeCloudVmResponse(request, http.StatusOK, http.Header{fakeCloudVmImdsTtlHeader: {strconv.Itoa(ttl)}}, []byte(text))
	case request.URL.Path == fakeCloudVmImdsUserDataPath && request.Method == http.MethodGet:
		token := request.Header.Get(fakeCloudVmImdsTokenHeader)
		if (token == "" && !self.imdsV1) || (token != "" && !self.tokens[token]) {
			return fakeCloudVmResponse(request, http.StatusUnauthorized, nil, nil)
		}
		if self.metadata == nil {
			return fakeCloudVmResponse(request, http.StatusNotFound, nil, nil)
		}
		self.metadataReads += 1
		return fakeCloudVmResponse(request, http.StatusOK, nil, self.metadata)
	default:
		return fakeCloudVmResponse(request, http.StatusNotFound, nil, nil)
	}
}

// An answer whose body is a copy of content.
func fakeCloudVmResponse(request *http.Request, status int, header http.Header, content []byte) *http.Response {
	if header == nil {
		header = http.Header{}
	}
	return &http.Response{
		StatusCode:    status,
		Status:        fmt.Sprintf("%d %s", status, http.StatusText(status)),
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        header,
		Body:          io.NopCloser(bytes.NewReader(bytes.Clone(content))),
		ContentLength: int64(len(content)),
		Request:       request,
	}
}

// The VM's first serial port, as `ur daemon --cloud-boot` writes its boot record: the whole line goes on the console
// at once. Any other device is refused.
func (self *FakeCloudVm) WriteSerial(device string, line []byte) (int, error) {
	if device != fakeCloudVmSerialDevice {
		return 0, ErrFakeCloudVmSerialDevice
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.serialWrites += 1
	return self.serial.Write(line)
}

// How many writes the serial port took.
func (self *FakeCloudVm) SerialWrites() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.serialWrites
}

// The console output as the cloud's API answers the person's credential: Compute Engine's serial port output, EC2's
// latest console output, decoded.
func (self *FakeCloudVm) ConsoleOutput() []byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return bytes.Clone(self.serial.Bytes())
}

// The console's lines that start with prefix, for a test that reads the boot records without the wizard's parser.
func (self *FakeCloudVm) ConsoleLines(prefix string) []string {
	lines := []string{}
	for line := range strings.Lines(string(self.ConsoleOutput())) {
		if strings.HasPrefix(line, prefix) {
			lines = append(lines, line)
		}
	}
	return lines
}

// A Sidecar on the VM's running instance, on the store of networkId or, nil, the one that enrolls next, as the daemon's
// start makes one. The instance stops it at its reboot or close.
func (self *FakeCloudVm) StartSidecar(networkId *sidecar.Id) (*sidecar.Sidecar, error) {
	instance, ctx, err := func() (*sidecar.SidecarInstance, context.Context, error) {
		self.instance.stateLock.Lock()
		defer self.instance.stateLock.Unlock()
		if self.instance.closed || self.instance.instance == nil {
			return nil, nil, errors.New("the instance is closed")
		}
		return self.instance.instance, self.instance.ctx, nil
	}()
	if err != nil {
		return nil, err
	}
	return self.instance.startSidecar(ctx, instance, networkId)
}

// Restarts the VM: every Sidecar and the instance stop and start again on the durable state alone, as a VM's reboot
// leaves its persistent disk; the metadata and the console stay, as the cloud keeps them.
func (self *FakeCloudVm) Reboot() error {
	return self.instance.Restart()
}

// Ends the VM's instance. A test closes it before the Net.
func (self *FakeCloudVm) Close() {
	self.instance.Close()
}
