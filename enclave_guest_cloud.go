//go:build !ios_extension && !sidecar_http

// The guest's side of §11.7's steps in the person's own cloud (DESIGN-COMPUTE §11.7, §11.10; D-ENC-20; STORAGE-814's
// T71), where no broker takes part: the VM enrolls with the invite its metadata carries before any device admits it,
// so the settings a broker's incarnation finds in its sealed bundle come to it afterwards, over the overlay, from the
// device that made B (cloud_enclave.go's SealSettings and SendSettings):
//
//	settings   ENCLAVE_SETTINGS (0x1408, storage-plan-cloud-settings-rpc's peer RPC pair, QD-1543) answered only to the
//	           device B names as its maker, over a verified session that stands on an admission; its body one sealed
//	           bundle within the format's bound, unknown fields refused. The bundle opens with P under B's binding and
//	           carries no auth key (OpenEnclaveSettingsBundle); P is erased once one opened, so a second bundle never
//	           opens. It must name the sidecar this incarnation enrolled as. The daemon takes it (Take) once; the same
//	           bytes again answer the same ENCLAVE_SETTINGS_RESULT, SHA-256 of them, and any other bytes are refused
//	           after one was opened. A bundle that does not open leaves P, since only the maker device is heard
//	launch     B, the device's nonce and the invite from the VM's metadata alone (EnclaveCloudMetadata, QD-1840): Google
//	           Cloud's attributes ur-bootstrap, ur-nonce and ur-invite, or AWS's user data, those three as lines; B and
//	           the nonce base64url, B naming the cloud whose metadata held it and no broker; the invite cloud_invite.go's
//	           form, which admits nothing. Read through the daemon's marked client once the table is in
//	evidence   the incarnation's keys, then the answer for the metadata's nonce (ur-enclave-v1's report data over the
//	           nonce, SHA-256(B) and H) framed onto the serial console (FrameCloudEnclaveEvidence) before enrollment,
//	           so the device reads it beside the boot line
//	enroll     with the invite and the keys the evidence bound, under a sidecar id this guest draws, since no device
//	           drew one; the caller's enrollment writes the boot line the device matches it by (D-CORE-26)
//	join       once the settings are taken, which must anchor to the invite's genesis at or past its head, the data
//	           disk mounted for an indexer only (EnclaveDataDisk, D-ENC-19), then the join
//
// cloud-boot's reader (cli/cloud_boot_metadata.go) reads a cloud indexer's invite alone and lives in package main, so
// this file reads the enclave's three names itself. The measured cloud command binds the serial console,
// memory enrollment, follower and exact indexer disk (QD-2183 and QD-2184). On Google SEV-SNP the boot extends H
// as PCR 15's final event before enrollment and writes the vTPM's quote of the boot chain beside the report to the console
// alone (enclave_guest_vtpm.go): Google's certificate of the attestation key names the person's project and VM, which a
// later EVIDENCE would show to every member. The image's measured registers per machine type come from the build
// repository's boots of the release's image on Google Cloud (enc-m14-08), which no release carries yet.

package sidecar

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// An ENCLAVE_SETTINGS server without what it needs: no B of the person's own cloud, no sidecar, no open or take.
var ErrEnclaveSettingsServerInvalid = errors.New("enclave settings: a server needs a cloud B, its sidecar, an open and a take")

// What binds the ENCLAVE_SETTINGS server to one cloud incarnation.
type EnclaveSettingsServerArgs struct {
	// B as the guest read it from the VM's metadata: of the person's own cloud, naming the device that made it.
	Bootstrap []byte
	// The sidecar this incarnation enrolled as, which the bundle must name.
	SidecarId Id
	// Nil is DefaultEnclaveFormatSettings.
	Formats *EnclaveFormatSettings
	// Opens one sealed bundle with P under B's binding and erases P once one opened (NewEnclaveSettingsOpener over the
	// guest's P). Required.
	Open func(sealed []byte) (*protocol.EnclaveProvisionBundle, error)
	// Takes the opened settings into the daemon: the genesis anchor and head it checks against its own enrollment, the
	// enclave's settings and an agents' harness config. Called until it succeeds once, with the one bundle. Required.
	Take func(ctx context.Context, bundle *protocol.EnclaveProvisionBundle) error
}

// See the file header. Attaches the one incarnation's handler to successive client generations.
type EnclaveSettingsServer struct {
	makerId   Id
	sidecarId Id
	formats   EnclaveFormatSettings
	current   func(context.Context) error
	open      func(sealed []byte) (*protocol.EnclaveProvisionBundle, error)
	take      func(ctx context.Context, bundle *protocol.EnclaveProvisionBundle) error
	closed    atomic.Bool

	stateLock    sync.Mutex
	opened       *protocol.EnclaveProvisionBundle
	openedSha256 [sha256.Size]byte
	taking       bool
	taken        bool
}

// A server for the cloud incarnation B names.
func NewEnclaveSettingsServer(args *EnclaveSettingsServerArgs) (*EnclaveSettingsServer, error) {
	if args == nil || args.Open == nil || args.Take == nil || args.SidecarId == (Id{}) {
		return nil, ErrEnclaveSettingsServerInvalid
	}
	formats := args.Formats
	if formats == nil {
		formats = DefaultEnclaveFormatSettings()
	}
	bootstrap, err := ParseEnclaveBootstrap(args.Bootstrap, formats)
	if err != nil {
		return nil, err
	}
	makerId, err := IdFromBytes(bootstrap.GetSidecarId())
	if err != nil || bootstrap.GetCloud() == "" {
		return nil, fmt.Errorf("%w: B is no cloud incarnation's", ErrEnclaveSettingsServerInvalid)
	}
	return &EnclaveSettingsServer{
		makerId: makerId, sidecarId: args.SidecarId, formats: *formats, open: args.Open, take: args.Take,
	}, nil
}

// The Sidecar component that serves ENCLAVE_SETTINGS.
func (self *EnclaveSettingsServer) Name() string {
	return "enclave-settings"
}

// Serves ENCLAVE_SETTINGS on this verified peer dispatcher until the generation ends.
func (self *EnclaveSettingsServer) Attach(env *SidecarEnv) error {
	if env.Subprotocol == nil || self.closed.Load() {
		return ErrEnclaveSettingsServerInvalid
	}
	remove, err := env.Subprotocol.Handle(protocol.MessageType_ENCLAVE_SETTINGS, self.handle, nil)
	if err != nil {
		return err
	}
	context.AfterFunc(env.Ctx, remove)
	return nil
}

// Stops answering ENCLAVE_SETTINGS.
func (self *EnclaveSettingsServer) Close() {
	self.closed.Store(true)
}

// Whether the daemon took a bundle.
func (self *EnclaveSettingsServer) Taken() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.taken
}

// The file header's settings row, the requester and the body checked before anything opens.
func (self *EnclaveSettingsServer) handle(ctx context.Context, request *SubprotocolRequest) ([]byte, error) {
	if self.closed.Load() {
		return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_UNAVAILABLE}
	}
	if request == nil || request.Peer == nil || request.Peer.Admission == nil || request.Peer.SidecarId != self.makerId {
		return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_PERMISSION_DENIED}
	}
	if self.current != nil && self.current(ctx) != nil {
		return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_PERMISSION_DENIED}
	}
	settingsRequest := &protocol.EnclaveSettingsRequest{}
	// The one bytes field has only a tag and a length besides its sealed bytes.
	if len(request.Body) > protowire.SizeTag(1)+protowire.SizeBytes(self.formats.BundleMaxByteCount) ||
		proto.Unmarshal(request.Body, settingsRequest) != nil || len(settingsRequest.ProtoReflect().GetUnknown()) != 0 ||
		len(settingsRequest.GetSealedBundle()) == 0 {
		return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_INVALID_ARGUMENT}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sealedSha256 := sha256.Sum256(settingsRequest.GetSealedBundle())
	bundle, mustTake, err := self.openOnce(settingsRequest.GetSealedBundle(), sealedSha256)
	if err != nil {
		return nil, err
	}
	if mustTake {
		// the barriers with no lock held: a held one stalls only this request
		testHookBarrier("enclave.guest_cloud.settings.before", self.sidecarId.String())
		// Opening can outlast the guest's admission. Keep the claim until
		// the recheck and take finish so a retry cannot overtake either.
		if self.current != nil && self.current(ctx) != nil {
			err = &SubprotocolError{Code: protocol.ErrorCode_ERR_PERMISSION_DENIED}
		} else {
			err = self.take(ctx, bundle)
		}
		testHookBarrier("enclave.guest_cloud.settings.after", self.sidecarId.String())
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.taking = false
			self.taken = err == nil
		}()
		if err != nil {
			return nil, err
		}
	}
	return proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.EnclaveSettingsResult{SealedBundleSha256: sealedSha256[:]})
}

// The one bundle, opened now or before from these same bytes, and whether this request is the one to take it: false
// once taken. A take still running answers UNAVAILABLE, so the daemon never takes the bundle twice at once.
func (self *EnclaveSettingsServer) openOnce(sealed []byte, sealedSha256 [sha256.Size]byte) (*protocol.EnclaveProvisionBundle, bool, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.opened != nil && self.openedSha256 != sealedSha256 {
		return nil, false, &SubprotocolError{Code: protocol.ErrorCode_ERR_FAILED_PRECONDITION, Message: "another bundle was opened"}
	}
	if self.opened == nil {
		bundle, err := self.open(sealed)
		if err != nil {
			return nil, false, &SubprotocolError{Code: protocol.ErrorCode_ERR_INVALID_ARGUMENT}
		}
		if !bytes.Equal(bundle.GetSidecarId(), self.sidecarId.Bytes()) {
			// P is gone with the opening, so this incarnation takes no settings now: the device deletes it
			return nil, false, &SubprotocolError{Code: protocol.ErrorCode_ERR_INVALID_ARGUMENT, Message: "the bundle names another sidecar"}
		}
		self.opened, self.openedSha256 = bundle, sealedSha256
	}
	switch {
	case self.taken:
		return self.opened, false, nil
	case self.taking:
		return nil, false, &SubprotocolError{Code: protocol.ErrorCode_ERR_UNAVAILABLE, Message: "the settings are being taken"}
	}
	self.taking = true
	return self.opened, true, nil
}

// An EnclaveSettingsServerArgs.Open over P's seed for the incarnation B names: each call opens a bundle under B's
// binding (OpenEnclaveSettingsBundle), and the first that opens clears the seed, after which every call refuses. The
// seed is the guest's and is cleared in place.
func NewEnclaveSettingsOpener(provisioningSeed []byte, bootstrapBytes []byte, formats *EnclaveFormatSettings) (func(sealed []byte) (*protocol.EnclaveProvisionBundle, error), error) {
	if formats == nil {
		formats = DefaultEnclaveFormatSettings()
	}
	bootstrap, err := ParseEnclaveBootstrap(bootstrapBytes, formats)
	if err != nil {
		return nil, err
	}
	binding, err := NewEnclaveBundleBinding(bootstrap, bootstrapBytes)
	if err != nil {
		return nil, err
	}
	stateLock := sync.Mutex{}
	return func(sealed []byte) (*protocol.EnclaveProvisionBundle, error) {
		stateLock.Lock()
		defer stateLock.Unlock()
		if len(provisioningSeed) == 0 {
			return nil, fmt.Errorf("%w: P is erased", ErrEnclaveBundleInvalid)
		}
		provisioningKey, err := hpke.MLKEM768X25519().NewPrivateKey(provisioningSeed)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrEnclaveBundleInvalid, err)
		}
		bundle, err := OpenEnclaveSettingsBundle(provisioningKey, sealed, binding, formats)
		if err != nil {
			return nil, err
		}
		clear(provisioningSeed)
		provisioningSeed = nil
		return bundle, nil
	}, nil
}

// The VM's metadata service, the only place the cloud boot reads its launch from (QD-1840): Google Cloud's instance
// attributes, read with its flavor header, and AWS's user data through an IMDSv2 session token. Identifiers of the
// clouds' own.
const (
	enclaveCloudGcpAttributesUrl = "http://metadata.google.internal/computeMetadata/v1/instance/attributes/"
	enclaveCloudGcpFlavorHeader  = "Metadata-Flavor"
	enclaveCloudGcpFlavor        = "Google"
	enclaveCloudImdsTokenUrl     = "http://169.254.169.254/latest/api/token"
	enclaveCloudImdsUserDataUrl  = "http://169.254.169.254/latest/user-data"
	enclaveCloudImdsTtlHeader    = "X-Aws-Ec2-Metadata-Token-Ttl-Seconds"
	enclaveCloudImdsTokenHeader  = "X-Aws-Ec2-Metadata-Token"
)

// The launch's three names: Google Cloud's attributes, and the keys of AWS's three user data lines (QD-1840).
const (
	EnclaveCloudMetadataBootstrap = "ur-bootstrap"
	EnclaveCloudMetadataNonce     = "ur-nonce"
	EnclaveCloudMetadataInvite    = "ur-invite"
)

// The cloud boot's limits (QD-702).
type EnclaveGuestCloudSettings struct {
	// How long the whole read of the VM's metadata may take: 5 s, the service being the VM's own host's.
	MetadataTimeout time.Duration
	// The most header bytes a metadata answer may carry: 16 KiB.
	MetadataResponseHeaderMaxByteCount int64
	// The life asked of an IMDSv2 session token, in seconds: 60, the read taking one.
	ImdsTokenTtlSeconds int
	// An IMDSv2 session token at most: 4 KiB.
	ImdsTokenMaxByteCount int
	// The invite at most: 2 KiB, the AWS template's bound on its parameter.
	InviteMaxByteCount int
	// AWS's user data at most: 8 KiB, past the three lines' bounds together.
	UserDataMaxByteCount int
	// How long the guest waits from its enrollment for the settings its maker seals to P: 30 minutes, past the device's
	// wait for the evidence, after which the device has deleted the VM anyway.
	SettingsWaitTimeout time.Duration
	// The console framing on Google Cloud, which the device reads with (CloudEnclaveSettings.GcpEvidence).
	GcpEvidence CloudEnclaveEvidenceSettings
	// The console framing on AWS (CloudEnclaveSettings.AwsEvidence).
	AwsEvidence CloudEnclaveEvidenceSettings
	// Google Cloud's Shielded VM vTPM as the kernel's resource manager serves it: /dev/tpmrm0.
	VtpmDevicePath string
	// The SHA-256 bank's PCRs the vTPM quotes: 0 to 15, the firmware's, the bootloader's, the kernel's and the image's
	// own, the binding PCR 15 last. The device takes the ones the profile replays.
	VtpmPcrs []uint32
	// An NV index at most, an attestation key's certificate or template: 16 KiB, as the device bounds a piece.
	VtpmNvMaxByteCount int
	// The bytes one NV read asks: 512, the least a TPM's NV buffer takes.
	VtpmNvReadByteCount int
}

// The design's values; the console framing the device's own (enclave_cloud_evidence.go).
func DefaultEnclaveGuestCloudSettings() *EnclaveGuestCloudSettings {
	return &EnclaveGuestCloudSettings{
		MetadataTimeout:                    5 * time.Second,
		MetadataResponseHeaderMaxByteCount: 16 * 1024,
		ImdsTokenTtlSeconds:                60,
		ImdsTokenMaxByteCount:              4 * 1024,
		InviteMaxByteCount:                 2 * 1024,
		UserDataMaxByteCount:               8 * 1024,
		SettingsWaitTimeout:                30 * time.Minute,
		GcpEvidence:                        defaultGcpCloudEnclaveEvidenceSettings(),
		AwsEvidence:                        defaultAwsCloudEnclaveEvidenceSettings(),
		VtpmDevicePath:                     "/dev/tpmrm0",
		VtpmPcrs:                           []uint32{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, attestGceVtpmBindingPcr},
		VtpmNvMaxByteCount:                 16 * 1024,
		VtpmNvReadByteCount:                512,
	}
}

// The console framing for cloud, false for a cloud B may not name.
func (self *EnclaveGuestCloudSettings) evidenceSettings(cloud string) (CloudEnclaveEvidenceSettings, bool) {
	switch cloud {
	case EnclaveProviderGcp:
		return self.GcpEvidence, true
	case EnclaveProviderAws:
		return self.AwsEvidence, true
	}
	return CloudEnclaveEvidenceSettings{}, false
}

// What the VM's metadata carried for its measured init, and nothing else: B, the device's nonce and the invite.
type EnclaveCloudLaunch struct {
	// EnclaveProviderGcp or EnclaveProviderAws, the cloud whose metadata service answered.
	Cloud string
	// B's bytes, decoded from their base64url.
	Bootstrap []byte
	// The device's nonce, NonceByteCount bytes, decoded from its base64url.
	Nonce []byte
	// The invite's text, a secret: the bearer, # and the anchor's bundle (cloud_invite.go's form).
	Invite string
}

// Where the cloud boot reads its launch. Safe for concurrent use.
type EnclaveCloudLaunchSource interface {
	ReadCloudLaunch(ctx context.Context) (*EnclaveCloudLaunch, error)
}

// The VM's metadata service, read once at boot: on Google Cloud the three attributes by name, each with its flavor
// header asked and answered; on AWS a session token, then the user data, exactly three lines, ur-bootstrap=, ur-nonce=
// and ur-invite=, each ending in a newline, refused whole if a key is missing, repeated or unknown (QD-1840). Nothing
// else of the metadata is read. Every answer is bounded, a redirect is never followed, and no error carries a value.
type EnclaveCloudMetadata struct {
	// EnclaveProviderGcp or EnclaveProviderAws, the cloud the image was launched on.
	Cloud string
	// The daemon's marked client, which the host firewall lets out; its redirects are never followed.
	Client *http.Client
	// Nil is DefaultEnclaveGuestCloudSettings.
	Settings *EnclaveGuestCloudSettings
	// Nil is DefaultEnclaveFormatSettings: B's and the nonce's bounds.
	Formats *EnclaveFormatSettings
}

// See EnclaveCloudLaunchSource. Every refusal wraps ErrEnclaveBootRefused, or is the context's.
func (self *EnclaveCloudMetadata) ReadCloudLaunch(ctx context.Context) (*EnclaveCloudLaunch, error) {
	settings := self.Settings
	if settings == nil {
		settings = DefaultEnclaveGuestCloudSettings()
	}
	formats := self.Formats
	if formats == nil {
		formats = DefaultEnclaveFormatSettings()
	}
	if self.Client == nil || !EnclaveCloudKnown(self.Cloud) || settings.MetadataTimeout <= 0 ||
		settings.MetadataResponseHeaderMaxByteCount <= 0 || settings.InviteMaxByteCount <= 0 {
		return nil, fmt.Errorf("%w: the metadata reader needs a client, a known cloud and its bounds", ErrEnclaveBootRefused)
	}
	bounds := map[string]int{
		EnclaveCloudMetadataBootstrap: base64.RawURLEncoding.EncodedLen(formats.BootstrapMaxByteCount),
		EnclaveCloudMetadataNonce:     base64.RawURLEncoding.EncodedLen(formats.NonceByteCount),
		EnclaveCloudMetadataInvite:    settings.InviteMaxByteCount,
	}
	ctx, cancel := context.WithTimeout(ctx, settings.MetadataTimeout)
	defer cancel()
	client := *self.Client
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	values := map[string][]byte{}
	defer func() {
		for _, value := range values {
			clear(value)
		}
	}()
	switch self.Cloud {
	case EnclaveProviderGcp:
		for _, name := range []string{EnclaveCloudMetadataBootstrap, EnclaveCloudMetadataNonce, EnclaveCloudMetadataInvite} {
			value, err := readEnclaveCloudMetadata(ctx, &client, http.MethodGet, enclaveCloudGcpAttributesUrl+name,
				enclaveCloudGcpFlavorHeader, enclaveCloudGcpFlavor, bounds[name])
			if err != nil {
				return nil, err
			}
			values[name] = value
		}
	case EnclaveProviderAws:
		if settings.ImdsTokenTtlSeconds <= 0 || settings.ImdsTokenMaxByteCount <= 0 || settings.UserDataMaxByteCount <= 0 {
			return nil, fmt.Errorf("%w: the IMDSv2 bounds", ErrEnclaveBootRefused)
		}
		token, err := readEnclaveCloudMetadata(ctx, &client, http.MethodPut, enclaveCloudImdsTokenUrl,
			enclaveCloudImdsTtlHeader, strconv.Itoa(settings.ImdsTokenTtlSeconds), settings.ImdsTokenMaxByteCount)
		if err != nil {
			return nil, err
		}
		defer clear(token)
		if len(token) == 0 || !enclaveCloudPrintable(token) {
			return nil, fmt.Errorf("%w: the IMDSv2 session token is not one", ErrEnclaveBootRefused)
		}
		userData, err := readEnclaveCloudMetadata(ctx, &client, http.MethodGet, enclaveCloudImdsUserDataUrl,
			enclaveCloudImdsTokenHeader, string(token), settings.UserDataMaxByteCount)
		if err != nil {
			return nil, err
		}
		defer clear(userData)
		if values, err = parseEnclaveCloudUserData(userData, bounds); err != nil {
			return nil, err
		}
	}
	return takeEnclaveCloudLaunch(self.Cloud, values, formats)
}

// One bounded answer of the metadata service at metadataUrl, asked with header set to value; Google Cloud's must name
// its flavor once. An answer filling the bound must end there.
func readEnclaveCloudMetadata(ctx context.Context, client *http.Client, method string, metadataUrl string, header string, value string, maxByteCount int) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, method, metadataUrl, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: a metadata request", ErrEnclaveBootRefused)
	}
	request.Header.Set(header, value)
	response, err := client.Do(request)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, fmt.Errorf("%w: the metadata service did not answer", ErrEnclaveBootRefused)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || int64(maxByteCount) < response.ContentLength {
		return nil, fmt.Errorf("%w: the metadata service answered %d", ErrEnclaveBootRefused, response.StatusCode)
	}
	if header == enclaveCloudGcpFlavorHeader {
		if flavors := response.Header.Values(enclaveCloudGcpFlavorHeader); len(flavors) != 1 || flavors[0] != enclaveCloudGcpFlavor {
			return nil, fmt.Errorf("%w: the metadata answer names no Google flavor", ErrEnclaveBootRefused)
		}
	}
	bounded := &io.LimitedReader{R: response.Body, N: int64(maxByteCount) + 1}
	content, err := io.ReadAll(bounded)
	if err == nil && maxByteCount < len(content) {
		err = fmt.Errorf("past %d bytes", maxByteCount)
	}
	if err != nil {
		clear(content)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, fmt.Errorf("%w: a metadata answer: %w", ErrEnclaveBootRefused, err)
	}
	return content, nil
}

// AWS's user data: exactly one line for each name of bounds, name=value and a newline, each value within its bound;
// a missing, repeated or unknown key refuses the whole (QD-1840).
func parseEnclaveCloudUserData(content []byte, bounds map[string]int) (map[string][]byte, error) {
	if len(content) == 0 || content[len(content)-1] != '\n' {
		return nil, fmt.Errorf("%w: the user data is not lines", ErrEnclaveBootRefused)
	}
	values := map[string][]byte{}
	for _, line := range bytes.Split(content[:len(content)-1], []byte{'\n'}) {
		name, value, found := bytes.Cut(line, []byte{'='})
		bound, known := bounds[string(name)]
		switch {
		case !found || !known:
			return nil, fmt.Errorf("%w: the user data holds a line of no launch name", ErrEnclaveBootRefused)
		case values[string(name)] != nil:
			return nil, fmt.Errorf("%w: the user data names %s twice", ErrEnclaveBootRefused, name)
		case len(value) == 0 || bound < len(value):
			return nil, fmt.Errorf("%w: the user data's %s is not within its bound", ErrEnclaveBootRefused, name)
		}
		values[string(name)] = bytes.Clone(value)
	}
	if len(values) != len(bounds) {
		return nil, fmt.Errorf("%w: the user data lacks a launch name", ErrEnclaveBootRefused)
	}
	return values, nil
}

// The launch from the metadata's values: B and the nonce each canonical unpadded base64url, the nonce NonceByteCount
// bytes that are not all zeros, and the invite printable ASCII.
func takeEnclaveCloudLaunch(cloud string, values map[string][]byte, formats *EnclaveFormatSettings) (*EnclaveCloudLaunch, error) {
	decode := func(name string) ([]byte, error) {
		text := string(values[name])
		decoded, err := base64.RawURLEncoding.Strict().DecodeString(text)
		if err != nil || len(decoded) == 0 || base64.RawURLEncoding.EncodeToString(decoded) != text {
			return nil, fmt.Errorf("%w: the metadata's %s is not base64url", ErrEnclaveBootRefused, name)
		}
		return decoded, nil
	}
	bootstrap, err := decode(EnclaveCloudMetadataBootstrap)
	if err != nil {
		return nil, err
	}
	nonce, err := decode(EnclaveCloudMetadataNonce)
	if err != nil {
		return nil, err
	}
	if err := CheckEnclaveEvidenceRequest(&protocol.EnclaveEvidenceRequest{Nonce: nonce}, formats); err != nil {
		return nil, fmt.Errorf("%w: the metadata's nonce: %w", ErrEnclaveBootRefused, err)
	}
	invite := values[EnclaveCloudMetadataInvite]
	if len(invite) == 0 || !enclaveCloudPrintable(invite) {
		return nil, fmt.Errorf("%w: the metadata's invite is not printable", ErrEnclaveBootRefused)
	}
	return &EnclaveCloudLaunch{Cloud: cloud, Bootstrap: bootstrap, Nonce: nonce, Invite: string(invite)}, nil
}

// Whether every byte is printable ASCII, no space.
func enclaveCloudPrintable(value []byte) bool {
	for _, each := range value {
		if each < '!' || '~' < each {
			return false
		}
	}
	return true
}

// The invite as the wizard wrote it (cloud_invite.go's form, which cli/cloud_boot_metadata.go reads for a cloud
// indexer): the bearer, # and canonical base64url of an AuthKeyBundle of version, genesis, head and, on Community, the
// store holder alone, in its one deterministic encoding. A bundle carrying any of a pre-approved key's delegation is
// refused, since an invite admits nothing. The credential enrolls with the bearer and anchors to the genesis and head;
// the holder routes an indexer's first join and is no enclave's concern. No error carries the text.
func parseEnclaveCloudInvite(text string) (*SidecarEnrollCredential, error) {
	refused := fmt.Errorf("%w: the metadata's invite is not one", ErrEnclaveBootRefused)
	bearerText, bundleText, found := strings.Cut(text, authKeyBundleSeparator)
	if !found || bundleText == "" {
		return nil, refused
	}
	bearer, err := parseAuthKeyBearer(bearerText)
	if err != nil {
		return nil, refused
	}
	encoded, err := base64.RawURLEncoding.Strict().DecodeString(bundleText)
	if err != nil || base64.RawURLEncoding.EncodeToString(encoded) != bundleText {
		return nil, refused
	}
	message := &protocol.AuthKeyBundle{}
	if err := proto.Unmarshal(encoded, message); err != nil {
		return nil, refused
	}
	canonical, err := proto.MarshalOptions{Deterministic: true}.Marshal(message)
	head := message.GetHead()
	switch {
	case err != nil || !bytes.Equal(canonical, encoded) || len(message.ProtoReflect().GetUnknown()) != 0:
		return nil, refused
	case message.GetVersion() != authKeyBundleVersion || len(message.GetGenesisSha256()) != sha256.Size:
		return nil, refused
	case head == nil || len(head.ProtoReflect().GetUnknown()) != 0 || head.GetVersion() < 1 || len(head.GetChain()) != sha256.Size:
		return nil, refused
	case 0 < len(message.GetDelegationId()) || 0 < len(message.GetDelegationSigningSeed()) ||
		0 < len(message.GetDelegationReaderSeed()) || 0 < len(message.GetTagIds()):
		return nil, refused
	}
	if holder := message.GetHolderSidecarId(); 0 < len(holder) {
		if id, err := IdFromBytes(holder); err != nil || id == (Id{}) {
			return nil, refused
		}
	}
	testHookSecret("auth_key", []byte(bearer))
	return &SidecarEnrollCredential{
		AuthKey: bearer,
		Anchor: &SidecarEnrollAnchor{
			GenesisSha256: bytes.Clone(message.GetGenesisSha256()),
			HeadVersion:   head.GetVersion(),
			HeadChain:     bytes.Clone(head.GetChain()),
		},
	}, nil
}

// What NewEnclaveGuestCloud takes.
type EnclaveGuestCloudArgs struct {
	// Nil is DefaultEnclaveGuestSettings: the formats, the nonce bound and the quote's interfaces.
	Settings *EnclaveGuestSettings
	// Nil is DefaultEnclaveGuestCloudSettings.
	Cloud *EnclaveGuestCloudSettings
	// The image's identity, nil where it knows none.
	Image *EnclaveGuestImage
	// The VM's metadata (EnclaveCloudMetadata over the daemon's marked client), a test's.
	Launch EnclaveCloudLaunchSource
	Quoter EnclaveGuestQuoter
	// The guest's connection to the Shielded VM vTPM. Required only on Google SEV-SNP.
	GcpVtpm transport.TPM
	// The host firewall, and the tun its table names; nil refuses the boot, since nothing may dial before it.
	Firewall     *EnclaveHostFirewall
	TunInterface string
	// The scratch volume, nil where the image has none.
	Scratch *EnclaveScratchVolume
	// Writes the framed evidence to the VM's serial console, which the device reads with the kept credential.
	Console func(framed []byte) error
	// Sidecar.Enroll of the Sidecar the daemon runs on, on a memory keychain, which writes the boot line the device
	// matches the enrolled sidecar by once enrolled (D-CORE-26).
	Enroll func(ctx context.Context, credential *SidecarEnrollCredential) error
	// Attaches the settings server to the enrolled Sidecar, so its maker's ENCLAVE_SETTINGS reaches it over the overlay.
	Serve func(ctx context.Context, server *EnclaveSettingsServer) error
	// The measured host's live admission and enrolled follower check. A synthetic guest may supply its own Serve.
	Current func(context.Context) error
	// Mounts the VM's persistent data disk on the store directory of B's network (EnclaveDataDisk; D-ENC-19) before the
	// join opens anything there.
	MountDataDisk func(ctx context.Context, bootstrap *protocol.EnclaveBootstrap) error
	// In place of Serve, Take and MountDataDisk where B reopens a store: serves the maker's look and yes, and answers the
	// settings once the store is open and its log admits this computer (EnclaveStoreOpener). Nil refuses such a B.
	Reopen func(ctx context.Context, reopening *EnclaveStoreReopening) (*protocol.EnclaveProvisionBundle, error)
	// The join (enclave_guest.go's): nil ends the boot at the settings, failed.
	Join func(ctx context.Context, joined *EnclaveGuestJoined) error
	// Nil is real time.
	Clock Clock
	// Nil is no logging.
	Log Logger
}

// §11.7's step 4 in the person's own cloud, the guest's side, once (the file header's boot rows): the table in, B, the
// nonce and the invite from the metadata alone, B of the cloud that answered and no broker's; the incarnation's keys;
// the evidence for the metadata's nonce framed onto the serial console; enrollment with the invite and the keys the
// evidence bound, under a sidecar id this guest draws; then the settings server, whose one bundle carries the anchor
// the invite named; the data disk; the join. Every key is erased on the way out unless the join took it.
type EnclaveGuestCloud struct {
	args          *EnclaveGuestCloudArgs
	cloudSettings *EnclaveGuestCloudSettings
	// the broker guest's state and steps alike: B, the keys and the nonces answered (its own Boot is never run)
	guest   *EnclaveGuest
	started atomic.Bool
}

// A cloud guest that has not booted, refusing args it cannot boot on.
func NewEnclaveGuestCloud(args *EnclaveGuestCloudArgs) (*EnclaveGuestCloud, error) {
	if args == nil || args.Launch == nil || args.Quoter == nil || args.Console == nil || args.Enroll == nil ||
		args.Serve == nil || args.MountDataDisk == nil {
		return nil, fmt.Errorf("%w: a cloud guest needs its launch, quoter, console, enrollment, settings server and data disk", ErrEnclaveBootFailed)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultEnclaveGuestSettings()
	}
	if settings.Formats == nil {
		settings.Formats = DefaultEnclaveFormatSettings()
	}
	cloudSettings := args.Cloud
	if cloudSettings == nil {
		cloudSettings = DefaultEnclaveGuestCloudSettings()
	}
	clock := args.Clock
	if clock == nil {
		clock = RealClock{}
	}
	guest := &EnclaveGuest{
		args:     &EnclaveGuestArgs{Settings: settings, Image: args.Image, Quoter: args.Quoter, Clock: clock, Log: args.Log},
		settings: settings,
		clock:    clock,
		log:      loggerOrDefault(args.Log),
		booted:   true,
		nonces:   map[string]bool{},
	}
	return &EnclaveGuestCloud{args: args, cloudSettings: cloudSettings, guest: guest}, nil
}

// Extend the SHA-256 bank once with SHA-256(H), H being the final event data after the measured boot events.
// A failed command may have reached the vTPM, so the caller must abort this boot without retrying (QD-2043).
// Then the vTPM's quote over the nonce, the extend in it.
func (self *EnclaveGuestCloud) bindGcpSnp(nonce []byte, keys *protocol.EnclavePublicKeys) (*protocol.EnclaveVtpmQuote, error) {
	if self.args.GcpVtpm == nil {
		return nil, errors.New("Google SEV-SNP requires a Shielded VM vTPM")
	}
	keysSha256, err := EnclavePublicKeysSha256(keys)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(keysSha256[:])
	extend := tpm2.PCRExtend{
		PCRHandle: tpm2.AuthHandle{
			Handle: tpm2.TPMHandle(attestGceVtpmBindingPcr),
			Auth:   tpm2.PasswordAuth(nil),
		},
		Digests: tpm2.TPMLDigestValues{Digests: []tpm2.TPMTHA{
			{HashAlg: tpm2.TPMAlgSHA256, Digest: digest[:]},
		}},
	}
	if _, err := extend.Execute(self.args.GcpVtpm); err != nil {
		return nil, fmt.Errorf("extending the Google SEV-SNP binding PCR: %w", err)
	}
	return quoteEnclaveGceVtpm(self.args.GcpVtpm, nonce, self.cloudSettings, self.guest.settings.Formats)
}

// See EnclaveGuestCloud: answers only once the join returned, or the first step that failed.
func (self *EnclaveGuestCloud) Boot(ctx context.Context) error {
	if !self.started.CompareAndSwap(false, true) {
		return fmt.Errorf("%w: booted once already", ErrEnclaveBootFailed)
	}
	settings := self.guest.settings
	// nothing dials or listens before the table is in, closed: the metadata is read through the marked client
	if self.args.Firewall == nil {
		return fmt.Errorf("%w: no host firewall", ErrEnclaveBootFailed)
	}
	plan := &EnclaveFirewallPlan{TunInterface: self.args.TunInterface, Mode: EnclaveEgressNone}
	if err := self.args.Firewall.Install(ctx, plan); err != nil {
		return fmt.Errorf("%w: %w", ErrEnclaveBootFailed, err)
	}
	if self.args.Scratch != nil {
		if _, err := self.args.Scratch.Format(ctx); err != nil {
			return fmt.Errorf("%w: %w", ErrEnclaveBootFailed, err)
		}
	}

	launch, err := self.args.Launch.ReadCloudLaunch(ctx)
	if err != nil {
		return err
	}
	bootstrap, err := self.guest.takeBootstrap(launch.Bootstrap, nil)
	if err != nil {
		return err
	}
	// a broker's B names no cloud; another cloud's B was not made for this VM
	if bootstrap.GetCloud() == "" || bootstrap.GetCloud() != launch.Cloud {
		return fmt.Errorf("%w: B names no cloud, or another than the one whose metadata held it", ErrEnclaveBootRefused)
	}
	evidenceSettings, ok := self.cloudSettings.evidenceSettings(launch.Cloud)
	if !ok {
		return fmt.Errorf("%w: no console framing for %s", ErrEnclaveBootRefused, launch.Cloud)
	}
	credential, err := parseEnclaveCloudInvite(launch.Invite)
	launch.Invite = ""
	if err != nil {
		return err
	}
	defer credential.Erase()
	// what the settings' bundle must carry, the network and the position the invite anchored to
	anchorGenesis := bytes.Clone(credential.Anchor.GenesisSha256)
	anchorHeadVersion := credential.Anchor.HeadVersion

	keys, err := newEnclaveGuestKeys()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrEnclaveBootFailed, err)
	}
	// the seeds go whatever comes: the keychain holds its own copies once enrolled, and the join its SSH host key
	defer keys.erase()
	func() {
		self.guest.stateLock.Lock()
		defer self.guest.stateLock.Unlock()
		self.guest.keys = keys
	}()

	var vtpm enclaveGuestVtpmQuoter
	if launch.Cloud == EnclaveProviderGcp {
		vtpm = self.bindGcpSnp
	}
	answer, err := self.guest.evidence(ctx, launch.Nonce, vtpm)
	if err != nil {
		return fmt.Errorf("%w: the metadata's nonce: %w", ErrEnclaveBootFailed, err)
	}
	answerBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(answer)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrEnclaveBootFailed, err)
	}
	framed, err := FrameCloudEnclaveEvidence(answerBytes, evidenceSettings)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrEnclaveBootFailed, err)
	}
	if err := self.args.Console(framed); err != nil {
		return fmt.Errorf("%w: the console: %w", ErrEnclaveBootFailed, err)
	}

	// no device drew this incarnation's sidecar: the device learns it from the boot line and matches it to the evidence
	sidecarId := NewId()
	credential.DeviceSpec = "ur enclave"
	credential.AttestedKeys = &SidecarAttestedKeys{
		SidecarId:     sidecarId,
		IdentitySeed:  bytes.Clone(keys.identitySeed),
		ClientKeySeed: bytes.Clone(keys.clientKeySeed),
		ReaderKeySeed: bytes.Clone(keys.readerKeySeed),
	}
	testHookBarrier("enclave.guest_cloud.enroll.before", sidecarId.String())
	err = self.args.Enroll(ctx, credential)
	testHookBarrier("enclave.guest_cloud.enroll.after", sidecarId.String())
	if err != nil {
		return fmt.Errorf("%w: enrollment: %w", ErrEnclaveBootFailed, err)
	}

	// P opens one bundle and is cleared in place with it
	open, err := NewEnclaveSettingsOpener(keys.provisioningSeed, launch.Bootstrap, settings.Formats)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrEnclaveBootFailed, err)
	}
	var bundle *protocol.EnclaveProvisionBundle
	if bootstrap.GetReopensStore() {
		if self.args.Reopen == nil {
			return fmt.Errorf("%w: B reopens a store, which this image does not", ErrEnclaveBootRefused)
		}
		bundle, err = self.args.Reopen(ctx, &EnclaveStoreReopening{
			Bootstrap: bytes.Clone(launch.Bootstrap), SidecarId: sidecarId, EvidenceSha256: sha256.Sum256(answerBytes),
			GenesisSha256: anchorGenesis, HeadVersion: anchorHeadVersion, Open: open,
		})
	} else {
		bundle, err = self.takeSettings(ctx, launch.Bootstrap, bootstrap, sidecarId, anchorGenesis, anchorHeadVersion, open)
	}
	if err != nil {
		return fmt.Errorf("%w: %w", ErrEnclaveBootFailed, err)
	}
	if self.args.Join == nil {
		return fmt.Errorf("%w: nothing joins the network after the settings (ENC-M14-15's enclave mode)", ErrEnclaveBootFailed)
	}
	joined := &EnclaveGuestJoined{
		BootstrapBytes:  bytes.Clone(launch.Bootstrap),
		Bootstrap:       proto.Clone(bootstrap).(*protocol.EnclaveBootstrap),
		SidecarId:       sidecarId,
		SshHostKey:      ed25519.NewKeyFromSeed(keys.sshHostSeed),
		EnclaveSettings: bytes.Clone(bundle.GetEnclaveSettings()),
		HarnessConfig:   bytes.Clone(bundle.GetHarnessConfig()),
	}
	// the keychain holds the identity, client and reader keys now, and joined the SSH host key: no seed is kept
	keys.erase()
	if err := self.args.Join(ctx, joined); err != nil {
		return fmt.Errorf("%w: join: %w", ErrEnclaveBootFailed, err)
	}
	return nil
}

// Serves the maker's one settings bundle and mounts the data disk after it: every boot's but one that reopens a store.
func (self *EnclaveGuestCloud) takeSettings(
	ctx context.Context,
	bootstrapBytes []byte,
	bootstrap *protocol.EnclaveBootstrap,
	sidecarId Id,
	anchorGenesis []byte,
	anchorHeadVersion uint64,
	open func(sealed []byte) (*protocol.EnclaveProvisionBundle, error),
) (*protocol.EnclaveProvisionBundle, error) {
	taken := make(chan *protocol.EnclaveProvisionBundle, 1)
	server, err := NewEnclaveSettingsServer(&EnclaveSettingsServerArgs{
		Bootstrap: bootstrapBytes,
		SidecarId: sidecarId,
		Formats:   self.guest.settings.Formats,
		Open:      open,
		Take: func(ctx context.Context, bundle *protocol.EnclaveProvisionBundle) error {
			// the settings of another network, or from a position before the invite's, are not this enrollment's
			if !bytes.Equal(bundle.GetGenesisSha256(), anchorGenesis) || bundle.GetHead().GetVersion() < anchorHeadVersion {
				return &SubprotocolError{Code: protocol.ErrorCode_ERR_FAILED_PRECONDITION, Message: "the settings name another anchor than the invite's"}
			}
			select {
			case taken <- proto.Clone(bundle).(*protocol.EnclaveProvisionBundle):
			default:
			}
			return nil
		},
	})
	if err != nil {
		return nil, err
	}
	server.current = self.args.Current
	if err := self.args.Serve(ctx, server); err != nil {
		server.Close()
		return nil, fmt.Errorf("the settings server: %w", err)
	}
	var bundle *protocol.EnclaveProvisionBundle
	select {
	case bundle = <-taken:
	case <-ctx.Done():
		server.Close()
		return nil, ctx.Err()
	case <-self.guest.clock.After(self.cloudSettings.SettingsWaitTimeout):
		server.Close()
		return nil, fmt.Errorf("no settings within %s", self.cloudSettings.SettingsWaitTimeout)
	}

	if err := self.args.MountDataDisk(ctx, proto.Clone(bootstrap).(*protocol.EnclaveBootstrap)); err != nil {
		return nil, fmt.Errorf("the data disk: %w", err)
	}
	return bundle, nil
}

// EVIDENCE after the join, as the broker guest answers it: each nonce once, on the keys and B the boot took. The vTPM's
// quote is never in it (the file's header).
func (self *EnclaveGuestCloud) Evidence(ctx context.Context, nonce []byte) (*protocol.EnclaveEvidenceAnswer, error) {
	return self.guest.Evidence(ctx, nonce)
}
