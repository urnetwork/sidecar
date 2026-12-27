//go:build !ios_extension && !sidecar_http

// The enclave's measured init, `ur enclave boot`'s core (DESIGN-COMPUTE §11.3, §11.4, §11.5, §11.7; R-ENC-2, R-ENC-3,
// R-ENC-6, IC-3; ENC-M14-10): the enclave's side of §11.7, which reads nothing from the host but B and the per-VM
// token, makes the incarnation's keys in memory, answers each device's nonce with its own TEE's evidence, opens the
// bundle sealed to its one-use key P, and enrolls with the keys its evidence bound, so no key or credential reaches it
// before a device verified it (R-ENC-6) and none leaves it after.
//
//	launch     B and the per-VM token, from the provider's launch input (EnclaveLaunchSource: a directory the image
//	           mounts), or, in a room's environment (Cathedral as offered, QD-1703), the token with the enclave's id and
//	           its broker's url alone, B then taken from the broker's answer to the first post of the evidence route, so
//	           B's network and device ids never cross the provider's API; and nothing else: any other input the host
//	           hands it, an SSH key, a boot script, another variable of the init's, refuses the boot before a key
//	           exists. The token, a second host input, authorizes only the evidence long poll (§14.3; reported). B must
//	           parse as its one encoding, name the enclave and broker the room's environment named, and where the image
//	           knows its own version and payload root hash, name them (EPC-1's first form: the image measured at launch
//	           is the payload)
//	firewall   ENC-M14-11's table goes in before anything dials or listens, closed (mode none), and the scratch volume
//	           is formatted under keys made in memory where the image has one; either failing stops the boot
//	keys       step 4: the identity key, ClientKey seed, X-Wing ReaderKey, SSH host key and the one-use X-Wing key P, each
//	           a seed from crypto/rand held in memory alone, testHookSecret at each; the identity key a double key, which
//	           the public keys and H name by its 32-byte hash (QD-1736)
//	evidence   step 5: each nonce the long poll brings is answered once with this TEE's own quote or report on
//	           ur-enclave-v1's report data, SHA-512 over the nonce, SHA-256(B) and H (EnclaveGuestQuoter: configfs-tsm
//	           first, then /dev/tdx_guest or /dev/sev-guest, EPC-2), the five public keys, and with a VLEK-signed
//	           SEV-SNP report the host's certificate table, which holds the VLEK (QD-1627); a nonce of another size,
//	           all zeros or answered before is refused. A room that has no TEE of its own (Cathedral as offered,
//	           CO-54) answers with its keys and no evidence (EnclaveGuestUnattested), which only a device's Cathedral
//	           path accepts (ENC-M14-08)
//	bundle     step 8: the bundle the poll brings is opened with P under B's binding, and P is erased before anything
//	           else is done with it; one that does not open ends the boot, since a second is never relayed
//	enroll     Sidecar.Enroll from memory with the bundle's auth key and genesis anchor and AttestedKeys, the keys step 4
//	           made and the sidecar id the device drew, so the client is bound under the attested ClientKey and no key
//	           is made anew; the keychain must be in memory, so no key reaches a disk
//	join       then the caller's join, `ur enclave boot`'s: the overlay address claimed, ur tun up, and the daemon's
//	           enclave mode (ENC-M14-15) in the same process, which takes the SSH host key and answers EVIDENCE through
//	           this guest (Evidence)
//
// Held, by the owner's choice of only URnetwork's measured image in v1 (S-TRUST-1, QD-1634): checking SHA-256(B)
// against launch data (TDX MRCONFIGID, SEV-SNP HOST_DATA), a payload checked against B's root hash before it runs
// (EPC-1's second form), a register extended with SHA-256(B) (the third), and setup over SSH's secret s (the fourth).
// None is built; under the first form a rewritten B fails step 6's report data on the device, which computes SHA-256 of
// the B it made.
//
// A guest boots once; Evidence is safe for concurrent use once it has.

package sidecar

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hpke"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The launch input's names: identifiers of the image's and the providers' adapters'.
const (
	// A launch directory's two files.
	EnclaveLaunchBootstrapFileName = "bootstrap"
	EnclaveLaunchVmTokenFileName   = "vm_token"
	// A room's three variables (QD-1703): the per-VM token, the enclave's id in 32 lowercase hex, and its broker's https
	// url; any other variable of this prefix, B's among them, is a host input the init refuses.
	EnclaveLaunchVariablePrefix    = "UR_ENCLAVE_"
	EnclaveLaunchVmTokenVariable   = "UR_ENCLAVE_VM_TOKEN"
	EnclaveLaunchEnclaveIdVariable = "UR_ENCLAVE_ID"
	EnclaveLaunchBrokerUrlVariable = "UR_ENCLAVE_BROKER_URL"
)

// The evidence route's path under B's broker url (§14.3's POST compute/v1/enclaves/{id}/evidence, the compute host's
// /v1/...).
const enclaveGuestEvidenceRoute = "/v1/enclaves/%s/evidence"

// SEV-SNP's provider name as configfs-tsm gives it, which the device path gives too: an identifier of the kernel's. Only
// a quote of this provider carries a certificate table.
const enclaveGuestProviderSnp = "sev_guest"

var (
	// The host handed the init something beside B and the token, or B or the token outside their forms: nothing was
	// made, and the boot is over.
	ErrEnclaveBootRefused = errors.New("enclave boot refused its launch input")
	// The boot could not go on: a step failed, the broker refused the token, the bundle did not open, enrollment or
	// the join failed.
	ErrEnclaveBootFailed = errors.New("enclave boot failed")
	// A nonce this guest answers no evidence for: another size, all zeros, or one it remembers to have answered.
	ErrEnclaveGuestNonce = errors.New("the enclave answers no evidence for that nonce")
	// No quote or report: no TEE interface this guest can reach, or the TEE refused.
	ErrEnclaveGuestQuote = errors.New("the enclave's TEE gave no quote")
	// The broker refused the per-VM token for good: the incarnation is running, gone, or the token is not its.
	ErrEnclaveGuestBrokerRefused = errors.New("the broker refused the enclave's token")
)

// The init's settings (QD-702).
type EnclaveGuestSettings struct {
	// The formats' limits, which the device that made B reads alike. Nil is DefaultEnclaveFormatSettings.
	Formats *EnclaveFormatSettings
	// The launch directory the image mounts from the provider's launch input (ENC-M14-16).
	LaunchPath string
	// The per-VM token at most: 1 KiB.
	VmTokenMaxByteCount int
	// The most entries a launch directory may hold before the init stops reading it: 64. Past two it refuses anyway.
	LaunchEntryMaxCount int
	// configfs-tsm's reports directory (EPC-2).
	ConfigfsTsmPath string
	// The guest devices, for a kernel without configfs-tsm.
	TdxGuestDevicePath string
	SevGuestDevicePath string
	// The certificate buffer SEV-SNP's device is first asked with, grown once to what the host names: 4 KiB, a page.
	SnpCertificateTableFirstByteCount int
	// The most answered nonces an incarnation remembers, so one that is sent nonces without end keeps no more of them:
	// 4,096. Past it the oldest is forgotten and never a new one refused: an incarnation lives for months, and every SSH
	// session and every device's check takes one.
	NonceMaxCount int
	// How long one post of the evidence long poll may wait for the broker's answer: 90 s, past the broker's own hold
	// of a poll (§14.3).
	PollTimeout time.Duration
	// How long the init waits after a poll that failed before it posts again: 5 s.
	PollRetryInterval time.Duration
	// How long the init waits for its bundle from its first post, past which it ends: 30 minutes, past §11.6's
	// attesting and provisioned timeouts, by which the broker has destroyed the VM anyway.
	BundleWaitTimeout time.Duration
	// The most bytes of a poll's answer the init reads: 128 KiB, past a sealed bundle's bound.
	PollAnswerMaxByteCount int
}

// The design's values.
func DefaultEnclaveGuestSettings() *EnclaveGuestSettings {
	return &EnclaveGuestSettings{
		Formats:                           DefaultEnclaveFormatSettings(),
		LaunchPath:                        "/run/ur-enclave/launch",
		VmTokenMaxByteCount:               1024,
		LaunchEntryMaxCount:               64,
		ConfigfsTsmPath:                   "/sys/kernel/config/tsm/report",
		TdxGuestDevicePath:                "/dev/tdx_guest",
		SevGuestDevicePath:                "/dev/sev-guest",
		SnpCertificateTableFirstByteCount: 4 * 1024,
		NonceMaxCount:                     4096,
		PollTimeout:                       90 * time.Second,
		PollRetryInterval:                 5 * time.Second,
		BundleWaitTimeout:                 30 * time.Minute,
		PollAnswerMaxByteCount:            128 * 1024,
	}
}

// What the host handed the init: B and the token, or the token with the enclave's id and broker's url alone.
type EnclaveLaunchInput struct {
	// B's bytes as handed; empty where B comes from the broker.
	Bootstrap []byte
	// The per-VM token as handed.
	VmToken []byte
	// Where B comes from the broker (QD-1703): the enclave's id, 16 bytes, and its broker's https url.
	EnclaveId []byte
	BrokerUrl string
	// The names of anything else the host handed beside them, which refuses the boot.
	Extra []string
}

// Where the init reads its launch input. Safe for concurrent use.
type EnclaveLaunchSource interface {
	ReadLaunch(ctx context.Context) (*EnclaveLaunchInput, error)
}

// A launch directory the image mounts, holding exactly EnclaveLaunchBootstrapFileName and EnclaveLaunchVmTokenFileName,
// each a regular file; every other entry is named in Extra.
type EnclaveLaunchDirectory struct {
	Path     string
	Settings *EnclaveGuestSettings
}

// See EnclaveLaunchSource.
func (self *EnclaveLaunchDirectory) ReadLaunch(ctx context.Context) (*EnclaveLaunchInput, error) {
	directory, err := os.Open(self.Path)
	if err != nil {
		return nil, fmt.Errorf("%w: the launch directory does not open: %w", ErrEnclaveBootRefused, err)
	}
	defer directory.Close()
	entries, err := directory.ReadDir(self.Settings.LaunchEntryMaxCount + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: the launch directory does not list: %w", ErrEnclaveBootRefused, err)
	}
	input := &EnclaveLaunchInput{}
	readFile := func(entry os.DirEntry, maxByteCount int) ([]byte, error) {
		if !entry.Type().IsRegular() {
			return nil, fmt.Errorf("%w: %s is no regular file", ErrEnclaveBootRefused, entry.Name())
		}
		file, err := os.Open(filepath.Join(self.Path, entry.Name()))
		if err != nil {
			return nil, fmt.Errorf("%w: %s does not open: %w", ErrEnclaveBootRefused, entry.Name(), err)
		}
		defer file.Close()
		data, err := io.ReadAll(io.LimitReader(file, int64(maxByteCount)+1))
		if err != nil {
			return nil, fmt.Errorf("%w: %s does not read: %w", ErrEnclaveBootRefused, entry.Name(), err)
		}
		if maxByteCount < len(data) {
			return nil, fmt.Errorf("%w: %s is past %d bytes", ErrEnclaveBootRefused, entry.Name(), maxByteCount)
		}
		return data, nil
	}
	for _, entry := range entries {
		switch entry.Name() {
		case EnclaveLaunchBootstrapFileName:
			if input.Bootstrap, err = readFile(entry, self.Settings.Formats.BootstrapMaxByteCount); err != nil {
				return nil, err
			}
		case EnclaveLaunchVmTokenFileName:
			if input.VmToken, err = readFile(entry, self.Settings.VmTokenMaxByteCount); err != nil {
				return nil, err
			}
		default:
			input.Extra = append(input.Extra, entry.Name())
		}
	}
	return input, nil
}

// A room's environment (a provider that starts a container of URnetwork's image by digest, Cathedral's as offered,
// QD-1703): EnclaveLaunchVmTokenVariable, EnclaveLaunchEnclaveIdVariable and EnclaveLaunchBrokerUrlVariable, B then
// coming from the broker, and any other variable of EnclaveLaunchVariablePrefix named in Extra. The rest of the
// environment, PATH and the like, is the image's and read by nothing here.
type EnclaveLaunchEnvironment struct {
	// os.Environ's form.
	Environ  []string
	Settings *EnclaveGuestSettings
}

// See EnclaveLaunchSource.
func (self *EnclaveLaunchEnvironment) ReadLaunch(ctx context.Context) (*EnclaveLaunchInput, error) {
	input := &EnclaveLaunchInput{}
	for _, variable := range self.Environ {
		name, value, _ := strings.Cut(variable, "=")
		switch {
		case name == EnclaveLaunchEnclaveIdVariable:
			enclaveId, err := hex.DecodeString(value)
			if err != nil || len(enclaveId) != len(Id{}) || hex.EncodeToString(enclaveId) != value {
				return nil, fmt.Errorf("%w: %s is no enclave id in lowercase hex", ErrEnclaveBootRefused, name)
			}
			input.EnclaveId = enclaveId
		case name == EnclaveLaunchBrokerUrlVariable:
			if self.Settings.Formats.BrokerUrlMaxByteCount < len(value) {
				return nil, fmt.Errorf("%w: %s is past its bound", ErrEnclaveBootRefused, name)
			}
			input.BrokerUrl = value
		case name == EnclaveLaunchVmTokenVariable:
			if self.Settings.VmTokenMaxByteCount < len(value) {
				return nil, fmt.Errorf("%w: %s is past %d bytes", ErrEnclaveBootRefused, name, self.Settings.VmTokenMaxByteCount)
			}
			input.VmToken = []byte(value)
		case strings.HasPrefix(name, EnclaveLaunchVariablePrefix):
			input.Extra = append(input.Extra, name)
		}
	}
	return input, nil
}

// The image's own identity, as the image knows it from what was measured with it: its ur-enclave version, and its
// payload's root hash (the kernel command line's, ENC-M14-16). Nil where the image knows neither, a room's.
type EnclaveGuestImage struct {
	Version           string
	PayloadRootSha256 []byte
}

// A quote or report the guest's TEE gave.
type EnclaveGuestQuote struct {
	// configfs-tsm's provider name, or the device's: "tdx_guest" or "sev_guest".
	Provider string
	// The quote or report as the TEE gave it.
	Evidence []byte
	// SEV-SNP's certificate table, the extended report's (configfs-tsm's auxblob), as the host gave it; empty under TDX
	// and where the host gives none. The evidence answer carries it as certificate_table for a SEV-SNP report alone
	// (QD-1627), which a VLEK-signed report needs.
	CertificateTable []byte
}

// This TEE's own quote or report on 64 bytes of report data the guest chose (EPC-2). Safe for concurrent use.
type EnclaveGuestQuoter interface {
	Quote(ctx context.Context, reportData [attestReportDataByteCount]byte) (*EnclaveGuestQuote, error)
}

// A room's quoter where the provider gives the room no TEE interface of its own (Cathedral as offered, CO-54): no
// evidence, the answer carrying the keys alone, which only a device's path for that provider accepts (ENC-M14-07's
// ErrEnclaveUnattested, ENC-M14-08's Cathedral path). Never a fallback: the image's unit chooses it.
type EnclaveGuestUnattested struct{}

// Answers no evidence.
func (EnclaveGuestUnattested) Quote(ctx context.Context, reportData [attestReportDataByteCount]byte) (*EnclaveGuestQuote, error) {
	return &EnclaveGuestQuote{}, nil
}

// The guest's side of the evidence route (§14.3's POST …/{id}/evidence): post the last answer and wait for the broker's
// next. Safe for concurrent use.
type EnclaveGuestBroker interface {
	// Posts post, empty on the first, and answers the broker's next: a nonce, the sealed bundle, or neither where the
	// poll ended empty. ErrEnclaveGuestBrokerRefused once the broker refuses the token for good.
	Exchange(ctx context.Context, post *protocol.EnclaveVmEvidencePost) (*protocol.EnclaveVmEvidencePoll, error)
}

// The enclave and broker the evidence route is for: B's, or where B comes from the broker the room's environment's.
type EnclaveGuestBrokerTarget struct {
	BrokerUrl string
	// 16 bytes.
	EnclaveId []byte
}

// The evidence route over HTTP: the target's broker url, the enclave's id in the path, the token as its bearer,
// deterministic protobuf both ways (QD-1246). Its client is the caller's, whose dial carries the transport mark the
// firewall passes.
type EnclaveGuestBrokerHttp struct {
	endpoint string
	vmToken  string
	client   *http.Client
	settings *EnclaveGuestSettings
}

// The route for target's enclave under its broker url, refusing a url that is no https base.
func NewEnclaveGuestBrokerHttp(target *EnclaveGuestBrokerTarget, vmToken []byte, client *http.Client, settings *EnclaveGuestSettings) (*EnclaveGuestBrokerHttp, error) {
	if target == nil || len(target.EnclaveId) != len(Id{}) {
		return nil, fmt.Errorf("%w: no enclave to reach", ErrEnclaveBootRefused)
	}
	base, err := url.Parse(target.BrokerUrl)
	if err != nil || base.Scheme != "https" || base.Host == "" {
		return nil, fmt.Errorf("%w: the broker url is no https url", ErrEnclaveBootRefused)
	}
	if len(vmToken) == 0 || client == nil {
		return nil, fmt.Errorf("%w: no token or no client", ErrEnclaveBootRefused)
	}
	endpoint := strings.TrimSuffix(base.String(), "/") + fmt.Sprintf(enclaveGuestEvidenceRoute, hex.EncodeToString(target.EnclaveId))
	return &EnclaveGuestBrokerHttp{endpoint: endpoint, vmToken: string(vmToken), client: HttpClientWithoutRedirects(client), settings: settings}, nil
}

// See EnclaveGuestBroker. 200 carries the next item; 204 is an empty poll; 401, 403, 404 and 410 refuse the token for
// good; anything else is an error the caller retries.
func (self *EnclaveGuestBrokerHttp) Exchange(ctx context.Context, post *protocol.EnclaveVmEvidencePost) (*protocol.EnclaveVmEvidencePoll, error) {
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(post)
	if err != nil {
		return nil, err
	}
	pollCtx, cancel := context.WithTimeout(ctx, self.settings.PollTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(pollCtx, http.MethodPost, self.endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Authorization", "Bearer "+self.vmToken)
	request.Header.Set("Content-Type", computeServiceProtobufContentType)
	response, err := self.client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(response.Body, int64(self.settings.PollAnswerMaxByteCount)+1))
	if err != nil {
		return nil, err
	}
	switch response.StatusCode {
	case http.StatusOK:
	case http.StatusNoContent:
		return &protocol.EnclaveVmEvidencePoll{}, nil
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusGone:
		return nil, fmt.Errorf("%w: status %d", ErrEnclaveGuestBrokerRefused, response.StatusCode)
	default:
		return nil, fmt.Errorf("the evidence route answered status %d", response.StatusCode)
	}
	if self.settings.PollAnswerMaxByteCount < len(answer) {
		return nil, fmt.Errorf("a poll's answer past %d bytes", self.settings.PollAnswerMaxByteCount)
	}
	poll := &protocol.EnclaveVmEvidencePoll{}
	if err := proto.Unmarshal(answer, poll); err != nil {
		return nil, fmt.Errorf("a poll's answer that does not parse: %w", err)
	}
	return poll, nil
}

// The incarnation's keys, step 4's, each a seed in memory: P's until step 8 erases it.
type enclaveGuestKeys struct {
	provisioningSeed []byte
	sshHostSeed      []byte
	identitySeed     []byte
	identityPublic   []byte
	clientKeySeed    []byte
	readerKeySeed    []byte
	public           *protocol.EnclavePublicKeys
	// H
	keysSha256 [sha256.Size]byte
}

// Step 4's keys from crypto/rand, refusing a seed the X-Wing KEM does not take.
func newEnclaveGuestKeys() (*enclaveGuestKeys, error) {
	seed := func(kind string, byteCount int) []byte {
		seed := make([]byte, byteCount)
		// never fails: since Go 1.24 a broken system generator crashes the program instead
		cryptorand.Read(seed)
		testHookSecret(kind, seed)
		return seed
	}
	// X-Wing's seeds are 32 bytes, the identity key's the signing seam's, the SSH host key's and the ClientKey's Ed25519's
	keys := &enclaveGuestKeys{
		provisioningSeed: seed("enclave_provisioning_key", 32),
		sshHostSeed:      seed("enclave_ssh_host_key", ed25519.SeedSize),
		identitySeed:     seed("identity_key", bridge.SigningSeedByteCount),
		clientKeySeed:    seed("ClientKey", ed25519.SeedSize),
		readerKeySeed:    seed("ReaderKey", 32),
	}
	xWingPublic := func(seed []byte) ([]byte, error) {
		privateKey, err := hpke.MLKEM768X25519().NewPrivateKey(seed)
		if err != nil {
			return nil, err
		}
		return privateKey.PublicKey().Bytes(), nil
	}
	ed25519Public := func(seed []byte) []byte {
		return ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	}
	// the identity key is a double key, which the keys and H name by its 32-byte hash (QD-1736)
	identityKey, err := bridge.NewSigningKey(keys.identitySeed)
	if err != nil {
		keys.erase()
		return nil, err
	}
	keys.identityPublic = identityKey.PublicKey()
	identityKeySha256 := bridge.SigningKeyHash(keys.identityPublic)
	provisioningPublic, err := xWingPublic(keys.provisioningSeed)
	if err != nil {
		keys.erase()
		return nil, err
	}
	readerPublic, err := xWingPublic(keys.readerKeySeed)
	if err != nil {
		keys.erase()
		return nil, err
	}
	keys.public = &protocol.EnclavePublicKeys{
		ProvisioningPublicKey: provisioningPublic,
		SshHostPublicKey:      ed25519Public(keys.sshHostSeed),
		IdentityPublicKey:     identityKeySha256[:],
		ClientPublicKey:       ed25519Public(keys.clientKeySeed),
		ReaderPublicKey:       readerPublic,
	}
	if keys.keysSha256, err = EnclavePublicKeysSha256(keys.public); err != nil {
		keys.erase()
		return nil, err
	}
	return keys, nil
}

// Erases P alone: step 8's, once the bundle opened.
func (self *enclaveGuestKeys) eraseProvisioning() {
	clear(self.provisioningSeed)
	self.provisioningSeed = nil
}

// Erases every seed.
func (self *enclaveGuestKeys) erase() {
	self.eraseProvisioning()
	for _, seed := range [][]byte{self.sshHostSeed, self.identitySeed, self.clientKeySeed, self.readerKeySeed} {
		clear(seed)
	}
}

// What the boot hands its caller's join, all of it in memory.
type EnclaveGuestJoined struct {
	// Only a deliberately selected room quoter admits a key-only health response.
	room bool
	// B's bytes as read, and B parsed.
	BootstrapBytes []byte
	Bootstrap      *protocol.EnclaveBootstrap
	// The incarnation's sidecar, as the device drew it.
	SidecarId Id
	// The incarnation's SSH host key, which stays in the daemon (ENC-M14-15's EnclaveHostKeySigner).
	SshHostKey ed25519.PrivateKey
	// The settings the bundle carried: enclaves/<id>.json as the sponsor's vault held it, and an agents' enclave's
	// harness config keys.
	EnclaveSettings []byte
	HarnessConfig   []byte
}

// What NewEnclaveGuest takes.
type EnclaveGuestArgs struct {
	// Nil is DefaultEnclaveGuestSettings.
	Settings *EnclaveGuestSettings
	// The image's identity, nil where it knows none.
	Image  *EnclaveGuestImage
	Launch EnclaveLaunchSource
	Quoter EnclaveGuestQuoter
	// The evidence route for the target and the token: NewEnclaveGuestBrokerHttp over the caller's marked client, a
	// test's.
	Broker func(target *EnclaveGuestBrokerTarget, vmToken []byte) (EnclaveGuestBroker, error)
	// The host firewall, and the tun its table names; nil refuses the boot, since nothing may dial before it.
	Firewall     *EnclaveHostFirewall
	TunInterface string
	// The scratch volume, nil for a room that has none of its own.
	Scratch *EnclaveScratchVolume
	// Sidecar.Enroll of the Sidecar the daemon runs on, on a memory keychain.
	Enroll func(ctx context.Context, credential *SidecarEnrollCredential) error
	// The join (the file header): nil ends the boot at enrollment, failed, since nothing would make it ready.
	Join func(ctx context.Context, joined *EnclaveGuestJoined) error
	// Nil is real time.
	Clock Clock
	// Nil is no logging.
	Log Logger
}

// See the file header.
type EnclaveGuest struct {
	args     *EnclaveGuestArgs
	settings *EnclaveGuestSettings
	clock    Clock
	log      Logger

	stateLock sync.Mutex
	booted    bool
	// B as read, once read
	bootstrapBytes  []byte
	bootstrap       *protocol.EnclaveBootstrap
	bootstrapSha256 [sha256.Size]byte
	keys            *enclaveGuestKeys
	// the nonces answered last, by their bytes, and in the order they came
	nonces     map[string]bool
	nonceOrder []string
}

// A guest that has not booted, refusing args it cannot boot on.
func NewEnclaveGuest(args *EnclaveGuestArgs) (*EnclaveGuest, error) {
	if args == nil || args.Launch == nil || args.Quoter == nil || args.Broker == nil || args.Enroll == nil {
		return nil, fmt.Errorf("%w: a guest needs its launch input, quoter, broker and enrollment", ErrEnclaveBootFailed)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultEnclaveGuestSettings()
	}
	if settings.Formats == nil {
		settings.Formats = DefaultEnclaveFormatSettings()
	}
	clock := args.Clock
	if clock == nil {
		clock = RealClock{}
	}
	return &EnclaveGuest{args: args, settings: settings, clock: clock, log: loggerOrDefault(args.Log), nonces: map[string]bool{}}, nil
}

// §11.7's enclave side, once: the file header's steps in order, answering only once the join returned, or the first
// step that failed. Every key it made is erased on the way out unless the join took it.
func (self *EnclaveGuest) Boot(ctx context.Context) error {
	started := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		started := self.booted
		self.booted = true
		return started
	}()
	if started {
		return fmt.Errorf("%w: booted once already", ErrEnclaveBootFailed)
	}
	input, err := self.args.Launch.ReadLaunch(ctx)
	if err != nil {
		return err
	}
	if 0 < len(input.Extra) {
		slices.Sort(input.Extra)
		return fmt.Errorf("%w: the host handed %q beside B", ErrEnclaveBootRefused, input.Extra[0])
	}
	if len(input.VmToken) == 0 || self.settings.VmTokenMaxByteCount < len(input.VmToken) {
		return fmt.Errorf("%w: no per-VM token in its bound", ErrEnclaveBootRefused)
	}
	var bootstrapBytes []byte
	var bootstrap *protocol.EnclaveBootstrap
	var target *EnclaveGuestBrokerTarget
	switch {
	case 0 < len(input.Bootstrap) && len(input.EnclaveId) == 0 && input.BrokerUrl == "":
		// B handed at launch: the route is B's
		if bootstrap, err = self.takeBootstrap(input.Bootstrap, nil); err != nil {
			return err
		}
		bootstrapBytes = bytes.Clone(input.Bootstrap)
		target = &EnclaveGuestBrokerTarget{BrokerUrl: bootstrap.GetBrokerUrl(), EnclaveId: bootstrap.GetEnclaveId()}
	case len(input.Bootstrap) == 0 && len(input.EnclaveId) == len(Id{}) && input.BrokerUrl != "":
		// B from the broker (QD-1703): the route is the environment's, and B comes once the table is in
		target = &EnclaveGuestBrokerTarget{BrokerUrl: input.BrokerUrl, EnclaveId: bytes.Clone(input.EnclaveId)}
	default:
		return fmt.Errorf("%w: the launch input names neither B nor its enclave and broker alone", ErrEnclaveBootRefused)
	}

	// nothing dials or listens before the table is in, closed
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

	broker, err := self.args.Broker(target, input.VmToken)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrEnclaveBootFailed, err)
	}
	// the bundle's wait runs from the first post, B's within it
	deadline := self.clock.Now().Add(self.settings.BundleWaitTimeout)
	if bootstrap == nil {
		if bootstrapBytes, bootstrap, err = self.awaitBootstrap(ctx, broker, target, deadline); err != nil {
			return err
		}
	}

	keys, err := newEnclaveGuestKeys()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrEnclaveBootFailed, err)
	}
	// the seeds go whatever comes: the keychain holds its own copies once enrolled, and the join its SSH host key
	defer keys.erase()
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.keys = keys
	}()

	sealed, err := self.answerUntilBundle(ctx, broker, deadline)
	if err != nil {
		return err
	}
	bundle, err := self.openBundle(sealed)
	if err != nil {
		return err
	}
	sidecarId, err := IdFromBytes(bundle.GetSidecarId())
	if err != nil {
		return fmt.Errorf("%w: the bundle names no sidecar", ErrEnclaveBootFailed)
	}
	credential := &SidecarEnrollCredential{
		AuthKey: bundle.GetAuthKey(),
		Anchor: &SidecarEnrollAnchor{
			GenesisSha256: bytes.Clone(bundle.GetGenesisSha256()),
			HeadVersion:   bundle.GetHead().GetVersion(),
			HeadChain:     bytes.Clone(bundle.GetHead().GetChain()),
		},
		DeviceSpec: "ur enclave",
		AttestedKeys: &SidecarAttestedKeys{
			SidecarId:     sidecarId,
			IdentitySeed:  bytes.Clone(keys.identitySeed),
			ClientKeySeed: bytes.Clone(keys.clientKeySeed),
			ReaderKeySeed: bytes.Clone(keys.readerKeySeed),
		},
	}
	bundle.AuthKey = ""
	testHookBarrier("enclave.guest.enroll.before", sidecarId.String())
	err = self.args.Enroll(ctx, credential)
	testHookBarrier("enclave.guest.enroll.after", sidecarId.String())
	if err != nil {
		return fmt.Errorf("%w: enrollment: %w", ErrEnclaveBootFailed, err)
	}
	if self.args.Join == nil {
		return fmt.Errorf("%w: nothing joins the network after enrollment (ENC-M14-15's enclave mode)", ErrEnclaveBootFailed)
	}
	joined := &EnclaveGuestJoined{
		room:            self.unattested() && bootstrap.GetCloud() == "",
		BootstrapBytes:  bytes.Clone(bootstrapBytes),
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

// Whether this guest is a room whose provider gives it no TEE interface. The image's unit says so (EnclaveGuestArgs'
// Quoter), never the broker, B or a peer.
func (self *EnclaveGuest) unattested() bool {
	switch self.args.Quoter.(type) {
	case EnclaveGuestUnattested, *EnclaveGuestUnattested:
		return true
	}
	return false
}

// Takes B as read: its one encoding, the enclave and broker the room's environment named where B came from the broker
// (target, nil where the launch input carried B), and the image's version and payload where the image knows them; kept
// for Evidence and the bundle's binding.
func (self *EnclaveGuest) takeBootstrap(bootstrapBytes []byte, target *EnclaveGuestBrokerTarget) (*protocol.EnclaveBootstrap, error) {
	bootstrap, err := ParseEnclaveBootstrap(bootstrapBytes, self.settings.Formats)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEnclaveBootRefused, err)
	}
	if target != nil && (!bytes.Equal(bootstrap.GetEnclaveId(), target.EnclaveId) || bootstrap.GetBrokerUrl() != target.BrokerUrl) {
		return nil, fmt.Errorf("%w: B names another enclave or broker than the room's environment", ErrEnclaveBootRefused)
	}
	if image := self.args.Image; image != nil {
		switch {
		case image.Version != "" && image.Version != bootstrap.GetImageVersion():
			return nil, fmt.Errorf("%w: B names another image version than this one's", ErrEnclaveBootRefused)
		case 0 < len(image.PayloadRootSha256) && !bytes.Equal(image.PayloadRootSha256, bootstrap.GetPayloadRootSha256()):
			return nil, fmt.Errorf("%w: B names another payload than the one this image measured", ErrEnclaveBootRefused)
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.bootstrapBytes = bytes.Clone(bootstrapBytes)
	self.bootstrap = bootstrap
	self.bootstrapSha256 = EnclaveBootstrapSha256(bootstrapBytes)
	return bootstrap, nil
}

// One exchange of the long poll, post posted again after PollRetryInterval while it fails for a passing cause; the
// boot's end where ctx ends, the broker refuses the token, or deadline passes, waiting for what it names.
func (self *EnclaveGuest) exchange(ctx context.Context, broker EnclaveGuestBroker, post *protocol.EnclaveVmEvidencePost, deadline time.Time, waiting string) (*protocol.EnclaveVmEvidencePoll, error) {
	for {
		if !self.clock.Now().Before(deadline) {
			return nil, fmt.Errorf("%w: no %s within %s", ErrEnclaveBootFailed, waiting, self.settings.BundleWaitTimeout)
		}
		poll, err := broker.Exchange(ctx, post)
		switch {
		case ctx.Err() != nil:
			return nil, fmt.Errorf("%w: %w", ErrEnclaveBootFailed, ctx.Err())
		case errors.Is(err, ErrEnclaveGuestBrokerRefused):
			return nil, fmt.Errorf("%w: %w", ErrEnclaveBootFailed, err)
		case err != nil:
			self.log.Warningf("[enclave]the evidence route failed, posting again: %v", err)
			select {
			case <-ctx.Done():
				return nil, fmt.Errorf("%w: %w", ErrEnclaveBootFailed, ctx.Err())
			case <-self.clock.After(self.settings.PollRetryInterval):
			}
			continue
		}
		return poll, nil
	}
}

// B from the broker (QD-1703): empty posts until an answer carries B, which takeBootstrap holds to target. A nonce or a
// bundle before B goes unanswered, since no key exists yet, and the device that put it times out.
func (self *EnclaveGuest) awaitBootstrap(ctx context.Context, broker EnclaveGuestBroker, target *EnclaveGuestBrokerTarget, deadline time.Time) ([]byte, *protocol.EnclaveBootstrap, error) {
	for {
		poll, err := self.exchange(ctx, broker, &protocol.EnclaveVmEvidencePost{}, deadline, "B")
		if err != nil {
			return nil, nil, err
		}
		if bootstrapBytes := poll.GetBootstrap(); 0 < len(bootstrapBytes) {
			bootstrap, err := self.takeBootstrap(bootstrapBytes, target)
			if err != nil {
				return nil, nil, err
			}
			return bytes.Clone(bootstrapBytes), bootstrap, nil
		}
		if 0 < len(poll.GetNonce()) || 0 < len(poll.GetSealedBundle()) {
			self.log.Warningf("[enclave]the broker sent a nonce or a bundle before B, which goes unanswered")
		}
	}
}

// Step 5's loop: post, take the broker's next, answer each nonce, until the sealed bundle comes, the broker refuses
// the token, ctx ends or deadline passes. A B an answer carries now is ignored: the boot holds its own.
func (self *EnclaveGuest) answerUntilBundle(ctx context.Context, broker EnclaveGuestBroker, deadline time.Time) ([]byte, error) {
	post := &protocol.EnclaveVmEvidencePost{}
	for {
		poll, err := self.exchange(ctx, broker, post, deadline, "bundle")
		if err != nil {
			return nil, err
		}
		if sealed := poll.GetSealedBundle(); 0 < len(sealed) {
			return sealed, nil
		}
		post = &protocol.EnclaveVmEvidencePost{}
		if nonce := poll.GetNonce(); 0 < len(nonce) {
			answer, err := self.Evidence(ctx, nonce)
			if err != nil {
				// a nonce this guest does not answer gets no answer; the device that put it times out
				self.log.Warningf("[enclave]a nonce went unanswered: %v", err)
				continue
			}
			// Send the full public identity only on this brokered provisioning
			// path. H and the quote still use the fixed hash in Keys (QD-2075).
			self.stateLock.Lock()
			if self.keys != nil {
				answer.IdentityPublicKey = bytes.Clone(self.keys.identityPublic)
			}
			self.stateLock.Unlock()
			if !enclaveProvisionIdentity(answer) {
				return nil, ErrEnclaveBootFailed
			}
			// the broker relays the answer's bytes and decodes none of them
			answerBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(answer)
			if err != nil {
				return nil, fmt.Errorf("%w: %w", ErrEnclaveBootFailed, err)
			}
			post = &protocol.EnclaveVmEvidencePost{Nonce: bytes.Clone(nonce), Answer: answerBytes}
		}
	}
}

// Step 5's answer to nonce, and EVIDENCE's after the join: this TEE's quote or report on ur-enclave-v1's report data
// over nonce, SHA-256(B) and H, with the five public keys; none it remembers answered again (ErrEnclaveGuestNonce), and none
// before the keys exist.
func (self *EnclaveGuest) Evidence(ctx context.Context, nonce []byte) (*protocol.EnclaveEvidenceAnswer, error) {
	return self.evidence(ctx, nonce, nil)
}

// The quote of Google Cloud's Shielded VM vTPM over nonce, which stands beside an SEV-SNP report binding keys in the boot's
// evidence alone (enclave_guest_cloud.go): a later challenge leaves the vTPM untouched.
type enclaveGuestVtpmQuoter func(nonce []byte, keys *protocol.EnclavePublicKeys) (*protocol.EnclaveVtpmQuote, error)

// Evidence with the vTPM's quote beside an SEV-SNP report, nil where the cloud has none.
func (self *EnclaveGuest) evidence(ctx context.Context, nonce []byte, vtpm enclaveGuestVtpmQuoter) (*protocol.EnclaveEvidenceAnswer, error) {
	return self.challenge(ctx, nonce, nil, vtpm)
}

// Only the authenticated SSH transport supplies the exchange hash. Consume the
// nonce under the same lock as provisioning, then release it before quoting.
func (self *EnclaveGuest) quoteEvidence(ctx context.Context, nonce, exchange []byte) (*protocol.EnclaveEvidenceAnswer, error) {
	return self.challenge(ctx, nonce, exchange, nil)
}

// A single nonce registry covers ordinary challenges, boot and SSH.
func (self *EnclaveGuest) challenge(ctx context.Context, nonce, exchange []byte, vtpm enclaveGuestVtpmQuoter) (*protocol.EnclaveEvidenceAnswer, error) {
	var bootstrapSha256 [sha256.Size]byte
	var public *protocol.EnclavePublicKeys
	var keysSha256 [sha256.Size]byte
	err := func() error {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.keys == nil {
			return fmt.Errorf("%w: no keys yet", ErrEnclaveGuestNonce)
		}
		if err := CheckEnclaveEvidenceRequest(&protocol.EnclaveEvidenceRequest{Nonce: nonce}, self.settings.Formats); err != nil {
			return fmt.Errorf("%w: %w", ErrEnclaveGuestNonce, err)
		}
		if self.nonces[string(nonce)] {
			return fmt.Errorf("%w: answered already", ErrEnclaveGuestNonce)
		}
		if 0 < len(self.nonceOrder) && self.settings.NonceMaxCount <= len(self.nonceOrder) {
			delete(self.nonces, self.nonceOrder[0])
			self.nonceOrder = self.nonceOrder[1:]
		}
		self.nonces[string(nonce)] = true
		self.nonceOrder = append(self.nonceOrder, string(nonce))
		bootstrapSha256 = self.bootstrapSha256
		if exchange == nil {
			public = proto.Clone(self.keys.public).(*protocol.EnclavePublicKeys)
			keysSha256 = self.keys.keysSha256
		} else if len(exchange) == 0 || self.bootstrap.GetRole() != protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS {
			return ErrEnclaveGuestNonce
		}
		return nil
	}()
	if err != nil {
		return nil, err
	}
	// setup over SSH's s is held with that form (QD-1634): none rides the report data
	var reportData [attestReportDataByteCount]byte
	if exchange == nil {
		reportData, err = AttestReportDataEnclave(nonce, bootstrapSha256[:], keysSha256[:], nil)
	} else {
		reportData, err = AttestReportDataEnclaveSession(nonce, exchange)
	}
	if err != nil {
		return nil, err
	}
	quote, err := self.args.Quoter.Quote(ctx, reportData)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEnclaveGuestQuote, err)
	}
	// a room answers its keys alone, and to a nonce alone, since it binds no session to a TEE it does not have; every other
	// guest answers with evidence or not at all
	if quote == nil || (len(quote.Evidence) == 0) != (self.unattested() && exchange == nil) {
		return nil, ErrEnclaveGuestQuote
	}
	if self.settings.Formats.EvidenceMaxByteCount < len(quote.Evidence) {
		return nil, fmt.Errorf("%w: evidence of %d bytes", ErrEnclaveGuestQuote, len(quote.Evidence))
	}
	answer := &protocol.EnclaveEvidenceAnswer{Evidence: bytes.Clone(quote.Evidence), Keys: public}
	// the host's certificate table rides with a VLEK-signed SEV-SNP report alone, as the host gave it (QD-1526, QD-1627):
	// a device fetches a chip's VCEK itself, so a report of its own key carries none, and a TDX quote none either,
	// whatever an interface handed beside them
	if quote.Provider == enclaveGuestProviderSnp && 0 < len(quote.CertificateTable) && attestSnpReportSigner(quote.Evidence) != AttestSnpSignerVcek {
		if self.settings.Formats.EvidenceMaxByteCount < len(quote.CertificateTable) {
			return nil, fmt.Errorf("%w: a certificate table of %d bytes", ErrEnclaveGuestQuote, len(quote.CertificateTable))
		}
		answer.CertificateTable = bytes.Clone(quote.CertificateTable)
	}
	if quote.Provider == enclaveGuestProviderSnp && vtpm != nil {
		if answer.VtpmQuote, err = vtpm(nonce, answer.GetKeys()); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrEnclaveGuestQuote, err)
		}
	}
	return answer, nil
}

// Step 8's opening: the bundle under B's binding with P, then P erased whatever came of it, before anything else is
// done with what it held.
func (self *EnclaveGuest) openBundle(sealed []byte) (*protocol.EnclaveProvisionBundle, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	keys := self.keys
	defer keys.eraseProvisioning()
	if len(keys.provisioningSeed) == 0 {
		return nil, fmt.Errorf("%w: P is erased", ErrEnclaveBootFailed)
	}
	provisioningKey, err := hpke.MLKEM768X25519().NewPrivateKey(keys.provisioningSeed)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEnclaveBootFailed, err)
	}
	binding, err := NewEnclaveBundleBinding(self.bootstrap, self.bootstrapBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEnclaveBootFailed, err)
	}
	bundle, err := OpenEnclaveProvisionBundle(provisioningKey, sealed, binding, self.settings.Formats)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEnclaveBootFailed, err)
	}
	return bundle, nil
}

// configfs-tsm's report attributes (Linux's Documentation/ABI/testing/configfs-tsm-report): identifiers of the kernel's.
const (
	enclaveTsmInblob     = "inblob"
	enclaveTsmOutblob    = "outblob"
	enclaveTsmAuxblob    = "auxblob"
	enclaveTsmProvider   = "provider"
	enclaveTsmGeneration = "generation"
	// The generation a report entry reads after its one write of inblob.
	enclaveTsmGenerationAfterOneWrite = "1"
)

// configfs-tsm's reports directory as the quoter uses it: a fresh entry made, its attributes written and read, then
// removed. The kernel's is EnclaveGuestConfigfsDirectory; a test's computes its outblob from its inblob.
type EnclaveGuestConfigfs interface {
	// Makes the entry name, whose attributes the kernel then provides.
	Mkdir(name string) error
	WriteAttribute(name string, attribute string, data []byte) error
	// The attribute's bytes, at most maxByteCount; os.ErrNotExist where the provider gives none.
	ReadAttribute(name string, attribute string, maxByteCount int) ([]byte, error)
	Remove(name string) error
}

// configfs-tsm's reports directory at its path.
type EnclaveGuestConfigfsDirectory struct {
	Path string
}

// See EnclaveGuestConfigfs.
func (self *EnclaveGuestConfigfsDirectory) Mkdir(name string) error {
	return os.Mkdir(filepath.Join(self.Path, name), 0o700)
}

// See EnclaveGuestConfigfs. One write, as configfs takes an attribute's value.
func (self *EnclaveGuestConfigfsDirectory) WriteAttribute(name string, attribute string, data []byte) error {
	file, err := os.OpenFile(filepath.Join(self.Path, name, attribute), os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	_, writeErr := file.Write(data)
	return errors.Join(writeErr, file.Close())
}

// See EnclaveGuestConfigfs.
func (self *EnclaveGuestConfigfsDirectory) ReadAttribute(name string, attribute string, maxByteCount int) ([]byte, error) {
	file, err := os.Open(filepath.Join(self.Path, name, attribute))
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, int64(maxByteCount)+1))
	if err != nil {
		return nil, err
	}
	if maxByteCount < len(data) {
		return nil, fmt.Errorf("%s past %d bytes", attribute, maxByteCount)
	}
	return data, nil
}

// See EnclaveGuestConfigfs.
func (self *EnclaveGuestConfigfsDirectory) Remove(name string) error {
	return os.Remove(filepath.Join(self.Path, name))
}

// The quoter over configfs-tsm (EPC-2's first way): a report entry of a random name made for each quote, the report
// data written to its inblob once, its outblob read as the quote or report and its auxblob as SEV-SNP's certificate
// table, its provider naming the TEE, and its generation read last, which must show that one write alone, so no other
// writer's report data was quoted; the entry is removed whatever came of it. Safe for concurrent use: each quote has an
// entry of its own.
type EnclaveGuestConfigfsQuoter struct {
	Configfs EnclaveGuestConfigfs
	Settings *EnclaveGuestSettings
}

// See EnclaveGuestQuoter.
func (self *EnclaveGuestConfigfsQuoter) Quote(ctx context.Context, reportData [attestReportDataByteCount]byte) (*EnclaveGuestQuote, error) {
	var nameBytes [8]byte
	// never fails: since Go 1.24 a broken system generator crashes the program instead
	cryptorand.Read(nameBytes[:])
	name := "ur-" + hex.EncodeToString(nameBytes[:])
	if err := self.Configfs.Mkdir(name); err != nil {
		return nil, fmt.Errorf("%w: configfs-tsm: %w", ErrEnclaveGuestQuote, err)
	}
	// a leftover entry holds no secret: its inblob is report data the evidence publishes anyway
	defer self.Configfs.Remove(name)
	if err := self.Configfs.WriteAttribute(name, enclaveTsmInblob, reportData[:]); err != nil {
		return nil, fmt.Errorf("%w: configfs-tsm's inblob: %w", ErrEnclaveGuestQuote, err)
	}
	maxByteCount := self.Settings.Formats.EvidenceMaxByteCount
	evidence, err := self.Configfs.ReadAttribute(name, enclaveTsmOutblob, maxByteCount)
	if err != nil || len(evidence) == 0 {
		return nil, fmt.Errorf("%w: configfs-tsm's outblob: %v", ErrEnclaveGuestQuote, err)
	}
	certificateTable, err := self.Configfs.ReadAttribute(name, enclaveTsmAuxblob, maxByteCount)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%w: configfs-tsm's auxblob: %w", ErrEnclaveGuestQuote, err)
	}
	provider, err := self.Configfs.ReadAttribute(name, enclaveTsmProvider, maxByteCount)
	if err != nil {
		return nil, fmt.Errorf("%w: configfs-tsm's provider: %w", ErrEnclaveGuestQuote, err)
	}
	generation, err := self.Configfs.ReadAttribute(name, enclaveTsmGeneration, maxByteCount)
	if err != nil {
		return nil, fmt.Errorf("%w: configfs-tsm's generation: %w", ErrEnclaveGuestQuote, err)
	}
	if strings.TrimSpace(string(generation)) != enclaveTsmGenerationAfterOneWrite {
		return nil, fmt.Errorf("%w: configfs-tsm's entry was written by another as well", ErrEnclaveGuestQuote)
	}
	return &EnclaveGuestQuote{
		Provider:         strings.TrimSpace(string(provider)),
		Evidence:         evidence,
		CertificateTable: certificateTable,
	}, nil
}

// The build's TEE quoter: the enclave's leg sets it (enclave_guest_quote_linux.go); nil elsewhere.
var enclaveGuestBuildQuoter func(settings *EnclaveGuestSettings) EnclaveGuestQuoter

// This build's TEE quoter over settings: configfs-tsm, then the guest devices, on the enclave's leg; on any other
// build an error, since nothing else reaches a TEE.
func EnclaveGuestBuildQuoter(settings *EnclaveGuestSettings) (EnclaveGuestQuoter, error) {
	if enclaveGuestBuildQuoter == nil {
		return nil, fmt.Errorf("%w: this build reaches no TEE", ErrEnclaveGuestQuote)
	}
	return enclaveGuestBuildQuoter(settings), nil
}

// The kernel command line's arguments that name the measured image's payload root hash, systemd's verity
// generators': usrhash for a verity /usr, roothash for a verity root. Identifiers of systemd's.
var enclaveGuestRootHashArguments = []string{"usrhash", "roothash"}

// The payload root hash the kernel command line names, a 32-byte SHA-256 verity root in hex, nil where it names none
// or one of another form; usrhash first.
func ParseEnclaveGuestCmdlineRootHash(cmdline string) []byte {
	fields := strings.Fields(cmdline)
	for _, argument := range enclaveGuestRootHashArguments {
		for _, field := range fields {
			name, value, found := strings.Cut(field, "=")
			if !found || name != argument {
				continue
			}
			rootHash, err := hex.DecodeString(value)
			if err != nil || len(rootHash) != sha256.Size {
				return nil
			}
			return rootHash
		}
	}
	return nil
}
