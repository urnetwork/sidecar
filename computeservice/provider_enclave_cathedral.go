// Cathedral's enclave adapter, as offered (DESIGN-COMPUTE §11.3, §4.6; R-ENC-10; ENC-M14-23; the owner's decision of 27
// November 2026, design/reports/Cathedral enclave integration.md's "What the owner decided", confirmed in QD-1632):
// Cathedral (SN94; Polaris Cloud LLC) runs URnetwork's enclaves as containers, "rooms", in the one SEV-SNP guest VM of
// URnetwork's dedicated host, created through Cathedral's API with URnetwork's account key. The owner chose it as
// offered, an exception to the design's end-to-end rule, which every surface discloses:
//
//	trust       a room has no attestation of its own, and URnetwork's account key and Cathedral's API and broker can
//	            run commands inside a running room, so no device takes anything from VmEvidence (not offered) and
//	            the shapes carry no TEE label, ComputeLabelNone; a device provisions a room only after its sponsor
//	            acknowledged enclave:cathedral's as-offered text (ENC-M14-08), and every card shows the owner's badge
//	            (sidecar.EnclaveCathedralBadge). Every network's rooms share the one guest (Q-CATH-3)
//	gate        none: "Enclaves are not gated. We have two providers at merge." The adapter serves where a deployment
//	            enables it and its compute_provider row reads gated, as every adapter does (provider_registry.go),
//	            in production too, unlike the reference provider; G-PROV-cathedral gates nothing as offered
//	create      POST /v1/sandboxes under Idempotency-Key, SHA-256 of the enclave id and the incarnation, so a retried
//	            call never makes two rooms: required_hardware amd_sev_snp; tenancy dedicated on the dedicated host
//	            with its chip required (require_chip_id), and the room image of B's image version, the room build of
//	            ur-enclave (ENC-M14-16), by its digest, all three from the enclaves line of the newest verified policy
//	            (QD-1698), never a request's: this deployment's settings name the same three and are refused where they
//	            differ, so they add no authority; network internet with network_capability tun, the one egress ur tun can own, any other
//	            refused (EPC-4); lifetime_policy until_delete; the shape's template and disk; a spend cap of the
//	            shape's price over MaxSpendDays; and env_vars carrying the per-VM token, the enclave's id and B's
//	            broker url, the room's launch input (`ur enclave boot --launch=env --evidence=none --scratch=none`), the
//	            room taking B from the broker's answer to its first post (QD-1703), so B's network and device ids never
//	            cross Cathedral's API, which reads env values in plaintext. Nothing else rides: no label, name or
//	            network id
//	shapes      cpu-2 on sealed-4x8 and cpu-4 on sealed-8x16, no cpu-8 (Q-CATH-7), and entry 23's smallest, cpu-1 on
//	            sealed-1x2 and cpu-2s on sealed-2x4 (DESIGN-SECOND-PASS.md §48.14, D-TIER-16, Q-TIER-8, Q-TIER-9), at
//	            the guide's per-hour prices in dollars, Cathedral's "gamma" its dollar, the catalog adding the 1.20
//	            markup; their disk is Cathedral's budget, 10 GiB on the dedicated host today, 64 GiB asked. cpu-1 is the
//	            network's indexer enclave's default and the shape a compute tier's grant is priced on; it sells at
//	            sealed-1x2's price only once Cathedral passes G-PROV-cathedral (§48.14, the handoff's "What waits")
//	status      GET /v1/sandboxes/{id}, its state word mapped by the settings' table; a room the host's restart ended
//	            is lost (§11.11). A word the table does not hold is an error, never a state guessed
//	delete      DELETE /v1/sandboxes/{id} under an idempotency key of its own; a room already gone (404) is deleted
//	list        GET /v1/sandboxes, every room of the account, which the orchestrator's reconciliation pages on where
//	            URnetwork made no such room (§10.5; enclave_lost_rooms.go): on a shared guest an unknown room is a
//	            co-tenant. A list that says it goes on, or holds no rooms' field at all, is refused as half a list
//	payment     the account key's USD at launch, gamma later (Q-CATH-5): the deployment's payment setup, as every
//	            adapter's; an operator pays when the low-balance page fires (QD-1637). Cathedral documents no balance
//	            route the adapter reads, so Balance refuses, naming that, until one is
//	credentials the account key, from Cathedral's section of compute-providers.yml (api_key), in vault on the
//	            computeservice hosts alone, rotated (Q-CATH-10); never in a test, a log or an error
//
// The routes, their fields and their state words are Cathedral's guide of 26 November 2026 and its public pages as the
// report read them on 28 November; none is verified against the live API, which the staging pilot does (Q-CATH-11,
// QD-1233). What the guide leaves undocumented is refused here, named, never guessed: the balance, a room's own
// report, and any state word outside the table.
//
// Safe for concurrent use.

package computeservice

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
)

// Cathedral's routes and the create's fixed values: identifiers of its API.
const (
	computeCathedralSandboxesPath = "/v1/sandboxes"
	computeCathedralHardware      = "amd_sev_snp"
	computeCathedralTenancy       = "dedicated"
	computeCathedralNetwork       = "internet"
	computeCathedralCapability    = "tun"
	computeCathedralLifetime      = "until_delete"
	computeCathedralJsonType      = "application/json"
	// The idempotency keys' domains, so a create's key and a delete's never meet.
	computeCathedralCreateKeyDomain = "urnetwork-sidecar-v1/cathedral-create"
	computeCathedralDeleteKeyDomain = "urnetwork-sidecar-v1/cathedral-delete"
)

var (
	// The enclave provider has no room for the VM now: Cathedral's insufficient credits or a template sold out. The
	// orchestrator fails the incarnation and pages (§11.6, §14.7).
	ErrComputeEnclaveCapacity = errors.New("the enclave provider has no capacity now")
	// What the adapter refuses before any request: an egress other than internet with tun, a shape it does not offer,
	// a host, chip or image that is not the newest verified policy's (QD-1698), none set, or a spec outside its form.
	ErrCathedralRefused = errors.New("cathedral refused")
	// What Cathedral leaves undocumented, which the adapter does not guess: the balance, a state word outside the
	// table.
	ErrCathedralUndocumented = errors.New("cathedral documents nothing the adapter reads for that")
	// Cathedral answered outside its documented form, or a status the adapter takes for a failure.
	ErrCathedralAnswer = errors.New("cathedral answered outside its form")
)

// One shape Cathedral serves: §11.5's shape on one of Cathedral's templates.
type ComputeCathedralTemplate struct {
	ShapeId string
	// Cathedral's template name.
	Template        string
	VcpuCount       int64
	MemoryByteCount int64
	// The room's disk, resources.disk_gib.
	DiskGib int64
	// The guide's price of an hour, in nano-USD.
	HourNanoUsd int64
}

// Cathedral's adapter's settings (QD-702).
type CathedralEnclaveProviderSettings struct {
	// Cathedral's API, an https URL: this deployment's, as the signed policy pins a direct provider's host; empty by
	// default, which takes the api_base_url of its section of compute-providers.yml, and refuses every call before any
	// request where that names none.
	ApiBaseUrl string
	// URnetwork's dedicated host, Cathedral's hotel id, and its chip, which every create requires: this deployment's,
	// empty by default, which refuses every create, as does one the policy's enclaves line does not pin (QD-1698).
	DedicatedHotel string
	ChipId         string
	// The room build of ur-enclave by its digest, per image version B names; none by default, which refuses every
	// create (ENC-M14-16, ENC-M14-17 publish them), as does a digest the policy's enclaves line does not pin.
	RoomImages map[string]string
	// Where rooms are made now and from which images, read again for every create in place of the three above: the newest
	// signed policy's pins, so the server and a device can't disagree on them. nil: the three as set.
	Placement func() (*CathedralPlacement, error)
	// The egress the rooms are made with: internet, the one ur tun can own (EPC-4). Anything else refuses every create.
	Network string
	// The shapes and their templates.
	Templates []*ComputeCathedralTemplate
	// A room's spend cap: this many days of its shape's price, so the cap never ends a running room first: 30.
	MaxSpendDays int
	// Cathedral's state words, each its VM state; any other refuses (ErrCathedralUndocumented).
	StateWords map[string]ComputeVmState
	// One call's bound: 30 s.
	CallTimeout time.Duration
	// The most bytes of an answer read: 1 MiB, a list of every room's with room.
	AnswerMaxByteCount int
	// The most of Cathedral's own words on a failure an error carries, in bytes: 256.
	ErrorTextMaxByteCount int
	// The enclave formats' limits, B's among them, which the device that made B reads alike. Nil is
	// sidecar.DefaultEnclaveFormatSettings.
	Formats *sidecar.EnclaveFormatSettings
}

// Where rooms are made now: the policy's host, its chip, and the images by their version, each a manifest's SHA-256 in
// lowercase hex, which the image_repository of Cathedral's section of compute-providers.yml holds.
type CathedralPlacement struct {
	DedicatedHotel string
	ChipId         string
	ImageSha256s   map[string]string
}

// The guide's values: cpu-2 and cpu-4 on sealed-4x8 and sealed-8x16 at $0.02 and $0.04 an hour, and cpu-1 and cpu-2s
// on the smallest rooms, sealed-1x2 at $0.005 and sealed-2x4 at $0.01 an hour (§48.14), each with 10 GiB of disk.
func DefaultCathedralEnclaveProviderSettings() *CathedralEnclaveProviderSettings {
	gib := int64(1024 * 1024 * 1024)
	return &CathedralEnclaveProviderSettings{
		ApiBaseUrl:     "",
		DedicatedHotel: "",
		ChipId:         "",
		RoomImages:     map[string]string{},
		Network:        computeCathedralNetwork,
		Templates: []*ComputeCathedralTemplate{
			{ShapeId: "cpu-2", Template: "sealed-4x8", VcpuCount: 4, MemoryByteCount: 8 * gib, DiskGib: 10, HourNanoUsd: 20_000_000},
			{ShapeId: "cpu-4", Template: "sealed-8x16", VcpuCount: 8, MemoryByteCount: 16 * gib, DiskGib: 10, HourNanoUsd: 40_000_000},
			{ShapeId: "cpu-1", Template: "sealed-1x2", VcpuCount: 1, MemoryByteCount: 2 * gib, DiskGib: 10, HourNanoUsd: 5_000_000},
			{ShapeId: "cpu-2s", Template: "sealed-2x4", VcpuCount: 2, MemoryByteCount: 4 * gib, DiskGib: 10, HourNanoUsd: 10_000_000},
		},
		MaxSpendDays: 30,
		StateWords: map[string]ComputeVmState{
			"pending":  ComputeVmCreating,
			"starting": ComputeVmCreating,
			"running":  ComputeVmRunning,
			"stopped":  ComputeVmStopped,
			"lost":     ComputeVmLost,
			"deleted":  ComputeVmDeleted,
		},
		CallTimeout:           30 * time.Second,
		AnswerMaxByteCount:    1024 * 1024,
		ErrorTextMaxByteCount: 256,
		Formats:               sidecar.DefaultEnclaveFormatSettings(),
	}
}

// The settings' checks, which construction runs: an https API where one is named, every bound positive, each template
// whole.
func (self *CathedralEnclaveProviderSettings) check() error {
	if err := self.checkApi(); err != nil {
		return err
	}
	if self.MaxSpendDays <= 0 || self.CallTimeout <= 0 || self.AnswerMaxByteCount <= 0 || self.ErrorTextMaxByteCount < 0 {
		return fmt.Errorf("%w: a bound that is not positive", ErrCathedralRefused)
	}
	for _, template := range self.Templates {
		if template == nil || template.ShapeId == "" || template.Template == "" || template.VcpuCount <= 0 ||
			template.MemoryByteCount <= 0 || template.DiskGib <= 0 || template.HourNanoUsd <= 0 {
			return fmt.Errorf("%w: a template that is not whole", ErrCathedralRefused)
		}
	}
	return nil
}

// An https API where one is named.
func (self *CathedralEnclaveProviderSettings) checkApi() error {
	if self.ApiBaseUrl == "" {
		return nil
	}
	base, err := url.Parse(self.ApiBaseUrl)
	if err != nil || base.Scheme != "https" || base.Host == "" || base.User != nil || base.RawQuery != "" || base.Fragment != "" {
		return fmt.Errorf("%w: the API is no https url", ErrCathedralRefused)
	}
	return nil
}

// Registers Cathedral's adapter.
func init() {
	registerComputeProvider(ComputeProviderIdCathedral, func(args *ComputeProviderArgs) (ComputeProvider, error) {
		settings := args.cathedral
		if settings == nil {
			settings = DefaultCathedralEnclaveProviderSettings()
		}
		return newCathedralEnclaveProvider(args, settings)
	})
}

// Cathedral's adapter. See the file header.
type CathedralEnclaveProvider struct {
	ComputeProviderBase
	args       *ComputeProviderArgs
	settings   *CathedralEnclaveProviderSettings
	httpClient *http.Client
}

var _ ComputeProvider = (*CathedralEnclaveProvider)(nil)

// Cathedral's adapter over args and settings, refused where the settings are not whole. It does no I/O.
func newCathedralEnclaveProvider(args *ComputeProviderArgs, settings *CathedralEnclaveProviderSettings) (*CathedralEnclaveProvider, error) {
	if args == nil || args.Settings == nil || settings == nil {
		return nil, errors.New("cathedral: no args or settings")
	}
	if err := settings.check(); err != nil {
		return nil, err
	}
	httpClient := &http.Client{}
	if args.HttpClient != nil {
		copied := *args.HttpClient
		httpClient = &copied
	}
	httpClient.CheckRedirect = func(request *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &CathedralEnclaveProvider{
		ComputeProviderBase: ComputeProviderBase{ProviderId: ComputeProviderIdCathedral},
		args:                args,
		settings:            settings,
		httpClient:          httpClient,
	}, nil
}

// Cathedral's section of compute-providers.yml.
type computeCathedralCredentials struct {
	ApiKey string `yaml:"api_key"`
	// The API's https URL, where the settings name none.
	ApiBaseUrl string `yaml:"api_base_url"`
	// The repository the pinned room images are pulled from, with no tag or digest.
	ImageRepository string `yaml:"image_repository"`
}

// The section, read at each call; an error naming no value where it does not read or names no key.
func (self *CathedralEnclaveProvider) credentials() (*computeCathedralCredentials, error) {
	section, err := self.args.Credentials()
	if err != nil {
		return nil, err
	}
	credentials := &computeCathedralCredentials{}
	decoder := yaml.NewDecoder(bytes.NewReader(section))
	decoder.KnownFields(true)
	if err := decoder.Decode(credentials); err != nil || credentials.ApiKey == "" {
		// never the error's text, which may quote the key
		return nil, errors.New("cathedral: its section of compute-providers.yml holds no api_key")
	}
	testHookSecret(computeProviderCredentialsSecretKind, []byte(credentials.ApiKey))
	if self.settings.ApiBaseUrl != "" {
		credentials.ApiBaseUrl = self.settings.ApiBaseUrl
	}
	named := CathedralEnclaveProviderSettings{ApiBaseUrl: credentials.ApiBaseUrl}
	if err := named.checkApi(); err != nil {
		return nil, err
	}
	return credentials, nil
}

// The settings a create is held to now: with a Placement, the API and the repository the section names and the policy's
// host, chip and images; else the settings as they are. Never the adapter's own copy, so no caller changes it.
func (self *CathedralEnclaveProvider) deployment() (*CathedralEnclaveProviderSettings, error) {
	if self.settings.Placement == nil {
		return self.settings, nil
	}
	credentials, err := self.credentials()
	if err != nil {
		return nil, err
	}
	placement, err := self.settings.Placement()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCathedralRefused, err)
	}
	if placement == nil || credentials.ImageRepository == "" || strings.ContainsAny(credentials.ImageRepository, "@ \t\r\n") {
		return nil, fmt.Errorf("%w: no placement, or no image_repository in its section of compute-providers.yml", ErrCathedralRefused)
	}
	deployment := enclaveDeploymentCopy(self.settings)
	deployment.ApiBaseUrl = credentials.ApiBaseUrl
	deployment.DedicatedHotel = placement.DedicatedHotel
	deployment.ChipId = placement.ChipId
	deployment.RoomImages = map[string]string{}
	for version, digest := range placement.ImageSha256s {
		deployment.RoomImages[version] = credentials.ImageRepository + "@sha256:" + digest
	}
	return deployment, nil
}

// One call of Cathedral's API: method and path under the API, a JSON body or none, an idempotency key or none; the
// answer's status and its bytes, at most AnswerMaxByteCount. Errors never carry the key.
func (self *CathedralEnclaveProvider) call(ctx context.Context, method string, path string, body any, idempotencyKey string) (int, []byte, error) {
	if self.settings.ApiBaseUrl == "" && self.settings.Placement == nil {
		return 0, nil, fmt.Errorf("%w: this deployment names no API", ErrCathedralRefused)
	}
	credentials, err := self.credentials()
	if err != nil {
		return 0, nil, err
	}
	if credentials.ApiBaseUrl == "" {
		return 0, nil, fmt.Errorf("%w: this deployment names no API", ErrCathedralRefused)
	}
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		reader = bytes.NewReader(encoded)
	}
	callCtx, cancel := context.WithTimeout(ctx, self.settings.CallTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(callCtx, method, strings.TrimSuffix(credentials.ApiBaseUrl, "/")+path, reader)
	if err != nil {
		return 0, nil, err
	}
	request.Header.Set("Authorization", "Bearer "+credentials.ApiKey)
	if body != nil {
		request.Header.Set("Content-Type", computeCathedralJsonType)
	}
	if idempotencyKey != "" {
		request.Header.Set("Idempotency-Key", idempotencyKey)
	}
	response, err := self.httpClient.Do(request)
	if err != nil {
		return 0, nil, fmt.Errorf("cathedral: %s %s: %w", method, path, err)
	}
	defer response.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(response.Body, int64(self.settings.AnswerMaxByteCount)+1))
	if err != nil {
		return 0, nil, fmt.Errorf("cathedral: %s %s: %w", method, path, err)
	}
	if self.settings.AnswerMaxByteCount < len(answer) {
		return 0, nil, fmt.Errorf("%w: %s %s answered past %d bytes", ErrCathedralAnswer, method, path, self.settings.AnswerMaxByteCount)
	}
	return response.StatusCode, answer, nil
}

// Cathedral's error answer, as far as the adapter reads it.
type computeCathedralError struct {
	Error string `json:"error"`
	Code  string `json:"code"`
}

// An error for a failed status: capacity for 402 and a sold-out template, else the status and Cathedral's code, its
// words trimmed.
func (self *CathedralEnclaveProvider) statusError(method string, path string, status int, answer []byte) error {
	parsed := &computeCathedralError{}
	json.Unmarshal(answer, parsed)
	code := parsed.Code
	if self.settings.ErrorTextMaxByteCount < len(code) {
		code = code[:self.settings.ErrorTextMaxByteCount]
	}
	if status == http.StatusPaymentRequired || code == "insufficient_credits" || code == "sold_out" {
		return fmt.Errorf("%w: cathedral: %s %s: status %d %s", ErrComputeEnclaveCapacity, method, path, status, code)
	}
	return fmt.Errorf("%w: %s %s: status %d %s", ErrCathedralAnswer, method, path, status, code)
}

// The template of a shape, nil for one Cathedral does not offer.
func (self *CathedralEnclaveProvider) template(shapeId string) *ComputeCathedralTemplate {
	index := slices.IndexFunc(self.settings.Templates, func(template *ComputeCathedralTemplate) bool { return template.ShapeId == shapeId })
	if index < 0 {
		return nil
	}
	return self.settings.Templates[index]
}

// See ComputeProvider: the templates' shapes at the guide's prices in dollars, labeled none (the file header's shapes
// row), capacity unknown.
func (self *CathedralEnclaveProvider) Catalog(ctx context.Context) (*ComputeProviderCatalog, error) {
	catalog := &ComputeProviderCatalog{Provider: ComputeProviderIdCathedral, GammaNanoUsd: 1_000_000_000}
	for _, template := range self.settings.Templates {
		catalog.Shapes = append(catalog.Shapes, &ComputeProviderShape{
			ShapeId:         template.ShapeId,
			Label:           sidecar.ComputeLabelNone,
			VcpuCount:       template.VcpuCount,
			MemoryByteCount: template.MemoryByteCount,
			DiskByteCount:   template.DiskGib * 1024 * 1024 * 1024,
			// a dollar of Cathedral's is its "gamma"
			HourNanoGamma: template.HourNanoUsd,
		})
	}
	return catalog, nil
}

// The create's body (the file header's create row).
type computeCathedralCreate struct {
	RequiredHardware  string                    `json:"required_hardware"`
	Template          string                    `json:"template"`
	Image             string                    `json:"image"`
	Tenancy           string                    `json:"tenancy"`
	DedicatedHotel    string                    `json:"dedicated_hotel"`
	RequireChipId     string                    `json:"require_chip_id"`
	Network           string                    `json:"network"`
	NetworkCapability string                    `json:"network_capability"`
	LifetimePolicy    string                    `json:"lifetime_policy"`
	Resources         *computeCathedralResource `json:"resources"`
	MaxSpendUsd       json.Number               `json:"max_spend_usd"`
	EnvVars           map[string]string         `json:"env_vars"`
}

// The create's resources.
type computeCathedralResource struct {
	DiskGib int64 `json:"disk_gib"`
}

// A room as Cathedral answers it, as far as the adapter reads it.
type computeCathedralRoom struct {
	Id     string `json:"id"`
	Status string `json:"status"`
}

// A dollar amount as JSON's number, nano-USD in decimal with no trailing zero: 28.8 for 28,800,000,000.
func computeCathedralUsd(nanoUsd int64) json.Number {
	text := strconv.FormatInt(nanoUsd/1_000_000_000, 10)
	if fraction := nanoUsd % 1_000_000_000; fraction != 0 {
		text += "." + strings.TrimRight(fmt.Sprintf("%09d", fraction), "0")
	}
	return json.Number(text)
}

// The idempotency key of a call in domain for an enclave's incarnation: SHA-256 of the domain, the enclave id and the
// incarnation, in lowercase hex.
func computeCathedralIdempotencyKey(domain string, enclaveId sidecar.Id, incarnation uint64) string {
	hash := sha256.New()
	hash.Write([]byte(domain))
	hash.Write([]byte{0})
	hash.Write(enclaveId.Bytes())
	hash.Write(binary.BigEndian.AppendUint64(nil, incarnation))
	return hex.EncodeToString(hash.Sum(nil))
}

// Where a room is made and what it boots, as the policy pins them.
type computeCathedralPinnedRoom struct {
	dedicatedHost string
	chipId        string
	// The image with its registry's name, which the settings give, and the policy's digest.
	image string
}

// The host, chip and image a room of imageVersion is made on, from the enclaves line of the newest verified policy
// (QD-1698), read at each call so a newer policy's pins hold from its arrival. ErrCathedralRefused where there is no
// policy in force, it pins no such room, or this deployment's settings name another host, chip or digest. A Placement is
// itself read from those pins (cathedralPolicyPlacement), so there is nothing else to hold it to.
func (self *CathedralEnclaveProvider) pinnedRoom(imageVersion string) (*computeCathedralPinnedRoom, error) {
	if self.settings.Placement != nil {
		deployment, err := self.deployment()
		if err != nil {
			return nil, err
		}
		image := deployment.RoomImages[imageVersion]
		if image == "" || deployment.DedicatedHotel == "" || deployment.ChipId == "" {
			return nil, fmt.Errorf("%w: the policy pins no room image of version %q", ErrCathedralRefused, imageVersion)
		}
		return &computeCathedralPinnedRoom{dedicatedHost: deployment.DedicatedHotel, chipId: deployment.ChipId, image: image}, nil
	}
	var policy *sidecar.ComputePolicy
	if self.args.Policy != nil {
		policy = self.args.Policy()
	}
	return cathedralPinnedRoom(policy, self.settings, imageVersion, self.now())
}

// See pinnedRoom: the host, chip and image of imageVersion that policy pins at now and settings name alike.
func cathedralPinnedRoom(policy *sidecar.ComputePolicy, settings *CathedralEnclaveProviderSettings, imageVersion string, now time.Time) (*computeCathedralPinnedRoom, error) {
	if policy != nil && !policy.Current(now) {
		return nil, fmt.Errorf("%w: the newest verified policy is past its not_after", ErrCathedralRefused)
	}
	pins, err := policy.CathedralPins(nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCathedralRefused, err)
	}
	registry, digest, ok := strings.Cut(settings.RoomImages[imageVersion], "@sha256:")
	switch {
	case !ok || registry == "":
		return nil, fmt.Errorf("%w: no room image digest for version %q", ErrCathedralRefused, imageVersion)
	case pins.DedicatedHost != settings.DedicatedHotel:
		return nil, fmt.Errorf("%w: this deployment's dedicated host is not the policy's", ErrCathedralRefused)
	case pins.AmdChipId != settings.ChipId:
		return nil, fmt.Errorf("%w: this deployment's chip is not the policy's", ErrCathedralRefused)
	case pins.ImageSha256(imageVersion) == "":
		return nil, fmt.Errorf("%w: the policy pins no room image of version %q", ErrCathedralRefused, imageVersion)
	case pins.ImageSha256(imageVersion) != digest:
		return nil, fmt.Errorf("%w: this deployment's room image of version %q is not the policy's", ErrCathedralRefused, imageVersion)
	}
	return &computeCathedralPinnedRoom{
		dedicatedHost: pins.DedicatedHost, chipId: pins.AmdChipId, image: registry + "@sha256:" + pins.ImageSha256(imageVersion),
	}, nil
}

// See ComputeProvider: one room for the incarnation (the file header's create row). Refused before any request for a
// spec the adapter cannot make as offered. A room id in a successful response remains available for
// cleanup if the room's reported state is unrecognized.
func (self *CathedralEnclaveProvider) CreateVm(ctx context.Context, spec *ComputeVmSpec) (*ComputeVm, error) {
	switch {
	case spec == nil || spec.EnclaveId == (sidecar.Id{}) || spec.Incarnation == 0 || len(spec.Bootstrap) == 0 || len(spec.VmToken) == 0:
		return nil, fmt.Errorf("%w: a spec naming no enclave, incarnation, B or token", ErrCathedralRefused)
	case 0 < len(spec.SetupSshPublicKey):
		// setup over SSH is held (QD-1634), and Cathedral offers no SSH into a room
		return nil, fmt.Errorf("%w: setup over SSH", ErrCathedralRefused)
	case self.settings.Network != computeCathedralNetwork:
		// a room's egress other than internet would break ur tun (EPC-4)
		return nil, fmt.Errorf("%w: the egress %q; rooms are made with internet and tun alone", ErrCathedralRefused, self.settings.Network)
	case slices.ContainsFunc(spec.VmToken, func(b byte) bool { return b <= ' ' || '~' < b }):
		// the token rides an environment variable as text and the init's bearer header, so it is printable or refused,
		// never mangled
		return nil, fmt.Errorf("%w: a token that is not printable text", ErrCathedralRefused)
	}
	deployment, err := self.deployment()
	if err != nil {
		return nil, err
	}
	if deployment.DedicatedHotel == "" || deployment.ChipId == "" {
		return nil, fmt.Errorf("%w: no dedicated host or chip is set", ErrCathedralRefused)
	}
	bootstrapSha256 := sidecar.EnclaveBootstrapSha256(spec.Bootstrap)
	if !bytes.Equal(bootstrapSha256[:], spec.BootstrapSha256) {
		return nil, fmt.Errorf("%w: B's hash is not the spec's", ErrCathedralRefused)
	}
	formats := self.settings.Formats
	if formats == nil {
		formats = sidecar.DefaultEnclaveFormatSettings()
	}
	// the room's environment names B's enclave and broker, which the room's init holds the B it fetches to
	bootstrap, err := sidecar.ParseEnclaveBootstrap(spec.Bootstrap, formats)
	if err != nil || !bytes.Equal(bootstrap.GetEnclaveId(), spec.EnclaveId.Bytes()) {
		return nil, fmt.Errorf("%w: a B that does not parse or names another enclave", ErrCathedralRefused)
	}
	template := self.template(spec.ShapeId)
	if template == nil {
		return nil, fmt.Errorf("%w: the shape %q", ErrCathedralRefused, spec.ShapeId)
	}
	pinned, err := self.pinnedRoom(spec.ImageVersion)
	if err != nil {
		return nil, err
	}
	maxSpendNanoUsd := template.HourNanoUsd * 24 * int64(self.settings.MaxSpendDays)
	create := &computeCathedralCreate{
		RequiredHardware:  computeCathedralHardware,
		Template:          template.Template,
		Image:             pinned.image,
		Tenancy:           computeCathedralTenancy,
		DedicatedHotel:    pinned.dedicatedHost,
		RequireChipId:     pinned.chipId,
		Network:           computeCathedralNetwork,
		NetworkCapability: computeCathedralCapability,
		LifetimePolicy:    computeCathedralLifetime,
		Resources:         &computeCathedralResource{DiskGib: template.DiskGib},
		MaxSpendUsd:       computeCathedralUsd(maxSpendNanoUsd),
		EnvVars: map[string]string{
			sidecar.EnclaveLaunchVmTokenVariable:   string(spec.VmToken),
			sidecar.EnclaveLaunchEnclaveIdVariable: hex.EncodeToString(spec.EnclaveId.Bytes()),
			sidecar.EnclaveLaunchBrokerUrlVariable: bootstrap.GetBrokerUrl(),
		},
	}
	key := computeCathedralIdempotencyKey(computeCathedralCreateKeyDomain, spec.EnclaveId, spec.Incarnation)
	status, answer, err := self.call(ctx, http.MethodPost, computeCathedralSandboxesPath, create, key)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK && status != http.StatusCreated && status != http.StatusAccepted {
		return nil, self.statusError(http.MethodPost, computeCathedralSandboxesPath, status, answer)
	}
	room := &computeCathedralRoom{}
	if err := json.Unmarshal(answer, room); err != nil {
		return nil, fmt.Errorf("%w: a create that names no room", ErrCathedralAnswer)
	}
	if _, err := computeCathedralRoomPath(room.Id); err != nil {
		return nil, fmt.Errorf("%w: a create that names no valid room", ErrCathedralAnswer)
	}
	vm := &ComputeVm{VmId: room.Id, State: ComputeVmCreating, ReadTime: self.now()}
	if room.Status != "" {
		if vm.State, err = self.state(room.Status); err != nil {
			return vm, err
		}
	}
	return vm, nil
}

// The VM state of a state word, ErrCathedralUndocumented for one the table does not hold.
func (self *CathedralEnclaveProvider) state(word string) (ComputeVmState, error) {
	state, ok := self.settings.StateWords[word]
	if !ok {
		return 0, fmt.Errorf("%w: the state word %q", ErrCathedralUndocumented, word)
	}
	return state, nil
}

// The adapter's clock's time: the registry's clock, else the real one.
func (self *CathedralEnclaveProvider) now() time.Time {
	clock := self.args.Clock
	if clock == nil {
		clock = sidecar.RealClock{}
	}
	return clock.Now()
}

// A room's path, its id refused where it could leave the route.
func computeCathedralRoomPath(vmId string) (string, error) {
	if vmId == "" || vmId == "." || vmId == ".." || url.PathEscape(vmId) != vmId {
		return "", fmt.Errorf("%w: a room id outside its form", ErrCathedralRefused)
	}
	return computeCathedralSandboxesPath + "/" + vmId, nil
}

// See ComputeProvider: the room's state now (the file header's status row); a room Cathedral no longer has is deleted.
func (self *CathedralEnclaveProvider) VmStatus(ctx context.Context, vmId string) (*ComputeVm, error) {
	path, err := computeCathedralRoomPath(vmId)
	if err != nil {
		return nil, err
	}
	status, answer, err := self.call(ctx, http.MethodGet, path, nil, "")
	if err != nil {
		return nil, err
	}
	if status == http.StatusNotFound {
		return &ComputeVm{VmId: vmId, State: ComputeVmDeleted, ReadTime: self.now()}, nil
	}
	if status != http.StatusOK {
		return nil, self.statusError(http.MethodGet, path, status, answer)
	}
	room := &computeCathedralRoom{}
	if err := json.Unmarshal(answer, room); err != nil || room.Id != vmId {
		return nil, fmt.Errorf("%w: a status of another room or none", ErrCathedralAnswer)
	}
	state, err := self.state(room.Status)
	if err != nil {
		return nil, err
	}
	return &ComputeVm{VmId: vmId, State: state, ReadTime: self.now()}, nil
}

// See ComputeProvider: the room deleted, a room already gone (404) counted done.
func (self *CathedralEnclaveProvider) DeleteVm(ctx context.Context, vmId string) error {
	path, err := computeCathedralRoomPath(vmId)
	if err != nil {
		return err
	}
	key := sha256.Sum256([]byte(computeCathedralDeleteKeyDomain + "\x00" + vmId))
	status, answer, err := self.call(ctx, http.MethodDelete, path, nil, hex.EncodeToString(key[:]))
	if err != nil {
		return err
	}
	switch status {
	case http.StatusOK, http.StatusAccepted, http.StatusNoContent, http.StatusNotFound:
		return nil
	}
	return self.statusError(http.MethodDelete, path, status, answer)
}

// See ComputeProvider: a room gives no evidence of its own (the file header's trust row), so nothing here is a device's
// to trust; a device's EVIDENCE reaches the room through the broker and finds its keys alone.
func (self *CathedralEnclaveProvider) VmEvidence(ctx context.Context, vmId string, nonce []byte) (*ComputeEvidence, error) {
	return nil, ErrComputeNotOffered
}

// Every room of the account, as Cathedral lists them: the reconciliation's read (the file header's list row).
func (self *CathedralEnclaveProvider) ListVms(ctx context.Context) ([]*ComputeVm, error) {
	status, answer, err := self.call(ctx, http.MethodGet, computeCathedralSandboxesPath, nil, "")
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, self.statusError(http.MethodGet, computeCathedralSandboxesPath, status, answer)
	}
	listed := &struct {
		Data    []*computeCathedralRoom `json:"data"`
		HasMore bool                    `json:"has_more"`
	}{}
	if err := json.Unmarshal(answer, listed); err != nil {
		return nil, fmt.Errorf("%w: a list that does not parse", ErrCathedralAnswer)
	}
	if listed.Data == nil || listed.HasMore {
		// a room's absence from the list settles a lost create, so half a list is none
		return nil, fmt.Errorf("%w: a list that is not whole", ErrCathedralAnswer)
	}
	vms := []*ComputeVm{}
	readTime := self.now()
	for _, room := range listed.Data {
		if room == nil {
			return nil, fmt.Errorf("%w: a listed room with no id", ErrCathedralAnswer)
		}
		if _, err := computeCathedralRoomPath(room.Id); err != nil {
			return nil, fmt.Errorf("%w: a listed room with no valid id", ErrCathedralAnswer)
		}
		state, err := self.state(room.Status)
		if err != nil {
			return nil, err
		}
		vms = append(vms, &ComputeVm{VmId: room.Id, State: state, ReadTime: readTime})
	}
	return vms, nil
}

// See ComputeProvider: the deployment's payment setup (the file header's payment row).
func (self *CathedralEnclaveProvider) Payment() ComputeProviderPayment {
	return self.args.Settings.Payment(ComputeProviderIdCathedral)
}

// See ComputeProvider: refused, Cathedral documenting no balance route the adapter reads.
func (self *CathedralEnclaveProvider) Balance(ctx context.Context) (operator.NanoCents, error) {
	return 0, fmt.Errorf("%w: the account's balance", ErrCathedralUndocumented)
}
