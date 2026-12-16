//go:build !ios_extension && !sidecar_http && !sidecar_page

// The Google Cloud half of the cloud wizard (owner decision 817; STORAGE-814 T66; DESIGN-COMPUTE.md §11.3, §11.7,
// D-ENC-20 to D-ENC-22, D-SOCK-20; FS-143, FS-144). It reaches Google Cloud through its documented REST APIs over
// std net/http alone and links no Google SDK (§4.7):
//
//	setup      the person's Google sign-in on this device for cloud-platform (cloud_gcp_signin.go), its token held in
//	           memory until setup ends and never saved; with it the stack is made in the person's project: the APIs
//	           enabled, a VPC network of the stack's own with no firewall rule, so only the implied deny-ingress
//	           holds, the data disk apart from the VM, the VM (cloud_gcp_compute.go), and the stack's IAM: a service
//	           account, custom roles bound on the stack's instance and disk alone, a workload identity pool with one
//	           X.509 provider per device (cloud_gcp_iam.go)
//	kept       afterwards each device acts through its own kept credential (cloud_gcp_credential.go): mTLS with its
//	           leaf to the STS's mTLS endpoint, then generateAccessToken on the stack's service account for 900 s, which
//	           can start, stop, resize and delete the stack's VM and disk, read its serial console, replace its invite,
//	           and add or remove the stack's providers, and nothing else
//	prices     the Cloud Billing Catalog's list prices, read as a stream (cloud_gcp_price.go)
//
// Every resource carries the stack's names, derived from the stack id (cloudGcpStack), and the VM and disk the label
// ur-stack, so a rerun finds what an earlier run made and makes nothing twice. No cloud credential, token or key
// reaches a URnetwork-run component or the VM's metadata, which holds the invite alone (FI-35); every act is the
// person's, confirmed by the wizard's methods, never an MCP tool's (D-MCP-39). An error here names an HTTP status and
// Google's status code at most, never a token, an invite or a response body.
//
// The engine (cloud-engine, T65) owns CloudAdapter, the wizard and CloudSettings; the adapter over this file's API is
// built once it lands, and until then nothing here is reachable from a daemon method.

package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// The services the adapter calls, by the name CloudGcpSettings.EndpointUrls keys them with.
const (
	CloudGcpServiceCompute         = "compute"
	CloudGcpServiceIam             = "iam"
	CloudGcpServiceSts             = "sts"
	CloudGcpServiceIamCredentials  = "iamcredentials"
	CloudGcpServiceCloudBilling    = "cloudbilling"
	CloudGcpServiceServiceUsage    = "serviceusage"
	CloudGcpServiceResourceManager = "cloudresourcemanager"
	CloudGcpServiceOauthAuthorize  = "oauth_authorize"
	CloudGcpServiceOauthToken      = "oauth_token"
)

// The names Google defines: identifiers.
const (
	// The one scope setup asks: the IAM and workload identity calls need it, and no narrower scope covers them (§11.3).
	cloudGcpScopeCloudPlatform = "https://www.googleapis.com/auth/cloud-platform"
	// The label every stack's VM and disk carry, its value the stack id in hex.
	cloudGcpStackLabel = "ur-stack"
	// The VM's metadata keys: the single-use invite (D-CORE-26), and an enclave's bootstrap B and evidence nonce.
	cloudGcpMetadataInvite    = "ur-invite"
	cloudGcpMetadataBootstrap = "ur-bootstrap"
	cloudGcpMetadataNonce     = "ur-nonce"
	// The prefix of every name the stack derives (cloudGcpStack).
	cloudGcpNamePrefix = "ur-"
	// The prefixes of the stack's custom roles' ids, which take no hyphen.
	cloudGcpInstanceRolePrefix = "ur_stack_"
	cloudGcpProjectRolePrefix  = "ur_ops_"
	cloudGcpProviderRolePrefix = "ur_providers_"
	// The longest prefix of a hex digest a service account, pool or provider id keeps: their ids are at most 30, 32
	// and 32 characters, so "ur-" and 26 hex digits, 104 bits, fit each.
	cloudGcpShortHexLength = 26
	// The role a workload identity principal needs to impersonate the service account.
	cloudGcpWorkloadIdentityUserRole = "roles/iam.workloadIdentityUser"
	// The kinds testHookSecret names the adapter's tokens by.
	cloudGcpSetupTokenSecretKind     = "cloud_gcp_setup_token"
	cloudGcpFederatedTokenSecretKind = "cloud_gcp_federated_token"
	cloudGcpAccessTokenSecretKind    = "cloud_gcp_access_token"
	cloudGcpInviteSecretKind         = "cloud_gcp_invite"
)

// The confidential types a VM may ask (confidentialInstanceConfig.confidentialInstanceType).
const (
	CloudGcpConfidentialSevSnp = "SEV_SNP"
	CloudGcpConfidentialTdx    = "TDX"
)

var (
	// A setting the call needs is missing or malformed (an endpoint, the release's image, the OAuth client), so
	// nothing is sent.
	errCloudGcpSettings = errors.New("the gcp cloud settings are incomplete")
	// The kind, shape, region or family is not one the adapter offers.
	errCloudGcpNotOffered = errors.New("gcp does not offer this kind, machine type or region")
	// Google refused the call with 401 or 403: under the setup token, the person may not act there; the kept
	// credential's callers turn it into errCloudGcpAccessRemoved.
	errCloudGcpDenied = errors.New("gcp refused the call's credential")
	// Google refused this device's kept credential: its provider, the pool, the binding or the service account was
	// removed in the console. The app says its access was removed there and offers the sign-in again (§11.3).
	errCloudGcpAccessRemoved = errors.New("gcp refused this device's access to the stack")
	// The resource is not there (404).
	errCloudGcpNotFound = errors.New("gcp holds no such resource")
	// The resource is there already (409), which a rerun takes as made.
	errCloudGcpExists = errors.New("gcp holds the resource already")
	// Google refused the call otherwise, a 4xx not above.
	errCloudGcpRefused = errors.New("gcp refused the call")
	// Google did not answer, or answered 5xx: the call may be tried again.
	errCloudGcpUnavailable = errors.New("gcp did not answer")
	// An answer was refused whole: too long, malformed, or not what the call asked.
	errCloudGcpResponse = errors.New("gcp answered with a response that was refused")
	// A long-running operation ended in an error, or did not end within its bound.
	errCloudGcpOperation = errors.New("a gcp operation did not complete")
	// The sign-in was refused, lapsed or did not read.
	errCloudGcpSignIn = errors.New("the google sign-in did not complete")
)

// The Google Cloud adapter's settings. DefaultCloudGcpSettings is the only source of a default (QD-702); the engine's
// CloudSettings carries one once it lands, and tests point EndpointUrls at a fake.
type CloudGcpSettings struct {
	// Each service's endpoint by its CloudGcpService name, https://<host> with no path: the REST APIs, the STS's mTLS
	// endpoint, and Google's OAuth authorize and token endpoints.
	EndpointUrls map[string]string
	// The OAuth client setup signs in with, the desktop client of URnetwork's app, which Google verifies for the
	// sensitive cloud-platform scope (§11.3, M8's external lead time). No default: the sign-in is refused until a
	// release sets it.
	OauthClientId string
	// The desktop client's secret, which Google's installed-app clients carry and which keeps nothing secret (RFC 8252
	// section 8.5); empty sends none.
	OauthClientSecret string
	// The issuer RFC 9207's iss must name on the sign-in's redirect: Google's, which sends it.
	OauthIssuer string
	// The image each kind boots, projects/<project>/global/images/family/<family>, the release manifest's public image
	// (cloud-images, T72): ur-indexer for the plain indexer, ur-enclave for the enclaves. No default: create is refused
	// until a release names them, so no VM boots an image the release did not publish.
	KindImages map[string]string
	// The zones each region's VMs go in, the first tried first: the zones where both of Google's confidential families
	// run in the four regions the engine offers (§11.3).
	RegionZones map[string][]string
	// The confidential type each machine family runs as an enclave: SEV_SNP on n2d, TDX on c3 and c4 (QD-1667: both
	// stay on Google Cloud). A family with no row runs no enclave.
	FamilyConfidentialTypes map[string]string
	// The least CPU platform each family's enclave asks: AMD Milan on n2d, the one SEV-SNP takes (§11.3).
	FamilyMinCpuPlatforms map[string]string
	// The data disk's type per family (vendor detail 5): Balanced Persistent Disk on n2d and c3, Hyperdisk Balanced on
	// c4, which takes no Persistent Disk. A family with no row is not offered.
	DataDiskTypes map[string]string
	// The boot disk's type per family, as the data disk's.
	BootDiskTypes map[string]string
	// The boot disk's size, in GiB: the image's root and its logs; the store lives on the data disk.
	BootDiskGiB int64
	// The stack's subnetwork range, in the region the VM runs in; private, and reached by nothing from outside.
	SubnetworkIpRange string
	// Whether the providers role is bound with an IAM condition on the stack's pool (vendor detail 4). Off, it is bound
	// unconditioned, every provider in the project, the next least privilege, which the wizard says (§11.3).
	ProviderRoleConditioned bool
	// The lifetime generateAccessToken asks for the stack's service account: 900 s, impersonation's 15 minutes (§11.3).
	TokenLifetime time.Duration
	// How long before a kept token's end the next is fetched, so no call carries one that lapses in flight.
	TokenRenewBefore time.Duration
	// How far Google's clock may stand ahead of this device's when an impersonation names its token's end: an answer
	// ending past TokenLifetime plus this is refused, and the token is held at most TokenLifetime by this device's
	// clock whatever the answer says.
	TokenClockSkew time.Duration
	// Whether the VM asks Shielded VM's Secure Boot. Off until the release's images boot under it (checked at M8's
	// entry, with cloud-images, T72); the vTPM, which the SEV-SNP evidence needs, is on either way.
	SecureBoot bool
	// The pause between two reads of a long-running operation; 0 reads again at once.
	OperationPollInterval time.Duration
	// The most reads of one long-running operation before it counts as not completed.
	OperationPollMaxCount int
	// The longest one request may run before it counts as unanswered.
	RequestTimeout time.Duration
	// The most bytes one answer may hold; a longer one is refused whole. A serial port page is at most 1 MiB of text,
	// which JSON may escape to six bytes a character.
	ResponseMaxByteCount int64
	// The most serial port pages one console read takes before it is refused whole.
	SerialPageMaxCount int
	// The most projects the setup sign-in lists for the person to choose from.
	ProjectListMaxCount int
	// The most pages one listing reads (projects, the label search).
	ListPageMaxCount int
	// The Billing Catalog's service id of Compute Engine, whose SKUs price the VM and its disks.
	PriceServiceId string
	// The Billing Catalog reader's budgets.
	Price *CloudGcpPriceSettings
}

// A new instance on every call, so no caller shares another's maps or lists.
func DefaultCloudGcpSettings() *CloudGcpSettings {
	return &CloudGcpSettings{
		EndpointUrls: map[string]string{
			CloudGcpServiceCompute:         "https://compute.googleapis.com",
			CloudGcpServiceIam:             "https://iam.googleapis.com",
			CloudGcpServiceSts:             "https://sts.mtls.googleapis.com",
			CloudGcpServiceIamCredentials:  "https://iamcredentials.googleapis.com",
			CloudGcpServiceCloudBilling:    "https://cloudbilling.googleapis.com",
			CloudGcpServiceServiceUsage:    "https://serviceusage.googleapis.com",
			CloudGcpServiceResourceManager: "https://cloudresourcemanager.googleapis.com",
			CloudGcpServiceOauthAuthorize:  "https://accounts.google.com",
			CloudGcpServiceOauthToken:      "https://oauth2.googleapis.com",
		},
		OauthIssuer: "https://accounts.google.com",
		KindImages:  map[string]string{},
		RegionZones: map[string][]string{
			"us-central1":     {"us-central1-a", "us-central1-b", "us-central1-c"},
			"europe-west3":    {"europe-west3-a", "europe-west3-b", "europe-west3-c"},
			"europe-west4":    {"europe-west4-a", "europe-west4-b", "europe-west4-c"},
			"asia-southeast1": {"asia-southeast1-a", "asia-southeast1-b", "asia-southeast1-c"},
		},
		FamilyConfidentialTypes: map[string]string{
			"n2d": CloudGcpConfidentialSevSnp,
			"c3":  CloudGcpConfidentialTdx,
			"c4":  CloudGcpConfidentialTdx,
		},
		FamilyMinCpuPlatforms: map[string]string{
			"n2d": "AMD Milan",
		},
		DataDiskTypes: map[string]string{
			"n2d": "pd-balanced",
			"c3":  "pd-balanced",
			"c4":  "hyperdisk-balanced",
		},
		BootDiskTypes: map[string]string{
			"n2d": "pd-balanced",
			"c3":  "pd-balanced",
			"c4":  "hyperdisk-balanced",
		},
		BootDiskGiB:             20,
		SubnetworkIpRange:       "10.128.0.0/24",
		ProviderRoleConditioned: true,
		TokenLifetime:           900 * time.Second,
		TokenRenewBefore:        60 * time.Second,
		TokenClockSkew:          5 * time.Minute,
		SecureBoot:              false,
		OperationPollInterval:   2 * time.Second,
		OperationPollMaxCount:   300,
		RequestTimeout:          60 * time.Second,
		ResponseMaxByteCount:    8 * 1024 * 1024,
		SerialPageMaxCount:      64,
		ProjectListMaxCount:     1000,
		ListPageMaxCount:        64,
		PriceServiceId:          "6F81-5844-456A",
		Price:                   DefaultCloudGcpPriceSettings(),
	}
}

// The endpoint of service, refused unless it is https with a host and no path.
func (self *CloudGcpSettings) endpoint(service string) (string, error) {
	raw, ok := self.EndpointUrls[service]
	if !ok {
		return "", fmt.Errorf("%w: no %s endpoint", errCloudGcpSettings, service)
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil ||
		(parsed.Path != "" && parsed.Path != "/") || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", fmt.Errorf("%w: the %s endpoint is not an https origin", errCloudGcpSettings, service)
	}
	return "https://" + parsed.Host, nil
}

// A machine type's family, the part before its first hyphen: n2d-standard-2's n2d.
func cloudGcpMachineFamily(machineType string) string {
	family, _, _ := strings.Cut(machineType, "-")
	return family
}

// The stack's names in its project, each derived from the stack id, so a rerun finds by name what an earlier run made
// and two stacks never share a name. It holds no credential, so the stack record keeps it whole.
type cloudGcpStack struct {
	StackId Id
	// The project's id and number: the REST paths name the id, workload identity's principals the number.
	Project       string
	ProjectNumber string
	Region        string
	Zone          string
	// The resources' names: the VPC network and its subnetwork, the VM, its data disk, the service account's id, the
	// pool's id and the custom roles' ids.
	Network          string
	Subnetwork       string
	Instance         string
	Disk             string
	ServiceAccountId string
	Pool             string
	InstanceRole     string
	ProjectRole      string
	ProviderRole     string
}

// The stack's resource names by role, as CloudStackResources.Names keeps them.
const (
	cloudGcpNameProjectNumber  = "project_number"
	cloudGcpNameZone           = "zone"
	cloudGcpNameNetwork        = "network"
	cloudGcpNameSubnetwork     = "subnetwork"
	cloudGcpNameInstance       = "instance"
	cloudGcpNameDisk           = "disk"
	cloudGcpNameServiceAccount = "service_account"
	cloudGcpNamePool           = "pool"
	cloudGcpNameInstanceRole   = "instance_role"
	cloudGcpNameProjectRole    = "project_role"
	cloudGcpNameProviderRole   = "provider_role"
)

// The names of stackId's stack in project, its VM in zone of region.
func newCloudGcpStack(stackId Id, project string, projectNumber string, region string, zone string) *cloudGcpStack {
	full := hex.EncodeToString(stackId[:])
	short := full[:cloudGcpShortHexLength]
	return &cloudGcpStack{
		StackId:          stackId,
		Project:          project,
		ProjectNumber:    projectNumber,
		Region:           region,
		Zone:             zone,
		Network:          cloudGcpNamePrefix + full,
		Subnetwork:       cloudGcpNamePrefix + full,
		Instance:         cloudGcpNamePrefix + full,
		Disk:             cloudGcpNamePrefix + full + "-data",
		ServiceAccountId: cloudGcpNamePrefix + short,
		Pool:             cloudGcpNamePrefix + short,
		InstanceRole:     cloudGcpInstanceRolePrefix + full,
		ProjectRole:      cloudGcpProjectRolePrefix + full,
		ProviderRole:     cloudGcpProviderRolePrefix + full,
	}
}

// The stack's names by role, for the stack record.
func (self *cloudGcpStack) names() map[string]string {
	return map[string]string{
		cloudGcpNameProjectNumber:  self.ProjectNumber,
		cloudGcpNameZone:           self.Zone,
		cloudGcpNameNetwork:        self.Network,
		cloudGcpNameSubnetwork:     self.Subnetwork,
		cloudGcpNameInstance:       self.Instance,
		cloudGcpNameDisk:           self.Disk,
		cloudGcpNameServiceAccount: self.ServiceAccountEmail(),
		cloudGcpNamePool:           self.Pool,
		cloudGcpNameInstanceRole:   self.InstanceRole,
		cloudGcpNameProjectRole:    self.ProjectRole,
		cloudGcpNameProviderRole:   self.ProviderRole,
	}
}

// The stack a record's names describe, refused unless every name is the one the stack id derives, so a record edited
// elsewhere never points a call at another resource.
func cloudGcpStackFromNames(stackId Id, project string, region string, names map[string]string) (*cloudGcpStack, error) {
	stack := newCloudGcpStack(stackId, project, names[cloudGcpNameProjectNumber], region, names[cloudGcpNameZone])
	if project == "" || stack.ProjectNumber == "" || stack.Zone == "" {
		return nil, fmt.Errorf("%w: the stack's project or zone is missing", errCloudGcpResponse)
	}
	if _, err := strconv.ParseUint(stack.ProjectNumber, 10, 64); err != nil {
		return nil, fmt.Errorf("%w: the stack's project number does not read", errCloudGcpResponse)
	}
	for role, name := range stack.names() {
		if names[role] != name {
			return nil, fmt.Errorf("%w: the stack's %s is not the one its id names", errCloudGcpResponse, role)
		}
	}
	return stack, nil
}

// The stack's service account's email.
func (self *cloudGcpStack) ServiceAccountEmail() string {
	return self.ServiceAccountId + "@" + self.Project + ".iam.gserviceaccount.com"
}

// The label value the stack's VM and disk carry.
func (self *cloudGcpStack) label() string {
	return hex.EncodeToString(self.StackId[:])
}

// The pool's resource name under the project number, as workload identity's principals and the STS audience name it.
func (self *cloudGcpStack) poolResource() string {
	return "projects/" + self.ProjectNumber + "/locations/global/workloadIdentityPools/" + self.Pool
}

// The provider id of the device whose stack CA certificate's SHA-256 is certificateSha256 (hex).
func cloudGcpProviderId(certificateSha256 string) (string, error) {
	digest, err := hex.DecodeString(certificateSha256)
	if err != nil || len(digest) != 32 {
		return "", fmt.Errorf("%w: a certificate digest that does not read", errCloudGcpSettings)
	}
	return cloudGcpNamePrefix + hex.EncodeToString(digest)[:cloudGcpShortHexLength], nil
}

// A call's refusal by Google: its HTTP status and Google's status code where it named one, never its message.
type cloudGcpStatusError struct {
	status int
	code   string
	cause  error
}

// The status and the code.
func (self *cloudGcpStatusError) Error() string {
	if self.code == "" {
		return fmt.Sprintf("%s (%d)", self.cause, self.status)
	}
	return fmt.Sprintf("%s (%d %s)", self.cause, self.status, self.code)
}

// The sentinel the status maps to.
func (self *cloudGcpStatusError) Unwrap() error {
	return self.cause
}

// The refusal of status with Google's error body, which only its status code is read from.
func cloudGcpRefusal(status int, body []byte) error {
	read := struct {
		Error struct {
			Status string `json:"status"`
		} `json:"error"`
	}{}
	code := ""
	if json.Unmarshal(body, &read) == nil && cloudGcpIsStatusCode(read.Error.Status) {
		code = read.Error.Status
	}
	cause := errCloudGcpRefused
	switch {
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		cause = errCloudGcpDenied
	case status == http.StatusNotFound:
		cause = errCloudGcpNotFound
	case status == http.StatusConflict:
		cause = errCloudGcpExists
	case http.StatusInternalServerError <= status || status == http.StatusTooManyRequests:
		cause = errCloudGcpUnavailable
	}
	return &cloudGcpStatusError{status: status, code: code, cause: cause}
}

// Whether code reads as one of Google's status codes, PERMISSION_DENIED and the like, so nothing else is shown.
func cloudGcpIsStatusCode(code string) bool {
	if code == "" || 64 < len(code) {
		return false
	}
	for _, letter := range code {
		if (letter < 'A' || 'Z' < letter) && letter != '_' {
			return false
		}
	}
	return true
}

// The REST calls the adapter makes, on one client and clock. A kept credential's or a setup's token is given per
// call, so nothing here holds a token. Safe for concurrent use: it keeps no state.
type cloudGcpApi struct {
	settings *CloudGcpSettings
	clock    Clock
	// The client every REST call but the STS exchange goes through: it follows no redirect.
	client *http.Client
}

// An api on client, or on a transport of its own with no proxy from the environment where client is nil.
func newCloudGcpApi(settings *CloudGcpSettings, clock Clock, client *http.Client) (*cloudGcpApi, error) {
	if settings == nil {
		settings = DefaultCloudGcpSettings()
	}
	if settings.ResponseMaxByteCount <= 0 || settings.RequestTimeout <= 0 || settings.OperationPollMaxCount <= 0 ||
		settings.SerialPageMaxCount <= 0 || settings.ListPageMaxCount <= 0 || settings.OperationPollInterval < 0 {
		return nil, fmt.Errorf("%w: a bound is missing", errCloudGcpSettings)
	}
	if clock == nil {
		clock = RealClock{}
	}
	if client == nil {
		client = &http.Client{Transport: &http.Transport{Proxy: nil, ForceAttemptHTTP2: true}}
	}
	noRedirect := *client
	noRedirect.CheckRedirect = func(request *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &cloudGcpApi{settings: settings, clock: clock, client: &noRedirect}, nil
}

// A context ended by the settings' RequestTimeout on the api's clock.
func (self *cloudGcpApi) requestContext(ctx context.Context) (context.Context, func()) {
	requestCtx, cancel := context.WithCancel(ctx)
	stop := self.clock.AfterFunc(self.settings.RequestTimeout, cancel)
	return requestCtx, func() {
		stop()
		cancel()
	}
}

// Sends one JSON request through client with token as its bearer, and reads a 2xx answer into out where out is not
// nil. A body of url.Values is sent as a form. The answer is bounded by ResponseMaxByteCount; any other status is a
// cloudGcpStatusError.
func (self *cloudGcpApi) send(ctx context.Context, client *http.Client, token []byte, method string, endpoint string,
	body any, out any) error {
	var content io.Reader
	contentType := ""
	switch value := body.(type) {
	case nil:
	case url.Values:
		content = strings.NewReader(value.Encode())
		contentType = "application/x-www-form-urlencoded"
	default:
		data, err := json.Marshal(value)
		if err != nil {
			return fmt.Errorf("%w: a request that does not encode", errCloudGcpSettings)
		}
		content = bytes.NewReader(data)
		contentType = "application/json"
	}
	requestCtx, end := self.requestContext(ctx)
	defer end()
	request, err := http.NewRequestWithContext(requestCtx, method, endpoint, content)
	if err != nil {
		return fmt.Errorf("%w: a request url that does not read", errCloudGcpSettings)
	}
	if contentType != "" {
		request.Header.Set("Content-Type", contentType)
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", connectUserAgent())
	if token != nil {
		request.Header.Set("Authorization", "Bearer "+string(token))
	}
	response, err := client.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// the transport's error may name the url, never a token or a body
		return fmt.Errorf("%w: the request did not complete", errCloudGcpUnavailable)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, self.settings.ResponseMaxByteCount+1))
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("%w: the answer did not arrive whole", errCloudGcpUnavailable)
	}
	defer clear(data)
	if self.settings.ResponseMaxByteCount < int64(len(data)) {
		return fmt.Errorf("%w: an answer past %d bytes", errCloudGcpResponse, self.settings.ResponseMaxByteCount)
	}
	if response.StatusCode < http.StatusOK || http.StatusMultipleChoices <= response.StatusCode {
		return cloudGcpRefusal(response.StatusCode, data)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("%w: an answer that does not read", errCloudGcpResponse)
	}
	return nil
}

// A REST call through the api's client to service's endpoint plus path.
func (self *cloudGcpApi) call(ctx context.Context, token []byte, method string, service string, path string, body any,
	out any) error {
	base, err := self.settings.endpoint(service)
	if err != nil {
		return err
	}
	return self.send(ctx, self.client, token, method, base+path, body, out)
}

// Waits out the poll interval on the api's clock, or ctx's end.
func (self *cloudGcpApi) pause(ctx context.Context) error {
	if self.settings.OperationPollInterval <= 0 {
		return ctx.Err()
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-self.clock.After(self.settings.OperationPollInterval):
		return nil
	}
}

// A Compute Engine operation, as insert, start, stop and the rest answer: what is read of it.
type cloudGcpComputeOperation struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Zone   string `json:"zone"`
	Region string `json:"region"`
	Error  *struct {
		Errors []struct {
			Code string `json:"code"`
		} `json:"errors"`
	} `json:"error"`
}

// Waits for a Compute Engine operation to be DONE, reading it again at the path its scope names: the zone's, the
// region's or the project's global operations. The path is built here, never taken from the answer's selfLink, so a
// token goes to the compute endpoint alone.
func (self *cloudGcpApi) waitComputeOperation(ctx context.Context, token []byte, project string,
	operation *cloudGcpComputeOperation) error {
	for range self.settings.OperationPollMaxCount {
		if operation == nil || operation.Name == "" || strings.ContainsAny(operation.Name, "/?#") {
			return fmt.Errorf("%w: an operation that does not read", errCloudGcpResponse)
		}
		if operation.Status == "DONE" {
			if operation.Error != nil && len(operation.Error.Errors) != 0 {
				code := operation.Error.Errors[0].Code
				if cloudGcpIsStatusCode(code) {
					return fmt.Errorf("%w: %s", errCloudGcpOperation, code)
				}
				return errCloudGcpOperation
			}
			return nil
		}
		if err := self.pause(ctx); err != nil {
			return err
		}
		scope := "/global/operations/"
		if operation.Zone != "" {
			scope = "/zones/" + url.PathEscape(cloudGcpLastSegment(operation.Zone)) + "/operations/"
		} else if operation.Region != "" {
			scope = "/regions/" + url.PathEscape(cloudGcpLastSegment(operation.Region)) + "/operations/"
		}
		next := &cloudGcpComputeOperation{}
		path := "/compute/v1/projects/" + url.PathEscape(project) + scope + url.PathEscape(operation.Name)
		if err := self.call(ctx, token, http.MethodGet, CloudGcpServiceCompute, path, nil, next); err != nil {
			return err
		}
		operation = next
	}
	return fmt.Errorf("%w: past %d reads", errCloudGcpOperation, self.settings.OperationPollMaxCount)
}

// A long-running operation of the IAM or Service Usage APIs: what is read of it.
type cloudGcpLongOperation struct {
	Name  string `json:"name"`
	Done  bool   `json:"done"`
	Error *struct {
		Code   int    `json:"code"`
		Status string `json:"status"`
	} `json:"error"`
}

// Waits for a long-running operation of service to be done, reading it again at service's endpoint plus its name,
// which must start with prefix (the resource it acts on, or "operations/"), so no answer steers a token elsewhere.
func (self *cloudGcpApi) waitLongOperation(ctx context.Context, token []byte, service string, prefix string,
	operation *cloudGcpLongOperation) error {
	for range self.settings.OperationPollMaxCount {
		if operation == nil || !strings.HasPrefix(operation.Name, prefix) || strings.ContainsAny(operation.Name, "?#") ||
			strings.Contains(operation.Name, "..") {
			return fmt.Errorf("%w: an operation that does not read", errCloudGcpResponse)
		}
		if operation.Done {
			if operation.Error != nil {
				if cloudGcpIsStatusCode(operation.Error.Status) {
					return fmt.Errorf("%w: %s", errCloudGcpOperation, operation.Error.Status)
				}
				return errCloudGcpOperation
			}
			return nil
		}
		if err := self.pause(ctx); err != nil {
			return err
		}
		next := &cloudGcpLongOperation{}
		if err := self.call(ctx, token, http.MethodGet, service, "/v1/"+operation.Name, nil, next); err != nil {
			return err
		}
		operation = next
	}
	return fmt.Errorf("%w: past %d reads", errCloudGcpOperation, self.settings.OperationPollMaxCount)
}

// The last segment of a resource url or name: zones/us-central1-a's us-central1-a.
func cloudGcpLastSegment(name string) string {
	if index := strings.LastIndexByte(name, '/'); 0 <= index {
		return name[index+1:]
	}
	return name
}
