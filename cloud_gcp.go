//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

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
//	prices     the Cloud Billing Catalog's list prices, read as a stream (cloud_gcp_price.go), and a plan's price from
//	           them (cloud_gcp_rate.go)
//
// Every resource carries the stack's names, derived from the stack id (cloudGcpStack), and the VM and disk the label
// ur-stack, so a rerun finds what an earlier run made and makes nothing twice. No cloud credential, token or key
// reaches a URnetwork-run component or the VM's metadata, which holds the invite alone (FI-35); every act is the
// person's, confirmed by the wizard's methods, never an MCP tool's (D-MCP-39). An error here names an HTTP status and
// Google's status code at most, never a token, an invite or a response body.
//
// CloudGcpAdapter, at the end of this file, is the engine's CloudAdapter, CloudInviteReplacer, CloudVmRestarter,
// CloudVmMover, CloudVmDeleter, CloudSignInAdapter and CloudProjectLister on Google Cloud (cloud_adapter.go; question
// cloud-gcp-setup-sign-in-new-stack, QD-1857): a new stack's sign-in leaves its setup (the token and the project the
// person picked) in the adapter's memory, which CreateStack spends and erases once it has kept the device's
// credential; an existing stack's sign-in adds this device's provider to the stack's pool, as each device signs in
// itself (QD-1670). An enclave's B and nonce go to the VM's metadata beside the invite. Its endpoints are the engine's
// Clouds[CloudGcp].EndpointUrls, its regions, shapes and disk bounds the same offer's, and the rest CloudSettings.Gcp.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The services the adapter calls, by the name the offer's EndpointUrls keys them with (CloudSettings.Clouds[CloudGcp]).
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
	CloudGcpServiceOpenidConnect   = "openid_connect"
)

// The names Google defines: identifiers.
const (
	// The one scope setup asks: the IAM and workload identity calls need it, and no narrower scope covers them (§11.3).
	cloudGcpScopeCloudPlatform = "https://www.googleapis.com/auth/cloud-platform"
	// What a page's sign-in asks beside it: whose account it is, which the person reads before anything is made there
	// (cloud_confirm.go).
	cloudGcpBrowserScopes = "openid email " + cloudGcpScopeCloudPlatform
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
	// Google refused the act for the project's quota, its billing, or the machines its zone has left; the credential
	// that asked stands. The refusal's code says which (cloudGcpHoldReason).
	errCloudGcpHeld = errors.New("gcp holds the project back")
	// A VM that is not the stack's has its data disk, which Google attaches for writing to one VM at a time.
	errCloudGcpDiskElsewhere = errors.New("another VM has the stack's data disk")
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

// The Google Cloud adapter's settings, CloudSettings.Gcp. DefaultCloudGcpSettings is the only source of a default
// (QD-702). The endpoints are the offer's (CloudSettings.Clouds[CloudGcp].EndpointUrls), which tests point at a fake.
type CloudGcpSettings struct {
	// The OAuth client setup signs in with, the desktop client of URnetwork's app, which Google verifies for the
	// sensitive cloud-platform scope (§11.3, M8's external lead time). No default: the sign-in is refused until a
	// release sets it.
	OauthClientId string
	// The desktop client's secret, which Google's installed-app clients carry and which keeps nothing secret (RFC 8252
	// section 8.5); empty sends none.
	OauthClientSecret string
	// The client that ur.io's page signs in with, of Google's type for web applications, its one redirect
	// CloudSettings.BrowserReturnUrl. A page can keep no client's secret, so it has none and exchanges no code
	// (cloudGcpSignIn's browser). No default, as OauthClientId.
	OauthBrowserClientId string
	// How long a page's sign-in is held without an act before Google is asked to end it (cloud_gcp_revoke.go): 15
	// minutes, time to choose a machine and read its price.
	OauthBrowserTokenIdle time.Duration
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
	// The most bytes of Google's own words for why a VM stopped that a status carries: 256. Longer words are left out.
	ReasonMaxByteCount int
	// The most serial port pages one console read takes before it is refused whole.
	SerialPageMaxCount int
	// The most projects the setup sign-in lists for the person to choose from.
	ProjectListMaxCount int
	// The most listed projects whose billing a listing reads, one call each; past it a project's billing is left
	// unknown.
	ProjectBillingReadMaxCount int
	// The lifetime of the client leaf the kept credential presents to the STS, issued in memory by the device's stack CA
	// at each process start and never kept; within the CA's window and CloudCaSettings.LeafMaxLifetime.
	LeafLifetime time.Duration
	// How far before now a leaf's validity starts, so an STS whose clock runs behind this device's takes it; never
	// before the CA's own start.
	LeafBackdate time.Duration
	// How long before a leaf's end the next is issued.
	LeafRenewBefore time.Duration
	// The most pages one listing reads (projects, the label search).
	ListPageMaxCount int
	// The Billing Catalog's service id of Compute Engine, whose SKUs price the VM and its disks.
	PriceServiceId string
	// The Billing Catalog reader's budgets.
	Price *CloudGcpPriceSettings
	// How each machine family is billed, and the catalog's name of each disk type's capacity (cloud_gcp_rate.go). A family
	// or disk type not here has no price.
	PriceFamilies map[string]*CloudGcpFamilyPrice
	PriceDisks    map[string]string
	// The hours a price by the month is spread over.
	PriceHoursPerMonth int64
	// How long one whole read of the catalog prices plans, the most time one read takes, and how long after a failed read
	// the next is tried.
	PriceMaxAge        time.Duration
	PriceReadTimeout   time.Duration
	PriceRetryInterval time.Duration
}

// The image the release names for kind, refused where it names none.
func (self *CloudGcpSettings) kindImage(kind string) (string, error) {
	image := self.KindImages[kind]
	if image == "" || !strings.HasPrefix(image, "projects/") {
		return "", fmt.Errorf("%w: the release names no image for %s", errCloudGcpSettings, kind)
	}
	return image, nil
}

// A new instance on every call, so no caller shares another's maps or lists.
func DefaultCloudGcpSettings() *CloudGcpSettings {
	return &CloudGcpSettings{
		OauthIssuer:           "https://accounts.google.com",
		OauthBrowserTokenIdle: 15 * time.Minute,
		KindImages:            map[string]string{},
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
		BootDiskGiB:                20,
		SubnetworkIpRange:          "10.128.0.0/24",
		ProviderRoleConditioned:    true,
		TokenLifetime:              900 * time.Second,
		TokenRenewBefore:           60 * time.Second,
		TokenClockSkew:             5 * time.Minute,
		SecureBoot:                 false,
		OperationPollInterval:      2 * time.Second,
		OperationPollMaxCount:      300,
		RequestTimeout:             60 * time.Second,
		ResponseMaxByteCount:       8 * 1024 * 1024,
		ReasonMaxByteCount:         256,
		SerialPageMaxCount:         64,
		ProjectListMaxCount:        1000,
		ProjectBillingReadMaxCount: 25,
		LeafLifetime:               24 * time.Hour,
		LeafBackdate:               5 * time.Minute,
		LeafRenewBefore:            time.Hour,
		ListPageMaxCount:           64,
		PriceServiceId:             "6F81-5844-456A",
		Price:                      DefaultCloudGcpPriceSettings(),
		// the confidential fees' names have met no page of Google's: one it spells otherwise leaves an enclave unpriced
		PriceFamilies: map[string]*CloudGcpFamilyPrice{
			"n2d": {
				Machine: CloudGcpMachineSkus{Core: "N2D AMD Instance Core", Ram: "N2D AMD Instance Ram"},
				Confidential: map[string]CloudGcpMachineSkus{
					CloudGcpConfidentialSevSnp: {Core: "Confidential Computing SEV-SNP N2D AMD Instance Core", Ram: "Confidential Computing SEV-SNP N2D AMD Instance Ram"},
				},
				StandardMibPerVcpu: 4096,
			},
			"c3": {
				Machine: CloudGcpMachineSkus{Core: "C3 Instance Core", Ram: "C3 Instance Ram"},
				Confidential: map[string]CloudGcpMachineSkus{
					CloudGcpConfidentialTdx: {Core: "Confidential Computing TDX C3 Instance Core", Ram: "Confidential Computing TDX C3 Instance Ram"},
				},
				StandardMibPerVcpu: 4096,
			},
		},
		PriceDisks: map[string]string{
			"pd-balanced": "Balanced PD Capacity",
		},
		PriceHoursPerMonth: 730,
		PriceMaxAge:        24 * time.Hour,
		PriceReadTimeout:   45 * time.Second,
		PriceRetryInterval: time.Minute,
	}
}

// The endpoint of service, refused unless it is https with a host and no path.
func (self *cloudGcpApi) endpoint(service string) (string, error) {
	raw, ok := self.endpoints[service]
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
	cloudGcpNameInstance       = CloudNameInstance
	cloudGcpNameDisk           = CloudNameDisk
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

// The name of the VM an image update makes for incarnation, beside the stack's others (cloud_enclave_update.go).
func cloudGcpNextInstance(stackId Id, incarnation uint64) string {
	return cloudGcpNamePrefix + hex.EncodeToString(stackId[:]) + "-" + strconv.FormatUint(incarnation, 10)
}

// Whether name is a name of stackId's VM: the stack's first, or that of an incarnation an image update moved it to,
// whose number is answered, 0 for the first.
func cloudGcpInstanceIncarnation(stackId Id, name string) (uint64, bool) {
	first := cloudGcpNamePrefix + hex.EncodeToString(stackId[:])
	if name == first {
		return 0, true
	}
	suffix, ok := strings.CutPrefix(name, first+"-")
	if !ok {
		return 0, false
	}
	incarnation, err := strconv.ParseUint(suffix, 10, 64)
	return incarnation, err == nil && 2 <= incarnation && name == cloudGcpNextInstance(stackId, incarnation)
}

// Whether two maps of stackId's names by role name the same stack: every name alike but the VM's, which an image update
// changes in the stack record and not in the credential each device keeps, so there each names a VM of the stack's.
func cloudGcpSameStack(stackId Id, a map[string]string, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for role, name := range a {
		other, ok := b[role]
		if !ok {
			return false
		}
		if role == cloudGcpNameInstance {
			_, first := cloudGcpInstanceIncarnation(stackId, name)
			_, second := cloudGcpInstanceIncarnation(stackId, other)
			if !first || !second {
				return false
			}
		} else if name != other {
			return false
		}
	}
	return true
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

// The stack a record's names describe, refused unless every name is one the stack id derives, so a record edited
// elsewhere never points a call at another resource.
func cloudGcpStackFromNames(stackId Id, project string, region string, names map[string]string) (*cloudGcpStack, error) {
	stack := newCloudGcpStack(stackId, project, names[cloudGcpNameProjectNumber], region, names[cloudGcpNameZone])
	if project == "" || stack.ProjectNumber == "" || stack.Zone == "" {
		return nil, fmt.Errorf("%w: the stack's project or zone is missing", errCloudGcpResponse)
	}
	if _, err := strconv.ParseUint(stack.ProjectNumber, 10, 64); err != nil {
		return nil, fmt.Errorf("%w: the stack's project number does not read", errCloudGcpResponse)
	}
	if _, ok := cloudGcpInstanceIncarnation(stackId, names[cloudGcpNameInstance]); ok {
		stack.Instance = names[cloudGcpNameInstance]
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

// What Google says holds a project back, by the reason or operation code it names it with: Compute Engine's
// quotaExceeded on a refused call and QUOTA_EXCEEDED on a failed operation, a zone out of machines of the type, and the
// ErrorInfo reason of a project whose billing is off. "" for any other code.
func cloudGcpHoldReason(code string) string {
	switch code {
	case "QUOTA_EXCEEDED", "quotaExceeded":
		return "the project's Google Cloud quota allows no more of this in the region: ask Google for more, or choose another region or size"
	case "ZONE_RESOURCE_POOL_EXHAUSTED", "ZONE_RESOURCE_POOL_EXHAUSTED_WITH_DETAILS":
		return "Google Cloud has no machine of this size left in the region now: try later, or choose another region or size"
	case "BILLING_DISABLED":
		return "billing is off for this Google Cloud project: turn it on in the Google Cloud console"
	}
	return ""
}

// The refusal of status with Google's error body, which only its status code and its reasons are read from. A reason
// that holds the project back is no refusal of the credential, whatever the status: Google answers a spent quota and a
// project without billing with 403.
func cloudGcpRefusal(status int, body []byte) error {
	read := struct {
		Error struct {
			Status string `json:"status"`
			// Compute Engine's reasons
			Errors []struct {
				Reason string `json:"reason"`
			} `json:"errors"`
			// google.rpc.ErrorInfo's
			Details []struct {
				Reason string `json:"reason"`
			} `json:"details"`
		} `json:"error"`
	}{}
	code := ""
	if json.Unmarshal(body, &read) == nil {
		if cloudGcpIsStatusCode(read.Error.Status) {
			code = read.Error.Status
		}
		for _, reason := range slices.Concat(read.Error.Details, read.Error.Errors) {
			if cloudGcpHoldReason(reason.Reason) != "" {
				return &cloudGcpStatusError{status: status, code: reason.Reason, cause: errCloudGcpHeld}
			}
		}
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
	// Each service's endpoint by its CloudGcpService name, https://<host> with no path: the offer's EndpointUrls.
	endpoints map[string]string
	clock     Clock
	// The client every REST call but the STS exchange goes through: it follows no redirect.
	client *http.Client
}

// An api reaching endpoints on client, or on a transport of its own with no proxy from the environment where client is
// nil.
func newCloudGcpApi(settings *CloudGcpSettings, endpoints map[string]string, clock Clock, client *http.Client) (*cloudGcpApi, error) {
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
	return &cloudGcpApi{settings: settings, endpoints: endpoints, clock: clock, client: HttpClientWithoutRedirects(client)}, nil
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
	base, err := self.endpoint(service)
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
	// insert, delete and the like, and the unique id of the very resource it works on.
	Type     string `json:"operationType"`
	TargetId string `json:"targetId"`
	Error    *struct {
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
				if cloudGcpHoldReason(code) != "" {
					return &cloudGcpStatusError{status: http.StatusOK, code: code, cause: errCloudGcpHeld}
				}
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

// What a host gives the GCP adapter.
type CloudGcpAdapterArgs struct {
	// The device's per-stack keys and CAs, over the keychain the wizard's keyring reads.
	Keyring *CloudKeyring
	// The device's kept credentials, the wizard's store over the same keychain.
	Credentials *CloudCredentialStore
	// This device's sidecar, which its leaf names in its common name and the provider maps to google.subject.
	SidecarId func() (Id, error)
	// The clock the calls, tokens, leaves and sign-ins read; nil is RealClock.
	Clock Clock
	// The client the REST calls go through; nil makes one with no proxy from the environment.
	HttpClient *http.Client
	// The STS exchange's round tripper presenting the device's leaf; nil makes one.
	MtlsTransport func(certificate *tls.Certificate) http.RoundTripper
	// The sign-in's PKCE, state and loopback bounds; nil is DefaultOauthSettings.
	Oauth *OauthSettings
	// The app's sign-in callback; "" listens on the desktop's loopback on 127.0.0.1.
	RedirectUri string
	// The sign-in is a page's: it comes back to Settings.BrowserReturnUrl, whatever RedirectUri is.
	Browser bool
	// Nil is DefaultCloudSettings: its Gcp, and its Clouds[CloudGcp] offer.
	Settings *CloudSettings
}

// The Google Cloud adapter (the file's header). Safe for concurrent use: stateLock guards the setups and the kept
// credentials, and is never held across a call to Google.
type CloudGcpAdapter struct {
	args     CloudGcpAdapterArgs
	offer    *CloudOfferSettings
	settings *CloudGcpSettings
	api      *cloudGcpApi

	stateLock sync.Mutex
	// the setup each completed sign-in left, by the stack it is for, the zero Id for a new stack
	setups map[Id]*cloudGcpSetup
	// each stack's kept credential while this process runs
	kept map[Id]*cloudGcpKept
	// the sign-ins begun and not yet ended or lapsed, by the key their CloudSignInStart holds
	openSignIns map[Id]*cloudGcpOpenSignIn
	// the acts under way with a sign-in's token
	useCount int
	// a page's tokens that Google is still to end (cloud_gcp_revoke.go)
	ended []*cloudGcpSetupToken
	// the newest whole read of the Billing Catalog (cloud_gcp_rate.go), nil for none
	catalog *cloudGcpCatalog

	// holds one element while a plan reads the catalog, so that one read serves every plan that waits
	catalogRead chan struct{}
	// when the next read may be tried after one failed; its reader's alone
	catalogRetry time.Time
}

// A completed sign-in's setup: its token, in memory alone, and the project the person picked.
type cloudGcpSetup struct {
	token         *cloudGcpSetupToken
	project       string
	projectNumber string
	// the account's address, a page's alone
	person string
}

// A stack's kept credential, the stack it was made for and when its leaf ends.
type cloudGcpKept struct {
	credential   *cloudGcpKeptCredential
	stack        cloudGcpStack
	leafNotAfter time.Time
}

// The adapter's state on a CloudSignInStart: the key of its open sign-in, and nothing else, since the start is the
// wizard's reply to cloud.sign_in_begin, which the daemon refuses to send while it reaches a secret (checkDaemonReply).
type cloudGcpSignInKey Id

// An open sign-in, which the adapter holds by its key: the flow, the timer that ends it at its lapse, and, once its
// code is exchanged, the setup token.
type cloudGcpOpenSignIn struct {
	signIn *cloudGcpSignIn

	// held across the exchange, so the code is exchanged once; it guards stop too
	exchangeLock sync.Mutex
	stop         func() bool
	token        *cloudGcpSetupToken
}

// What cloud.sign_in_end's answer holds on Google Cloud (QD-1857): the redirect where the device's loopback did not
// take it, and the project the person picked from cloud.projects.
type cloudGcpSignInAnswer struct {
	RedirectUrl string `json:"redirect_url"`
	Project     string `json:"project"`
}

// The adapter on args.
func NewCloudGcpAdapter(args *CloudGcpAdapterArgs) (*CloudGcpAdapter, error) {
	if args == nil || args.Keyring == nil || args.Credentials == nil || args.SidecarId == nil {
		return nil, fmt.Errorf("%w: the gcp adapter needs its keyring, credentials and sidecar", ErrCloud)
	}
	copied := *args
	if copied.Settings == nil {
		copied.Settings = DefaultCloudSettings()
	}
	if copied.Clock == nil {
		copied.Clock = RealClock{}
	}
	if copied.Oauth == nil {
		copied.Oauth = DefaultOauthSettings()
	}
	if copied.Browser {
		copied.RedirectUri = copied.Settings.BrowserReturnUrl
	}
	offer := copied.Settings.Clouds[CloudGcp]
	settings := copied.Settings.Gcp
	if offer == nil || settings == nil {
		return nil, fmt.Errorf("%w: no gcp settings", ErrCloud)
	}
	if settings.LeafLifetime <= settings.LeafRenewBefore || settings.LeafRenewBefore < 0 || settings.LeafBackdate < 0 ||
		settings.ProjectBillingReadMaxCount < 0 {
		return nil, fmt.Errorf("%w: the gcp leaf's or listing's bounds", ErrCloud)
	}
	api, err := newCloudGcpApi(settings, offer.EndpointUrls, copied.Clock, copied.HttpClient)
	if err != nil {
		return nil, err
	}
	return &CloudGcpAdapter{
		args:        copied,
		offer:       offer,
		settings:    settings,
		api:         api,
		setups:      map[Id]*cloudGcpSetup{},
		kept:        map[Id]*cloudGcpKept{},
		openSignIns: map[Id]*cloudGcpOpenSignIn{},
		catalogRead: make(chan struct{}, 1),
	}, nil
}

// The wizard's refusal for a GCP failure (cloud_codes.go): the device's access removed, a sign-in missing, lapsed or
// refused, an offer or a setting this build lacks, or a state Google refused the act in. Any other failure is returned
// as it is, which the wizard may retry; none carries a token, an invite or a response body.
func cloudGcpEngineError(err error) error {
	statusError := &cloudGcpStatusError{}
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ErrCloud):
		return err
	case errors.Is(err, errCloudGcpAccessRemoved):
		return cloudRefusal(CloudCodeAccessRemoved, "Google Cloud refused this device's access: its provider, the stack's pool or its service account was removed in the console; sign in again")
	case errors.Is(err, errCloudGcpHeld) && errors.As(err, &statusError):
		return cloudRefusal(CloudCodeRefused, cloudGcpHoldReason(statusError.code)+" ("+statusError.code+")")
	case errors.Is(err, errCloudGcpDiskElsewhere):
		return cloudRefusal(CloudCodeConflict, "another VM has the stack's data disk: detach it there in the Google Cloud console, then try again")
	case errors.Is(err, errCloudGcpNotOffered):
		return cloudRefusal(CloudCodeNotOffered, "Google Cloud does not offer this kind, machine type or region here")
	case errors.Is(err, errCloudGcpSettings):
		return cloudRefusal(CloudCodeNotOffered, "this build's Google Cloud settings name no sign-in client, image or endpoint for it")
	case errors.Is(err, errCloudGcpSignIn):
		return cloudRefusal(CloudCodeSignIn, "the Google sign-in did not complete or lapsed: sign in again")
	case errors.Is(err, ErrCloudKeyAbsent), errors.Is(err, ErrCloudCaRefused):
		return cloudRefusal(CloudCodeSignIn, "this device holds no current key for the stack: sign in to Google Cloud on it")
	case cloudGcpSignInEnded(err):
		// a kept credential's refusals are errCloudGcpAccessRemoved already, so this is the setup sign-in's
		return cloudRefusal(CloudCodeSignInEnded, "Google ended this sign-in early, as it does when a set-up on another device is over: sign in to Google again to go on, nothing was lost")
	case errors.Is(err, errCloudGcpDenied):
		return cloudRefusal(CloudCodeSignIn, "the Google account signed in may not act on that project")
	case errors.As(err, &statusError) && statusError.code == "FAILED_PRECONDITION":
		return cloudRefusal(CloudCodeConflict, "Google Cloud refused the act in the VM's or disk's present state")
	}
	return err
}

// Whether Google refused the token itself, and not what was asked with it.
func cloudGcpSignInEnded(err error) bool {
	statusError := &cloudGcpStatusError{}
	return errors.As(err, &statusError) && statusError.status == http.StatusUnauthorized
}

// Whether project reads as a Google Cloud project id: 6 to 30 lowercase letters, digits and hyphens, starting with a
// letter and not ending with a hyphen. The older domain-scoped ids are refused.
func cloudGcpIsProjectId(project string) bool {
	if len(project) < 6 || 30 < len(project) || project[0] < 'a' || 'z' < project[0] || project[len(project)-1] == '-' {
		return false
	}
	for _, letter := range project {
		if (letter < 'a' || 'z' < letter) && (letter < '0' || '9' < letter) && letter != '-' {
			return false
		}
	}
	return true
}

// The cloud's name.
func (self *CloudGcpAdapter) Cloud() string {
	return CloudGcp
}

// The plan's machine type from the offer, on a family the settings give disks to and, for an enclave, a confidential
// type; and its price from the Billing Catalog, nil where no sign-in reads it or it prices the plan's machine or disk in
// part (cloud_gcp_rate.go).
func (self *CloudGcpAdapter) Plan(ctx context.Context, args *CloudPlanArgs) (*CloudPlan, error) {
	offer := self.offer
	if args == nil || args.Cloud != CloudGcp || !slices.Contains(offer.Kinds, args.Kind) ||
		!slices.Contains(offer.KindRegions[args.Kind], args.Region) || len(self.settings.RegionZones[args.Region]) == 0 {
		return nil, cloudGcpEngineError(errCloudGcpNotOffered)
	}
	machineType := offer.ShapeMachineTypes[args.Shape]
	disk := args.DataDiskGiB
	if disk == 0 {
		disk = offer.DataDiskMinGiB
	}
	if machineType == "" || disk < offer.DataDiskMinGiB || offer.DataDiskMaxGiB < disk {
		return nil, cloudGcpEngineError(errCloudGcpNotOffered)
	}
	if _, _, _, _, err := self.api.vmShape(args.Kind, machineType); err != nil {
		return nil, cloudGcpEngineError(err)
	}
	plan := &CloudPlan{
		Cloud: CloudGcp, Kind: args.Kind, Shape: args.Shape, Region: args.Region, MachineType: machineType, DataDiskGiB: disk,
	}
	catalog, err := self.planCatalog(ctx)
	if err != nil {
		return nil, err
	}
	if rate := self.rateIn(catalog, plan.Kind, plan.MachineType, plan.Region, plan.DataDiskGiB); rate != nil {
		plan.Price = &rate.price
	}
	return plan, nil
}

// The setup for stackId: its own, else, where newStack holds, the new stack's; nil where none lives. Whether it is the
// stack's own is answered beside it. Every lapsed setup is erased first.
func (self *CloudGcpAdapter) setupFor(stackId Id, newStack bool) (*cloudGcpSetup, bool) {
	now := self.api.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for id, setup := range self.setups {
		if !setup.token.live(now) {
			setup.token.erase()
			delete(self.setups, id)
		}
	}
	if setup := self.setups[stackId]; setup != nil {
		return setup, true
	}
	if newStack {
		return self.setups[Id{}], false
	}
	return nil, false
}

// Keeps setup for stackId, erasing the token of the one it replaces.
func (self *CloudGcpAdapter) keepSetup(stackId Id, setup *cloudGcpSetup) {
	replaced := func() *cloudGcpSetup {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		replaced := self.setups[stackId]
		self.setups[stackId] = setup
		return replaced
	}()
	if replaced != nil && replaced.token != setup.token {
		self.endToken(replaced.token)
	}
}

// Erases setup's token and takes it from stackId's place where it is still there.
func (self *CloudGcpAdapter) endSetup(stackId Id, setup *cloudGcpSetup) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.setups[stackId] == setup {
			delete(self.setups, stackId)
		}
	}()
	self.endToken(setup.token)
}

// Ends setup, stackId's own or a new stack's, once the stack is whole: this device's own credential does the rest. An app
// keeps a sign-in for the stack itself, in memory, for a delete that may follow.
func (self *CloudGcpAdapter) spendSetup(stackId Id, setup *cloudGcpSetup, own bool) {
	switch {
	case !own:
		self.endSetup(Id{}, setup)
	case self.args.Browser:
		self.endSetup(stackId, setup)
	}
}

// See useToken.
func (self *CloudGcpAdapter) setupToken(setup *cloudGcpSetup) ([]byte, func(), error) {
	token, done, err := self.useToken(setup.token)
	return token, done, cloudGcpEngineError(err)
}

// cloudGcpEngineError of an act under token. One that Google ended is of no more use, and is dropped, so that the next act
// asks for a sign-in instead of failing with it for as long as it would have lived.
func (self *CloudGcpAdapter) setupError(token *cloudGcpSetupToken, err error) error {
	if cloudGcpSignInEnded(err) {
		token.erase()
	}
	return cloudGcpEngineError(err)
}

// See cloudStackNames.
func (self *CloudGcpAdapter) checkStack(resources *CloudStackResources) error {
	_, err := cloudGcpStackOf(resources)
	return err
}

// The stack resources name, refused unless each name is the one its id derives and its zone lies in its region.
func cloudGcpStackOf(resources *CloudStackResources) (*cloudGcpStack, error) {
	if resources == nil || resources.Cloud != CloudGcp || resources.StackId == (Id{}) {
		return nil, cloudRefusal(CloudCodeInvalid, "not a Google Cloud stack")
	}
	stack, err := cloudGcpStackFromNames(resources.StackId, resources.Account, resources.Region, resources.Names)
	if err != nil || !strings.HasPrefix(stack.Zone, stack.Region+"-") {
		return nil, cloudRefusal(CloudCodeInvalid, "the stack's names are not the ones its id derives")
	}
	return stack, nil
}

// The stack's resources as the stack record keeps them.
func (self *CloudGcpAdapter) resourcesOf(stack *cloudGcpStack) *CloudStackResources {
	return &CloudStackResources{StackId: stack.StackId, Cloud: CloudGcp, Account: stack.Project, Region: stack.Region, Names: stack.names()}
}

// The credential this device keeps for stack: the stack's names, none of them a secret.
func (self *CloudGcpAdapter) credentialOf(stack *cloudGcpStack) *CloudCredential {
	return &CloudCredential{Cloud: CloudGcp, StackId: stack.StackId, Account: stack.Project, Region: stack.Region, Identifiers: stack.names()}
}

// The stack's kept credential: the one this process holds while its leaf has longer than LeafRenewBefore to run, else
// a new one over a leaf the device's stack CA issues now and this process alone holds. CLOUD_SIGN_IN where this device
// keeps no credential, key or CA for the stack.
func (self *CloudGcpAdapter) keptCredential(stack *cloudGcpStack) (*cloudGcpKeptCredential, error) {
	now := self.api.clock.Now()
	held := func() *cloudGcpKept {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.kept[stack.StackId]
	}()
	if held != nil && held.stack == *stack && now.Add(self.settings.LeafRenewBefore).Before(held.leafNotAfter) {
		return held.credential, nil
	}
	credential, err := self.args.Credentials.Get(stack.StackId)
	if err != nil {
		return nil, err
	}
	if credential == nil || credential.Cloud != CloudGcp || credential.Account != stack.Project {
		return nil, cloudRefusal(CloudCodeSignIn, "this device keeps no Google Cloud credential for the stack: sign in on it")
	}
	sidecarId, err := self.args.SidecarId()
	if err != nil {
		return nil, err
	}
	issuer, err := self.args.Keyring.Issuer(stack.StackId, false)
	if err != nil {
		return nil, err
	}
	signer, err := self.args.Keyring.Signer(stack.StackId, false)
	if err != nil {
		return nil, err
	}
	caDer := issuer.CertificateDer()
	ca, err := x509.ParseCertificate(caDer)
	if err != nil {
		return nil, err
	}
	notBefore := now.Add(-self.settings.LeafBackdate)
	if notBefore.Before(ca.NotBefore) {
		notBefore = ca.NotBefore
	}
	notAfter := now.Add(self.settings.LeafLifetime)
	if ca.NotAfter.Before(notAfter) {
		notAfter = ca.NotAfter
	}
	leafDer, err := issuer.IssueLeaf(pkix.Name{CommonName: hex.EncodeToString(sidecarId[:])}, notBefore, notAfter)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(caDer)
	kept, err := newCloudGcpKeptCredential(self.api, stack, hex.EncodeToString(sum[:]),
		&tls.Certificate{Certificate: [][]byte{leafDer}, PrivateKey: signer}, self.args.MtlsTransport)
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.kept[stack.StackId] = &cloudGcpKept{credential: kept, stack: *stack, leafNotAfter: notAfter.UTC().Truncate(time.Second)}
	return kept, nil
}

// Forgets stackId's kept credential, where it is still kept (or whichever it is, kept nil), dropping its token.
func (self *CloudGcpAdapter) forgetKept(stackId Id, kept *cloudGcpKeptCredential) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	held := self.kept[stackId]
	if held == nil || (kept != nil && held.credential != kept) {
		return
	}
	delete(self.kept, stackId)
	held.credential.drop()
}

// Runs call under stack's kept credential, as its refusals map to the engine's codes; a credential Google refused is
// forgotten, so the next act after a sign-in issues a new one.
func (self *CloudGcpAdapter) withKeptStack(ctx context.Context, stack *cloudGcpStack, call func(token []byte) error) error {
	kept, err := self.keptCredential(stack)
	if err != nil {
		return cloudGcpEngineError(err)
	}
	err = kept.run(ctx, call)
	if errors.Is(err, errCloudGcpAccessRemoved) {
		self.forgetKept(stack.StackId, kept)
	}
	return cloudGcpEngineError(err)
}

// Runs act on the stack resources name under its kept credential.
func (self *CloudGcpAdapter) withKept(ctx context.Context, resources *CloudStackResources, act func(stack *cloudGcpStack, token []byte) error) error {
	stack, err := cloudGcpStackOf(resources)
	if err != nil {
		return err
	}
	return self.withKeptStack(ctx, stack, func(token []byte) error {
		return act(stack, token)
	})
}

// The project the person picked and the region's first zone, from the setup sign-in kept for args.StackId, else from the
// new stack's (QD-1857), else from this device's credential for the stack.
func (self *CloudGcpAdapter) PlanStack(ctx context.Context, args *CloudCreateArgs) (*CloudStackResources, error) {
	if args == nil || args.StackId == (Id{}) || args.Plan == nil || args.Plan.Cloud != CloudGcp {
		return nil, cloudRefusal(CloudCodeInvalid, "no Google Cloud stack to plan")
	}
	if setup, _ := self.setupFor(args.StackId, true); setup != nil {
		zones := self.settings.RegionZones[args.Plan.Region]
		if len(zones) == 0 {
			return nil, cloudGcpEngineError(errCloudGcpNotOffered)
		}
		return self.resourcesOf(newCloudGcpStack(args.StackId, setup.project, setup.projectNumber, args.Plan.Region, zones[0])), nil
	}
	credential, err := self.args.Credentials.Get(args.StackId)
	if err != nil {
		return nil, err
	}
	if credential == nil || credential.Cloud != CloudGcp || len(credential.Identifiers) == 0 {
		return nil, cloudRefusal(CloudCodeSignIn, "sign in to Google Cloud on this device and pick the project first")
	}
	stack, err := cloudGcpStackFromNames(args.StackId, credential.Account, credential.Region, credential.Identifiers)
	if err != nil {
		return nil, cloudRefusal(CloudCodeInvalid, "the kept credential's names are not the ones the stack's id derives")
	}
	return self.resourcesOf(stack), nil
}

// Makes the stack under the setup sign-in kept for args.StackId, else the new stack's (QD-1857), where PlanStack put it
// and in no other project; CLOUD_SIGN_IN without a live one. Once made, the device's credential for the stack is kept,
// and a new stack's setup is spent and erased: the kept credential acts on the stack from here.
func (self *CloudGcpAdapter) CreateStack(ctx context.Context, args *CloudCreateArgs) (*CloudStackResources, error) {
	if args == nil || args.StackId == (Id{}) || args.Plan == nil || args.Plan.Cloud != CloudGcp || args.Identity == nil {
		return nil, cloudRefusal(CloudCodeInvalid, "no Google Cloud stack to create")
	}
	setup, own := self.setupFor(args.StackId, true)
	if setup == nil {
		return nil, cloudRefusal(CloudCodeSignIn, "sign in to Google Cloud on this device and pick the project first")
	}
	planned := args.Planned
	if planned == nil {
		var err error
		if planned, err = self.PlanStack(ctx, args); err != nil {
			return nil, err
		}
	}
	stack, err := cloudGcpStackOf(planned)
	if err != nil {
		return nil, err
	}
	if stack.StackId != args.StackId || stack.Region != args.Plan.Region {
		return nil, cloudRefusal(CloudCodeInvalid, "another stack's place")
	}
	if stack.Project != setup.project {
		// a sign-in to another project came meanwhile
		return nil, cloudOtherAccount()
	}
	token, done, err := self.setupToken(setup)
	if err != nil {
		return nil, err
	}
	defer done()
	create := &cloudGcpCreateArgs{
		Stack: stack, Kind: args.Plan.Kind, MachineType: args.Plan.MachineType, DataDiskGiB: args.Plan.DataDiskGiB,
		Invite: args.Invite,
	}
	// an enclave's B and nonce beside the invite, each base64url (QD-1840); neither is a secret
	if len(args.Bootstrap) != 0 {
		create.Bootstrap = base64.RawURLEncoding.EncodeToString(args.Bootstrap)
	}
	if len(args.Nonce) != 0 {
		create.Nonce = base64.RawURLEncoding.EncodeToString(args.Nonce)
	}
	device := &cloudGcpDeviceCa{CaDer: args.Identity.CaCertificateDer, CertificateSha256: args.Identity.CertificateSha256}
	if err := self.api.createStack(ctx, token, create, device); err != nil {
		return nil, self.setupError(setup.token, err)
	}
	if err := self.keepStack(stack, setup, own); err != nil {
		return nil, err
	}
	resources := self.resourcesOf(stack)
	if create.madeDiskId != "" && cloudGcpKindIsEnclave(create.Kind) {
		resources.Names[CloudNameMadeDisk] = create.madeDiskId
	}
	return resources, nil
}

// Keeps this device's credential for the stack setup made, and spends that setup (spendSetup).
func (self *CloudGcpAdapter) keepStack(stack *cloudGcpStack, setup *cloudGcpSetup, own bool) error {
	if err := self.args.Credentials.Put(self.credentialOf(stack)); err != nil {
		return err
	}
	self.spendSetup(stack.StackId, setup, own)
	return nil
}

// Finishes a stack whose create stopped once its VM stood, before this device kept a credential for it: the device's
// provider, the roles on the VM and its disk, each made already or made now, then the credential. Without them the kept
// credential reads nothing of the VM, and the create could never go on.
func (self *CloudGcpAdapter) finishStack(ctx context.Context, token []byte, stack *cloudGcpStack, setup *cloudGcpSetup, own bool) error {
	sidecarId, err := self.args.SidecarId()
	if err != nil {
		return err
	}
	identity, err := self.args.Keyring.Identity(stack.StackId, sidecarId, true)
	if err != nil {
		return err
	}
	for _, step := range []func() error{
		func() error {
			return self.api.addProvider(ctx, token, stack, identity.CaCertificateDer, identity.CertificateSha256)
		},
		func() error { return self.api.bindCompute(ctx, token, stack) },
	} {
		if err := step(); err != nil {
			return self.setupError(setup.token, err)
		}
	}
	return self.keepStack(stack, setup, own)
}

// The stack labelled with stackId, nil where its project holds none: read under the device's kept credential where it
// keeps one naming the stack, else by label under the setup sign-in kept for it or a new stack's, which finishes what
// a create stopped before it kept a credential left undone (finishStack). CLOUD_SIGN_IN where neither can look, since
// nothing found is not nothing there.
func (self *CloudGcpAdapter) FindStack(ctx context.Context, stackId Id) (*CloudStackResources, error) {
	credential, err := self.args.Credentials.Get(stackId)
	if err != nil {
		return nil, err
	}
	if credential != nil && credential.Cloud == CloudGcp && len(credential.Identifiers) != 0 {
		stack, err := cloudGcpStackFromNames(stackId, credential.Account, credential.Region, credential.Identifiers)
		if err != nil {
			return nil, cloudRefusal(CloudCodeInvalid, "the kept credential's names are not the ones the stack's id derives")
		}
		var instance *cloudGcpInstance
		err = self.withKeptStack(ctx, stack, func(token []byte) error {
			var err error
			instance, err = self.api.instance(ctx, token, stack)
			return err
		})
		if err != nil || instance == nil {
			return nil, err
		}
		return self.resourcesOf(stack), nil
	}
	setup, own := self.setupFor(stackId, true)
	if setup == nil {
		return nil, cloudRefusal(CloudCodeSignIn, "sign in to Google Cloud on this device to find the stack")
	}
	token, done, err := self.setupToken(setup)
	if err != nil {
		return nil, err
	}
	defer done()
	instance, err := self.api.findInstance(ctx, token, setup.project, stackId)
	if err != nil || instance == nil {
		return nil, self.setupError(setup.token, err)
	}
	stack, err := self.stackOfInstance(stackId, setup, instance)
	if err != nil {
		return nil, err
	}
	if err := self.finishStack(ctx, token, stack, setup, own); err != nil {
		return nil, err
	}
	return self.resourcesOf(stack), nil
}

// What Google says of the stack's VM in the project of the person's sign-in, which every call here goes out under: the
// one labelled with the stack, else the one of its name, whose missing label the facts then show.
func (self *CloudGcpAdapter) StackFacts(ctx context.Context, stackId Id, claimed *CloudStackResources) (*CloudStackFacts, error) {
	setup, _ := self.setupFor(stackId, false)
	if setup == nil {
		return nil, cloudRefusal(CloudCodeSignIn, "sign in to Google Cloud on this device to see the server")
	}
	token, done, err := self.setupToken(setup)
	if err != nil {
		return nil, err
	}
	defer done()
	instance, err := self.api.findInstance(ctx, token, setup.project, stackId)
	isLabelled := instance != nil
	if err == nil && instance == nil {
		instance, err = self.api.namedInstance(ctx, token, setup.project, stackId)
	}
	if err != nil || instance == nil {
		return nil, self.setupError(setup.token, err)
	}
	stack, err := self.stackOfInstance(stackId, setup, instance)
	if err != nil {
		return nil, err
	}
	facts := &CloudStackFacts{Account: stack.Project, Region: stack.Region, Zone: stack.Zone, Name: instance.Name,
		MachineType: cloudGcpLastSegment(instance.MachineType)}
	if !instance.Created.IsZero() {
		facts.CreatedMillis = instance.Created.UnixMilli()
	}
	if facts.State, err = cloudGcpVmState(instance.Status); err != nil {
		return nil, cloudGcpEngineError(err)
	}
	if facts.DataDiskGiB, err = self.api.diskGiB(ctx, token, stack); err != nil {
		return nil, cloudGcpEngineError(err)
	}
	if isLabelled {
		facts.Label, facts.resources = cloudGcpStackLabel+"="+stack.label(), self.resourcesOf(stack)
	}
	return facts, nil
}

// The stack whose VM instance is, in setup's project, its region the zone's.
func (self *CloudGcpAdapter) stackOfInstance(stackId Id, setup *cloudGcpSetup, instance *cloudGcpInstance) (*cloudGcpStack, error) {
	zone := cloudGcpLastSegment(instance.Zone)
	index := strings.LastIndexByte(zone, '-')
	if index <= 0 {
		return nil, cloudGcpEngineError(fmt.Errorf("%w: the VM's zone does not read", errCloudGcpResponse))
	}
	stack := newCloudGcpStack(stackId, setup.project, setup.projectNumber, zone[:index], zone)
	stack.Instance = instance.Name
	return stack, nil
}

// The VM's serial port output, at most maxByteCount bytes.
func (self *CloudGcpAdapter) ReadConsole(ctx context.Context, resources *CloudStackResources, maxByteCount int64) ([]byte, error) {
	var output []byte
	err := self.withKept(ctx, resources, func(stack *cloudGcpStack, token []byte) error {
		var err error
		output, err = self.api.readSerial(ctx, token, stack, maxByteCount)
		return err
	})
	if err != nil {
		return nil, err
	}
	return output, nil
}

// Starts the stopped VM.
func (self *CloudGcpAdapter) Start(ctx context.Context, resources *CloudStackResources) error {
	return self.withKept(ctx, resources, func(stack *cloudGcpStack, token []byte) error {
		return self.api.start(ctx, token, stack)
	})
}

// Stops the running VM.
func (self *CloudGcpAdapter) Stop(ctx context.Context, resources *CloudStackResources) error {
	return self.withKept(ctx, resources, func(stack *cloudGcpStack, token []byte) error {
		return self.api.stop(ctx, token, stack)
	})
}

// Moves the stopped VM to machineType, within its family, and grows its data disk to dataDiskGiB (0: unchanged).
func (self *CloudGcpAdapter) Resize(ctx context.Context, resources *CloudStackResources, machineType string, dataDiskGiB int64) error {
	return self.withKept(ctx, resources, func(stack *cloudGcpStack, token []byte) error {
		return self.api.resize(ctx, token, stack, machineType, dataDiskGiB)
	})
}

// The VM's state, machine type and data disk size; gone where the project holds no such VM.
func (self *CloudGcpAdapter) Status(ctx context.Context, resources *CloudStackResources) (*CloudVmStatus, error) {
	var status *CloudVmStatus
	err := self.withKept(ctx, resources, func(stack *cloudGcpStack, token []byte) error {
		var err error
		status, err = self.api.status(ctx, token, stack)
		return err
	})
	if err != nil {
		return nil, err
	}
	return status, nil
}

// Replaces the VM's invite in its metadata while it waits (QD-1542).
func (self *CloudGcpAdapter) ReplaceInvite(ctx context.Context, resources *CloudStackResources, invite string) error {
	return self.withKept(ctx, resources, func(stack *cloudGcpStack, token []byte) error {
		return self.api.replaceInvite(ctx, token, stack, invite)
	})
}

// Stops the stack's VM, gives it an enclave's next B, nonce and invite, and starts it (cloud_enclave_restart.go).
func (self *CloudGcpAdapter) RestartVm(ctx context.Context, resources *CloudStackResources, boot *CloudVmBoot) error {
	if err := boot.check(); err != nil {
		return err
	}
	return self.withKept(ctx, resources, func(stack *cloudGcpStack, token []byte) error {
		return self.api.restart(ctx, token, stack, base64.RawURLEncoding.EncodeToString(boot.Bootstrap),
			base64.RawURLEncoding.EncodeToString(boot.Nonce), boot.Invite)
	})
}

// The setup the person's sign-in for stack left, and a copy of its token with the function that ends the act on it
// (useToken); CLOUD_SIGN_IN without a live one in the stack's project.
func (self *CloudGcpAdapter) stackSetup(stack *cloudGcpStack) (*cloudGcpSetup, []byte, func(), error) {
	setup, _ := self.setupFor(stack.StackId, false)
	if setup == nil || setup.project != stack.Project {
		return nil, nil, nil, cloudRefusal(CloudCodeSignIn, "sign in to Google Cloud on this device for the stack: its kept credential makes and moves nothing")
	}
	token, done, err := self.setupToken(setup)
	if err != nil {
		return nil, nil, nil, err
	}
	return setup, token, done, nil
}

// Whether the person's sign-in for the stack is at hand (CloudVmMover).
func (self *CloudGcpAdapter) MoveReady(resources *CloudStackResources) error {
	stack, err := cloudGcpStackOf(resources)
	if err != nil {
		return err
	}
	_, _, done, err := self.stackSetup(stack)
	if err != nil {
		return err
	}
	done()
	return nil
}

// The stack on the VM of incarnation (CloudVmMover).
func (self *CloudGcpAdapter) NextVm(resources *CloudStackResources, incarnation uint64) (*CloudStackResources, error) {
	stack, err := cloudGcpStackOf(resources)
	if err != nil {
		return nil, err
	}
	stack.Instance = cloudGcpNextInstance(stack.StackId, incarnation)
	if _, ok := cloudGcpInstanceIncarnation(stack.StackId, stack.Instance); !ok {
		return nil, cloudRefusal(CloudCodeInvalid, "an image update is of a later incarnation than the first")
	}
	return self.resourcesOf(stack), nil
}

// Makes the next VM from the release's image, without the data disk, which no VM but the stack's may have, and binds the
// stack's role on it, so every device that manages the stack acts on it as on the one before (CloudVmMover).
func (self *CloudGcpAdapter) MakeNextVm(ctx context.Context, args *CloudNextVmArgs) error {
	if args == nil {
		return cloudRefusal(CloudCodeInvalid, "no VM to make")
	}
	if err := args.Boot.check(); err != nil {
		return err
	}
	stack, err := cloudGcpStackOf(args.Next)
	if err != nil {
		return err
	}
	setup, token, done, err := self.stackSetup(stack)
	if err != nil {
		return err
	}
	defer done()
	return self.setupError(setup.token, self.api.createNext(ctx, token, &cloudGcpCreateArgs{
		Stack: stack, Kind: args.Kind, MachineType: args.MachineType, Invite: args.Boot.Invite,
		Bootstrap: base64.RawURLEncoding.EncodeToString(args.Boot.Bootstrap), Nonce: base64.RawURLEncoding.EncodeToString(args.Boot.Nonce),
		NoDataDisk: true,
	}))
}

// Moves the data disk from one of the stack's VMs, stopped first, to next's, and spends the sign-in, the last this act
// needs (CloudVmMover). A disk that is there already asks for no sign-in.
func (self *CloudGcpAdapter) MoveDataDisk(ctx context.Context, from *CloudStackResources, next *CloudStackResources) error {
	source, err := cloudGcpStackOf(from)
	if err != nil {
		return err
	}
	target, err := cloudGcpStackOf(next)
	if err != nil {
		return err
	}
	moved := false
	if err := self.withKeptStack(ctx, target, func(token []byte) error {
		instance, err := self.api.instance(ctx, token, target)
		moved = instance.hasDisk(target)
		return err
	}); err != nil || moved {
		return err
	}
	setup, token, done, err := self.stackSetup(target)
	if err != nil {
		return err
	}
	defer done()
	if err := self.api.moveDataDisk(ctx, token, source, target); err != nil {
		return self.setupError(setup.token, err)
	}
	self.endSetup(target.StackId, setup)
	return nil
}

// Adds a device's provider, its trust store that device's stack CA alone, to the stack's pool.
func (self *CloudGcpAdapter) AddIdentity(ctx context.Context, resources *CloudStackResources, identity *CloudDeviceIdentity) error {
	if identity == nil {
		return cloudRefusal(CloudCodeInvalid, "no device identity")
	}
	return self.withKept(ctx, resources, func(stack *cloudGcpStack, token []byte) error {
		return self.api.addProvider(ctx, token, stack, identity.CaCertificateDer, identity.CertificateSha256)
	})
}

// Removes the provider of the device whose stack CA's SHA-256 is certificateSha256, closing its access.
func (self *CloudGcpAdapter) RemoveIdentity(ctx context.Context, resources *CloudStackResources, certificateSha256 string) error {
	return self.withKept(ctx, resources, func(stack *cloudGcpStack, token []byte) error {
		return self.api.removeProvider(ctx, token, stack, certificateSha256)
	})
}

// Deletes the stack's VM alone under the kept credential, its data disk and the stack's identities kept: what an
// enclave whose evidence was refused loses first (D-ENC-19), and what an image update leaves. Under a setup sign-in kept
// for the stack that token deletes it, which also sees a VM the stack's role was not yet bound on. Run again after an
// answer that was lost, Google refuses the credential the VM that is gone, which its disk, still read, tells from an
// access taken away.
func (self *CloudGcpAdapter) DeleteVm(ctx context.Context, resources *CloudStackResources) error {
	stack, err := cloudGcpStackOf(resources)
	if err != nil {
		return err
	}
	if setup, token, done, err := self.stackSetup(stack); err == nil {
		defer done()
		return self.setupError(setup.token, self.api.deleteInstance(ctx, token, stack))
	}
	return self.withKept(ctx, resources, func(stack *cloudGcpStack, token []byte) error {
		err := self.api.deleteInstance(ctx, token, stack)
		if errors.Is(err, errCloudGcpDenied) {
			if instance, readErr := self.api.instance(ctx, token, stack); readErr == nil && instance == nil {
				return nil
			}
		}
		return err
	})
}

// What Google says of the stack's data disk under the kept credential.
func (self *CloudGcpAdapter) DataDisk(ctx context.Context, resources *CloudStackResources) (*CloudDataDisk, error) {
	var disk *CloudDataDisk
	err := self.withKept(ctx, resources, func(stack *cloudGcpStack, token []byte) error {
		read, err := self.api.disk(ctx, token, stack)
		if err == nil && read != nil {
			disk = read.facts(stack)
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return disk, nil
}

// Deletes the stack's data disk under the kept credential, read again first: only the disk of id diskId, attached to
// nothing.
func (self *CloudGcpAdapter) DeleteDataDisk(ctx context.Context, resources *CloudStackResources, diskId string) error {
	return self.withKept(ctx, resources, func(stack *cloudGcpStack, token []byte) error {
		read, err := self.api.disk(ctx, token, stack)
		if err != nil {
			return err
		}
		if read == nil || diskId == "" || read.Id != diskId || len(read.Users) != 0 {
			return cloudRefusal(CloudCodeConflict, "the stack's data disk is another one or in use")
		}
		return self.api.deleteDisk(ctx, token, stack)
	})
}

// Deletes the stack. Under a setup sign-in kept for it, everything: the VM and its disk, then the project's bindings,
// the pool with every device's provider in it, the account, the roles, the subnetwork and the network, and the setup is
// spent. So too under the new stack's setup, which stays, where that is what the stack was being made with and this
// device never came to keep a credential. Each part goes by its name, and only Google's answer that there is none counts
// as gone. Without a setup the kept credential deletes the VM and its disk, which its role allows and which the person pays
// for, and the rest needs the person's Google sign-in: CLOUD_SIGN_IN, so the wizard keeps the stack's record and key,
// and the delete run again after a sign-in for the stack removes what is left. Of a refused enclave the VM, and perhaps
// the disk, went before (CloudNameLeft), and Google refuses the kept credential what is gone: that is no refusal here.
func (self *CloudGcpAdapter) Delete(ctx context.Context, resources *CloudStackResources) error {
	stack, err := cloudGcpStackOf(resources)
	if err != nil {
		return err
	}
	credential, err := self.args.Credentials.Get(stack.StackId)
	if err != nil {
		return err
	}
	if setup, own := self.setupFor(stack.StackId, credential == nil); setup != nil && setup.project == stack.Project {
		token, done, err := self.setupToken(setup)
		if err != nil {
			return err
		}
		defer done()
		if credential == nil {
			// a making cut off before its first act left these off, and Google then refuses the look instead of answering it
			if err := self.api.enableServices(ctx, token, stack.Project); err != nil {
				return self.setupError(setup.token, err)
			}
		}
		if err := self.api.deleteCompute(ctx, token, stack); err != nil {
			return self.setupError(setup.token, err)
		}
		if err := self.api.deleteSetup(ctx, token, stack); err != nil {
			return self.setupError(setup.token, err)
		}
		if own {
			self.endSetup(stack.StackId, setup)
		}
		self.forgetKept(stack.StackId, nil)
		return nil
	}
	left := resources.Names[CloudNameLeft]
	err = self.withKeptStack(ctx, stack, func(token []byte) error {
		if left != "" {
			if instance, err := self.api.instance(ctx, token, stack); err == nil && instance == nil {
				return self.api.deleteDisk(ctx, token, stack)
			}
		}
		return self.api.deleteCompute(ctx, token, stack)
	})
	if err != nil && !(left == CloudLeftNothing && CloudErrorCode(err) == CloudCodeAccessRemoved) {
		return err
	}
	return cloudRefusal(CloudCodeSignIn, "the VM and its disk are deleted; sign in to Google Cloud on this device to remove the stack's network, service account, roles and pool")
}

// Begins a setup sign-in: Google's authorization url, and on a desktop the loopback, listening until the sign-in
// completes or its request lapses, when it is closed.
func (self *CloudGcpAdapter) BeginSignIn(ctx context.Context, args *CloudSignInBeginArgs) (*CloudSignInStart, error) {
	if args == nil || args.Cloud != CloudGcp {
		return nil, cloudRefusal(CloudCodeInvalid, "not a Google sign-in")
	}
	signIn, err := newCloudGcpSignIn(self.api, self.args.Oauth, self.args.RedirectUri, self.args.Browser)
	if err != nil {
		return nil, cloudGcpEngineError(err)
	}
	key := NewId()
	open := &cloudGcpOpenSignIn{signIn: signIn}
	now := self.api.clock.Now()
	lapsed := func() []Id {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		lapsed := []Id{}
		for id, other := range self.openSignIns {
			if !now.Before(other.signIn.request.ExpiresAt()) {
				lapsed = append(lapsed, id)
			}
		}
		self.openSignIns[key] = open
		return lapsed
	}()
	// a sign-in whose lapse no timer reached is ended here
	for _, id := range lapsed {
		self.endOpenSignIn(id, nil)
	}
	stop := self.api.clock.AfterFunc(signIn.request.ExpiresAt().Sub(now), func() {
		self.endOpenSignIn(key, nil)
	})
	open.exchangeLock.Lock()
	open.stop = stop
	open.exchangeLock.Unlock()
	start := &CloudSignInStart{Url: signIn.AuthorizationUrl()}
	start.SetAdapterState(cloudGcpSignInKey(key))
	return start, nil
}

// The open sign-in start names, refused where the adapter holds none: another cloud's, ended or lapsed.
func (self *CloudGcpAdapter) openSignInOf(start *CloudSignInStart) (*cloudGcpOpenSignIn, Id, error) {
	if start == nil {
		return nil, Id{}, cloudRefusal(CloudCodeInvalid, "not a Google sign-in")
	}
	key, ok := start.AdapterState().(cloudGcpSignInKey)
	if !ok {
		return nil, Id{}, cloudRefusal(CloudCodeInvalid, "not a Google sign-in")
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	open := self.openSignIns[Id(key)]
	if open == nil {
		return nil, Id{}, cloudRefusal(CloudCodeSignIn, "no such Google sign-in is open")
	}
	return open, Id(key), nil
}

// See CloudGcpSettings.missingToMake.
func (self *CloudGcpAdapter) MissingToMake(kind string) string {
	return self.settings.missingToMake(kind, self.args.Browser)
}

// The build's sign-in client, a browser's its own, and the kind's image.
func (self *CloudGcpSettings) missingToMake(kind string, browser bool) string {
	if !self.signsIn(browser) {
		return "no Google sign-in client is named"
	}
	if _, err := self.kindImage(kind); err != nil {
		return "no Google Cloud image is named for it"
	}
	return ""
}

// See CloudPersonNamer.
func (self *CloudGcpAdapter) SignedInAs(ctx context.Context, stackId Id) (string, error) {
	setup, _ := self.setupFor(stackId, true)
	if setup == nil || setup.person == "" {
		return "", cloudRefusal(CloudCodeSignIn, "sign in to Google Cloud on this device and pick the project first")
	}
	return setup.person, nil
}

// See CloudSignInNamed.
func (self *CloudGcpAdapter) SignsIn() bool {
	return self.settings.signsIn(self.args.Browser)
}

// Whether this build names the client that a sign-in needs, a page's or an app's.
func (self *CloudGcpSettings) signsIn(browser bool) bool {
	return self.oauthClientId(browser) != ""
}

// The client of a page's sign-in or an app's, "" where the release names none.
func (self *CloudGcpSettings) oauthClientId(browser bool) string {
	if browser {
		return self.OauthBrowserClientId
	}
	return self.OauthClientId
}

// See CloudSignInLeaver.
func (self *CloudGcpAdapter) LeaveSignIn(start *CloudSignInStart) {
	if start == nil {
		return
	}
	if key, ok := start.AdapterState().(cloudGcpSignInKey); ok {
		self.endOpenSignIn(Id(key), nil)
	}
}

// Forgets what the adapter holds in memory, every sign-in's token erased: its Sidecar is gone.
func (self *CloudGcpAdapter) forget() {
	signIns, setups, kept := func() ([]Id, map[Id]*cloudGcpSetup, map[Id]*cloudGcpKept) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		signIns, setups, kept := slices.Collect(maps.Keys(self.openSignIns)), self.setups, self.kept
		self.setups, self.kept = map[Id]*cloudGcpSetup{}, map[Id]*cloudGcpKept{}
		return signIns, setups, kept
	}()
	for _, setup := range setups {
		self.endToken(setup.token)
	}
	for _, held := range kept {
		held.credential.drop()
	}
	for _, key := range signIns {
		self.endOpenSignIn(key, nil)
	}
}

// Takes the open sign-in of key away and closes it, erasing its setup token unless it is kept, the token a setup holds
// from here.
func (self *CloudGcpAdapter) endOpenSignIn(key Id, kept *cloudGcpSetupToken) {
	open := func() *cloudGcpOpenSignIn {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		open := self.openSignIns[key]
		delete(self.openSignIns, key)
		return open
	}()
	if open == nil {
		return
	}
	// after any exchange in flight, which holds the lock across its call to Google and reads the verifier close clears
	open.exchangeLock.Lock()
	defer open.exchangeLock.Unlock()
	open.signIn.close()
	if open.stop != nil {
		open.stop()
	}
	if open.token != nil && open.token != kept {
		self.endToken(open.token)
	} else {
		self.revokeEnded()
	}
}

// The open sign-in's setup token, its code exchanged once: from redirectUrl, or, where it is "", from the redirect the
// device's loopback takes, waited for until lapse or ctx's end. The sign-in is spent and its loopback closed by the
// exchange, whatever it answers.
func (self *cloudGcpOpenSignIn) setupToken(ctx context.Context, adapter *CloudGcpAdapter, redirectUrl string, lapse time.Time) (*cloudGcpSetupToken, error) {
	clock := adapter.api.clock
	self.exchangeLock.Lock()
	defer self.exchangeLock.Unlock()
	if !clock.Now().Before(lapse) {
		return nil, fmt.Errorf("%w: the sign-in lapsed", errCloudGcpSignIn)
	}
	if self.token != nil {
		return self.token, nil
	}
	if redirectUrl == "" {
		taken := self.signIn.Taken()
		if taken == nil {
			return nil, fmt.Errorf("%w: no redirect came back", errCloudGcpSignIn)
		}
		redirect, err := func() (*url.URL, error) {
			waitCtx, waited := cloudSignInWait(ctx)
			defer waited()
			select {
			case redirect := <-taken:
				if redirect == nil {
					return nil, fmt.Errorf("%w: no redirect came back", errCloudGcpSignIn)
				}
				return redirect, nil
			case <-clock.After(lapse.Sub(clock.Now())):
				return nil, fmt.Errorf("%w: the sign-in lapsed", errCloudGcpSignIn)
			case <-waitCtx.Done():
				return nil, waitCtx.Err()
			}
		}()
		if err != nil {
			// nobody waits for the redirect any more: its port closes now
			self.signIn.close()
			return nil, err
		}
		redirectUrl = redirect.String()
	}
	token, err := self.signIn.complete(ctx, redirectUrl)
	self.signIn.close()
	// Listing projects spends the code. The picker still owns this sign-in until EndSignIn or its timer.
	if err != nil {
		return nil, err
	}
	if !clock.Now().Before(lapse) {
		adapter.endToken(token)
		return nil, fmt.Errorf("%w: the sign-in lapsed", errCloudGcpSignIn)
	}
	self.token = token
	return token, nil
}

// The projects the sign-in's token reaches, for the person to pick one (DESIGN-UI CL2; QD-1857), each with whether
// billing is on there for the first ProjectBillingReadMaxCount, past which it is left unknown, as it is for a project
// whose billing the person may not read. The sign-in stays open for EndSignIn.
func (self *CloudGcpAdapter) SignInProjects(ctx context.Context, start *CloudSignInStart, redirectUrl string) ([]*CloudProject, error) {
	open, _, err := self.openSignInOf(start)
	if err != nil {
		return nil, err
	}
	setupToken, err := open.setupToken(ctx, self, redirectUrl, time.UnixMilli(start.ExpiresMs))
	if err != nil {
		return nil, cloudGcpEngineError(err)
	}
	token, done, err := self.useToken(setupToken)
	if err != nil {
		return nil, cloudGcpEngineError(err)
	}
	defer done()
	projects, err := self.api.projects(ctx, token)
	if err != nil {
		return nil, self.setupError(setupToken, err)
	}
	answer := []*CloudProject{}
	for index, project := range projects {
		row := &CloudProject{Id: project.ProjectId, Name: project.DisplayName}
		if index < self.settings.ProjectBillingReadMaxCount {
			enabled, err := self.api.billingEnabled(ctx, token, project.ProjectId)
			switch {
			case err == nil:
				row.BillingEnabled = &enabled
			case cloudGcpSignInEnded(err) || !errors.Is(err, errCloudGcpDenied) && !errors.Is(err, errCloudGcpNotFound):
				return nil, self.setupError(setupToken, err)
			}
		}
		answer = append(answer, row)
	}
	return answer, nil
}

// Ends a setup sign-in with its answer, {"redirect_url", "project"} (QD-1857): the code exchanged, unless
// cloud.projects did, and the project's number read with the token. A new stack's setup is kept until CreateStack
// spends it, and the credential answered names the project alone, which the wizard does not keep. An existing stack's
// setup is kept for the stack, and its credential is joinStack's.
func (self *CloudGcpAdapter) EndSignIn(ctx context.Context, start *CloudSignInStart, answer string) (*CloudCredential, error) {
	open, key, err := self.openSignInOf(start)
	if err != nil {
		return nil, err
	}
	// the wizard ends its sign-in here whatever the answer, and so does the adapter, erasing a token no setup keeps
	var kept *cloudGcpSetupToken
	defer func() {
		self.endOpenSignIn(key, kept)
	}()
	read := &cloudGcpSignInAnswer{}
	decoder := json.NewDecoder(strings.NewReader(answer))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(read); err != nil || decoder.Decode(new(any)) != io.EOF {
		return nil, cloudRefusal(CloudCodeInvalid, `a Google sign-in's answer is {"redirect_url", "project"}`)
	}
	// Only an existing resource can supply the project when the host hands back just the redirect (QD-2045).
	existingResource := read.Project == ""
	if scope := start.scope; scope != nil && scope.account != "" {
		if read.Project != "" && read.Project != scope.account {
			return nil, cloudOtherAccount()
		}
		read.Project = scope.account
	}
	claimed := start.scope != nil && start.scope.claimed
	planned := start.scope != nil && start.scope.planned
	if claimed && read.Project == "" {
		read.Project = start.scope.claimedAccount
	}
	if !cloudGcpIsProjectId(read.Project) {
		return nil, cloudRefusal(CloudCodeInvalid, "no Google Cloud project was picked")
	}
	setupToken, err := open.setupToken(ctx, self, read.RedirectUrl, time.UnixMilli(start.ExpiresMs))
	if err != nil {
		return nil, cloudGcpEngineError(err)
	}
	token, done, err := self.useToken(setupToken)
	if err != nil {
		return nil, cloudGcpEngineError(err)
	}
	defer done()
	number, err := self.api.projectNumber(ctx, token, read.Project)
	if err != nil {
		if scope := start.scope; scope != nil && scope.account != "" && !cloudGcpSignInEnded(err) && (errors.Is(err, errCloudGcpNotFound) || errors.Is(err, errCloudGcpDenied)) {
			return nil, cloudOtherAccount()
		}
		if errors.Is(err, errCloudGcpNotFound) {
			return nil, cloudRefusal(CloudCodeInvalid, "the Google account reaches no such project")
		}
		return nil, cloudGcpEngineError(err)
	}
	setup := &cloudGcpSetup{token: setupToken, project: read.Project, projectNumber: number}
	if self.args.Browser {
		if setup.person, err = self.api.person(ctx, token); err != nil {
			return nil, err
		}
	}
	stackId := start.StackId()
	credential := &CloudCredential{Cloud: CloudGcp, Account: read.Project}
	if claimed || planned {
		// the sign-in alone tells, deletes, and finishes what this device began: no identity of this device goes into a stack
		// nobody has checked
		credential.StackId = stackId
	} else if stackId != (Id{}) {
		if credential, err = self.joinStack(ctx, stackId, setup, token, start, existingResource); err != nil {
			return nil, err
		}
	}
	if err := start.checkScope(ctx); err != nil {
		return nil, err
	}
	kept = setupToken
	self.keepSetup(stackId, setup)
	return credential, nil
}

// An existing stack's sign-in on this device (QD-1670: each device that manages a stack signs in itself). Where the
// project holds the stack's VM, this device's provider is added to the stack's pool under the setup token, its key and
// CA made where it has none, and the credential names the stack. Where it holds none (a create that stopped before its
// VM, or a delete that removed it), the credential this device keeps for the stack in that project stands, else one
// naming the project alone, which CreateStack or Delete completes under the setup. existingResource is an answer that
// picked no project (QD-2045): a device that keeps no credential is then refused, as nothing is there to sign in to.
func (self *CloudGcpAdapter) joinStack(ctx context.Context, stackId Id, setup *cloudGcpSetup, token []byte, start *CloudSignInStart, existingResource bool) (*CloudCredential, error) {
	instance, err := self.api.findInstance(ctx, token, setup.project, stackId)
	if err != nil {
		return nil, cloudGcpEngineError(err)
	}
	if instance == nil {
		kept, err := self.args.Credentials.Get(stackId)
		if err != nil {
			return nil, err
		}
		if kept != nil && kept.Cloud == CloudGcp && kept.Account == setup.project {
			return kept, nil
		}
		if existingResource {
			return nil, cloudRefusal(CloudCodeSignIn, "the recorded VM no longer exists")
		}
		return &CloudCredential{Cloud: CloudGcp, StackId: stackId, Account: setup.project}, nil
	}
	stack, err := self.stackOfInstance(stackId, setup, instance)
	if err != nil {
		return nil, err
	}
	if scope := start.scope; scope != nil && stack.Region != scope.region {
		return nil, cloudRefusal(CloudCodeSignIn, "the VM is in another region")
	}
	sidecarId, err := self.args.SidecarId()
	if err != nil {
		return nil, err
	}
	if start.scope != nil && start.scope.sidecarId != sidecarId {
		return nil, cloudRefusal(CloudCodeSignIn, "the device changed during sign-in")
	}
	if err := start.checkScope(ctx); err != nil {
		return nil, err
	}
	identity, err := self.args.Keyring.Identity(stackId, sidecarId, true)
	if err != nil {
		return nil, err
	}
	if err := start.checkScope(ctx); err != nil {
		return nil, err
	}
	if start.recordDevice != nil {
		if err := start.recordDevice(ctx, self.credentialOf(stack)); err != nil {
			return nil, err
		}
	}
	if err := start.checkScope(ctx); err != nil {
		return nil, err
	}
	if err := self.api.addProvider(ctx, token, stack, identity.CaCertificateDer, identity.CertificateSha256); err != nil {
		return nil, cloudGcpEngineError(err)
	}
	self.forgetKept(stackId, nil)
	return self.credentialOf(stack), nil
}
