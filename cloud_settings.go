//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The cloud wizard's settings (owner decision 817; D-REPO-11's cloud_ family; DESIGN-COMPUTE §11.3, §11.7). Every limit
// the engine and its adapters read is a field here, its default set only in DefaultCloudSettings (QD-702): the
// invite's lifetime, each step's timeout and retries, the console's poll interval and byte caps, the certificate's and
// token's lifetimes, and per cloud the kinds, regions, shapes and endpoints the wizard offers. Only identifiers stay
// constants (cloud_codes.go). sidecar_cloud_leg.go declares the type empty on the legs that run no cloud wizard.

package sidecar

import (
	"context"
	"crypto/tls"
	"net/http"
	"time"

	"github.com/urnetwork/connect/releasesig"
)

// The wizard's three kinds (§18.5's SidecarCloudSpec.Kind; DESIGN-COMPUTE §11.3).
const (
	// A plain VM with a persistent disk running ur daemon, no enclave (DESIGN §3.6's VPS the person runs).
	CloudKindIndexer = "indexer"
	// The network's indexer enclave (DESIGN-COMPUTE §11.10).
	CloudKindIndexerEnclave = "indexer_enclave"
	// A member's agents' enclave (DESIGN-COMPUTE §11.4).
	CloudKindAgentsEnclave = "agents_enclave"
)

// The two clouds the wizard knows (owner decision 817).
const (
	CloudGcp = "gcp"
	CloudAws = "aws"
)

// What the wizard offers on one cloud: its kinds, the regions each kind runs in, the machine type of each shape and the
// endpoints its adapter calls. An adapter reads its own cloud's row; nothing else names a cloud (cloud_adapter.go).
type CloudOfferSettings struct {
	// The kinds offered there, a subset of the three.
	Kinds []string
	// The regions each kind runs in: AWS's enclaves in US East (Ohio) and Europe (Ireland) alone (§11.3). A kind with no
	// row runs nowhere.
	KindRegions map[string][]string
	// The machine type of each shape (§11.3's table), on the family the plain indexer and SEV-SNP share; a cloud's
	// adapter maps a TDX shape itself.
	ShapeMachineTypes map[string]string
	// The largest data disk a plan may ask, in GiB.
	DataDiskMaxGiB int64
	// The smallest data disk a plan may ask, in GiB.
	DataDiskMinGiB int64
	// The endpoints the cloud's adapter calls by service name, https://<host> with no path.
	EndpointUrls map[string]string
}

// The wizard's settings. DefaultCloudSettings is their only source of a default.
type CloudSettings struct {
	// Bound a single local connection and its certificate check. No
	// measurement is retained between visits.
	RegionReadTimeout time.Duration
	// Only suggest a region after the person chose this cloud, and only
	// within 50 ms of this device (§6.6.1, D-TEE-11).
	PreferredRegionRoundTrip time.Duration
	// What the wizard runs on where this program has no connections of its own to a cloud: ur.io's page, whose adapters are
	// another program's (CloudProgramPage.Host). Nil is the Sidecar's own adapters (CloudHost).
	Host func(sidecar *Sidecar) (*CloudWizardHostArgs, error) `json:"-"`
	// Each cloud the wizard offers, by its name (CloudGcp, CloudAws).
	Clouds map[string]*CloudOfferSettings
	// How long a minted invite lives: 15 minutes, at most, never pre-approved (question storage-plan-cloud-invite-mint).
	InviteLifetime time.Duration
	// The shortest invite the network's key service accepts, five minutes (QD-2030).
	InviteMinLifetime time.Duration
	// How many invites past the first one create may mint for a stack: one replacement, else CLOUD_ENROLL.
	InviteReplacementCount int
	// The longest one of create's steps may run before it fails and the stack record keeps the step before it, beside
	// what the boot and evidence steps themselves wait for (stepTimeout).
	StepTimeout time.Duration
	// How long a delete waits for this device to read that the enclave's device is out. A log on the enclave's own disk
	// closes with that device, so the word of it may never come. Under the daemon's own limit for a call (30 seconds), so
	// that one press goes through.
	EndReadTimeout time.Duration
	// How many times one step's call to the cloud is tried before the step fails.
	StepTryCount int
	// How long create waits for the VM's boot line on its serial console before the invite is replaced or CLOUD_ENROLL
	// answered.
	ConsoleWaitTimeout time.Duration
	// The pause between two reads of the serial console while create waits for the boot line.
	ConsolePollInterval time.Duration
	// The most console bytes one read keeps: GCP keeps about 1 MB, AWS the latest 64 KiB (question
	// storage-plan-cloud-evidence-channel); a longer answer is refused whole.
	ConsoleReadMaxByteCount int64
	// The most bytes a stack record (cloud/<stack id>.json) may hold; a longer one does not read.
	StackRecordMaxByteCount int
	// The most versions of a stack record that count no longer a read walks past before it answers that it isn't at the
	// end; the next read goes on from there.
	StackReadVersionMaxCount int
	// The most stacks of the member's vault that this device keeps no credential for a listing looks at.
	StackListMaxCount int
	// How many times a stack record is read where the vault's other writers overtook the read, which refused nothing: 4,
	// past evs's own reads again (EvsSettings.ReadStaleRetryCount). Positive.
	StackReadAttemptCount int
	// The most devices one stack record lists.
	StackDeviceMaxCount int
	// How long a device's stack CA is valid; the leaves it issues stay inside it.
	CaLifetime time.Duration
	// How long before a leaf's end it is reissued.
	LeafRenewBefore time.Duration
	// The lifetime the cloud's short-lived token asks: 900 s, AWS's least and GCP's impersonation's 15 minutes (§11.3).
	TokenLifetime time.Duration
	// How long a setup sign-in (cloud.sign_in_begin) may stay open before cloud.sign_in_end is refused.
	SignInLifetime time.Duration
	// The most setup sign-ins open at once on this device.
	SignInMaxCount int
	// The page that a cloud brings the person back to, for ur.io's setup: Google's sign-in and the AWS template's second
	// way back. It is the key origin's own (§18.8), so what it brings, in the fragment alone, reaches no server and none
	// of ur.io's own pages.
	BrowserReturnUrl string
	// The GCP adapter's own settings (cloud_gcp.go): its OAuth client, the release's images, the zones of each region,
	// the confidential type and disk types per family, the kept token's and leaf's lifetimes and its call bounds; it
	// reads GCP's kinds, regions, shapes, disk bounds and endpoints from Clouds[CloudGcp].
	Gcp *CloudGcpSettings
	// The certificate bounds of the stack CA (cloud_ca.go): a leaf of at most 390 days.
	Ca *CloudCaSettings
	// The enclave kinds' evidence on the console and its wait (cloud_enclave.go), which the wizard's provider reads.
	Enclave *CloudEnclaveSettings
	// The AWS adapter's own settings (cloud_aws.go): its console's quick-create page, the release's template url and
	// price table, the Return to the app link and the role's conditions; it reads AWS's regions, shapes, disk bounds
	// and endpoints from Clouds[CloudAws] and its session's lifetime from TokenLifetime.
	Aws *CloudAwsSettings
	// A test's stand-in for the connection a region read times to a cloud's own endpoint (SetRegionConnectForTest); nil
	// for the wizard's own.
	regionConnect func(ctx context.Context, host string) time.Duration
	// A test's stand-ins for the networks the adapters reach their clouds on (SetTransportsForTest): Google Cloud's
	// REST calls, its token exchange's under a device's leaf, and AWS's. Nil, as in every build but a test's, for the
	// adapters' own.
	gcpTransport     http.RoundTripper
	gcpMtlsTransport func(certificate *tls.Certificate) http.RoundTripper
	awsTransport     http.RoundTripper
	// A test's clock for the wizard's own waits and lapses (SetWizardClockForTest); nil for the Sidecar's.
	wizardClock Clock
	// Where a test's release of the enclaves' images is read, and the keys that sign it (SetEnclaveReleaseForTest). Nil, as
	// in every build but a test's, for the release's own page and the release keys built in.
	enclaveRelease     CloudEnclaveReleaseSource
	enclaveReleaseKeys *releasesig.Keys `settings:"zero"`
	// A test's client of the chip makers' and Google's certificates for the evidence of the person's own cloud
	// (SetEnclaveCollateralForTest); nil for the one over the Sidecar's own egress. A function, as gcpMtlsTransport is: the
	// client is no settings struct, and NewSidecar's check of the settings doesn't walk into it. It answers an
	// *AttestCollateralClient, which the field doesn't say: ur.io's clouds' program decodes these settings, so the linker
	// keeps the methods of each type that a field names, and the client's brought the harness and the core with it.
	enclaveCollateral func() any
}

// The client that reaches a cloud on transport, nil for a nil transport, which leaves the adapter its own.
func cloudTestClient(transport http.RoundTripper) *http.Client {
	if transport == nil {
		return nil
	}
	return &http.Client{Transport: transport}
}

// The defaults: §11.3's offers on both clouds, AWS's enclaves in its two regions alone.
func DefaultCloudSettings() *CloudSettings {
	allKinds := []string{CloudKindIndexer, CloudKindIndexerEnclave, CloudKindAgentsEnclave}
	// the four regions where both of GCP's confidential families run (§11.3); cloud-gcp's adapter may offer TDX's others
	gcpRegions := []string{"us-central1", "europe-west3", "europe-west4", "asia-southeast1"}
	awsEnclaveRegions := []string{"us-east-2", "eu-west-1"}
	settings := &CloudSettings{
		RegionReadTimeout:        5 * time.Second,
		PreferredRegionRoundTrip: 50 * time.Millisecond,
		Clouds: map[string]*CloudOfferSettings{
			CloudGcp: {
				Kinds: allKinds,
				KindRegions: map[string][]string{
					CloudKindIndexer:        gcpRegions,
					CloudKindIndexerEnclave: gcpRegions,
					CloudKindAgentsEnclave:  gcpRegions,
				},
				ShapeMachineTypes: map[string]string{
					"cpu-2": "n2d-standard-2",
					"cpu-4": "n2d-standard-4",
					"cpu-8": "n2d-standard-8",
				},
				DataDiskMaxGiB: 64 * 1024,
				DataDiskMinGiB: 10,
				// the REST APIs, the STS's mTLS endpoint, and Google's OAuth authorize, token and userinfo endpoints (cloud_gcp.go)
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
					CloudGcpServiceOpenidConnect:   "https://openidconnect.googleapis.com",
				},
			},
			CloudAws: {
				Kinds: allKinds,
				KindRegions: map[string][]string{
					CloudKindIndexer:        awsEnclaveRegions,
					CloudKindIndexerEnclave: awsEnclaveRegions,
					CloudKindAgentsEnclave:  awsEnclaveRegions,
				},
				ShapeMachineTypes: map[string]string{
					"cpu-2": "m6a.large",
					"cpu-4": "m6a.xlarge",
					"cpu-8": "m6a.2xlarge",
				},
				DataDiskMaxGiB: 16 * 1024,
				DataDiskMinGiB: 10,
				EndpointUrls: map[string]string{
					"ec2":            "https://ec2.{region}.amazonaws.com",
					"cloudformation": "https://cloudformation.{region}.amazonaws.com",
					"rolesanywhere":  "https://rolesanywhere.{region}.amazonaws.com",
					"iam":            "https://iam.amazonaws.com",
				},
			},
		},
		InviteLifetime:           15 * time.Minute,
		InviteMinLifetime:        5 * time.Minute,
		InviteReplacementCount:   1,
		StepTimeout:              10 * time.Minute,
		EndReadTimeout:           20 * time.Second,
		StepTryCount:             3,
		ConsoleWaitTimeout:       15 * time.Minute,
		ConsolePollInterval:      10 * time.Second,
		ConsoleReadMaxByteCount:  1024 * 1024,
		StackRecordMaxByteCount:  64 * 1024,
		StackReadVersionMaxCount: 256,
		StackListMaxCount:        1024,
		StackReadAttemptCount:    4,
		StackDeviceMaxCount:      16,
		CaLifetime:               10 * 365 * 24 * time.Hour,
		LeafRenewBefore:          30 * 24 * time.Hour,
		TokenLifetime:            900 * time.Second,
		SignInLifetime:           10 * time.Minute,
		SignInMaxCount:           4,
		BrowserReturnUrl:         "https://sidecar.ur.io/v1/cloud-return",
		Gcp:                      DefaultCloudGcpSettings(),
		Ca:                       DefaultCloudCaSettings(),
		Enclave:                  DefaultCloudEnclaveSettings(),
		Aws:                      DefaultCloudAwsSettings(),
	}
	cloudReleaseValues().apply(settings, Version)
	return settings
}
