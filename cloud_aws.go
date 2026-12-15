//go:build !ios_extension && !sidecar_http && !sidecar_page

// The AWS adapter of the cloud setup wizard (owner decision 817; T67; DESIGN-COMPUTE.md §11.3, §11.7, D-ENC-20 to
// D-ENC-22). It reaches AWS through its documented HTTPS APIs alone, signing each call itself
// (cloud_aws_sigv4.go), and links no AWS SDK (§4.7). The person creates the stack in their own AWS console from a
// quick-create link (cloud_aws_link.go) over the template the release publishes (cloud_aws_stack.json,
// cloud_aws_template.go), and the stack's Return to the app output brings its account, region and identities back
// to this device alone. What the device keeps afterwards is one credential per device: IAM Roles Anywhere sessions
// signed with the device's own key (cloud_aws_credential.go), which the template's role scopes to the stack's tagged
// instances, volumes and trust anchors, and which call EC2's and CloudFormation's Query APIs (cloud_aws_query.go).
// No credential, token or key of the person's cloud reaches a URnetwork-run component or the VM's user data (FI-35),
// and every act is the person's, confirmed, never an MCP tool's (D-MCP-39), which the engine's methods enforce.
//
// The engine (cloud-engine, T65) owns CloudAdapter, the wizard and CloudSettings, which carries these settings;
// until it lands nothing here is reachable from a daemon method.

package sidecar

import (
	"errors"
	"time"
)

// The wizard's three kinds (§18.5's SidecarCloudSpec.Kind), as the template's Kind parameter names them.
const (
	// A plain VM with a persistent disk running ur daemon, no enclave (DESIGN §3.6).
	cloudAwsKindIndexer = "indexer"
	// The network's indexer enclave (DESIGN-COMPUTE §11.10).
	cloudAwsKindIndexerEnclave = "indexer_enclave"
	// A member's agents' enclave (DESIGN-COMPUTE §11.4).
	cloudAwsKindAgentsEnclave = "agents_enclave"
)

// The tag every resource of a stack carries, its value the stack id in Id's 8-4-4-4-12 form, the OU of the device
// CA cloud_ca.go issues for the stack; the role's scope rests on it (§11.3's "instances tagged ur:stack=<stack id>").
const cloudAwsStackTag = "ur:stack"

// The prefix of a stack's name, followed by its id in Id's 8-4-4-4-12 form, so a rerun finds the stack by name; the
// template takes the id back as what follows the prefix, which no id's hex holds.
const cloudAwsStackNamePrefix = "ur-"

// The service names a signature's scope and the endpoints carry.
const (
	cloudAwsServiceEc2            = "ec2"
	cloudAwsServiceCloudFormation = "cloudformation"
	cloudAwsServiceRolesAnywhere  = "rolesanywhere"
)

var (
	// errCloudAwsSettings means a setting the call needs is missing or malformed, a release's template url among
	// them, so nothing is sent.
	errCloudAwsSettings = errors.New("the aws cloud settings are incomplete")
	// errCloudAwsNotOffered means the kind, shape or region is not one AWS offers for it: AWS's SEV-SNP enclaves run in
	// US East (Ohio) and Europe (Ireland) alone (§11.3). The engine answers CLOUD_NOT_OFFERED.
	errCloudAwsNotOffered = errors.New("aws does not offer this kind, shape or region")
	// errCloudAwsReturnLink means a Return to the app link was refused whole.
	errCloudAwsReturnLink = errors.New("the aws return link is not the stack's")
	// errCloudAwsSign means a request could not be signed as given.
	errCloudAwsSign = errors.New("the aws request cannot be signed")
	// errCloudAwsAccessRemoved means AWS refused the device's identity or its session: its trust anchor or profile
	// was deleted or disabled, or the role removed, in the AWS console. The app says that its access was removed
	// there and offers the sign-in again (§11.3's kept credential).
	errCloudAwsAccessRemoved = errors.New("aws refused this device's access to the stack")
	// errCloudAwsResponse means an AWS answer was refused whole: too long, malformed, or not what the call asked.
	errCloudAwsResponse = errors.New("aws answered with a response that was refused")
)

// The AWS adapter's settings. DefaultCloudAwsSettings is the only source of a default (QD-702); the engine's
// CloudSettings carries one, and tests point EndpointUrls at a fake.
type CloudAwsSettings struct {
	// The CloudFormation console page a quick-create link opens, https, with no query or fragment; the link adds
	// ?region= and its fragment route.
	ConsoleUrl string
	// The console's quick-create route, the fragment's path before its query
	// (https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/cfn-console-create-stacks-quick-create-links.html).
	QuickCreateRoute string
	// The url of the release's template in its S3 bucket, https: the exact cloud_aws_stack.json the release pipeline
	// publishes with its images filled in (cloud-images, T72). No default, so a link is refused until a release sets
	// it, and no link names a template the release did not publish.
	TemplateUrl string
	// The app link the template's ReturnToApp output starts with, its outputs in the fragment alone; it must equal
	// the template's (TestCloudAwsReturnUrlMatchesTemplate).
	ReturnUrl string
	// Each service's endpoint, https://<host> with no path, {region} standing for the region: ec2, cloudformation and
	// rolesanywhere.
	EndpointUrls map[string]string
	// The regions whose shared tenancy offers AWS's SEV-SNP enclaves: US East (Ohio) and Europe (Ireland) alone
	// (§11.3); a Dedicated Host, which would allow any region, is not offered. The template's Enclaves rule says the
	// same (TestCloudAwsEnclaveRegions).
	EnclaveRegions []string
	// The machine type of each shape (§11.3's table); the template's InstanceType allows exactly these.
	ShapeInstanceTypes map[string]string
	// The largest data disk a link may ask, in GiB: an EBS gp3 volume's largest, which the template's DataDiskGiB
	// allows.
	DataDiskMaxGiB int64
	// The lifetime a Roles Anywhere session asks and the template's profile allows, 900 s, its least (§11.3).
	SessionDuration time.Duration
	// Whether the stack's role conditions ec2:ModifyInstanceAttribute on ec2:Attribute/InstanceType for a resize and
	// on ec2:Attribute/UserData for a restart's fresh invite (vendor detail 2; QD-1542). Off, the role omits the
	// action, and a resize or a replaced invite is a stack update in the console, which the wizard says.
	AttributeConditioned bool
	// Whether the stack's role conditions its trust anchor actions on the anchor's ur:stack tag (vendor detail 3). Off,
	// they reach every trust anchor in the account's region, which the wizard says.
	AnchorTagConditioned bool
	// The most bytes one AWS response may carry; a longer one is refused whole, unread past this.
	ResponseByteCount int64
	// The most console output bytes one read keeps, decoded: EC2 returns the latest 64 KiB, which holds the boot line
	// and the evidence lines (question storage-plan-cloud-evidence-channel).
	ConsoleOutputByteCount int64
}

// A new instance on every call, so no caller shares another's maps or lists.
func DefaultCloudAwsSettings() *CloudAwsSettings {
	return &CloudAwsSettings{
		ConsoleUrl:       "https://console.aws.amazon.com/cloudformation/home",
		QuickCreateRoute: "/stacks/create/review",
		ReturnUrl:        "ur://cloud/aws",
		EndpointUrls: map[string]string{
			cloudAwsServiceEc2:            "https://ec2.{region}.amazonaws.com",
			cloudAwsServiceCloudFormation: "https://cloudformation.{region}.amazonaws.com",
			cloudAwsServiceRolesAnywhere:  "https://rolesanywhere.{region}.amazonaws.com",
		},
		EnclaveRegions: []string{"us-east-2", "eu-west-1"},
		ShapeInstanceTypes: map[string]string{
			"cpu-2": "m6a.large",
			"cpu-4": "m6a.xlarge",
			"cpu-8": "m6a.2xlarge",
		},
		DataDiskMaxGiB:         16 * 1024,
		SessionDuration:        900 * time.Second,
		AttributeConditioned:   true,
		AnchorTagConditioned:   true,
		ResponseByteCount:      1024 * 1024,
		ConsoleOutputByteCount: 64 * 1024,
	}
}

// Whether kind runs in an enclave, AWS's SEV-SNP.
func cloudAwsKindIsEnclave(kind string) bool {
	return kind == cloudAwsKindIndexerEnclave || kind == cloudAwsKindAgentsEnclave
}

// Whether kind is one of the three.
func cloudAwsKindIsKnown(kind string) bool {
	return kind == cloudAwsKindIndexer || cloudAwsKindIsEnclave(kind)
}
