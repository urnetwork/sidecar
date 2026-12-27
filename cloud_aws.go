//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The AWS adapter of the cloud setup wizard (owner decision 817; T67; DESIGN-COMPUTE.md §11.3, §11.7, D-ENC-20 to
// D-ENC-22). It reaches AWS through its documented HTTPS APIs alone, signing each call itself
// (cloud_aws_sigv4.go), and links no AWS SDK (§4.7). The person creates the stack in their own AWS console from a
// quick-create link (cloud_aws_link.go) over the template the release publishes (cloud_aws_stack.json,
// cloud_aws_template.go), and the stack's Return to the app output brings its account, region and identities back
// to this device alone. What the device keeps afterwards is one credential per device: IAM Roles Anywhere sessions
// signed with the device's own key (cloud_aws_credential.go), which the template's role scopes to the stack's tagged
// instances, volumes and trust anchors, and which call EC2's and CloudFormation's Query APIs (cloud_aws_query.go) and
// Roles Anywhere's trust anchor calls (cloud_aws_anchor.go). No credential, token or key of the person's cloud reaches
// a URnetwork-run component or the VM's user data (FI-35), and every act is the person's, confirmed, never an MCP
// tool's (D-MCP-39), which the engine's methods enforce.
//
// Within the engine (cloud_adapter.go) the adapter is a CloudConsoleCreator: create's create step asks it for the
// quick-create link carrying the invite and this device's CA certificate, and opens that link as a setup sign-in;
// cloud.sign_in_end takes the Return to the app link, which EndSignIn checks by the stack's first session and its
// DescribeStacks before the wizard keeps the credential; the next create finds the stack by its name and its tag. A
// sign-in for an existing stack (cloud.sign_in_begin with its id) opens the stack's outputs page in the console, where
// the person takes Return to the app again; on a device the stack does not trust yet it opens the quick-create link of
// that device's own small stack instead (cloud_aws_device.go). The adapter never creates a stack itself: its CreateStack
// refuses.
//
// A VM whose invite lapsed gets a new one in its user data while it is stopped (cloud_aws_restart.go).
//
// An enclave's link carries beside those the bootstrap bundle B and the nonce the device made for it (§11.7's step 2),
// which the wizard has only once it can verify the machine's evidence; without them create refuses CLOUD_EVIDENCE.
//
// What this build does not do yet: the typed 12-digit account number, which waits on M8's check of alias ARNs for Roles
// Anywhere.

package sidecar

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

// The wizard's three kinds (§18.5's SidecarCloudSpec.Kind), as the template's Kind parameter names them.
const (
	// A plain VM with a persistent disk running ur daemon, no enclave (DESIGN §3.6).
	cloudAwsKindIndexer = CloudKindIndexer
	// The network's indexer enclave (DESIGN-COMPUTE §11.10).
	cloudAwsKindIndexerEnclave = CloudKindIndexerEnclave
	// A member's agents' enclave (DESIGN-COMPUTE §11.4).
	cloudAwsKindAgentsEnclave = CloudKindAgentsEnclave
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

// The names a stack's resources keep by role (CloudStackResources.Names): the CloudFormation stack, its VM and data
// volume, the Roles Anywhere trust anchor the template made for the creating device and the profile and role the
// sessions take. A trust anchor added for another device is kept as cloudAwsNameTrustAnchor/<its certificate's
// SHA-256>.
const (
	cloudAwsNameStack       = "stack"
	cloudAwsNameInstance    = "instance"
	cloudAwsNameVolume      = "volume"
	cloudAwsNameTrustAnchor = "trust_anchor"
	cloudAwsNameProfile     = "profile"
	cloudAwsNameRole        = "role"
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
	// errCloudAwsHeld means AWS refused the act for the account's quota, its standing, or the machines the zone has
	// left; the device's access stands. The refusal's code says which (cloudAwsHoldReason).
	errCloudAwsHeld = errors.New("aws holds the account back")
	// errCloudAwsResponse means an AWS answer was refused whole: too long, malformed, or not what the call asked.
	errCloudAwsResponse = errors.New("aws answered with a response that was refused")
)

// The AWS adapter's own settings, which CloudSettings.Aws carries. DefaultCloudAwsSettings is the only source of a
// default (QD-702). AWS's regions, shapes, disk bounds and endpoints are the engine's offer (CloudSettings.Clouds
// [CloudAws]), and a session's lifetime is CloudSettings.TokenLifetime, so no default is kept twice; tests point the
// offer's EndpointUrls at a fake.
type CloudAwsSettings struct {
	// The CloudFormation console page a quick-create link opens, https, with no query or fragment; the link adds
	// ?region= and its fragment route.
	ConsoleUrl string
	// The console's quick-create route, the fragment's path before its query
	// (https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/cfn-console-create-stacks-quick-create-links.html).
	QuickCreateRoute string
	// The console's route to a stack's outputs, the fragment's path before its ?stackId=: where a sign-in for an
	// existing stack sends the person for its Return to the app link.
	OutputsRoute string
	// The url of the release's template in its S3 bucket, https: the exact cloud_aws_stack.json the release pipeline
	// publishes with its images filled in (cloud-images, T72). No default, so a link is refused until a release sets
	// it, and no link names a template the release did not publish.
	TemplateUrl string
	// The url of the release's device template (cloud_aws_device.json) in the same bucket, https, which a further device's
	// sign-in opens. No default either: until a release sets it, a device the stack does not trust is refused.
	DeviceTemplateUrl string
	// The app link the template's ReturnToApp output starts with, its outputs in the fragment alone; it must equal
	// the template's (TestCloudAwsReturnUrlMatchesTemplate). ur.io's page has ReturnToBrowser's instead, which starts with
	// CloudSettings.BrowserReturnUrl.
	ReturnUrl string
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
	// and the evidence lines (question storage-plan-cloud-evidence-channel). The engine's ConsoleReadMaxByteCount
	// bounds it further.
	ConsoleOutputByteCount int64
	// The most bytes of AWS's own words for why a VM stopped that a status carries: 256. Longer words are left out.
	ReasonMaxByteCount int
	// How far a session's client certificate starts before the device's clock, so an AWS clock a little behind it
	// still takes the certificate; never before the stack CA's own start.
	LeafBackdate time.Duration
	// How long before its expiration a held session is replaced by a new one.
	SessionRenewBefore time.Duration
	// The pause between two reads of a VM's state while it stops for new user data.
	StopPollInterval time.Duration
	// The longest a VM may take to stop for new user data before the write is given up.
	StopWaitTimeout time.Duration
	// The release's dated price table (question storage-plan-cloud-prices, QD-1541), which each promoted release
	// publishes and lists in its sums; the zero table, undated and empty, as in every build no release has set one in,
	// shows no price.
	PriceTable CloudPriceTable
	// The fee AWS adds for an enclave on shared tenancy, in percent of the on-demand rate (§11.3: 10%).
	SevSnpFeePercent int64
}

// A new instance on every call, so no caller shares another's maps or lists.
func DefaultCloudAwsSettings() *CloudAwsSettings {
	return &CloudAwsSettings{
		ConsoleUrl:             "https://console.aws.amazon.com/cloudformation/home",
		QuickCreateRoute:       "/stacks/create/review",
		OutputsRoute:           "/stacks/outputs",
		ReturnUrl:              "ur://cloud/aws",
		AttributeConditioned:   true,
		AnchorTagConditioned:   true,
		ResponseByteCount:      1024 * 1024,
		ConsoleOutputByteCount: 64 * 1024,
		ReasonMaxByteCount:     256,
		LeafBackdate:           5 * time.Minute,
		SessionRenewBefore:     time.Minute,
		StopPollInterval:       5 * time.Second,
		StopWaitTimeout:        5 * time.Minute,
		SevSnpFeePercent:       10,
	}
}

// What the adapter's calls read: its own settings, and the engine's AWS offer and token lifetime.
type cloudAwsConfig struct {
	*CloudAwsSettings
	// The engine's offer for AWS: its kinds, regions per kind, shapes, disk bounds and endpoints.
	offer *CloudOfferSettings
	// The lifetime a Roles Anywhere session asks and the template's profile allows, 900 s, its least (§11.3).
	sessionDuration time.Duration
}

// The adapter's view of settings, refused where the AWS row or the adapter's own settings are missing.
func newCloudAwsConfig(settings *CloudSettings) (*cloudAwsConfig, error) {
	if settings == nil || settings.Aws == nil || settings.Clouds[CloudAws] == nil {
		return nil, errCloudAwsSettings
	}
	if err := checkCloudAwsPriceTable(&settings.Aws.PriceTable); err != nil {
		return nil, err
	}
	return &cloudAwsConfig{CloudAwsSettings: settings.Aws, offer: settings.Clouds[CloudAws], sessionDuration: settings.TokenLifetime}, nil
}

// Whether kind runs in an enclave, AWS's SEV-SNP.
func cloudAwsKindIsEnclave(kind string) bool {
	return kind == cloudAwsKindIndexerEnclave || kind == cloudAwsKindAgentsEnclave
}

// Whether kind is one of the three.
func cloudAwsKindIsKnown(kind string) bool {
	return kind == cloudAwsKindIndexer || cloudAwsKindIsEnclave(kind)
}

// What an AWS adapter runs on: the wizard's keyring and credential store, so it signs with the same per-stack key and
// reads the same kept credentials.
type CloudAwsAdapterArgs struct {
	// The device's per-stack keys and CAs.
	Keyring *CloudKeyring
	// The kept credentials.
	Credentials *CloudCredentialStore
	// What reaches AWS; nil is a client of the adapter's own, on a transport that takes no proxy from the environment.
	Client *http.Client
	// The time the signatures and sessions read; nil is the system's.
	Now func() time.Time
	// The stack is made from ur.io's page, so its way back is Settings.BrowserReturnUrl.
	Browser bool
	// The wait between two reads of a stopping VM's state; nil waits real time.
	Wait func(ctx context.Context, delay time.Duration) error
	// Nil is DefaultCloudSettings.
	Settings *CloudSettings
}

// A setup sign-in's state on AWS: the stack it is for, and for a further device's sign-in the profile and role the
// member's record says that stack has, "" where the sign-in opened the stack's own page.
type cloudAwsSignInState struct {
	stackId    Id
	stackName  string
	region     string
	profileArn string
	roleArn    string
}

// The AWS adapter (the file's comment). Safe for concurrent use.
type cloudAwsAdapter struct {
	args   *CloudAwsAdapterArgs
	config *cloudAwsConfig
	client *http.Client
	now    func() time.Time
	wait   func(ctx context.Context, delay time.Duration) error
	// how long a console's create stays pending here: the engine's sign-in lifetime
	signInLifetime time.Duration

	stateLock sync.Mutex
	// each stack's session, held in memory alone until it expires (D-ENC-21)
	sessions map[Id]*cloudAwsCredentials
	// the stacks whose quick-create link is open, by when it lapses
	consoleCreates map[Id]time.Time
}

// An AWS adapter on args, refused without the wizard's keyring and credential store.
func NewCloudAwsAdapter(args *CloudAwsAdapterArgs) (CloudAdapter, error) {
	if args == nil || args.Keyring == nil || args.Credentials == nil {
		return nil, fmt.Errorf("%w: the aws adapter needs the wizard's keyring and credential store", ErrCloud)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultCloudSettings()
	}
	config, err := newCloudAwsConfig(settings)
	if err != nil {
		return nil, err
	}
	if args.Browser {
		own := *config.CloudAwsSettings
		own.ReturnUrl = settings.BrowserReturnUrl
		config.CloudAwsSettings = &own
	}
	client := args.Client
	if client == nil {
		client = &http.Client{Transport: &http.Transport{Proxy: nil, ForceAttemptHTTP2: true}}
	}
	now := args.Now
	if now == nil {
		now = RealClock{}.Now
	}
	wait := args.Wait
	if wait == nil {
		wait = cloudAwsWait
	}
	return &cloudAwsAdapter{
		args: args, config: config, client: HttpClientWithoutRedirects(client), now: now, wait: wait, signInLifetime: settings.SignInLifetime,
		sessions: map[Id]*cloudAwsCredentials{}, consoleCreates: map[Id]time.Time{},
	}, nil
}

// A wizard's refusal for an AWS failure: its access removed, an offer AWS lacks, a Return to the app link refused, or
// a state AWS refused the act in. Any other failure is returned as it is, which the wizard may retry; none carries a
// credential, a token, an invite or a response body.
func cloudAwsRefusal(err error) error {
	statusError := &cloudAwsStatusError{}
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ErrCloud):
		return err
	case errors.Is(err, errCloudAwsHeld) && errors.As(err, &statusError):
		return cloudRefusal(CloudCodeRefused, cloudAwsHoldReason(statusError.code)+" ("+statusError.code+")")
	case errors.Is(err, errCloudAwsAccessRemoved):
		return cloudRefusal(CloudCodeAccessRemoved, "AWS refused this device's access: its trust anchor, profile or role was removed or disabled in the AWS console; sign in again")
	case errors.Is(err, errCloudAwsNotOffered):
		return cloudRefusal(CloudCodeNotOffered, "AWS does not offer this kind, shape or region here")
	case errors.Is(err, errCloudAwsSettings):
		return cloudRefusal(CloudCodeNotOffered, "this build's AWS settings name no release template or endpoint for it")
	case errors.Is(err, errCloudAwsReturnLink):
		return cloudRefusal(CloudCodeSignIn, "the Return to the app link is not this stack's")
	case errors.As(err, &statusError) && slices.Contains([]string{"IncorrectInstanceState", "VolumeInUse", "IncorrectModificationState"}, statusError.code):
		return cloudRefusal(CloudCodeConflict, "AWS refused the act in the VM's or disk's present state: "+statusError.code)
	}
	return err
}

// The cloud's name.
func (self *cloudAwsAdapter) Cloud() string {
	return CloudAws
}

// The plan's instance type from the offer, and its price from the release's table where it lists one.
func (self *cloudAwsAdapter) Plan(ctx context.Context, args *CloudPlanArgs) (*CloudPlan, error) {
	offer := self.config.offer
	if args == nil || args.Cloud != CloudAws || !slices.Contains(offer.Kinds, args.Kind) ||
		!slices.Contains(offer.KindRegions[args.Kind], args.Region) {
		return nil, cloudAwsRefusal(errCloudAwsNotOffered)
	}
	machineType := offer.ShapeMachineTypes[args.Shape]
	disk := args.DataDiskGiB
	if disk == 0 {
		disk = offer.DataDiskMinGiB
	}
	if machineType == "" || disk < offer.DataDiskMinGiB || offer.DataDiskMaxGiB < disk {
		return nil, cloudAwsRefusal(errCloudAwsNotOffered)
	}
	plan := &CloudPlan{
		Cloud: CloudAws, Kind: args.Kind, Shape: args.Shape, Region: args.Region, MachineType: machineType, DataDiskGiB: disk,
	}
	price, err := cloudAwsPlanPrice(self.config, plan)
	if err != nil {
		return nil, err
	}
	plan.Price = price
	return plan, nil
}

// See cloudAwsMissingToMake.
func (self *cloudAwsAdapter) MissingToMake(kind string) string {
	return cloudAwsMissingToMake(self.config)
}

// The release's template, which names its images. What an enclave's evidence still lacks is the provider's to say
// (CloudEnclaveProvider.missingToMake).
func cloudAwsMissingToMake(config *cloudAwsConfig) string {
	if !cloudAwsNamesTemplate(config) {
		return "no AWS template is named"
	}
	return ""
}

// The stack by its name in the region. Its account is the one the person signs in to in the console, which only the
// finished stack tells.
func (self *cloudAwsAdapter) PlanStack(ctx context.Context, args *CloudCreateArgs) (*CloudStackResources, error) {
	return cloudAwsPlanStack(args)
}

// See cloudAwsAdapter.PlanStack.
func cloudAwsPlanStack(args *CloudCreateArgs) (*CloudStackResources, error) {
	if args == nil || args.StackId == (Id{}) || args.Plan == nil || args.Plan.Cloud != CloudAws {
		return nil, cloudRefusal(CloudCodeInvalid, "no AWS stack to plan")
	}
	return &CloudStackResources{StackId: args.StackId, Cloud: CloudAws, Region: args.Plan.Region,
		Names: map[string]string{cloudAwsNameStack: cloudAwsStackName(args.StackId)}}, nil
}

// Refuses: an AWS stack is made by the person in their console (BeginConsoleCreate), never by the device.
func (self *cloudAwsAdapter) CreateStack(ctx context.Context, args *CloudCreateArgs) (*CloudStackResources, error) {
	return nil, cloudRefusal(CloudCodeSignIn, "an AWS stack is made in the person's own console from its quick-create link")
}

// The quick-create link for the stack args name, carrying the invite, this device's CA certificate and an enclave's B
// and nonce (§11.7's step 3 on AWS), as a sign-in whose Return to the app EndSignIn takes.
func (self *cloudAwsAdapter) BeginConsoleCreate(ctx context.Context, args *CloudCreateArgs) (*CloudSignInStart, error) {
	if args == nil || args.Plan == nil || args.Identity == nil || args.StackId == (Id{}) {
		return nil, cloudRefusal(CloudCodeInvalid, "a console create names its stack, plan and identity")
	}
	if cloudAwsKindIsEnclave(args.Plan.Kind) && (len(args.Bootstrap) == 0 || len(args.Nonce) != cloudAwsNonceByteCount) {
		return nil, cloudRefusal(CloudCodeEvidence, "an enclave needs its bootstrap bundle and the device's nonce")
	}
	deviceCa, err := x509.ParseCertificate(args.Identity.CaCertificateDer)
	if err != nil {
		return nil, cloudRefusal(CloudCodeInvalid, "the device's CA certificate does not read")
	}
	link, err := cloudAwsQuickCreateLink(self.config, &cloudAwsLinkValues{
		stackId: args.StackId, region: args.Plan.Region, kind: args.Plan.Kind, shape: args.Plan.Shape,
		dataDiskGiB: args.Plan.DataDiskGiB, bootstrap: args.Bootstrap, nonce: args.Nonce, invite: args.Invite, deviceCa: deviceCa,
	})
	if err != nil {
		return nil, cloudAwsRefusal(err)
	}
	start := &CloudSignInStart{Url: link}
	start.SetAdapterState(&cloudAwsSignInState{stackId: args.StackId, stackName: cloudAwsStackName(args.StackId), region: args.Plan.Region})
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.consoleCreates[args.StackId] = self.now().Add(self.signInLifetime)
	return start, nil
}

// A sign-in for an existing stack: its outputs page in the console, whose Return to the app EndSignIn takes, or, where
// the member's record of the stack does not list this device, that device's own stack (cloud_aws_device.go). A new
// stack's sign-in is its quick-create link, which create opens, so one with no stack is refused.
func (self *cloudAwsAdapter) BeginSignIn(ctx context.Context, args *CloudSignInBeginArgs) (*CloudSignInStart, error) {
	if args == nil || args.StackId == (Id{}) {
		return nil, cloudRefusal(CloudCodeInvalid, "AWS's setup is the stack's quick-create link, which cloud.create opens")
	}
	if args.record != nil && args.record.Resources != nil {
		return self.beginDeviceSignIn(args.record)
	}
	stackName := cloudAwsStackName(args.StackId)
	link, err := cloudAwsOutputsLink(self.config, stackName, args.Region)
	if err != nil {
		return nil, cloudAwsRefusal(err)
	}
	start := &CloudSignInStart{Url: link}
	start.SetAdapterState(&cloudAwsSignInState{stackId: args.StackId, stackName: stackName, region: args.Region})
	return start, nil
}

// Takes the stack's Return to the app link: its values checked whole for the stack the sign-in was for, then by the
// stack's first session under this device's key and the stack's DescribeStacks, and kept as this device's credential.
func (self *cloudAwsAdapter) EndSignIn(ctx context.Context, start *CloudSignInStart, answer string) (*CloudCredential, error) {
	state, ok := start.AdapterState().(*cloudAwsSignInState)
	if !ok || state == nil {
		return nil, cloudRefusal(CloudCodeSignIn, "no AWS sign-in is open for this")
	}
	identities, err := cloudAwsParseReturnLink(self.config, answer, state.stackName)
	if err != nil {
		return nil, cloudAwsRefusal(err)
	}
	if identities.region != state.region {
		return nil, cloudRefusal(CloudCodeSignIn, "the Return to the app link names another region")
	}
	if state.profileArn != "" && (identities.profileArn != state.profileArn || identities.roleArn != state.roleArn) {
		return nil, cloudRefusal(CloudCodeSignIn, "the Return to the app link names another stack's profile or role")
	}
	if scope := start.scope; scope != nil && scope.account != "" && identities.account != scope.account {
		return nil, cloudOtherAccount()
	}
	credential := &CloudCredential{
		Cloud: CloudAws, StackId: state.stackId, Account: identities.account, Region: identities.region,
		Identifiers: map[string]string{
			cloudAwsNameTrustAnchor: identities.trustAnchorArn, cloudAwsNameProfile: identities.profileArn,
			cloudAwsNameRole: identities.roleArn,
		},
	}
	session, err := self.newSession(ctx, credential)
	if err != nil {
		return nil, cloudAwsRefusal(err)
	}
	stack, err := cloudAwsDescribeStack(ctx, self.client, self.config, session, identities.region, state.stackName, self.now())
	if err != nil {
		return nil, cloudAwsRefusal(err)
	}
	if stack == nil || !stack.usable() {
		return nil, cloudRefusal(CloudCodeSignIn, "the stack is not complete in the AWS console")
	}
	if err := start.checkScope(ctx); err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.sessions[state.stackId] = session
	delete(self.consoleCreates, state.stackId)
	return credential, nil
}

// The stack's session: the one held while it lives, else a new one from the kept credential.
func (self *cloudAwsAdapter) session(ctx context.Context, stackId Id) (*cloudAwsCredentials, *CloudCredential, error) {
	credential, err := self.args.Credentials.Get(stackId)
	if err != nil {
		return nil, nil, err
	}
	if credential == nil || credential.Cloud != CloudAws {
		return nil, nil, cloudRefusal(CloudCodeSignIn, "this device keeps no AWS credential for the stack")
	}
	now := self.now()
	self.stateLock.Lock()
	held := self.sessions[stackId]
	self.stateLock.Unlock()
	if held != nil && now.Add(self.config.SessionRenewBefore).Before(held.expiration) {
		return held, credential, nil
	}
	session, err := self.newSession(ctx, credential)
	if err != nil {
		return nil, nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.sessions[stackId] = session
	return session, credential, nil
}

// A new session of the credential's role: a client certificate issued now by this device's CA for the stack, over the
// same key, and Roles Anywhere's CreateSession signed with it.
func (self *cloudAwsAdapter) newSession(ctx context.Context, credential *CloudCredential) (*cloudAwsCredentials, error) {
	signer, err := self.args.Keyring.Signer(credential.StackId, false)
	if errors.Is(err, ErrCloudKeyAbsent) {
		return nil, cloudRefusal(CloudCodeSignIn, "this device holds no key for the stack")
	}
	if err != nil {
		return nil, err
	}
	issuer, err := self.args.Keyring.Issuer(credential.StackId, false)
	if err != nil {
		return nil, err
	}
	ca, err := x509.ParseCertificate(issuer.CertificateDer())
	if err != nil {
		return nil, err
	}
	now := self.now()
	notBefore := now.Add(-self.config.LeafBackdate)
	if notBefore.Before(ca.NotBefore) {
		notBefore = ca.NotBefore
	}
	subject := pkix.Name{OrganizationalUnit: []string{credential.StackId.String()}, CommonName: "ur-device"}
	leafDer, err := issuer.IssueLeaf(subject, notBefore, now.Add(self.config.sessionDuration))
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(leafDer)
	if err != nil {
		return nil, err
	}
	identities := &cloudAwsReturn{
		account: credential.Account, region: credential.Region, stackName: cloudAwsStackName(credential.StackId),
		trustAnchorArn: credential.Identifiers[cloudAwsNameTrustAnchor], profileArn: credential.Identifiers[cloudAwsNameProfile],
		roleArn: credential.Identifiers[cloudAwsNameRole],
	}
	return cloudAwsCreateSession(ctx, self.client, self.config, identities, signer, leaf, now)
}

// The stack by its name and tag under the device's kept credential; nil where AWS holds no stack of that name, or
// where this device keeps no credential for it yet and no quick-create link of its is open.
func (self *cloudAwsAdapter) FindStack(ctx context.Context, stackId Id) (*CloudStackResources, error) {
	credential, err := self.args.Credentials.Get(stackId)
	if err != nil {
		return nil, err
	}
	if credential == nil {
		self.stateLock.Lock()
		lapses, open := self.consoleCreates[stackId]
		self.stateLock.Unlock()
		if open && self.now().Before(lapses) {
			return nil, cloudRefusal(CloudCodeSignIn, "the stack's quick-create link is open: take Return to the app in the AWS console")
		}
		return nil, nil
	}
	session, credential, err := self.session(ctx, stackId)
	if err != nil {
		return nil, cloudAwsRefusal(err)
	}
	now := self.now()
	stackName := cloudAwsStackName(stackId)
	stack, err := cloudAwsDescribeStack(ctx, self.client, self.config, session, credential.Region, stackName, now)
	if err != nil || stack == nil {
		return nil, cloudAwsRefusal(err)
	}
	if !stack.usable() {
		return nil, cloudRefusal(CloudCodeInvalid, "the stack is "+stack.status+" in the AWS console")
	}
	instances, err := cloudAwsDescribeInstances(ctx, self.client, self.config, session, credential.Region, stackId, "", now)
	if err != nil {
		return nil, cloudAwsRefusal(err)
	}
	volumes, err := cloudAwsDescribeVolumes(ctx, self.client, self.config, session, credential.Region, stackId, "", now)
	if err != nil {
		return nil, cloudAwsRefusal(err)
	}
	if len(instances) != 1 || len(volumes) != 1 {
		return nil, cloudRefusal(CloudCodeInvalid, "the stack's VM or disk is gone: delete the stack in the AWS console and create again")
	}
	names := map[string]string{
		cloudAwsNameStack: stackName, cloudAwsNameInstance: instances[0].instanceId, cloudAwsNameVolume: volumes[0].volumeId,
	}
	for role, value := range credential.Identifiers {
		names[role] = value
	}
	return &CloudStackResources{StackId: stackId, Cloud: CloudAws, Account: credential.Account, Region: credential.Region, Names: names}, nil
}

// What AWS says of the stack's instance under this device's session, which only the device that made the stack has: the
// one tagged with the stack, else the one claimed names, whose missing tag the facts then show.
func (self *cloudAwsAdapter) StackFacts(ctx context.Context, stackId Id, claimed *CloudStackResources) (*CloudStackFacts, error) {
	session, credential, err := self.session(ctx, stackId)
	if err != nil {
		return nil, cloudAwsRefusal(err)
	}
	now := self.now()
	stackName := cloudAwsStackName(stackId)
	stack, err := cloudAwsDescribeStack(ctx, self.client, self.config, session, credential.Region, stackName, now)
	if err != nil {
		return nil, cloudAwsRefusal(err)
	}
	instances, err := cloudAwsDescribeInstances(ctx, self.client, self.config, session, credential.Region, stackId, "", now)
	if err != nil {
		return nil, cloudAwsRefusal(err)
	}
	if len(instances) == 0 && claimed != nil && cloudAwsInstanceIdPattern.MatchString(claimed.Names[cloudAwsNameInstance]) {
		instanceId := claimed.Names[cloudAwsNameInstance]
		instances, err = cloudAwsListInstances(ctx, self.client, self.config, session, credential.Region, stackId, instanceId,
			url.Values{"InstanceId.1": {instanceId}}, now)
		if err != nil && !cloudAwsIsNotFound(err) {
			return nil, cloudAwsRefusal(err)
		}
	}
	if len(instances) == 0 {
		return nil, nil
	}
	if 1 < len(instances) {
		return nil, cloudRefusal(CloudCodeInvalid, "more than one instance carries the stack's tag: look at them in the AWS console")
	}
	instance := instances[0]
	facts := &CloudStackFacts{Account: credential.Account, Region: credential.Region, Zone: instance.zone, Name: instance.instanceId,
		State: cloudAwsVmState(instance.state), MachineType: instance.instanceType}
	if stack != nil && !stack.created.IsZero() {
		facts.CreatedMillis = stack.created.UnixMilli()
	}
	if !instance.isTagged {
		return facts, nil
	}
	volumes, err := cloudAwsDescribeVolumes(ctx, self.client, self.config, session, credential.Region, stackId, "", now)
	if err != nil {
		return nil, cloudAwsRefusal(err)
	}
	names := map[string]string{cloudAwsNameStack: stackName, cloudAwsNameInstance: instance.instanceId}
	if len(volumes) == 1 {
		names[cloudAwsNameVolume], facts.DataDiskGiB = volumes[0].volumeId, volumes[0].sizeGiB
	}
	for role, value := range credential.Identifiers {
		names[role] = value
	}
	facts.Label = cloudAwsStackTag + "=" + stackId.String()
	facts.resources = &CloudStackResources{StackId: stackId, Cloud: CloudAws, Account: credential.Account, Region: credential.Region, Names: names}
	return facts, nil
}

// The stack's page in the AWS console, where the person deletes it.
func (self *cloudAwsAdapter) stackPage(stackId Id, region string) (string, error) {
	return cloudAwsOutputsLink(self.config, cloudAwsStackName(stackId), region)
}

// The session for stack's resources, and the instance or volume name role names, refused where the resources are not
// an AWS stack's or lack it.
func (self *cloudAwsAdapter) resourceSession(ctx context.Context, stack *CloudStackResources, role string) (*cloudAwsCredentials, string, error) {
	if stack == nil || stack.Cloud != CloudAws || stack.Names[role] == "" {
		return nil, "", cloudRefusal(CloudCodeInvalid, "not an AWS stack's resources")
	}
	session, credential, err := self.session(ctx, stack.StackId)
	if err != nil {
		return nil, "", cloudAwsRefusal(err)
	}
	if credential.Region != stack.Region || credential.Account != stack.Account {
		return nil, "", cloudRefusal(CloudCodeInvalid, "the stack's resources are not those of the kept credential")
	}
	return session, stack.Names[role], nil
}

// The VM's latest console output, at most the smaller of maxByteCount and the settings' bound.
func (self *cloudAwsAdapter) ReadConsole(ctx context.Context, stack *CloudStackResources, maxByteCount int64) ([]byte, error) {
	session, instanceId, err := self.resourceSession(ctx, stack, cloudAwsNameInstance)
	if err != nil {
		return nil, err
	}
	output, err := cloudAwsConsoleOutput(ctx, self.client, self.config, session, stack.Region, instanceId,
		min(maxByteCount, self.config.ConsoleOutputByteCount), self.now())
	return output, cloudAwsRefusal(err)
}

// Starts the stopped VM.
func (self *cloudAwsAdapter) Start(ctx context.Context, stack *CloudStackResources) error {
	session, instanceId, err := self.resourceSession(ctx, stack, cloudAwsNameInstance)
	if err != nil {
		return err
	}
	return cloudAwsRefusal(cloudAwsInstanceAct(ctx, self.client, self.config, session, stack.Region, "StartInstances", instanceId, self.now()))
}

// Stops the running VM.
func (self *cloudAwsAdapter) Stop(ctx context.Context, stack *CloudStackResources) error {
	session, instanceId, err := self.resourceSession(ctx, stack, cloudAwsNameInstance)
	if err != nil {
		return err
	}
	return cloudAwsRefusal(cloudAwsInstanceAct(ctx, self.client, self.config, session, stack.Region, "StopInstances", instanceId, self.now()))
}

// Terminates the stack's VM alone, its data volume and the stack's identities kept: what an enclave whose evidence was
// refused loses (D-ENC-19). A VM already gone counts as deleted.
func (self *cloudAwsAdapter) DeleteVm(ctx context.Context, stack *CloudStackResources) error {
	session, instanceId, err := self.resourceSession(ctx, stack, cloudAwsNameInstance)
	if err != nil {
		return err
	}
	err = cloudAwsInstanceAct(ctx, self.client, self.config, session, stack.Region, "TerminateInstances", instanceId, self.now())
	if cloudAwsIsNotFound(err) {
		return nil
	}
	return cloudAwsRefusal(err)
}

// Moves the stopped VM to machineType and grows its data volume to dataDiskGiB (0: unchanged), under the role's
// ec2:Attribute/InstanceType condition; with that condition off the role takes no resize, which is then a stack update
// in the console.
func (self *cloudAwsAdapter) Resize(ctx context.Context, stack *CloudStackResources, machineType string, dataDiskGiB int64) error {
	if !self.config.AttributeConditioned {
		return cloudRefusal(CloudCodeInvalid, "this stack's role takes no resize: update the stack in the AWS console")
	}
	if !slices.Contains(cloudAwsOfferedMachineTypes(self.config.offer), machineType) {
		return cloudAwsRefusal(errCloudAwsNotOffered)
	}
	session, instanceId, err := self.resourceSession(ctx, stack, cloudAwsNameInstance)
	if err != nil {
		return err
	}
	now := self.now()
	instances, err := cloudAwsDescribeInstances(ctx, self.client, self.config, session, stack.Region, stack.StackId, instanceId, now)
	if err != nil {
		return cloudAwsRefusal(err)
	}
	if len(instances) != 1 {
		return cloudRefusal(CloudCodeInvalid, "the stack's VM is gone")
	}
	if instances[0].state != "stopped" {
		return cloudRefusal(CloudCodeConflict, "stop the VM before it is resized")
	}
	volumes, err := cloudAwsDescribeVolumes(ctx, self.client, self.config, session, stack.Region, stack.StackId, stack.Names[cloudAwsNameVolume], now)
	if err != nil {
		return cloudAwsRefusal(err)
	}
	if len(volumes) != 1 {
		return cloudRefusal(CloudCodeInvalid, "the stack's disk is gone")
	}
	if dataDiskGiB != 0 && dataDiskGiB < volumes[0].sizeGiB {
		return cloudRefusal(CloudCodeInvalid, "a data disk never shrinks")
	}
	if instances[0].instanceType != machineType {
		if err := cloudAwsModifyInstanceType(ctx, self.client, self.config, session, stack.Region, instanceId, machineType, now); err != nil {
			return cloudAwsRefusal(err)
		}
	}
	if dataDiskGiB != 0 && dataDiskGiB != volumes[0].sizeGiB {
		if err := cloudAwsModifyVolume(ctx, self.client, self.config, session, stack.Region, volumes[0].volumeId, dataDiskGiB, now); err != nil {
			return cloudAwsRefusal(err)
		}
	}
	return nil
}

// Every machine type the offer names, one per shape.
func cloudAwsOfferedMachineTypes(offer *CloudOfferSettings) []string {
	types := []string{}
	for _, machineType := range offer.ShapeMachineTypes {
		types = append(types, machineType)
	}
	return types
}

// Terminates the VM, deletes its data volume, and deletes each trust anchor the stack's resources name, this device's
// last, which ends its access. What the role cannot delete stays: the stack's network, role and profile, which the
// person deletes with the stack in the console. A volume still attached while the VM terminates is refused
// CLOUD_CONFLICT, and a second delete goes on from there. A stack that is only planned is looked for first, which needs
// the credential that Return to the app brings: the person may have approved it in the console without coming back.
func (self *cloudAwsAdapter) Delete(ctx context.Context, stack *CloudStackResources) error {
	if stack != nil && stack.Cloud == CloudAws && stack.Names[cloudAwsNameInstance] == "" {
		credential, err := self.args.Credentials.Get(stack.StackId)
		if err != nil {
			return err
		}
		if credential == nil {
			return cloudRefusal(CloudCodeSignIn, "this device can't see whether the stack was made: open Return to the app in its outputs, or delete it in the AWS console")
		}
		if stack, err = self.FindStack(ctx, stack.StackId); err != nil || stack == nil {
			return err
		}
	}
	session, instanceId, err := self.resourceSession(ctx, stack, cloudAwsNameInstance)
	if err != nil {
		return err
	}
	now := self.now()
	if err := cloudAwsInstanceAct(ctx, self.client, self.config, session, stack.Region, "TerminateInstances", instanceId, now); err != nil &&
		!cloudAwsIsNotFound(err) {
		return cloudAwsRefusal(err)
	}
	if volumeId := stack.Names[cloudAwsNameVolume]; volumeId != "" {
		if err := cloudAwsDeleteVolume(ctx, self.client, self.config, session, stack.Region, volumeId, now); err != nil && !cloudAwsIsNotFound(err) {
			return cloudAwsRefusal(err)
		}
	}
	anchors := []string{}
	for role, arn := range stack.Names {
		if strings.HasPrefix(role, cloudAwsNameTrustAnchor+"/") {
			anchors = append(anchors, arn)
		}
	}
	slices.Sort(anchors)
	if arn := stack.Names[cloudAwsNameTrustAnchor]; arn != "" {
		anchors = append(anchors, arn)
	}
	for _, arn := range anchors {
		if _, err := cloudAwsDeleteTrustAnchor(ctx, self.client, self.config, session, stack.Region, arn, now); err != nil && !cloudAwsIsNotFound(err) {
			return cloudAwsRefusal(err)
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.sessions, stack.StackId)
	return nil
}

// Adds a trust anchor for identity's CA, tagged with the stack, and keeps its ARN in stack.Names under
// trust_anchor/<the certificate's SHA-256> for the caller to write to the stack's record (cloud-share-revoke, T69).
func (self *cloudAwsAdapter) AddIdentity(ctx context.Context, stack *CloudStackResources, identity *CloudDeviceIdentity) error {
	if identity == nil || len(identity.CertificateSha256) != 2*sha256.Size {
		return cloudRefusal(CloudCodeInvalid, "no identity to add")
	}
	sum := sha256.Sum256(identity.CaCertificateDer)
	if hex.EncodeToString(sum[:]) != identity.CertificateSha256 {
		return cloudRefusal(CloudCodeInvalid, "the identity's fingerprint is not its certificate's")
	}
	certificate, err := x509.ParseCertificate(identity.CaCertificateDer)
	if err != nil {
		return cloudRefusal(CloudCodeInvalid, "the identity's CA certificate does not read")
	}
	if err := cloudAwsCheckDeviceCa(certificate, stack.StackId); err != nil {
		return cloudRefusal(CloudCodeInvalid, "the identity's CA certificate is not this stack's")
	}
	session, _, err := self.resourceSession(ctx, stack, cloudAwsNameStack)
	if err != nil {
		return err
	}
	name := cloudAwsDeviceStackName(stack.StackId, identity.CertificateSha256)
	anchor, err := cloudAwsCreateTrustAnchor(ctx, self.client, self.config, session, stack.Region, name, stack.StackId, identity.CaCertificateDer, self.now())
	if err != nil {
		return cloudAwsRefusal(err)
	}
	stack.Names[cloudAwsNameTrustAnchor+"/"+identity.CertificateSha256] = anchor.arn
	return nil
}

// Deletes the trust anchor whose certificate's SHA-256 is certificateSha256, among those stack.Names keeps, which
// closes that device's access; the role lists no anchors, so one the names do not keep is not found.
func (self *cloudAwsAdapter) RemoveIdentity(ctx context.Context, stack *CloudStackResources, certificateSha256 string) error {
	session, _, err := self.resourceSession(ctx, stack, cloudAwsNameStack)
	if err != nil {
		return err
	}
	now := self.now()
	roles := []string{}
	for role := range stack.Names {
		if role == cloudAwsNameTrustAnchor || strings.HasPrefix(role, cloudAwsNameTrustAnchor+"/") {
			roles = append(roles, role)
		}
	}
	slices.Sort(roles)
	for _, role := range roles {
		anchor, err := cloudAwsGetTrustAnchor(ctx, self.client, self.config, session, stack.Region, stack.Names[role], now)
		if cloudAwsIsNotFound(err) {
			continue
		}
		if err != nil {
			return cloudAwsRefusal(err)
		}
		if anchor.certificateSha256 != certificateSha256 {
			continue
		}
		if _, err := cloudAwsDeleteTrustAnchor(ctx, self.client, self.config, session, stack.Region, anchor.arn, now); err != nil {
			return cloudAwsRefusal(err)
		}
		if role != cloudAwsNameTrustAnchor {
			delete(stack.Names, role)
		}
		return nil
	}
	return cloudRefusal(CloudCodeInvalid, "no trust anchor of the stack holds that identity")
}

// The VM's state, its instance type and its data volume's size.
func (self *cloudAwsAdapter) Status(ctx context.Context, stack *CloudStackResources) (*CloudVmStatus, error) {
	session, instanceId, err := self.resourceSession(ctx, stack, cloudAwsNameInstance)
	if err != nil {
		return nil, err
	}
	now := self.now()
	instances, err := cloudAwsDescribeInstances(ctx, self.client, self.config, session, stack.Region, stack.StackId, instanceId, now)
	if err != nil {
		return nil, cloudAwsRefusal(err)
	}
	if len(instances) != 1 {
		return &CloudVmStatus{State: "gone"}, nil
	}
	status := &CloudVmStatus{State: cloudAwsVmState(instances[0].state), MachineType: instances[0].instanceType, Reason: instances[0].stopReason}
	if volumeId := stack.Names[cloudAwsNameVolume]; volumeId != "" {
		volumes, err := cloudAwsDescribeVolumes(ctx, self.client, self.config, session, stack.Region, stack.StackId, volumeId, now)
		if err != nil {
			return nil, cloudAwsRefusal(err)
		}
		if len(volumes) == 1 {
			status.DataDiskGiB = volumes[0].sizeGiB
		}
	}
	return status, nil
}

// The wizard's state for EC2's instance state name.
func cloudAwsVmState(state string) string {
	switch state {
	case "pending":
		return "starting"
	case "running":
		return "running"
	case "stopping", "shutting-down":
		return "stopping"
	case "stopped":
		return "stopped"
	}
	return "gone"
}
