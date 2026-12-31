//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// A fake of AWS for the AWS adapter's tests (§22.4, owner decision 817, STORAGE-814 T67): the CloudFormation console
// a quick-create link opens, which checks the link's parameters against the template the release publishes, makes the
// stack in memory on the Net's clock and answers its Return to the app link, and which makes a further device's small
// stack from the release's device template (SetDeviceTemplateUrl); and the three APIs the kept credential
// calls, EC2's and CloudFormation's Query APIs and IAM Roles Anywhere's JSON API, at each service's endpoint in each
// region, reached through Transport alone. Its IAM (cloud_fake_aws_iam.go) checks every signature itself and grants a
// session the stack's role alone, as the template's policy scopes it. Every call is kept with what it named and AWS's
// refusal code, never a key, token or invite (FS-144's privacy check).
//
// What it leaves out: the release fills the template's images in, so the fake makes a VM from the source template's
// parameters alone; a stack is complete the moment it is approved; and the console's own pages are not rendered. It
// names no real account, host or endpoint: its endpoints are https://<service>.<region>.aws.example.
//
// Safe for concurrent use.

package sidecartest

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
)

// The fake's fixed names.
const (
	// The host suffix of every endpoint: <service>.<region>.aws.example.
	fakeAwsHostSuffix = "aws.example"
	// The synthetic account every stack is made in.
	fakeAwsAccount = "123456789012"
	// The console's routes.
	fakeAwsQuickCreateRoute = "/stacks/create/review"
	fakeAwsOutputsRoute     = "/stacks/outputs"
	// The Return to the app link's start, as the template's output names it.
	fakeAwsReturnUrl = "ur://cloud/aws"
	// The tag the template puts on every resource.
	fakeAwsStackTag = "ur:stack"
	// The most bytes the fake reads of a request.
	fakeAwsRequestMaxByteCount = 1 << 20
	// The console output EC2 keeps: the latest 64 KiB.
	fakeAwsConsoleMaxByteCount = 64 * 1024
	// The lifetime the template's profile allows a session.
	fakeAwsProfileDurationSeconds = 900
)

// The regions the template's Enclaves rule allows an enclave in.
var fakeAwsEnclaveRegions = []string{"us-east-2", "eu-west-1"}

// A stack name: ur- and a stack id.
var fakeAwsStackNamePattern = regexp.MustCompile(`^ur-([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$`)

// A region's name.
var fakeAwsRegionPattern = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]$`)

// One call the fake answered or refused: the service and action, the region, the stack of the session that made it
// (the zero Id for none), the resource it named, and AWS's refusal code ("" when answered). It holds no key, token,
// signature or invite.
type FakeAwsCall struct {
	Service  string
	Action   string
	Region   string
	StackId  sidecar.Id
	Resource string
	Refused  string
}

// One CloudFormation stack.
type fakeAwsStack struct {
	name       string
	stackId    sidecar.Id
	arn        string
	region     string
	status     string
	created    time.Time
	kind       string
	instanceId string
	volumeId   string
	anchorArn  string
	profileArn string
	roleArn    string
	// a device stack's: the name of the stack its device manages
	managedName string
}

// One EC2 instance.
type fakeAwsInstance struct {
	id       string
	region   string
	stackTag string
	state    string
	// why the instance is in its state, as stateReason names it: a code and words, both "" for none
	reasonCode string
	reason     string
	// the reads left that answer stopping
	stopReads    int
	instanceType string
	userData     string
	console      []byte
}

// One EBS volume.
type fakeAwsVolume struct {
	id       string
	region   string
	stackTag string
	sizeGiB  int64
	attached bool
}

// One Roles Anywhere trust anchor: its CA, and the value of its ur:stack tag ("" for none).
type fakeAwsAnchor struct {
	arn            string
	id             string
	region         string
	name           string
	stackTag       string
	certificateDer []byte
	enabled        bool
}

// One Roles Anywhere profile.
type fakeAwsProfile struct {
	arn      string
	roleArns []string
	enabled  bool
}

// One stack's role: the stack whose resources it reaches, and the template's two conditions.
type fakeAwsRole struct {
	arn                  string
	stackId              sidecar.Id
	stackName            string
	attributeConditioned bool
	anchorTagConditioned bool
}

// One Roles Anywhere session's temporary credentials.
type fakeAwsSession struct {
	accessKeyId     string
	secretAccessKey string
	sessionToken    string
	expiration      time.Time
	roleArn         string
}

// A fake of AWS (the file's comment). NewFakeAws or Net.AddFakeAws makes one.
type FakeAws struct {
	now         func() time.Time
	templateUrl string
	// the template's parameters, by name: its AllowedPattern, AllowedValues and number bounds
	parameters map[string]*fakeAwsParameter
	// the same of the device template
	deviceParameters map[string]*fakeAwsParameter

	stateLock sync.Mutex
	stacks    map[string]*fakeAwsStack
	instances map[string]*fakeAwsInstance
	volumes   map[string]*fakeAwsVolume
	anchors   map[string]*fakeAwsAnchor
	profiles  map[string]*fakeAwsProfile
	roles     map[string]*fakeAwsRole
	sessions  map[string]*fakeAwsSession
	calls     []*FakeAwsCall
	// the device template's url, "" for a release that publishes none
	deviceTemplateUrl string
	// how many reads of a stopping VM still answer stopping (SetStopReads)
	stopReads int
	// what a VM started again writes to its console, from its user data (OnVmStart)
	onVmStart func(userData string) []byte
	// whether AWS holds the account back, and whether its quota of vCPUs is spent
	blocked    bool
	quotaSpent bool
	erase      fakeAwsErase
}

// A template parameter's constraints.
type fakeAwsParameter struct {
	Type           string   `json:"Type"`
	Default        *string  `json:"Default"`
	AllowedPattern string   `json:"AllowedPattern"`
	AllowedValues  []string `json:"AllowedValues"`
	MinValue       *int64   `json:"MinValue"`
	MaxValue       *int64   `json:"MaxValue"`
}

// AWS on the Net's clock, whose console takes links naming templateUrl, the release's template.
func (self *Net) AddFakeAws(templateUrl string) *FakeAws {
	return NewFakeAws(self.clock.Now, templateUrl)
}

// AWS on now, whose console takes links naming templateUrl. Its parameters' constraints are the embedded template's.
func NewFakeAws(now func() time.Time, templateUrl string) *FakeAws {
	return &FakeAws{
		now: now, templateUrl: templateUrl, parameters: fakeAwsTemplateParameters(sidecar.CloudAwsStackTemplate()),
		deviceParameters: fakeAwsTemplateParameters(sidecar.CloudAwsDeviceTemplate()),
		stacks:           map[string]*fakeAwsStack{}, instances: map[string]*fakeAwsInstance{}, volumes: map[string]*fakeAwsVolume{},
		anchors: map[string]*fakeAwsAnchor{}, profiles: map[string]*fakeAwsProfile{}, roles: map[string]*fakeAwsRole{},
		sessions: map[string]*fakeAwsSession{},
	}
}

// The parameters an embedded template declares.
func fakeAwsTemplateParameters(encoded []byte) map[string]*fakeAwsParameter {
	template := struct {
		Parameters map[string]*fakeAwsParameter `json:"Parameters"`
	}{}
	if err := json.Unmarshal(encoded, &template); err != nil {
		panic(fmt.Sprintf("the AWS template does not read: %v", err))
	}
	return template.Parameters
}

// The console also takes links naming url, the release's device template (sidecar.CloudAwsDeviceTemplate).
func (self *FakeAws) SetDeviceTemplateUrl(url string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.deviceTemplateUrl = url
}

// A VM asked to stop is read as stopping count times before it is read as stopped, as EC2's take a while to stop.
func (self *FakeAws) SetStopReads(count int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.stopReads = count
}

// A stopped VM that starts again writes what write answers for its user data to its serial console, as the image's own
// boot would; nil writes nothing. write is called under the fake's lock and must not call the fake.
func (self *FakeAws) OnVmStart(write func(userData string) []byte) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.onVmStart = write
}

// The account every stack is made in.
func (self *FakeAws) Account() string {
	return fakeAwsAccount
}

// The endpoints the adapter's settings name (CloudOfferSettings.EndpointUrls).
func (self *FakeAws) EndpointUrls() map[string]string {
	return map[string]string{
		"ec2":            "https://ec2.{region}." + fakeAwsHostSuffix,
		"cloudformation": "https://cloudformation.{region}." + fakeAwsHostSuffix,
		"rolesanywhere":  "https://rolesanywhere.{region}." + fakeAwsHostSuffix,
		"iam":            "https://iam.us-east-1." + fakeAwsHostSuffix,
	}
}

// What the adapter's http.Client sends through: every endpoint of the fake, and no other host.
func (self *FakeAws) Transport() http.RoundTripper {
	return fakeAwsTransport{aws: self}
}

// The fake's transport.
type fakeAwsTransport struct {
	aws *FakeAws
}

// Answers request as the endpoint its host names.
func (self fakeAwsTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return self.aws.roundTrip(request)
}

// Tags the instance anew, as the person may in the console.
func (self *FakeAws) SetInstanceStackTag(id string, tag string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if instance, ok := self.instances[id]; ok {
		instance.stackTag = tag
	}
}

// Every call so far, oldest first.
func (self *FakeAws) Calls() []*FakeAwsCall {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	calls := make([]*FakeAwsCall, 0, len(self.calls))
	for _, call := range self.calls {
		copied := *call
		calls = append(calls, &copied)
	}
	return calls
}

// The secret key and the token of every session the fake issued, for a check that none reached a place it must not.
func (self *FakeAws) IssuedSecrets() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	secrets := []string{}
	for _, session := range self.sessions {
		secrets = append(secrets, session.secretAccessKey, session.sessionToken)
	}
	slices.Sort(secrets)
	return secrets
}

// A fresh id of byteCount random bytes in hex.
func fakeAwsHex(byteCount int) string {
	random := make([]byte, byteCount)
	if _, err := rand.Read(random); err != nil {
		panic(err)
	}
	return hex.EncodeToString(random)
}

// A fresh lowercase UUID, as Roles Anywhere names its resources.
func fakeAwsUuid() string {
	text := fakeAwsHex(16)
	return text[0:8] + "-" + text[8:12] + "-4" + text[13:16] + "-8" + text[17:20] + "-" + text[20:32]
}

// The person approves the stack a quick-create link describes in their console: the link must open the console's
// quick-create page for the release's template, name a stack ur-<id> no live stack has, and set exactly the template's
// parameters, each within its constraints, as CloudFormation checks them. The stack is made at once and its Return to
// the app link answered. A link for the device template makes a device's stack (approveDevice).
func (self *FakeAws) ApproveQuickCreate(link string) (string, error) {
	parsed, err := url.Parse(link)
	if err != nil || parsed.Scheme != "https" {
		return "", errors.New("not a console link")
	}
	region := parsed.Query().Get("region")
	// the escaped fragment: an unescaped one would read base64's + as a space
	route, rawQuery, _ := strings.Cut(parsed.EscapedFragment(), "?")
	if route != fakeAwsQuickCreateRoute || !fakeAwsRegionPattern.MatchString(region) {
		return "", errors.New("not the quick-create page")
	}
	query, err := url.ParseQuery(rawQuery)
	if err != nil {
		return "", errors.New("the link's query does not read")
	}
	values := map[string]string{}
	for name, value := range query {
		parameter, found := strings.CutPrefix(name, "param_")
		if !found {
			if name != "templateURL" && name != "stackName" {
				return "", fmt.Errorf("the link sets %s", name)
			}
			continue
		}
		if len(value) != 1 {
			return "", fmt.Errorf("%s is set twice", parameter)
		}
		values[parameter] = value[0]
	}
	self.stateLock.Lock()
	deviceTemplateUrl := self.deviceTemplateUrl
	self.stateLock.Unlock()
	stackName := query.Get("stackName")
	switch templateUrl := query.Get("templateURL"); {
	case templateUrl != "" && templateUrl == deviceTemplateUrl:
		return self.approveDevice(region, stackName, values)
	case templateUrl != self.templateUrl:
		return "", errors.New("the link names another template")
	}
	match := fakeAwsStackNamePattern.FindStringSubmatch(stackName)
	if match == nil {
		return "", errors.New("the stack's name is not ur-<stack id>")
	}
	stackId, err := sidecar.ParseId(match[1])
	if err != nil {
		return "", errors.New("the stack's name holds no id")
	}
	if err := fakeAwsCheckParameters(self.parameters, values); err != nil {
		return "", err
	}
	kind := values["Kind"]
	if kind != "indexer" && !slices.Contains(fakeAwsEnclaveRegions, region) {
		return "", errors.New("the template's Enclaves rule refuses the region")
	}
	caDer, err := base64.StdEncoding.DecodeString(values["DeviceCa"])
	if err != nil {
		return "", errors.New("the device CA is not base64")
	}
	if _, err := x509.ParseCertificate(caDer); err != nil {
		return "", errors.New("the device CA does not read")
	}
	diskGiB, _ := strconv.ParseInt(values["DataDiskGiB"], 10, 64)

	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.quotaSpent || self.blocked {
		// CloudFormation rolls the stack back, and a rolled back stack has no outputs to return with
		return "", errors.New("CREATE_FAILED: EC2 refused the stack's VM, and the stack rolled back")
	}
	if stack, ok := self.stacks[stackName]; ok && stack.status != "DELETE_COMPLETE" {
		return "", errors.New("AlreadyExistsException: the stack exists")
	}
	userData := values["Invite"]
	if kind != "indexer" {
		userData = "ur-bootstrap=" + values["Bootstrap"] + "\nur-nonce=" + values["Nonce"] + "\nur-invite=" + values["Invite"] + "\n"
	}
	tag := stackId.String()
	stack := &fakeAwsStack{
		name: stackName, stackId: stackId, region: region, status: "CREATE_COMPLETE", created: self.now(), kind: kind,
		arn:        "arn:aws:cloudformation:" + region + ":" + fakeAwsAccount + ":stack/" + stackName + "/" + fakeAwsUuid(),
		instanceId: "i-" + fakeAwsHex(9)[:17], volumeId: "vol-" + fakeAwsHex(9)[:17],
		anchorArn:  "arn:aws:rolesanywhere:" + region + ":" + fakeAwsAccount + ":trust-anchor/" + fakeAwsUuid(),
		profileArn: "arn:aws:rolesanywhere:" + region + ":" + fakeAwsAccount + ":profile/" + fakeAwsUuid(),
		roleArn:    "arn:aws:iam::" + fakeAwsAccount + ":role/" + stackName + "-devices",
	}
	self.stacks[stackName] = stack
	self.instances[stack.instanceId] = &fakeAwsInstance{
		id: stack.instanceId, region: region, stackTag: tag, state: "running", instanceType: values["InstanceType"], userData: userData,
	}
	self.volumes[stack.volumeId] = &fakeAwsVolume{id: stack.volumeId, region: region, stackTag: tag, sizeGiB: diskGiB, attached: true}
	self.anchors[stack.anchorArn] = &fakeAwsAnchor{
		arn: stack.anchorArn, id: stack.anchorArn[strings.LastIndex(stack.anchorArn, "/")+1:], region: region,
		name: stackName + "-device", stackTag: tag, certificateDer: caDer, enabled: true,
	}
	self.profiles[stack.profileArn] = &fakeAwsProfile{arn: stack.profileArn, roleArns: []string{stack.roleArn}, enabled: true}
	self.roles[stack.roleArn] = &fakeAwsRole{
		arn: stack.roleArn, stackId: stackId, stackName: stackName,
		attributeConditioned: values["AttributeConditioned"] == "true", anchorTagConditioned: values["AnchorTagConditioned"] == "true",
	}
	return stack.returnLink(stack.anchorArn), nil
}

// The Return to the app link of the stack's outputs, naming anchorArn.
func (self *fakeAwsStack) returnLink(anchorArn string) string {
	return fakeAwsReturnUrl + "#account=" + fakeAwsAccount + "&region=" + self.region + "&stack=" + self.name +
		"&anchor=" + anchorArn + "&profile=" + self.profileArn + "&role=" + self.roleArn
}

// The person opens the outputs page of the stack a link names and takes its Return to the app link: the stack's own, or
// a device stack's with that device's trust anchor.
func (self *FakeAws) OpenOutputs(link string) (string, error) {
	parsed, err := url.Parse(link)
	if err != nil || parsed.Scheme != "https" {
		return "", errors.New("not a console link")
	}
	route, stackName, found := strings.Cut(parsed.EscapedFragment(), "?stackId=")
	if !found || route != fakeAwsOutputsRoute {
		return "", errors.New("not the outputs page")
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if stack := self.stacks[stackName]; stack != nil && stack.region == parsed.Query().Get("region") {
		if managed := self.stacks[stack.managedName]; managed != nil {
			return managed.returnLink(stack.anchorArn), nil
		}
		return stack.returnLink(stack.anchorArn), nil
	}
	return "", errors.New("no such stack in the region")
}

// The stack of one more device over the device template: a trust anchor for its CA, tagged with the stack it will manage,
// whose Return to the app link names that stack.
func (self *FakeAws) approveDevice(region string, stackName string, values map[string]string) (string, error) {
	if err := fakeAwsCheckParameters(self.deviceParameters, values); err != nil {
		return "", err
	}
	caDer, err := base64.StdEncoding.DecodeString(values["DeviceCa"])
	if err != nil {
		return "", errors.New("the device CA is not base64")
	}
	if _, err := x509.ParseCertificate(caDer); err != nil {
		return "", errors.New("the device CA does not read")
	}
	managedName := "ur-" + values["Stack"]
	if stackName == managedName || !strings.HasPrefix(stackName, managedName+"-") {
		return "", errors.New("the device stack's name is not the managed stack's with the device's digits")
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.stacks[stackName] != nil {
		return "", errors.New("AlreadyExistsException: the stack exists")
	}
	stack := &fakeAwsStack{
		name: stackName, region: region, status: "CREATE_COMPLETE", kind: "device", managedName: managedName,
		arn:        "arn:aws:cloudformation:" + region + ":" + fakeAwsAccount + ":stack/" + stackName + "/" + fakeAwsUuid(),
		anchorArn:  "arn:aws:rolesanywhere:" + region + ":" + fakeAwsAccount + ":trust-anchor/" + fakeAwsUuid(),
		profileArn: values["Profile"], roleArn: "arn:aws:iam::" + fakeAwsAccount + ":role/" + managedName + "-devices",
	}
	self.stacks[stackName] = stack
	self.anchors[stack.anchorArn] = &fakeAwsAnchor{
		arn: stack.anchorArn, id: stack.anchorArn[strings.LastIndex(stack.anchorArn, "/")+1:], region: region,
		name: stackName, stackTag: values["Stack"], certificateDer: caDer, enabled: true,
	}
	// the template's output is built from its own parameters, so it answers for a stack the account does not hold too
	managed := &fakeAwsStack{name: managedName, region: region, profileArn: stack.profileArn, roleArn: stack.roleArn}
	return managed.returnLink(stack.anchorArn), nil
}

// Refuses values unless they set exactly a template's parameters, each as its constraints allow; one with a default may
// be left out.
func fakeAwsCheckParameters(parameters map[string]*fakeAwsParameter, values map[string]string) error {
	for name := range values {
		if parameters[name] == nil {
			return fmt.Errorf("the template has no parameter %s", name)
		}
	}
	for name, parameter := range parameters {
		value, ok := values[name]
		if !ok {
			if parameter.Default == nil {
				return fmt.Errorf("the link leaves %s out", name)
			}
			value = *parameter.Default
		}
		if parameter.AllowedPattern != "" && !fakeAwsPatternMatches(parameter.AllowedPattern, value) {
			return fmt.Errorf("%s is not of its pattern", name)
		}
		if len(parameter.AllowedValues) != 0 && !slices.Contains(parameter.AllowedValues, value) {
			return fmt.Errorf("%s is not an allowed value", name)
		}
		if parameter.Type == "Number" {
			number, err := strconv.ParseInt(value, 10, 64)
			if err != nil || (parameter.MinValue != nil && number < *parameter.MinValue) ||
				(parameter.MaxValue != nil && *parameter.MaxValue < number) {
				return fmt.Errorf("%s is out of its bounds", name)
			}
		}
	}
	return nil
}

// A repeat count {m,n} in a pattern.
var fakeAwsRepeatPattern = regexp.MustCompile(`\{([0-9]+),([0-9]+)\}`)

// Whether value matches a CloudFormation AllowedPattern. CloudFormation's patterns are Java's, whose repeat counts go
// past the 1000 Go's regexp takes: such a {m,n} is matched as {m,} and its n checked as a bound on the value's length,
// with room for the two padding characters DeviceCa's pattern ends in; for the template's patterns, each one repeated
// class, that is their test or at most two characters looser.
func fakeAwsPatternMatches(pattern string, value string) bool {
	lengthBound := 0
	rewritten := fakeAwsRepeatPattern.ReplaceAllStringFunc(pattern, func(repeat string) string {
		bounds := fakeAwsRepeatPattern.FindStringSubmatch(repeat)
		most, err := strconv.Atoi(bounds[2])
		if err != nil || most <= 1000 {
			return repeat
		}
		lengthBound += most
		return "{" + bounds[1] + ",}"
	})
	if lengthBound != 0 && lengthBound+2 < len(value) {
		return false
	}
	return regexp.MustCompile(rewritten).MatchString(value)
}

// What AWS says of a VM it stopped with the account.
const FakeAwsAccountStop = "Server.AccountHold: the instance was stopped while the account's payment is overdue"

// AWS holds the account back for an overdue payment: each running VM is stopped, saying why, and none starts until
// ReleaseAccount.
func (self *FakeAws) HoldAccount() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.blocked = true
	for _, instance := range self.instances {
		if instance.state == "running" {
			instance.state, instance.reasonCode, instance.reason = "stopped", "Server.AccountHold", FakeAwsAccountStop
		}
	}
}

// The payment arrives: the account's VMs may start again.
func (self *FakeAws) ReleaseAccount() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.blocked = false
}

// Whether the account's quota of vCPUs in every region is spent: a stack then rolls back in the console, and a stopped
// VM does not start.
func (self *FakeAws) SetQuotaSpent(spent bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.quotaSpent = spent
}

// The stack named for stackId, nil for none. The caller holds stateLock.
func (self *FakeAws) stackWithLock(stackId sidecar.Id) *fakeAwsStack {
	return self.stacks["ur-"+stackId.String()]
}

// The stack's VM writes its boot line for sidecarId and safety to its serial console.
func (self *FakeAws) Boot(stackId sidecar.Id, sidecarId sidecar.Id, safety string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	stack := self.stackWithLock(stackId)
	if stack == nil || self.instances[stack.instanceId] == nil {
		return fmt.Errorf("the fake AWS holds no stack %s", stackId)
	}
	instance := self.instances[stack.instanceId]
	instance.console = fmt.Appendf(instance.console, "[    1.000000] ur-sidecar starting\r\nur-cloud-v1 boot sidecar_id=%x safety=%s\n", sidecarId[:], safety)
	return nil
}

// The user data the stack's VM reads through IMDSv2: the invite for a cloud indexer.
func (self *FakeAws) UserData(stackId sidecar.Id) (string, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	stack := self.stackWithLock(stackId)
	if stack == nil || self.instances[stack.instanceId] == nil {
		return "", false
	}
	return self.instances[stack.instanceId].userData, true
}

// What the network of the stack's VM lets in or bills by the hour, each as the template declares it, none on a stack that
// is egress only through its VM's own address (D-SOCK-20); false where the account holds no such VM. The stack's network
// is the template's own: no parameter of the link changes it.
func (self *FakeAws) Openings(stackId sidecar.Id) ([]string, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	stack := self.stackWithLock(stackId)
	if stack == nil || self.instances[stack.instanceId] == nil {
		return nil, false
	}
	return fakeAwsTemplateOpenings(sidecar.CloudAwsStackTemplate()), true
}

// Openings of a template: each inbound rule, inline or a resource of its own, each NAT gateway, and each VM outside the
// template's own security groups, whose rules would be another's. A template that does not read is an opening.
func fakeAwsTemplateOpenings(encoded []byte) []string {
	template := struct {
		Resources map[string]*struct {
			Type       string                     `json:"Type"`
			Properties map[string]json.RawMessage `json:"Properties"`
		} `json:"Resources"`
	}{}
	if err := json.Unmarshal(encoded, &template); err != nil {
		return []string{fmt.Sprintf("the template does not read: %v", err)}
	}
	// the names a list of {"Ref": name} holds; false where it holds anything else
	refs := func(value json.RawMessage) ([]string, bool) {
		entries := []map[string]string{}
		if json.Unmarshal(value, &entries) != nil {
			return nil, false
		}
		names := []string{}
		for _, entry := range entries {
			if len(entry) != 1 || entry["Ref"] == "" {
				return nil, false
			}
			names = append(names, entry["Ref"])
		}
		return names, true
	}
	openings := []string{}
	for name, resource := range template.Resources {
		if resource == nil {
			openings = append(openings, name+" declares nothing")
			continue
		}
		switch resource.Type {
		case "AWS::EC2::SecurityGroupIngress", "AWS::EC2::NatGateway":
			openings = append(openings, name+" is an "+resource.Type)
		case "AWS::EC2::SecurityGroup":
			if value, present := resource.Properties["SecurityGroupIngress"]; present {
				rules := []json.RawMessage{}
				if json.Unmarshal(value, &rules) != nil || len(rules) != 0 {
					openings = append(openings, name+" lets in "+string(value))
				}
			}
		case "AWS::EC2::Instance":
			groups, ok := refs(resource.Properties["SecurityGroupIds"])
			own := ok && 0 < len(groups) && !slices.ContainsFunc(groups, func(group string) bool {
				declared := template.Resources[group]
				return declared == nil || declared.Type != "AWS::EC2::SecurityGroup"
			})
			if !own {
				openings = append(openings, name+" is outside the template's own security groups")
			}
		}
	}
	slices.Sort(openings)
	return openings
}

// The stack's VM's state and instance type, and its volume's size.
func (self *FakeAws) Vm(stackId sidecar.Id) (string, string, int64, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	stack := self.stackWithLock(stackId)
	if stack == nil {
		return "", "", 0, false
	}
	instance, volume := self.instances[stack.instanceId], self.volumes[stack.volumeId]
	if instance == nil {
		return "", "", 0, false
	}
	size := int64(0)
	if volume != nil {
		size = volume.sizeGiB
	}
	return instance.state, instance.instanceType, size, true
}

// Every stack whose VM the account holds, running or stopped.
func (self *FakeAws) VmStacks() []sidecar.Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	stackIds := []sidecar.Id{}
	for _, stack := range self.stacks {
		if instance := self.instances[stack.instanceId]; instance != nil && instance.state != "terminated" {
			stackIds = append(stackIds, stack.stackId)
		}
	}
	return stackIds
}

// Whether the stack's volume and trust anchors are gone.
func (self *FakeAws) VolumeAndAnchorsGone(stackId sidecar.Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	stack := self.stackWithLock(stackId)
	if stack == nil || self.volumes[stack.volumeId] != nil {
		return false
	}
	for _, anchor := range self.anchors {
		if anchor.stackTag == stackId.String() {
			return false
		}
	}
	return true
}

// The trust anchors tagged with the stack, by ARN.
func (self *FakeAws) TrustAnchors(stackId sidecar.Id) []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	arns := []string{}
	for arn, anchor := range self.anchors {
		if anchor.stackTag == stackId.String() {
			arns = append(arns, arn)
		}
	}
	slices.Sort(arns)
	return arns
}

// The person deletes the stack's trust anchor for the device in the console: no new session from that device's key.
func (self *FakeAws) DeleteTrustAnchorInConsole(stackId sidecar.Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if stack := self.stackWithLock(stackId); stack != nil {
		delete(self.anchors, stack.anchorArn)
	}
}

// The person deletes the stack's role in the console: every session of it is refused from then on.
func (self *FakeAws) DeleteRoleInConsole(stackId sidecar.Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if stack := self.stackWithLock(stackId); stack != nil {
		delete(self.roles, stack.roleArn)
	}
}

// Answers request as its endpoint, or refuses a host that is none of the fake's.
func (self *FakeAws) roundTrip(request *http.Request) (*http.Response, error) {
	service, rest, ok := strings.Cut(request.URL.Host, ".")
	region, suffix, ok2 := strings.Cut(rest, ".")
	if !ok || !ok2 || suffix != fakeAwsHostSuffix || request.URL.Scheme != "https" || !fakeAwsRegionPattern.MatchString(region) {
		return nil, fmt.Errorf("dial %s: no such host", request.URL.Host)
	}
	body := []byte{}
	if request.Body != nil {
		read, err := io.ReadAll(io.LimitReader(request.Body, fakeAwsRequestMaxByteCount+1))
		request.Body.Close()
		if err != nil || len(read) > fakeAwsRequestMaxByteCount {
			return nil, errors.New("the request does not read")
		}
		body = read
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	switch service {
	case "ec2", "cloudformation", "iam":
		return self.queryWithLock(request, body, service, region), nil
	case "rolesanywhere":
		if request.Method == http.MethodPost && request.URL.Path == "/sessions" {
			return self.createSessionWithLock(request, body, region), nil
		}
		return self.rolesAnywhereWithLock(request, body, region), nil
	}
	return nil, fmt.Errorf("dial %s: no such host", request.URL.Host)
}

// An answer to request with status, its body content and the header's content type.
func fakeAwsResponse(request *http.Request, status int, contentType string, content string) *http.Response {
	header := http.Header{}
	header.Set("Content-Type", contentType)
	return &http.Response{
		StatusCode: status, Status: fmt.Sprintf("%d %s", status, http.StatusText(status)), Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header: header, Body: io.NopCloser(bytes.NewReader([]byte(content))), ContentLength: int64(len(content)), Request: request,
	}
}

// EC2's or CloudFormation's error answer with code.
func fakeAwsQueryError(request *http.Request, service string, status int, code string) *http.Response {
	if service == "ec2" {
		return fakeAwsResponse(request, status, "text/xml", `<?xml version="1.0" encoding="UTF-8"?><Response><Errors><Error><Code>`+code+
			`</Code><Message>synthetic refusal</Message></Error></Errors><RequestID>`+fakeAwsUuid()+`</RequestID></Response>`)
	}
	return fakeAwsResponse(request, status, "text/xml", `<ErrorResponse><Error><Type>Sender</Type><Code>`+code+
		`</Code><Message>synthetic refusal</Message></Error><RequestId>`+fakeAwsUuid()+`</RequestId></ErrorResponse>`)
}

// Roles Anywhere's error answer with code.
func fakeAwsJsonError(request *http.Request, status int, code string) *http.Response {
	response := fakeAwsResponse(request, status, "application/json", `{"message":"synthetic refusal"}`)
	response.Header.Set("X-Amzn-ErrorType", code)
	return response
}

// Keeps a call. The caller holds stateLock.
func (self *FakeAws) keepWithLock(call *FakeAwsCall) {
	self.calls = append(self.calls, call)
}

// One Query API call: the signature, then the action under the session's role.
func (self *FakeAws) queryWithLock(request *http.Request, body []byte, service string, region string) *http.Response {
	form, err := url.ParseQuery(string(body))
	call := &FakeAwsCall{Service: service, Action: form.Get("Action"), Region: region}
	defer self.keepWithLock(call)
	if err != nil || request.Method != http.MethodPost || request.URL.Path != "/" {
		call.Refused = "InvalidAction"
		return fakeAwsQueryError(request, service, http.StatusBadRequest, call.Refused)
	}
	role, status, code := self.verifyHmacWithLock(request, body, service, region)
	if role != nil {
		call.StackId = role.stackId
	}
	if code != "" {
		call.Refused = code
		return fakeAwsQueryError(request, service, status, code)
	}
	var answer string
	if service == "ec2" {
		answer, status, code = self.ec2WithLock(form, role, region, call)
	} else if service == "iam" {
		answer, status, code = self.iamWithLock(form, role, call)
	} else {
		answer, status, code = self.cloudFormationWithLock(form, role, region, call)
	}
	if code != "" {
		call.Refused = code
		return fakeAwsQueryError(request, service, status, code)
	}
	return fakeAwsResponse(request, http.StatusOK, "text/xml", answer)
}

// The instances or volumes form's filters select: the ur:stack tag's value and, where given, the id.
func fakeAwsFilter(form url.Values, idName string) (string, string, bool) {
	tag := ""
	for i := 1; form.Get(fmt.Sprintf("Filter.%d.Name", i)) != ""; i += 1 {
		if form.Get(fmt.Sprintf("Filter.%d.Name", i)) != "tag:"+fakeAwsStackTag {
			return "", "", false
		}
		tag = form.Get(fmt.Sprintf("Filter.%d.Value.1", i))
	}
	return tag, form.Get(idName), true
}

// An EC2 tag set holding the stack's tag.
func fakeAwsTagSet(tag string) string {
	return `<tagSet><item><key>` + fakeAwsStackTag + `</key><value>` + tag + `</value></item></tagSet>`
}

// The stateReason of an instance that has one.
func fakeAwsStateReason(instance *fakeAwsInstance) string {
	if instance.reasonCode == "" {
		return ""
	}
	return `<stateReason><code>` + instance.reasonCode + `</code><message>` + instance.reason + `</message></stateReason>`
}

// One EC2 action under role.
func (self *FakeAws) ec2WithLock(form url.Values, role *fakeAwsRole, region string, call *FakeAwsCall) (string, int, string) {
	action := form.Get("Action")
	switch action {
	case "DescribeInstances":
		tag, id, ok := fakeAwsFilter(form, "InstanceId.1")
		if !ok {
			return "", http.StatusBadRequest, "InvalidParameterValue"
		}
		items := ""
		for _, instance := range self.instances {
			if instance.region != region || (tag != "" && instance.stackTag != tag) || (id != "" && instance.id != id) {
				continue
			}
			if instance.state == "stopping" {
				if instance.stopReads -= 1; instance.stopReads < 0 {
					instance.state = "stopped"
				}
			}
			items += `<item><reservationId>r-` + fakeAwsHex(9)[:17] + `</reservationId><instancesSet><item><instanceId>` + instance.id +
				`</instanceId><instanceState><name>` + instance.state + `</name></instanceState><instanceType>` + instance.instanceType +
				`</instanceType><placement><availabilityZone>` + instance.region + `a</availabilityZone></placement>` +
				fakeAwsStateReason(instance) + self.tagSetWithLock(instance.id, instance.stackTag) + `</item></instancesSet></item>`
		}
		return `<DescribeInstancesResponse><reservationSet>` + items + `</reservationSet></DescribeInstancesResponse>`, http.StatusOK, ""
	case "DescribeInstanceAttribute":
		// EC2 scopes no Describe call, so the role reads any instance's
		instance := self.instances[form.Get("InstanceId")]
		call.Resource = form.Get("InstanceId")
		if instance == nil || instance.region != region {
			return "", http.StatusBadRequest, "InvalidInstanceID.NotFound"
		}
		if form.Get("Attribute") != "userData" {
			return "", http.StatusBadRequest, "InvalidParameterValue"
		}
		return `<DescribeInstanceAttributeResponse><instanceId>` + instance.id + `</instanceId><userData><value>` +
			base64.StdEncoding.EncodeToString([]byte(instance.userData)) + `</value></userData></DescribeInstanceAttributeResponse>`, http.StatusOK, ""
	case "DescribeVolumes":
		tag, id, ok := fakeAwsFilter(form, "VolumeId.1")
		if !ok {
			return "", http.StatusBadRequest, "InvalidParameterValue"
		}
		items := ""
		for _, volume := range self.volumes {
			if volume.region != region || (tag != "" && volume.stackTag != tag) || (id != "" && volume.id != id) {
				continue
			}
			items += `<item><volumeId>` + volume.id + `</volumeId><size>` + strconv.FormatInt(volume.sizeGiB, 10) + `</size>` +
				self.tagSetWithLock(volume.id, volume.stackTag) + `</item>`
		}
		return `<DescribeVolumesResponse><volumeSet>` + items + `</volumeSet></DescribeVolumesResponse>`, http.StatusOK, ""
	case "StartInstances", "StopInstances", "TerminateInstances", "GetConsoleOutput", "ModifyInstanceAttribute":
		id := form.Get("InstanceId.1")
		if action == "GetConsoleOutput" || action == "ModifyInstanceAttribute" {
			id = form.Get("InstanceId")
		}
		call.Resource = id
		instance := self.instances[id]
		if instance == nil || instance.region != region {
			return "", http.StatusBadRequest, "InvalidInstanceID.NotFound"
		}
		if code := self.authorizeInstanceWithLock(role, instance, form); code != "" {
			return "", http.StatusForbidden, code
		}
		return self.instanceActWithLock(action, instance, form)
	case "ModifyVolume", "DeleteVolume":
		id := form.Get("VolumeId")
		call.Resource = id
		volume := self.volumes[id]
		if volume == nil || volume.region != region {
			return "", http.StatusBadRequest, "InvalidVolume.NotFound"
		}
		if volume.stackTag != role.stackId.String() {
			return "", http.StatusForbidden, "UnauthorizedOperation"
		}
		if action == "DeleteVolume" {
			if volume.attached {
				return "", http.StatusBadRequest, "VolumeInUse"
			}
			delete(self.volumes, id)
			return `<DeleteVolumeResponse><return>true</return></DeleteVolumeResponse>`, http.StatusOK, ""
		}
		size, err := strconv.ParseInt(form.Get("Size"), 10, 64)
		if err != nil || size < volume.sizeGiB {
			return "", http.StatusBadRequest, "InvalidParameterValue"
		}
		volume.sizeGiB = size
		return `<ModifyVolumeResponse><volumeModification><volumeId>` + id + `</volumeId><targetSize>` +
			strconv.FormatInt(size, 10) + `</targetSize></volumeModification></ModifyVolumeResponse>`, http.StatusOK, ""
	}
	return "", http.StatusForbidden, "UnauthorizedOperation"
}

// One instance action, authorized.
func (self *FakeAws) instanceActWithLock(action string, instance *fakeAwsInstance, form url.Values) (string, int, string) {
	switch action {
	case "GetConsoleOutput":
		console := instance.console[max(0, len(instance.console)-fakeAwsConsoleMaxByteCount):]
		return `<GetConsoleOutputResponse><instanceId>` + instance.id + `</instanceId><output>` +
			base64.StdEncoding.EncodeToString(console) + `</output></GetConsoleOutputResponse>`, http.StatusOK, ""
	case "ModifyInstanceAttribute":
		if instance.state != "stopped" {
			return "", http.StatusBadRequest, "IncorrectInstanceState"
		}
		if instanceType := form.Get("InstanceType.Value"); instanceType != "" {
			instance.instanceType = instanceType
		}
		if userData := form.Get("UserData.Value"); userData != "" {
			decoded, err := base64.StdEncoding.DecodeString(userData)
			if err != nil {
				return "", http.StatusBadRequest, "InvalidParameterValue"
			}
			instance.userData = string(decoded)
		}
		return `<ModifyInstanceAttributeResponse><return>true</return></ModifyInstanceAttributeResponse>`, http.StatusOK, ""
	case "StartInstances":
		if instance.state != "stopped" && instance.state != "running" {
			return "", http.StatusBadRequest, "IncorrectInstanceState"
		}
		if instance.state == "stopped" && self.blocked {
			return "", http.StatusForbidden, "Blocked"
		}
		if instance.state == "stopped" && self.quotaSpent {
			return "", http.StatusBadRequest, "VcpuLimitExceeded"
		}
		if instance.state == "stopped" && self.onVmStart != nil {
			instance.console = append(instance.console, self.onVmStart(instance.userData)...)
		}
		instance.state, instance.reasonCode, instance.reason = "running", "", ""
	case "StopInstances":
		if instance.state == "terminated" {
			return "", http.StatusBadRequest, "IncorrectInstanceState"
		}
		instance.state, instance.stopReads = "stopped", 0
		if 0 < self.stopReads {
			instance.state, instance.stopReads = "stopping", self.stopReads
		}
		instance.reasonCode, instance.reason = "Client.UserInitiatedShutdown", "Client.UserInitiatedShutdown: User initiated shutdown"
	case "TerminateInstances":
		instance.state = "terminated"
		for _, volume := range self.volumes {
			if volume.stackTag == instance.stackTag {
				volume.attached = false
			}
		}
	}
	return `<` + action + `Response><instancesSet><item><instanceId>` + instance.id + `</instanceId><currentState><name>` +
		instance.state + `</name></currentState></item></instancesSet></` + action + `Response>`, http.StatusOK, ""
}

// One CloudFormation action under role: DescribeStacks on the role's own stack alone.
func (self *FakeAws) cloudFormationWithLock(form url.Values, role *fakeAwsRole, region string, call *FakeAwsCall) (string, int, string) {
	name := form.Get("StackName")
	call.Resource = name
	if answer, status, code, ok := self.cloudFormationEraseWithLock(form, role, region); ok {
		return answer, status, code
	}
	if form.Get("Action") != "DescribeStacks" {
		return "", http.StatusForbidden, "AccessDenied"
	}
	if name != role.stackName {
		return "", http.StatusForbidden, "AccessDenied"
	}
	stack := self.stacks[name]
	if stack == nil || stack.region != region || stack.status == "DELETE_COMPLETE" {
		return "", http.StatusBadRequest, "ValidationError"
	}
	return fakeAwsDescribedStack(stack), http.StatusOK, ""
}

// DescribeStacks's answer of stack.
func fakeAwsDescribedStack(stack *fakeAwsStack) string {
	return `<DescribeStacksResponse><DescribeStacksResult><Stacks><member><StackName>` + stack.name + `</StackName><StackId>` +
		stack.arn + `</StackId><StackStatus>` + stack.status + `</StackStatus><CreationTime>` + stack.created.UTC().Format(time.RFC3339) + `</CreationTime></member></Stacks></DescribeStacksResult></DescribeStacksResponse>`
}

// One Roles Anywhere trust anchor call under the session's role.
func (self *FakeAws) rolesAnywhereWithLock(request *http.Request, body []byte, region string) *http.Response {
	call := &FakeAwsCall{Service: "rolesanywhere", Region: region, Action: request.Method + " " + request.URL.Path}
	defer self.keepWithLock(call)
	role, status, code := self.verifyHmacWithLock(request, body, "rolesanywhere", region)
	if role != nil {
		call.StackId = role.stackId
	}
	if code != "" {
		call.Refused = code
		return fakeAwsJsonError(request, status, code)
	}
	switch {
	case request.Method == http.MethodPost && request.URL.Path == "/trustanchors":
		call.Action = "CreateTrustAnchor"
		return self.createTrustAnchorWithLock(request, body, role, region, call)
	case strings.HasPrefix(request.URL.Path, "/trustanchor/") && (request.Method == http.MethodGet || request.Method == http.MethodDelete):
		call.Action = map[string]string{http.MethodGet: "GetTrustAnchor", http.MethodDelete: "DeleteTrustAnchor"}[request.Method]
		id := strings.TrimPrefix(request.URL.Path, "/trustanchor/")
		var anchor *fakeAwsAnchor
		for _, candidate := range self.anchors {
			if candidate.id == id && candidate.region == region {
				anchor = candidate
			}
		}
		if anchor == nil {
			call.Refused = "ResourceNotFoundException"
			return fakeAwsJsonError(request, http.StatusNotFound, call.Refused)
		}
		call.Resource = anchor.arn
		if role.anchorTagConditioned && anchor.stackTag != role.stackId.String() {
			call.Refused = "AccessDeniedException"
			return fakeAwsJsonError(request, http.StatusForbidden, call.Refused)
		}
		if request.Method == http.MethodDelete {
			delete(self.anchors, anchor.arn)
		}
		return fakeAwsResponse(request, http.StatusOK, "application/json", fakeAwsAnchorJson(anchor))
	}
	call.Refused = "AccessDeniedException"
	return fakeAwsJsonError(request, http.StatusForbidden, call.Refused)
}

// Creates a trust anchor from body, refused without the stack's tag where the role conditions it.
func (self *FakeAws) createTrustAnchorWithLock(request *http.Request, body []byte, role *fakeAwsRole, region string, call *FakeAwsCall) *http.Response {
	asked := struct {
		Name    string `json:"name"`
		Enabled bool   `json:"enabled"`
		Source  struct {
			SourceType string `json:"sourceType"`
			SourceData struct {
				X509CertificateData string `json:"x509CertificateData"`
			} `json:"sourceData"`
		} `json:"source"`
		Tags []struct {
			Key   string `json:"key"`
			Value string `json:"value"`
		} `json:"tags"`
	}{}
	if err := json.Unmarshal(body, &asked); err != nil || asked.Name == "" || asked.Source.SourceType != "CERTIFICATE_BUNDLE" {
		call.Refused = "ValidationException"
		return fakeAwsJsonError(request, http.StatusBadRequest, call.Refused)
	}
	tag := ""
	for _, pair := range asked.Tags {
		if pair.Key == fakeAwsStackTag {
			tag = pair.Value
		}
	}
	if role.anchorTagConditioned && (len(asked.Tags) != 1 || tag != role.stackId.String()) {
		call.Refused = "AccessDeniedException"
		return fakeAwsJsonError(request, http.StatusForbidden, call.Refused)
	}
	der, err := fakeAwsOneCertificate(asked.Source.SourceData.X509CertificateData)
	if err != nil {
		call.Refused = "ValidationException"
		return fakeAwsJsonError(request, http.StatusBadRequest, call.Refused)
	}
	id := fakeAwsUuid()
	anchor := &fakeAwsAnchor{
		arn: "arn:aws:rolesanywhere:" + region + ":" + fakeAwsAccount + ":trust-anchor/" + id, id: id, region: region,
		name: asked.Name, stackTag: tag, certificateDer: der, enabled: asked.Enabled,
	}
	self.anchors[anchor.arn] = anchor
	call.Resource = anchor.arn
	return fakeAwsResponse(request, http.StatusCreated, "application/json", fakeAwsAnchorJson(anchor))
}

// The one certificate a PEM bundle holds.
func fakeAwsOneCertificate(bundle string) ([]byte, error) {
	block, rest := fakeAwsPemDecode(bundle)
	if block == nil || len(strings.TrimSpace(rest)) != 0 {
		return nil, errors.New("not one certificate")
	}
	if _, err := x509.ParseCertificate(block); err != nil {
		return nil, err
	}
	return block, nil
}

// The DER of the first CERTIFICATE block in text, and what follows it.
func fakeAwsPemDecode(text string) ([]byte, string) {
	const begin, end = "-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----"
	start := strings.Index(text, begin)
	stop := strings.Index(text, end)
	if start != 0 || stop < start {
		return nil, text
	}
	der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(text[len(begin):stop]), ""))
	if err != nil {
		return nil, text
	}
	return der, text[stop+len(end):]
}

// A trust anchor as Roles Anywhere answers it.
func fakeAwsAnchorJson(anchor *fakeAwsAnchor) string {
	certificatePem := "-----BEGIN CERTIFICATE-----\n" + base64.StdEncoding.EncodeToString(anchor.certificateDer) + "\n-----END CERTIFICATE-----\n"
	encoded, err := json.Marshal(map[string]any{"trustAnchor": map[string]any{
		"trustAnchorArn": anchor.arn, "trustAnchorId": anchor.id, "name": anchor.name, "enabled": anchor.enabled,
		"source": map[string]any{"sourceType": "CERTIFICATE_BUNDLE", "sourceData": map[string]string{"x509CertificateData": certificatePem}},
	}})
	if err != nil {
		panic(err)
	}
	return string(encoded)
}
