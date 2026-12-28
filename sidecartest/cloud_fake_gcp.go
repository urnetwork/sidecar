//go:build !sidecar_http && (!js || sidecar_page) && !ios_extension

// A fake of the Google Cloud REST APIs the wizard's GCP adapter calls (§22.4, owner decision 817, STORAGE-814 T66):
// one project in memory on the test's clock, reached through Transport, or MtlsTransport for the STS's mTLS endpoint,
// at the hosts EndpointUrls names, each a service of its own under .gcp.example. It names no real project, account or
// endpoint, and it is not a recording of Google's answers (D-TEST-21's recordings need a test account): each API
// answers in the shape Google documents, enough of it for the adapter, and refuses what Google would refuse that the
// adapter's checks depend on.
//
//	compute    networks, subnetworks, firewalls, disks and instances, insert, get, the aggregated list filtered by
//	           one label, start, stop, setMachineType (stopped alone), setMetadata (the fingerprint read), attachDisk
//	           and detachDisk (a disk is one VM's at a time), resize (never smaller), delete, setIamPolicy on an
//	           instance or disk, and the serial port read from an offset,
//	           paged and keeping only the latest bytes as Compute Engine does; operations answer DONE, or RUNNING for
//	           as many reads as SetOperationReads says; an insert's names the id of what it made, and a disk says which
//	           VMs it is attached to and when it was last attached and taken off, or what SetDiskField says in its place
//	project    Resource Manager's get, search and the project's IAM policy (version 3, its etag checked); Service
//	           Usage's batchEnable; Cloud Billing's billingInfo
//	sign-in    Google's authorize step as Approve or Deny stand for the person, and its token endpoint checking the
//	           code once, the PKCE S256 verifier, the redirect and the client; a token revoked there ends every token
//	           that the person's sign-ins gave, as Google does for all clients of a project
//
// The IAM half is cloud_fake_gcp_iam.go: service accounts, custom roles, the pool and its X.509 providers, the STS
// exchange, impersonation, and the check that refuses every call a token's principal holds no permission for. Every
// call is kept (Calls) with the principal it carried, never the token. Safe for concurrent use.

package sidecartest

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
)

// The fake's issuer, which its redirects name in iss.
const FakeGcpOauthIssuer = "https://accounts.gcp.example"

// Whose account the fake's sign-ins are of, by default.
const FakeGcpPerson = "sam@gcp.example"

// The scope the fake grants when the person approves.
const fakeGcpCloudPlatformScope = "https://www.googleapis.com/auth/cloud-platform"

// What a FakeGcp holds: the project, the OAuth client its token endpoint takes, and the clock its tokens lapse on.
type FakeGcpArgs struct {
	Project       string
	ProjectNumber string
	OauthClientId string
	// The client of the type for web applications and its one redirect, "" for none. Its code is asked for with its secret,
	// which no page has, so only response_type token works for one.
	OauthBrowserClientId string
	BrowserRedirectUri   string
	Clock                sidecar.Clock
	// The most serial port bytes one read answers, and the most the port keeps, the older dropped. Zero is 1 MiB, as
	// Compute Engine's.
	SerialPageByteCount int
	SerialKeepByteCount int
}

// One call the fake answered or refused: the service, the method, the path without its query, the principal the call
// carried (owner, service_account:<email>, federated:<pool>, mtls or none) and the status answered.
type FakeGcpCall struct {
	Service   string
	Method    string
	Path      string
	Principal string
	Status    int
}

// A token's principal.
type fakeGcpPrincipal struct {
	// owner (the person's sign-in), service_account or federated
	kind string
	// the service account's email, or the federated principal's pool and subject
	email     string
	pool      string
	subject   string
	expiresAt time.Time
	revoked   bool
}

// The principal's name in a call record.
func (self *fakeGcpPrincipal) name() string {
	switch self.kind {
	case "service_account":
		return "service_account:" + self.email
	case "federated":
		return "federated:" + self.pool
	}
	return self.kind
}

// One VM the fake holds.
type fakeGcpInstance struct {
	body   map[string]any
	zone   string
	status string
	// Google's explanation of the status, "" for none
	statusMessage string
	created       time.Time
	machineType   string
	labels        map[string]string
	metadata      []map[string]string
	fingerprint   string
	policy        []fakeGcpBinding
	serial        []byte
	// the port's offset of serial's first byte, past what it dropped
	serialStart int64
}

// One disk the fake holds.
type fakeGcpDisk struct {
	id     string
	zone   string
	sizeGb int64
	labels map[string]string
	policy []fakeGcpBinding
	// when it was last attached to a VM and taken off one, zero for never
	attachedAt time.Time
	detachedAt time.Time
	// what its answer says beside or in place of all this
	fields map[string]any
}

// What an operation says of the resource it works on.
type fakeGcpTarget struct {
	operationType string
	id            string
}

// One authorization code the fake issued: what the token endpoint checks it against.
type fakeGcpCode struct {
	challenge   string
	redirectUri string
	offline     bool
}

// A Google Cloud project in memory (the file's comment). Its zero value is not usable: NewFakeGcp makes one.
type FakeGcp struct {
	args *FakeGcpArgs

	stateLock    sync.Mutex
	calls        []FakeGcpCall
	tokens       map[string]*fakeGcpPrincipal
	codes        map[string]*fakeGcpCode
	grantedScope string
	// SetPerson's
	person           string
	isPersonVerified bool
	services         map[string]bool
	networks         map[string]map[string]any
	subnetworks      map[string]map[string]any
	firewalls        map[string]bool
	disks            map[string]*fakeGcpDisk
	instances        map[string]*fakeGcpInstance
	operationReads   int
	operations       map[string]int
	targets          map[string]fakeGcpTarget
	// the error code each failed operation ends with
	operationErrors map[string]string
	quotaSpent      bool
	// the calls whose answers are lost, nil for none
	losesAnswer   func(call FakeGcpCall) bool
	projectPolicy []fakeGcpBinding
	policyEtag    int
	billing       bool
	catalogPages  []string
	iam           *fakeGcpIam
	// what each VM inserted writes to its serial port as it boots, "" for nothing
	bootSerial string
	// how many more changes the project takes before it answers none, where cutsOff
	cutsOff     bool
	changesLeft int
	// whether Compute Engine and IAM answer only once they are enabled
	needsServices bool
	// the revocations answered 200, and closed at the next one
	revocations int
	revoked     chan struct{}
	// what a VM writes to its serial port as it boots, given its metadata; nil for nothing
	onVmStart func(instance string, metadata map[string]string) string
}

// A project per args, on its clock.
func NewFakeGcp(args *FakeGcpArgs) *FakeGcp {
	copied := *args
	if copied.SerialPageByteCount <= 0 {
		copied.SerialPageByteCount = 1024 * 1024
	}
	if copied.SerialKeepByteCount <= 0 {
		copied.SerialKeepByteCount = 1024 * 1024
	}
	return &FakeGcp{
		args:         &copied,
		tokens:       map[string]*fakeGcpPrincipal{},
		revoked:      make(chan struct{}),
		codes:        map[string]*fakeGcpCode{},
		grantedScope: fakeGcpCloudPlatformScope,
		person:       FakeGcpPerson, isPersonVerified: true,
		services:        map[string]bool{},
		networks:        map[string]map[string]any{},
		subnetworks:     map[string]map[string]any{},
		firewalls:       map[string]bool{},
		disks:           map[string]*fakeGcpDisk{},
		instances:       map[string]*fakeGcpInstance{},
		operations:      map[string]int{},
		targets:         map[string]fakeGcpTarget{},
		operationErrors: map[string]string{},
		billing:         true,
		iam:             newFakeGcpIam(),
	}
}

// Each service's endpoint, as the offer's EndpointUrls takes them (CloudSettings.Clouds[CloudGcp]).
func (self *FakeGcp) EndpointUrls() map[string]string {
	urls := map[string]string{}
	for host, service := range fakeGcpHosts {
		urls[service] = "https://" + host
	}
	return urls
}

// The hosts the fake answers, each standing for one of Google's services.
var fakeGcpHosts = map[string]string{
	"compute.gcp.example":              sidecar.CloudGcpServiceCompute,
	"iam.gcp.example":                  sidecar.CloudGcpServiceIam,
	"sts.mtls.gcp.example":             sidecar.CloudGcpServiceSts,
	"iamcredentials.gcp.example":       sidecar.CloudGcpServiceIamCredentials,
	"cloudbilling.gcp.example":         sidecar.CloudGcpServiceCloudBilling,
	"serviceusage.gcp.example":         sidecar.CloudGcpServiceServiceUsage,
	"cloudresourcemanager.gcp.example": sidecar.CloudGcpServiceResourceManager,
	"accounts.gcp.example":             sidecar.CloudGcpServiceOauthAuthorize,
	"oauth2.gcp.example":               sidecar.CloudGcpServiceOauthToken,
	"openidconnect.gcp.example":        sidecar.CloudGcpServiceOpenidConnect,
}

// The round tripper the adapter's REST calls go through: no client certificate.
func (self *FakeGcp) Transport() http.RoundTripper {
	return fakeGcpTransport(func(request *http.Request) (*http.Response, error) {
		return self.roundTrip(request, nil)
	})
}

// A round tripper presenting certificate, as an mTLS handshake would: the fake checks the certificate's key signs a
// challenge, as TLS's CertificateVerify proves possession, before the STS reads the chain.
func (self *FakeGcp) MtlsTransport(certificate *tls.Certificate) http.RoundTripper {
	return fakeGcpTransport(func(request *http.Request) (*http.Response, error) {
		chain, err := fakeGcpPresented(certificate)
		if err != nil {
			return nil, err
		}
		return self.roundTrip(request, chain)
	})
}

// The fake behind a TLS server, which has a client's certificate as its handshake proved it.
func (self *FakeGcp) ServeHTTP(w http.ResponseWriter, request *http.Request) {
	asked := request.Clone(request.Context())
	asked.URL.Scheme, asked.URL.Host = "https", request.Host
	var chain [][]byte
	if request.TLS != nil {
		for _, certificate := range request.TLS.PeerCertificates {
			chain = append(chain, certificate.Raw)
		}
	}
	response, err := self.roundTrip(asked, chain)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer response.Body.Close()
	maps.Copy(w.Header(), response.Header)
	w.WriteHeader(response.StatusCode)
	_, _ = io.Copy(w, response.Body)
}

// A RoundTripper of a function.
type fakeGcpTransport func(*http.Request) (*http.Response, error)

// Calls the function.
func (self fakeGcpTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return self(request)
}

// A setup token for the person who owns the project, as a sign-in would give, living an hour.
func (self *FakeGcp) OwnerToken() string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.issueWithLock(&fakeGcpPrincipal{kind: "owner", expiresAt: self.args.Clock.Now().Add(time.Hour)})
}

// A fresh token for principal.
func (self *FakeGcp) issueWithLock(principal *fakeGcpPrincipal) string {
	value := make([]byte, 24)
	rand.Read(value)
	token := "ya29.fake-" + base64.RawURLEncoding.EncodeToString(value)
	self.tokens[token] = principal
	return token
}

// Every call so far, oldest first.
func (self *FakeGcp) Calls() []FakeGcpCall {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.calls)
}

// Every token the fake issued, for a check that none reached a place it must not.
func (self *FakeGcp) IssuedTokens() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	tokens := []string{}
	for token := range self.tokens {
		tokens = append(tokens, token)
	}
	sort.Strings(tokens)
	return tokens
}

// Each operation the fake starts answers RUNNING for reads reads before DONE.
func (self *FakeGcp) SetOperationReads(reads int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.operationReads = reads
}

// A disk of name in zone with nothing on it, as one that was there before the stack is.
func (self *FakeGcp) AddDisk(zone string, name string, sizeGb int64, labels map[string]string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.disks[name] = &fakeGcpDisk{id: fakeGcpResourceId(), zone: zone, sizeGb: sizeGb, labels: labels}
}

// The disk's own id, "" where the fake holds none of the name.
func (self *FakeGcp) DiskId(name string) string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if disk := self.disks[name]; disk != nil {
		return disk.id
	}
	return ""
}

// The disk answers value for field from now on, nil to answer the fake's own again.
func (self *FakeGcp) SetDiskField(name string, field string, value any) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	disk := self.disks[name]
	if disk == nil {
		return fmt.Errorf("fake gcp holds no disk %s", name)
	}
	if disk.fields == nil {
		disk.fields = map[string]any{}
	}
	disk.fields[field] = value
	if value == nil {
		delete(disk.fields, field)
	}
	return nil
}

// A resource's id as Compute Engine gives one: a decimal number, never given twice.
func fakeGcpResourceId() string {
	value := make([]byte, 8)
	rand.Read(value)
	return strconv.FormatUint(binary.BigEndian.Uint64(value)|1<<62, 10)
}

// The scope the token endpoint grants, as granular consent would narrow it.
func (self *FakeGcp) SetGrantedScope(scope string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.grantedScope = scope
}

// Whose account the sign-ins after it are of, and whether Google has confirmed the address; "" withholds it, as a person may.
func (self *FakeGcp) SetPerson(email string, isVerified bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.person, self.isPersonVerified = email, isVerified
}

// The project takes changes more changes and refuses every later one as unavailable, as for a device that is cut off in
// the middle of its work. Below zero it takes them all again.
func (self *FakeGcp) CutOffAfter(changes int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.cutsOff, self.changesLeft = 0 <= changes, changes
}

// Compute Engine and IAM refuse every call until batchEnable turned them on, as in a new project.
func (self *FakeGcp) NeedServices() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.needsServices = true
}

// Whether the call is to a service that isn't turned on.
func (self *FakeGcp) isOffWithLock(call *fakeGcpRequest) bool {
	return self.needsServices && (call.service == sidecar.CloudGcpServiceCompute || call.service == sidecar.CloudGcpServiceIam) &&
		!self.services[call.service+".googleapis.com"]
}

// Whether the call is a change that the cut-off keeps from the project.
func (self *FakeGcp) cutWithLock(call *fakeGcpRequest) bool {
	switch call.service {
	case sidecar.CloudGcpServiceOauthToken, sidecar.CloudGcpServiceSts, sidecar.CloudGcpServiceIamCredentials:
		return false
	}
	if !self.cutsOff || call.method == http.MethodGet || strings.HasSuffix(call.path, ":getIamPolicy") {
		return false
	}
	self.changesLeft -= 1
	return self.changesLeft < 0
}

// Whether billing is on for the project.
func (self *FakeGcp) SetBilling(enabled bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.billing = enabled
}

// What Google says of a VM it stopped with the project's billing.
const FakeGcpBillingStop = "The instance was stopped because billing is disabled for the project."

// The project's billing lapses: Google stops each running VM, saying why, and starts and inserts none until
// SetBilling(true).
func (self *FakeGcp) StopForBilling() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.billing = false
	for _, vm := range self.instances {
		if vm.status == "RUNNING" {
			vm.status, vm.statusMessage = "TERMINATED", FakeGcpBillingStop
		}
	}
}

// Whether the project's quota of vCPUs is spent: a VM's insert then starts an operation that ends QUOTA_EXCEEDED, as
// Compute Engine's does, and makes no VM.
func (self *FakeGcp) SetQuotaSpent(spent bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.quotaSpent = spent
}

// Every call loses matches takes effect and its answer never arrives, as for an app killed while Google worked; nil
// loses none.
func (self *FakeGcp) LoseAnswers(loses func(call FakeGcpCall) bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.losesAnswer = loses
}

// Each VM inserted from now on writes text to its serial port 1 as it boots, as a VM that read its invite and enrolled
// writes its boot line; "" writes nothing.
func (self *FakeGcp) SetBootSerial(text string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.bootSerial = text
}

// Each VM that starts from now on, inserted or started again, writes what onVmStart answers for its name and metadata to
// its serial port 1. The fake is locked meanwhile, so onVmStart calls none of its methods.
func (self *FakeGcp) OnVmStart(onVmStart func(instance string, metadata map[string]string) string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.onVmStart = onVmStart
}

// The VM writes text to its serial port 1, which keeps its latest SerialKeepByteCount bytes.
func (self *FakeGcp) WriteSerial(instance string, text string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	vm, ok := self.instances[instance]
	if !ok {
		return errors.New("no such instance")
	}
	vm.serial = append(vm.serial, text...)
	if drop := len(vm.serial) - self.args.SerialKeepByteCount; 0 < drop {
		vm.serial = slices.Clone(vm.serial[drop:])
		vm.serialStart += int64(drop)
	}
	return nil
}

// The body the VM was inserted with, decoded, and its state; nil where the fake holds no such VM.
func (self *FakeGcp) Instance(name string) (map[string]any, string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	vm, ok := self.instances[name]
	if !ok {
		return nil, ""
	}
	data, _ := json.Marshal(vm.body)
	body := map[string]any{}
	json.Unmarshal(data, &body)
	return body, vm.status
}

// Deletes the VM alone, as its owner does in the console.
func (self *FakeGcp) DeleteInstance(name string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.instances, name)
}

// The VM's metadata items now, by key.
func (self *FakeGcp) InstanceMetadata(name string) map[string]string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	items := map[string]string{}
	if vm, ok := self.instances[name]; ok {
		for _, item := range vm.metadata {
			items[item["key"]] = item["value"]
		}
	}
	return items
}

// The body the network or subnetwork was inserted with; nil where there is none.
func (self *FakeGcp) Network(name string) map[string]any {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.networks[name]
}

// Every resource the project holds, as kind:name, sorted: what a create made and a delete left.
func (self *FakeGcp) Resources() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	resources := []string{}
	add := func(kind string, names []string) {
		for _, name := range names {
			resources = append(resources, kind+":"+name)
		}
	}
	keys := func(m any) []string {
		names := []string{}
		switch typed := m.(type) {
		case map[string]map[string]any:
			for name := range typed {
				names = append(names, name)
			}
		case map[string]bool:
			for name := range typed {
				names = append(names, name)
			}
		case map[string]*fakeGcpDisk:
			for name := range typed {
				names = append(names, name)
			}
		case map[string]*fakeGcpInstance:
			for name := range typed {
				names = append(names, name)
			}
		}
		return names
	}
	add("network", keys(self.networks))
	add("subnetwork", keys(self.subnetworks))
	add("firewall", keys(self.firewalls))
	add("disk", keys(self.disks))
	add("instance", keys(self.instances))
	resources = append(resources, self.iam.resourcesWithLock()...)
	for _, binding := range self.projectPolicy {
		for _, member := range binding.Members {
			resources = append(resources, "project_binding:"+binding.Role+"="+member)
		}
	}
	sort.Strings(resources)
	return resources
}

// The project's IAM bindings now.
func (self *FakeGcp) ProjectPolicy() []FakeGcpBinding {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	bindings := []FakeGcpBinding{}
	for _, binding := range self.projectPolicy {
		bindings = append(bindings, binding.export())
	}
	return bindings
}

// The person approves the sign-in authorizationUrl asks for: its client and scope checked, a code issued, and the
// redirect the browser would follow answered.
func (self *FakeGcp) Approve(authorizationUrl string) (string, error) {
	parsed, err := url.Parse(authorizationUrl)
	if err != nil {
		return "", err
	}
	query := parsed.Query()
	switch {
	case parsed.Host != "accounts.gcp.example" || parsed.Path != "/o/oauth2/v2/auth":
		return "", errors.New("not the fake's authorize endpoint")
	case query.Get("response_type") == "token":
		return self.approveToken(query)
	case query.Get("client_id") != self.args.OauthClientId:
		return "", errors.New("not the fake's client")
	case query.Get("response_type") != "code" || query.Get("code_challenge_method") != "S256" ||
		query.Get("code_challenge") == "" || query.Get("state") == "":
		return "", errors.New("not an S256 code request")
	case query.Get("scope") != fakeGcpCloudPlatformScope:
		return "", errors.New("not the cloud-platform scope")
	}
	redirect, err := url.Parse(query.Get("redirect_uri"))
	if err != nil || redirect.Scheme == "" {
		return "", errors.New("no redirect")
	}
	value := make([]byte, 16)
	rand.Read(value)
	code := "4/fake-" + hex.EncodeToString(value)
	self.stateLock.Lock()
	self.codes[code] = &fakeGcpCode{
		challenge:   query.Get("code_challenge"),
		redirectUri: query.Get("redirect_uri"),
		offline:     query.Get("access_type") == "offline",
	}
	self.stateLock.Unlock()
	answer := url.Values{}
	answer.Set("state", query.Get("state"))
	answer.Set("code", code)
	answer.Set("iss", FakeGcpOauthIssuer)
	answer.Set("scope", fakeGcpCloudPlatformScope)
	redirect.RawQuery = answer.Encode()
	return redirect.String(), nil
}

// A web application's sign-in without a server: the token itself comes in the redirect's fragment.
func (self *FakeGcp) approveToken(query url.Values) (string, error) {
	switch {
	case self.args.OauthBrowserClientId == "" || query.Get("client_id") != self.args.OauthBrowserClientId:
		return "", errors.New("not the fake's client for a web application")
	case query.Get("redirect_uri") != self.args.BrowserRedirectUri:
		return "", errors.New("redirect_uri_mismatch")
	case query.Get("state") == "" || query.Has("access_type") || query.Has("code_challenge"):
		return "", errors.New("not a token request")
	case query.Get("scope") != "openid email "+fakeGcpCloudPlatformScope:
		return "", errors.New("not the scopes of a page's sign-in")
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	answer := url.Values{}
	answer.Set("state", query.Get("state"))
	answer.Set("access_token", self.issueWithLock(&fakeGcpPrincipal{kind: "owner", expiresAt: self.args.Clock.Now().Add(time.Hour)}))
	answer.Set("token_type", "Bearer")
	answer.Set("expires_in", "3599")
	answer.Set("scope", self.grantedScope)
	return self.args.BrowserRedirectUri + "#" + answer.Encode(), nil
}

// The person declines: the redirect carries access_denied.
func (self *FakeGcp) Deny(authorizationUrl string) (string, error) {
	parsed, err := url.Parse(authorizationUrl)
	if err != nil {
		return "", err
	}
	query := parsed.Query()
	redirect, err := url.Parse(query.Get("redirect_uri"))
	if err != nil {
		return "", err
	}
	answer := url.Values{}
	answer.Set("state", query.Get("state"))
	answer.Set("error", "access_denied")
	if query.Get("response_type") == "token" {
		return query.Get("redirect_uri") + "#" + answer.Encode(), nil
	}
	answer.Set("iss", FakeGcpOauthIssuer)
	redirect.RawQuery = answer.Encode()
	return redirect.String(), nil
}

// A JSON answer.
func fakeGcpAnswer(request *http.Request, status int, value any) *http.Response {
	data, _ := json.Marshal(value)
	return &http.Response{
		StatusCode:    status,
		Status:        strconv.Itoa(status) + " " + http.StatusText(status),
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        http.Header{"Content-Type": {"application/json"}},
		Body:          io.NopCloser(bytes.NewReader(data)),
		ContentLength: int64(len(data)),
		Request:       request,
	}
}

// Google's error body for status and code.
func fakeGcpError(request *http.Request, status int, code string) *http.Response {
	return fakeGcpAnswer(request, status, map[string]any{"error": map[string]any{
		"code": status, "status": code, "message": "fake: " + strings.ToLower(code),
	}})
}

// Google's error body for a call into a project whose billing is off: PERMISSION_DENIED with an ErrorInfo naming it.
func fakeGcpBillingError(request *http.Request) *http.Response {
	return fakeGcpAnswer(request, http.StatusForbidden, map[string]any{"error": map[string]any{
		"code": http.StatusForbidden, "status": "PERMISSION_DENIED", "message": "fake: billing is disabled",
		"details": []any{map[string]any{"@type": "type.googleapis.com/google.rpc.ErrorInfo", "reason": "BILLING_DISABLED", "domain": "googleapis.com"}},
	}})
}

// One request: its host's service, the principal its bearer names, the handler's answer, and the call kept.
func (self *FakeGcp) roundTrip(request *http.Request, chain [][]byte) (*http.Response, error) {
	if err := request.Context().Err(); err != nil {
		return nil, err
	}
	service, ok := fakeGcpHosts[request.URL.Host]
	if !ok || request.URL.Scheme != "https" {
		return nil, fmt.Errorf("fake gcp: no such host %q", request.URL.Host)
	}
	body := []byte{}
	if request.Body != nil {
		data, err := io.ReadAll(request.Body)
		request.Body.Close()
		if err != nil {
			return nil, err
		}
		body = data
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	principal := (*fakeGcpPrincipal)(nil)
	principalName := "none"
	if chain != nil {
		principalName = "mtls"
	}
	if bearer, ok := strings.CutPrefix(request.Header.Get("Authorization"), "Bearer "); ok {
		principal = self.tokens[bearer]
		if principal == nil || principal.revoked || !self.args.Clock.Now().Before(principal.expiresAt) {
			self.calls = append(self.calls, FakeGcpCall{Service: service, Method: request.Method, Path: request.URL.Path,
				Principal: "unknown", Status: http.StatusUnauthorized})
			return fakeGcpError(request, http.StatusUnauthorized, "UNAUTHENTICATED"), nil
		}
		principalName = principal.name()
	}
	call := &fakeGcpRequest{
		request: request, service: service, method: request.Method, path: request.URL.Path, query: request.URL.Query(),
		body: body, principal: principal, chain: chain,
	}
	var response *http.Response
	if self.cutWithLock(call) {
		response = fakeGcpError(request, http.StatusServiceUnavailable, "UNAVAILABLE")
	} else if self.isOffWithLock(call) {
		response = fakeGcpError(request, http.StatusForbidden, "PERMISSION_DENIED")
	} else {
		response = self.handleWithLock(call)
	}
	kept := FakeGcpCall{Service: service, Method: request.Method, Path: request.URL.Path, Principal: principalName, Status: response.StatusCode}
	self.calls = append(self.calls, kept)
	if self.losesAnswer != nil && self.losesAnswer(kept) {
		return nil, errors.New("the connection closed before the answer")
	}
	return response, nil
}

// One request as a handler reads it.
type fakeGcpRequest struct {
	request   *http.Request
	service   string
	method    string
	path      string
	query     url.Values
	body      []byte
	principal *fakeGcpPrincipal
	chain     [][]byte
}

// The body decoded into value, false where it does not read.
func (self *fakeGcpRequest) decode(value any) bool {
	return json.Unmarshal(self.body, value) == nil
}

// The answer of the call's service.
func (self *FakeGcp) handleWithLock(call *fakeGcpRequest) *http.Response {
	switch call.service {
	case sidecar.CloudGcpServiceCompute:
		return self.computeWithLock(call)
	case sidecar.CloudGcpServiceResourceManager:
		return self.resourceManagerWithLock(call)
	case sidecar.CloudGcpServiceServiceUsage:
		return self.serviceUsageWithLock(call)
	case sidecar.CloudGcpServiceCloudBilling:
		return self.billingWithLock(call)
	case sidecar.CloudGcpServiceOauthToken:
		return self.oauthTokenWithLock(call)
	case sidecar.CloudGcpServiceOpenidConnect:
		return self.userinfoWithLock(call)
	case sidecar.CloudGcpServiceIam:
		return self.iamWithLock(call)
	case sidecar.CloudGcpServiceSts:
		return self.stsWithLock(call)
	case sidecar.CloudGcpServiceIamCredentials:
		return self.iamCredentialsWithLock(call)
	}
	return fakeGcpError(call.request, http.StatusNotFound, "NOT_FOUND")
}

// A Compute Engine operation for target in scope (zones/<z>, regions/<r> or global), DONE or RUNNING per
// SetOperationReads.
func (self *FakeGcp) operationWithLock(request *http.Request, scope string, target string) *http.Response {
	return self.operationEndingWithLock(request, scope, target, "")
}

// An operation that ends with the error code, "" for one that succeeds.
func (self *FakeGcp) operationEndingWithLock(request *http.Request, scope string, target string, code string) *http.Response {
	value := make([]byte, 8)
	rand.Read(value)
	name := "operation-" + hex.EncodeToString(value)
	self.operations[name] = self.operationReads
	if code != "" {
		self.operationErrors[name] = code
	}
	return fakeGcpAnswer(request, http.StatusOK, self.operationBodyWithLock(scope, name, target))
}

// The operation of an insert that made name, whose resource has id.
func (self *FakeGcp) insertOperationWithLock(request *http.Request, scope string, name string, id string) *http.Response {
	value := make([]byte, 8)
	rand.Read(value)
	operation := "operation-" + hex.EncodeToString(value)
	self.operations[operation] = self.operationReads
	self.targets[operation] = fakeGcpTarget{operationType: "insert", id: id}
	return fakeGcpAnswer(request, http.StatusOK, self.operationBodyWithLock(scope, operation, name))
}

// An operation's body, RUNNING while it has reads left.
func (self *FakeGcp) operationBodyWithLock(scope string, name string, target string) map[string]any {
	status := "DONE"
	if 0 < self.operations[name] {
		status = "RUNNING"
	}
	body := map[string]any{"kind": "compute#operation", "name": name, "status": status, "targetLink": target}
	if target, ok := self.targets[name]; ok {
		body["operationType"], body["targetId"] = target.operationType, target.id
	}
	if code := self.operationErrors[name]; code != "" && status == "DONE" {
		body["error"] = map[string]any{"errors": []any{map[string]any{"code": code, "message": "fake: " + strings.ToLower(code)}}}
	}
	switch {
	case strings.HasPrefix(scope, "zones/"):
		body["zone"] = "https://compute.gcp.example/compute/v1/projects/" + self.args.Project + "/" + scope
	case strings.HasPrefix(scope, "regions/"):
		body["region"] = "https://compute.gcp.example/compute/v1/projects/" + self.args.Project + "/" + scope
	}
	return body
}

// Compute Engine (the file's comment).
func (self *FakeGcp) computeWithLock(call *fakeGcpRequest) *http.Response {
	prefix := "/compute/v1/projects/" + self.args.Project + "/"
	rest, ok := strings.CutPrefix(call.path, prefix)
	if !ok {
		return fakeGcpError(call.request, http.StatusNotFound, "NOT_FOUND")
	}
	parts := strings.Split(rest, "/")
	request := call.request
	// operations: zones/<z>/operations/<op>, regions/<r>/operations/<op>, global/operations/<op>
	if 3 <= len(parts) && parts[len(parts)-2] == "operations" && call.method == http.MethodGet {
		scope := strings.Join(parts[:len(parts)-2], "/")
		permission := "compute.globalOperations.get"
		if strings.HasPrefix(scope, "zones/") {
			permission = "compute.zoneOperations.get"
		} else if strings.HasPrefix(scope, "regions/") {
			permission = "compute.regionOperations.get"
		}
		if !self.allowedWithLock(call.principal, permission, "projects/"+self.args.Project) {
			return fakeGcpError(request, http.StatusForbidden, "PERMISSION_DENIED")
		}
		name := parts[len(parts)-1]
		reads, ok := self.operations[name]
		if !ok {
			return fakeGcpError(request, http.StatusNotFound, "NOT_FOUND")
		}
		if 0 < reads {
			self.operations[name] = reads - 1
		}
		return fakeGcpAnswer(request, http.StatusOK, self.operationBodyWithLock(scope, name, ""))
	}
	switch {
	case rest == "global/networks" && call.method == http.MethodPost:
		return self.insertWithLock(call, "compute.networks.create", "global", func(body map[string]any, name string) *http.Response {
			if body["autoCreateSubnetworks"] != false {
				return fakeGcpError(request, http.StatusBadRequest, "INVALID_ARGUMENT")
			}
			if _, ok := self.networks[name]; ok {
				return fakeGcpError(request, http.StatusConflict, "ALREADY_EXISTS")
			}
			self.networks[name] = body
			return nil
		})
	case rest == "global/firewalls" && call.method == http.MethodPost:
		return self.insertWithLock(call, "compute.firewalls.create", "global", func(body map[string]any, name string) *http.Response {
			self.firewalls[name] = true
			return nil
		})
	case len(parts) == 3 && parts[0] == "regions" && parts[2] == "subnetworks" && call.method == http.MethodPost:
		return self.insertWithLock(call, "compute.subnetworks.create", "regions/"+parts[1], func(body map[string]any, name string) *http.Response {
			network, _ := body["network"].(string)
			if _, ok := self.networks[fakeGcpLast(network)]; !ok {
				return fakeGcpError(request, http.StatusBadRequest, "INVALID_ARGUMENT")
			}
			if _, ok := self.subnetworks[name]; ok {
				return fakeGcpError(request, http.StatusConflict, "ALREADY_EXISTS")
			}
			body["region"] = parts[1]
			self.subnetworks[name] = body
			return nil
		})
	case len(parts) == 3 && parts[0] == "zones" && parts[2] == "disks" && call.method == http.MethodPost:
		return self.insertWithLock(call, "compute.disks.create", "zones/"+parts[1], func(body map[string]any, name string) *http.Response {
			if _, ok := self.disks[name]; ok {
				return fakeGcpError(request, http.StatusConflict, "ALREADY_EXISTS")
			}
			size, err := strconv.ParseInt(fmt.Sprint(body["sizeGb"]), 10, 64)
			if err != nil || size <= 0 {
				return fakeGcpError(request, http.StatusBadRequest, "INVALID_ARGUMENT")
			}
			labels := map[string]string{}
			if raw, ok := body["labels"].(map[string]any); ok {
				for key, value := range raw {
					labels[key] = fmt.Sprint(value)
				}
			}
			self.disks[name] = &fakeGcpDisk{id: fakeGcpResourceId(), zone: parts[1], sizeGb: size, labels: labels}
			return nil
		})
	case len(parts) == 3 && parts[0] == "zones" && parts[2] == "instances" && call.method == http.MethodPost:
		return self.insertWithLock(call, "compute.instances.create", "zones/"+parts[1], func(body map[string]any, name string) *http.Response {
			return self.insertInstanceWithLock(request, parts[1], name, body)
		})
	case rest == "aggregated/instances" && call.method == http.MethodGet:
		return self.aggregatedWithLock(call)
	case len(parts) >= 4 && parts[0] == "zones" && parts[2] == "instances":
		return self.instanceWithLock(call, parts[1], parts[3], parts[4:])
	case len(parts) >= 4 && parts[0] == "zones" && parts[2] == "disks":
		return self.diskWithLock(call, parts[1], parts[3], parts[4:])
	case len(parts) == 4 && parts[0] == "regions" && parts[2] == "subnetworks" && call.method == http.MethodDelete:
		if !self.allowedWithLock(call.principal, "compute.subnetworks.delete", "projects/"+self.args.Project) {
			return fakeGcpError(request, http.StatusForbidden, "PERMISSION_DENIED")
		}
		if _, ok := self.subnetworks[parts[3]]; !ok {
			return fakeGcpError(request, http.StatusNotFound, "NOT_FOUND")
		}
		delete(self.subnetworks, parts[3])
		return self.operationWithLock(request, "regions/"+parts[1], parts[3])
	case len(parts) == 3 && parts[0] == "global" && parts[1] == "networks" && call.method == http.MethodDelete:
		if !self.allowedWithLock(call.principal, "compute.networks.delete", "projects/"+self.args.Project) {
			return fakeGcpError(request, http.StatusForbidden, "PERMISSION_DENIED")
		}
		if _, ok := self.networks[parts[2]]; !ok {
			return fakeGcpError(request, http.StatusNotFound, "NOT_FOUND")
		}
		for _, subnetwork := range self.subnetworks {
			if fakeGcpLast(fmt.Sprint(subnetwork["network"])) == parts[2] {
				return fakeGcpError(request, http.StatusBadRequest, "RESOURCE_IN_USE_BY_ANOTHER_RESOURCE")
			}
		}
		delete(self.networks, parts[2])
		return self.operationWithLock(request, "global", parts[2])
	}
	return fakeGcpError(request, http.StatusNotFound, "NOT_FOUND")
}

// An insert's checks: the permission on the project, a body that reads with a name, then insert's own, then its
// operation.
func (self *FakeGcp) insertWithLock(call *fakeGcpRequest, permission string, scope string,
	insert func(body map[string]any, name string) *http.Response) *http.Response {
	if !self.allowedWithLock(call.principal, permission, "projects/"+self.args.Project) {
		return fakeGcpError(call.request, http.StatusForbidden, "PERMISSION_DENIED")
	}
	body := map[string]any{}
	if !call.decode(&body) {
		return fakeGcpError(call.request, http.StatusBadRequest, "INVALID_ARGUMENT")
	}
	name, _ := body["name"].(string)
	if name == "" {
		return fakeGcpError(call.request, http.StatusBadRequest, "INVALID_ARGUMENT")
	}
	if refused := insert(body, name); refused != nil {
		return refused
	}
	id := fakeGcpResourceId()
	if permission == "compute.disks.create" {
		id = self.disks[name].id
	}
	return self.insertOperationWithLock(call.request, scope, name, id)
}

// The last segment of a resource url.
func fakeGcpLast(name string) string {
	return name[strings.LastIndexByte(name, '/')+1:]
}

// A VM's insert: its disks and network must exist, its labels and metadata are kept, and it starts RUNNING.
func (self *FakeGcp) insertInstanceWithLock(request *http.Request, zone string, name string, body map[string]any) *http.Response {
	if _, ok := self.instances[name]; ok {
		return fakeGcpError(request, http.StatusConflict, "ALREADY_EXISTS")
	}
	disks, _ := body["disks"].([]any)
	for _, raw := range disks {
		disk, _ := raw.(map[string]any)
		if source, ok := disk["source"].(string); ok {
			if _, ok := self.disks[fakeGcpLast(source)]; !ok {
				return fakeGcpError(request, http.StatusBadRequest, "INVALID_ARGUMENT")
			}
			if self.diskUserWithLock(fakeGcpLast(source)) != "" {
				return fakeGcpError(request, http.StatusBadRequest, "RESOURCE_IN_USE_BY_ANOTHER_RESOURCE")
			}
		}
	}
	interfaces, _ := body["networkInterfaces"].([]any)
	for _, raw := range interfaces {
		networkInterface, _ := raw.(map[string]any)
		if _, ok := self.networks[fakeGcpLast(fmt.Sprint(networkInterface["network"]))]; !ok {
			return fakeGcpError(request, http.StatusBadRequest, "INVALID_ARGUMENT")
		}
		if _, ok := self.subnetworks[fakeGcpLast(fmt.Sprint(networkInterface["subnetwork"]))]; !ok {
			return fakeGcpError(request, http.StatusBadRequest, "INVALID_ARGUMENT")
		}
	}
	labels := map[string]string{}
	if raw, ok := body["labels"].(map[string]any); ok {
		for key, value := range raw {
			labels[key] = fmt.Sprint(value)
		}
	}
	metadata := []map[string]string{}
	if raw, ok := body["metadata"].(map[string]any); ok {
		items, _ := raw["items"].([]any)
		for _, item := range items {
			entry, _ := item.(map[string]any)
			metadata = append(metadata, map[string]string{"key": fmt.Sprint(entry["key"]), "value": fmt.Sprint(entry["value"])})
		}
	}
	if !self.billing {
		return fakeGcpBillingError(request)
	}
	if self.quotaSpent {
		return self.operationEndingWithLock(request, "zones/"+zone, name, "QUOTA_EXCEEDED")
	}
	vm := &fakeGcpInstance{
		body: body, zone: zone, status: "RUNNING", created: self.args.Clock.Now(), machineType: fakeGcpLast(fmt.Sprint(body["machineType"])),
		labels: labels, metadata: metadata, fingerprint: fakeGcpFingerprint(metadata),
	}
	self.instances[name] = vm
	for _, disk := range self.attachedWithLock(vm) {
		disk.attachedAt = self.args.Clock.Now()
	}
	if self.bootSerial != "" {
		vm.serial = []byte(self.bootSerial)
	}
	self.bootWithLock(name, vm)
	return nil
}

// The VM boots: the hook's text joins its serial console.
func (self *FakeGcp) bootWithLock(name string, vm *fakeGcpInstance) {
	if self.onVmStart == nil {
		return
	}
	metadata := map[string]string{}
	for _, item := range vm.metadata {
		metadata[item["key"]] = item["value"]
	}
	vm.serial = append(vm.serial, self.onVmStart(name, metadata)...)
}

// The VM that has the disk attached, which has it for writing and so alone; empty for none.
func (self *FakeGcp) diskUserWithLock(disk string) string {
	for name, vm := range self.instances {
		disks, _ := vm.body["disks"].([]any)
		for _, raw := range disks {
			attached, _ := raw.(map[string]any)
			if source, _ := attached["source"].(string); source != "" && fakeGcpLast(source) == disk {
				return name
			}
		}
	}
	return ""
}

// The VM a disk is attached to, empty for none.
func (self *FakeGcp) DiskUser(disk string) string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.diskUserWithLock(disk)
}

// The person, in Google's console, attaches disk to the VM called instance, one of their own, made where it does not
// stand; Google's own refusal is the error.
func (self *FakeGcp) AttachByHand(ctx context.Context, zone string, instance string, disk string) error {
	if _, state := self.Instance(instance); state == "" {
		made := map[string]any{"name": instance, "machineType": "zones/" + zone + "/machineTypes/e2-small", "disks": []any{map[string]any{"boot": true}}}
		if err := self.ownerPost(ctx, "zones/"+zone+"/instances", made); err != nil {
			return err
		}
	}
	return self.ownerPost(ctx, "zones/"+zone+"/instances/"+instance+"/attachDisk", map[string]any{
		"source": "projects/" + self.args.Project + "/zones/" + zone + "/disks/" + disk, "deviceName": disk, "mode": "READ_WRITE",
	})
}

// The person, in Google's console, takes disk off the VM that has it.
func (self *FakeGcp) DetachByHand(ctx context.Context, zone string, disk string) error {
	instance := self.DiskUser(disk)
	body, _ := self.Instance(instance)
	disks, _ := body["disks"].([]any)
	for _, raw := range disks {
		attached, _ := raw.(map[string]any)
		if source, _ := attached["source"].(string); source != "" && fakeGcpLast(source) == disk {
			device := url.QueryEscape(fmt.Sprint(attached["deviceName"]))
			return self.ownerPost(ctx, "zones/"+zone+"/instances/"+instance+"/detachDisk?deviceName="+device, nil)
		}
	}
	return errors.New("no VM has the disk")
}

// The project's owner posts body to a compute path of the project's.
func (self *FakeGcp) ownerPost(ctx context.Context, path string, body map[string]any) error {
	data, err := json.Marshal(body)
	if err != nil {
		return err
	}
	address := "https://compute.gcp.example/compute/v1/projects/" + self.args.Project + "/" + path
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, address, bytes.NewReader(data))
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+self.OwnerToken())
	request.Header.Set("Content-Type", "application/json")
	response, err := self.Transport().RoundTrip(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		answer, _ := io.ReadAll(response.Body)
		return fmt.Errorf("fake gcp: %d %s", response.StatusCode, answer)
	}
	return nil
}

// The disks of the fake's that vm has attached.
func (self *FakeGcp) attachedWithLock(vm *fakeGcpInstance) []*fakeGcpDisk {
	attached := []*fakeGcpDisk{}
	disks, _ := vm.body["disks"].([]any)
	for _, raw := range disks {
		entry, _ := raw.(map[string]any)
		if source, _ := entry["source"].(string); source != "" {
			if disk := self.disks[fakeGcpLast(source)]; disk != nil {
				attached = append(attached, disk)
			}
		}
	}
	return attached
}

// A disk as disks.get answers it.
func (self *FakeGcp) diskBodyWithLock(name string, disk *fakeGcpDisk) map[string]any {
	body := map[string]any{"id": disk.id, "name": name, "sizeGb": strconv.FormatInt(disk.sizeGb, 10), "labels": disk.labels}
	users := []string{}
	for instance, vm := range self.instances {
		if slices.Contains(self.attachedWithLock(vm), disk) {
			users = append(users, "https://compute.gcp.example/compute/v1/projects/"+self.args.Project+"/zones/"+vm.zone+"/instances/"+instance)
		}
	}
	if 0 < len(users) {
		body["users"] = users
	}
	if !disk.attachedAt.IsZero() {
		body["lastAttachTimestamp"] = disk.attachedAt.Format(time.RFC3339Nano)
	}
	if !disk.detachedAt.IsZero() {
		body["lastDetachTimestamp"] = disk.detachedAt.Format(time.RFC3339Nano)
	}
	for field, value := range disk.fields {
		body[field] = value
	}
	return body
}

// A metadata fingerprint: a digest of the items.
func fakeGcpFingerprint(items []map[string]string) string {
	data, _ := json.Marshal(items)
	sum := sha256.Sum256(data)
	return base64.StdEncoding.EncodeToString(sum[:8])
}

// The instance as instances.get answers it.
func (self *FakeGcp) instanceBodyWithLock(name string, vm *fakeGcpInstance) map[string]any {
	body := map[string]any{
		"name":              name,
		"zone":              "https://compute.gcp.example/compute/v1/projects/" + self.args.Project + "/zones/" + vm.zone,
		"status":            vm.status,
		"creationTimestamp": vm.created.Format(time.RFC3339),
		"machineType":       "https://compute.gcp.example/compute/v1/projects/" + self.args.Project + "/zones/" + vm.zone + "/machineTypes/" + vm.machineType,
		"labels":            vm.labels,
		"metadata":          map[string]any{"fingerprint": vm.fingerprint, "items": vm.metadata},
		"disks":             vm.body["disks"],
	}
	if vm.statusMessage != "" {
		body["statusMessage"] = vm.statusMessage
	}
	return body
}

// Labels the VM anew, as the person may in the console.
func (self *FakeGcp) SetInstanceLabels(name string, labels map[string]string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if vm, ok := self.instances[name]; ok {
		vm.labels = labels
	}
}

// The aggregated list, filtered by one label as labels.<key>=<value> or by name=<name>; only the project's owner may list.
func (self *FakeGcp) aggregatedWithLock(call *fakeGcpRequest) *http.Response {
	if !self.allowedWithLock(call.principal, "compute.instances.list", "projects/"+self.args.Project) {
		return fakeGcpError(call.request, http.StatusForbidden, "PERMISSION_DENIED")
	}
	filter := call.query.Get("filter")
	key, value, ok := strings.Cut(strings.TrimPrefix(filter, "labels."), "=")
	isName := strings.HasPrefix(filter, "name=")
	if filter != "" && !isName && (!ok || !strings.HasPrefix(filter, "labels.")) {
		return fakeGcpError(call.request, http.StatusBadRequest, "INVALID_ARGUMENT")
	}
	items := map[string]any{}
	names := []string{}
	for name := range self.instances {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		vm := self.instances[name]
		if isName && name != value || filter != "" && !isName && vm.labels[key] != value {
			continue
		}
		scope := "zones/" + vm.zone
		entry, _ := items[scope].(map[string]any)
		if entry == nil {
			entry = map[string]any{"instances": []any{}}
		}
		entry["instances"] = append(entry["instances"].([]any), self.instanceBodyWithLock(name, vm))
		items[scope] = entry
	}
	return fakeGcpAnswer(call.request, http.StatusOK, map[string]any{"items": items})
}

// A VM's get, acts, serial port, policy and delete.
func (self *FakeGcp) instanceWithLock(call *fakeGcpRequest, zone string, name string, act []string) *http.Response {
	request := call.request
	resource := "projects/" + self.args.Project + "/zones/" + zone + "/instances/" + name
	vm, ok := self.instances[name]
	if !ok || vm.zone != zone {
		vm = nil
	}
	verb := ""
	if len(act) == 1 {
		verb = act[0]
	} else if len(act) != 0 {
		return fakeGcpError(request, http.StatusNotFound, "NOT_FOUND")
	}
	permission := map[string]string{
		"GET ":                "compute.instances.get",
		"DELETE ":             "compute.instances.delete",
		"POST start":          "compute.instances.start",
		"POST stop":           "compute.instances.stop",
		"POST setMachineType": "compute.instances.setMachineType",
		"POST setMetadata":    "compute.instances.setMetadata",
		"POST attachDisk":     "compute.instances.attachDisk",
		"POST detachDisk":     "compute.instances.detachDisk",
		"POST setIamPolicy":   "compute.instances.setIamPolicy",
		"GET serialPort":      "compute.instances.getSerialPortOutput",
	}[call.method+" "+verb]
	if permission == "" {
		return fakeGcpError(request, http.StatusNotFound, "NOT_FOUND")
	}
	var policy []fakeGcpBinding
	if vm != nil {
		policy = vm.policy
	}
	if !self.allowedOnWithLock(call.principal, permission, resource, policy) {
		return fakeGcpError(request, http.StatusForbidden, "PERMISSION_DENIED")
	}
	if vm == nil {
		return fakeGcpError(request, http.StatusNotFound, "NOT_FOUND")
	}
	scope := "zones/" + zone
	switch verb {
	case "":
		if call.method == http.MethodDelete {
			for _, disk := range self.attachedWithLock(vm) {
				disk.detachedAt = self.args.Clock.Now()
			}
			delete(self.instances, name)
			return self.operationWithLock(request, scope, name)
		}
		return fakeGcpAnswer(request, http.StatusOK, self.instanceBodyWithLock(name, vm))
	case "start":
		if !self.billing {
			return fakeGcpBillingError(request)
		}
		if vm.status != "RUNNING" {
			vm.status, vm.statusMessage = "RUNNING", ""
			self.bootWithLock(name, vm)
		}
	case "attachDisk":
		read := map[string]any{}
		if !call.decode(&read) {
			return fakeGcpError(request, http.StatusBadRequest, "INVALID_ARGUMENT")
		}
		source, _ := read["source"].(string)
		disk := self.disks[fakeGcpLast(source)]
		if disk == nil || disk.zone != zone {
			return fakeGcpError(request, http.StatusBadRequest, "INVALID_ARGUMENT")
		}
		if self.diskUserWithLock(fakeGcpLast(source)) != "" {
			return fakeGcpError(request, http.StatusBadRequest, "RESOURCE_IN_USE_BY_ANOTHER_RESOURCE")
		}
		disks, _ := vm.body["disks"].([]any)
		vm.body["disks"] = append(slices.Clone(disks), any(read))
		disk.attachedAt = self.args.Clock.Now()
	case "detachDisk":
		disks, _ := vm.body["disks"].([]any)
		kept := []any{}
		for _, raw := range disks {
			if attached, _ := raw.(map[string]any); attached["deviceName"] != call.query.Get("deviceName") {
				kept = append(kept, raw)
			}
		}
		if len(kept) == len(disks) {
			return fakeGcpError(request, http.StatusBadRequest, "INVALID_ARGUMENT")
		}
		held := self.attachedWithLock(vm)
		vm.body["disks"] = kept
		for _, disk := range held {
			if !slices.Contains(self.attachedWithLock(vm), disk) {
				disk.detachedAt = self.args.Clock.Now()
			}
		}
	case "stop":
		vm.status, vm.statusMessage = "TERMINATED", ""
	case "setMachineType":
		read := struct {
			MachineType string `json:"machineType"`
		}{}
		if !call.decode(&read) || read.MachineType == "" {
			return fakeGcpError(request, http.StatusBadRequest, "INVALID_ARGUMENT")
		}
		if vm.status != "TERMINATED" {
			return fakeGcpError(request, http.StatusBadRequest, "FAILED_PRECONDITION")
		}
		vm.machineType = fakeGcpLast(read.MachineType)
		vm.body["machineType"] = read.MachineType
	case "setMetadata":
		read := struct {
			Fingerprint string              `json:"fingerprint"`
			Items       []map[string]string `json:"items"`
		}{}
		if !call.decode(&read) {
			return fakeGcpError(request, http.StatusBadRequest, "INVALID_ARGUMENT")
		}
		if read.Fingerprint != vm.fingerprint {
			return fakeGcpError(request, http.StatusPreconditionFailed, "FAILED_PRECONDITION")
		}
		vm.metadata = read.Items
		vm.fingerprint = fakeGcpFingerprint(read.Items)
	case "setIamPolicy":
		bindings, ok := fakeGcpReadPolicy(call)
		if !ok {
			return fakeGcpError(request, http.StatusBadRequest, "INVALID_ARGUMENT")
		}
		vm.policy = bindings
		return fakeGcpAnswer(request, http.StatusOK, map[string]any{"bindings": bindings})
	case "serialPort":
		if call.query.Get("port") != "1" {
			return fakeGcpError(request, http.StatusBadRequest, "INVALID_ARGUMENT")
		}
		start, err := strconv.ParseInt(call.query.Get("start"), 10, 64)
		if err != nil || start < 0 {
			return fakeGcpError(request, http.StatusBadRequest, "INVALID_ARGUMENT")
		}
		// what the port dropped is skipped: the answer starts at the oldest byte kept
		start = max(start, vm.serialStart)
		end := vm.serialStart + int64(len(vm.serial))
		start = min(start, end)
		next := min(end, start+int64(self.args.SerialPageByteCount))
		contents := vm.serial[start-vm.serialStart : next-vm.serialStart]
		return fakeGcpAnswer(request, http.StatusOK, map[string]any{
			"kind": "compute#serialPortOutput", "contents": string(contents),
			"start": strconv.FormatInt(start, 10), "next": strconv.FormatInt(next, 10),
		})
	}
	return self.operationWithLock(request, scope, name)
}

// A disk's get, resize, policy and delete.
func (self *FakeGcp) diskWithLock(call *fakeGcpRequest, zone string, name string, act []string) *http.Response {
	request := call.request
	resource := "projects/" + self.args.Project + "/zones/" + zone + "/disks/" + name
	disk, ok := self.disks[name]
	if !ok || disk.zone != zone {
		disk = nil
	}
	verb := ""
	if len(act) == 1 {
		verb = act[0]
	} else if len(act) != 0 {
		return fakeGcpError(request, http.StatusNotFound, "NOT_FOUND")
	}
	permission := map[string]string{
		"GET ":              "compute.disks.get",
		"DELETE ":           "compute.disks.delete",
		"POST resize":       "compute.disks.resize",
		"POST setIamPolicy": "compute.disks.setIamPolicy",
	}[call.method+" "+verb]
	if permission == "" {
		return fakeGcpError(request, http.StatusNotFound, "NOT_FOUND")
	}
	var policy []fakeGcpBinding
	if disk != nil {
		policy = disk.policy
	}
	if !self.allowedOnWithLock(call.principal, permission, resource, policy) {
		return fakeGcpError(request, http.StatusForbidden, "PERMISSION_DENIED")
	}
	if disk == nil {
		return fakeGcpError(request, http.StatusNotFound, "NOT_FOUND")
	}
	switch verb {
	case "":
		if call.method == http.MethodDelete {
			if self.diskUserWithLock(name) != "" {
				return fakeGcpError(request, http.StatusBadRequest, "RESOURCE_IN_USE_BY_ANOTHER_RESOURCE")
			}
			delete(self.disks, name)
			return self.operationWithLock(request, "zones/"+zone, name)
		}
		return fakeGcpAnswer(request, http.StatusOK, self.diskBodyWithLock(name, disk))
	case "resize":
		read := struct {
			SizeGb string `json:"sizeGb"`
		}{}
		if !call.decode(&read) {
			return fakeGcpError(request, http.StatusBadRequest, "INVALID_ARGUMENT")
		}
		size, err := strconv.ParseInt(read.SizeGb, 10, 64)
		if err != nil || size <= disk.sizeGb {
			return fakeGcpError(request, http.StatusBadRequest, "INVALID_ARGUMENT")
		}
		disk.sizeGb = size
	case "setIamPolicy":
		bindings, ok := fakeGcpReadPolicy(call)
		if !ok {
			return fakeGcpError(request, http.StatusBadRequest, "INVALID_ARGUMENT")
		}
		disk.policy = bindings
		return fakeGcpAnswer(request, http.StatusOK, map[string]any{"bindings": bindings})
	}
	return self.operationWithLock(request, "zones/"+zone, name)
}

// Resource Manager: the project, its search, and its IAM policy.
func (self *FakeGcp) resourceManagerWithLock(call *fakeGcpRequest) *http.Response {
	request := call.request
	project := "/v3/projects/" + self.args.Project
	resource := "projects/" + self.args.Project
	switch {
	case call.path == "/v3/projects:search" && call.method == http.MethodGet:
		if call.principal == nil || call.principal.kind != "owner" {
			return fakeGcpAnswer(request, http.StatusOK, map[string]any{"projects": []any{}})
		}
		return fakeGcpAnswer(request, http.StatusOK, map[string]any{"projects": []any{map[string]any{
			"name": "projects/" + self.args.ProjectNumber, "projectId": self.args.Project,
			"displayName": self.args.Project, "state": "ACTIVE",
		}}})
	case call.path == project && call.method == http.MethodGet:
		if !self.allowedWithLock(call.principal, "resourcemanager.projects.get", resource) {
			return fakeGcpError(request, http.StatusForbidden, "PERMISSION_DENIED")
		}
		return fakeGcpAnswer(request, http.StatusOK, map[string]any{
			"name": "projects/" + self.args.ProjectNumber, "projectId": self.args.Project, "state": "ACTIVE",
		})
	case call.path == project+":getIamPolicy" && call.method == http.MethodPost:
		if !self.allowedWithLock(call.principal, "resourcemanager.projects.getIamPolicy", resource) {
			return fakeGcpError(request, http.StatusForbidden, "PERMISSION_DENIED")
		}
		return fakeGcpAnswer(request, http.StatusOK, map[string]any{
			"version": 3, "etag": strconv.Itoa(self.policyEtag), "bindings": self.projectPolicy,
		})
	case call.path == project+":setIamPolicy" && call.method == http.MethodPost:
		if !self.allowedWithLock(call.principal, "resourcemanager.projects.setIamPolicy", resource) {
			return fakeGcpError(request, http.StatusForbidden, "PERMISSION_DENIED")
		}
		read := struct {
			Policy struct {
				Version  int              `json:"version"`
				Etag     string           `json:"etag"`
				Bindings []fakeGcpBinding `json:"bindings"`
			} `json:"policy"`
		}{}
		if !call.decode(&read) {
			return fakeGcpError(request, http.StatusBadRequest, "INVALID_ARGUMENT")
		}
		if read.Policy.Etag != strconv.Itoa(self.policyEtag) {
			return fakeGcpError(request, http.StatusConflict, "ABORTED")
		}
		for _, binding := range read.Policy.Bindings {
			if binding.Condition == nil {
				continue
			}
			if read.Policy.Version != 3 || !self.iam.conditionsAllowedWithLock(binding.Role) {
				return fakeGcpError(request, http.StatusBadRequest, "INVALID_ARGUMENT")
			}
		}
		self.projectPolicy = read.Policy.Bindings
		self.policyEtag += 1
		return fakeGcpAnswer(request, http.StatusOK, map[string]any{"bindings": self.projectPolicy})
	}
	return fakeGcpError(request, http.StatusNotFound, "NOT_FOUND")
}

// Service Usage's batchEnable, and its operation.
func (self *FakeGcp) serviceUsageWithLock(call *fakeGcpRequest) *http.Response {
	request := call.request
	switch {
	case call.path == "/v1/projects/"+self.args.Project+"/services:batchEnable" && call.method == http.MethodPost:
		if !self.allowedWithLock(call.principal, "serviceusage.services.enable", "projects/"+self.args.Project) {
			return fakeGcpError(request, http.StatusForbidden, "PERMISSION_DENIED")
		}
		read := struct {
			ServiceIds []string `json:"serviceIds"`
		}{}
		if !call.decode(&read) || len(read.ServiceIds) == 0 {
			return fakeGcpError(request, http.StatusBadRequest, "INVALID_ARGUMENT")
		}
		for _, service := range read.ServiceIds {
			self.services[service] = true
		}
		name := "operations/acat.fake-enable"
		self.operations[name] = self.operationReads
		return fakeGcpAnswer(request, http.StatusOK, map[string]any{"name": name, "done": self.operationReads == 0})
	case strings.HasPrefix(call.path, "/v1/operations/") && call.method == http.MethodGet:
		name := strings.TrimPrefix(call.path, "/v1/")
		reads, ok := self.operations[name]
		if !ok {
			return fakeGcpError(request, http.StatusNotFound, "NOT_FOUND")
		}
		if 0 < reads {
			self.operations[name] = reads - 1
		}
		return fakeGcpAnswer(request, http.StatusOK, map[string]any{"name": name, "done": reads <= 1})
	}
	return fakeGcpError(request, http.StatusNotFound, "NOT_FOUND")
}

// The services batchEnable turned on.
func (self *FakeGcp) EnabledServices() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	services := []string{}
	for service := range self.services {
		services = append(services, service)
	}
	sort.Strings(services)
	return services
}

// The Billing Catalog's pages of Compute Engine's SKUs, each a services.skus.list answer as written: the first answers
// no page token, the one at index i the token "page-<i>".
func (self *FakeGcp) SetCatalogPages(pages []string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.catalogPages = slices.Clone(pages)
}

// Cloud Billing's billingInfo for the owner, and the catalog's pages for any token.
func (self *FakeGcp) billingWithLock(call *fakeGcpRequest) *http.Response {
	request := call.request
	if call.path == "/v1/services/6F81-5844-456A/skus" && call.method == http.MethodGet {
		if call.principal == nil {
			return fakeGcpError(request, http.StatusUnauthorized, "UNAUTHENTICATED")
		}
		if call.query.Get("currencyCode") != "USD" {
			return fakeGcpError(request, http.StatusBadRequest, "INVALID_ARGUMENT")
		}
		index := 0
		if pageToken := call.query.Get("pageToken"); pageToken != "" {
			parsed, err := strconv.Atoi(strings.TrimPrefix(pageToken, "page-"))
			if err != nil || !strings.HasPrefix(pageToken, "page-") {
				return fakeGcpError(request, http.StatusBadRequest, "INVALID_ARGUMENT")
			}
			index = parsed
		}
		if index < 0 || len(self.catalogPages) <= index {
			return fakeGcpError(request, http.StatusBadRequest, "INVALID_ARGUMENT")
		}
		response := fakeGcpAnswer(request, http.StatusOK, nil)
		response.Body = io.NopCloser(strings.NewReader(self.catalogPages[index]))
		response.ContentLength = int64(len(self.catalogPages[index]))
		return response
	}
	if call.path == "/v1/projects/"+self.args.Project+"/billingInfo" && call.method == http.MethodGet {
		if call.principal == nil || call.principal.kind != "owner" {
			return fakeGcpError(request, http.StatusForbidden, "PERMISSION_DENIED")
		}
		return fakeGcpAnswer(request, http.StatusOK, map[string]any{"billingEnabled": self.billing})
	}
	return fakeGcpError(request, http.StatusNotFound, "NOT_FOUND")
}

// Google's revocation: the one token ends all that the person's sign-ins gave.
func (self *FakeGcp) revokeWithLock(call *fakeGcpRequest) *http.Response {
	form, err := url.ParseQuery(string(call.body))
	if err != nil || call.method != http.MethodPost || len(call.query) != 0 ||
		call.request.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
		return fakeGcpAnswer(call.request, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
	}
	principal := self.tokens[form.Get("token")]
	if principal == nil || principal.revoked || !self.args.Clock.Now().Before(principal.expiresAt) {
		return fakeGcpAnswer(call.request, http.StatusBadRequest, map[string]any{"error": "invalid_token"})
	}
	for _, other := range self.tokens {
		if other.kind == principal.kind {
			other.revoked = true
		}
	}
	self.revocations += 1
	close(self.revoked)
	self.revoked = make(chan struct{})
	return fakeGcpAnswer(call.request, http.StatusOK, map[string]any{})
}

// How many revocations ended a token that lived.
func (self *FakeGcp) Revocations() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.revocations
}

// Waits until count revocations ended a token that lived.
func (self *FakeGcp) AwaitRevocations(ctx context.Context, count int) error {
	for {
		revocations, revoked := func() (int, chan struct{}) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return self.revocations, self.revoked
		}()
		if count <= revocations {
			return nil
		}
		select {
		case <-revoked:
		case <-ctx.Done():
			return fmt.Errorf("%d of %d revocations: %w", revocations, count, ctx.Err())
		}
	}
}

// Google's token endpoint for the authorization code grant (the file's comment).
func (self *FakeGcp) oauthTokenWithLock(call *fakeGcpRequest) *http.Response {
	request := call.request
	if call.path == "/revoke" {
		return self.revokeWithLock(call)
	}
	if call.path != "/token" || call.method != http.MethodPost ||
		request.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
		return fakeGcpError(request, http.StatusNotFound, "NOT_FOUND")
	}
	form, err := url.ParseQuery(string(call.body))
	refuse := func(code string) *http.Response {
		return fakeGcpAnswer(request, http.StatusBadRequest, map[string]any{"error": code})
	}
	if err != nil || form.Get("grant_type") != "authorization_code" {
		return refuse("unsupported_grant_type")
	}
	code := self.codes[form.Get("code")]
	delete(self.codes, form.Get("code"))
	if code == nil || form.Get("client_id") != self.args.OauthClientId || form.Get("redirect_uri") != code.redirectUri {
		return refuse("invalid_grant")
	}
	digest := sha256.Sum256([]byte(form.Get("code_verifier")))
	if base64.RawURLEncoding.EncodeToString(digest[:]) != code.challenge {
		return refuse("invalid_grant")
	}
	answer := map[string]any{
		"access_token": self.issueWithLock(&fakeGcpPrincipal{kind: "owner", expiresAt: self.args.Clock.Now().Add(time.Hour)}),
		"token_type":   "Bearer",
		"expires_in":   3599,
		"scope":        self.grantedScope,
	}
	if code.offline {
		answer["refresh_token"] = "1//fake-refresh"
	}
	return fakeGcpAnswer(request, http.StatusOK, answer)
}

// OpenID Connect's userinfo, for the person's own token alone.
func (self *FakeGcp) userinfoWithLock(call *fakeGcpRequest) *http.Response {
	request := call.request
	if call.path != "/v1/userinfo" || call.method != http.MethodGet {
		return fakeGcpError(request, http.StatusNotFound, "NOT_FOUND")
	}
	if call.principal == nil {
		return fakeGcpError(request, http.StatusUnauthorized, "UNAUTHENTICATED")
	}
	if call.principal.kind != "owner" {
		return fakeGcpError(request, http.StatusForbidden, "PERMISSION_DENIED")
	}
	answer := map[string]any{"sub": "100000000000000000001"}
	if self.person != "" {
		answer["email"], answer["email_verified"] = self.person, self.isPersonVerified
	}
	return fakeGcpAnswer(request, http.StatusOK, answer)
}

// The chain certificate presents, once its key has signed a challenge its leaf verifies.
func fakeGcpPresented(certificate *tls.Certificate) ([][]byte, error) {
	if certificate == nil || len(certificate.Certificate) == 0 {
		return nil, errors.New("fake gcp: no client certificate")
	}
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		return nil, err
	}
	signer, ok := certificate.PrivateKey.(crypto.Signer)
	if !ok {
		return nil, errors.New("fake gcp: the certificate's key cannot sign")
	}
	challenge := make([]byte, 32)
	rand.Read(challenge)
	digest := sha256.Sum256(challenge)
	signature, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		return nil, err
	}
	public, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || !ecdsa.VerifyASN1(public, digest[:], signature) {
		return nil, errors.New("fake gcp: the client does not hold the certificate's key")
	}
	return slices.Clone(certificate.Certificate), nil
}
