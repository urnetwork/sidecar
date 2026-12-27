//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The bridge the GCP adapter's tests of package sidecar_test reach its API through (STORAGE-814 T66): they need
// sidecartest's FakeGcp, and sidecartest imports this package, so they cannot be this package's own tests. Each method
// is the unexported one it names, with tokens as strings for the fake's sake; nothing here is built outside tests.

package sidecar

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"time"
)

// Google's names the tests compare with, identifiers no call dials, which the hygiene rule keeps out of test literals:
// the one scope setup asks, the domain the APIs' service ids end in, and the prefix of a pool's principal set.
const (
	CloudGcpScopeCloudPlatformForTest = cloudGcpScopeCloudPlatform
	CloudGcpServiceDomainForTest      = cloudGcpServiceDomain
	CloudGcpBrowserScopesForTest      = cloudGcpBrowserScopes
	CloudGcpPrincipalSetPrefixForTest = cloudGcpPrincipalSetPrefix
)

// The REST calls of one adapter, over a test's transport.
type CloudGcpForTest struct {
	api *cloudGcpApi
}

// An api on settings and clock whose calls go through transport to endpoints.
func NewCloudGcpForTest(settings *CloudGcpSettings, endpoints map[string]string, clock Clock, transport http.RoundTripper) (*CloudGcpForTest, error) {
	api, err := newCloudGcpApi(settings, endpoints, clock, &http.Client{Transport: transport})
	if err != nil {
		return nil, err
	}
	return &CloudGcpForTest{api: api}, nil
}

// A stack's names, as newCloudGcpStack derives them.
type CloudGcpStackForTest = cloudGcpStack

// newCloudGcpStack's names.
func NewCloudGcpStackForTest(stackId Id, project string, projectNumber string, region string, zone string) *CloudGcpStackForTest {
	return newCloudGcpStack(stackId, project, projectNumber, region, zone)
}

// cloudGcpStackFromNames, from the names a stack's names() answers.
func CloudGcpStackFromNamesForTest(stack *CloudGcpStackForTest, names map[string]string) (*CloudGcpStackForTest, error) {
	return cloudGcpStackFromNames(stack.StackId, stack.Project, stack.Region, names)
}

// The stack's names by role.
func (self *CloudGcpStackForTest) NamesForTest() map[string]string {
	return self.names()
}

// The pool's resource name with the project number.
func (self *CloudGcpStackForTest) PoolResourceForTest() string {
	return self.poolResource()
}

// cloudGcpProviderId.
func CloudGcpProviderIdForTest(certificateSha256 string) (string, error) {
	return cloudGcpProviderId(certificateSha256)
}

// What a create makes.
type CloudGcpCreateArgsForTest = cloudGcpCreateArgs

// Makes the whole stack under the setup token.
func (self *CloudGcpForTest) CreateStack(ctx context.Context, token string, args *CloudGcpCreateArgsForTest, caDer []byte,
	certificateSha256 string) error {
	return self.api.createStack(ctx, []byte(token), args, &cloudGcpDeviceCa{CaDer: caDer, CertificateSha256: certificateSha256})
}

// The body instances.insert would carry.
func (self *CloudGcpForTest) InstanceBody(args *CloudGcpCreateArgsForTest) (map[string]any, error) {
	return self.api.instanceBody(args)
}

// The stack's VM found by its label and name: its name and zone, "" where there is none.
func (self *CloudGcpForTest) FindInstance(ctx context.Context, token string, project string, stackId Id) (string, string, error) {
	instance, err := self.api.findInstance(ctx, []byte(token), project, stackId)
	if err != nil || instance == nil {
		return "", "", err
	}
	return instance.Name, cloudGcpLastSegment(instance.Zone), nil
}

// The active projects the setup token reaches, by id.
func (self *CloudGcpForTest) Projects(ctx context.Context, token string) ([]string, error) {
	projects, err := self.api.projects(ctx, []byte(token))
	if err != nil {
		return nil, err
	}
	ids := []string{}
	for _, project := range projects {
		ids = append(ids, project.ProjectId+"#"+project.ProjectNumber)
	}
	return ids, nil
}

// Whether billing is on.
func (self *CloudGcpForTest) BillingEnabled(ctx context.Context, token string, project string) (bool, error) {
	return self.api.billingEnabled(ctx, []byte(token), project)
}

// Deletes what only the setup token may.
func (self *CloudGcpForTest) DeleteSetup(ctx context.Context, token string, stack *CloudGcpStackForTest) error {
	return self.api.deleteSetup(ctx, []byte(token), stack)
}

// Each SKU of the catalog's pages, by id, in the order read.
func (self *CloudGcpForTest) CatalogSkuIds(ctx context.Context, token string) ([]string, error) {
	ids := []string{}
	err := self.api.readCatalog(ctx, []byte(token), func(sku CloudGcpPriceSku) error {
		ids = append(ids, sku.SkuId)
		return nil
	})
	return ids, err
}

// One REST call with token, to probe what a token may do.
func (self *CloudGcpForTest) Call(ctx context.Context, token string, method string, service string, path string, body any) error {
	return self.api.call(ctx, []byte(token), method, service, path, body, nil)
}

// The device's kept credential for stack.
type CloudGcpKeptForTest struct {
	api  *cloudGcpApi
	kept *cloudGcpKeptCredential
}

// The kept credential of the device whose stack CA's SHA-256 is certificateSha256, presenting certificate through
// transport's round tripper.
func (self *CloudGcpForTest) Kept(stack *CloudGcpStackForTest, certificateSha256 string, certificate *tls.Certificate,
	transport func(certificate *tls.Certificate) http.RoundTripper) (*CloudGcpKeptForTest, error) {
	kept, err := newCloudGcpKeptCredential(self.api, stack, certificateSha256, certificate, transport)
	if err != nil {
		return nil, err
	}
	return &CloudGcpKeptForTest{api: self.api, kept: kept}, nil
}

// A fresh or cached access token.
func (self *CloudGcpKeptForTest) AccessToken(ctx context.Context) (string, error) {
	token, err := self.kept.accessToken(ctx)
	return string(token), err
}

// Runs a raw call under the kept credential, as its acts do.
func (self *CloudGcpKeptForTest) Call(ctx context.Context, method string, service string, path string, body any) error {
	return self.kept.run(ctx, func(token []byte) error {
		return self.api.call(ctx, token, method, service, path, body, nil)
	})
}

// Starts the VM.
func (self *CloudGcpKeptForTest) Start(ctx context.Context) error {
	return self.kept.run(ctx, func(token []byte) error { return self.api.start(ctx, token, self.kept.stack) })
}

// Stops the VM.
func (self *CloudGcpKeptForTest) Stop(ctx context.Context) error {
	return self.kept.run(ctx, func(token []byte) error { return self.api.stop(ctx, token, self.kept.stack) })
}

// Resizes the VM and its disk.
func (self *CloudGcpKeptForTest) Resize(ctx context.Context, machineType string, dataDiskGiB int64) error {
	return self.kept.run(ctx, func(token []byte) error {
		return self.api.resize(ctx, token, self.kept.stack, machineType, dataDiskGiB)
	})
}

// The VM's state, machine type and disk size.
func (self *CloudGcpKeptForTest) Status(ctx context.Context) (string, string, int64, error) {
	status := &CloudVmStatus{}
	err := self.kept.run(ctx, func(token []byte) error {
		read, err := self.api.status(ctx, token, self.kept.stack)
		if read != nil {
			status = read
		}
		return err
	})
	return status.State, status.MachineType, status.DataDiskGiB, err
}

// The serial console, at most maxByteCount bytes.
func (self *CloudGcpKeptForTest) ReadSerial(ctx context.Context, maxByteCount int64) ([]byte, error) {
	var output []byte
	err := self.kept.run(ctx, func(token []byte) error {
		var err error
		output, err = self.api.readSerial(ctx, token, self.kept.stack, maxByteCount)
		return err
	})
	return output, err
}

// Replaces the VM's invite.
func (self *CloudGcpKeptForTest) ReplaceInvite(ctx context.Context, invite string) error {
	return self.kept.run(ctx, func(token []byte) error {
		return self.api.replaceInvite(ctx, token, self.kept.stack, invite)
	})
}

// Deletes the VM and its disk.
func (self *CloudGcpKeptForTest) DeleteCompute(ctx context.Context) error {
	return self.kept.run(ctx, func(token []byte) error { return self.api.deleteCompute(ctx, token, self.kept.stack) })
}

// Adds a device's provider.
func (self *CloudGcpKeptForTest) AddProvider(ctx context.Context, caDer []byte, certificateSha256 string) error {
	return self.kept.run(ctx, func(token []byte) error {
		return self.api.addProvider(ctx, token, self.kept.stack, caDer, certificateSha256)
	})
}

// Removes a device's provider.
func (self *CloudGcpKeptForTest) RemoveProvider(ctx context.Context, certificateSha256 string) error {
	return self.kept.run(ctx, func(token []byte) error {
		return self.api.removeProvider(ctx, token, self.kept.stack, certificateSha256)
	})
}

// Drops the cached token.
func (self *CloudGcpKeptForTest) Drop() {
	self.kept.drop()
}

// One setup sign-in.
type CloudGcpSignInForTest struct {
	signIn *cloudGcpSignIn
}

// Begins a sign-in with redirectUri, or the loopback for "".
func (self *CloudGcpForTest) SignIn(oauth *OauthSettings, redirectUri string) (*CloudGcpSignInForTest, error) {
	signIn, err := newCloudGcpSignIn(self.api, oauth, redirectUri, false)
	if err != nil {
		return nil, err
	}
	return &CloudGcpSignInForTest{signIn: signIn}, nil
}

// Begins a page's sign-in, which comes back to returnUrl.
func (self *CloudGcpForTest) BrowserSignIn(oauth *OauthSettings, returnUrl string) (*CloudGcpSignInForTest, error) {
	signIn, err := newCloudGcpSignIn(self.api, oauth, returnUrl, true)
	if err != nil {
		return nil, err
	}
	return &CloudGcpSignInForTest{signIn: signIn}, nil
}

// The url the person opens.
func (self *CloudGcpSignInForTest) AuthorizationUrl() string {
	return self.signIn.AuthorizationUrl()
}

// The redirect uri the sign-in asked for.
func (self *CloudGcpSignInForTest) RedirectUri() string {
	return self.signIn.redirectUri
}

// Takes the redirect.
func (self *CloudGcpSignInForTest) Complete(ctx context.Context, redirectUrl string) (*CloudGcpSetupTokenForTest, error) {
	token, err := self.signIn.complete(ctx, redirectUrl)
	if err != nil {
		return nil, err
	}
	return &CloudGcpSetupTokenForTest{token: token}, nil
}

// Ends the sign-in.
func (self *CloudGcpSignInForTest) Close() {
	self.signIn.close()
}

// A setup token in memory.
type CloudGcpSetupTokenForTest struct {
	token *cloudGcpSetupToken
}

// The token while it lives.
func (self *CloudGcpSetupTokenForTest) Use(now time.Time) (string, error) {
	token, err := self.token.use(now)
	return string(token), err
}

// The bytes the token is held in, for a check that erase zeroes them.
func (self *CloudGcpSetupTokenForTest) Held() []byte {
	return self.token.token
}

// Erases the token.
func (self *CloudGcpSetupTokenForTest) Erase() {
	self.token.erase()
}

// The sentinel an error wraps, by name: access_removed, not_offered, settings, sign_in, denied, response, operation,
// not_found, exists, refused, unavailable; "" for none of them.
func CloudGcpErrorForTest(err error) string {
	for name, sentinel := range map[string]error{
		"access_removed": errCloudGcpAccessRemoved,
		"not_offered":    errCloudGcpNotOffered,
		"settings":       errCloudGcpSettings,
		"sign_in":        errCloudGcpSignIn,
		"response":       errCloudGcpResponse,
		"operation":      errCloudGcpOperation,
		"unavailable":    errCloudGcpUnavailable,
	} {
		if errors.Is(err, sentinel) {
			return name
		}
	}
	for name, sentinel := range map[string]error{
		"denied":    errCloudGcpDenied,
		"not_found": errCloudGcpNotFound,
		"exists":    errCloudGcpExists,
		"refused":   errCloudGcpRefused,
	} {
		if errors.Is(err, sentinel) {
			return name
		}
	}
	return ""
}

// Sets what the wizard sets on a sign-in it holds (CloudWizard.SignInBegin): the stack it is for, the zero Id for a new
// stack, and when it lapses.
func HoldCloudSignInForTest(start *CloudSignInStart, stackId Id, expiresAt time.Time) {
	start.stackId = stackId
	start.ExpiresMs = expiresAt.UnixMilli()
}

// The same for a stack whose making was cut off, with what the wizard read of it from its record.
func HoldCloudPlannedSignInForTest(start *CloudSignInStart, planned *CloudStackResources, expiresAt time.Time) {
	HoldCloudSignInForTest(start, planned.StackId, expiresAt)
	start.scope = &cloudSignInScope{cloud: planned.Cloud, region: planned.Region, account: planned.Account, planned: true}
}
