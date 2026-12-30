//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The GCP adapter's API against sidecartest's FakeGcp (STORAGE-814 T66; FS-143, FS-144): what a create makes and that
// it makes only that, a rerun finding what an earlier run made, and the stack's names. The world here is shared by the
// cloud_gcp_*_test.go files: one synthetic project, a fake clock, and one device's stack CA and leaf, made as
// cloud_ca.go makes them (one P-256 key, a self-signed CA whose OU is the stack id, a client leaf under it).

package sidecar_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The world's synthetic project.
const (
	testCloudGcpProject       = "ur-test-project"
	testCloudGcpProjectNumber = "123456789012"
	testCloudGcpClientId      = "test-client.apps.gcp.example"
	// the client of the type for web applications
	testCloudGcpBrowserClientId = "test-browser.apps.gcp.example"
	testCloudGcpRegion          = "us-central1"
	testCloudGcpZone            = "us-central1-a"
)

// One device's stack CA and the leaf it presents.
type testCloudGcpDevice struct {
	caDer       []byte
	sha256      string
	certificate *tls.Certificate
}

// A device's CA for stackId and a client leaf naming sidecarId, both over one P-256 key, valid from now.
func newTestCloudGcpDevice(t *testing.T, stackId sidecar.Id, sidecarId sidecar.Id, now time.Time) *testCloudGcpDevice {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ur cloud device", OrganizationalUnit: []string{stackId.String()}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDer, err := x509.CreateCertificate(rand.Reader, ca, ca, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	caCertificate, err := x509.ParseCertificate(caDer)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: hex.EncodeToString(sidecarId[:])},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(30 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	leafDer, err := x509.CreateCertificate(rand.Reader, leaf, caCertificate, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(caDer)
	return &testCloudGcpDevice{
		caDer:       caDer,
		sha256:      hex.EncodeToString(sum[:]),
		certificate: &tls.Certificate{Certificate: [][]byte{leafDer}, PrivateKey: key},
	}
}

// The world (the file's comment).
type testCloudGcpWorld struct {
	clock    *sidecartest.FakeClock
	fake     *sidecartest.FakeGcp
	settings *sidecar.CloudGcpSettings
	gcp      *sidecar.CloudGcpForTest
	stackId  sidecar.Id
	stack    *sidecar.CloudGcpStackForTest
	device   *testCloudGcpDevice
	// what an adapter's calls go through, nil for the fake's own
	transport http.RoundTripper
}

// A world with one stack's names and one device, nothing made yet.
func newTestCloudGcpWorld(t *testing.T) *testCloudGcpWorld {
	t.Helper()
	return newTestCloudGcpWorldOf(t, 0, 0)
}

// A world whose VMs' serial ports answer pages of serialPageByteCount and keep serialKeepByteCount, 0 for the fake's
// default.
func newTestCloudGcpWorldOf(t *testing.T, serialPageByteCount int, serialKeepByteCount int) *testCloudGcpWorld {
	t.Helper()
	sidecar.StandInsOnlyForTest(t)
	clock := sidecartest.NewFakeClock(time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC))
	fake := sidecartest.NewFakeGcp(&sidecartest.FakeGcpArgs{
		Project: testCloudGcpProject, ProjectNumber: testCloudGcpProjectNumber, OauthClientId: testCloudGcpClientId,
		OauthBrowserClientId: testCloudGcpBrowserClientId, BrowserRedirectUri: sidecar.DefaultCloudSettings().BrowserReturnUrl,
		Clock: clock, SerialPageByteCount: serialPageByteCount, SerialKeepByteCount: serialKeepByteCount,
	})
	settings := sidecar.DefaultCloudGcpSettings()
	settings.OauthClientId = testCloudGcpClientId
	settings.OauthBrowserClientId = testCloudGcpBrowserClientId
	settings.OauthIssuer = sidecartest.FakeGcpOauthIssuer
	settings.KindImages = map[string]string{
		"indexer":         "projects/ur-images-test/global/images/family/ur-indexer",
		"indexer_enclave": "projects/ur-images-test/global/images/family/ur-enclave",
		"agents_enclave":  "projects/ur-images-test/global/images/family/ur-enclave",
	}
	settings.OperationPollInterval = 0
	gcp, err := sidecar.NewCloudGcpForTest(settings, fake.EndpointUrls(), clock, fake.Transport())
	if err != nil {
		t.Fatal(err)
	}
	stackId := sidecar.NewId()
	return &testCloudGcpWorld{
		clock:    clock,
		fake:     fake,
		settings: settings,
		gcp:      gcp,
		stackId:  stackId,
		stack:    sidecar.NewCloudGcpStackForTest(stackId, testCloudGcpProject, "", testCloudGcpRegion, testCloudGcpZone),
		device:   newTestCloudGcpDevice(t, stackId, sidecar.NewId(), clock.Now()),
	}
}

// Create's arguments for kind on machineType, a 100 GiB disk and a synthetic invite.
func (self *testCloudGcpWorld) createArgs(kind string, machineType string) *sidecar.CloudGcpCreateArgsForTest {
	return &sidecar.CloudGcpCreateArgsForTest{
		Stack: self.stack, Kind: kind, MachineType: machineType, DataDiskGiB: 100,
		Invite: "ur-authkey-test-invite#bundle",
	}
}

// Makes the stack as the project's owner.
func (self *testCloudGcpWorld) create(t *testing.T, kind string, machineType string) {
	t.Helper()
	err := self.gcp.CreateStack(t.Context(), self.fake.OwnerToken(), self.createArgs(kind, machineType), self.device.caDer,
		self.device.sha256)
	if err != nil {
		t.Fatal(err)
	}
}

// The device's kept credential, after create set the stack's project number.
func (self *testCloudGcpWorld) kept(t *testing.T) *sidecar.CloudGcpKeptForTest {
	t.Helper()
	kept, err := self.gcp.Kept(self.stack, self.device.sha256, self.device.certificate, self.fake.MtlsTransport)
	if err != nil {
		t.Fatal(err)
	}
	return kept
}

// What the world's stack's create makes, as FakeGcp.Resources lists it.
func (self *testCloudGcpWorld) expectedResources(t *testing.T) []string {
	t.Helper()
	return testCloudGcpExpectedResources(t, self.stack, self.device.sha256)
}

// What stack's create makes with the provider of the device whose stack CA's SHA-256 is certificateSha256, as
// FakeGcp.Resources lists it.
func testCloudGcpExpectedResources(t *testing.T, stack *sidecar.CloudGcpStackForTest, certificateSha256 string) []string {
	t.Helper()
	providerId, err := sidecar.CloudGcpProviderIdForTest(certificateSha256)
	if err != nil {
		t.Fatal(err)
	}
	account := stack.ServiceAccountEmail()
	role := func(id string) string {
		return "projects/" + testCloudGcpProject + "/roles/" + id
	}
	resources := []string{
		"network:" + stack.Network,
		"subnetwork:" + stack.Subnetwork,
		"disk:" + stack.Disk,
		"instance:" + stack.Instance,
		"service_account:" + account,
		"account_binding:" + account + ":roles/iam.workloadIdentityUser=" + sidecar.CloudGcpPrincipalSetPrefixForTest +
			"projects/" + testCloudGcpProjectNumber + "/locations/global/workloadIdentityPools/" + stack.Pool + "/*",
		"role:" + role(stack.InstanceRole),
		"role:" + role(stack.ProjectRole),
		"role:" + role(stack.ProviderRole),
		"pool:" + stack.Pool,
		"provider:" + stack.Pool + "/" + providerId,
		"project_binding:" + role(stack.ProjectRole) + "=serviceAccount:" + account,
		"project_binding:" + role(stack.ProviderRole) + "=serviceAccount:" + account,
	}
	slices.Sort(resources)
	return resources
}

func TestCloudGcpCreateMakesOnlyTheStack(t *testing.T) {
	world := newTestCloudGcpWorld(t)
	world.create(t, "indexer_enclave", "n2d-standard-2")
	if got, want := world.fake.Resources(), world.expectedResources(t); !slices.Equal(got, want) {
		t.Fatalf("resources\n got %q\nwant %q", got, want)
	}
	services := []string{}
	for _, name := range []string{"cloudbilling", "compute", "iam", "iamcredentials", "sts"} {
		services = append(services, name+"."+sidecar.CloudGcpServiceDomainForTest)
	}
	if got := world.fake.EnabledServices(); !slices.Equal(got, services) {
		t.Errorf("services %q", got)
	}
	if world.stack.ProjectNumber != testCloudGcpProjectNumber {
		t.Errorf("project number %q", world.stack.ProjectNumber)
	}
	// the instance role is bound on the VM and the disk themselves, to the stack's account alone
	policy := world.fake.InstancePolicy(world.stack.Instance)
	if len(policy) != 1 || policy[0].Role != "projects/"+testCloudGcpProject+"/roles/"+world.stack.InstanceRole ||
		!slices.Equal(policy[0].Members, []string{"serviceAccount:" + world.stack.ServiceAccountEmail()}) {
		t.Errorf("instance policy %+v", policy)
	}
	// every create call went out under the owner's sign-in, none unauthenticated
	for _, call := range world.fake.Calls() {
		if call.Principal != "owner" || call.Status != http.StatusOK {
			t.Errorf("call %+v", call)
		}
	}
}

func TestCloudGcpRerunFindsByLabelAndName(t *testing.T) {
	world := newTestCloudGcpWorld(t)
	world.create(t, "indexer", "n2d-standard-2")
	before := world.fake.Resources()
	// a rerun after a crash finds each resource made and makes nothing twice
	world.create(t, "indexer", "n2d-standard-2")
	if after := world.fake.Resources(); !slices.Equal(before, after) {
		t.Fatalf("rerun changed the resources\nbefore %q\n after %q", before, after)
	}
	owner := world.fake.OwnerToken()
	name, zone, err := world.gcp.FindInstance(t.Context(), owner, testCloudGcpProject, world.stackId)
	if err != nil || name != world.stack.Instance || zone != testCloudGcpZone {
		t.Fatalf("found %q in %q: %v", name, zone, err)
	}
	// another stack's id finds nothing
	name, _, err = world.gcp.FindInstance(t.Context(), owner, testCloudGcpProject, sidecar.NewId())
	if err != nil || name != "" {
		t.Fatalf("another stack found %q: %v", name, err)
	}
}

func TestCloudGcpStackNamesFitGoogleLimits(t *testing.T) {
	stack := sidecar.NewCloudGcpStackForTest(sidecar.NewId(), testCloudGcpProject, testCloudGcpProjectNumber,
		testCloudGcpRegion, testCloudGcpZone)
	// compute names at most 63, a service account id 6 to 30, a pool id 4 to 32, role ids with no hyphen
	for name, limit := range map[string]int{
		stack.Network: 63, stack.Subnetwork: 63, stack.Instance: 63, stack.Disk: 63, stack.ServiceAccountId: 30,
		stack.Pool: 32,
	} {
		if limit < len(name) || !strings.HasPrefix(name, "ur-") {
			t.Errorf("%q past %d", name, limit)
		}
	}
	for _, role := range []string{stack.InstanceRole, stack.ProjectRole, stack.ProviderRole} {
		if strings.Contains(role, "-") || 64 < len(role) {
			t.Errorf("role %q", role)
		}
	}
	providerId, err := sidecar.CloudGcpProviderIdForTest(strings.Repeat("ab", 32))
	if err != nil || 32 < len(providerId) || !strings.HasPrefix(providerId, "ur-") {
		t.Errorf("provider %q: %v", providerId, err)
	}
	if _, err := sidecar.CloudGcpProviderIdForTest("not hex"); err == nil {
		t.Error("a digest that is no hex was taken")
	}
}

func TestCloudGcpStackFromNamesRefusesOtherNames(t *testing.T) {
	stack := sidecar.NewCloudGcpStackForTest(sidecar.NewId(), testCloudGcpProject, testCloudGcpProjectNumber,
		testCloudGcpRegion, testCloudGcpZone)
	read, err := sidecar.CloudGcpStackFromNamesForTest(stack, stack.NamesForTest())
	if err != nil || read.Instance != stack.Instance || read.ProjectNumber != testCloudGcpProjectNumber {
		t.Fatalf("names did not read back: %v", err)
	}
	// a record edited to point at another VM is refused, so no call reaches a resource the stack did not make
	edited := stack.NamesForTest()
	edited["instance"] = "someone-elses-vm"
	if _, err := sidecar.CloudGcpStackFromNamesForTest(stack, edited); err == nil {
		t.Error("an edited instance name was taken")
	}
	edited = stack.NamesForTest()
	edited["project_number"] = "12x"
	if _, err := sidecar.CloudGcpStackFromNamesForTest(stack, edited); err == nil {
		t.Error("a project number that is no number was taken")
	}
}

func TestCloudGcpSettingsDefaultsAreFresh(t *testing.T) {
	first := sidecar.DefaultCloudGcpSettings()
	first.DataDiskTypes["n2d"] = "changed"
	first.RegionZones["us-central1"][0] = "changed"
	second := sidecar.DefaultCloudGcpSettings()
	if second.DataDiskTypes["n2d"] == "changed" || second.RegionZones["us-central1"][0] == "changed" {
		t.Error("defaults share their maps")
	}
	// the endpoints are the engine's offer's, one default for each service the adapter calls
	endpoints := sidecar.DefaultCloudSettings().Clouds[sidecar.CloudGcp].EndpointUrls
	for _, service := range []string{
		sidecar.CloudGcpServiceCompute, sidecar.CloudGcpServiceIam, sidecar.CloudGcpServiceSts,
		sidecar.CloudGcpServiceIamCredentials, sidecar.CloudGcpServiceCloudBilling, sidecar.CloudGcpServiceServiceUsage,
		sidecar.CloudGcpServiceResourceManager, sidecar.CloudGcpServiceOauthAuthorize, sidecar.CloudGcpServiceOauthToken,
		sidecar.CloudGcpServiceOpenidConnect,
	} {
		if !strings.HasPrefix(endpoints[service], "https://") {
			t.Errorf("no default endpoint for %s", service)
		}
	}
	if second.TokenLifetime != 900*time.Second || !second.ProviderRoleConditioned || len(second.KindImages) != 0 ||
		second.OauthClientId != "" {
		t.Errorf("defaults %+v", second)
	}
	// with no image the release named, create is refused before anything is sent
	world := newTestCloudGcpWorld(t)
	world.settings.KindImages = map[string]string{}
	err := world.gcp.CreateStack(t.Context(), world.fake.OwnerToken(), world.createArgs("indexer", "n2d-standard-2"),
		world.device.caDer, world.device.sha256)
	if sidecar.CloudGcpErrorForTest(err) != "settings" {
		t.Fatalf("create with no image: %v", err)
	}
	if resources := world.fake.Resources(); len(resources) != 0 {
		t.Errorf("made %q", resources)
	}
}

// A catalog page holding one synthetic SKU of id skuId, and nextPageToken where it is not "".
func testCloudGcpCatalogPage(skuId string, nextPageToken string) string {
	page := `{"skus":[{"name":"services/6F81-5844-456A/skus/` + skuId + `","skuId":"` + skuId + `",` +
		`"description":"synthetic core","category":{"resourceFamily":"Compute","resourceGroup":"test","usageType":"OnDemand"},` +
		`"serviceRegions":["` + testCloudGcpRegion + `"],"pricingInfo":[{"effectiveTime":"2026-12-01T00:00:00Z",` +
		`"pricingExpression":{"usageUnit":"h","tieredRates":[{"unitPrice":{"currencyCode":"USD","units":"0","nanos":31611000}}]}}]}]`
	if nextPageToken != "" {
		page += `,"nextPageToken":"` + nextPageToken + `"`
	}
	return page + "}"
}

func TestCloudGcpCatalogReadsEveryPage(t *testing.T) {
	world := newTestCloudGcpWorld(t)
	world.fake.SetCatalogPages([]string{
		testCloudGcpCatalogPage("TEST-0001", "page-1"),
		testCloudGcpCatalogPage("TEST-0002", "page-2"),
		testCloudGcpCatalogPage("TEST-0003", ""),
	})
	owner := world.fake.OwnerToken()
	ids, err := world.gcp.CatalogSkuIds(t.Context(), owner)
	if err != nil || !slices.Equal(ids, []string{"TEST-0001", "TEST-0002", "TEST-0003"}) {
		t.Fatalf("skus %q: %v", ids, err)
	}
	// past the settings' pages the read is refused whole
	world.settings.ListPageMaxCount = 2
	if _, err := world.gcp.CatalogSkuIds(t.Context(), owner); sidecar.CloudGcpErrorForTest(err) != "response" {
		t.Errorf("past the pages: %v", err)
	}
	world.settings.ListPageMaxCount = 64
	// a page that points back at an earlier one does not loop
	world.fake.SetCatalogPages([]string{
		testCloudGcpCatalogPage("TEST-0001", "page-1"),
		testCloudGcpCatalogPage("TEST-0002", "page-1"),
	})
	if _, err := world.gcp.CatalogSkuIds(t.Context(), owner); sidecar.CloudGcpErrorForTest(err) != "response" {
		t.Errorf("a repeated token: %v", err)
	}
	// with no token the catalog is not read
	if _, err := world.gcp.CatalogSkuIds(t.Context(), ""); sidecar.CloudGcpErrorForTest(err) != "denied" {
		t.Errorf("no token: %v", err)
	}
}

// The app's sign-in callback the adapter tests hand the sign-in, so no loopback listens.
const testCloudGcpRedirectUri = "https://app.gcp.example/oauth/gcp"

// A synthetic invite; no network minted it.
const testCloudGcpInvite = "ur-authkey-test-invite#bundle"

// One keychain namespace in memory, as a device's core namespace holds its stack keys, CAs and kept credentials.
type testCloudGcpSecrets struct {
	stateLock sync.Mutex
	values    map[string][]byte
}

// An empty keychain.
func newTestCloudGcpSecrets() *testCloudGcpSecrets {
	return &testCloudGcpSecrets{values: map[string][]byte{}}
}

// A copy of the value under name.
func (self *testCloudGcpSecrets) Get(name string) ([]byte, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	value, ok := self.values[name]
	if !ok {
		return nil, sidecar.ErrSidecarStoreAbsent
	}
	return slices.Clone(value), nil
}

// Keeps a copy of value under name.
func (self *testCloudGcpSecrets) Put(name string, value []byte) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.values[name] = slices.Clone(value)
	return nil
}

// Takes name away.
func (self *testCloudGcpSecrets) Delete(name string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.values, name)
	return nil
}

// The names starting with prefix, sorted.
func (self *testCloudGcpSecrets) List(prefix string) ([]string, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	names := []string{}
	for name := range self.values {
		if strings.HasPrefix(name, prefix) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names, nil
}

// Whether any value holds needle.
func (self *testCloudGcpSecrets) holds(needle string) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, value := range self.values {
		if strings.Contains(string(value), needle) {
			return true
		}
	}
	return false
}

// One device on the GCP adapter: its keychain, keys, kept credentials and sidecar, its adapter over the world's fake.
type testCloudGcpAdapterDevice struct {
	world       *testCloudGcpWorld
	secrets     *testCloudGcpSecrets
	keyring     *sidecar.CloudKeyring
	credentials *sidecar.CloudCredentialStore
	sidecarId   sidecar.Id
	adapter     *sidecar.CloudGcpAdapter
}

// The engine's settings over the world's fake: its endpoints the offer's, and the world's GCP settings, an OAuth client
// and the release's images among them.
func (self *testCloudGcpWorld) cloudSettings() *sidecar.CloudSettings {
	settings := sidecar.DefaultCloudSettings()
	settings.Clouds[sidecar.CloudGcp].EndpointUrls = self.fake.EndpointUrls()
	settings.Gcp = self.settings
	return settings
}

// A new device with an empty keychain, on settings, nil for the world's.
func (self *testCloudGcpWorld) adapterDevice(t *testing.T, settings *sidecar.CloudSettings) *testCloudGcpAdapterDevice {
	t.Helper()
	return self.adapterDeviceOf(t, settings, false)
}

// The same, which is ur.io's page where browser holds.
func (self *testCloudGcpWorld) adapterDeviceOf(t *testing.T, settings *sidecar.CloudSettings, browser bool) *testCloudGcpAdapterDevice {
	t.Helper()
	if settings == nil {
		settings = self.cloudSettings()
	}
	secrets := newTestCloudGcpSecrets()
	keyring, err := sidecar.NewCloudKeyring(&sidecar.CloudKeyringArgs{Secrets: secrets, Now: self.clock.Now, Settings: settings})
	if err != nil {
		t.Fatal(err)
	}
	credentials := sidecar.NewCloudCredentialStore(secrets)
	sidecarId := sidecar.NewId()
	transport := self.transport
	if transport == nil {
		transport = self.fake.Transport()
	}
	adapter, err := sidecar.NewCloudGcpAdapter(&sidecar.CloudGcpAdapterArgs{
		Keyring: keyring, Credentials: credentials,
		SidecarId:     func() (sidecar.Id, error) { return sidecarId, nil },
		Clock:         self.clock,
		HttpClient:    &http.Client{Transport: transport},
		MtlsTransport: self.fake.MtlsTransport,
		RedirectUri:   testCloudGcpRedirectUri,
		Browser:       browser,
		Settings:      settings,
	})
	if err != nil {
		t.Fatal(err)
	}
	return &testCloudGcpAdapterDevice{
		world: self, secrets: secrets, keyring: keyring, credentials: credentials, sidecarId: sidecarId, adapter: adapter,
	}
}

// Begins a sign-in for stackId, the zero Id for a new stack, held as the wizard holds one.
func (self *testCloudGcpAdapterDevice) beginSignIn(t *testing.T, stackId sidecar.Id) *sidecar.CloudSignInStart {
	t.Helper()
	start, err := self.adapter.BeginSignIn(t.Context(), &sidecar.CloudSignInBeginArgs{Cloud: sidecar.CloudGcp, StackId: stackId})
	if err != nil {
		t.Fatal(err)
	}
	sidecar.HoldCloudSignInForTest(start, stackId, self.world.clock.Now().Add(10*time.Minute))
	return start
}

// Signs in for stackId through the fake's consent, picking the world's project, the redirect handed at the end.
func (self *testCloudGcpAdapterDevice) signIn(t *testing.T, stackId sidecar.Id) *sidecar.CloudCredential {
	t.Helper()
	start := self.beginSignIn(t, stackId)
	redirect, err := self.world.fake.Approve(start.Url)
	if err != nil {
		t.Fatal(err)
	}
	answer, err := json.Marshal(map[string]string{"redirect_url": redirect, "project": testCloudGcpProject})
	if err != nil {
		t.Fatal(err)
	}
	credential, err := self.adapter.EndSignIn(t.Context(), start, string(answer))
	if err != nil {
		t.Fatal(err)
	}
	return credential
}

// The device's identity for stackId, its key and CA made.
func (self *testCloudGcpAdapterDevice) identity(t *testing.T, stackId sidecar.Id) *sidecar.CloudDeviceIdentity {
	t.Helper()
	identity, err := self.keyring.Identity(stackId, self.sidecarId, true)
	if err != nil {
		t.Fatal(err)
	}
	return identity
}

// The plan of kind on shape in the world's region, the least disk.
func (self *testCloudGcpAdapterDevice) plan(t *testing.T, kind string, shape string) *sidecar.CloudPlan {
	t.Helper()
	plan, err := self.adapter.Plan(t.Context(), &sidecar.CloudPlanArgs{Cloud: sidecar.CloudGcp, Kind: kind, Shape: shape, Region: testCloudGcpRegion})
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

// Signs in for a new stack and creates a plain indexer on cpu-2, answering its id and resources.
func (self *testCloudGcpAdapterDevice) createStack(t *testing.T) (sidecar.Id, *sidecar.CloudStackResources) {
	t.Helper()
	self.signIn(t, sidecar.Id{})
	stackId := sidecar.NewId()
	resources, err := self.adapter.CreateStack(t.Context(), &sidecar.CloudCreateArgs{
		StackId: stackId, Plan: self.plan(t, sidecar.CloudKindIndexer, "cpu-2"), Invite: testCloudGcpInvite,
		Identity: self.identity(t, stackId),
	})
	if err != nil {
		t.Fatal(err)
	}
	return stackId, resources
}

// Fails t unless err is a CloudError of code.
func testCloudGcpRefusedWith(t *testing.T, what string, err error, code string) {
	t.Helper()
	if sidecar.CloudErrorCode(err) != code {
		t.Fatalf("%s: %v, want %s", what, err, code)
	}
}

// The adapter's path for a new stack (QD-1857): with no sign-in it looks for and makes nothing; the sign-in lists the
// project with its billing and keeps the setup the person's pick names; create makes the stack there, keeps the
// device's credential and spends the setup, so every later call carries the kept credential alone; the kept
// credential finds the stack, reads the console, stops, resizes, starts and replaces the invite; delete without a
// sign-in removes the VM and disk and asks for one, and after a sign-in for the stack removes the rest. No token Google
// issued reaches the keychain.
func TestCloudGcpAdapterNewStackFromSignInToDelete(t *testing.T) {
	world := newTestCloudGcpWorld(t)
	device := world.adapterDevice(t, nil)
	adapter := device.adapter
	ctx := t.Context()

	stackId := sidecar.NewId()
	plan := device.plan(t, sidecar.CloudKindIndexer, "cpu-2")
	if plan.MachineType != "n2d-standard-2" || plan.DataDiskGiB != 10 || plan.Price != nil {
		t.Fatalf("the plan: %+v", plan)
	}
	args := &sidecar.CloudCreateArgs{StackId: stackId, Plan: plan, Invite: testCloudGcpInvite, Identity: device.identity(t, stackId)}
	_, err := adapter.FindStack(ctx, stackId)
	testCloudGcpRefusedWith(t, "find with no sign-in", err, sidecar.CloudCodeSignIn)
	_, err = adapter.CreateStack(ctx, args)
	testCloudGcpRefusedWith(t, "create with no sign-in", err, sidecar.CloudCodeSignIn)
	if calls := world.fake.Calls(); len(calls) != 0 {
		t.Fatalf("calls with no sign-in: %+v", calls)
	}

	// the sign-in: the person's consent, the projects with billing, the project picked
	start := device.beginSignIn(t, sidecar.Id{})
	redirect, err := world.fake.Approve(start.Url)
	if err != nil {
		t.Fatal(err)
	}
	projects, err := adapter.SignInProjects(ctx, start, redirect)
	if err != nil {
		t.Fatal(err)
	}
	if len(projects) != 1 || projects[0].Id != testCloudGcpProject || projects[0].BillingEnabled == nil || !*projects[0].BillingEnabled {
		t.Fatalf("the projects: %+v", projects)
	}
	credential, err := adapter.EndSignIn(ctx, start, `{"project":"`+testCloudGcpProject+`"}`)
	if err != nil {
		t.Fatal(err)
	}
	if credential.StackId != (sidecar.Id{}) || credential.Account != testCloudGcpProject || len(credential.Identifiers) != 0 {
		t.Fatalf("the new stack's credential: %+v", credential)
	}

	// create: nothing found, the stack made in the picked project, the device's credential kept, the setup spent
	if found, err := adapter.FindStack(ctx, stackId); err != nil || found != nil {
		t.Fatalf("found before create: %+v, %v", found, err)
	}
	resources, err := adapter.CreateStack(ctx, args)
	if err != nil {
		t.Fatal(err)
	}
	stack := sidecar.NewCloudGcpStackForTest(stackId, testCloudGcpProject, testCloudGcpProjectNumber, testCloudGcpRegion, testCloudGcpZone)
	if resources.StackId != stackId || resources.Cloud != sidecar.CloudGcp || resources.Account != testCloudGcpProject ||
		resources.Region != testCloudGcpRegion || !maps.Equal(resources.Names, stack.NamesForTest()) {
		t.Fatalf("the resources: %+v", resources)
	}
	if got, want := world.fake.Resources(), testCloudGcpExpectedResources(t, stack, args.Identity.CertificateSha256); !slices.Equal(got, want) {
		t.Fatalf("resources\n got %q\nwant %q", got, want)
	}
	if metadata := world.fake.InstanceMetadata(stack.Instance); len(metadata) != 1 || metadata["ur-invite"] != testCloudGcpInvite {
		t.Fatalf("the VM's metadata: %q", metadata)
	}
	kept, err := device.credentials.Get(stackId)
	if err != nil || kept == nil || kept.Account != testCloudGcpProject || !maps.Equal(kept.Identifiers, resources.Names) {
		t.Fatalf("the kept credential: %+v, %v", kept, err)
	}
	other := *args
	other.StackId = sidecar.NewId()
	_, err = adapter.CreateStack(ctx, &other)
	testCloudGcpRefusedWith(t, "a second stack on a spent setup", err, sidecar.CloudCodeSignIn)
	createCalls := len(world.fake.Calls())

	// the kept credential from here
	found, err := adapter.FindStack(ctx, stackId)
	if err != nil || found == nil || !maps.Equal(found.Names, resources.Names) {
		t.Fatalf("found after create: %+v, %v", found, err)
	}
	if err := world.fake.WriteSerial(stack.Instance, "ur-cloud-v1 boot test line\n"); err != nil {
		t.Fatal(err)
	}
	output, err := adapter.ReadConsole(ctx, resources, 1024*1024)
	if err != nil || string(output) != "ur-cloud-v1 boot test line\n" {
		t.Fatalf("the console: %q, %v", output, err)
	}
	status, err := adapter.Status(ctx, resources)
	if err != nil || status.State != "running" || status.MachineType != "n2d-standard-2" || status.DataDiskGiB != 10 {
		t.Fatalf("the status: %+v, %v", status, err)
	}
	err = adapter.Resize(ctx, resources, "n2d-standard-4", 0)
	testCloudGcpRefusedWith(t, "a running VM's resize", err, sidecar.CloudCodeConflict)
	if err := adapter.Stop(ctx, resources); err != nil {
		t.Fatal(err)
	}
	err = adapter.Resize(ctx, resources, "c3-standard-4", 0)
	testCloudGcpRefusedWith(t, "a resize to another family", err, sidecar.CloudCodeNotOffered)
	if err := adapter.Resize(ctx, resources, "n2d-standard-4", 20); err != nil {
		t.Fatal(err)
	}
	if err := adapter.Start(ctx, resources); err != nil {
		t.Fatal(err)
	}
	status, err = adapter.Status(ctx, resources)
	if err != nil || status.State != "running" || status.MachineType != "n2d-standard-4" || status.DataDiskGiB != 20 {
		t.Fatalf("the status after resize: %+v, %v", status, err)
	}
	if err := adapter.ReplaceInvite(ctx, resources, "ur-authkey-test-replacement#bundle"); err != nil {
		t.Fatal(err)
	}
	if metadata := world.fake.InstanceMetadata(stack.Instance); metadata["ur-invite"] != "ur-authkey-test-replacement#bundle" {
		t.Fatalf("the replaced invite: %q", metadata)
	}
	for _, call := range world.fake.Calls()[createCalls:] {
		if call.Principal == "owner" || call.Principal == "none" {
			t.Errorf("a call after create carried no kept credential: %+v", call)
		}
	}

	// delete with the kept credential alone: the VM and disk go, the rest waits for a sign-in
	err = adapter.Delete(ctx, resources)
	testCloudGcpRefusedWith(t, "delete with no sign-in", err, sidecar.CloudCodeSignIn)
	left := world.fake.Resources()
	if slices.Contains(left, "instance:"+stack.Instance) || slices.Contains(left, "disk:"+stack.Disk) || !slices.Contains(left, "pool:"+stack.Pool) {
		t.Fatalf("after the kept delete: %q", left)
	}
	if again := device.signIn(t, stackId); !maps.Equal(again.Identifiers, resources.Names) || again.StackId != stackId {
		t.Fatalf("the stack's sign-in with its VM gone: %+v", again)
	}
	if err := adapter.Delete(ctx, resources); err != nil {
		t.Fatal(err)
	}
	if left := world.fake.Resources(); len(left) != 0 {
		t.Fatalf("left after delete: %q", left)
	}
	for _, token := range world.fake.IssuedTokens() {
		if device.secrets.holds(token) {
			t.Fatal("a token Google issued is in the keychain")
		}
	}
}

// A create whose answer to the VM's insert was lost, as a killed app leaves it, made the VM and kept no credential: the
// next look finds the VM by its label, makes the roles on it and its disk that were missing, and keeps the credential,
// so the console reads and the stack is the one a whole create makes, its VM inserted once.
func TestCloudGcpAdapterFinishesAStoppedCreate(t *testing.T) {
	world := newTestCloudGcpWorld(t)
	device := world.adapterDevice(t, nil)
	ctx := t.Context()
	device.signIn(t, sidecar.Id{})
	stackId := sidecar.NewId()
	identity := device.identity(t, stackId)
	inserts := func(call sidecartest.FakeGcpCall) bool {
		return call.Method == http.MethodPost && strings.HasSuffix(call.Path, "/instances")
	}
	world.fake.LoseAnswers(inserts)
	if _, err := device.adapter.CreateStack(ctx, &sidecar.CloudCreateArgs{
		StackId: stackId, Plan: device.plan(t, sidecar.CloudKindIndexer, "cpu-2"), Invite: testCloudGcpInvite, Identity: identity,
	}); err == nil {
		t.Fatal("a create whose answer was lost succeeded")
	}
	world.fake.LoseAnswers(nil)
	if kept, err := device.credentials.Get(stackId); err != nil || kept != nil {
		t.Fatalf("the stopped create kept %+v, %v", kept, err)
	}
	found, err := device.adapter.FindStack(ctx, stackId)
	if err != nil || found == nil {
		t.Fatalf("found after the stopped create: %+v, %v", found, err)
	}
	stack := sidecar.NewCloudGcpStackForTest(stackId, testCloudGcpProject, testCloudGcpProjectNumber, testCloudGcpRegion, testCloudGcpZone)
	if got, want := world.fake.Resources(), testCloudGcpExpectedResources(t, stack, identity.CertificateSha256); !slices.Equal(got, want) {
		t.Fatalf("resources\n got %q\nwant %q", got, want)
	}
	if err := world.fake.WriteSerial(stack.Instance, "ur-cloud-v1 boot test line\n"); err != nil {
		t.Fatal(err)
	}
	if output, err := device.adapter.ReadConsole(ctx, found, 1024*1024); err != nil || string(output) != "ur-cloud-v1 boot test line\n" {
		t.Fatalf("the console under the kept credential: %q, %v", output, err)
	}
	count := 0
	for _, call := range world.fake.Calls() {
		if inserts(call) {
			count += 1
		}
	}
	if count != 1 {
		t.Fatalf("the VM was inserted %d times", count)
	}
}

// A create the project's quota refused leaves a disk that bills, a network and identities, and no VM: the refusal is
// CLOUD_REFUSED naming Google's code, and deleting it where it was planned, under the same sign-in, leaves nothing. A
// second delete finds nothing left, and a device without a sign-in is asked for one.
func TestCloudGcpAdapterDeletesAPartialStack(t *testing.T) {
	world := newTestCloudGcpWorld(t)
	device := world.adapterDevice(t, nil)
	ctx := t.Context()
	device.signIn(t, sidecar.Id{})
	stackId := sidecar.NewId()
	world.fake.SetQuotaSpent(true)
	args := &sidecar.CloudCreateArgs{
		StackId: stackId, Plan: device.plan(t, sidecar.CloudKindIndexer, "cpu-2"), Invite: testCloudGcpInvite, Identity: device.identity(t, stackId),
	}
	planned, err := device.adapter.PlanStack(ctx, args)
	if err != nil {
		t.Fatal(err)
	}
	args.Planned = planned
	_, err = device.adapter.CreateStack(ctx, args)
	testCloudGcpRefusedWith(t, "a create past the quota", err, sidecar.CloudCodeRefused)
	if !strings.Contains(err.Error(), "QUOTA_EXCEEDED") {
		t.Fatalf("the refusal does not name Google's code: %v", err)
	}
	stack := sidecar.NewCloudGcpStackForTest(stackId, testCloudGcpProject, testCloudGcpProjectNumber, testCloudGcpRegion, testCloudGcpZone)
	if left := world.fake.Resources(); !slices.Contains(left, "disk:"+stack.Disk) || slices.Contains(left, "instance:"+stack.Instance) {
		t.Fatalf("after the refused create: %q", left)
	}
	if found, err := device.adapter.FindStack(ctx, stackId); err != nil || found != nil {
		t.Fatalf("found with no VM: %+v, %v", found, err)
	}
	if err := device.adapter.Delete(ctx, planned); err != nil {
		t.Fatal(err)
	}
	if left := world.fake.Resources(); len(left) != 0 {
		t.Fatalf("left after the partial delete: %q", left)
	}
	if err := device.adapter.Delete(ctx, planned); err != nil {
		t.Fatalf("a delete of what is gone: %v", err)
	}
	testCloudGcpRefusedWith(t, "a delete without a sign-in", world.adapterDevice(t, nil).adapter.Delete(ctx, planned), sidecar.CloudCodeSignIn)
}

// Billing off stops the VM in Google's words and refuses its start CLOUD_REFUSED, the device's credential kept: once
// billing is back it starts the VM, whose status gives no reason.
func TestCloudGcpAdapterBillingStop(t *testing.T) {
	world := newTestCloudGcpWorld(t)
	device := world.adapterDevice(t, nil)
	ctx := t.Context()
	_, resources := device.createStack(t)
	world.fake.StopForBilling()
	if status, err := device.adapter.Status(ctx, resources); err != nil || status.State != "stopped" || status.Reason != sidecartest.FakeGcpBillingStop {
		t.Fatalf("the VM Google stopped: %+v, %v", status, err)
	}
	testCloudGcpRefusedWith(t, "a start with billing off", device.adapter.Start(ctx, resources), sidecar.CloudCodeRefused)
	world.fake.SetBilling(true)
	if err := device.adapter.Start(ctx, resources); err != nil {
		t.Fatal(err)
	}
	if status, err := device.adapter.Status(ctx, resources); err != nil || status.State != "running" || status.Reason != "" {
		t.Fatalf("the VM started again: %+v, %v", status, err)
	}
}

// Each device signs in itself (QD-1670): a second device's sign-in for the stack adds its own provider and keeps its
// own credential, with which it acts; removing its identity closes its access, CLOUD_ACCESS_REMOVED, and leaves the
// first device's.
func TestCloudGcpAdapterSecondDeviceSignsInItself(t *testing.T) {
	world := newTestCloudGcpWorld(t)
	first := world.adapterDevice(t, nil)
	stackId, resources := first.createStack(t)
	ctx := t.Context()

	second := world.adapterDevice(t, nil)
	_, err := second.adapter.Status(ctx, resources)
	testCloudGcpRefusedWith(t, "a device that never signed in", err, sidecar.CloudCodeSignIn)
	credential := second.signIn(t, stackId)
	if credential.StackId != stackId || !maps.Equal(credential.Identifiers, resources.Names) {
		t.Fatalf("the second device's credential: %+v", credential)
	}
	// the wizard keeps what EndSignIn answers
	if err := second.credentials.Put(credential); err != nil {
		t.Fatal(err)
	}
	stack := sidecar.NewCloudGcpStackForTest(stackId, testCloudGcpProject, testCloudGcpProjectNumber, testCloudGcpRegion, testCloudGcpZone)
	if providers := world.fake.Providers(stack.Pool); len(providers) != 2 {
		t.Fatalf("the pool's providers: %q", providers)
	}
	if status, err := second.adapter.Status(ctx, resources); err != nil || status.State != "running" {
		t.Fatalf("the second device's status: %+v, %v", status, err)
	}
	secondIdentity, err := second.keyring.Identity(stackId, second.sidecarId, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.adapter.RemoveIdentity(ctx, resources, secondIdentity.CertificateSha256); err != nil {
		t.Fatal(err)
	}
	// a new process holds no token: the next act exchanges the leaf again
	world.clock.Advance(world.settings.TokenLifetime)
	_, err = second.adapter.Status(ctx, resources)
	testCloudGcpRefusedWith(t, "the removed device", err, sidecar.CloudCodeAccessRemoved)
	if status, err := first.adapter.Status(ctx, resources); err != nil || status.State != "running" {
		t.Fatalf("the first device's status: %+v, %v", status, err)
	}
	// the first device's provider deleted in the console: its access is removed too
	firstIdentity, err := first.keyring.Identity(stackId, first.sidecarId, false)
	if err != nil {
		t.Fatal(err)
	}
	providerId, err := sidecar.CloudGcpProviderIdForTest(firstIdentity.CertificateSha256)
	if err != nil {
		t.Fatal(err)
	}
	world.fake.DeleteProvider(stack.Pool, providerId)
	world.clock.Advance(world.settings.TokenLifetime)
	_, err = first.adapter.Status(ctx, resources)
	testCloudGcpRefusedWith(t, "a device whose provider was deleted", err, sidecar.CloudCodeAccessRemoved)
}

// The sign-in's and the plan's refusals: no OAuth client in the build, an answer of another form or with no project,
// a project the account does not reach, the person's denial; a region, disk or enclave family the offer lacks. A
// refused sign-in keeps no setup, so create stays refused.
func TestCloudGcpAdapterSignInAndPlanRefusals(t *testing.T) {
	world := newTestCloudGcpWorld(t)
	ctx := t.Context()

	noClient := world.cloudSettings()
	gcp := *world.settings
	gcp.OauthClientId = ""
	noClient.Gcp = &gcp
	_, err := world.adapterDevice(t, noClient).adapter.BeginSignIn(ctx, &sidecar.CloudSignInBeginArgs{Cloud: sidecar.CloudGcp})
	testCloudGcpRefusedWith(t, "a build with no OAuth client", err, sidecar.CloudCodeNotOffered)

	device := world.adapterDevice(t, nil)
	for _, answer := range []string{
		"not json",
		`{"project":"x"}`,
		`{"project":"Ur-Test-Project"}`,
		`{"project":"` + testCloudGcpProject + `","extra":true}`,
	} {
		start := device.beginSignIn(t, sidecar.Id{})
		_, err := device.adapter.EndSignIn(ctx, start, answer)
		testCloudGcpRefusedWith(t, "the answer "+answer, err, sidecar.CloudCodeInvalid)
	}
	start := device.beginSignIn(t, sidecar.Id{})
	redirect, err := world.fake.Approve(start.Url)
	if err != nil {
		t.Fatal(err)
	}
	answer, _ := json.Marshal(map[string]string{"redirect_url": redirect, "project": "another-project"})
	_, err = device.adapter.EndSignIn(ctx, start, string(answer))
	testCloudGcpRefusedWith(t, "a project the account does not reach", err, sidecar.CloudCodeInvalid)
	start = device.beginSignIn(t, sidecar.Id{})
	denied, err := world.fake.Deny(start.Url)
	if err != nil {
		t.Fatal(err)
	}
	answer, _ = json.Marshal(map[string]string{"redirect_url": denied, "project": testCloudGcpProject})
	_, err = device.adapter.EndSignIn(ctx, start, string(answer))
	testCloudGcpRefusedWith(t, "the person's denial", err, sidecar.CloudCodeSignIn)
	stackId := sidecar.NewId()
	_, err = device.adapter.CreateStack(ctx, &sidecar.CloudCreateArgs{
		StackId: stackId, Plan: device.plan(t, sidecar.CloudKindIndexer, "cpu-2"), Invite: testCloudGcpInvite,
		Identity: device.identity(t, stackId),
	})
	testCloudGcpRefusedWith(t, "create after refused sign-ins", err, sidecar.CloudCodeSignIn)

	for _, args := range []*sidecar.CloudPlanArgs{
		{Cloud: sidecar.CloudGcp, Kind: sidecar.CloudKindIndexer, Shape: "cpu-2", Region: "us-east1"},
		{Cloud: sidecar.CloudGcp, Kind: sidecar.CloudKindIndexer, Shape: "cpu-3", Region: testCloudGcpRegion},
		{Cloud: sidecar.CloudGcp, Kind: sidecar.CloudKindIndexer, Shape: "cpu-2", Region: testCloudGcpRegion, DataDiskGiB: 64*1024 + 1},
		{Cloud: sidecar.CloudAws, Kind: sidecar.CloudKindIndexer, Shape: "cpu-2", Region: testCloudGcpRegion},
	} {
		_, err := device.adapter.Plan(ctx, args)
		testCloudGcpRefusedWith(t, fmt.Sprintf("the plan %+v", args), err, sidecar.CloudCodeNotOffered)
	}
	noSevSnp := world.cloudSettings()
	families := *world.settings
	families.FamilyConfidentialTypes = map[string]string{"c3": sidecar.CloudGcpConfidentialTdx}
	noSevSnp.Gcp = &families
	enclaveless := world.adapterDevice(t, noSevSnp)
	_, err = enclaveless.adapter.Plan(ctx, &sidecar.CloudPlanArgs{Cloud: sidecar.CloudGcp, Kind: sidecar.CloudKindAgentsEnclave, Shape: "cpu-2", Region: testCloudGcpRegion})
	testCloudGcpRefusedWith(t, "an enclave on a family with no confidential type", err, sidecar.CloudCodeNotOffered)
	if plan := enclaveless.plan(t, sidecar.CloudKindIndexer, "cpu-2"); plan.MachineType != "n2d-standard-2" {
		t.Fatalf("the plain indexer's plan: %+v", plan)
	}
}

// An enclave kind's create writes B and the nonce beside the invite, each unpadded base64url (QD-1840); DeleteVm, what
// an enclave whose evidence was refused loses (D-ENC-19), deletes the VM alone, its data disk and the stack's identities
// kept, so the kept credential still reads the stack as gone.
func TestCloudGcpAdapterEnclaveMetadataAndVmDelete(t *testing.T) {
	world := newTestCloudGcpWorld(t)
	device := world.adapterDevice(t, nil)
	ctx := t.Context()
	device.signIn(t, sidecar.Id{})
	stackId := sidecar.NewId()
	plan := device.plan(t, sidecar.CloudKindAgentsEnclave, "cpu-2")
	bootstrap, nonce := []byte("a synthetic bootstrap B\xff"), []byte("a synthetic 32-byte nonce for it")
	resources, err := device.adapter.CreateStack(ctx, &sidecar.CloudCreateArgs{
		StackId: stackId, Plan: plan, Invite: testCloudGcpInvite, Identity: device.identity(t, stackId),
		Bootstrap: bootstrap, Nonce: nonce,
	})
	if err != nil {
		t.Fatal(err)
	}
	instance, disk, pool := resources.Names["instance"], resources.Names["disk"], resources.Names["pool"]
	metadata := world.fake.InstanceMetadata(instance)
	if len(metadata) != 3 || metadata["ur-invite"] != testCloudGcpInvite ||
		metadata["ur-bootstrap"] != base64.RawURLEncoding.EncodeToString(bootstrap) ||
		metadata["ur-nonce"] != base64.RawURLEncoding.EncodeToString(nonce) {
		t.Fatalf("the enclave's metadata: %q", metadata)
	}
	var deleter sidecar.CloudVmDeleter = device.adapter
	for range 2 {
		if err := deleter.DeleteVm(ctx, resources); err != nil {
			t.Fatal(err)
		}
	}
	left := world.fake.Resources()
	if slices.Contains(left, "instance:"+instance) || !slices.Contains(left, "disk:"+disk) || !slices.Contains(left, "pool:"+pool) {
		t.Fatalf("after DeleteVm: %q", left)
	}
	status, err := device.adapter.Status(ctx, resources)
	if err != nil || status.State != "gone" {
		t.Fatalf("the status after DeleteVm: %+v, %v", status, err)
	}
	// the refused start's own words say that the disk alone is left: the kept credential, which Google refuses the VM by
	// now, still deletes it, and the rest waits for a sign-in
	resources.Names[sidecar.CloudNameLeft] = sidecar.CloudLeftDisk
	testCloudGcpRefusedWith(t, "the delete of a stack whose disk is left", device.adapter.Delete(ctx, resources), sidecar.CloudCodeSignIn)
	if left := world.fake.Resources(); slices.Contains(left, "disk:"+disk) {
		t.Fatalf("after the delete: %q", left)
	}
}

// An enclave's stack made by this device names its data disk by Google's own id, from the insert's operation, and Google
// says of it what a refused start asks (cloud_enclave_refused.go): made from nothing, on the stack's VM alone, never taken
// off one, and after DeleteVm on none. It is deleted by that id alone and in use by nothing, after which the kept
// credential's delete of the stack asks for the sign-in that the rest needs.
func TestCloudGcpAdapterDeletesTheDiskItMade(t *testing.T) {
	world := newTestCloudGcpWorld(t)
	device := world.adapterDevice(t, nil)
	ctx := t.Context()
	var disks sidecar.CloudMadeDiskDeleter = device.adapter
	create := func(kind string) *sidecar.CloudStackResources {
		t.Helper()
		device.signIn(t, sidecar.Id{})
		stackId := sidecar.NewId()
		resources, err := device.adapter.CreateStack(ctx, &sidecar.CloudCreateArgs{
			StackId: stackId, Plan: device.plan(t, kind, "cpu-2"), Invite: testCloudGcpInvite, Identity: device.identity(t, stackId),
			Bootstrap: []byte("a synthetic bootstrap B"), Nonce: []byte("a synthetic 32-byte nonce for it"),
		})
		if err != nil {
			t.Fatal(err)
		}
		return resources
	}
	if plain := create(sidecar.CloudKindIndexer); plain.Names[sidecar.CloudNameMadeDisk] != "" {
		t.Error("a cloud indexer's stack names a disk to take away")
	}
	resources := create(sidecar.CloudKindAgentsEnclave)
	name := resources.Names["disk"]
	madeId := resources.Names[sidecar.CloudNameMadeDisk]
	if madeId == "" || madeId != world.fake.DiskId(name) {
		t.Fatalf("the stack names the disk %q as made, not %q", madeId, world.fake.DiskId(name))
	}
	if found, err := device.adapter.FindStack(ctx, resources.StackId); err != nil || found == nil || found.Names[sidecar.CloudNameMadeDisk] != "" {
		t.Fatalf("a stack found by its label names a disk as made: %+v, %v", found, err)
	}
	disk, err := disks.DataDisk(ctx, resources)
	if err != nil || disk == nil || disk.Id != madeId || !disk.IsLabelled || !disk.IsMadeEmpty || !disk.IsOnVm || disk.IsOnOther || disk.WasDetached || disk.AttachedAt.IsZero() {
		t.Fatalf("the disk as made: %+v, %v", disk, err)
	}
	attachedAt := disk.AttachedAt
	otherVm := "https://compute.gcp.example/compute/v1/projects/" + testCloudGcpProject + "/zones/another-zone/instances/" + resources.Names["instance"]
	for _, c := range []struct {
		field string
		value any
		holds func(disk *sidecar.CloudDataDisk) bool
	}{
		{field: "id", value: "42", holds: func(disk *sidecar.CloudDataDisk) bool { return disk.Id == "42" }},
		{field: "labels", value: map[string]string{}, holds: func(disk *sidecar.CloudDataDisk) bool { return !disk.IsLabelled }},
		{field: "sourceImage", value: "projects/synthetic/global/images/one", holds: func(disk *sidecar.CloudDataDisk) bool { return !disk.IsMadeEmpty }},
		{field: "sourceSnapshotId", value: "7", holds: func(disk *sidecar.CloudDataDisk) bool { return !disk.IsMadeEmpty }},
		{field: "sourceOfAnotherKind", value: "one", holds: func(disk *sidecar.CloudDataDisk) bool { return !disk.IsMadeEmpty }},
		{field: "asyncPrimaryDisk", value: map[string]any{"disk": "one"}, holds: func(disk *sidecar.CloudDataDisk) bool { return !disk.IsMadeEmpty }},
		{field: "sourceDisk", value: "", holds: func(disk *sidecar.CloudDataDisk) bool { return disk.IsMadeEmpty }},
		{field: "users", value: []string{otherVm}, holds: func(disk *sidecar.CloudDataDisk) bool { return !disk.IsOnVm && disk.IsOnOther }},
		{field: "lastDetachTimestamp", value: "2026-01-01T00:00:00.000-07:00", holds: func(disk *sidecar.CloudDataDisk) bool { return disk.WasDetached }},
		{field: "lastAttachTimestamp", value: "yesterday", holds: func(disk *sidecar.CloudDataDisk) bool { return disk.AttachedAt.IsZero() }},
	} {
		if err := world.fake.SetDiskField(name, c.field, c.value); err != nil {
			t.Fatal(err)
		}
		if disk, err := disks.DataDisk(ctx, resources); err != nil || disk == nil || !c.holds(disk) {
			t.Errorf("%s %v: %+v, %v", c.field, c.value, disk, err)
		}
		if err := world.fake.SetDiskField(name, c.field, nil); err != nil {
			t.Fatal(err)
		}
	}
	testCloudGcpRefusedWith(t, "the delete of a disk in use", disks.DeleteDataDisk(ctx, resources, madeId), sidecar.CloudCodeConflict)
	if err := device.adapter.DeleteVm(ctx, resources); err != nil {
		t.Fatal(err)
	}
	if disk, err := disks.DataDisk(ctx, resources); err != nil || disk == nil || disk.Id != madeId || disk.IsOnVm || disk.IsOnOther || !disk.WasDetached || !disk.AttachedAt.Equal(attachedAt) {
		t.Fatalf("the disk without its VM: %+v, %v", disk, err)
	}
	for _, diskId := range []string{"", "42"} {
		testCloudGcpRefusedWith(t, "the delete of the disk "+diskId, disks.DeleteDataDisk(ctx, resources, diskId), sidecar.CloudCodeConflict)
	}
	if err := disks.DeleteDataDisk(ctx, resources, madeId); err != nil {
		t.Fatal(err)
	}
	if world.fake.DiskId(name) != "" {
		t.Fatal("the disk stands")
	}
	resources.Names[sidecar.CloudNameLeft] = sidecar.CloudLeftNothing
	testCloudGcpRefusedWith(t, "the delete of a stack with nothing left but its network", device.adapter.Delete(ctx, resources), sidecar.CloudCodeSignIn)
}

// A data disk that stood under the stack's name before its create is found, not made: the stack names no id for it.
func TestCloudGcpAdapterNamesNoDiskItFound(t *testing.T) {
	world := newTestCloudGcpWorld(t)
	device := world.adapterDevice(t, nil)
	ctx := t.Context()
	device.signIn(t, sidecar.Id{})
	stackId := sidecar.NewId()
	names := sidecar.NewCloudGcpStackForTest(stackId, testCloudGcpProject, "", testCloudGcpRegion, testCloudGcpZone).NamesForTest()
	world.fake.AddDisk(testCloudGcpZone, names["disk"], 10, map[string]string{})
	resources, err := device.adapter.CreateStack(ctx, &sidecar.CloudCreateArgs{
		StackId: stackId, Plan: device.plan(t, sidecar.CloudKindAgentsEnclave, "cpu-2"), Invite: testCloudGcpInvite, Identity: device.identity(t, stackId),
	})
	if err != nil {
		t.Fatal(err)
	}
	if madeId := resources.Names[sidecar.CloudNameMadeDisk]; madeId != "" || resources.Names["disk"] != names["disk"] {
		t.Fatalf("a disk that stood there is named as made: %q", madeId)
	}
}
