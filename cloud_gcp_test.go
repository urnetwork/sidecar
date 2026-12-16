//go:build !ios_extension && !sidecar_http && !sidecar_page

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
	"encoding/hex"
	"math/big"
	"net/http"
	"slices"
	"strings"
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
	testCloudGcpRegion        = "us-central1"
	testCloudGcpZone          = "us-central1-a"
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
	clock := sidecartest.NewFakeClock(time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC))
	fake := sidecartest.NewFakeGcp(&sidecartest.FakeGcpArgs{
		Project: testCloudGcpProject, ProjectNumber: testCloudGcpProjectNumber, OauthClientId: testCloudGcpClientId,
		Clock: clock, SerialPageByteCount: serialPageByteCount, SerialKeepByteCount: serialKeepByteCount,
	})
	settings := sidecar.DefaultCloudGcpSettings()
	settings.EndpointUrls = fake.EndpointUrls()
	settings.OauthClientId = testCloudGcpClientId
	settings.OauthIssuer = sidecartest.FakeGcpOauthIssuer
	settings.KindImages = map[string]string{
		"indexer":         "projects/ur-images-test/global/images/family/ur-indexer",
		"indexer_enclave": "projects/ur-images-test/global/images/family/ur-enclave",
		"agents_enclave":  "projects/ur-images-test/global/images/family/ur-enclave",
	}
	settings.OperationPollInterval = 0
	gcp, err := sidecar.NewCloudGcpForTest(settings, clock, fake.Transport())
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

// What a stack's create makes, as FakeGcp.Resources lists it.
func (self *testCloudGcpWorld) expectedResources(t *testing.T) []string {
	t.Helper()
	stack := self.stack
	providerId, err := sidecar.CloudGcpProviderIdForTest(self.device.sha256)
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
		"account_binding:" + account + ":roles/iam.workloadIdentityUser=principalSet://iam.googleapis.com/projects/" +
			testCloudGcpProjectNumber + "/locations/global/workloadIdentityPools/" + stack.Pool + "/*",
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
	if got := world.fake.EnabledServices(); !slices.Equal(got, []string{
		"cloudbilling.googleapis.com", "compute.googleapis.com", "iam.googleapis.com", "iamcredentials.googleapis.com",
		"sts.googleapis.com",
	}) {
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
	first.EndpointUrls["compute"] = "https://changed.example"
	first.RegionZones["us-central1"][0] = "changed"
	second := sidecar.DefaultCloudGcpSettings()
	if second.EndpointUrls["compute"] == "https://changed.example" || second.RegionZones["us-central1"][0] == "changed" {
		t.Error("defaults share their maps")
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
