//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The kept credential against FakeGcp (STORAGE-814 T66; DESIGN-COMPUTE.md §11.3; D-ENC-21; FS-144): the mTLS
// exchange, the 900 s impersonation held in memory until it lapses, and the refusals the app shows as access removed.

package sidecar_test

import (
	"crypto/tls"
	"net/http"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// How many calls the fake answered on service.
func testCloudGcpCallCount(fake *sidecartest.FakeGcp, service string) int {
	count := 0
	for _, call := range fake.Calls() {
		if call.Service == service {
			count += 1
		}
	}
	return count
}

func TestCloudGcpMtlsExchangeRefusedAfterProviderDeleted(t *testing.T) {
	world := newTestCloudGcpWorld(t)
	world.create(t, "indexer", "n2d-standard-2")
	kept := world.kept(t)
	if _, _, _, err := kept.Status(t.Context()); err != nil {
		t.Fatal(err)
	}
	// the exchange went over mTLS alone, the impersonation with the federated token
	for _, call := range world.fake.Calls() {
		if call.Service == "sts" && (call.Principal != "mtls" || call.Status != http.StatusOK) {
			t.Errorf("sts call %+v", call)
		}
		if call.Service == "iamcredentials" && call.Principal != "federated:"+world.stack.Pool {
			t.Errorf("impersonation %+v", call)
		}
	}
	// the person deletes this device's provider in the console
	providerId, err := sidecar.CloudGcpProviderIdForTest(world.device.sha256)
	if err != nil {
		t.Fatal(err)
	}
	world.fake.DeleteProvider(world.stack.Pool, providerId)
	// once the held token lapses, the exchange is refused, which the app shows as access removed
	world.clock.Advance(world.settings.TokenLifetime)
	if _, _, _, err := kept.Status(t.Context()); sidecar.CloudGcpErrorForTest(err) != "access_removed" {
		t.Fatalf("after the provider went: %v", err)
	}
}

func TestCloudGcpKeptTokenHeldUntilRenewal(t *testing.T) {
	world := newTestCloudGcpWorld(t)
	world.create(t, "indexer", "n2d-standard-2")
	kept := world.kept(t)
	first, err := kept.AccessToken(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(world.settings.TokenLifetime - world.settings.TokenRenewBefore - time.Second)
	second, err := kept.AccessToken(t.Context())
	if err != nil || second != first || testCloudGcpCallCount(world.fake, "sts") != 1 {
		t.Fatalf("held token not reused: %v", err)
	}
	// within TokenRenewBefore of its end a new one is fetched
	world.clock.Advance(2 * time.Second)
	third, err := kept.AccessToken(t.Context())
	if err != nil || third == first || testCloudGcpCallCount(world.fake, "sts") != 2 {
		t.Fatalf("lapsing token not renewed: %v", err)
	}
}

func TestCloudGcpExchangeRefusesAnotherDevicesCertificate(t *testing.T) {
	world := newTestCloudGcpWorld(t)
	world.create(t, "indexer", "n2d-standard-2")
	// a device whose CA the pool does not trust, presenting its own leaf under this device's provider
	stranger := newTestCloudGcpDevice(t, world.stackId, sidecar.NewId(), world.clock.Now())
	kept, err := world.gcp.Kept(world.stack, world.device.sha256, stranger.certificate, world.fake.MtlsTransport)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kept.AccessToken(t.Context()); sidecar.CloudGcpErrorForTest(err) != "access_removed" {
		t.Fatalf("a stranger's leaf: %v", err)
	}
	// a client that presents no certificate is refused by the STS
	plain := func(certificate *tls.Certificate) http.RoundTripper {
		return world.fake.Transport()
	}
	kept, err = world.gcp.Kept(world.stack, world.device.sha256, world.device.certificate, plain)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kept.AccessToken(t.Context()); err == nil {
		t.Fatal("an exchange with no client certificate answered")
	}
	// a leaf past its end is refused too
	world.clock.Advance(31 * 24 * time.Hour)
	kept = world.kept(t)
	if _, err := kept.AccessToken(t.Context()); sidecar.CloudGcpErrorForTest(err) != "access_removed" {
		t.Fatalf("an expired leaf: %v", err)
	}
}

func TestCloudGcpAccessRemovedWhenAccountDeleted(t *testing.T) {
	world := newTestCloudGcpWorld(t)
	world.create(t, "indexer", "n2d-standard-2")
	world.fake.DeleteServiceAccount(world.stack.ServiceAccountEmail())
	kept := world.kept(t)
	if err := kept.Start(t.Context()); sidecar.CloudGcpErrorForTest(err) != "access_removed" {
		t.Fatalf("with the account gone: %v", err)
	}
}

func TestCloudGcpKeptCredentialNeedsItsInputs(t *testing.T) {
	world := newTestCloudGcpWorld(t)
	// before create the stack has no project number, so no audience to name
	if _, err := world.gcp.Kept(world.stack, world.device.sha256, world.device.certificate, nil); sidecar.CloudGcpErrorForTest(err) != "settings" {
		t.Errorf("no project number: %v", err)
	}
	world.create(t, "indexer", "n2d-standard-2")
	if _, err := world.gcp.Kept(world.stack, "not a digest", world.device.certificate, nil); sidecar.CloudGcpErrorForTest(err) != "settings" {
		t.Errorf("no digest: %v", err)
	}
	if _, err := world.gcp.Kept(world.stack, world.device.sha256, &tls.Certificate{}, nil); sidecar.CloudGcpErrorForTest(err) != "settings" {
		t.Errorf("no certificate: %v", err)
	}
}
