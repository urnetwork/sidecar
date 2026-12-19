//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// Local provider stand-ins exercise the exact role and authenticated reads used for cleanup.
package sidecar_test

import (
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// An AWS trust anchor must match account, region, stack and fingerprint, even across deletion.
func TestCloudRevokeHostAwsAnchor(t *testing.T) {
	ctx := t.Context()
	clock := &cloudAwsTestClock{now: time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)}
	aws := sidecartest.NewFakeAws(clock.Now, cloudAwsTestTemplateUrl)
	device := newCloudAwsTestDevice(t, aws, clock, true)
	stack := device.createStack(t, aws, "ur-authkey-synthetic-revoke")
	other := newCloudAwsTestDevice(t, aws, clock, true)
	identity, err := other.keyring.Identity(stack.StackId, other.sidecarId, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := device.adapter.AddIdentity(ctx, stack, identity); err != nil {
		t.Fatal(err)
	}
	digest := identity.CertificateSha256
	saved := cloudAwsTestResources(stack, nil)
	if present, err := sidecar.CloudIdentityPresentForTest(ctx, device.adapter, saved, digest); err != nil || !present {
		t.Fatalf("AWS anchor read failed %v", err)
	}
	wrong := cloudAwsTestResources(stack, map[string]string{"trust_anchor/" + digest: stack.Names["trust_anchor"]})
	if _, err := sidecar.CloudIdentityPresentForTest(ctx, device.adapter, wrong, digest); err == nil {
		t.Fatal("AWS accepted a different certificate")
	}
	if err := device.adapter.RemoveIdentity(ctx, stack, digest); err != nil {
		t.Fatal(err)
	}
	if present, err := sidecar.CloudIdentityPresentForTest(ctx, device.adapter, saved, digest); err != nil || present {
		t.Fatalf("AWS absence was not verified %v", err)
	}
	aws.DeleteRoleInConsole(stack.StackId)
	if _, err := sidecar.CloudIdentityPresentForTest(ctx, device.adapter, saved, digest); sidecar.CloudErrorCode(err) != sidecar.CloudCodeAccessRemoved {
		t.Fatalf("denied AWS read became absence %v", err)
	}
}

// A Google provider id contains only part of the fingerprint. Verify the full certificate before approving removal.
func TestCloudRevokeHostGcpProvider(t *testing.T) {
	ctx := t.Context()
	world := newTestCloudGcpWorld(t)
	device := world.adapterDevice(t, nil)
	stackId, stack := device.createStack(t)
	other := world.adapterDevice(t, nil)
	other.signIn(t, stackId)
	identity, err := other.keyring.Identity(stackId, other.sidecarId, false)
	if err != nil {
		t.Fatal(err)
	}
	digest := identity.CertificateSha256
	if present, err := sidecar.CloudIdentityPresentForTest(ctx, device.adapter, stack, digest); err != nil || !present {
		t.Fatalf("Google provider read failed %v", err)
	}
	wrong := digest[:len(digest)-1] + "0"
	if strings.HasSuffix(digest, "0") {
		wrong = digest[:len(digest)-1] + "1"
	}
	if _, err := sidecar.CloudIdentityPresentForTest(ctx, device.adapter, stack, wrong); err == nil {
		t.Fatal("Google accepted only the prefix of the certificate fingerprint")
	}
	if err := device.adapter.RemoveIdentity(ctx, stack, digest); err != nil {
		t.Fatal(err)
	}
	if present, err := sidecar.CloudIdentityPresentForTest(ctx, device.adapter, stack, digest); err != nil || present {
		t.Fatalf("Google absence was not verified %v", err)
	}
	own, err := device.keyring.Identity(stackId, device.sidecarId, false)
	if err != nil {
		t.Fatal(err)
	}
	provider, err := sidecar.CloudGcpProviderIdForTest(own.CertificateSha256)
	if err != nil {
		t.Fatal(err)
	}
	names := sidecar.NewCloudGcpStackForTest(stackId, testCloudGcpProject, testCloudGcpProjectNumber, testCloudGcpRegion, testCloudGcpZone)
	world.fake.DeleteProvider(names.Pool, provider)
	world.clock.Advance(world.settings.TokenLifetime)
	if _, err := sidecar.CloudIdentityPresentForTest(ctx, device.adapter, stack, digest); sidecar.CloudErrorCode(err) != sidecar.CloudCodeAccessRemoved {
		t.Fatalf("denied Google read became absence %v", err)
	}
}
