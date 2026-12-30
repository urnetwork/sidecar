//go:build !js && !ios_extension && !sidecar_http

// A person's provider keys in ur.io's page Worker (provider_key_page.go). The Worker's own build runs no test here, so the
// checks it makes at each use are held on the network's signed rows, and what a page may do once they pass on the seal's
// world, whose device is given the purpose the build gives it. sidecar_page_leg.go's build is held by
// TestPlanPagePlatformConstraints.

package sidecar

import (
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A key typed on a computer opens in the page once it asked, and works with the computer off. One typed in the page
// replaces it everywhere, and the page removes it as any device does. A page the person removed is told of.
func TestProviderKeyOnThePage(t *testing.T) {
	world, member, desktop, laptop := newTestProviderKeyWorld(t, nil)
	page := newTestProviderKeyDevice(t, world, &testProviderKeyDeviceArgs{
		device: &testDeviceSealDeviceArgs{member: &member, consented: true, platform: DeviceSealPlatformPage}, page: true,
	})
	ctx := t.Context()
	entry := desktop.save(t, testProviderKeySave(testProviderKeyCanary))
	if _, err := page.openKey(t, entry.RepoId); !errors.Is(err, ErrProviderKeyWaitingForDevice) {
		t.Fatalf("a page with no copy: %v", err)
	}
	if !page.sync(t, entry.RepoId).Asked {
		t.Fatal("the page didn't ask")
	}
	if sealed := desktop.sync(t, entry.RepoId).Sealed; !slices.Equal(sealed, []Id{page.id}) {
		t.Fatalf("the desktop sealed for %v", sealed)
	}
	for _, key := range desktop.testDeviceSealDevice.keys {
		desktop.erase(key)
	}
	if key, err := page.openKey(t, entry.RepoId); err != nil || key != testProviderKeyCanary {
		t.Fatalf("the page opened %q: %v", key, err)
	}

	replaced := page.save(t, testProviderKeySave(testProviderKeyCanaryNext))
	testProviderKeyShare(t, replaced.RepoId, page, laptop)
	if key, err := laptop.openKey(t, replaced.RepoId); err != nil || key != testProviderKeyCanaryNext || replaced.SourceSidecarId != page.id {
		t.Errorf("a key typed in the page opens elsewhere as %q: %v", key, err)
	}
	world.withdraw(member, page.id)
	if _, err := page.keys.List(ctx); !errors.Is(err, ErrProviderKeyDevice) {
		t.Errorf("a page the person removed lists its keys: %v", err)
	}
	if _, err := page.keys.Open(ctx, replaced.RepoId, false); err == nil {
		t.Error("a page the person removed opens a key")
	}
	left, err := laptop.keys.Get(ctx, "anthropickey")
	if err != nil || !slices.Contains(left.FormerSidecarIds, page.id) || left.Usable() == nil {
		t.Errorf("a key typed in a page that was removed: %+v %v", left, err)
	}
	world.consent(member, page.id)
	if err := page.keys.Remove(ctx, "anthropickey", true); err != nil {
		t.Errorf("a removal in the page: %v", err)
	}
	if entries, err := laptop.keys.List(ctx); err != nil || len(entries) != 0 {
		t.Errorf("a removal in the page left %d keys: %v", len(entries), err)
	}
}

// The page's purpose is a provider's key: no login, no client's secret, no plan's token, no value of one platform and no
// provider nobody knows. The other way round, a page's other hosts open no key.
func TestProviderKeyPagePurpose(t *testing.T) {
	for _, definition := range providerKeyDefinitions {
		secret := &DeviceSealedSecret{Purpose: ProviderKeyPurpose(definition.Id), Platform: DeviceSealPlatformAny}
		if !providerKeyPagePurpose(secret) || servicePagePurpose(secret) || planPagePurpose(secret) {
			t.Errorf("%s: the keys' host %v, the services' %v, the plans' %v", definition.Id, providerKeyPagePurpose(secret), servicePagePurpose(secret), planPagePurpose(secret))
		}
		if !pageCanAsk(&ProviderKeyRecord{Key: secret}) {
			t.Errorf("%s: a page may not ask for it", definition.Id)
		}
		secret.Platform = DeviceSealPlatformDesktop
		if providerKeyPagePurpose(secret) {
			t.Errorf("%s: a page took a desktop's value", definition.Id)
		}
	}
	for _, purpose := range []string{"", providerKeyPurposePrefix, ProviderKeyPurpose("nobody"), ProviderKeyPurpose("anthropic/../openai"),
		connectionRefreshTokenPurposePrefix + "anthropic", connectionClientSecretPurposePrefix + "anthropic", planAccessTokenPurposePrefix + "anthropic"} {
		if providerKeyPagePurpose(&DeviceSealedSecret{Purpose: purpose, Platform: DeviceSealPlatformAny}) {
			t.Errorf("a page's keys open %q", purpose)
		}
	}
	if providerKeyPagePurpose(nil) || pageCanAsk((*ProviderKeyRecord)(nil)) || pageCanAsk(&ProviderKeyRecord{}) {
		t.Error("a page may ask for no key")
	}
}

// Only the member's own enrolled page device stands, with exactly a device's rights, and only while it stands: not a
// read-only page, another member's word for it, another identity or a device that was removed.
func TestProviderKeyPageStands(t *testing.T) {
	world := newTestCleanupWorld(t, 100, nil)
	identity := pageMemberTestBinding(t, world)
	state := approvePageMemberForTest(t, world, identity, BrowserAdmissionMemberPage)
	nowMs := state.TimeMs()
	owner, another := world.net.ownerMemberId, NewId()
	me := &deviceSealSelf{SidecarId: identity.SidecarId, MemberId: &owner}
	if !providerKeyPageStands(state, identity, me, nowMs) {
		t.Fatal("the member's own page doesn't stand")
	}
	forged := *identity
	forged.IdentityPublicKey = make([]byte, len(identity.IdentityPublicKey))
	for name, test := range map[string]struct {
		identity *SidecarIdentity
		me       *deviceSealSelf
	}{
		"nobody":                {identity: identity},
		"no identity":           {me: me},
		"a tagged sidecar":      {identity: identity, me: &deviceSealSelf{SidecarId: identity.SidecarId}},
		"a read-only one":       {identity: identity, me: &deviceSealSelf{SidecarId: identity.SidecarId, MemberId: &owner, ReadOnly: true}},
		"another member's word": {identity: identity, me: &deviceSealSelf{SidecarId: identity.SidecarId, MemberId: &another}},
		"another device":        {identity: identity, me: &deviceSealSelf{SidecarId: NewId(), MemberId: &owner}},
		"another identity key":  {identity: &forged, me: me},
	} {
		if providerKeyPageStands(state, test.identity, test.me, nowMs) {
			t.Errorf("%s stands", name)
		}
	}

	suspendId := testConfigId("page suspension").Bytes()
	world.net.mustPost(world.net.owner, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{
		Header: world.net.header(), Subject: identity.SidecarId.Bytes(), SuspendId: suspendId,
	})
	if providerKeyPageStands(world.catchUp(), identity, me, nowMs) {
		t.Error("a suspended page stands")
	}
	world.net.mustPost(world.net.owner, bridge.SignedType_SIGNED_UNSUSPEND, &bridge.Unsuspend{
		Header: world.net.header(), Subject: identity.SidecarId.Bytes(), SuspendId: suspendId,
	})
	if !providerKeyPageStands(world.catchUp(), identity, me, nowMs) {
		t.Error("a page whose suspension ended doesn't stand")
	}

	world.net.mustPost(world.net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, &bridge.SidecarRevoke{
		Header: world.net.header(), SidecarId: identity.SidecarId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED,
	})
	if providerKeyPageStands(world.catchUp(), identity, me, nowMs) {
		t.Error("a page the person removed stands")
	}
}

// A page that only reads, as an older ur.io admitted one, holds no key.
func TestProviderKeyReadingPageHoldsNone(t *testing.T) {
	world := newTestCleanupWorld(t, 100, nil)
	identity := pageMemberTestBinding(t, world)
	state := approvePageMemberForTest(t, world, identity, BrowserAdmissionPage)
	owner := world.net.ownerMemberId
	if PageDeviceAdmission(state, identity, false) == nil {
		t.Fatal("the reading page wasn't admitted")
	}
	if providerKeyPageStands(state, identity, &deviceSealSelf{SidecarId: identity.SidecarId, MemberId: &owner}, state.TimeMs()) {
		t.Error("a page that only reads holds keys")
	}
}

// Every other build is refused the installation, and its keys' host has no page purpose, so no page is served by it.
func TestProviderKeyPageNeedsItsBuild(t *testing.T) {
	if remove, err := (&Sidecar{}).InstallPageProviderKeys(); remove != nil || !errors.Is(err, ErrDeviceSealRefused) {
		t.Errorf("this build installed a page's keys: %v", err)
	}
	if (&Sidecar{}).providerKeyPageMember(&deviceSealSelf{}) {
		t.Error("this build is a page")
	}
	world, member, _, _ := newTestProviderKeyWorld(t, nil)
	device := newTestProviderKeyDevice(t, world, &testProviderKeyDeviceArgs{device: &testDeviceSealDeviceArgs{member: &member, consented: true, platform: DeviceSealPlatformPage}})
	if sealer := providerKeySealer(device.sealer); sealer.pagePurpose != nil {
		t.Error("this build gives a page a purpose")
	}
	if _, err := device.keys.Save(t.Context(), testProviderKeySave(testProviderKeyCanary)); !errors.Is(err, ErrProviderKeyDevice) {
		t.Errorf("a page without its build saved a key: %v", err)
	}
}
