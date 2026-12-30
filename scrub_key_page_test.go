//go:build !ios_extension && !sidecar_http

// The person's redaction key in ur.io's page Worker (scrub_key_page.go). Which browser stands as the member's own device is
// held by TestProviderKeyPageStands and TestProviderKeyReadingPageHoldsNone, the same rule; here is what a page does with
// the key once it stands, on the seal's world, whose device has the seals the page's build gives it. sidecar_page_leg.go's
// build is held by TestPlanPagePlatformConstraints.

package sidecar

import (
	"bytes"
	"testing"
)

// Gives to every decision of from's list, as the vault carries them, and answers what they did there.
func testRedactionDecisions(t *testing.T, from *testRedactionKeyDevice, to *testRedactionKeyDevice) scrubShareMerged {
	t.Helper()
	entries, _, err := from.list.unshared(func(*RedactionEntry) bool { return true }, 100)
	if err != nil || len(entries) == 0 {
		t.Fatalf("%d decisions to give: %v", len(entries), err)
	}
	values := map[string]*scrubShareValue{}
	for _, entry := range entries {
		row, _, err := scrubShareBody(entry, nil, NewId(), from.world.clock.Now().UnixMilli())
		if err != nil {
			t.Fatal(err)
		}
		values[entry.Id] = &scrubShareValue{head: &scrubShareVersion{body: row, writerId: from.id}}
	}
	merged, err := to.list.mergeShared(values)
	if err != nil {
		t.Fatal(err)
	}
	return merged
}

// Whether the device's list hides text that holds value.
func (self *testRedactionKeyDevice) hides(t *testing.T, value string) bool {
	t.Helper()
	shown, err := self.list.RedactedDisplay([]byte("the word is " + value + " here"))
	if err != nil {
		t.Fatal(err)
	}
	return shown != nil && !bytes.Contains(shown, []byte(value))
}

// What the person redacted on a computer is hidden in their browser, one that was there when the key was sealed and one
// that came later and asked. A browser that they removed gets no key made after.
func TestRedactionKeyReachesThePage(t *testing.T) {
	world := newTestDeviceSealWorld(t)
	member := NewId()
	laptop := newTestRedactionKeyDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true}, 1)
	page := newTestRedactionKeyDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true, platform: DeviceSealPlatformPage}, 2)
	if _, err := laptop.list.Redact([]byte("violet-lantern")); err != nil {
		t.Fatal(err)
	}
	if !laptop.share(t, true) {
		t.Fatal("the person's act didn't share the key")
	}
	repoId := laptop.repos.created[0]
	// a browser that isn't let in yet is refused, and joins by the same store once it is, with no reload
	world.withdraw(member, page.id)
	if _, err := page.keys.sync(t.Context(), false); err == nil {
		t.Fatal("a browser that isn't let in read the key's record")
	}
	world.consent(member, page.id)
	if merged := testRedactionDecisions(t, laptop, page); !merged.missing || merged.redacted || page.hides(t, "violet-lantern") {
		t.Fatalf("a browser with no key took a decision: %+v", merged)
	}
	// the page's Worker is a device that the seal's world leaves out of a first write, so it asks
	if _, err := page.keys.sync(t.Context(), false); err != nil {
		t.Fatalf("the browser reads the key's record: %v", err)
	}
	if result, err := page.keeper.SyncRepo(t.Context(), repoId); err != nil || !result.Asked {
		t.Fatalf("the browser didn't ask for its seal: %+v %v", result, err)
	}
	if result, err := laptop.keeper.SyncRepo(t.Context(), repoId); err != nil || len(result.Sealed) != 1 || result.Sealed[0] != page.id {
		t.Fatalf("the laptop didn't answer the browser: %+v %v", result, err)
	}
	if !page.share(t, false) || len(page.repos.created) != 0 {
		t.Fatal("the browser didn't join the standing record")
	}
	if merged := testRedactionDecisions(t, laptop, page); merged.missing || !merged.redacted || !page.hides(t, "violet-lantern") {
		t.Fatalf("the browser still shows what the person redacted on the laptop: %+v", merged)
	}

	world.withdraw(member, page.id)
	if err := laptop.list.Rotate(); err != nil {
		t.Fatal(err)
	}
	if !laptop.share(t, false) {
		t.Fatal("a rotated epoch wasn't shared")
	}
	if _, err := page.keys.sync(t.Context(), false); err == nil {
		t.Error("a browser that the person removed read the record")
	}
	if result, err := page.keeper.SyncRepo(t.Context(), repoId); err == nil && (result.Asked || result.Wrote) {
		t.Errorf("a browser that the person removed asks on: %+v", result)
	}
	record, err := parseRedactionKeyRecord(world.file(repoId, redactionKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	for _, epoch := range record.Epochs {
		if epoch.Epoch == record.Current && epoch.Value.Entry(page.id) != nil {
			t.Error("a removed browser holds the new epoch")
		}
	}
}

// What the person redacts in their browser is hidden on their computer, over a record that the browser makes and over one
// that stands. The browser makes one on the person's own act alone.
func TestRedactionKeyFromThePage(t *testing.T) {
	for name, standing := range map[string]bool{"a record it makes": false, "a standing record": true} {
		t.Run(name, func(t *testing.T) {
			world := newTestDeviceSealWorld(t)
			member := NewId()
			laptop := newTestRedactionKeyDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true}, 1)
			page := newTestRedactionKeyDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true, platform: DeviceSealPlatformPage}, 2)
			if standing {
				if _, err := laptop.list.Redact([]byte("amber-lantern")); err != nil {
					t.Fatal(err)
				}
				laptop.share(t, true)
			}
			if _, err := page.list.Redact([]byte("violet-lantern")); err != nil {
				t.Fatal(err)
			}
			if page.share(t, false) && !standing || len(page.repos.created) != 0 {
				t.Fatal("the browser filed a repo with no act of the person's")
			}
			if !page.share(t, true) {
				t.Fatal("the person's act in the browser didn't share its key")
			}
			made := 1
			if standing {
				made = 0
			}
			if len(page.repos.created) != made {
				t.Fatalf("the browser made %d repos, want %d", len(page.repos.created), made)
			}
			if !laptop.share(t, false) {
				t.Fatal("the laptop didn't join the browser's record")
			}
			if merged := testRedactionDecisions(t, page, laptop); merged.missing || !merged.redacted || !laptop.hides(t, "violet-lantern") {
				t.Errorf("the laptop still shows what the person redacted in the browser: %+v", merged)
			}
			for _, content := range world.everything() {
				for _, epoch := range page.epochs(t) {
					if bytes.Contains(content, epoch.Key) {
						t.Error("a file holds a key in the clear")
					}
				}
			}
		})
	}
}

// The page's purpose is an epoch of the redaction key, none of the page's other hosts opens one, and no other value is
// taken for one.
func TestRedactionKeyPagePurpose(t *testing.T) {
	epochOf := func(purpose string, platform DeviceSealPlatform) *redactionKeyEpoch {
		return &redactionKeyEpoch{Epoch: 7, Value: DeviceSealedSecret{Purpose: purpose, Platform: platform}}
	}
	key := epochOf(redactionKeyPurpose(7), DeviceSealPlatformAny)
	if !redactionKeyPagePurpose(&key.Value) || !pageCanAsk(&redactionKeyRecord{Epochs: []*redactionKeyEpoch{key}}) {
		t.Error("a page may not hold the redaction key")
	}
	if servicePagePurpose(&key.Value) || planPagePurpose(&key.Value) || providerKeyPagePurpose(&key.Value) || gitHostKeyPagePurpose(&key.Value) {
		t.Error("another host of the page's opens the redaction key")
	}
	for _, epoch := range []*redactionKeyEpoch{
		epochOf(redactionKeyPurpose(7), DeviceSealPlatformDesktop), epochOf("", DeviceSealPlatformAny), epochOf(redactionKeyPurposePrefix, DeviceSealPlatformAny),
		epochOf(redactionKeyPurposePrefix+"0", DeviceSealPlatformAny), epochOf(redactionKeyPurposePrefix+"07", DeviceSealPlatformAny),
		epochOf(redactionKeyPurposePrefix+"7/x", DeviceSealPlatformAny), epochOf(gitHostKeySealPurpose, DeviceSealPlatformAny),
		epochOf(ProviderKeyPurpose(ProviderKeyAnthropic), DeviceSealPlatformAny), epochOf(connectionRefreshTokenPurposePrefix+"google", DeviceSealPlatformAny),
	} {
		if redactionKeyPagePurpose(&epoch.Value) || pageCanAsk(&redactionKeyRecord{Epochs: []*redactionKeyEpoch{key, epoch}}) {
			t.Errorf("a page takes %q of %s for the redaction key", epoch.Value.Purpose, epoch.Value.Platform)
		}
	}
	if redactionKeyPagePurpose(nil) || pageCanAsk((*redactionKeyRecord)(nil)) || pageCanAsk(&redactionKeyRecord{}) {
		t.Error("a page may ask for no key")
	}
}

// Only the page's own build says that a device is a page and gives the key's host a page's purpose.
func TestRedactionKeyPageNeedsItsBuild(t *testing.T) {
	world := newTestDeviceSealWorld(t)
	member := NewId()
	base := world.device(&testDeviceSealDeviceArgs{member: &member, consented: true}).sealer
	sealer := redactionKeySealer(base)
	if (sealer.pagePurpose != nil) != sidecarEnrolledPageLeg || base.pagePurpose != nil {
		t.Error("a build that is no page's has a page's purpose")
	}
	if again := redactionKeySealer(sealer); again != sealer {
		t.Error("the key's own sealer was wrapped again")
	}
	for _, kind := range deviceSealRecordKinds {
		if kind.FileName == redactionKeyFile && (kind.Scope != nil) != sidecarEnrolledPageLeg {
			t.Error("the keeper keeps the key by another rule than its build's")
		}
	}
	if (&Sidecar{}).redactionKeyPageMember(&deviceSealSelf{SidecarId: NewId(), MemberId: &member}) {
		t.Error("a sidecar that isn't admitted holds the key as a page")
	}
}
