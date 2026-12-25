//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// GET /sidecar/identity/<sidecar_id> of devices that wait, by the name api holds: a name of the word "refused" is
// answered as an error, and one of "never" when the request ends. Everything else goes to the fallback.
type testAdmissionNamesApi struct {
	fallback http.RoundTripper

	stateLock sync.Mutex
	names     map[Id]string
	asked     map[Id]int
}

func (self *testAdmissionNamesApi) RoundTrip(request *http.Request) (*http.Response, error) {
	path, found := strings.CutPrefix(request.URL.Path, "/sidecar/identity/")
	sidecarId, err := ParseId(path)
	if !found || err != nil {
		return self.fallback.RoundTrip(request)
	}
	self.stateLock.Lock()
	self.asked[sidecarId] += 1
	name := self.names[sidecarId]
	self.stateLock.Unlock()
	switch name {
	case "refused":
		return testApiAnswer(http.StatusServiceUnavailable, map[string]any{"error": "not now"})
	case "never":
		<-request.Context().Done()
		return nil, request.Context().Err()
	}
	return testApiAnswer(http.StatusOK, &sidecarIdentityReply{
		SidecarId: &sidecarId, Status: "active", IdentityAlg: configIdentityAlgDouble, IdentityPublicKey: []byte("a synthetic key"), DeviceName: name,
	})
}

func (self *testAdmissionNamesApi) set(sidecarId Id, name string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.names[sidecarId] = name
}

func (self *testAdmissionNamesApi) askedFor(sidecarId Id) int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.asked[sidecarId]
}

func testAdmissionItem(sidecarId Id, memberId Id) *SidecarApprovalItem {
	return &SidecarApprovalItem{ApprovalId: NewId(), Kind: SidecarApprovalAdmission, SidecarId: &sidecarId, MemberId: &memberId}
}

func newTestAdmissionNamesWorld(t *testing.T) (*testCleanupWorld, *testAdmissionNamesApi) {
	t.Helper()
	world := newTestCleanupWorld(t, 100, nil)
	api := &testAdmissionNamesApi{fallback: world.api, names: map[Id]string{}, asked: map[Id]int{}}
	world.sidecar.sidecarApi.setTransport(api)
	return world, api
}

// The request's own words: a device's name as it gave it, its member's address as the config resolves it, and neither
// for this device's own member, who is said to be the person themselves.
func TestAdmissionClaimsNameTheDeviceAndItsMember(t *testing.T) {
	world, api := newTestAdmissionNamesWorld(t)
	colleague, _ := world.net.consentedMember("colleague")
	unresolved, _ := world.net.consentedMember("a member no policy names")
	state := world.catchUp()
	resolve := testConfigMarshal(t, &protocol.ConfigResolution{Members: []*protocol.ConfigMemberResolution{
		{Email: "owner@example.invalid", MemberId: world.net.ownerMemberId.Bytes()},
		{Email: "colleague@example.invalid", MemberId: colleague.Bytes()},
		{Email: "gone@example.invalid", MemberId: testConfigId("a member who left").Bytes()},
	}})
	head, err := testConfigHead(t, world.net).WithFile(ConfigHeadResolvePath, resolve)
	if err != nil {
		t.Fatal(err)
	}
	base := state.Base()
	held := &configClientLocalHead{version: base.GetConfigVersion(), head: head}
	copy(held.chain[:], base.GetConfigHeadSha256())
	world.client.localHead.Store(held)

	own, theirs, bare, left := NewId(), NewId(), NewId(), NewId()
	api.set(own, "Studio Mac")
	api.set(theirs, "Ben\u2019s\n\tlaptop \u202egpj.exe\x1b[31m")
	items := []*SidecarApprovalItem{
		testAdmissionItem(own, world.net.ownerMemberId),
		testAdmissionItem(theirs, colleague),
		testAdmissionItem(bare, unresolved),
		testAdmissionItem(left, testConfigId("a member who left")),
		{ApprovalId: NewId(), Kind: SidecarApprovalRecoveryWindow, SidecarId: &own},
		nil,
		{ApprovalId: NewId(), Kind: SidecarApprovalCleanup, SidecarId: &own},
	}
	items[1].Kind = SidecarApprovalAdmissionAlarm
	claims := world.sidecar.AdmissionClaims(t.Context(), items)
	for i, want := range []SidecarAdmissionClaims{
		{DeviceName: "Studio Mac", MemberMine: true},
		{DeviceName: "Ben\u2019s laptop gpj.exe [31m", MemberEmail: "colleague@example.invalid"},
		{},
		{},
		// a waiting recovery names its device, and here no member
		{DeviceName: "Studio Mac"},
	} {
		if got, ok := claims[items[i].ApprovalId]; !ok || got != want {
			t.Errorf("item %d says %+v, want %+v", i, got, want)
		}
	}
	if len(claims) != 5 {
		t.Errorf("%d claims", len(claims))
	}
}

// A list waits a moment for a name and is shown without one that didn't come, which is asked for again a minute later;
// a name that came isn't asked for twice, and is forgotten with its device.
func TestAdmissionClaimsWaitForANameAMoment(t *testing.T) {
	world, api := newTestAdmissionNamesWorld(t)
	device := world.sidecar
	device.settings.Alarms.AdmissionNameTimeout = 200 * time.Millisecond
	clock := device.clock.(*identityTestClock)
	never, refused, named := NewId(), NewId(), NewId()
	api.set(never, "never")
	api.set(refused, "refused")
	api.set(named, "Desk")
	items := []*SidecarApprovalItem{}
	for _, sidecarId := range []Id{never, refused, named} {
		items = append(items, testAdmissionItem(sidecarId, world.net.ownerMemberId))
	}
	expect := func(label string, names ...string) {
		t.Helper()
		claims := device.AdmissionClaims(t.Context(), items)
		for i, name := range names {
			if got := claims[items[i].ApprovalId]; got.DeviceName != name || !got.MemberMine {
				t.Errorf("%s: item %d says %+v, want %q", label, i, got, name)
			}
		}
	}
	expect("at first", "", "", "Desk")
	asked := api.askedFor(refused)
	api.set(never, "Tablet")
	api.set(refused, "Phone")
	expect("at once again", "", "", "Desk")
	if api.askedFor(refused) != asked || api.askedFor(named) != 1 {
		t.Errorf("asked %d more times, and %d times for the name that came", api.askedFor(refused)-asked, api.askedFor(named))
	}
	func() {
		clock.stateLock.Lock()
		defer clock.stateLock.Unlock()
		clock.current = clock.current.Add(time.Minute)
	}()
	// whoever asked is gone: that says nothing of the names
	gone, cancel := context.WithCancel(t.Context())
	cancel()
	device.AdmissionClaims(gone, items)
	expect("a minute later", "Tablet", "Phone", "Desk")
	if api.askedFor(named) != 1 {
		t.Errorf("the name that came was asked for %d times", api.askedFor(named))
	}
	device.AdmissionClaims(t.Context(), items[:2])
	if _, held := device.admissionNames.Load(named); held {
		t.Error("the name of a device that waits no more is kept")
	}
}

func TestSidecarClaimText(t *testing.T) {
	for text, want := range map[string]string{
		"":                       "",
		" \n\u2028\u200b\ufeff ": "",
		"a\u202eb\u2066c":        "abc",
		"a\x00b\r\nc\xff":        "a b c",
		"0123456789":             "0123456789",
		"0123456789a":            "012345678\u2026",
		"01234567 9a":            "01234567\u2026",
		"\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9": "\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9",
	} {
		if got := sidecarClaimText(text, 10); got != want {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
	}
}
