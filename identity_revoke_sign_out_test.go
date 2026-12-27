package sidecar

// What a person reads of the sign-in that a removal ends (owner decision 1592): only where our servers say that it comes
// true, for the reason at hand; nothing for a device that lives on no person's sign-in, without asking; and on what it
// depends where nobody answered.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// POST /sidecar/removal-preview as a test scripts it, in front of the scripted delta route.
type signOutTestApi struct {
	delta     *testDeltaApi
	stateLock sync.Mutex
	asks      []sidecarRemovalPreviewWire
	// api is away
	away             bool
	lost, compromise bool
}

func (self *signOutTestApi) RoundTrip(request *http.Request) (*http.Response, error) {
	if !strings.HasSuffix(request.URL.Path, "/sidecar/removal-preview") {
		return self.delta.RoundTrip(request)
	}
	wire := sidecarRemovalPreviewWire{}
	if err := json.NewDecoder(request.Body).Decode(&wire); err != nil {
		return nil, err
	}
	request.Body.Close()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.asks = append(self.asks, wire)
	status, reply := http.StatusOK, map[string]any{"signs_out": self.lost, "signs_out_compromise": self.compromise}
	if self.away {
		status, reply = http.StatusServiceUnavailable, map[string]any{}
	}
	encoded, _ := json.Marshal(reply)
	return &http.Response{StatusCode: status, Body: io.NopCloser(bytes.NewReader(encoded)), Header: http.Header{"Content-Type": {"application/json"}}, Request: request}, nil
}

func (self *signOutTestApi) say(away bool, lost bool, compromise bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.away, self.lost, self.compromise = away, lost, compromise
}

func (self *signOutTestApi) askCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.asks)
}

// The revoke world over a verified state that holds its two devices, with api's answer scripted.
func newSignOutTestWorld(t *testing.T) (*revokeTestWorld, *signOutTestApi, *ConfigState) {
	t.Helper()
	world := newRevokeTestWorld(t)
	signOutApi := &signOutTestApi{delta: world.deltaApi}
	api, err := newSidecarApi(world.sidecar.settings, signOutApi, world.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	api.SetByJwt("a-synthetic-client-token-for-the-sign-out-tests")
	world.sidecar.sidecarApi = api
	row := func() *bridge.SidecarRow {
		return &bridge.SidecarRow{AdmittedAt: 2, MemberId: world.memberId.Bytes()}
	}
	state := &ConfigState{sidecars: map[Id]*bridge.SidecarRow{world.selfId: row(), world.otherId: row()}}
	world.sidecar.setAuthority(&removeTestStateAuthority{revokeTestAuthority: world.authority, state: state})
	return world, signOutApi, state
}

func TestThePlanSaysWhatItSignsOut(t *testing.T) {
	for name, one := range map[string]struct {
		away, lost, compromise bool
		// what the plans of a lost device and of one that somebody else used say
		wantLost, wantCompromise string
	}{
		"nobody else lives on the sign-in":      {lost: true, compromise: true, wantLost: DeviceSignOutEnds, wantCompromise: DeviceSignOutEnds},
		"the person set up Sidecar there again": {compromise: true, wantLost: DeviceSignOutNone, wantCompromise: DeviceSignOutEnds},
		"signed out already":                    {wantLost: DeviceSignOutNone, wantCompromise: DeviceSignOutNone},
		"our servers are away":                  {away: true, wantLost: DeviceSignOutUnless, wantCompromise: DeviceSignOutUnless},
	} {
		world, api, _ := newSignOutTestWorld(t)
		world.apply(nil)
		api.say(one.away, one.lost, one.compromise)
		lost, err := world.sidecar.PreviewDeviceRevoke(t.Context(), world.otherId, DeviceRevokeLost, time.Time{}, 0)
		if err != nil || lost.SignOut != one.wantLost {
			t.Errorf("%s, lost: %+v, %v", name, lost, err)
			continue
		}
		compromise, err := world.sidecar.PreviewDeviceRevoke(t.Context(), world.otherId, DeviceRevokeCompromise, time.Time{}, world.n)
		if err != nil || compromise.SignOut != one.wantCompromise {
			t.Errorf("%s, used by somebody else: %+v, %v", name, compromise, err)
		}
		for _, ask := range api.asks {
			if ask.SidecarId != world.otherId || !slices.Equal(ask.Admitted, []Id{world.selfId}) {
				t.Errorf("%s: asked %+v", name, ask)
			}
		}

		// the plan stays the person's whatever our servers say meanwhile, and the removal asks nothing anew
		asked := api.askCount()
		api.say(one.away, !one.lost, !one.compromise)
		if _, err := world.sidecar.RevokeDevicePlan(t.Context(), lost.PlanId, nil, SidecarActConfirmed, nil); err != nil {
			t.Errorf("%s: the removal: %v", name, err)
		}
		if count := api.askCount(); count != asked {
			t.Errorf("%s: the removal asked %d times", name, count-asked)
		}
	}
}

// A device that an auth key let in lives on no person's sign-in: nothing is said, and our servers aren't asked.
func TestThePlanOfADeviceOnNoSignInAsksNothing(t *testing.T) {
	world, api, state := newSignOutTestWorld(t)
	api.say(true, true, true)
	world.editRow(world.otherId, func(row *bridge.SidecarRow) { row.DelegationId = []byte{1} })
	state.sidecars[world.otherId].DelegationId = []byte{1}
	plan, err := world.sidecar.PreviewDeviceRevoke(t.Context(), world.otherId, DeviceRevokeLost, time.Time{}, 0)
	if err != nil || plan.SignOut != DeviceSignOutNone || api.askCount() != 0 {
		t.Fatalf("%+v, %v, asked %d times", plan, err, api.askCount())
	}
}

// The list of approvals says it for the items whose answer removes a device, always as for one that somebody else used. It
// keeps an answer for a minute and asks sooner after none, and a caller that left keeps nothing.
func TestTheApprovalsSayWhatTheirRevokeSignsOut(t *testing.T) {
	world, api, _ := newSignOutTestWorld(t)
	alarm := &SidecarApprovalItem{ApprovalId: NewId(), Kind: SidecarApprovalAdmissionAlarm, SidecarId: &world.otherId, Decisions: []string{SidecarDecisionRevoke}}
	admission := &SidecarApprovalItem{ApprovalId: NewId(), Kind: SidecarApprovalAdmission, SidecarId: &world.selfId, Decisions: []string{SidecarDecisionApprove}}
	items := []*SidecarApprovalItem{alarm, nil, admission}
	want := func(name string, signOut string, asks int) {
		t.Helper()
		signOuts := world.sidecar.ApprovalSignOuts(t.Context(), items)
		if len(signOuts) != 1 || signOuts[alarm.ApprovalId] != signOut || api.askCount() != asks {
			t.Errorf("%s: %v, asked %d times", name, signOuts, api.askCount())
		}
	}
	api.say(true, false, true)
	left, leave := context.WithCancel(t.Context())
	leave()
	if signOuts := world.sidecar.ApprovalSignOuts(left, items); len(signOuts) != 0 {
		t.Errorf("a caller that left: %v", signOuts)
	}
	asked := api.askCount()
	want("our servers are away", DeviceSignOutUnless, asked+1)
	api.say(false, false, true)
	want("asked just now", DeviceSignOutUnless, asked+1)
	world.clock.advance(deviceSignOutRetryTimeout)
	want("asked again", DeviceSignOutEnds, asked+2)
	world.clock.advance(deviceSignOutRetryTimeout)
	want("an answer is kept", DeviceSignOutEnds, asked+2)
	world.clock.advance(deviceSignOutKeepTimeout)
	want("an old answer", DeviceSignOutEnds, asked+3)

	if signOuts := world.sidecar.ApprovalSignOuts(t.Context(), []*SidecarApprovalItem{admission}); len(signOuts) != 0 || api.askCount() != asked+3 {
		t.Errorf("no item removes a device: %v", signOuts)
	}
}

// A page that would have a lost device removed on the way says the same as the removal's plan, and asks for it once in a while.
// A device that is out already has nothing to lose.
func TestAPageThatRemovesALostDeviceSaysWhatItSignsOut(t *testing.T) {
	world, api, state := newSignOutTestWorld(t)
	want := func(name string, signOut string, asks int) {
		t.Helper()
		if got := world.sidecar.lostDeviceSignOut(t.Context(), world.otherId); got != signOut || api.askCount() != asks {
			t.Errorf("%s: %q, asked %d times", name, got, api.askCount())
		}
	}
	api.say(true, true, true)
	want("our servers are away", DeviceSignOutUnless, 1)
	api.say(false, true, false)
	want("asked just now", DeviceSignOutUnless, 1)
	world.clock.advance(deviceSignOutRetryTimeout)
	want("asked again", DeviceSignOutEnds, 2)
	want("an answer is kept", DeviceSignOutEnds, 2)
	api.say(false, false, true)
	world.clock.advance(deviceSignOutKeepTimeout)
	want("the person started over there", DeviceSignOutNone, 3)

	state.sidecars[world.otherId].RevokedAt = 9
	want("a device that is out", DeviceSignOutNone, 3)
	if signOut := world.sidecar.lostDeviceSignOut(t.Context(), NewId()); signOut != DeviceSignOutNone || api.askCount() != 3 {
		t.Errorf("a device that nobody let in: %q", signOut)
	}
}

func TestSidecarApiAsksWhatARemovalSignsOut(t *testing.T) {
	phoneId, nextId := NewId(), NewId()
	transport := answerWith(http.StatusOK, `{"signs_out":false,"signs_out_compromise":true}`)
	lost, compromise, err := newTestSidecarApi(t, transport).RemovalPreview(t.Context(), phoneId, []Id{nextId})
	if err != nil || lost || !compromise {
		t.Fatalf("%v %v %v", lost, compromise, err)
	}
	request, body := transport.onlyRequest(t)
	if request.Method != "POST" || request.URL.String() != validSidecarSettings().ApiUrl+"/sidecar/removal-preview" ||
		string(body) != `{"sidecar_id":"`+phoneId.String()+`","admitted":["`+nextId.String()+`"]}` || request.Header.Get("Authorization") != "Bearer "+testByJwt {
		t.Errorf("request %s %s: %s", request.Method, request.URL, body)
	}
	for _, body := range []string{`{}`, `{"signs_out":true}`, `{"signs_out_compromise":true}`} {
		if _, _, err := newTestSidecarApi(t, answerWith(http.StatusOK, body)).RemovalPreview(t.Context(), phoneId, nil); !errors.Is(err, ErrSidecarApiReply) {
			t.Errorf("%s: %v", body, err)
		}
	}
	if _, _, err := newTestSidecarApi(t, answerWith(http.StatusOK, `{}`)).RemovalPreview(t.Context(), Id{}, nil); !errors.Is(err, ErrSidecarApiArgs) {
		t.Errorf("no device: %v", err)
	}
}
