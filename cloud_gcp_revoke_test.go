//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The end of a page's Google sign-in against FakeGcp, where one revocation ends every token of the account: it comes as
// soon as nothing needs the token, and never while a setup beside it still runs.

package sidecar_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

func testCloudGcpAwaitRevocations(t *testing.T, fake *sidecartest.FakeGcp, count int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), sidecar.ScaledForTest(10*time.Second))
	defer cancel()
	if err := fake.AwaitRevocations(ctx, count); err != nil {
		t.Fatal(err)
	}
}

// A page's device in a new world, signed in for a new stack.
func newTestCloudGcpPageDevice(t *testing.T) *testCloudGcpAdapterDevice {
	t.Helper()
	device := newTestCloudGcpWorld(t).adapterDeviceOf(t, nil, true)
	device.signIn(t, sidecar.Id{})
	return device
}

// Fails t unless Google ended the sign-ins' tokens count times, and the adapter holds none for a new stack any more.
func (self *testCloudGcpAdapterDevice) ended(t *testing.T, count int) {
	t.Helper()
	testCloudGcpAwaitRevocations(t, self.world.fake, count)
	_, err := self.adapter.FindStack(t.Context(), sidecar.NewId())
	testCloudGcpRefusedWith(t, "a look after the end", err, sidecar.CloudCodeSignIn)
}

func TestCloudGcpPageTokenEndsWithTheSetup(t *testing.T) {
	idle := sidecar.DefaultCloudGcpSettings().OauthBrowserTokenIdle
	list := func(t *testing.T, device *testCloudGcpAdapterDevice) *sidecar.CloudSignInStart {
		t.Helper()
		start := device.beginSignIn(t, sidecar.Id{})
		redirect, err := device.world.fake.Approve(start.Url)
		if err != nil {
			t.Fatal(err)
		}
		if projects, err := device.adapter.SignInProjects(t.Context(), start, redirect); err != nil || len(projects) != 1 {
			t.Fatalf("%d projects, %v", len(projects), err)
		}
		return start
	}
	for name, end := range map[string]func(t *testing.T, device *testCloudGcpAdapterDevice){
		"the stack is made": func(t *testing.T, device *testCloudGcpAdapterDevice) {
			device.signIn(t, sidecar.Id{})
			stackId := sidecar.NewId()
			resources, err := device.adapter.CreateStack(t.Context(), &sidecar.CloudCreateArgs{
				StackId: stackId, Plan: device.plan(t, sidecar.CloudKindIndexer, "cpu-2"), Invite: testCloudGcpInvite, Identity: device.identity(t, stackId),
			})
			if err != nil {
				t.Fatal(err)
			}
			testCloudGcpAwaitRevocations(t, device.world.fake, 1)
			// this device's own credential isn't the sign-in's
			if status, err := device.adapter.Status(t.Context(), resources); err != nil || status.State != "running" {
				t.Fatalf("the VM after the sign-in's end: %+v, %v", status, err)
			}
		},
		"the setup is left": func(t *testing.T, device *testCloudGcpAdapterDevice) {
			device.signIn(t, sidecar.Id{})
			device.adapter.LeaveSetup(sidecar.NewId())
		},
		"nothing is done with it": func(t *testing.T, device *testCloudGcpAdapterDevice) {
			device.signIn(t, sidecar.Id{})
			device.world.clock.Advance(idle - time.Second)
			if device.world.fake.Revocations() != 0 {
				t.Fatal("it ended before its time")
			}
			device.world.clock.Advance(time.Second)
		},
		"no project is picked": func(t *testing.T, device *testCloudGcpAdapterDevice) {
			device.adapter.LeaveSignIn(list(t, device))
		},
		"the picker lapses": func(t *testing.T, device *testCloudGcpAdapterDevice) {
			list(t, device)
			device.world.clock.Advance(sidecar.DefaultOauthSettings().FlowLifetime)
		},
		"the sign-in's end is refused": func(t *testing.T, device *testCloudGcpAdapterDevice) {
			answer, err := json.Marshal(map[string]string{"project": "no-such-project"})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := device.adapter.EndSignIn(t.Context(), list(t, device), string(answer)); err == nil {
				t.Fatal("a project that the account doesn't reach was taken")
			}
		},
	} {
		func() {
			t.Log(name)
			device := newTestCloudGcpWorld(t).adapterDeviceOf(t, nil, true)
			end(t, device)
			device.ended(t, 1)
		}()
	}
}

// Google ends all of an account's tokens with the one, so a setup beside it is let finish first.
func TestCloudGcpPageTokenWaitsForTheSetupBesideIt(t *testing.T) {
	device := newTestCloudGcpPageDevice(t)
	fake := device.world.fake
	stackId, resources := device.createStack(t)
	// createStack signed in once more: the first sign-in's token waited for the second one's, whose making went through
	testCloudGcpAwaitRevocations(t, fake, 1)

	device.signIn(t, sidecar.Id{})
	other := device.beginSignIn(t, stackId)
	redirect, err := fake.Approve(other.Url)
	if err != nil {
		t.Fatal(err)
	}
	device.adapter.LeaveSetup(sidecar.Id{})
	answer, err := json.Marshal(map[string]string{"redirect_url": redirect, "project": testCloudGcpProject})
	if err != nil {
		t.Fatal(err)
	}
	// its token came from Google before the left one's end
	if _, err := device.adapter.EndSignIn(t.Context(), other, string(answer)); err != nil {
		t.Fatal(err)
	}
	if fake.Revocations() != 1 {
		t.Fatal("a token was ended beside a setup that still runs")
	}
	if err := device.adapter.Delete(t.Context(), resources); err != nil {
		t.Fatalf("the delete with the sign-in that stayed: %v", err)
	}
	device.ended(t, 2)
}

// An app's token was in no address, so its end in memory is enough, and the person's consent stays.
func TestCloudGcpAppTokenIsNotEndedAtGoogle(t *testing.T) {
	world := newTestCloudGcpWorld(t)
	device := world.adapterDevice(t, nil)
	device.createStack(t)
	device.signIn(t, sidecar.Id{})
	device.adapter.LeaveSetup(sidecar.Id{})
	world.clock.Advance(sidecar.DefaultCloudGcpSettings().OauthBrowserTokenIdle)
	if _, err := device.adapter.FindStack(t.Context(), sidecar.NewId()); err != nil {
		t.Fatalf("an app's sign-in ended early: %v", err)
	}
	for _, call := range world.fake.Calls() {
		if call.Path == "/revoke" {
			t.Fatal("an app's sign-in was ended at Google")
		}
	}
}

// A page's sign-in that ends takes the one of a making on another device with it: that making says so, leaves what stands
// as it is, and goes on after another sign-in. A device's own credential for a stack that is made has no part in it.
func TestCloudGcpMakingWhoseSignInAnotherDeviceEnded(t *testing.T) {
	world := newTestCloudGcpWorld(t)
	device := world.adapterDevice(t, nil)
	_, whole := device.createStack(t)
	device.signIn(t, sidecar.Id{})
	stackId := sidecar.NewId()
	args := &sidecar.CloudCreateArgs{StackId: stackId, Plan: device.plan(t, sidecar.CloudKindIndexer, "cpu-2"), Invite: testCloudGcpInvite,
		Identity: device.identity(t, stackId)}
	planned, err := device.adapter.PlanStack(t.Context(), args)
	if err != nil {
		t.Fatal(err)
	}
	args.Planned = planned
	world.fake.CutOffAfter(6)
	if _, err := device.adapter.CreateStack(t.Context(), args); err == nil {
		t.Fatal("the making wasn't cut off")
	}
	world.fake.CutOffAfter(-1)
	left := world.fake.Resources()

	page := world.adapterDeviceOf(t, nil, true)
	page.signIn(t, sidecar.Id{})
	page.adapter.LeaveSetup(sidecar.NewId())
	testCloudGcpAwaitRevocations(t, world.fake, 1)
	_, err = device.adapter.CreateStack(t.Context(), args)
	testCloudGcpRefusedWith(t, "a making whose sign-in ended", err, sidecar.CloudCodeSignInEnded)
	// the dead sign-in is dropped at once: what comes next asks for another one
	testCloudGcpRefusedWith(t, "a delete after it", device.adapter.Delete(t.Context(), planned), sidecar.CloudCodeSignIn)
	_, err = device.adapter.CreateStack(t.Context(), args)
	testCloudGcpRefusedWith(t, "the making again", err, sidecar.CloudCodeSignIn)
	if !slices.Equal(world.fake.Resources(), left) {
		t.Fatalf("what stood is %q, before %q", world.fake.Resources(), left)
	}
	if status, err := device.adapter.Status(t.Context(), whole); err != nil || status.State != "running" {
		t.Fatalf("the stack that was made before: %+v, %v", status, err)
	}

	if _, err := device.signInPlanned(t, planned, ""); err != nil {
		t.Fatal(err)
	}
	made, err := device.adapter.CreateStack(t.Context(), args)
	if err != nil {
		t.Fatalf("the making after another sign-in: %v", err)
	}
	if status, err := device.adapter.Status(t.Context(), made); err != nil || status.State != "running" {
		t.Fatalf("the stack that went on: %+v, %v", status, err)
	}
}

// A page that signed in again for a making ends that token too once the stack is made.
func TestCloudGcpPageTokenOfAStacksOwnSignInEndsWithIt(t *testing.T) {
	device := newTestCloudGcpPageDevice(t)
	stackId := sidecar.NewId()
	args := &sidecar.CloudCreateArgs{StackId: stackId, Plan: device.plan(t, sidecar.CloudKindIndexer, "cpu-2"), Invite: testCloudGcpInvite,
		Identity: device.identity(t, stackId)}
	planned, err := device.adapter.PlanStack(t.Context(), args)
	if err != nil {
		t.Fatal(err)
	}
	args.Planned = planned
	device.adapter.LeaveSetup(stackId)
	testCloudGcpAwaitRevocations(t, device.world.fake, 1)
	if _, err := device.signInPlanned(t, planned, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := device.adapter.CreateStack(t.Context(), args); err != nil {
		t.Fatal(err)
	}
	device.ended(t, 2)
}

// A way to Google on which a revocation waits: came has one element for each that set out, and left one for each that Google
// answered or that was given up. They go on once open is closed.
type testCloudGcpSlowRevocations struct {
	to   http.RoundTripper
	came chan struct{}
	open chan struct{}
	left chan struct{}
}

func (self *testCloudGcpSlowRevocations) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL.Path != "/revoke" {
		return self.to.RoundTrip(request)
	}
	defer func() { self.left <- struct{}{} }()
	self.came <- struct{}{}
	select {
	case <-self.open:
		return self.to.RoundTrip(request)
	case <-request.Context().Done():
		return nil, request.Context().Err()
	}
}

// A page left a setup and its person signs in again while Google is still being asked to end the first token: that ask,
// which would end the new token too, is stopped, and is made once the new sign-in is over, whether a token came or not.
func TestCloudGcpPageTokenIsNotEndedByAnEarlierOnesEnd(t *testing.T) {
	for name, next := range map[string]func(t *testing.T, device *testCloudGcpAdapterDevice, start *sidecar.CloudSignInStart, goOn func()){
		"signed in again": func(t *testing.T, device *testCloudGcpAdapterDevice, start *sidecar.CloudSignInStart, goOn func()) {
			redirect, err := device.world.fake.Approve(start.Url)
			if err != nil {
				t.Fatal(err)
			}
			goOn()
			answer, err := json.Marshal(map[string]string{"redirect_url": redirect, "project": testCloudGcpProject})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := device.adapter.EndSignIn(t.Context(), start, string(answer)); err != nil {
				t.Fatalf("the sign-in after a setup that was left: %v", err)
			}
			if count := device.world.fake.Revocations(); count != 0 {
				t.Fatalf("%d tokens were ended beside a setup that runs", count)
			}
			device.adapter.LeaveSetup(sidecar.Id{})
		},
		"left at Google's page": func(t *testing.T, device *testCloudGcpAdapterDevice, start *sidecar.CloudSignInStart, goOn func()) {
			goOn()
			if count := device.world.fake.Revocations(); count != 0 {
				t.Fatalf("%d tokens were ended beside an open sign-in", count)
			}
			device.adapter.LeaveSignIn(start)
		},
	} {
		func() {
			t.Log(name)
			world := newTestCloudGcpWorld(t)
			slow := &testCloudGcpSlowRevocations{to: world.fake.Transport(), came: make(chan struct{}, 8), open: make(chan struct{}), left: make(chan struct{}, 8)}
			world.transport = slow
			device := world.adapterDeviceOf(t, nil, true)
			device.signIn(t, sidecar.Id{})
			device.adapter.LeaveSetup(sidecar.Id{})
			<-slow.came
			start := device.beginSignIn(t, sidecar.Id{})
			next(t, device, start, func() {
				close(slow.open)
				<-slow.left
			})
			device.ended(t, 1)
		}()
	}
}

// A page's sign-in says whose it is, and is none where Google doesn't say it or hasn't confirmed the address. An app's asks
// for no address: nobody but the app sees its way back.
func TestCloudGcpPageSignInNamesItsPerson(t *testing.T) {
	device := newTestCloudGcpPageDevice(t)
	stackId := sidecar.NewId()
	if person, err := device.adapter.SignedInAs(t.Context(), stackId); err != nil || person != sidecartest.FakeGcpPerson {
		t.Fatalf("%q, %v", person, err)
	}
	device.adapter.LeaveSetup(stackId)
	_, err := device.adapter.SignedInAs(t.Context(), stackId)
	testCloudGcpRefusedWith(t, "after the setup", err, sidecar.CloudCodeSignIn)
	testCloudGcpAwaitRevocations(t, device.world.fake, 1)

	for i, c := range []struct {
		person     string
		isVerified bool
	}{{person: ""}, {person: "sam@gcp.example"}, {person: "sam@gcp.example\nproject", isVerified: true}, {person: strings.Repeat("s", 250) + "@gcp.example", isVerified: true}} {
		device.world.fake.SetPerson(c.person, c.isVerified)
		start := device.beginSignIn(t, sidecar.Id{})
		redirect, err := device.world.fake.Approve(start.Url)
		if err != nil {
			t.Fatal(err)
		}
		answer, err := json.Marshal(map[string]string{"redirect_url": redirect, "project": testCloudGcpProject})
		if err != nil {
			t.Fatal(err)
		}
		_, err = device.adapter.EndSignIn(t.Context(), start, string(answer))
		testCloudGcpRefusedWith(t, fmt.Sprintf("%.20q", c.person), err, sidecar.CloudCodeSignIn)
		if !strings.Contains(err.Error(), "whose account") {
			t.Fatalf("%.20q is refused for something else: %v", c.person, err)
		}
		_, err = device.adapter.SignedInAs(t.Context(), stackId)
		testCloudGcpRefusedWith(t, "nothing is kept of it", err, sidecar.CloudCodeSignIn)
		// Google ends the account's other tokens with it, so the app below signs in only once the page's last one is ended
		testCloudGcpAwaitRevocations(t, device.world.fake, i+2)
	}

	app := device.world.adapterDevice(t, nil)
	device.world.fake.SetPerson("", false)
	app.signIn(t, sidecar.Id{})
	if _, err := app.adapter.SignedInAs(t.Context(), stackId); sidecar.CloudErrorCode(err) != sidecar.CloudCodeSignIn {
		t.Fatalf("an app's sign-in has a name: %v", err)
	}
	for _, call := range device.world.fake.Calls() {
		if call.Service == sidecar.CloudGcpServiceOpenidConnect && call.Status != 200 {
			t.Errorf("a refused call %+v", call)
		}
	}
}

// The key by which the page of the way back finds the sign-in that waits is the one that the clouds' answers carry.
func TestCloudSignInReturnKey(t *testing.T) {
	device := newTestCloudGcpWorld(t).adapterDeviceOf(t, nil, true)
	start := device.beginSignIn(t, sidecar.Id{})
	start.Cloud = sidecar.CloudGcp
	redirect, err := device.world.fake.Approve(start.Url)
	if err != nil {
		t.Fatal(err)
	}
	_, fragment, _ := strings.Cut(redirect, "#")
	values, err := url.ParseQuery(fragment)
	if err != nil || values.Get("state") == "" || start.ReturnKey() != values.Get("state") {
		t.Fatalf("google's way back: %q for %v, %v", start.ReturnKey(), values["state"], err)
	}
	stackId := sidecar.NewId()
	console := &sidecar.CloudSignInStart{Cloud: sidecar.CloudAws, Url: "https://console.example/"}
	if console.ReturnKey() != "" {
		t.Fatal("a sign-in for no stack has a key")
	}
	sidecar.HoldCloudSignInForTest(console, stackId, time.Now())
	if console.ReturnKey() != "ur-"+stackId.String() {
		t.Fatalf("AWS's way back: %q", console.ReturnKey())
	}
}
