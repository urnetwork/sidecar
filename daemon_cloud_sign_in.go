//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// A desktop app's sign-in to the person's own cloud (§11.3; DESIGN-UI CL2, CL10; decided 2026-12-23). An app that runs
// over ur daemon has no core of its own, so cloud.sign_in runs the whole sign-in here: the request, its verifier and its
// state stay in this process, the loopback takes the cloud's one redirect, and the token it is exchanged for never
// leaves. The app is sent the page alone (DaemonNotifyCloudSignInPage), which it opens in the person's browser.
//
// For a stack that stands the sign-in ends here, keeping this device's credential. For a new one the reply lists the
// projects, and the sign-in stays open for that connection's cloud.sign_in_end to name one. It ends with the connection
// that asked, with another sign-in begun on this device (CLOUD_REPLACED), and at its lapse; its port closes at the
// redirect, or when nobody waits for one any more. Only the wait ends with the caller: an answer that came is worked off,
// so a stack never keeps half a sign-in.
//
// Google alone: AWS answers by a link that its console opens in the app, which no loopback takes.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"sync"
)

const (
	DaemonMethodCloudSignIn = "cloud.sign_in"
	// DaemonCloudSignInPage: the page to open in the person's browser.
	DaemonNotifyCloudSignInPage = "cloud.sign_in.page"
)

// A caller that is not the person's own app or ur, at their act.
var ErrDaemonCloudSignInPersonOnly = errors.New("only the person signs in to a cloud on this device, from ur or an app")

// cloud.sign_in's params.
type DaemonCloudSignInParams struct {
	Network string `json:"network,omitempty"`
	// The cloud of a new stack, or a stack that stands: one of them.
	Cloud   string `json:"cloud,omitempty"`
	StackId Id     `json:"stack_id"`
	// The member the app is signed in as: another than this device's own is refused before the cloud is asked.
	ExpectedMemberId *Id `json:"expected_member_id,omitempty"`
}

// The address of the sign in page to open.
type DaemonCloudSignInPage struct {
	Url string `json:"url"`
}

// What a sign-in answered: the account of a stack that stands, else the projects to pick one of by SignInId, on the same
// connection and before ExpiresMs.
type DaemonCloudSignedIn struct {
	Account   string          `json:"account,omitempty"`
	SignInId  Id              `json:"sign_in_id"`
	ExpiresMs int64           `json:"expires_ms,omitempty"`
	Projects  []*CloudProject `json:"projects,omitempty"`
}

// The sign-ins that cloud.sign_in left open for a pick, each with the connection that alone may end it.
type daemonCloudPicks struct {
	attempts *daemonConnectionAttempts

	stateLock sync.Mutex
	picks     map[Id]*daemonCloudPick
}

// A cloud sign in under way, waiting to be ended.
type daemonCloudPick struct {
	session <-chan struct{}
	// closed once cloud.sign_in_end took it
	taken chan struct{}
}

// Starts with no sign in under way.
func newDaemonCloudPicks() *daemonCloudPicks {
	return &daemonCloudPicks{attempts: newDaemonConnectionAttempts(), picks: map[Id]*daemonCloudPick{}}
}

// Keeps signInId for session until it is taken, or let go of by leave once the session ends or replaced closes. left runs
// in either case.
func (self *daemonCloudPicks) keep(signInId Id, session <-chan struct{}, replaced <-chan struct{}, leave func(), left func()) {
	pick := &daemonCloudPick{session: session, taken: make(chan struct{})}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.picks[signInId] = pick
	}()
	go func() {
		defer left()
		select {
		case <-pick.taken:
			return
		case <-session:
		case <-replaced:
		}
		if self.take(signInId, session) {
			leave()
		}
	}()
}

// Takes signInId for session: false where another connection's stands, or it was let go of.
func (self *daemonCloudPicks) take(signInId Id, session <-chan struct{}) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	pick := self.picks[signInId]
	if pick == nil || pick.session != session {
		return false
	}
	delete(self.picks, signInId)
	close(pick.taken)
	return true
}

// Whether signInId waits for a pick, and whether session is the one that may pick.
func (self *daemonCloudPicks) kept(signInId Id, session <-chan struct{}) (kept bool, owned bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	pick := self.picks[signInId]
	return pick != nil, pick != nil && pick.session == session
}

// The wizard for a call that signs in, a person's alone: no agent's session, container, harness or MCP.
func (self *DaemonCloudBackends) signInWizard(ctx context.Context, call *DaemonCall) (*CloudWizard, error) {
	wizard, err := daemonCloudWizard(self, call)
	if err != nil {
		return nil, err
	}
	if call.Agent != nil || call.Hello.Agent != "" || call.Hello.fromContainer || self.underHarness(ctx, call) {
		return nil, ErrDaemonCloudSignInPersonOnly
	}
	return wizard, nil
}

// Whether address is a page a browser may be sent to: https, on a host, with nobody's name in it. Its host is the one
// this build's settings give the cloud, since the adapter makes the address from them.
func daemonCloudPage(address string) bool {
	page, err := url.Parse(address)
	return err == nil && page.Scheme == "https" && page.Hostname() != "" && page.User == nil && page.Opaque == ""
}

// This device's member against the one the app names.
func daemonCloudForMember(sidecar *Sidecar, expected *Id) error {
	if expected == nil {
		return nil
	}
	identity, authority := sidecar.currentIdentity(), sidecar.authority()
	if identity == nil || authority == nil {
		return ErrSidecarNoIdentity
	}
	admission := authority.Admission(identity.SidecarId)
	if admission == nil || admission.MemberId == (Id{}) || admission.MemberId != *expected {
		return cloudRefusal(CloudCodeOtherMember, "this device belongs to another member of the network")
	}
	return nil
}

// Runs one sign-in (the file's header).
func daemonCloudSignIn(ctx context.Context, backends *DaemonCloudBackends, picks *daemonCloudPicks, call *DaemonCall) (any, error) {
	wizard, err := backends.signInWizard(ctx, call)
	if err != nil {
		return nil, err
	}
	if !call.Confirmed || call.SessionDone == nil || call.Notify == nil {
		return nil, ErrDaemonCloudSignInPersonOnly
	}
	params := &DaemonCloudSignInParams{}
	if err := decodeDaemonSocketParams(call, params); err != nil {
		return nil, err
	}
	stands := params.StackId != (Id{})
	if stands == (params.Cloud != "") {
		return nil, cloudRefusal(CloudCodeInvalid, "a cloud, or a stack that stands")
	}
	if err := daemonCloudForMember(call.Sidecar, params.ExpectedMemberId); err != nil {
		return nil, err
	}
	start, err := wizard.SignInBegin(ctx, &CloudSignInBeginArgs{Cloud: params.Cloud, StackId: params.StackId})
	if err != nil {
		return nil, err
	}
	leave := func() { wizard.SignInLeave(start.SignInId) }
	held := false
	defer func() {
		if !held {
			leave()
		}
	}()
	if start.Cloud != CloudGcp {
		return nil, cloudRefusal(CloudCodeNotOffered, "this cloud's sign-in comes back by a link, which ur cannot take")
	}
	if !daemonCloudPage(start.Url) {
		return nil, cloudRefusal(CloudCodeInvalid, "the sign-in's page is not an https address")
	}
	replaced, left := picks.attempts.open(call.Sidecar)
	defer func() {
		if !held {
			left()
		}
	}()
	waiting, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	go func() {
		select {
		case <-call.SessionDone:
			stop(errDaemonConnectionCallerLeft)
		case <-replaced:
			stop(ErrConnectReplaced)
		case <-waiting.Done():
		}
	}()
	if err := call.Notify(DaemonNotifyCloudSignInPage, &DaemonCloudSignInPage{Url: start.Url}); err != nil {
		return nil, err
	}
	// the person's time, outside the request's bound, and the only part that ends with the caller
	ctx = withCloudSignInWait(ctx, func(ctx context.Context) (context.Context, func()) {
		return waiting, daemonPersonWait(ctx)
	})
	signedIn := &DaemonCloudSignedIn{}
	if stands {
		answer, err := json.Marshal(map[string]string{"redirect_url": "", "project": ""})
		if err != nil {
			return nil, err
		}
		credential, err := wizard.SignInEnd(ctx, start.SignInId, string(answer))
		if err != nil {
			return nil, daemonCloudSignInError(waiting, err)
		}
		signedIn.Account = credential.Account
		return signedIn, nil
	}
	if signedIn.Projects, err = wizard.SignInProjects(ctx, start.SignInId, ""); err != nil {
		return nil, daemonCloudSignInError(waiting, err)
	}
	signedIn.SignInId, signedIn.ExpiresMs = start.SignInId, start.ExpiresMs
	held = true
	picks.keep(start.SignInId, call.SessionDone, replaced, leave, left)
	return signedIn, nil
}

// err as the caller reads it: replaced where another sign-in ended the wait.
func daemonCloudSignInError(waiting context.Context, err error) error {
	if errors.Is(err, context.Canceled) && context.Cause(waiting) == ErrConnectReplaced {
		return cloudRefusal(CloudCodeReplaced, "another sign-in was begun on this device, which ended this one")
	}
	return err
}

// cloud.sign_in.
func daemonCloudSignInMethod(backends *DaemonCloudBackends, picks *daemonCloudPicks) *DaemonMethod {
	return &DaemonMethod{Name: DaemonMethodCloudSignIn, Network: true, Confirm: true, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
		return daemonCloudSignIn(ctx, backends, picks, call)
	}}
}

// One of the methods by which an app that opens the cloud's page itself signs in, refused to all but the person.
func daemonCloudSignInStepMethod[P any](name string, backends *DaemonCloudBackends, run func(ctx context.Context, call *DaemonCall, wizard *CloudWizard, params *P) (any, error)) *DaemonMethod {
	return &DaemonMethod{Name: name, Network: true, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
		wizard, err := backends.signInWizard(ctx, call)
		if err != nil {
			return nil, err
		}
		params := new(P)
		if err := decodeDaemonSocketParams(call, params); err != nil {
			return nil, err
		}
		return run(ctx, call, wizard, params)
	}}
}

// Ends a sign-in with its answer. One that cloud.sign_in left for a pick is ended by its own connection alone, and is no
// longer cut by that connection's end.
func daemonCloudSignInEnd(ctx context.Context, picks *daemonCloudPicks, call *DaemonCall, wizard *CloudWizard, params *DaemonCloudSignInEndParams) (any, error) {
	if kept, _ := picks.kept(params.SignInId, call.SessionDone); kept && !picks.take(params.SignInId, call.SessionDone) {
		return nil, cloudRefusal(CloudCodeSignIn, "no such sign-in is open")
	}
	return wizard.SignInEnd(ctx, params.SignInId, params.Answer)
}

// The projects of an open sign-in, which one that cloud.sign_in left for a pick shows to its own connection alone.
func daemonCloudSignInProjects(ctx context.Context, picks *daemonCloudPicks, call *DaemonCall, wizard *CloudWizard, params *DaemonCloudProjectsParams) (any, error) {
	if kept, owned := picks.kept(params.SignInId, call.SessionDone); kept && !owned {
		return nil, cloudRefusal(CloudCodeSignIn, "no such sign-in is open")
	}
	return wizard.SignInProjects(ctx, params.SignInId, params.RedirectUrl)
}
