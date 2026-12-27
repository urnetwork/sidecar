//go:build !ios_extension && !sidecar_http

// The plan interface of the enrolled ur.io Worker (§30.12). The frame may
// request a view or a Grok code. No page input names an issuer, a callback,
// an exit, an identity or a token. The poller and the vault live here.
package sidecar

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"strings"
	"sync"
)

// Only a parsed plan record's access and refresh tokens. A JavaScript host
// has no platform of its own and the page is never a value's platform.
func planPagePurpose(secret *DeviceSealedSecret) bool {
	if secret == nil || secret.Platform != DeviceSealPlatformAny {
		return false
	}
	for _, prefix := range []string{planAccessTokenPurposePrefix, connectionRefreshTokenPurposePrefix} {
		if client, ok := strings.CutPrefix(secret.Purpose, prefix); ok && client != "" {
			return true
		}
	}
	return false
}

// Recheck the active Worker, its enrollment and current signed admission
// at every seal use. Revocation also erases the enrollment's reader keys.
func (self *Sidecar) planPageMember(me *deviceSealSelf) bool {
	if !sidecarEnrolledPageLeg || me == nil || me.MemberId == nil || me.ReadOnly || !self.Admitted() {
		return false
	}
	plans, err := sidecarComputeComponent[sidecarPlans](self, planComponentName)
	if err != nil {
		return false
	}
	host := plans.page.Load()
	if host == nil || host.ctx.Err() != nil {
		return false
	}
	state, err := (&deviceSealSidecarHost{sidecar: self}).state()
	if err != nil {
		return false
	}
	identity := self.currentIdentity()
	own := pageMemberAdmission(state, identity)
	if own == nil || identity.SidecarId != me.SidecarId || own.MemberId != *me.MemberId {
		return false
	}
	now := max(state.TimeMs(), self.clock.Now().UnixMilli())
	_, standing := state.standingSidecar(me.SidecarId, now)
	return standing && plans.page.Load() == host && host.ctx.Err() == nil
}

// The only operations handed to this host. ChatGPT can use a login made
// elsewhere but has no sign-in or redirect here (QD-1777).
func PlanPageOperation(op string) bool {
	switch op {
	case "plan_list", "plan_device_code", "plan_wait", "plan_close":
		return true
	}
	return false
}

// One user-initiated code on one network. The Worker alone knows the
// device code. The random handle is unrelated to either company code.
type PlanPageHost struct {
	list   func(context.Context) ([]*PlanView, error)
	begin  func(context.Context) (*PlanSigninDeviceCode, error)
	detach func()
	ctx    context.Context
	cancel context.CancelFunc

	stateLock sync.Mutex
	closed    bool
	opening   bool
	waiting   bool
	handle    string
	flow      *PlanSigninDeviceCode
}

// Register exactly one host on the Worker leg. Admission may arrive after
// this component opens. All reads and writes check the live device then.
func NewPlanPageHost(local *Sidecar) (*PlanPageHost, error) {
	if local == nil || !sidecarEnrolledPageLeg {
		return nil, ErrDeviceSealRefused
	}
	plans, err := sidecarComputeComponent[sidecarPlans](local, planComponentName)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(local.ctx)
	host := &PlanPageHost{list: local.PlanViews, begin: local.planPageSignIn, ctx: ctx, cancel: cancel}
	if !plans.page.CompareAndSwap(nil, host) {
		cancel()
		return nil, ErrDeviceSealRefused
	}
	remove := local.AddEventCallback(func(event SidecarEvent) {
		if event.Kind == SidecarEventState && event.State == SidecarStateRevoked {
			cancel()
		}
	})
	host.detach = func() {
		plans.page.CompareAndSwap(host, nil)
		remove()
	}
	context.AfterFunc(ctx, host.Close)
	if keeper, err := local.DeviceSealKeeper(); err == nil {
		keeper.Poke()
	}
	return host, nil
}

// The browser cannot choose an arbitrary provider. Use its current exit
// under the same signed policy, disclosure and release checks as native.
func (self *Sidecar) planPageSignIn(ctx context.Context) (*PlanSigninDeviceCode, error) {
	signin, err := self.PlanSignin()
	if err != nil {
		return nil, err
	}
	if !signin.settings.SignInOn {
		return nil, ErrPlanSigninDark
	}
	// the login saves the person's own choice; the calls of this sign-in leave by this leg's
	choice, err := self.modelPlanChoice(ctx, PlanIdGrok)
	if err != nil || choice.onLeg(self.modelEgressPage()) == ModelEgressDevice {
		return nil, ErrServiceEgressUnavailable
	}
	return signin.BeginDeviceCode(ctx, &PlanSigninArgs{Origin: SidecarActConfirmed, PlanId: PlanIdGrok, Egress: choice, NoticeAccepted: true})
}

// Drop the poller's in-memory state at sign-out, revocation or Worker
// shutdown. Persistent copies have only the enrollment's reader keys.
func (self *PlanPageHost) Close() {
	self.stateLock.Lock()
	if self.closed {
		self.stateLock.Unlock()
		return
	}
	self.closed = true
	flow := self.flow
	self.flow, self.handle = nil, ""
	self.stateLock.Unlock()
	self.cancel()
	if self.detach != nil {
		self.detach()
	}
	if flow != nil {
		flow.Close()
	}
}

// Field names of the frame's verified messages.
type planPageRequest struct {
	Id        string `json:"id"`
	Op        string `json:"op"`
	Plan      string `json:"plan,omitempty"`
	Confirmed bool   `json:"confirmed,omitempty"`
	Notice    string `json:"notice,omitempty"`
	Handle    string `json:"handle,omitempty"`
}

// A closed projection. Account labels and raw provider errors are absent.
type planPageRow struct {
	Id      string          `json:"id"`
	State   ConnectionState `json:"state"`
	Exit    ModelEgress     `json:"exit"`
	Waiting bool            `json:"waiting"`
}

// The one response schema, independent of the provider and store types.
type planPageReply struct {
	Id            string        `json:"id"`
	Ok            bool          `json:"ok"`
	Code          string        `json:"code,omitempty"`
	Plans         []planPageRow `json:"plans,omitempty"`
	DeviceRefusal string        `json:"device_refusal,omitempty"`
	Notice        string        `json:"notice,omitempty"`
	Handle        string        `json:"handle,omitempty"`
	UserCode      string        `json:"user_code,omitempty"`
	Url           string        `json:"url,omitempty"`
	ExpiresAtMs   int64         `json:"expires_at_ms,omitempty"`
}

// Parse just one bounded request. Failed requests never echo the input.
func (self *PlanPageHost) HandleJson(ctx context.Context, data []byte) []byte {
	request := &planPageRequest{}
	reply := &planPageReply{Code: harnessPageCodeInvalid}
	settings := DefaultHarnessSettings()
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if len(data) <= settings.PageRequestByteCount && decoder.Decode(request) == nil && decoder.Decode(new(any)) == io.EOF &&
		len(request.Id) <= settings.PageRequestIdByteCount && harnessPageRequestIdPattern.MatchString(request.Id) {
		reply.Id = request.Id
		call, cancel := context.WithCancel(ctx)
		defer cancel()
		stop := context.AfterFunc(self.ctx, cancel)
		defer stop()
		if self.ctx.Err() != nil {
			reply.Code = harnessPageCodeUnavailable
		} else {
			reply.Code = self.answer(call, request, reply)
		}
		reply.Ok = reply.Code == ""
	}
	result, _ := json.Marshal(reply)
	return result
}

// The page can only confirm the notice it was shown and wait for or cancel
// its own flow. It cannot approve a different account or set global grants.
func (self *PlanPageHost) answer(ctx context.Context, request *planPageRequest, reply *planPageReply) string {
	switch request.Op {
	case "plan_list":
		if request.Plan != "" || request.Notice != "" || request.Handle != "" || request.Confirmed {
			return harnessPageCodeInvalid
		}
		views, err := self.list(ctx)
		if err != nil || ctx.Err() != nil {
			return harnessPageCodeUnavailable
		}
		reply.Notice = PlanGrokNotice
		reply.DeviceRefusal = modelPageDeviceRefusal
		for _, view := range views {
			if view == nil || !planLoginIdKnown(view.Id) {
				continue
			}
			exit := view.Exit
			if exit == ModelEgressDevice || exit == "" {
				exit = ModelEgressAuto
			}
			reply.Plans = append(reply.Plans, planPageRow{Id: view.Id, State: view.State, Exit: exit, Waiting: view.Waiting != ""})
		}
		return ""
	case "plan_device_code":
		if request.Plan != PlanIdGrok || !request.Confirmed || request.Notice != PlanGrokNotice || request.Handle != "" {
			return harnessPageCodeInvalid
		}
		return self.start(ctx, reply)
	case "plan_wait", "plan_close":
		if request.Handle == "" || request.Plan != "" || request.Notice != "" || request.Confirmed {
			return harnessPageCodeInvalid
		}
		return self.end(ctx, request)
	}
	return harnessPageCodeUnknownOperation
}

// Reserve a slot before any discovery or HTTP. No lock spans a call.
func (self *PlanPageHost) start(ctx context.Context, reply *planPageReply) string {
	self.stateLock.Lock()
	if self.closed || self.flow != nil || self.opening {
		self.stateLock.Unlock()
		return harnessPageCodeUnavailable
	}
	self.opening = true
	self.stateLock.Unlock()

	flow, err := self.begin(ctx)
	handle := rand.Text()
	self.stateLock.Lock()
	self.opening = false
	if err != nil || flow == nil || self.closed || ctx.Err() != nil ||
		strings.Contains(flow.UserCode(), flow.deviceCode) || strings.Contains(flow.VerificationUri(), flow.deviceCode) {
		self.stateLock.Unlock()
		if flow != nil {
			flow.Close()
		}
		return harnessPageCodeUnavailable
	}
	self.flow, self.handle = flow, handle
	self.stateLock.Unlock()
	reply.Handle, reply.UserCode, reply.Url, reply.ExpiresAtMs = handle, flow.UserCode(), flow.VerificationUri(), flow.Deadline().UnixMilli()
	return ""
}

// A concurrent cancel ends the outstanding poll. The completion never
// returns a login, even on success or a second-account decision.
func (self *PlanPageHost) end(ctx context.Context, request *planPageRequest) string {
	wait := request.Op == "plan_wait"
	self.stateLock.Lock()
	flow := self.flow
	if flow == nil || request.Handle != self.handle || wait && self.waiting {
		self.stateLock.Unlock()
		return harnessPageCodeInvalid
	}
	if wait {
		self.waiting = true
	} else {
		self.flow, self.handle, self.waiting = nil, "", false
	}
	self.stateLock.Unlock()
	defer flow.Close()
	if !wait {
		return ""
	}
	_, err := flow.Wait(ctx)
	self.stateLock.Lock()
	active := self.flow == flow
	if active {
		self.flow, self.handle, self.waiting = nil, "", false
	}
	self.stateLock.Unlock()
	if !active || err != nil || ctx.Err() != nil {
		return harnessPageCodeFailed
	}
	return ""
}
