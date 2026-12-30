//go:build !ios_extension && !sidecar_http && !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios))

// Confirmed native daemon operations for the three terminal device
// selectors. An older daemon cannot interpret these as local starts.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
)

// Preview never asserts terminal confirmation. Only harness.remote can
// receive the subsequent explicit person operation.
const HarnessDaemonMethodDeviceRead = "harness.device_read"

// Native terminal device operations.
const (
	// All of the member's other devices and enclaves, with no selector.
	HarnessDeviceRoster   = "device_roster"
	HarnessDeviceSelect   = "device_select"
	HarnessDeviceList     = "device_list"
	HarnessDeviceManage   = "device_manage"
	HarnessDevicePreview  = "device_preview"
	HarnessDeviceContinue = "device_continue"
)

// One operation's exact arguments. A target and review can only restrict
// a new lookup. Neither supplies the member's identity or authority.
type HarnessDeviceRequest struct {
	Selector string               `json:"selector"`
	Live     bool                 `json:"live,omitempty"`
	Target   *HarnessDeviceTarget `json:"target,omitempty"`
	Spec     *SessionContinueSpec `json:"spec,omitempty"`
	Review   *HarnessDeviceReview `json:"review,omitempty"`
}

// Canonical encoding also closes nested fields against duplicates, null
// overrides and alternate spellings of a selector or review.
func harnessDeviceRequest(p *HarnessRemoteParams) (*HarnessDeviceRequest, error) {
	var request HarnessDeviceRequest
	if p == nil || p.Harness != "" || p.View != "" || !harnessRemoteBody(p.Body, &request) || request.Selector == "" {
		return nil, ErrHarnessRpcRefused
	}
	data, err := json.Marshal(request)
	if err != nil || !bytes.Equal(data, p.Body) || request.Live && p.Operation != HarnessDeviceList ||
		(request.Target != nil) != (p.Operation == HarnessDeviceManage) ||
		(request.Spec != nil) != (p.Operation == HarnessDevicePreview || p.Operation == HarnessDeviceContinue) ||
		(request.Review != nil) != (p.Operation == HarnessDeviceContinue) {
		return nil, ErrHarnessRpcRefused
	}
	if spec := request.Spec; spec != nil && (spec.Enclave != "" || spec.Confirmed != nil || spec.RunId == (Id{}) ||
		(spec.Act == SessionContinueActFork) != (spec.At != "") || spec.Act != "" && spec.Act != SessionContinueActFork) {
		return nil, ErrSessionContinueInvalid
	}
	return &request, nil
}

// A fresh control session and current local process proof protect every
// preview. No view or launch is allocated by this read-only method.
func (self *harnessDaemonRemote) deviceReadMethod(source *harnessDaemonSource) *DaemonMethod {
	return &DaemonMethod{Name: HarnessDaemonMethodDeviceRead, Network: true, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
		if call == nil || call.Sidecar == nil {
			return nil, ErrComputeComponentUnavailable
		}
		current := func() bool {
			if ctx.Err() != nil || call.SessionDone == nil || call.Hello == nil || call.Hello.PeerPid <= 0 ||
				call.Hello.fromContainer || call.Hello.Mode != DaemonModeControl || call.Confirmed || source == nil ||
				source.underHarness == nil || source.underHarness(ctx, call) {
				return false
			}
			select {
			case <-call.SessionDone:
				return false
			default:
			}
			id := call.Sidecar.NetworkId()
			return id != nil && *id == call.NetworkId
		}
		var params HarnessRemoteParams
		if !current() {
			return nil, self.notAdmitted(ctx, call)
		}
		if !harnessRemoteBody(call.Params, &params) || params.Network != call.Network {
			return nil, ErrHarnessPersonOnly
		}
		switch params.Operation {
		case HarnessDeviceRoster:
			if len(params.Body) != 0 || params.Harness != "" || params.View != "" {
				return nil, ErrHarnessRpcRefused
			}
			list, err := call.Sidecar.remoteHarnessSnapshot(ctx, harnessDaemonScope(call.Sidecar), "", false)
			if err == nil && current() {
				self.listed(list)
				return list, nil
			}
		case HarnessDeviceSelect, HarnessDeviceList, HarnessDevicePreview:
			result, err := call.Sidecar.harnessDeviceOperation(ctx, harnessDaemonScope(call.Sidecar), call.NetworkId, nil, &params, current)
			if list, ok := result.(*RemoteHarnessList); ok && list != nil {
				self.listed(list)
			}
			if err == nil && current() && (params.Operation == HarnessDeviceList || self.rememberDevice(ctx, call, &params, result)) {
				return result, nil
			}
		}
		return nil, ErrHarnessRpcRefused
	}}
}

// Keep one restriction per exact control session. The peer and network
// identify the control. Losing it also discards this record. No history,
// review text or selections are retained here.
type harnessDeviceDecision struct {
	scope  *MemberTeamScope
	digest [sha256.Size]byte
}

// Reconstruct the only confirmation the terminal can send next. The
// digest includes the exact operation and spelling of the selector.
func (self *harnessDaemonRemote) rememberDevice(ctx context.Context, call *DaemonCall, p *HarnessRemoteParams, result any) bool {
	request, err := harnessDeviceRequest(p)
	if err != nil || call.Confirmed {
		return false
	}
	var target HarnessDeviceTarget
	confirmed := *p
	switch value := result.(type) {
	case *HarnessDeviceTarget:
		if p.Operation != HarnessDeviceSelect || value == nil {
			return false
		}
		target = *value
		request.Target = value
		confirmed.Operation = HarnessDeviceManage
	case *HarnessDeviceReview:
		if p.Operation != HarnessDevicePreview || value == nil {
			return false
		}
		target = value.Target
		request.Review = value
		confirmed.Operation = HarnessDeviceContinue
	default:
		return false
	}
	scope, err := harnessDaemonScope(call.Sidecar)(ctx, target.Member)
	if err != nil || scope.owner.identity.SidecarId != target.Caller || target.Network != call.NetworkId {
		return false
	}
	confirmed.Body, err = json.Marshal(request)
	if err != nil {
		return false
	}
	data, err := json.Marshal(confirmed)
	if err != nil || !scope.Current() {
		return false
	}
	control := self.control(call)
	self.lock.Lock()
	defer self.lock.Unlock()
	if control.owner.Err() != nil {
		return false
	}
	self.reviews[control] = harnessDeviceDecision{scope: scope, digest: sha256.Sum256(data)}
	return true
}

// Consume on the first confirmed attempt, even if the digest, grant
// or execution fails. The receiver independently records its own spend.
func (self *harnessDaemonRemote) takeDevice(control *HarnessRemoteControl, p *HarnessRemoteParams) *MemberTeamScope {
	self.lock.Lock()
	decision := self.reviews[control]
	delete(self.reviews, control)
	self.lock.Unlock()
	data, err := json.Marshal(p)
	if err != nil || decision.scope == nil || decision.digest != sha256.Sum256(data) || !decision.scope.Current() {
		return nil
	}
	return decision.scope
}

// Recheck the caller, selected account, target and grant throughout
// discovery. No operation can silently substitute a different device.
func (self *harnessDaemonRemote) device(ctx context.Context, call *DaemonCall, control *HarnessRemoteControl, p *HarnessRemoteParams) (any, error) {
	if _, run := HarnessCallFromContext(ctx); run || !self.admitted(ctx, call) || call.Hello.Mode != DaemonModeControl ||
		call.Hello.fromContainer || control == nil || control.core != call.Sidecar || control.owner.Err() != nil {
		return nil, ErrHarnessPersonOnly
	}
	scope := self.takeDevice(control, p)
	if scope == nil {
		return nil, ErrHarnessPersonOnly
	}
	return call.Sidecar.harnessDeviceOperation(ctx, harnessDaemonScope(call.Sidecar), call.NetworkId, control, p, func() bool {
		return self.admitted(ctx, call) && control.owner.Err() == nil && scope.Current()
	})
}

// Distinct read and confirmed entry points share target resolution only.
// The device is found over capture. A live row, which a link is opened for,
// asks nobody and keeps the replica's form.
func (self *Sidecar) harnessDeviceOperation(ctx context.Context, capture memberTeamScopeCapture, network Id, control *HarnessRemoteControl, p *HarnessRemoteParams, admitted func() bool) (any, error) {
	request, err := harnessDeviceRequest(p)
	if err != nil {
		return nil, err
	}
	if request.Live {
		capture = self.CaptureMemberTeamScope
	}
	if (control != nil) != (p.Operation == HarnessDeviceManage || p.Operation == HarnessDeviceContinue) || !admitted() {
		return nil, ErrHarnessPersonOnly
	}
	target, err := self.harnessDeviceTarget(ctx, capture, request.Selector)
	if err != nil || target.Network != network {
		return nil, ErrRemoteHarnessUnavailable
	}
	current := func() bool {
		if !admitted() {
			return false
		}
		fresh, err := self.harnessDeviceTarget(ctx, capture, request.Selector)
		return err == nil && fresh == target
	}
	name := "device:" + target.Device.String()
	switch p.Operation {
	case HarnessDeviceList:
		if request.Live && !self.deviceManagementAllowed(ctx, capture, target) {
			return nil, ErrHarnessRpcRefused
		}
		list, err := self.remoteHarnessSnapshot(ctx, capture, name, request.Live)
		if err != nil || len(list.Harnesses) != 1 || list.Harnesses[0].Name != target.Name ||
			list.Harnesses[0].Id != name || list.Harnesses[0].Kind != "device" || !current() || request.Live && !self.deviceManagementAllowed(ctx, capture, target) {
			return nil, ErrRemoteHarnessUnavailable
		}
		return list, nil
	case HarnessDeviceSelect:
		if !current() || !self.deviceManagementAllowed(ctx, capture, target) {
			return nil, ErrHarnessRpcRefused
		}
		return &target, nil
	case HarnessDeviceManage:
		if *request.Target != target || !current() || !self.deviceManagementAllowed(ctx, capture, target) {
			return nil, ErrHarnessRpcRefused
		}
		reply, err := control.openChecked(ctx, &HarnessRemoteParams{Operation: "manage", Harness: name}, func(lease *HarnessManagement) bool {
			lease.host.lock.Lock()
			defer lease.host.lock.Unlock()
			link, err := lease.currentWithLock(ctx)
			return err == nil && target.ownsManagement(ctx, link) && current()
		})
		if err != nil {
			return nil, err
		}
		if !current() || !self.deviceManagementAllowed(ctx, capture, target) {
			_, _ = control.Call(ctx, &HarnessRemoteParams{Harness: name, View: reply.View, Operation: "unmanage"})
			return nil, ErrHarnessRpcRefused
		}
		return reply, nil
	case HarnessDevicePreview, HarnessDeviceContinue:
		return self.reviewDeviceContinuation(ctx, capture, control, request, target, current)
	}
	return nil, ErrHarnessRpcRefused
}

// The daemon rebuilds what the person reviewed. It sends no selected
// history, journal bytes or instruction text to the other device.
func (self *Sidecar) reviewDeviceContinuation(ctx context.Context, capture memberTeamScopeCapture, control *HarnessRemoteControl, request *HarnessDeviceRequest, target HarnessDeviceTarget, current func() bool) (any, error) {
	continues, err := self.SessionContinue()
	if err != nil {
		return nil, err
	}
	allowed := func() bool {
		return current() && self.deviceManagementAllowed(ctx, capture, target) && continues.deviceReaders(target, target.Caller)
	}
	if !allowed() {
		return nil, ErrSessionContinueRefused
	}
	work, err := continues.plan(ctx, request.Spec)
	if err != nil || work.liveErr != nil || !allowed() {
		return nil, ErrSessionContinueRefused
	}
	review := HarnessDeviceReview{Target: target, ConfirmationId: NewId(), AgentName: request.Spec.Name, Plan: *work.plan}
	if request.Review == nil {
		if _, err := review.stamp(); err != nil {
			return nil, err
		}
		return &review, nil
	}
	review.ConfirmationId = request.Review.ConfirmationId
	if review != *request.Review {
		return nil, ErrSessionEnclaveConfirm
	}
	if control.permitLink == nil {
		return self.sendDeviceContinuation(ctx, nil, review, allowed)
	}
	permit, err := control.permitLink(ctx, "device:"+target.Device.String())
	if err != nil {
		return nil, err
	}
	if permit == nil {
		return nil, ErrHarnessRpcRefused
	}
	sending, end := context.WithCancel(ctx)
	defer end()
	stop := context.AfterFunc(permit.life, end)
	defer stop()
	return self.sendDeviceContinuation(sending, permit, review, allowed)
}
