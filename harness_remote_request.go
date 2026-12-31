//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// A person asks to manage the agents on another member's device
// (DESIGN-COMPUTE §§7.10, 12.5, 16.5, QD-2083, QD-2084), and sees where the
// request stands. The request itself is RequestHarnessManagement's: it names
// one device, one end, and the ssh action alone, and only that device's owner
// answers it. Nothing here can answer one, and an agent can start none.
//
//	waiting    asked, and its owner hasn't answered
//	approved   its owner approved it, and the network hasn't taken the grant in
//	granted    the grant stands: management opens by the name device:<id>
//	refused    its owner said no. Asking again before the end first asked for,
//	           or within HarnessSettings.ManagementRefusalDuration of asking,
//	           answers the same, so nobody is asked until they give in
//	no_rule    the network's rules let nobody ask this of that device from here,
//	           or not for so long
//	by_session it is another person's own device, whose sessions are asked for one
//	           at a time (AskTeamAgent), so nothing is asked for all of it. An
//	           agents' enclave is asked for whole
//	none       nothing is asked, or what was asked or granted is over
package sidecar

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"slices"
	"time"
)

// The remote control's operation for one request: file it, go on with it, or
// only read it.
const HarnessRemoteRequestManage = "request_manage"

// Where one request stands.
const (
	HarnessManagementWaiting   = "waiting"
	HarnessManagementApproved  = "approved"
	HarnessManagementGranted   = "granted"
	HarnessManagementRefused   = "refused"
	HarnessManagementNoRule    = "no_rule"
	HarnessManagementBySession = "by_session"
	HarnessManagementNone      = "none"
)

// The device asked about and when the management asked for ends. Without an
// end nothing is filed: the request that stands is read.
type HarnessManagementAsk struct {
	Device    string `json:"device"`
	ExpiresMs int64  `json:"expires_ms,omitempty"`
}

// One request to manage another member's device, as the person who asked sees
// it. It names nothing of the device or its owner beyond the id asked about.
type HarnessManagementRequest struct {
	Device string `json:"device"`
	State  string `json:"state"`
	// The end of the management asked for, or of the grant or the refusal that
	// stands.
	ExpiresMs  int64  `json:"expires_ms,omitempty"`
	ApprovalId string `json:"approval_id,omitempty"`
}

// A request this device filed for one target.
type harnessManagementFiled struct {
	approvalId Id
	grantId    []byte
	expiresMs  int64
	// Its end is past, so only its owner's no may still stand.
	over bool
	// Until when that no stands.
	refusedMs int64
}

// What a request is judged by, so its rules are tested without a network.
type harnessManagementSource struct {
	// Holds one ask at a time: two at once would each find no request and ask
	// the owner twice.
	turn chan struct{}
	// The end of the grant that stands for the target now, 0 for none.
	granted func() int64
	// Whether the network took in the grant of that id, standing or over.
	landed func(grantId []byte) bool
	// This device's newest request for the target of those that may still stand, nil for none.
	filed  func() *harnessManagementFiled
	status func(context.Context, Id) (*ApprovalStatus, error)
	// Whether the target is another person's device whose sessions are asked for one at a time.
	bySession func() bool
	// Files the request of that end, or spends its owner's approval.
	request func(ctx context.Context, expires time.Time) error
}

// Files, continues or, with no end, only reads this person's request to manage
// the agents on target. A request that stands is the one gone on with, whatever
// end is named now, so its owner is asked once.
func (self *Sidecar) AskHarnessManagement(ctx context.Context, target Id, expires time.Time) (*HarnessManagementRequest, error) {
	if _, agent := HarnessCallFromContext(ctx); agent || self == nil || target == (Id{}) {
		return nil, ErrHarnessRpcRefused
	}
	local, err := self.followedSshIdentity(ctx)
	if err != nil {
		return nil, err
	}
	if target == local.device || !local.active() {
		return nil, ErrHarnessRpcRefused
	}
	gate, err := self.ApprovalGate()
	if err != nil {
		return nil, err
	}
	component, err := sidecarComputeComponent[remoteHarnessComponent](self, remoteHarnessComponentName)
	if err != nil {
		return nil, err
	}
	settings := self.settings.Harness
	if settings == nil {
		settings = DefaultHarnessSettings()
	}
	clock := clockOrReal(self.clock)
	rules := func() (*AclState, time.Time) {
		state, at := local.registry.current()
		if state == nil {
			return nil, time.Time{}
		}
		acl, err := state.Acl()
		if err != nil {
			return nil, time.Time{}
		}
		return acl, time.UnixMilli(at)
	}
	source := &harnessManagementSource{
		turn: component.askTurn,
		granted: func() int64 {
			acl, at := rules()
			return acl.harnessGrantEnd(acl.requestedHarnessGrant(AclSidecarSubject(local.device), AclSidecarSubject(target), at, nil))
		},
		landed: func(grantId []byte) bool {
			acl, _ := rules()
			return acl != nil && acl.spentGrant(grantId) != nil
		},
		filed: func() *harnessManagementFiled {
			return harnessManagementNewest(gate.Inbox().filedRequests(SidecarActionAccessRequest, nil, nil), local.device, target, clock.Now(), settings.ManagementRefusalDuration)
		},
		status: gate.Inbox().freshStatus,
		bySession: func() bool {
			acl, at := rules()
			target, now := AclSidecarSubject(target), at.UnixMilli()
			return acl.harnessAskedBySession(target, at) && acl.harnessDeviceMember(target, now) != acl.harnessDeviceMember(AclSidecarSubject(local.device), now)
		},
		request: func(ctx context.Context, expires time.Time) error {
			return self.RequestHarnessManagement(ctx, target, expires)
		},
	}
	result, err := source.stand(ctx, expires)
	if err != nil {
		return nil, err
	}
	result.Device = target.String()
	return result, nil
}

// The newest request for the target among a device's own whose end is ahead, or
// whose refusal would still stand. Requests are given newest first.
func harnessManagementNewest(requests []*StoredApprovalRequest, device, target Id, now time.Time, refusal time.Duration) *harnessManagementFiled {
	want := []string{"sidecar:" + hex.EncodeToString(target[:])}
	for _, request := range requests {
		action, id := request.Action.Action, request.ApprovalId()
		if action.GetVersion() != canonicalActionVersionHarnessGrant || !slices.Equal(action.GetGrantDst(), want) ||
			!slices.Equal(action.GetSubject(), device.Bytes()) {
			continue
		}
		// an approval's id is a ULID, so it says when it was asked for: an end a
		// moment ahead is no way to ask again a moment later
		asked := time.UnixMilli(int64(binary.BigEndian.Uint64(append([]byte{0, 0}, id[:6]...))))
		filed := &harnessManagementFiled{approvalId: id, expiresMs: action.GetExpiresMillis()}
		filed.over = filed.expiresMs <= now.UnixMilli()
		filed.refusedMs = max(filed.expiresMs, asked.Add(refusal).UnixMilli())
		if filed.refusedMs <= now.UnixMilli() {
			continue
		}
		grantId := AclGrantId(id, request.Action.PayloadSha256())
		filed.grantId = grantId[:]
		return filed
	}
	return nil
}

// The rules of the file's header, over the request that stands.
func (self *harnessManagementSource) stand(ctx context.Context, expires time.Time) (*HarnessManagementRequest, error) {
	select {
	case self.turn <- struct{}{}:
		defer func() { <-self.turn }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if until := self.granted(); 0 < until {
		return &HarnessManagementRequest{State: HarnessManagementGranted, ExpiresMs: until}, nil
	}
	filed := self.filed()
	if filed != nil {
		status, err := self.status(ctx, filed.approvalId)
		if err != nil {
			return nil, err
		}
		at := func(state string, until int64) *HarnessManagementRequest {
			return &HarnessManagementRequest{State: state, ExpiresMs: until, ApprovalId: filed.approvalId.String()}
		}
		switch {
		case status.State == ApprovalStatusDenied:
			return at(HarnessManagementRefused, filed.refusedMs), nil
		case filed.over:
			// nothing else of it outlives its end
		case status.State == ApprovalStatusPending:
			return at(HarnessManagementWaiting, filed.expiresMs), nil
		case status.State == ApprovalStatusApproved || status.State == ApprovalStatusUncertain:
			return self.file(ctx, time.UnixMilli(filed.expiresMs))
		case status.State == ApprovalStatusSpent && !self.landed(filed.grantId):
			// one the network took in, and which no longer stands, was taken back by its owner
			return at(HarnessManagementApproved, filed.expiresMs), nil
		}
	}
	if self.bySession() {
		return &HarnessManagementRequest{State: HarnessManagementBySession}, nil
	}
	if expires.IsZero() {
		return &HarnessManagementRequest{State: HarnessManagementNone}, nil
	}
	return self.file(ctx, expires)
}

// Files the request, or spends the approval of the one with that end.
func (self *harnessManagementSource) file(ctx context.Context, expires time.Time) (*HarnessManagementRequest, error) {
	err := self.request(ctx, expires)
	result := &HarnessManagementRequest{State: HarnessManagementApproved, ExpiresMs: expires.UnixMilli()}
	if pending, ok := errors.AsType[*ApprovalPendingError](err); ok {
		result.State, result.ApprovalId = HarnessManagementWaiting, pending.ApprovalId.String()
		return result, nil
	}
	switch {
	case errors.Is(err, ErrApprovalDenied):
		result.State = HarnessManagementRefused
		return result, nil
	case errors.Is(err, ErrAclGrantFile):
		return &HarnessManagementRequest{State: HarnessManagementNoRule}, nil
	case err != nil:
		return nil, err
	}
	if until := self.granted(); 0 < until {
		result.State, result.ExpiresMs = HarnessManagementGranted, until
	}
	return result, nil
}

// One person's request on their own control: the device's id in its one
// spelling, and an end that is ahead, or none to only read.
func (self *HarnessRemoteControl) requestManage(ctx context.Context, p *HarnessRemoteParams) (*HarnessRemoteReply, error) {
	ask := &HarnessManagementAsk{}
	if p.Harness != "" || p.View != "" || !harnessRemoteBody(p.Body, ask) {
		return nil, ErrHarnessRpcRefused
	}
	target, valid := harnessWatchId(ask.Device)
	if !valid || ask.ExpiresMs < 0 {
		return nil, ErrHarnessRpcRefused
	}
	expires := time.Time{}
	if 0 < ask.ExpiresMs {
		expires = time.UnixMilli(ask.ExpiresMs)
	}
	request, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(self.owner, cancel)()
	result, err := self.core.AskHarnessManagement(request, target, expires)
	if err != nil {
		return nil, err
	}
	return &HarnessRemoteReply{Request: result}, nil
}
