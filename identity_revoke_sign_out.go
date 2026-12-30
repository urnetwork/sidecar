// What the removal of a device does to its app's sign-in to URnetwork, as a person reads it before they confirm the
// removal (owner decision 1592). It is said only where it comes true:
//
//	row     the device is a person's own: a server's, a quick burner's and one that an auth key let in live on no
//	        person's sign-in (configRowSignsOut)
//	others  no other device keeps the sign-in. The log holds no sign-in and api holds no log, so api answers by the
//	        removal's own rule for the devices that this device's verified log admits without the removed one (POST
//	        /sidecar/removal-preview): the person who started over on the same app stays signed in there, unless
//	        somebody else may have used the old device, which spares only the device that signs
//	unless  api didn't answer in time: nobody knows, and the sentence says on what it depends
//	where   with a removal's plan, at an approval's revoke, and in each question whose yes removes a lost device on the
//	        way: a copy that takes its place (StorageCopies.OldSignOut), and a move that goes on without it
//	        (StorageMoves.LostSignOut)
//
// api can only make the sentence wrong by its answer, never the removal: nothing here is signed or decided by it.
//
// On every leg: root Id, no connect type.

package sidecar

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"time"
)

// What a removal does to the device's app (DeviceRevokePlan.SignOut).
const (
	// nothing: the app stays signed in, is signed out already, or lives on no person's sign-in
	DeviceSignOutNone = ""
	// the app is signed out too
	DeviceSignOutEnds = "ends"
	// the app is signed out too, unless the person set up Sidecar there again: our servers didn't say
	DeviceSignOutUnless = "unless"
)

const (
	// How long a plan or a list waits for api's answer.
	deviceSignOutTimeout = 5 * time.Second
	// How long the list of approvals keeps an answer, and a missing one.
	deviceSignOutKeepTimeout  = time.Minute
	deviceSignOutRetryTimeout = 30 * time.Second
)

const sidecarRemovalPreviewRoute = "POST /sidecar/removal-preview"

// POST /sidecar/removal-preview's body and answer.
type sidecarRemovalPreviewWire struct {
	SidecarId Id   `json:"sidecar_id"`
	Admitted  []Id `json:"admitted,omitempty"`
}

// The server's answer to whether removing a device also ends its app's sign-in, for an ordinary removal and for a compromise.
type sidecarRemovalPreviewReply struct {
	SignsOut           *bool `json:"signs_out"`
	SignsOutCompromise *bool `json:"signs_out_compromise"`
}

// POST /sidecar/removal-preview: whether the removal of sidecarId as lost, and as used by somebody else, signs its app
// out, where admitted are the devices that the caller's verified log admits without it.
func (self *SidecarApi) RemovalPreview(ctx context.Context, sidecarId Id, admitted []Id) (lost bool, compromise bool, returnErr error) {
	if sidecarId == (Id{}) {
		return false, false, fmt.Errorf("sidecar api %s: %w", sidecarRemovalPreviewRoute, ErrSidecarApiArgs)
	}
	reply := &sidecarRemovalPreviewReply{}
	if err := self.sendJson(ctx, &sidecarApiRequest{
		route:     sidecarRemovalPreviewRoute,
		operation: "removal_preview",
		method:    "POST",
		url:       self.settings.ApiUrl + "/sidecar/removal-preview",
		bearer:    true,
	}, &sidecarRemovalPreviewWire{SidecarId: sidecarId, Admitted: admitted}, reply); err != nil {
		return false, false, err
	}
	if reply.SignsOut == nil || reply.SignsOutCompromise == nil {
		return false, false, fmt.Errorf("sidecar api %s: %w", sidecarRemovalPreviewRoute, ErrSidecarApiReply)
	}
	return *reply.SignsOut, *reply.SignsOutCompromise, nil
}

// What the removal of sidecarId for reason does to its app, by state, which this device verified.
func (self *Sidecar) deviceSignOut(ctx context.Context, state *ConfigState, sidecarId Id, reason string) string {
	if !configRowSignsOut(state.SidecarRow(sidecarId)) {
		return DeviceSignOutNone
	}
	if self.sidecarApi == nil {
		return DeviceSignOutUnless
	}
	askCtx, cancel := context.WithTimeout(ctx, deviceSignOutTimeout)
	defer cancel()
	lost, compromise, err := self.sidecarApi.RemovalPreview(askCtx, sidecarId, sidecarAdmittedWithout(state, sidecarId))
	if err != nil {
		self.log.Infof("[identity]api did not say what a removal signs out: %s", err)
		return DeviceSignOutUnless
	}
	if reason == DeviceRevokeCompromise && compromise || reason != DeviceRevokeCompromise && lost {
		return DeviceSignOutEnds
	}
	return DeviceSignOutNone
}

// The same for a plan to be shown. One that signs no revocation, since the device's own stands, signs nobody out.
func (self *Sidecar) planSignOut(ctx context.Context, derivation *deviceRevokeDerivation) string {
	if !derivation.signsRevoke || !derivation.onSignIn {
		return DeviceSignOutNone
	}
	state, err := self.verifiedConfigState()
	if err != nil {
		return DeviceSignOutUnless
	}
	return self.deviceSignOut(ctx, state, derivation.plan.SidecarId, derivation.plan.Reason)
}

// api's answer for a device that a list or a page would have removed, and when it was asked.
type sidecarHeldSignOut struct {
	signOut string
	askedAt time.Time
}

// What answers holds for sidecarId, false where it is to be asked again.
func (self *Sidecar) heldSignOut(answers *sync.Map, sidecarId Id) (string, bool) {
	value, ok := answers.Load(sidecarId)
	if !ok {
		return DeviceSignOutNone, false
	}
	held, keepTimeout := value.(*sidecarHeldSignOut), deviceSignOutKeepTimeout
	if held.signOut == DeviceSignOutUnless {
		keepTimeout = deviceSignOutRetryTimeout
	}
	return held.signOut, self.clock.Now().Sub(held.askedAt) < keepTimeout
}

// What the removal of sidecarId as lost does to its app, for a page whose question removes the device on the way. It waits
// for api's answer where it hasn't asked lately. For a page that is shown, never for a decision.
func (self *Sidecar) lostDeviceSignOut(ctx context.Context, sidecarId Id) string {
	state, err := self.verifiedConfigState()
	if err != nil {
		return DeviceSignOutUnless
	}
	if row := state.SidecarRow(sidecarId); row == nil || row.GetRevokedAt() != 0 {
		return DeviceSignOutNone
	}
	if signOut, lately := self.heldSignOut(&self.lostSignOuts, sidecarId); lately {
		return signOut
	}
	now := self.clock.Now()
	signOut := self.deviceSignOut(ctx, state, sidecarId, DeviceRevokeLost)
	if ctx.Err() == nil {
		self.lostSignOuts.Clear()
		self.lostSignOuts.Store(sidecarId, &sidecarHeldSignOut{signOut: signOut, askedAt: now})
	}
	return signOut
}

// What the revoke answer of each of items does to its device's app, by approval id: a DeviceSignOut* value, and nothing
// for an item without that answer. An alarm's revoke is one for a device that somebody else used. It waits for what it
// hasn't asked lately, all side by side. For a list that is shown, never for a decision.
func (self *Sidecar) ApprovalSignOuts(ctx context.Context, items []*SidecarApprovalItem) map[Id]string {
	signOuts, removed := map[Id]string{}, map[Id]bool{}
	for _, item := range items {
		if item != nil && item.SidecarId != nil && slices.Contains(item.Decisions, SidecarDecisionRevoke) {
			removed[*item.SidecarId] = true
		}
	}
	self.approvalSignOuts.Range(func(sidecarId any, _ any) bool {
		if !removed[sidecarId.(Id)] {
			self.approvalSignOuts.Delete(sidecarId)
		}
		return true
	})
	if len(removed) == 0 {
		return signOuts
	}
	state, err := self.verifiedConfigState()
	if err != nil {
		return signOuts
	}
	var asks sync.WaitGroup
	for sidecarId := range removed {
		if _, lately := self.heldSignOut(&self.approvalSignOuts, sidecarId); lately {
			continue
		}
		now := self.clock.Now()
		asks.Add(1)
		go func() {
			defer asks.Done()
			signOut := self.deviceSignOut(ctx, state, sidecarId, DeviceRevokeCompromise)
			if ctx.Err() == nil {
				self.approvalSignOuts.Store(sidecarId, &sidecarHeldSignOut{signOut: signOut, askedAt: now})
			}
		}()
	}
	asks.Wait()
	for _, item := range items {
		if item == nil || item.SidecarId == nil || !removed[*item.SidecarId] || !slices.Contains(item.Decisions, SidecarDecisionRevoke) {
			continue
		}
		if held, ok := self.approvalSignOuts.Load(*item.SidecarId); ok {
			signOuts[item.ApprovalId] = held.(*sidecarHeldSignOut).signOut
		}
	}
	return signOuts
}
