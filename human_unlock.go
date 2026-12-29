//go:build !js && !android && !sidecar_http && !ios_extension && (!ios || macos) && (!sdk_mobile_bind || macos || (darwin && !ios))

// Giving an agent one private value with the computer's own unlock (§37.15; T41, T42), on a computer that holds no
// presence key of its person's: most Windows and Linux computers, a Mac whose approval key was never made, a terminal.
//
//	where     only where the network's log holds no live presence key of the person's for this device. One that is there
//	          and out of reach, such as a security key that isn't plugged in, is not passed by
//	what      one request, one value, one destination: the dialog shows all of it first, and the prompt says it again in
//	          words that are made here. A call that asks for more than one value takes a presence key, and its dialog
//	          says that another device can answer
//	once      nothing that lasts: neither use for the run nor a save is offered or taken (HumanInputRequest.Once), and a
//	          saved value that is confirmed this way goes into the one call and is held for no other
//	who       the person alone, whom the system asks. A dialog's answer reaches the device from the app's own page or by
//	          a method that no program under a harness may call, and the prompt opens after that answer, never for an ask
//	off       a network that takes no approval by an unlock takes no value by one (evidenceUnlock, acl_unlock_switch.go),
//	          read before the dialog, after the prompt and as the call takes the value
//	proof     the device's own signature over the request and its uses, under a version of its own, good once, for the
//	          call that asked, and only where this device issued it (humanInputDevice.Verify)
//	limits    the process's one desk (person_unlock.go)

package sidecar

import (
	"context"
	"errors"
)

// The computer's unlock as a private dialog's device asks for it.
type humanInputDeskUnlock struct {
	owner *Sidecar
	// the process's one desk now, nil for a computer that has no unlock
	desk func() *PersonUnlockDesk
	// told why the person did not unlock; nil for nobody
	refused func(reason PersonUnlockReason)
}

var _ humanInputUnlock = (*humanInputDeskUnlock)(nil)

// NewHumanInputDevice for a computer whose own unlock confirms where it holds no presence key of the person's. desk is
// the app's one desk.
func (self *Sidecar) NewHumanInputDeviceUnlocking(dialog HumanInputDialog, check SidecarPresenceCheck, desk *PersonUnlockDesk) (*HumanInput, error) {
	if self == nil || dialog == nil || check == nil || desk == nil {
		return nil, ErrHumanInputUnavailable
	}
	unlock := &humanInputDeskUnlock{owner: self, desk: func() *PersonUnlockDesk { return desk }}
	return self.NewHumanInput(&humanInputAppDevice{humanInputDevice: &humanInputDevice{owner: self, dialog: dialog, check: check, unlock: unlock}})
}

// See humanInputUnlock.
func (self *humanInputDeskUnlock) ready() bool {
	if self.desk() == nil {
		return false
	}
	view, err := self.owner.ApprovalUnlockSwitch()
	return err == nil && view.State == AclUnlockOn
}

// See humanInputUnlock.
func (self *humanInputDeskUnlock) ask(ctx context.Context, request *HumanInputRequest) error {
	err := self.asked(ctx, request)
	if err != nil && self.refused != nil {
		refusal := &PersonUnlockRefusal{Reason: PersonUnlockFailed}
		errors.As(err, &refusal)
		self.refused(refusal.Reason)
	}
	return err
}

// Asks at this computer's own unlock and holds a yes to the person who is signed in still; ask tells its refusal on.
func (self *humanInputDeskUnlock) asked(ctx context.Context, request *HumanInputRequest) error {
	desk := self.desk()
	if desk == nil {
		return &PersonUnlockRefusal{Reason: PersonUnlockUnsupported}
	}
	ctx, end := personUnlockWhileOpen(ctx, self.owner, nil)
	defer end()
	err := desk.ask(ctx, humanInputUnlockPrompt(request))
	if desk.hasAsked() {
		self.owner.keepUnlockAsked()
	}
	if err == nil && !personUnlockStands(self.owner) {
		return &PersonUnlockRefusal{Reason: PersonUnlockEnded}
	}
	return err
}

// What the person is asked to allow.
func humanInputUnlockPrompt(request *HumanInputRequest) *PersonUnlockPrompt {
	prompt := &PersonUnlockPrompt{Purpose: PersonUnlockPrivateValue, Agent: request.AgentName, Destination: request.Destination.Origin}
	if request.Tainted {
		prompt.Purpose = PersonUnlockPrivateValueOutside
	}
	if request.Destination.EnclaveId != (Id{}) {
		// a computer in the cloud is known by its name, which another provider's can have too
		prompt.Destination += " (" + request.Destination.Provider + ")"
	}
	if len(request.Fields) == 1 {
		prompt.Value = request.Fields[0].Label
	}
	return prompt
}
