//go:build !ios_extension && !sidecar_http

// The sponsor's mail and calendars in the enclave Harness (DESIGN-COMPUTE §7.8, §11.4 and §23.8).
// The daemon uses its own device's mailbox and link store. The run persists its private mark before either is read.

package sidecar

import (
	"context"
	"errors"
	"slices"
)

var (
	errHarnessMailCalendarEnclave             = errors.New("mail and calendars require the sponsor's admitted agents enclave")
	errHarnessMailCalendarEnclaveProfile      = errors.New("use the enclave Harness profile for mail and calendars on this host")
	errHarnessMailCalendarHostUnavailable     = errors.New("the host admission for mail and calendars is unavailable")
	errHarnessMailCalendarCrossingUnavailable = errors.New("enclave mail and calendars are unavailable until private crossings can be checked")
	errHarnessMailCalendarPrivateContainer    = errors.New("private_container: use mail and calendars in a run that has not used the agents' container")
)

// The Sidecar in the daemon or app that hosts this Harness.
func harnessMailCalendarSidecar(harness *Harness) (*Sidecar, error) {
	if harness != nil {
		if network, ok := harness.network.(*harnessSidecarNetwork); ok && network != nil && network.sidecar != nil {
			return network.sidecar, nil
		}
	}
	return nil, ErrHarnessToolOff
}

// The host's current verified identity and config follower.
func (self *Sidecar) mailCalendarAuthority() (Id, *SidecarConfigFollower) {
	identity := self.currentIdentity()
	if identity == nil {
		return Id{}, nil
	}
	return identity.SidecarId, self.ConfigFollower()
}

// The local profile checks the verified host admission, including while a follower catches up. Previously bound
// mail or calendar stores cannot establish the role of a host whose current identity has no verified admission.
func (self *Sidecar) mailCalendarLocalCheck() error {
	sidecarId, follower := self.mailCalendarAuthority()
	if sidecarId == (Id{}) || follower == nil {
		return errHarnessMailCalendarHostUnavailable
	}
	state := follower.VerifiedState()
	if state == nil {
		return errHarnessMailCalendarHostUnavailable
	}
	row := state.SidecarRow(sidecarId)
	if row == nil {
		return errHarnessMailCalendarHostUnavailable
	}
	if _, enclave := ConfigRowEnclaveAdmission(row); enclave {
		return errHarnessMailCalendarEnclaveProfile
	}
	return nil
}

// Whether this daemon is a standing agents' enclave of the member named by its verified admission.
// The mailbox and link store still decide whether this device has access to the member's repos.
func (self *Sidecar) mailCalendarEnclaveAllowed() bool {
	sidecarId, follower := self.mailCalendarAuthority()
	if follower == nil {
		return false
	}
	client := follower.Client()
	if client == nil {
		return false
	}
	state := client.State()
	if state == nil || !state.AuthFeatureOn(AuthFeatureEnclaves) {
		return false
	}
	row, standing := state.standingSidecar(sidecarId, clockOrReal(self.clock).Now().UnixMilli())
	if !standing {
		return false
	}
	enclave, ok := ConfigRowEnclaveAdmission(row)
	if !ok || !enclave.Agents || state.Member(enclave.MemberId) == nil {
		return false
	}
	acl, err := state.Acl()
	return err == nil && !acl.Suspended(sidecarId) && !acl.Suspended(enclave.MemberId)
}

// The measured role checks the crossing on the durable private mark.
// A host without a rule cannot read any mail or calendar data.
func harnessMailCalendarUse(ctx context.Context, call *HarnessCall, hosted *Sidecar) error {
	if err := harnessMailCalendarCheck(ctx, call, hosted); err != nil {
		return err
	}
	return call.Run().Mark(ctx, HarnessMarkPrivate)
}

// Whether the call's run may read mail and calendars, before anything is read or marked.
func harnessMailCalendarCheck(ctx context.Context, call *HarnessCall, hosted *Sidecar) error {
	run := call.Run()
	switch call.Profile() {
	case HarnessProfileLocal:
		if hosted != nil {
			if err := hosted.mailCalendarLocalCheck(); err != nil {
				return err
			}
		}
	case HarnessProfileEnclave:
		if hosted == nil || !hosted.mailCalendarEnclaveAllowed() {
			return errHarnessMailCalendarEnclave
		}
		if connectionEnclaveCrossing == nil && run.crossingRole() == nil {
			return errHarnessMailCalendarCrossingUnavailable
		}
		if err := connectionEnclaveAdmit(ctx, call); err != nil {
			if errors.Is(err, ErrConnectionPrivateContainer) {
				return errHarnessMailCalendarPrivateContainer
			}
			return err
		}
	default:
		return ErrHarnessToolOutsideProfile
	}
	return nil
}

// What a file search of the call may use of the mail: nothing where the agent has no mail tool or its run may not read
// mail. A tainted run in an enclave could not take the private mark that a match gives it, so it searches without.
func harnessFindMail(ctx context.Context, call *HarnessCall, hosted *Sidecar) FileFindMail {
	if call == nil || call.Run() == nil || hosted == nil || harnessMailCalendarCheck(ctx, call, hosted) != nil {
		return FileFindMailNone
	}
	if call.agent != nil && call.agent.spec != nil {
		if tools := call.agent.spec.Tools; 0 < len(tools) && !slices.Contains(tools, HarnessToolMailList) && !slices.Contains(tools, HarnessToolMailRead) {
			return FileFindMailNone
		}
	}
	if call.Profile() == HarnessProfileEnclave && call.Run().Tainted() {
		return FileFindMailNone
	}
	return FileFindMailRun
}
