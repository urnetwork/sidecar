//go:build !ios_extension && !sidecar_http

// Turning a Team's own roles on (DESIGN §7.5; DESIGN-COMPUTE §16.6; DESIGN-UI TM5): the authorization feature team_roles,
// which no network turns off again, so the person reads first what it does.
//
//	plan  PlanTeamRolesOn: the devices that pause until they are updated, as api lists them to an Owner's or Admin's
//	      device. While that list isn't known there is no plan, since nobody could read what follows. Signs nothing
//	on    TurnTeamRolesOn: plans again, and turns it on only as the plan of digest said. In a browser the person's
//	      presence key confirms that digest first (harness_save.go); an app and ur have the person confirm it before
//
// Everything else, who may and what the services must implement, is TurnOnAuthFeature's (acl_compute_features_on.go).

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
)

// The domain of a plan's digest, which never leaves the device.
const teamRolesOnDomain = "urnetwork-sidecar-v1/team-roles-on"

// api hasn't said which devices would pause, as while this device is offline: nothing was signed.
var ErrTeamRolesOnUnknown = errors.New("it isn't known which devices would pause: try again once this device is online")

// What turning own roles on does.
type SidecarRolesOnPlan struct {
	// They are on already, so there is nothing to turn on.
	On bool `json:"on,omitempty"`
	// The devices that pause until they are updated, in id order.
	DeviceIds []Id `json:"device_ids"`
	// More devices pause than api listed.
	More bool `json:"more,omitempty"`
	// Names what the person read, in hex; empty where they are on.
	Digest string `json:"digest,omitempty"`
}

// The plan of a turning-on, whose save files nothing here: the refusals are the turning-on's own.
func teamRolesOnPlan(ctx context.Context, turnOn *authFeatureTurnOn) (*SidecarRolesOnPlan, error) {
	if turnOn.state == nil {
		return nil, ErrSidecarActNoAuthority
	}
	status := authFeatureStatusAt(turnOn.state, turnOn.core, turnOn.sidecarId, turnOn.implemented, AuthFeatureTeamRoles)
	if status.On {
		return &SidecarRolesOnPlan{On: true, DeviceIds: []Id{}}, nil
	}
	checked := *turnOn
	checked.save = func(ctx context.Context, change *ServiceSettingsChange) error { return nil }
	if err := checked.run(ctx, &AuthFeatureTurnOnArgs{Feature: AuthFeatureTeamRoles, Confirmed: true}); err != nil {
		return nil, err
	}
	if !status.PausingKnown {
		return nil, ErrTeamRolesOnUnknown
	}
	plan := &SidecarRolesOnPlan{DeviceIds: slices.Clone(status.PausingSidecarIds), More: status.PausingMore}
	slices.SortFunc(plan.DeviceIds, Id.Cmp)
	hash := sha256.New()
	hash.Write([]byte(teamRolesOnDomain))
	for _, deviceId := range plan.DeviceIds {
		hash.Write(deviceId.Bytes())
	}
	if plan.More {
		hash.Write([]byte{1})
	}
	plan.Digest = hex.EncodeToString(hash.Sum(nil))
	return plan, nil
}

// This device's turning-on as it would be judged now, with nothing to file it.
func (self *Sidecar) teamRolesTurnOn() *authFeatureTurnOn {
	turnOn := &authFeatureTurnOn{core: self.authFeatureCore(), sidecarId: self.authFeatureSidecarId(), implemented: AuthFeaturesImplemented()}
	if state, err := self.configState(); err == nil {
		turnOn.state = state
	}
	return turnOn
}

// Plans turning own roles on, to show before TurnTeamRolesOn does it. Signs nothing.
func (self *Sidecar) PlanTeamRolesOn(ctx context.Context) (*SidecarRolesOnPlan, error) {
	return teamRolesOnPlan(ctx, self.teamRolesTurnOn())
}

// Turns own roles on as the plan of digest said, which the person read: ErrSidecarApprovalChanged, with nothing signed,
// where other devices would pause by now. Roles that are on already stay on, and nothing is signed.
func (self *Sidecar) TurnTeamRolesOn(ctx context.Context, digest string, origin SidecarActOrigin) error {
	if origin != SidecarActConfirmed {
		return ErrSidecarActMode
	}
	var plan *SidecarRolesOnPlan
	shown := func() (on bool, err error) {
		plan, err = self.PlanTeamRolesOn(ctx)
		if err == nil && !plan.On && plan.Digest != digest {
			err = ErrSidecarApprovalChanged
		}
		return err == nil && plan.On, err
	}
	if on, err := shown(); on || err != nil {
		return err
	}
	gate, err := self.openHarnessSave(&harnessSaving{save: HarnessSaveTeamRoles, content: []byte(teamRolesOnDomain + "/" + digest),
		facts: harnessSaveFact(func(facts *harnessSaveFacts) {
			self.networkFact(facts.part(HarnessSaveWordOwnRolesOn, "the Team's own roles count, for good"))
			if len(plan.DeviceIds) != 0 {
				facts.devices(HarnessSaveFactPauses, self.deviceNames(), plan.DeviceIds...)
			}
		})})
	if err != nil {
		return err
	}
	if gate.waits(nil) {
		if err := gate.confirm(ctx, Id{}); err != nil {
			return err
		}
		// what the person read may have changed while they were asked
		if on, err := shown(); on || err != nil {
			return err
		}
	}
	_, err = self.turnOnAuthFeature(ctx, &AuthFeatureTurnOnArgs{Feature: AuthFeatureTeamRoles, Confirmed: true})
	return err
}
