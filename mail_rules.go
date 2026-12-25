//go:build !ios_extension && !sidecar_http

// What a person sees of mail in a network made before mail's default rules (acl_mail_rules.go; owner decision 1241):
// that no rule gives them an address yet, who can change that, and, for an Owner or Admin, the act that does, once for
// the network. Every address a person makes is refused until then, so an app says it before the person tries.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
)

// What the network's rules want before this person can have a mail address. Ids and flags only.
type MailRulesStatus struct {
	// mail_rules is on, so what gives this person no address is the network's own policy document, which an Owner or
	// Admin edits: a line for mail:autogroup:self gives each member the addresses that lead to their own mailbox. False
	// while the feature is off, which TurnOnRules changes.
	On bool `json:"on"`
	// This person is an Owner or Admin of the network, whatever this device may do now.
	Admin bool `json:"admin"`
	// This person may turn it on from this device now: TurnOnRules. False for an Owner or Admin while offline.
	MayTurnOn bool `json:"may_turn_on"`
	// The services serving the network can't take the rules yet, so nobody turns them on now.
	ServicesLack bool `json:"services_lack,omitempty"`
	// The network's Owners and Admins, who can, by member id.
	AdminMemberIds []Id `json:"admin_member_ids"`
	// The network's devices that would stop with it until they update, as api lists them to an Owner's or Admin's
	// device, and whether there are more; empty elsewhere.
	PausingSidecarIds []Id `json:"pausing_sidecar_ids"`
	PausingMore       bool `json:"pausing_more,omitempty"`
}

// What the network's rules want before this device's person can have an address; nil where some rule gives them one, on
// a device that is no person's, and where none of it can be told.
func (self *MailClient) rulesStatus() *MailRulesStatus {
	binding, _, state, err := self.state()
	if err != nil || self.sidecar == nil {
		return nil
	}
	memberId, ok := mailMemberOf(state, self.sidecarId)
	if !ok || binding.Engine.holdsMailRule(self.sidecarId, self.clock.Now()) {
		return nil
	}
	features, err := self.sidecar.AuthFeatureStatuses()
	if err != nil {
		return nil
	}
	for _, feature := range features {
		if feature.Feature == AuthFeatureMailRules {
			return mailRulesStatusOf(feature, memberId, state.HasDocument())
		}
	}
	return nil
}

// See rulesStatus. With the feature on and no document the rules are there, and this device hasn't installed them yet.
func mailRulesStatusOf(feature *AuthFeatureStatus, memberId Id, hasDocument bool) *MailRulesStatus {
	if feature.On && !hasDocument {
		return nil
	}
	return &MailRulesStatus{
		On:                feature.On,
		Admin:             slices.Contains(feature.AdminMemberIds, memberId),
		MayTurnOn:         feature.MayTurnOn,
		ServicesLack:      !feature.On && feature.SupportKnown && !feature.Supported,
		AdminMemberIds:    feature.AdminMemberIds,
		PausingSidecarIds: feature.PausingSidecarIds,
		PausingMore:       feature.PausingMore,
	}
}

// err as the person is told it: in a network older than mail's rules, a refusal for want of a rule also names who turns
// them on (AuthFeatureRequiredError, which the apps raise their prompt on). Any other err is itself.
func (self *MailClient) rulesRefusal(err error) error {
	if !errors.Is(err, ErrMailConfigNoGrant) {
		return err
	}
	rules := self.rulesStatus()
	if rules == nil {
		return err
	}
	return mailRulesRefusalOf(err, rules, self.sidecar.CheckAuthFeature(AuthFeatureMailRules))
}

// See rulesRefusal: required is nil once the rules are on, where the network's own policy refuses the address.
func mailRulesRefusalOf(err error, rules *MailRulesStatus, required error) error {
	if rules.On || required == nil {
		return err
	}
	return fmt.Errorf("%w: %w", err, required)
}

// Turns mail's default rules on for the network, once and for good: an Owner's or Admin's own act, which the caller had
// them confirm. Every other device is refused, with the network's Owners and Admins named (AuthFeatureRequiredError).
func (self *MailClient) TurnOnRules(ctx context.Context) error {
	if self.sidecar == nil {
		return ErrMailUnbound
	}
	_, err := self.sidecar.TurnOnAuthFeature(ctx, &AuthFeatureTurnOnArgs{Feature: AuthFeatureMailRules, Confirmed: true})
	return err
}
