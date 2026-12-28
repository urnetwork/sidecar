//go:build !ios_extension && !sidecar_http

// What a person sees of mail in a network whose own policy gives them no address (acl_mail_rules.go; owner decision
// 1241): that it does, and who can change that. Every address they make is refused until then, so an app says it
// before the person tries.

package sidecar

import "slices"

// Why no rule of the network gives this person a mail address: its own policy document leaves mail out for them, which an
// Owner or Admin edits. A line for mail:autogroup:self gives each member the addresses that lead to their own mailbox.
type MailRulesStatus struct {
	// This person is an Owner or Admin of the network, whatever this device may do now.
	Admin bool `json:"admin"`
	// The network's Owners and Admins, who can, by member id.
	AdminMemberIds []Id `json:"admin_member_ids"`
}

// Why this device's person can have no address; nil where some rule gives them one, on a device that is no person's, and
// where it can't be told: with no document of its own the network has mail's default rules, which this device hasn't
// installed.
func (self *MailClient) rulesStatus() *MailRulesStatus {
	binding, _, state, err := self.state()
	if err != nil || self.sidecar == nil {
		return nil
	}
	memberId, ok := mailMemberOf(state, self.sidecarId)
	if !ok || binding.Engine.holdsMailRule(self.sidecarId, self.clock.Now()) || !state.HasDocument() {
		return nil
	}
	config, err := self.sidecar.configState()
	if err != nil {
		return nil
	}
	return mailRulesStatusOf(config.AdminMemberIds(), memberId)
}

// Says whether this member can change the policy that gives nobody a mail address, and which admins can.
func mailRulesStatusOf(adminMemberIds []Id, memberId Id) *MailRulesStatus {
	return &MailRulesStatus{Admin: slices.Contains(adminMemberIds, memberId), AdminMemberIds: adminMemberIds}
}
