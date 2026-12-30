//go:build !ios_extension && !sidecar_http

// What a whole document gives and takes, for a person who is about to save it by `ur acl push`: the comparison that a plan
// of edits makes (acl_policy_effect.go), over the save's own plan. And a rule's fields as its text writes them, by which a
// command changes some of them and leaves the rest.
//
// And the document itself, for a person who edits it as a file.
//
// Reading only, and safe for concurrent use.

package sidecar

import "context"

// Fills plan's Effects, EffectCount and Warnings: who gains and who loses what against the rules in force. The digest
// doesn't hold them, since it holds the document and the head they follow from.
func (self *Sidecar) AddAclSaveEffects(plan *AclSavePlan) error {
	authority, ok := self.authority().(*ConfigAuthority)
	if !ok || authority.client.State() == nil {
		return ErrAgentPlanNoState
	}
	state := authority.client.State()
	shown := &AclPolicyEditPlan{}
	if err := self.aclPolicyEditEffects(state, plan, shown); err != nil {
		return err
	}
	plan.Effects, plan.EffectCount, plan.Warnings = shown.Effects, shown.EffectCount, shown.Warnings
	return nil
}

// The fields of rule as its text writes them, so an edit that sends them back unchanged changes nothing: a name of the
// document's hosts stays that name, where the rule's own fields give what it stands for.
func (self *TeamAccessRule) TextFields() (*AclPolicyRuleFields, error) {
	if self.Text == "" {
		return nil, ErrAclPolicyEditNoDocument
	}
	return aclPolicyFieldsOfText([]byte(self.Text), self.Kind)
}

// The policy document that the next save starts from, byte for byte, and its config version, for a device that may save
// one; ErrAclPolicyEditNoDocument where the network has none.
func (self *Sidecar) AclPolicySource(ctx context.Context) (*AclPolicyDocument, error) {
	_, _, tip, err := self.aclSaveContext(ctx, true)
	if err != nil {
		return nil, err
	}
	source, err := tip.Head.ReadFile(ConfigHeadPolicyPath)
	if err != nil {
		return nil, err
	}
	if source == nil {
		return nil, ErrAclPolicyEditNoDocument
	}
	// the newest head's, which can be newer than the signed base this device goes by
	return &AclPolicyDocument{Source: string(source), Saved: true, ConfigVersion: tip.Version}, nil
}
