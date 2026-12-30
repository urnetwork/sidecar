//go:build !ios_extension && !sidecar_http

// What the access rules that a device took as it found them allow more than the ones it had (config_rules_taken.go): both
// over the people and devices of now, compared as a change of the rules is before it is saved (acl_policy_effect.go).

package sidecar

// Installs the comparison on the legs that compile access rules (configRulesGained).
func init() {
	configRulesGained = aclRulesGained
}

// See configRulesGained: the first aclPolicyEffectMaxCount. What approvals activated stands on both sides with its details
// closed, so it hides nothing that the rules allow more beside it.
func aclRulesGained(state *ConfigState, before *ConfigHead, after *ConfigHead) ([]*AclPolicyEffect, int, error) {
	compile, numbers := ConfigCompileRowsOf(state), map[string]int{}
	input, err := NewAclCompileInput(before, compile)
	if err != nil {
		return nil, 0, err
	}
	rows, err := CompileAcl(input)
	if err != nil {
		return nil, 0, err
	}
	local, err := CompileAclLocal(input)
	if err != nil {
		return nil, 0, err
	}
	had, err := newAclPolicyEffectSideOf(state, before, compile, rows, local, nil, numbers)
	if err != nil {
		return nil, 0, err
	}
	has, err := newAclPolicyEffectSideOf(state, after, compile, nil, nil, nil, numbers)
	if err != nil {
		return nil, 0, err
	}
	gains := []*AclPolicyEffect{}
	effects, _ := aclPolicyEffects(state, had, has, numbers, Id{}, state.TimeMs())
	for _, effect := range effects {
		if effect.Gains {
			gains = append(gains, effect)
		}
	}
	return gains[:min(len(gains), aclPolicyEffectMaxCount)], len(gains), nil
}
