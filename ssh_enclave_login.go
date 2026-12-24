//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

package sidecar

import (
	"bytes"
	"time"
)

// A command on a link that holds the management class, whose client named
// no other user: the same caller as agent, under the rule that user has
// now, held from here on. What let the link in gives a command nothing.
func (self *sshDeviceGrant) command() (*sshDeviceGrant, error) {
	login := *self
	if login.login == "" {
		login.login, login.identity = "agent", nil
		if err := login.verify(); err != nil || !bytes.Equal(login.identity, self.identity) {
			return nil, ErrSshCommandRefused
		}
	}
	return &login, nil
}

// Neither the client nor the recipient may switch policy classes or use
// a different rule after authentication. Root confirmation, purpose and
// actual command authority are checked separately before execution.
func (self *sshDeviceGrant) loginAllowed(acl *AclState, now time.Time) bool {
	host := self.enclave
	if acl == nil || host == nil || self.login != "agent" && self.login != "root" || len(self.requested) > 0 ||
		host.device != self.target || host.id == (Id{}) || host.network != self.local.network || host.incarnation == 0 ||
		!host.matchesKey(self.local.registry, self.target, self.targetKey) {
		return false
	}
	dst := AclSidecarSubject(self.target)
	var ruleId []byte
	if !acl.HasDocument() {
		if !host.permits(self, acl, now) {
			return false
		}
	} else {
		if self.local.core == nil {
			return false
		}
		follower := self.local.core.ConfigFollower()
		if follower == nil {
			return false
		}
		policy, client := follower.StandingPolicy()
		if policy == nil || client != self.local.registry.client {
			return false
		}
		current := policy.installed.Load()
		if current == nil || current.state != acl {
			return false
		}
		rule := acl.enclaveLoginRule(current.local, self.source, dst, self.login, now)
		if rule == nil || current != policy.installed.Load() {
			return false
		}
		admission, ok := ConfigRowEnclaveAdmission(acl.sidecarState(self.target).facts.Row)
		if !ok || admission.EnclaveTagId != EnclaveIdTagAtom(host.id) {
			return false
		}
		ruleId = rule.row.GetRuleId()
	}
	if self.identity == nil {
		self.loginRule = bytes.Clone(ruleId)
	}
	return bytes.Equal(self.loginRule, ruleId)
}
