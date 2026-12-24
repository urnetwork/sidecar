//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"time"
)

// Why the enclave does not take this grant's caller as user, nil where it does:
// the agent's attach and management, or a command's login. Neither the client
// nor the recipient may switch policy classes or use a different rule after
// authentication. Root confirmation, purpose and actual command authority are
// checked separately before execution.
func (self *sshDeviceGrant) sponsorAllowed(acl *AclState, user string, now time.Time) error {
	if self.enclave == nil || user != "agent" && user != "root" || len(self.requested) > 0 || self.enclave.id == (Id{}) {
		return errSshNoRule
	}
	ruleId, err := self.enclave.permits(self, acl, user, now)
	if err != nil {
		return err
	}
	if self.identity == nil {
		self.loginRule = bytes.Clone(ruleId)
	}
	if !bytes.Equal(self.loginRule, ruleId) {
		return errSshNoRule
	}
	return nil
}

// The policy this device compiled for exactly this state of the network's log,
// nil while it is still reading one or follows none.
func (self *sshDeviceIdentity) policyOf(acl *AclState) *AclLocalPolicy {
	if self.core == nil {
		return nil
	}
	follower := self.core.ConfigFollower()
	if follower == nil {
		return nil
	}
	engine, client := follower.StandingPolicy()
	if engine == nil || client != self.registry.client {
		return nil
	}
	if installed := engine.installed.Load(); installed != nil && installed.state == acl {
		return installed.local
	}
	return nil
}

// verify, made again while this device is still reading the policy a new
// document came with, for a bounded time. A live link does not wait, as its
// rule's row stands without it (enclaveLoginRule).
func (self *sshDeviceGrant) verifyRead(ctx context.Context) error {
	err := self.verify()
	if !errors.Is(err, errAclEnclaveUnread) || self.local.core == nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, self.local.settings.ConfigWaitTimeout)
	defer cancel()
	for {
		follower := self.local.core.ConfigFollower()
		if follower == nil {
			return err
		}
		acl := follower.AclFollower()
		if acl == nil {
			return err
		}
		_, moved := acl.installed.Get()
		_, read := acl.Local()
		if err = self.verify(); !errors.Is(err, errAclEnclaveUnread) {
			return err
		}
		select {
		case <-moved:
		case <-read:
		case <-ctx.Done():
			return err
		}
	}
}
