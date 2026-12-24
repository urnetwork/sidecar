//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The native Harness endpoint uses the channel protocol for a device.
// A running agents incarnation adds two required checks, the registered
// attested key and a fresh quote on this particular SSH session.
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"golang.org/x/crypto/ssh"
)

// The machine that answered is not the one this device verified.
var errSshEnclaveHostKey = fmt.Errorf("%w: an enclave's host key is not the one registered for it", ErrSshDeviceKeyRefused)

// Nothing of the network's policy takes the caller there.
var errSshNoRule = errors.New("no rule allows it")

// Compare the exact Ed25519 wire key, including the SSH algorithm. A
// certificate or another host with a valid registration is not this key.
func (self *sshEnclaveInstance) matchesKey(registry *SshKeyRegistry, device Id, key ssh.PublicKey) bool {
	if self == nil || registry == nil || device != self.device || key == nil || key.Type() != ssh.KeyAlgoED25519 {
		return false
	}
	expected, err := registry.HostKey(self.id, device, self.keys.GetSshHostPublicKey())
	return err == nil && bytes.Equal(key.Marshal(), expected.Marshal())
}

// Whether this enclave takes the grant's caller as user, by the document's own
// ssh rule, whose id is the answer, or by §16.5's implicit rule and no id where
// the network has no document. The error says why it does not.
func (self *sshEnclaveInstance) permits(grant *sshDeviceGrant, acl *AclState, user string, now time.Time) ([]byte, error) {
	if self == nil || grant == nil || acl == nil || self.network != grant.local.network || self.incarnation == 0 ||
		self.device != grant.target || !self.matchesKey(grant.local.registry, grant.target, grant.targetKey) {
		return nil, errSshNoRule
	}
	return acl.allowsSponsorAttach(grant.local.policyOf(acl), grant.source, AclSidecarSubject(grant.target), self.id, user, grant.loginRule, now)
}

// Check both principals in the current snapshot, preserving denials even when
// the named owner and enclave tag match. Under a document its own ssh rules
// decide beside that (§12.5), and the implicit rule never stands in for one.
func (self *AclState) allowsSponsorAttach(local *AclLocalPolicy, source, destination AclSubject, enclave Id, user string, prior []byte, now time.Time) ([]byte, error) {
	if self == nil || destination.Kind != AclSubjectSidecar || destination.Id == (Id{}) || enclave == (Id{}) {
		return nil, errSshNoRule
	}
	nowMs := now.UnixMilli()
	if self.harnessUnconsented(source, nowMs) {
		return nil, ErrDeviceUnconsented
	}
	owner := self.harnessDeviceMember(source, nowMs)
	if owner == (Id{}) || self.harnessEnclaveMember(destination, now) != owner {
		return nil, errSshNoRule
	}
	admission, ok := ConfigRowEnclaveAdmission(self.sidecarState(destination.Id).facts.Row)
	if !ok || admission.EnclaveTagId != EnclaveIdTagAtom(enclave) {
		return nil, errSshNoRule
	}
	if !self.HasDocument() {
		return nil, nil
	}
	rule, err := self.enclaveLoginRule(local, source, destination, user, prior, now)
	if err != nil {
		return nil, err
	}
	return rule.row.GetRuleId(), nil
}

// The caller draws the nonce only after the registered host key has
// passed. Nothing can open a channel until this verification returns,
// at once where §5.4 has no evidence bind the session (sshSessionBound).
func (self *sshEnclaveInstance) challenge(ctx context.Context, client ssh.Conn, conn net.Conn,
	verifier *EnclaveVerifier, settings *SshSettings) error {
	if verifier == nil || settings == nil || settings.EvidenceTimeout <= 0 || ctx.Err() != nil ||
		conn.SetDeadline(sshTransportDeadline(settings.EvidenceTimeout)) != nil {
		return ErrEnclaveEvidenceInvalid
	}
	bound, err := verifier.sshSessionBound(self)
	if err != nil {
		return err
	}
	if !bound {
		return conn.SetDeadline(sshTransportDeadline(settings.SessionIdleTimeout))
	}
	verify, cancel := context.WithTimeout(ctx, settings.EvidenceTimeout)
	defer cancel()
	nonce, err := verifier.Nonce()
	if err != nil {
		return ErrEnclaveEvidenceInvalid
	}
	ok, payload, err := client.SendRequest("evidence@ur.io", true, nonce)
	if err != nil || !ok || verifier.verifySshSession(verify, self, nonce, client.SessionID(), payload) != nil || verify.Err() != nil {
		return ErrEnclaveEvidenceInvalid
	}
	return conn.SetDeadline(sshTransportDeadline(settings.SessionIdleTimeout))
}
