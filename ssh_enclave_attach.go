//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The native Harness endpoint uses the channel protocol for a device.
// A running agents incarnation adds two required checks, the registered
// attested key and a fresh quote on this particular SSH session.
package sidecar

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"time"

	"golang.org/x/crypto/ssh"
)

// The machine that answered is not the one this device verified.
var errSshEnclaveHostKey = fmt.Errorf("%w: an enclave's host key is not the one registered for it", ErrSshDeviceKeyRefused)

// Compare the exact Ed25519 wire key, including the SSH algorithm. A
// certificate or another host with a valid registration is not this key.
func (self *sshEnclaveInstance) matchesKey(registry *SshKeyRegistry, device Id, key ssh.PublicKey) bool {
	if self == nil || registry == nil || device != self.device || key == nil || key.Type() != ssh.KeyAlgoED25519 {
		return false
	}
	expected, err := registry.HostKey(self.id, device, self.keys.GetSshHostPublicKey())
	return err == nil && bytes.Equal(key.Marshal(), expected.Marshal())
}

// §16.5's implicit rule applies only to a sponsor and its agents'
// incarnation. An explicit document needs an independently checked
// SSH grant. Never fall back to the implicit grant in that case.
func (self *sshEnclaveInstance) permits(grant *sshDeviceGrant, acl *AclState, now time.Time) bool {
	if self == nil || grant == nil || acl == nil || self.network != grant.local.network || self.incarnation == 0 ||
		self.device != grant.target || !self.matchesKey(grant.local.registry, grant.target, grant.targetKey) {
		return false
	}
	return acl.allowsSponsorAttach(grant.source, AclSidecarSubject(grant.target), self.id, now)
}

// Check both principals in the current snapshot, preserving denials
// even when the named owner and enclave tag match.
func (self *AclState) allowsSponsorAttach(source, destination AclSubject, enclave Id, now time.Time) bool {
	if self == nil || self.HasDocument() || destination.Kind != AclSubjectSidecar || destination.Id == (Id{}) || enclave == (Id{}) {
		return false
	}
	nowMs := now.UnixMilli()
	owner := self.harnessDeviceMember(source, nowMs)
	if owner == (Id{}) || self.harnessEnclaveMember(destination, now) != owner {
		return false
	}
	admission, ok := ConfigRowEnclaveAdmission(self.sidecarState(destination.Id).facts.Row)
	return ok && admission.EnclaveTagId == EnclaveIdTagAtom(enclave)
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
