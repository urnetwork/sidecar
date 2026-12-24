//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The native Harness endpoint uses the channel protocol for a device.
// A running agents incarnation adds two required checks, the registered
// attested key and a fresh quote on this particular SSH session.
package sidecar

import (
	"bytes"
	"context"
	"net"
	"time"

	"golang.org/x/crypto/ssh"
)

// Compare the exact Ed25519 wire key, including the SSH algorithm. A
// certificate or another host with a valid registration is not this key.
func (self *sshEnclaveInstance) matchesKey(registry *SshKeyRegistry, device Id, key ssh.PublicKey) bool {
	if self == nil || registry == nil || device != self.device || key == nil || key.Type() != ssh.KeyAlgoED25519 {
		return false
	}
	expected, err := registry.HostKey(self.id, device, self.keys.GetSshHostPublicKey())
	return err == nil && bytes.Equal(key.Marshal(), expected.Marshal())
}

// §16.5's implicit rule and a policy's attach rule (§7.10; owner decision
// 1144) let a sponsor alone reach its agents' incarnation, for the Harness
// RPC. A policy with neither needs an independently checked SSH grant.
func (self *sshEnclaveInstance) permits(grant *sshDeviceGrant, acl *AclState, now time.Time) bool {
	if self == nil || grant == nil || acl == nil || self.network != grant.local.network || self.incarnation == 0 ||
		self.device != grant.target || !self.matchesKey(grant.local.registry, grant.target, grant.targetKey) {
		return false
	}
	return acl.allowsSponsorAttach(grant.source, AclSidecarSubject(grant.target), self.id, now)
}

// Whether the network lets source's person open their own sessions, and
// the incarnation is that person's. Both principals are checked in the
// current snapshot, denials included, even when owner and enclave tag match.
func (self *AclState) allowsSponsorAttach(source, destination AclSubject, enclave Id, now time.Time) bool {
	if self == nil || self.deviceHarnessDeniedBy(source, now) != "" || destination.Kind != AclSubjectSidecar || destination.Id == (Id{}) || enclave == (Id{}) {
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
// passed. Nothing can open a channel until this verification returns.
func (self *sshEnclaveInstance) challenge(ctx context.Context, client ssh.Conn, conn net.Conn,
	verifier *EnclaveVerifier, settings *SshSettings) error {
	if self.room && settings != nil {
		// nothing to ask for: grant.verify has held the host's key to the saved and the registered one
		return conn.SetDeadline(sshTransportDeadline(settings.SessionIdleTimeout))
	}
	if verifier == nil || settings == nil || settings.EvidenceTimeout <= 0 || ctx.Err() != nil ||
		conn.SetDeadline(sshTransportDeadline(settings.EvidenceTimeout)) != nil {
		return ErrEnclaveEvidenceInvalid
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
