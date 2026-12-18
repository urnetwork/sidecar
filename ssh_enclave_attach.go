//go:build !ios_extension && !sidecar_http && !js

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
	"google.golang.org/protobuf/proto"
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
	target := self.resolve(&destination, nowMs)
	if owner == (Id{}) || target.deny != 0 || target.sidecar == nil || !self.agentsEnclaveAdmission(target.sidecar) ||
		!agentsEnclaveAdmitted(target.sidecar, nowMs) || target.sidecar.memberId != owner {
		return false
	}
	admission, ok := ConfigRowEnclaveAdmission(target.sidecar.facts.Row)
	return ok && admission.EnclaveTagId == EnclaveIdTagAtom(enclave) &&
		self.EvsMember(destination.Id, owner, now)
}

// The caller draws the nonce only after the registered host key has
// passed. Nothing can open a channel until this verification returns.
func (self *sshEnclaveInstance) challenge(ctx context.Context, client ssh.Conn, conn net.Conn,
	verifier *EnclaveVerifier, settings *SshSettings) error {
	if verifier == nil || settings == nil || settings.EvidenceTimeout <= 0 || ctx.Err() != nil ||
		conn.SetDeadline(time.Now().Add(settings.EvidenceTimeout)) != nil {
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
	return conn.SetDeadline(time.Now().Add(settings.SessionIdleTimeout))
}

// Answer one challenge outside the container. Reject a channel offered
// before a challenge and consume no further global requests as evidence.
func (self *SshDeviceEndpoint) sessionEvidence(ctx context.Context, conn net.Conn, exchange []byte,
	requests <-chan *ssh.Request, channels <-chan ssh.NewChannel, grant *sshDeviceGrant) error {
	settings := self.local.settings
	if self.quote == nil || len(exchange) == 0 || settings.EvidenceTimeout <= 0 ||
		conn.SetDeadline(time.Now().Add(settings.EvidenceTimeout)) != nil {
		return ErrEnclaveEvidenceInvalid
	}
	verify, cancel := context.WithTimeout(ctx, settings.EvidenceTimeout)
	defer cancel()
	select {
	case <-verify.Done():
		return verify.Err()
	case channel, ok := <-channels:
		if ok {
			channel.Reject(ssh.Prohibited, "session evidence required")
		}
		return ErrEnclaveEvidenceInvalid
	case request, ok := <-requests:
		if !ok || request.Type != "evidence@ur.io" || !request.WantReply || self.checkFlow(verify, conn, grant) != nil {
			return ErrEnclaveEvidenceInvalid
		}
		answer, err := self.quote(verify, bytes.Clone(request.Payload), bytes.Clone(exchange))
		if err != nil || answer == nil || self.checkFlow(verify, conn, grant) != nil {
			request.Reply(false, nil)
			return ErrEnclaveEvidenceInvalid
		}
		body, err := proto.MarshalOptions{Deterministic: true}.Marshal(answer)
		if err != nil || request.Reply(true, body) != nil || verify.Err() != nil {
			return ErrEnclaveEvidenceInvalid
		}
	}
	return conn.SetDeadline(time.Now().Add(settings.SessionIdleTimeout))
}
