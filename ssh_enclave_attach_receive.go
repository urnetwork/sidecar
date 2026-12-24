//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"net"

	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"
)

// Answer one challenge outside the container. Reject a channel offered
// before a challenge and consume no further global requests as evidence.
func (self *SshDeviceEndpoint) sessionEvidence(ctx context.Context, conn net.Conn, exchange []byte,
	requests <-chan *ssh.Request, channels <-chan ssh.NewChannel, grant *sshDeviceGrant) error {
	settings := self.local.settings
	if self.enclave != nil && self.enclave.room {
		// this room can prove nothing about itself, and its sponsor's device asks for nothing
		return conn.SetDeadline(sshTransportDeadline(settings.SessionIdleTimeout))
	}
	if self.quote == nil || len(exchange) == 0 || settings.EvidenceTimeout <= 0 ||
		conn.SetDeadline(sshTransportDeadline(settings.EvidenceTimeout)) != nil {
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
	return conn.SetDeadline(sshTransportDeadline(settings.SessionIdleTimeout))
}
