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
// An enclave whose sessions no evidence binds takes a channel offered at
// once, and answers it here.
func (self *SshDeviceEndpoint) sessionEvidence(ctx context.Context, conn net.Conn, exchange []byte,
	requests <-chan *ssh.Request, channels <-chan ssh.NewChannel, grant *sshDeviceGrant) (ssh.NewChannel, error) {
	settings := self.local.settings
	if self.quote == nil || len(exchange) == 0 || settings.EvidenceTimeout <= 0 ||
		conn.SetDeadline(sshTransportDeadline(settings.EvidenceTimeout)) != nil {
		return nil, ErrEnclaveEvidenceInvalid
	}
	verify, cancel := context.WithTimeout(ctx, settings.EvidenceTimeout)
	defer cancel()
	select {
	case <-verify.Done():
		return nil, verify.Err()
	case channel, ok := <-channels:
		if ok && self.unbound != nil && self.unbound() && self.checkFlow(verify, conn, grant) == nil {
			return channel, conn.SetDeadline(sshTransportDeadline(settings.SessionIdleTimeout))
		}
		if ok {
			channel.Reject(ssh.Prohibited, "session evidence required")
		}
		return nil, ErrEnclaveEvidenceInvalid
	case request, ok := <-requests:
		if !ok || request.Type != "evidence@ur.io" || !request.WantReply || self.checkFlow(verify, conn, grant) != nil {
			return nil, ErrEnclaveEvidenceInvalid
		}
		answer, err := self.quote(verify, bytes.Clone(request.Payload), bytes.Clone(exchange))
		if err != nil || answer == nil || self.checkFlow(verify, conn, grant) != nil {
			request.Reply(false, nil)
			return nil, ErrEnclaveEvidenceInvalid
		}
		body, err := proto.MarshalOptions{Deterministic: true}.Marshal(answer)
		if err != nil || request.Reply(true, body) != nil || verify.Err() != nil {
			return nil, ErrEnclaveEvidenceInvalid
		}
	}
	return nil, conn.SetDeadline(sshTransportDeadline(settings.SessionIdleTimeout))
}
