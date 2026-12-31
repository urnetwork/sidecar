//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// Confirming this device's key is independent of opening a management
// view. Nothing in the preview authorizes another remote operation.
package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"

	"golang.org/x/crypto/ssh"
)

// The fields the enrolled person confirms. No key bytes are returned.
type HarnessRemoteKeyPreview struct {
	Reference   string `json:"reference"`
	Network     string `json:"network"`
	Device      string `json:"device"`
	Purpose     string `json:"purpose"`
	Fingerprint string `json:"fingerprint"`
}

// A preview is one-use even when a presence prompt fails, or the
// matching confirmation declines it.
type HarnessRemoteKeyConfirmation struct {
	Reference string `json:"reference"`
	Confirmed bool   `json:"confirmed"`
}

// The two review fields can appear in either order, exactly once.
// Case aliases, nulls, duplicate decisions and trailing objects cannot
// turn a refusal into confirmation.
func harnessKeyDecision(body json.RawMessage) (HarnessRemoteKeyConfirmation, bool) {
	var result HarnessRemoteKeyConfirmation
	d := json.NewDecoder(bytes.NewReader(body))
	if token, err := d.Token(); err != nil || token != json.Delim('{') {
		return result, false
	}
	seen := false
	for d.More() {
		field, err := d.Token()
		if err != nil {
			return result, false
		}
		value, err := d.Token()
		if err != nil {
			return result, false
		}
		switch field {
		case "reference":
			id, ok := value.(string)
			if !ok || id == "" || result.Reference != "" {
				return result, false
			}
			result.Reference = id
		case "confirmed":
			confirmed, ok := value.(bool)
			if !ok || seen {
				return result, false
			}
			result.Confirmed = confirmed
			seen = true
		default:
			return result, false
		}
	}
	if token, err := d.Token(); err != nil || token != json.Delim('}') {
		return result, false
	}
	_, err := d.Token()
	return result, seen && result.Reference != "" && err == io.EOF
}

// Whether an operation of a control is one of deviceKey's.
func harnessKeyOperation(operation string) bool {
	return operation == "register_key_preview" || operation == "register_key"
}

// What whoever asked is told of a refused review or registration of this device's SSH key, over the daemon's socket and
// on ur.io's page: the words that were written for a person, and never those of an error they came with. Empty for any
// other error.
func harnessKeyRefusal(err error) string {
	var refusal *sshKeyRefusal
	if errors.As(err, &refusal) {
		return refusal.Error()
	}
	for _, told := range []error{ErrSshDeviceKeyRefused, ErrSidecarActPresence, ErrSidecarActPending, ErrSidecarActRefused, ErrSidecarStoreLocked} {
		if errors.Is(err, told) {
			return told.Error()
		}
	}
	return ""
}

// Use only this app's installed prompt or this daemon's own provider.
// A missing one is refused where the signed policy requires presence.
func (self *HarnessRemoteControl) keyPresence() SidecarPresenceCheck {
	if self.presence != nil {
		return self.presence(self.core)
	}
	if replica := self.core.MemberReplica(); replica != nil {
		replica.presenceLock.Lock()
		defer replica.presenceLock.Unlock()
		return replica.presence
	}
	return nil
}

// Keep just the latest preview, bounded by the control lifetime. No
// remote target or view can receive registration authority.
func (self *HarnessRemoteControl) deviceKey(ctx context.Context, p *HarnessRemoteParams) (*HarnessRemoteReply, error) {
	if p.Harness != "" || p.View != "" {
		return nil, ErrHarnessRpcRefused
	}
	request, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(self.owner, cancel)
	defer stop()
	keys, err := self.core.SshDeviceKeys()
	if err != nil {
		return nil, err
	}
	switch p.Operation {
	case "register_key_preview":
		if !harnessRemoteBody(p.Body, &struct{}{}) {
			return nil, ErrHarnessRpcRefused
		}
		review, err := keys.reviewKey(request, self.owner)
		if err != nil {
			return nil, err
		}
		identity := review.signer.owner.identity
		self.lock.Lock()
		defer self.lock.Unlock()
		if self.closed || request.Err() != nil || self.owner.Err() != nil {
			return nil, ErrHarnessRpcClosed
		}
		self.key = review
		return &HarnessRemoteReply{Key: &HarnessRemoteKeyPreview{
			Reference: review.id.String(), Network: identity.NetworkId.String(), Device: identity.SidecarId.String(),
			Purpose: "ssh", Fingerprint: ssh.FingerprintSHA256(review.signer.PublicKey()),
		}}, nil
	case "register_key":
		confirm, valid := harnessKeyDecision(p.Body)
		if !valid {
			return nil, ErrHarnessRpcRefused
		}
		self.lock.Lock()
		review := self.key
		if self.closed || review == nil || review.id.String() != confirm.Reference {
			self.lock.Unlock()
			return nil, ErrHarnessRpcRefused
		}
		self.key = nil
		self.lock.Unlock()
		if !confirm.Confirmed || self.owner.Err() != nil || request.Err() != nil || review.signer.keys != keys {
			return nil, ErrHarnessRpcRefused
		}
		if err := keys.register(request, SidecarActConfirmed, self.keyPresence(), review); err != nil {
			return nil, err
		}
		return &HarnessRemoteReply{}, nil
	}
	return nil, ErrHarnessRpcRefused
}
