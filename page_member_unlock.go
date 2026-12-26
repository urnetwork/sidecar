//go:build !ios_extension && !sidecar_http

// The person's check before the key origin's own sheet shows what a login holds, or acts where the apps ask the
// device's unlock (§18.8): the passkey this browser holds for the device, over a nonce of this Worker's, asked for in the
// key origin's document and used once, here. The answer is no approval and no countersignature: nothing leaves this Worker,
// and no other device takes it.

package sidecar

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"fmt"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Asks the person for this browser's passkey and answers nil once they gave it. ask hands on the one ceremony, as
// PresenceCheck's; ErrPresenceNoKey where this browser holds no live key of this device.
func (self *PageApprovalChannel) Unlock(ctx context.Context, ask func(step *PagePresenceStep)) error {
	return self.unlockBy(self.PresenceCheck(ctx, ask))
}

// Unlock's proof over a check that a session gave, nil for a browser without a live key.
func (self *PageApprovalChannel) unlockBy(check SidecarPresenceCheck) error {
	if check == nil {
		return ErrPresenceNoKey
	}
	var nonce [sha256.Size]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	evidence, err := check(bridge.KeyOriginUnlockBytes(nonce))
	if err != nil {
		return err
	}
	key, err := self.sidecar.livePresenceKey(evidence.GetKeyId())
	if err != nil {
		return err
	}
	keyAlg, err := PresenceKeyAlg(key)
	if err != nil {
		return err
	}
	if err := bridge.VerifyKeyOriginUnlock(evidence, nonce, keyAlg, key.GetPublicKey()); err != nil {
		return fmt.Errorf("%w: %w", ErrPagePresenceAnswer, err)
	}
	return nil
}

// The row of keyId among the presence keys this device registered that stand now.
func (self *Sidecar) livePresenceKey(keyId []byte) (*bridge.KeyRow, error) {
	authority, identity := self.authority(), self.currentIdentity()
	if authority == nil {
		return nil, ErrSidecarActNoAuthority
	}
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	for _, key := range authority.LiveKeys(identity.SidecarId) {
		if key.GetPurpose() == bridge.KeyPurpose_KEY_PURPOSE_PRESENCE && bytes.Equal(key.GetKeyId(), keyId) {
			return key, nil
		}
	}
	return nil, ErrPresenceNoKey
}
