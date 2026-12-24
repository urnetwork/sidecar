//go:build !ios_extension && !sidecar_http

// Who an automatic report names as its sender (FEEDBACK-SYSTEM.md section 3; DESIGN-COMPUTE §28.4; QD-2080): an opaque
// reference the service can count and pause by, keyed under a secret the network holds, so the service cannot recover the
// agent's name, link one agent across networks, or tell a device from an agent.
//
//	key  K_auto = HKDF-SHA256(K_ref of the config repo, salt network_id, info "urnetwork-sidecar-v1/support-agent-ref"),
//	     32 B, from the same K_ref as an agent repo's label (agents_label.go, QD-1434): every admitted sidecar derives it
//	     for the network's life, and no service holds what it comes from
//	ref  "a_" and the 32 lowercase hex of the first 16 bytes of HMAC-SHA256(K_auto, class || 0x00 || id), whose class
//	     tells an agent's id, a named agent with no registration, and a sidecar reporting for itself
//
// testHookSecret sees K_auto at its derivation. A key is immutable, so safe for concurrent use.

package sidecar

import (
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"sync"
)

// K_auto's HKDF info, beside K_label's own.
const supportAgentRefKeyInfo = "urnetwork-sidecar-v1/support-agent-ref"

// A reference's form, which the service checks and QD-2080 fixed: its prefix and the bytes its hex holds.
const (
	supportAgentRefPrefix    = "a_"
	supportAgentRefByteCount = 16
)

// What a reference covers, before its id, so no two classes share one.
const (
	supportAgentRefClassAgent   = "agent"
	supportAgentRefClassName    = "name"
	supportAgentRefClassSidecar = "sidecar"
)

// A reference as the service takes it.
var supportAgentRefPattern = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`^a_[0-9a-f]{32}$`)
})

// No K_auto: the config repo's key is not held, or the key given is another repo's.
var ErrSupportAgentRefKey = errors.New("support: no key for an automatic report's sender")

// One network's K_auto.
type SupportAgentRefKey struct {
	key []byte
}

// K_auto from configKey, the network's config repo's key at any generation whose ladder reached RK_1.
func NewSupportAgentRefKey(networkId Id, configRepoId Id, configKey *EvsRepoKey) (*SupportAgentRefKey, error) {
	if networkId == (Id{}) || configRepoId == (Id{}) || configKey == nil || configKey.RepoId() != configRepoId {
		return nil, fmt.Errorf("%w: not the config repo's key", ErrSupportAgentRefKey)
	}
	refKey, err := configKey.DeriveKey(EvsKeyPurposeRef, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSupportAgentRefKey, err)
	}
	defer clear(refKey)
	return newSupportAgentRefKey(networkId, refKey)
}

// K_auto from the config repo's K_ref.
func newSupportAgentRefKey(networkId Id, refKey []byte) (*SupportAgentRefKey, error) {
	if len(refKey) != sha256.Size {
		return nil, fmt.Errorf("%w: a K_ref of %d bytes", ErrSupportAgentRefKey, len(refKey))
	}
	key, err := hkdf.Key(sha256.New, refKey, networkId.Bytes(), supportAgentRefKeyInfo, sha256.Size)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSupportAgentRefKey, err)
	}
	testHookSecret("K_support_agent_ref", key)
	return &SupportAgentRefKey{key: key}, nil
}

// The reference of the agent registered as agentId, or of one with no registration here, by its name.
func (self *SupportAgentRefKey) Agent(agentId *Id, name string) string {
	if agentId != nil {
		return self.ref(supportAgentRefClassAgent, agentId.Bytes())
	}
	return self.ref(supportAgentRefClassName, []byte(name))
}

// The reference of a sidecar that reports its own failures.
func (self *SupportAgentRefKey) Sidecar(sidecarId Id) string {
	return self.ref(supportAgentRefClassSidecar, sidecarId.Bytes())
}

// The reference of id in class.
func (self *SupportAgentRefKey) ref(class string, id []byte) string {
	mac := hmac.New(sha256.New, self.key)
	mac.Write([]byte(class))
	mac.Write([]byte{0})
	mac.Write(id)
	return supportAgentRefPrefix + hex.EncodeToString(mac.Sum(nil)[:supportAgentRefByteCount])
}

// K_auto at this sidecar, from the config repo's first generation, at the network the verified state's Genesis names.
func (self *EvsClient) SupportAgentRefKey(ctx context.Context) (*SupportAgentRefKey, error) {
	configRepoId, configKey, err := self.firstConfigRepoKey(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSupportAgentRefKey, err)
	}
	return NewSupportAgentRefKey(self.args.NetworkId, configRepoId, configKey)
}
