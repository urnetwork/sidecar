// ForwardingSigner (BRIDGE-M8-05; DESIGN-DETAILS 4.2.4, 4.2.5; §17.9's sign row; owner decision 197, QD-597): what a
// VPN component signs its links' WindowDelegations with while no sidecar role runs. It holds no identity key and
// signs no statement: only the WindowDelegation of a window client of its own sidecar's links, with the forwarding
// key its sidecar's forwarding Delegation names.
//
// A delegation it signs has subject S, the sidecar the forwarding Delegation belongs to, signer_id the Delegation's
// 32-byte id, key_id the bridge.SigningKeyHash of the forwarding public key, which its Signed carries in public_key,
// and not_after_ms at most the window client's strict_exp (§7.4) and at most WindowDelegationMaxLifetime away. The
// forwarding key is a double signing key (§6.9; owner decision 821), so the signature is Ed25519 and ML-DSA-65
// together, about 5.6 KB with the key and the body (§17.9's cost row). A host verifies it by the signer's length alone
// (bridge.VerifyWindowDelegationAdmission), under the key whose hash its state lists for S, BridgeIdentity's
// forward_key_sha256, while the Delegation is live. The signer refuses another network or subject, a target the state
// in force links to nowhere, and everything while no state is in force.
//
// A share link's delegation is signed by the share's ShareSigner, never by the forwarding key, as the sidecar role's
// is (bridge_sign.go): the signer that the head of the state in force carries, with the newest generation signed with
// saved first, so none below it signs, and only for a host that the state links to over that share. It carries the
// share's id and the signer's ShareCert, by which the other network's host verifies it. With no usable signer it is
// refused.
//
// Neither the delegation nor the signed bytes reach a log line or an event: the bytes go to the caller, the link's
// generator, alone. The forwarding private key stays behind Sign, with its holder (ForwarderKeys).
//
// Safe for concurrent use.

package sidecar

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A delegation the forwarding signer will not sign, named by the rule it breaks, never by a value (I-13).
var ErrForwardingDelegationRefused = errors.New("forwarding window delegation refused")

// Tunables of a forwarding signer.
type ForwardingSignerSettings struct {
	// The longest a delegation lives from its signing: 168 h, the sidecar role's own bound. Non-positive signs nothing.
	WindowDelegationMaxLifetime time.Duration
	// The format's limits, nil its defaults.
	WindowDelegation *bridge.WindowDelegationSettings
}

// The values above.
func DefaultForwardingSignerSettings() *ForwardingSignerSettings {
	return &ForwardingSignerSettings{
		WindowDelegationMaxLifetime: 168 * time.Hour,
		WindowDelegation:            bridge.DefaultWindowDelegationSettings(),
	}
}

// What a link asks to have signed for one window client.
type ForwardingSignRequest struct {
	NetworkId        Id
	SubjectSidecarId Id
	WindowClientId   Id
	// The window client's ClientKey public key, 32 bytes.
	WindowClientPublicKey []byte
	TargetSidecarId       Id
	// The window client's strict_exp (§7.4).
	NotAfter time.Time
	// Zero on a same-network link.
	ShareId Id
}

// What a forwarding signer is built over.
type ForwardingSignerArgs struct {
	NetworkId Id
	// S: the sidecar the forwarding Delegation belongs to.
	SidecarId Id
	// The forwarding Delegation's id and the public key it names, bridge.SigningPublicKeySize bytes.
	DelegationId [sha256.Size]byte
	PublicKey    []byte
	// The forwarding key's double signature over bridge.SignedBytes(purpose, signedType, body), which its holder
	// makes through bridge.SigningKey's Sign; the private key stays with it.
	Sign func(purpose string, signedType bridge.SignedType, body []byte) ([]byte, error)
	// The sidecars the state in force links to, and false while none is in force: the Forwarder's last compile.
	LinkTargets func() ([]Id, bool)
	// The share links of the state in force, false while none is, and a share's signer at a time, its floor raised
	// first. Nil for either signs no share link.
	ShareLinks  func() ([]BridgeCompiledShareLink, bool)
	ShareSigner func(shareId Id, now time.Time) (*BridgeShareSignerFile, error)
	Clock       Clock
	Settings    *ForwardingSignerSettings
}

// The forwarding signer (the file's comment).
type ForwardingSigner struct {
	args     *ForwardingSignerArgs
	settings *ForwardingSignerSettings
	clock    Clock
	keyId    [bridge.SigningKeyHashSize]byte
}

// A signer over args, whose ids, key, Sign and LinkTargets are required.
func NewForwardingSigner(args *ForwardingSignerArgs) (*ForwardingSigner, error) {
	if args == nil || args.NetworkId == (Id{}) || args.SidecarId == (Id{}) || args.DelegationId == ([sha256.Size]byte{}) ||
		len(args.PublicKey) != bridge.SigningPublicKeySize || args.Sign == nil || args.LinkTargets == nil {
		return nil, fmt.Errorf("%w: a forwarding signer needs its network, sidecar, delegation, key and state", errInvalidSettings)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultForwardingSignerSettings()
	}
	clock := args.Clock
	if clock == nil {
		clock = RealClock{}
	}
	return &ForwardingSigner{args: args, settings: settings, clock: clock, keyId: bridge.SigningKeyHash(args.PublicKey)}, nil
}

// Signs a link's WindowDelegation with the forwarding key, or refuses it with ErrForwardingDelegationRefused (the
// file's comment).
func (self *ForwardingSigner) SignWindowDelegation(request *ForwardingSignRequest) ([]byte, error) {
	now := self.clock.Now()
	switch {
	case request == nil:
		return nil, fmt.Errorf("%w: no request", ErrForwardingDelegationRefused)
	case request.NetworkId != self.args.NetworkId:
		return nil, fmt.Errorf("%w: another network", ErrForwardingDelegationRefused)
	case request.SubjectSidecarId != self.args.SidecarId:
		return nil, fmt.Errorf("%w: another subject", ErrForwardingDelegationRefused)
	case len(request.WindowClientPublicKey) != ed25519.PublicKeySize:
		return nil, fmt.Errorf("%w: a window client key of %d bytes", ErrForwardingDelegationRefused, len(request.WindowClientPublicKey))
	case request.WindowClientId == (Id{}) || request.TargetSidecarId == (Id{}):
		return nil, fmt.Errorf("%w: no window client or target", ErrForwardingDelegationRefused)
	case !request.NotAfter.After(now):
		return nil, fmt.Errorf("%w: a not_after in the past", ErrForwardingDelegationRefused)
	case self.settings.WindowDelegationMaxLifetime < request.NotAfter.Sub(now):
		return nil, fmt.Errorf("%w: a not_after past the longest a delegation lives", ErrForwardingDelegationRefused)
	case request.ShareId != (Id{}) && (self.args.ShareLinks == nil || self.args.ShareSigner == nil):
		return nil, fmt.Errorf("%w: a share link, and no share signer here", ErrForwardingDelegationRefused)
	}
	if err := self.checkTarget(request); err != nil {
		return nil, err
	}
	delegation := &bridge.WindowDelegation{
		NetworkId:             request.NetworkId.Bytes(),
		SubjectSidecarId:      request.SubjectSidecarId.Bytes(),
		WindowClientId:        request.WindowClientId.Bytes(),
		WindowClientPublicKey: append([]byte(nil), request.WindowClientPublicKey...),
		TargetSidecarId:       request.TargetSidecarId.Bytes(),
		NotAfterMs:            request.NotAfter.UnixMilli(),
	}
	sign := self.sign
	if request.ShareId != (Id{}) {
		use, err := self.args.ShareSigner(request.ShareId, now)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrForwardingDelegationRefused, err)
		}
		delegation.ShareId, delegation.ShareCert = request.ShareId.Bytes(), use.CertSigned
		sign = use.sign
	}
	signedBytes, err := bridge.WindowDelegationSigned(delegation, sign, self.settings.WindowDelegation)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrForwardingDelegationRefused, err)
	}
	return signedBytes, nil
}

// Whether the state in force links to the request's target: over its share for a share link, else in this network.
func (self *ForwardingSigner) checkTarget(request *ForwardingSignRequest) error {
	var linked, inForce bool
	if request.ShareId != (Id{}) {
		var links []BridgeCompiledShareLink
		links, inForce = self.args.ShareLinks()
		linked = slices.Contains(links, BridgeCompiledShareLink{ShareId: request.ShareId, TargetSidecarId: request.TargetSidecarId})
	} else {
		var targets []Id
		targets, inForce = self.args.LinkTargets()
		linked = slices.Contains(targets, request.TargetSidecarId)
	}
	switch {
	case !inForce:
		return fmt.Errorf("%w: no state in force", ErrForwardingDelegationRefused)
	case !linked:
		return fmt.Errorf("%w: a target the state in force links to nowhere", ErrForwardingDelegationRefused)
	}
	return nil
}

// The Signed envelope under the forwarding key: signer_id the Delegation's id, key_id the key's
// bridge.SigningKeyHash, and the key itself in public_key.
func (self *ForwardingSigner) sign(purpose string, signedType bridge.SignedType, body []byte) (*bridge.Signed, error) {
	testHookBarrier("bridge_forward.sign", "")
	signature, err := self.args.Sign(purpose, signedType, body)
	if err != nil {
		return nil, err
	}
	if len(signature) != bridge.SigningSignatureSize {
		return nil, errors.New("a signature of the wrong length")
	}
	return &bridge.Signed{
		Body:      body,
		SignerId:  self.args.DelegationId[:],
		KeyId:     self.keyId[:],
		Signature: signature,
		Type:      uint32(signedType),
		// the host holds the key's hash alone (BridgeIdentity.forward_key_sha256; D-TEAM-44)
		PublicKey: bytes.Clone(self.args.PublicKey),
	}, nil
}

// A signer over the Forwarder's current key set and its last compile: it signs only while the state in force is one
// the Forwarder compiled and that state shows the key set's forwarding Delegation live for its sidecar, so a key set
// not yet promoted, superseded or revoked signs nothing here (DESIGN-DETAILS 4.2.6's active). An error while no key
// set is current. A host builds a new one when it promotes a key set.
func (self *Forwarder) NewSigner(settings *ForwardingSignerSettings) (*ForwardingSigner, error) {
	delegationId, publicKey, ok := self.args.Keys.Delegation()
	if !ok {
		return nil, fmt.Errorf("%w: no forwarding key set is current", ErrForwardingDelegationRefused)
	}
	// the compile this key set signs by, nil while none is in force
	inForce := func() *forwarderCompiled {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if !self.compiledInForceWithLock() || !slices.Equal(self.compiled.ForwardDelegationId, delegationId[:]) {
			return nil
		}
		return self.compiled
	}
	return NewForwardingSigner(&ForwardingSignerArgs{
		NetworkId:    self.args.NetworkId,
		SidecarId:    self.args.SidecarId,
		DelegationId: delegationId,
		PublicKey:    publicKey,
		Sign:         self.args.Keys.Sign,
		LinkTargets: func() ([]Id, bool) {
			compiled := inForce()
			if compiled == nil {
				return nil, false
			}
			return slices.Clone(compiled.LinkTargets), true
		},
		ShareLinks: func() ([]BridgeCompiledShareLink, bool) {
			compiled := inForce()
			if compiled == nil {
				return nil, false
			}
			return slices.Clone(compiled.ShareLinks), true
		},
		ShareSigner: self.shares.use,
		Clock:       self.args.Clock,
		Settings:    settings,
	})
}
