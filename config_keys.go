// §7.9's KeyRegister and KeyRevoke as rules of the log, and the keys they leave (owner decisions 185, 187; D-TEAM-32;
// §16.6):
//
//	KeyRegister  the member's consented, approval-capable device: a key_id no key held before; a presence key
//	               webauthn-es256 or ecdsa-p256-sha256, a 65-byte SEC 1 point (protos-bridge-presence-gaps #1), or
//	               webauthn-rs256, an RSA modulus of 2,048 to 4,096 bits (bridge.CheckPresencePublicKey),
//	               carrying its own signature over the body before field 9 (#3, VerifyPresenceRegistration), which for a
//	               browser's key only ur.io's key origin asks for (VerifyBrowserPresenceRegistration); an sshsig
//	               key with no such proof, of a form below; a not_after after the entry's time
//	KeyRevoke    a consented, approval-capable device of the key's member; a revoked key takes it again as nothing
//
// An sshsig key's algorithm and public_key (§16.6's register row; owner decision 821), each read here by hand, since
// this runs on every leg and Go's crypto/ssh links on none of the page's or the extension's:
//
//	ssh-ed25519                  the key's 32 bytes; its SSHSIG rests on a 256-bit curve alone (§2.6), which
//	                             SshKeyRestsOn256BitCurve says wherever the key is shown
//	ssh-rsa                      the key's SSH wire blob (RFC 4253 §6.6): string "ssh-rsa", mpint e, mpint n and
//	                             nothing after, each mpint positive and minimal, e odd, at least 3 and at most 24
//	                             bits, as Go's crypto/ssh reads it, and n of 3,072 bits or more and at most 16,384
//	ML-DSA-44 with Ed25519       OpenSSH's composite, refused: Go's crypto/ssh cannot read its key, so no device here
//	                             registers one (ur keys add-ssh says so) and nothing here can check its form
//
// The KeyRegister rule never reads attestation (QD-924; owner decision 327): the key's own proof needs no roots, so api,
// evs, gkm and every member device give one verdict on one statement whatever FIDO roots their release pins, and a
// KeyRegister whose attestation a reader's roots refuse takes effect as any other. The device about to sign refuses a
// failing attestation (RegisterPresenceKey), and each reader labels a logged key for display alone (PresenceKeyLabel).
//
// A presence key is live for its signer, the device whose KeyRegister it is, while it is not revoked, not void (a
// cascade's P held that device when it registered it, config_cascade.go) and before its not_after: what the presence
// row reads (config_presence.go). That a device registers after a device or presence decision, never on a harness's
// word, and its first key only after a /dev/tty-confirmed command or in ur login, is what it asks of its person
// (CORE's), which no verifier sees.
//
// Nothing here creates, derives or unwraps a key, so nothing calls testHookSecret. On every leg.

package sidecar

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A registered key's key_id is at most this long: the hash or credential id its device names it by.
const configKeyIdMaxByteCount = 64

// An ssh-rsa sshsig key's modulus: 3,072 bits or more (owner decision 821), and at most 16,384, the largest
// ssh-keygen makes and Go's crypto/ssh reads. Each is a bound of the key's form, the same at every reader.
const (
	SshRsaMinModulusBitCount = 3072
	SshRsaMaxModulusBitCount = 16384
)

// An ssh-rsa key's public exponent has at most this many bits, as Go's crypto/ssh reads one.
const sshRsaMaxExponentBitCount = 24

// Registers KeyRegister's and KeyRevoke's rules.
func init() {
	registerConfigStatementRule(configStatementRule{
		signedType: bridge.SignedType_SIGNED_KEY_REGISTER,
		purpose:    bridge.SignedPurposeAuthority,
		check:      configCheckKeyRegister,
		apply:      configApplyKeyRegister,
	})
	registerConfigStatementRule(configStatementRule{
		signedType: bridge.SignedType_SIGNED_KEY_REVOKE,
		purpose:    bridge.SignedPurposeAuthority,
		check:      configCheckKeyRevoke,
		apply:      configApplyKeyRevoke,
	})
}

// Whether one device signer is a consented, approval-capable device of the member (§16.6): consented for it, untagged,
// not ephemeral, read_only or suspended, and standing.
func (self *ConfigState) approvalCapableSigner(signers []ConfigSigner, memberId Id, timeMs int64) bool {
	if len(signers) != 1 || signers[0].Kind != ConfigSignerSidecar {
		return false
	}
	acl, err := self.Acl()
	if err != nil {
		return false
	}
	_, ok := self.anyMemberDevice(signers, timeMs, func(signerId Id, signerMemberId Id, role bridge.MemberRole) bool {
		return signerMemberId == memberId && acl.ApprovalCapable(signerId) && acl.ConsentedFor(signerId, memberId)
	})
	return ok
}

// A KeyRegister: a member of this state; a key_id of 1 to 64 bytes no key held before; the purpose's algorithm and key
// form, a presence key's own proof and an sshsig key's lack of one; a not_after after the entry's time; and its
// member's consented, approval-capable device as its one signer. Never its attestation (the file header).
func configCheckKeyRegister(state *ConfigState, statement *configStatement) error {
	register := statement.body.(*protocol.KeyRegister)
	if register.GetPurpose() == bridge.KeyPurpose_KEY_PURPOSE_SSH {
		// a sidecar's own ssh key, under the enclaves feature (config_enclave.go)
		return configCheckKeyRegisterSsh(state, statement)
	}
	memberId, err := IdFromBytes(register.GetMemberId())
	if err != nil {
		return fmt.Errorf("%w: a member_id of %d bytes", ErrConfigRule, len(register.GetMemberId()))
	}
	keyId := register.GetKeyId()
	switch {
	case state.members[memberId] == nil:
		return fmt.Errorf("%w: no such member", ErrConfigRule)
	case len(keyId) == 0 || configKeyIdMaxByteCount < len(keyId):
		return fmt.Errorf("%w: a key_id of %d bytes", ErrConfigRule, len(keyId))
	case state.keys[string(keyId)] != nil:
		return fmt.Errorf("%w: a key_id registered before", ErrConfigRule)
	case register.GetNotAfter() <= statement.timeMs:
		return fmt.Errorf("%w: a key needs a not_after to come", ErrConfigRule)
	}
	switch register.GetPurpose() {
	case bridge.KeyPurpose_KEY_PURPOSE_PRESENCE:
		keyAlg, err := presenceSignedKeyAlg(register.GetAlg())
		if err != nil {
			return fmt.Errorf("%w: a presence key of algorithm %s", ErrConfigRule, register.GetAlg())
		}
		if err := bridge.CheckPresencePublicKey(keyAlg, register.GetPublicKey()); err != nil {
			return fmt.Errorf("%w: a presence key's public key: %w", ErrConfigRule, err)
		}
		if statement.signed == nil {
			return fmt.Errorf("%w: a presence key's registration rides no proposal", ErrConfigRule)
		}
		verify := VerifyPresenceRegistration
		if slices.ContainsFunc(statement.signers, state.browserSigner) {
			verify = VerifyBrowserPresenceRegistration
		}
		if err := verify(register, statement.signed); err != nil {
			return fmt.Errorf("%w: %w", ErrConfigRule, err)
		}
	case bridge.KeyPurpose_KEY_PURPOSE_SSHSIG:
		if err := checkSshsigKey(register.GetAlg(), register.GetPublicKey()); err != nil {
			return fmt.Errorf("%w: %w", ErrConfigRule, err)
		}
		if len(register.GetKeySignature()) != 0 || register.GetKeyWebauthn() != nil {
			return fmt.Errorf("%w: an sshsig key carries no proof", ErrConfigRule)
		}
	default:
		return fmt.Errorf("%w: purpose %s", ErrConfigRule, register.GetPurpose())
	}
	if !state.approvalCapableSigner(statement.signers, memberId, statement.timeMs) {
		return fmt.Errorf("%w: a key registers only by its member's consented, approval-capable device", ErrConfigAuthority)
	}
	return nil
}

// A KeyRegister's effect: the key's row, with its signer and position for the presence row and the cascade.
func configApplyKeyRegister(next *configStateBuilder, statement *configStatement) error {
	register := statement.body.(*protocol.KeyRegister)
	if next.state.keys[string(register.GetKeyId())] != nil {
		return fmt.Errorf("%w: a key_id registered before", ErrConfigRule)
	}
	if len(statement.signers) == 0 {
		return fmt.Errorf("%w: a KeyRegister with no signer", ErrConfigRule)
	}
	next.putKey(&bridge.KeyRow{
		KeyId:     bytes.Clone(register.GetKeyId()),
		MemberId:  bytes.Clone(register.GetMemberId()),
		Alg:       register.GetAlg(),
		PublicKey: bytes.Clone(register.GetPublicKey()),
		Purpose:   register.GetPurpose(),
		Signer:    statement.signers[0].RowsSigner(),
		At:        statement.n,
		NotAfter:  register.GetNotAfter(),
	})
	return nil
}

// A KeyRevoke: a key this state holds, by a consented, approval-capable device of its member. A revoked key takes it
// again as nothing.
func configCheckKeyRevoke(state *ConfigState, statement *configStatement) error {
	key := state.keys[string(statement.body.(*protocol.KeyRevoke).GetKeyId())]
	if key == nil {
		return fmt.Errorf("%w: no such key", ErrConfigRule)
	}
	if key.GetPurpose() == bridge.KeyPurpose_KEY_PURPOSE_SSH {
		return configCheckKeyRevokeSsh(state, statement, key)
	}
	memberId, err := IdFromBytes(key.GetMemberId())
	if err != nil {
		return fmt.Errorf("%w: the key names no member", ErrConfigRule)
	}
	if !state.approvalCapableSigner(statement.signers, memberId, statement.timeMs) {
		return fmt.Errorf("%w: a key revokes only by its member's consented, approval-capable device", ErrConfigAuthority)
	}
	return nil
}

// A KeyRevoke's effect: the key revoked here unless it was already.
func configApplyKeyRevoke(next *configStateBuilder, statement *configStatement) error {
	key := next.keyForWrite(statement.body.(*protocol.KeyRevoke).GetKeyId())
	if key == nil {
		return fmt.Errorf("%w: no such key", ErrConfigRule)
	}
	if key.GetRevokedAt() == 0 {
		key.RevokedAt = statement.n
	}
	return nil
}

// Whether a statement's signer is a device whose admission says that it runs in a browser (Browsers, §7.9).
func (self *ConfigState) browserSigner(signer ConfigSigner) bool {
	return signer.Kind == ConfigSignerSidecar && self.browser(signer.SidecarId)
}

// Whether the sidecar's admission says that it runs in a browser.
func (self *ConfigState) browser(sidecarId Id) bool {
	return self.sidecars[sidecarId].GetCapabilities()&configCapabilityBrowser != 0
}

// The presence keys the sidecar registered that are live at timeMs, by key_id: not revoked, not void and before their
// not_after (§7.9's presence row).
func (self *ConfigState) livePresenceKeysAt(sidecarId Id, timeMs int64) []*bridge.KeyRow {
	live := []*bridge.KeyRow{}
	for _, key := range self.keys {
		if key.GetPurpose() != bridge.KeyPurpose_KEY_PURPOSE_PRESENCE || !bytes.Equal(key.GetSigner(), sidecarId.Bytes()) ||
			key.GetRevokedAt() != 0 || key.GetNotAfter() <= timeMs || self.CascadeVoids(key.GetSigner(), key.GetAt()) {
			continue
		}
		live = append(live, key)
	}
	slices.SortFunc(live, func(a *bridge.KeyRow, b *bridge.KeyRow) int {
		return bytes.Compare(a.GetKeyId(), b.GetKeyId())
	})
	return live
}

// The presence keys the sidecar registered that are live at this state, by key_id: what a device's act countersigns
// with, and what SidecarAuthority.LiveKeys answers. The caller must not change them.
func (self *ConfigState) LiveKeys(sidecarId Id) []*bridge.KeyRow {
	return self.livePresenceKeysAt(sidecarId, self.timeMs)
}

// The member's keys of purpose that are live at this state, by key_id: not revoked, not void and before their
// not_after, whichever of the member's devices registered each. What ur keys ls lists of a member's sshsig keys. The
// caller must not change them.
func (self *ConfigState) LiveMemberKeys(memberId Id, purpose bridge.KeyPurpose) []*bridge.KeyRow {
	live := []*bridge.KeyRow{}
	for _, key := range self.keys {
		if key.GetPurpose() != purpose || !bytes.Equal(key.GetMemberId(), memberId.Bytes()) || key.GetRevokedAt() != 0 ||
			key.GetNotAfter() <= self.timeMs || self.CascadeVoids(key.GetSigner(), key.GetAt()) {
			continue
		}
		live = append(live, key)
	}
	slices.SortFunc(live, func(a *bridge.KeyRow, b *bridge.KeyRow) int {
		return bytes.Compare(a.GetKeyId(), b.GetKeyId())
	})
	return live
}

// Whether an sshsig key of alg rests on a 256-bit curve alone (§2.6's Algorithms; owner decision 821): an
// ssh-ed25519 key's SSHSIG does, which wherever the key is shown says so. An ssh-rsa key's and the composite's do not.
func SshKeyRestsOn256BitCurve(alg bridge.KeyAlg) bool {
	return alg == bridge.KeyAlg_KEY_ALG_SSH_ED25519
}

// An sshsig key's algorithm and public_key in a form the file header names, or why not.
func checkSshsigKey(alg bridge.KeyAlg, publicKey []byte) error {
	switch alg {
	case bridge.KeyAlg_KEY_ALG_SSH_ED25519:
		if len(publicKey) != ed25519.PublicKeySize {
			return fmt.Errorf("an ssh-ed25519 key of %d bytes", len(publicKey))
		}
		return nil
	case bridge.KeyAlg_KEY_ALG_SSH_RSA:
		bitCount, err := sshRsaModulusBitCount(publicKey)
		if err != nil {
			return err
		}
		if bitCount < SshRsaMinModulusBitCount || SshRsaMaxModulusBitCount < bitCount {
			return fmt.Errorf("an ssh-rsa key of %d bits, where an sshsig key takes %d to %d", bitCount, SshRsaMinModulusBitCount, SshRsaMaxModulusBitCount)
		}
		return nil
	case bridge.KeyAlg_KEY_ALG_SSH_MLDSA44_ED25519:
		return errors.New("an sshsig key of OpenSSH's ML-DSA-44 with Ed25519, whose key Go's crypto/ssh cannot read, so nothing here checks its form")
	}
	return fmt.Errorf("an sshsig key of algorithm %s", alg)
}

// An SSH wire blob's length-prefixed strings (RFC 4251 §5), all of it, or an error for any byte left over.
func sshWireStrings(blob []byte) ([][]byte, error) {
	fields := [][]byte{}
	for 0 < len(blob) {
		if len(blob) < 4 {
			return nil, errors.New("an SSH wire blob that ends inside a length")
		}
		length := binary.BigEndian.Uint32(blob)
		if uint64(len(blob)-4) < uint64(length) {
			return nil, errors.New("an SSH wire blob that ends inside a string")
		}
		fields = append(fields, blob[4:4+length])
		blob = blob[4+length:]
	}
	return fields, nil
}

// The modulus bit count of an ssh-rsa key's SSH wire blob, each mpint positive and minimal and the exponent one Go's
// crypto/ssh reads: odd, at least 3, at most 24 bits.
func sshRsaModulusBitCount(blob []byte) (int, error) {
	fields, err := sshWireStrings(blob)
	if err != nil {
		return 0, err
	}
	if len(fields) != 3 || string(fields[0]) != "ssh-rsa" {
		return 0, errors.New("an ssh-rsa key that is not string \"ssh-rsa\", mpint e and mpint n")
	}
	for _, mpint := range fields[1:] {
		// positive and minimal: a first byte with no sign bit, and a 0x00 first only before a byte that has one
		if len(mpint) == 0 || mpint[0]&0x80 != 0 || (mpint[0] == 0 && (len(mpint) == 1 || mpint[1]&0x80 == 0)) {
			return 0, errors.New("an ssh-rsa key whose mpint is not positive and minimal")
		}
	}
	exponent := new(big.Int).SetBytes(fields[1])
	if sshRsaMaxExponentBitCount < exponent.BitLen() || exponent.Int64() < 3 || exponent.Bit(0) == 0 {
		return 0, errors.New("an ssh-rsa key's exponent")
	}
	return new(big.Int).SetBytes(fields[2]).BitLen(), nil
}
