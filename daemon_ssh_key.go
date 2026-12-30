//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// A member's SSH signing keys in the daemon, ur keys add-ssh's half (§16.6's register and remove rows; owner decision
// 821; §2.6's Algorithms): keys of purpose sshsig, which sign an SSHSIG and nothing the log or any gate reads as a
// decision.
//
//	read      ParseSshSigningKey: one OpenSSH public key file, its one key line "type base64 [comment]" as Go's
//	          crypto/ssh reads it, of a type §16.6 takes: ssh-rsa of 3,072 bits or more, or ssh-ed25519, whose
//	          SSHSIG rests on a 256-bit curve alone, which whatever shows the key says (SshKeyRestsOn256BitCurve).
//	          OpenSSH's ML-DSA-44 with Ed25519 composite is refused with ErrSshKeyUnreadable, saying that Go's
//	          crypto/ssh cannot read it, as the x/crypto this module pins cannot (it reads ssh-mldsa-44, -65 and -87
//	          alone). Any other type, a certificate, a security key's sk- type, an ssh-rsa key under 3,072 bits,
//	          a file of no key or of more than one, and a private key file are refused with ErrSshKeyRefused, the
//	          last before its text is read further: the private key never reaches ur. key_id is SHA-256 of the
//	          key's SSH wire blob, the hash its SHA256 fingerprint shows
//	register  RegisterSshKey: on the person's confirmation alone (ur keys add-ssh on /dev/tty), never from MCP or a
//	          hook, this sidecar, a consented, approval-capable device of its member, signs
//	          KeyRegister{alg, purpose: sshsig} as an act, countersigned where §7.9's presence row covers it (a live
//	          presence key this device registered), from the file's text read again here, never the caller's parse
//	list      SshKeys: the member's live sshsig keys, each with its fingerprint, registering device and position;
//	          RevokePresenceKey revokes one on the same confirmation, with no presence key of its own asked
//
// Nothing here holds a private key, so nothing calls testHookSecret. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The most an SSH public key file ur keys add-ssh reads may hold: one key line, an ssh-rsa key of 16,384 bits taking
// under 3 KiB. A bound on the read, not of any signed form.
const SshKeyFileMaxByteCount = 16 * 1024

var (
	// An SSH key file whose key ur keys add-ssh registers as no sshsig key (the file header's read row).
	ErrSshKeyRefused = errors.New("not an SSH signing key this member's keys take")
	// OpenSSH's ML-DSA-44 with Ed25519 composite, which Go's crypto/ssh cannot read, so nothing here registers it.
	ErrSshKeyUnreadable = errors.New("an SSH key Go's crypto/ssh cannot read")
)

// One SSH signing key as its public key file gives it, in KeyRegister's form.
type SshSigningKey struct {
	// SHA-256 of the key's SSH wire blob.
	KeyId []byte
	// ssh-rsa or ssh-ed25519.
	Alg bridge.KeyAlg
	// KeyRegister.public_key: an ssh-ed25519 key's 32 bytes, an ssh-rsa key's SSH wire blob.
	PublicKey []byte
	// "SHA256:" and the unpadded base64 of KeyId, as ssh-keygen -l prints it.
	Fingerprint string
	// An ssh-rsa key's modulus bits; 256 for ssh-ed25519, its curve's.
	BitCount int
	// The key line's comment, which nothing signs.
	Comment string
}

// Whether the key's SSHSIG rests on a 256-bit curve alone (§2.6): an ssh-ed25519 key's.
func (self *SshSigningKey) RestsOn256BitCurve() bool {
	return SshKeyRestsOn256BitCurve(self.Alg)
}

// Reads file as one OpenSSH public key file (the file header's read row).
func ParseSshSigningKey(file []byte) (*SshSigningKey, error) {
	if SshKeyFileMaxByteCount < len(file) {
		return nil, fmt.Errorf("%w: a file of %d bytes, more than one public key's", ErrSshKeyRefused, len(file))
	}
	if bytes.Contains(file, []byte("PRIVATE KEY")) {
		return nil, fmt.Errorf("%w: a private key file; give its public key file (.pub), since the private key never reaches ur", ErrSshKeyRefused)
	}
	lines := []string{}
	for _, line := range strings.Split(string(file), "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			lines = append(lines, line)
		}
	}
	if len(lines) != 1 {
		return nil, fmt.Errorf("%w: a file of %d keys, where one public key is read", ErrSshKeyRefused, len(lines))
	}
	fields := strings.Fields(lines[0])
	if len(fields) < 2 {
		return nil, fmt.Errorf("%w: a line that is not \"type base64 [comment]\"", ErrSshKeyRefused)
	}
	keyType, comment := fields[0], strings.Join(fields[2:], " ")
	blob, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil {
		return nil, fmt.Errorf("%w: a key that is not base64", ErrSshKeyRefused)
	}
	if lowered := strings.ToLower(keyType); strings.Contains(lowered, "mldsa") && strings.Contains(lowered, "ed25519") {
		// OpenSSH's composite: what Go's crypto/ssh answers says why it is not read
		reason := "it reads no such key"
		if _, err := ssh.ParsePublicKey(blob); err != nil {
			reason = err.Error()
		}
		return nil, fmt.Errorf(
			"%w: %s is OpenSSH's ML-DSA-44 with Ed25519 key, which Go's crypto/ssh cannot read (%s), so ur cannot register it; use an ssh-rsa key of %d bits or more, or ssh-ed25519",
			ErrSshKeyUnreadable, keyType, reason, SshRsaMinModulusBitCount,
		)
	}
	publicKey, err := ssh.ParsePublicKey(blob)
	if err != nil {
		return nil, fmt.Errorf("%w: a %s key Go's crypto/ssh does not read: %w", ErrSshKeyRefused, keyType, err)
	}
	if publicKey.Type() != keyType {
		return nil, fmt.Errorf("%w: a line of type %s holding a %s key", ErrSshKeyRefused, keyType, publicKey.Type())
	}
	canonical := publicKey.Marshal()
	key := &SshSigningKey{Comment: comment}
	switch keyType {
	case ssh.KeyAlgoED25519:
		wire, err := sshWireStrings(canonical)
		if err != nil || len(wire) != 2 {
			return nil, fmt.Errorf("%w: an ssh-ed25519 key's blob", ErrSshKeyRefused)
		}
		key.Alg = bridge.KeyAlg_KEY_ALG_SSH_ED25519
		key.PublicKey = bytes.Clone(wire[1])
		key.BitCount = 256
	case ssh.KeyAlgoRSA:
		bitCount, err := sshRsaModulusBitCount(canonical)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrSshKeyRefused, err)
		}
		key.Alg = bridge.KeyAlg_KEY_ALG_SSH_RSA
		key.PublicKey = canonical
		key.BitCount = bitCount
	default:
		return nil, fmt.Errorf(
			"%w: a %s key, where a member's SSH signing key is ssh-rsa of %d bits or more, OpenSSH's ML-DSA-44 with Ed25519, or ssh-ed25519",
			ErrSshKeyRefused, keyType, SshRsaMinModulusBitCount,
		)
	}
	// the log's own rule, so what reads here registers there
	if err := checkSshsigKey(key.Alg, key.PublicKey); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSshKeyRefused, err)
	}
	keyId := sha256.Sum256(canonical)
	key.KeyId = keyId[:]
	key.Fingerprint = ssh.FingerprintSHA256(publicKey)
	return key, nil
}

// The SSH wire blob of a key KeyRegister holds as alg and publicKey: ssh-ed25519's built about its 32 bytes, ssh-rsa's
// as held. Nil for any other.
func sshKeyWireBlob(alg bridge.KeyAlg, publicKey []byte) []byte {
	switch alg {
	case bridge.KeyAlg_KEY_ALG_SSH_ED25519:
		blob := binary.BigEndian.AppendUint32(nil, uint32(len(ssh.KeyAlgoED25519)))
		blob = append(blob, ssh.KeyAlgoED25519...)
		blob = binary.BigEndian.AppendUint32(blob, uint32(len(publicKey)))
		return append(blob, publicKey...)
	case bridge.KeyAlg_KEY_ALG_SSH_RSA:
		return bytes.Clone(publicKey)
	}
	return nil
}

// One of the member's live sshsig keys, as ur keys ls and ur keys add-ssh show it.
type SidecarSshKey struct {
	KeyId []byte
	Alg   bridge.KeyAlg
	// "SHA256:..." of the key's SSH wire blob, as ssh-keygen -l prints it.
	Fingerprint string
	// The device that registered it, and the log position its KeyRegister landed at; 0 while it waits to land.
	RegisteringSidecarId Id
	Position             uint64
	NotAfter             time.Time
	// Whether its SSHSIG rests on a 256-bit curve alone (§2.6): an ssh-ed25519 key's, which every line showing it says.
	RestsOn256BitCurve bool
}

// What reads the member's keys of a purpose: ConfigAuthority, the daemon's authority. An authority that cannot, a
// test's, lists no sshsig key.
type sidecarMemberKeys interface {
	LiveMemberKeys(memberId Id, purpose bridge.KeyPurpose) []*bridge.KeyRow
}

// The member's live sshsig keys, by key_id.
func (self *Sidecar) SshKeys() ([]*SidecarSshKey, error) {
	authority, _, own, err := self.presenceStanding()
	if err != nil {
		return nil, err
	}
	keys := []*SidecarSshKey{}
	memberKeys, ok := authority.(sidecarMemberKeys)
	if !ok {
		return keys, nil
	}
	for _, row := range memberKeys.LiveMemberKeys(own.MemberId, bridge.KeyPurpose_KEY_PURPOSE_SSHSIG) {
		signerId, err := IdFromBytes(row.GetSigner())
		if err != nil {
			continue
		}
		keyId := sha256.Sum256(sshKeyWireBlob(row.GetAlg(), row.GetPublicKey()))
		keys = append(keys, &SidecarSshKey{
			KeyId:                bytes.Clone(row.GetKeyId()),
			Alg:                  row.GetAlg(),
			Fingerprint:          "SHA256:" + base64.RawStdEncoding.EncodeToString(keyId[:]),
			RegisteringSidecarId: signerId,
			Position:             row.GetAt(),
			NotAfter:             time.UnixMilli(row.GetNotAfter()),
			RestsOn256BitCurve:   SshKeyRestsOn256BitCurve(row.GetAlg()),
		})
	}
	return keys, nil
}

// §16.6's register row for an SSH signing key: publicKeyFile read again here (ParseSshSigningKey), and on the
// person's confirmation alone, a KeyRegister{alg, purpose: sshsig} of this sidecar's member signed as an act,
// countersigned by check where the log covers it. Answers the key as ur keys ls shows it, its position 0 until it
// lands.
func (self *Sidecar) RegisterSshKey(ctx context.Context, publicKeyFile []byte, origin SidecarActOrigin, check SidecarPresenceCheck) (*SidecarSshKey, error) {
	if origin != SidecarActConfirmed {
		return nil, ErrSidecarActMode
	}
	key, err := ParseSshSigningKey(publicKeyFile)
	if err != nil {
		return nil, err
	}
	_, identity, own, err := self.presenceStanding()
	if err != nil {
		return nil, err
	}
	act, err := self.newAct(origin)
	if err != nil {
		return nil, err
	}
	notAfter := time.UnixMilli(self.clock.Now().Add(self.settings.Mcp.SshSigningKeyLifetime).UnixMilli())
	register := &protocol.KeyRegister{
		MemberId:  own.MemberId.Bytes(),
		KeyId:     bytes.Clone(key.KeyId),
		Alg:       key.Alg,
		PublicKey: bytes.Clone(key.PublicKey),
		Purpose:   bridge.KeyPurpose_KEY_PURPOSE_SSHSIG,
		NotAfter:  notAfter.UnixMilli(),
	}
	if err := act.Add(bridge.SignedType_SIGNED_KEY_REGISTER, register); err != nil {
		return nil, err
	}
	pins, err := act.Run(ctx, check)
	if err != nil && !errors.Is(err, ErrSidecarActPending) {
		return nil, err
	}
	self.followAct(ctx, pins)
	registered := &SidecarSshKey{
		KeyId:                bytes.Clone(key.KeyId),
		Alg:                  key.Alg,
		Fingerprint:          key.Fingerprint,
		RegisteringSidecarId: identity.SidecarId,
		NotAfter:             notAfter,
		RestsOn256BitCurve:   key.RestsOn256BitCurve(),
	}
	if 0 < len(pins) && pins[0] != nil {
		registered.Position = pins[0].GetVersion()
	}
	return registered, err
}
