// sig-presence's sshsig key forms at the log (§16.6's register row; owner decision 821; §2.6): an ssh-rsa key's SSH wire
// blob of 3,072 to 16,384 bits registers, and one shorter or longer, one whose mpints are not positive and minimal or
// whose exponent Go's crypto/ssh would not read, and one with a byte after its modulus are refused; OpenSSH's ML-DSA-44
// with Ed25519 composite is refused, its form read by nothing here; an ssh-ed25519 key rests on a 256-bit curve and
// the others do not. The wire blobs are built by hand, so this runs on every leg the rule does. Synthetic keys.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One SSH wire string.
func testSshWireString(field []byte) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(field))), field...)
}

// A synthetic modulus of exactly bitCount bits from label, odd: one no one factored, never used to sign.
func testSshRsaModulus(label string, bitCount int) *big.Int {
	expanded := []byte{}
	for counter := 0; len(expanded) < (bitCount+7)/8; counter += 1 {
		block := sha256.Sum256(fmt.Appendf(nil, "sig-presence ssh rsa %s %d", label, counter))
		expanded = append(expanded, block[:]...)
	}
	modulus := new(big.Int).SetBytes(expanded[:(bitCount+7)/8])
	for bit := bitCount; bit < modulus.BitLen(); bit += 1 {
		modulus.SetBit(modulus, bit, 0)
	}
	modulus.SetBit(modulus, bitCount-1, 1)
	modulus.SetBit(modulus, 0, 1)
	return modulus
}

// An mpint as RFC 4251 §5 writes a positive integer: minimal, with a 0x00 before a first byte whose high bit is set.
func testSshMpint(value *big.Int) []byte {
	encoded := value.Bytes()
	if 0 < len(encoded) && encoded[0]&0x80 != 0 {
		encoded = append([]byte{0}, encoded...)
	}
	return encoded
}

// An ssh-rsa key's SSH wire blob of e and n.
func testSshRsaBlob(exponent []byte, modulus []byte) []byte {
	blob := testSshWireString([]byte("ssh-rsa"))
	blob = append(blob, testSshWireString(exponent)...)
	return append(blob, testSshWireString(modulus)...)
}

// The form each sshsig algorithm takes, alone of the log.
func TestCheckSshsigKeyTakesOwnerDecision821sForms(t *testing.T) {
	e := testSshMpint(big.NewInt(65537))
	rsaOf := func(bitCount int) []byte {
		return testSshRsaBlob(e, testSshMpint(testSshRsaModulus("form", bitCount)))
	}
	for _, bitCount := range []int{SshRsaMinModulusBitCount, 4096, SshRsaMaxModulusBitCount} {
		if err := checkSshsigKey(bridge.KeyAlg_KEY_ALG_SSH_RSA, rsaOf(bitCount)); err != nil {
			t.Errorf("ssh-rsa of %d bits: %v", bitCount, err)
		}
		if bits, err := sshRsaModulusBitCount(rsaOf(bitCount)); err != nil || bits != bitCount {
			t.Errorf("ssh-rsa of %d bits reads as %d, %v", bitCount, bits, err)
		}
	}
	if err := checkSshsigKey(bridge.KeyAlg_KEY_ALG_SSH_ED25519, bytes.Repeat([]byte{7}, 32)); err != nil {
		t.Errorf("ssh-ed25519: %v", err)
	}
	modulus := testSshMpint(testSshRsaModulus("form", SshRsaMinModulusBitCount))
	refused := map[string]struct {
		alg       bridge.KeyAlg
		publicKey []byte
	}{
		"ssh-rsa of 2,048 bits":               {alg: bridge.KeyAlg_KEY_ALG_SSH_RSA, publicKey: rsaOf(2048)},
		"ssh-rsa of 3,071 bits":               {alg: bridge.KeyAlg_KEY_ALG_SSH_RSA, publicKey: rsaOf(SshRsaMinModulusBitCount - 1)},
		"ssh-rsa of 16,385 bits":              {alg: bridge.KeyAlg_KEY_ALG_SSH_RSA, publicKey: rsaOf(SshRsaMaxModulusBitCount + 1)},
		"ssh-rsa with a byte after n":         {alg: bridge.KeyAlg_KEY_ALG_SSH_RSA, publicKey: append(rsaOf(SshRsaMinModulusBitCount), 0)},
		"ssh-rsa missing n":                   {alg: bridge.KeyAlg_KEY_ALG_SSH_RSA, publicKey: append(testSshWireString([]byte("ssh-rsa")), testSshWireString(e)...)},
		"ssh-rsa cut inside n":                {alg: bridge.KeyAlg_KEY_ALG_SSH_RSA, publicKey: rsaOf(SshRsaMinModulusBitCount)[:100]},
		"ssh-rsa named otherwise":             {alg: bridge.KeyAlg_KEY_ALG_SSH_RSA, publicKey: append(testSshWireString([]byte("ssh-rsb")), rsaOf(SshRsaMinModulusBitCount)[11:]...)},
		"ssh-rsa with a padded n":             {alg: bridge.KeyAlg_KEY_ALG_SSH_RSA, publicKey: testSshRsaBlob(e, append([]byte{0, 0}, modulus...))},
		"ssh-rsa with a negative n":           {alg: bridge.KeyAlg_KEY_ALG_SSH_RSA, publicKey: testSshRsaBlob(e, modulus[1:])},
		"ssh-rsa with an even e":              {alg: bridge.KeyAlg_KEY_ALG_SSH_RSA, publicKey: testSshRsaBlob([]byte{0x01, 0x00, 0x00}, modulus)},
		"ssh-rsa with e of 1":                 {alg: bridge.KeyAlg_KEY_ALG_SSH_RSA, publicKey: testSshRsaBlob([]byte{0x01}, modulus)},
		"ssh-rsa with e of 25 bits":           {alg: bridge.KeyAlg_KEY_ALG_SSH_RSA, publicKey: testSshRsaBlob([]byte{0x01, 0x00, 0x00, 0x01}, modulus)},
		"ssh-ed25519 of 33 bytes":             {alg: bridge.KeyAlg_KEY_ALG_SSH_ED25519, publicKey: bytes.Repeat([]byte{7}, 33)},
		"ssh-ed25519 as its wire blob":        {alg: bridge.KeyAlg_KEY_ALG_SSH_ED25519, publicKey: append(testSshWireString([]byte("ssh-ed25519")), testSshWireString(bytes.Repeat([]byte{7}, 32))...)},
		"OpenSSH's ML-DSA-44 with Ed25519":    {alg: bridge.KeyAlg_KEY_ALG_SSH_MLDSA44_ED25519, publicKey: bytes.Repeat([]byte{7}, 32+1312)},
		"a presence key's algorithm":          {alg: bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256, publicKey: bytes.Repeat([]byte{4}, 65)},
		"an algorithm this build cannot name": {alg: bridge.KeyAlg(99), publicKey: bytes.Repeat([]byte{7}, 32)},
	}
	for name, form := range refused {
		if err := checkSshsigKey(form.alg, form.publicKey); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
	for alg, rests := range map[bridge.KeyAlg]bool{
		bridge.KeyAlg_KEY_ALG_SSH_ED25519:         true,
		bridge.KeyAlg_KEY_ALG_SSH_RSA:             false,
		bridge.KeyAlg_KEY_ALG_SSH_MLDSA44_ED25519: false,
	} {
		if SshKeyRestsOn256BitCurve(alg) != rests {
			t.Errorf("%s rests on a 256-bit curve: %v", alg, !rests)
		}
	}
}

// On TEAM's log: a member's consented device registers an ssh-rsa key of 3,072 bits as an sshsig key, which
// LiveMemberKeys lists and no presence row holds; a shorter one, the composite and an ssh-rsa key carrying a proof are
// refused, and every reader agrees.
func TestAnSshsigKeyRegistersInItsForm(t *testing.T) {
	net := newTestConfigNet(t)
	member, laptop := net.consentedMember("m")
	notAfter := net.timeMs + 30*24*testConfigHourMs
	register := func(keyId string, alg bridge.KeyAlg, publicKey []byte, proof []byte) ConfigVerdict {
		body := testConfigMarshal(t, &protocol.KeyRegister{
			Header: net.header(), MemberId: member.Bytes(), KeyId: []byte(keyId), Alg: alg, PublicKey: publicKey,
			Purpose: bridge.KeyPurpose_KEY_PURPOSE_SSHSIG, NotAfter: notAfter, KeySignature: proof,
		})
		return net.push(net.makeEntry(bridge.AuthEntryKindStatement, net.signRaw(laptop, bridge.SignedType_SIGNED_KEY_REGISTER, body)))
	}
	e := testSshMpint(big.NewInt(65537))
	rsa3072 := testSshRsaBlob(e, testSshMpint(testSshRsaModulus("log", SshRsaMinModulusBitCount)))
	refusals := map[string]ConfigVerdict{
		"ssh-rsa of 2,048 bits":            register("short rsa", bridge.KeyAlg_KEY_ALG_SSH_RSA, testSshRsaBlob(e, testSshMpint(testSshRsaModulus("log", 2048))), nil),
		"OpenSSH's ML-DSA-44 with Ed25519": register("composite", bridge.KeyAlg_KEY_ALG_SSH_MLDSA44_ED25519, bytes.Repeat([]byte{7}, 32+1312), nil),
		"ssh-rsa with a proof":             register("rsa with a proof", bridge.KeyAlg_KEY_ALG_SSH_RSA, rsa3072, []byte("a proof no sshsig key carries")),
	}
	for name, verdict := range refusals {
		if verdict.Accepted() || !errors.Is(verdict.Refusal, ErrConfigRule) {
			t.Errorf("%s: %v", name, verdict.Refusal)
		}
	}
	if verdict := register("rsa", bridge.KeyAlg_KEY_ALG_SSH_RSA, rsa3072, nil); !verdict.Accepted() {
		t.Fatalf("ssh-rsa of 3,072 bits: %v", verdict.Refusal)
	}
	state := net.log.State()
	live := state.LiveMemberKeys(member, bridge.KeyPurpose_KEY_PURPOSE_SSHSIG)
	if len(live) != 1 || !bytes.Equal(live[0].GetKeyId(), []byte("rsa")) || !bytes.Equal(live[0].GetPublicKey(), rsa3072) ||
		live[0].GetAlg() != bridge.KeyAlg_KEY_ALG_SSH_RSA || !bytes.Equal(live[0].GetSigner(), laptop.sidecarId.Bytes()) {
		t.Errorf("the member's sshsig keys: %v", live)
	}
	if presence := state.LiveMemberKeys(member, bridge.KeyPurpose_KEY_PURPOSE_PRESENCE); len(presence) != 0 || len(state.LiveKeys(laptop.sidecarId)) != 0 {
		t.Error("an sshsig key is live as a presence key")
	}
	net.everyReaderAgrees()
}
