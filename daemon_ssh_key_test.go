//go:build !js && !ios && !android && !sdk_mobile_bind

// sig-presence's SSH signing keys in the daemon (§16.6's register and remove rows; owner decision 821; §2.6):
// ParseSshSigningKey takes ssh-rsa of 3,072 bits or more and ssh-ed25519, whose SSHSIG rests on a 256-bit curve,
// refuses OpenSSH's ML-DSA-44 with Ed25519 composite saying that Go's crypto/ssh cannot read it, and refuses every
// other key, a short RSA key, a certificate, a security key's, a file of two keys and a private key; RegisterSshKey
// signs KeyRegister{alg, purpose: sshsig} on a confirmation alone, never from MCP or a hook, countersigned where the
// log covers it; SshKeys lists the member's keys, and RevokePresenceKey revokes one from a device that holds no
// presence key. Synthetic keys from fixed seeds and labels.

package sidecar

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A synthetic ssh-rsa public key of bitCount bits from label, never used to sign.
func testSshRsaPublicKey(t testing.TB, label string, bitCount int) ssh.PublicKey {
	t.Helper()
	publicKey, err := ssh.NewPublicKey(&rsa.PublicKey{N: testSshRsaModulus(label, bitCount), E: 65537})
	if err != nil {
		t.Fatal(err)
	}
	return publicKey
}

// A synthetic ssh-ed25519 public key from label.
func testSshEd25519PublicKey(t testing.TB, label string) ssh.PublicKey {
	t.Helper()
	seed := sha256.Sum256([]byte("sig-presence ssh ed25519 " + label))
	publicKey, err := ssh.NewPublicKey(ed25519.NewKeyFromSeed(seed[:]).Public())
	if err != nil {
		t.Fatal(err)
	}
	return publicKey
}

// A public key file of key, its line ending in comment.
func testSshKeyFile(key ssh.PublicKey, comment string) []byte {
	line := strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(key)), "\n")
	if comment != "" {
		line += " " + comment
	}
	return []byte(line + "\n")
}

// A key line of keyType over blob, as a file holds it.
func testSshKeyLine(keyType string, blob []byte) []byte {
	return []byte(keyType + " " + base64.StdEncoding.EncodeToString(blob) + " synthetic\n")
}

// ssh-rsa of 3,072 to 16,384 bits and ssh-ed25519 read in KeyRegister's form: key_id the SHA-256 of the key's SSH wire
// blob, its fingerprint ssh-keygen's, and an ssh-ed25519 key's SSHSIG resting on a 256-bit curve; comments, blank
// lines and a CRLF ending read too.
func TestParseSshSigningKeyTakesRsaAndEd25519(t *testing.T) {
	for _, bitCount := range []int{SshRsaMinModulusBitCount, 4096, SshRsaMaxModulusBitCount} {
		publicKey := testSshRsaPublicKey(t, "member", bitCount)
		key, err := ParseSshSigningKey(testSshKeyFile(publicKey, "member@laptop"))
		if err != nil {
			t.Fatalf("ssh-rsa of %d bits: %v", bitCount, err)
		}
		keyId := sha256.Sum256(publicKey.Marshal())
		if key.Alg != bridge.KeyAlg_KEY_ALG_SSH_RSA || !bytes.Equal(key.PublicKey, publicKey.Marshal()) || !bytes.Equal(key.KeyId, keyId[:]) ||
			key.Fingerprint != ssh.FingerprintSHA256(publicKey) || key.BitCount != bitCount || key.Comment != "member@laptop" ||
			key.RestsOn256BitCurve() {
			t.Errorf("ssh-rsa of %d bits: %+v", bitCount, key)
		}
		if err := checkSshsigKey(key.Alg, key.PublicKey); err != nil {
			t.Errorf("the log refuses ssh-rsa of %d bits: %v", bitCount, err)
		}
	}
	publicKey := testSshEd25519PublicKey(t, "member")
	keyId := sha256.Sum256(publicKey.Marshal())
	ed25519Key := []byte(publicKey.(ssh.CryptoPublicKey).CryptoPublicKey().(ed25519.PublicKey))
	files := map[string][]byte{
		"a .pub file":                  testSshKeyFile(publicKey, "member@laptop"),
		"comments and blank lines":     append([]byte("# the member's key\n\n"), testSshKeyFile(publicKey, "")...),
		"a CRLF ending and no comment": []byte(strings.TrimSpace(string(testSshKeyFile(publicKey, ""))) + "\r\n"),
	}
	for name, file := range files {
		key, err := ParseSshSigningKey(file)
		if err != nil {
			t.Fatalf("ssh-ed25519, %s: %v", name, err)
		}
		if key.Alg != bridge.KeyAlg_KEY_ALG_SSH_ED25519 || !bytes.Equal(key.PublicKey, ed25519Key) || !bytes.Equal(key.KeyId, keyId[:]) ||
			key.Fingerprint != ssh.FingerprintSHA256(publicKey) || key.BitCount != 256 || !key.RestsOn256BitCurve() {
			t.Errorf("ssh-ed25519, %s: %+v", name, key)
		}
		if !bytes.Equal(sshKeyWireBlob(key.Alg, key.PublicKey), publicKey.Marshal()) {
			t.Errorf("ssh-ed25519, %s: the wire blob built again differs", name)
		}
	}
}

// Every key §16.6 does not take is refused with ErrSshKeyRefused, the composite with ErrSshKeyUnreadable, saying that
// Go's crypto/ssh cannot read it, and a private key file saying that the private key never reaches ur.
func TestParseSshSigningKeyRefusesOthers(t *testing.T) {
	ed25519Key := testSshEd25519PublicKey(t, "refused")
	presenceKey := newTestPresenceKey(t, "an ecdsa ssh key", bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256)
	ecdsaKey, err := ssh.NewPublicKey(&presenceKey.privateKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	mlDsaSeed := sha256.Sum256([]byte("sig-presence ssh ml-dsa-44"))
	mlDsaPrivateKey, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), mlDsaSeed[:])
	if err != nil {
		t.Fatal(err)
	}
	mlDsaKey, err := ssh.NewPublicKey(mlDsaPrivateKey.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	certificate := &ssh.Certificate{Key: ed25519Key, CertType: ssh.UserCert, ValidPrincipals: []string{"member"}, ValidBefore: ssh.CertTimeInfinity}
	if err := certificate.SignCert(bytes.NewReader(make([]byte, 64)), signer); err != nil {
		t.Fatal(err)
	}
	securityKey := append(testSshWireString([]byte("sk-ssh-ed25519@openssh.com")), testSshWireString(bytes.Repeat([]byte{7}, 32))...)
	securityKey = append(securityKey, testSshWireString([]byte("ssh:"))...)
	composite := append(testSshWireString([]byte("ssh-mldsa44-ed25519@openssh.com")), testSshWireString(bytes.Repeat([]byte{7}, 32+1312))...)
	cases := []struct {
		name string
		file []byte
		want error
		says string
	}{
		{name: "ssh-rsa of 3,071 bits", file: testSshKeyFile(testSshRsaPublicKey(t, "short", SshRsaMinModulusBitCount-1), ""), want: ErrSshKeyRefused, says: "3071 bits"},
		{name: "ssh-rsa of 2,048 bits", file: testSshKeyFile(testSshRsaPublicKey(t, "short", 2048), ""), want: ErrSshKeyRefused, says: "2048 bits"},
		{name: "ssh-rsa of 16,385 bits", file: testSshKeyFile(testSshRsaPublicKey(t, "long", SshRsaMaxModulusBitCount+1), ""), want: ErrSshKeyRefused, says: "ssh-rsa"},
		{name: "ecdsa-sha2-nistp256", file: testSshKeyFile(ecdsaKey, ""), want: ErrSshKeyRefused, says: "ecdsa-sha2-nistp256"},
		{name: "ssh-mldsa-44 alone", file: testSshKeyFile(mlDsaKey, ""), want: ErrSshKeyRefused, says: ssh.KeyAlgoMLDSA44},
		{name: "an ssh-ed25519 certificate", file: testSshKeyFile(certificate, ""), want: ErrSshKeyRefused, says: "cert"},
		{name: "a security key's ssh-ed25519", file: testSshKeyLine("sk-ssh-ed25519@openssh.com", securityKey), want: ErrSshKeyRefused, says: "sk-ssh-ed25519"},
		{name: "OpenSSH's ML-DSA-44 with Ed25519", file: testSshKeyLine("ssh-mldsa44-ed25519@openssh.com", composite), want: ErrSshKeyUnreadable, says: "Go's crypto/ssh cannot read"},
		{name: "two keys", file: append(testSshKeyFile(ed25519Key, "one"), testSshKeyFile(ed25519Key, "two")...), want: ErrSshKeyRefused, says: "2 keys"},
		{name: "no key", file: []byte("# nothing here\n\n"), want: ErrSshKeyRefused, says: "0 keys"},
		{name: "a private key", file: []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----\n"), want: ErrSshKeyRefused, says: "never reaches ur"},
		{name: "a type that is not its blob's", file: testSshKeyLine("ssh-rsa", ed25519Key.Marshal()), want: ErrSshKeyRefused, says: "ssh-rsa"},
		{name: "a key that is not base64", file: []byte("ssh-ed25519 not*base64 synthetic\n"), want: ErrSshKeyRefused, says: "base64"},
		{name: "a type alone", file: []byte("ssh-ed25519\n"), want: ErrSshKeyRefused, says: "type base64"},
		{name: "a file past the bound", file: bytes.Repeat([]byte("#"), SshKeyFileMaxByteCount+1), want: ErrSshKeyRefused, says: "bytes"},
	}
	for _, c := range cases {
		key, err := ParseSshSigningKey(c.file)
		if key != nil || !errors.Is(err, c.want) || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %v, want %v saying %q", c.name, err, c.want, c.says)
		}
	}
}

// The authority of the presence world, with the member's sshsig keys as §7.9's state keeps them.
type testSshKeysAuthority struct {
	*testPresenceAuthority
	memberKeysLock sync.Mutex
	memberKeys     map[Id][]*bridge.KeyRow
}

func (self *testSshKeysAuthority) LiveMemberKeys(memberId Id, purpose bridge.KeyPurpose) []*bridge.KeyRow {
	self.memberKeysLock.Lock()
	defer self.memberKeysLock.Unlock()
	keys := []*bridge.KeyRow{}
	for _, key := range self.memberKeys[memberId] {
		if key.GetPurpose() == purpose {
			keys = append(keys, proto.Clone(key).(*bridge.KeyRow))
		}
	}
	return keys
}

// The presence world's sidecar under an authority that lists the member's sshsig keys.
func newTestSshKeysWorld(t *testing.T) (*testPresenceWorld, *testSshKeysAuthority) {
	t.Helper()
	world := newTestPresenceWorld(t, bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256)
	authority := &testSshKeysAuthority{testPresenceAuthority: world.authority, memberKeys: map[Id][]*bridge.KeyRow{}}
	t.Cleanup(world.sidecar.InstallAuthority(authority))
	return world, authority
}

// The statement posted at index, a KeyRegister, as signed and as its body reads.
func testPostedKeyRegister(t *testing.T, world *testPresenceWorld, index int) (*bridge.Signed, *protocol.KeyRegister) {
	t.Helper()
	posted := postedStatements(t, world.sidecar)
	if len(posted) <= index || posted[index].GetType() != uint32(bridge.SignedType_SIGNED_KEY_REGISTER) {
		t.Fatalf("%d statements posted", len(posted))
	}
	register := &protocol.KeyRegister{}
	if err := proto.Unmarshal(posted[index].GetBody(), register); err != nil {
		t.Fatal(err)
	}
	return posted[index], register
}

// §16.6's register row for an SSH key: refused from MCP, a hook or an unconfirmed call and for a key file §16.6 does
// not take, nothing signed; on a confirmation alone, a first key's KeyRegister{alg, purpose: sshsig} under the
// identity key, its member, key form and not_after, no proof and no countersignature, answered with its fingerprint
// and, for ssh-ed25519, that its SSHSIG rests on a 256-bit curve; from a device with a live presence key, refused with
// no check and countersigned with the daemon's prompt.
func TestRegisterSshKeyOnAConfirmationAlone(t *testing.T) {
	world, _ := newTestSshKeysWorld(t)
	ed25519File := testSshKeyFile(testSshEd25519PublicKey(t, "register"), "member@laptop")
	for _, origin := range []SidecarActOrigin{SidecarActMcp, SidecarActHook, SidecarActUnconfirmed} {
		if _, err := world.sidecar.RegisterSshKey(t.Context(), ed25519File, origin, nil); !errors.Is(err, ErrSidecarActMode) {
			t.Errorf("origin %d: %v", origin, err)
		}
	}
	composite := testSshKeyLine("ssh-mldsa44-ed25519@openssh.com", append(testSshWireString([]byte("ssh-mldsa44-ed25519@openssh.com")), testSshWireString(make([]byte, 32+1312))...))
	if _, err := world.sidecar.RegisterSshKey(t.Context(), composite, SidecarActConfirmed, nil); !errors.Is(err, ErrSshKeyUnreadable) {
		t.Errorf("the composite: %v", err)
	}
	if posted := postedStatements(t, world.sidecar); len(posted) != 0 {
		t.Fatalf("%d statements posted before a key was taken", len(posted))
	}

	parsed, err := ParseSshSigningKey(ed25519File)
	if err != nil {
		t.Fatal(err)
	}
	key, err := world.sidecar.RegisterSshKey(t.Context(), ed25519File, SidecarActConfirmed, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(key.KeyId, parsed.KeyId) || key.Alg != bridge.KeyAlg_KEY_ALG_SSH_ED25519 || key.Fingerprint != parsed.Fingerprint ||
		!key.RestsOn256BitCurve || key.RegisteringSidecarId != world.sidecarId {
		t.Errorf("the registered key: %+v", key)
	}
	signed, register := testPostedKeyRegister(t, world, 0)
	wantNotAfter := world.sidecar.clock.Now().Add(world.sidecar.settings.Mcp.SshSigningKeyLifetime).UnixMilli()
	if !bytes.Equal(register.GetMemberId(), world.memberId.Bytes()) || !bytes.Equal(register.GetKeyId(), parsed.KeyId) ||
		register.GetAlg() != bridge.KeyAlg_KEY_ALG_SSH_ED25519 || !bytes.Equal(register.GetPublicKey(), parsed.PublicKey) ||
		register.GetPurpose() != bridge.KeyPurpose_KEY_PURPOSE_SSHSIG || register.GetNotAfter() != wantNotAfter ||
		len(register.GetKeySignature()) != 0 || register.GetKeyWebauthn() != nil || len(register.GetAttestation()) != 0 {
		t.Errorf("the KeyRegister: %+v", register)
	}
	if !key.NotAfter.Equal(time.UnixMilli(wantNotAfter)) {
		t.Errorf("the key's not_after %s", key.NotAfter)
	}
	if signed.GetWebauthn() != nil {
		t.Error("a first key's registration is countersigned")
	}
	identityKey := world.sidecar.currentIdentity().IdentityPublicKey
	if err := bridge.VerifySigned(signed, bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_KEY_REGISTER, bridge.SignedKeyAlgSigning, identityKey); err != nil {
		t.Errorf("the KeyRegister does not verify under the identity key: %v", err)
	}

	// a device with a live presence key of its own: the act is covered
	world.liveKey(world.sidecarId)
	rsaFile := testSshKeyFile(testSshRsaPublicKey(t, "register", SshRsaMinModulusBitCount), "")
	if _, err := world.sidecar.RegisterSshKey(t.Context(), rsaFile, SidecarActConfirmed, nil); !errors.Is(err, ErrSidecarActPresence) {
		t.Errorf("a covered registration with no check: %v", err)
	}
	if posted := postedStatements(t, world.sidecar); len(posted) != 1 {
		t.Fatalf("%d statements posted", len(posted))
	}
	key, err = world.sidecar.RegisterSshKey(t.Context(), rsaFile, SidecarActConfirmed, NewPresencePrompt(world.sidecar, world.provider))
	if err != nil {
		t.Fatal(err)
	}
	if key.Alg != bridge.KeyAlg_KEY_ALG_SSH_RSA || key.RestsOn256BitCurve {
		t.Errorf("the ssh-rsa key: %+v", key)
	}
	signed, register = testPostedKeyRegister(t, world, 1)
	if signed.GetWebauthn() == nil || register.GetAlg() != bridge.KeyAlg_KEY_ALG_SSH_RSA || checkSshsigKey(register.GetAlg(), register.GetPublicKey()) != nil {
		t.Errorf("a covered registration: countersigned %v, %+v", signed.GetWebauthn() != nil, register)
	}
}

// SshKeys lists the member's live sshsig keys with their fingerprints, an ssh-ed25519 key's resting on a 256-bit curve;
// ur keys rm revokes one from a device that holds no presence key of its own, which a presence key's removal still
// needs.
func TestSshKeysListAndRemove(t *testing.T) {
	world, authority := newTestSshKeysWorld(t)
	ed25519Key, err := ParseSshSigningKey(testSshKeyFile(testSshEd25519PublicKey(t, "listed"), ""))
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := ParseSshSigningKey(testSshKeyFile(testSshRsaPublicKey(t, "listed", 4096), ""))
	if err != nil {
		t.Fatal(err)
	}
	notAfter := world.sidecar.clock.Now().Add(time.Hour).UnixMilli()
	authority.memberKeysLock.Lock()
	for _, key := range []*SshSigningKey{ed25519Key, rsaKey} {
		authority.memberKeys[world.memberId] = append(authority.memberKeys[world.memberId], &bridge.KeyRow{
			KeyId: key.KeyId, MemberId: world.memberId.Bytes(), Alg: key.Alg, PublicKey: key.PublicKey,
			Purpose: bridge.KeyPurpose_KEY_PURPOSE_SSHSIG, Signer: world.otherId.Bytes(), At: 5, NotAfter: notAfter,
		})
	}
	authority.memberKeysLock.Unlock()
	keys, err := world.sidecar.SshKeys()
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 2 {
		t.Fatalf("%d keys", len(keys))
	}
	for i, want := range []*SshSigningKey{ed25519Key, rsaKey} {
		if !bytes.Equal(keys[i].KeyId, want.KeyId) || keys[i].Alg != want.Alg || keys[i].Fingerprint != want.Fingerprint ||
			keys[i].RestsOn256BitCurve != want.RestsOn256BitCurve() || keys[i].RegisteringSidecarId != world.otherId || keys[i].Position != 5 {
			t.Errorf("key %d: %+v", i, keys[i])
		}
	}
	if err := world.sidecar.RevokePresenceKey(t.Context(), rsaKey.KeyId, nil, SidecarActConfirmed, nil); err != nil {
		t.Fatalf("an SSH key's removal: %v", err)
	}
	posted := postedStatements(t, world.sidecar)
	revoke := &protocol.KeyRevoke{}
	if len(posted) != 1 || proto.Unmarshal(posted[0].GetBody(), revoke) != nil || !bytes.Equal(revoke.GetKeyId(), rsaKey.KeyId) {
		t.Fatalf("the KeyRevoke: %d posted", len(posted))
	}
	presenceKeyId := world.liveKey(world.otherId)
	if err := world.sidecar.RevokePresenceKey(t.Context(), presenceKeyId, nil, SidecarActConfirmed, nil); !errors.Is(err, ErrSidecarApprovalNotEligible) {
		t.Errorf("a presence key's removal from a device with none of its own: %v", err)
	}
	if err := world.sidecar.RevokePresenceKey(t.Context(), rsaKey.KeyId, nil, SidecarActMcp, nil); !errors.Is(err, ErrSidecarActMode) {
		t.Errorf("an SSH key's removal from MCP: %v", err)
	}
}

// A member's SSH key is in the list they read right after they register it, and out of it right after they remove it,
// on a device whose log follows another device's store: each act answers once this device's own log holds its entry,
// since the entry's position alone would let the next ur keys ls miss it.
func TestSshKeyActsAnswerOnceThisDevicesLogHoldsThem(t *testing.T) {
	device, net, client, transport := newTestSshRegistration(t)
	transport.followsLater = true
	client.wake = make(chan struct{}, 1)
	client.stopped = NewMonitorValue[*ConfigForkError](nil)
	client.position = NewMonitorValue(client.Pin().GetVersion())
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	// runs act, which must wait for the follower, brings the entry, and lists the keys once act answers
	keysAfter := func(what string, act func() error) []*SidecarSshKey {
		t.Helper()
		acted := make(chan error, 1)
		go func() { acted <- act() }()
		select {
		case <-client.wake:
		case err := <-acted:
			t.Fatalf("%s answered before this device's log held it: %v", what, err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		if err := transport.publish(); err != nil {
			t.Fatal(err)
		}
		client.position.Set(net.log.Pin().GetVersion())
		select {
		case err := <-acted:
			if err != nil {
				t.Fatalf("%s: %v", what, err)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		keys, err := device.SshKeys()
		if err != nil {
			t.Fatal(err)
		}
		return keys
	}
	file := testSshKeyFile(testSshEd25519PublicKey(t, "listed at once"), "member@laptop")
	var key *SidecarSshKey
	keys := keysAfter("the registration", func() (err error) {
		key, err = device.RegisterSshKey(ctx, file, SidecarActConfirmed, nil)
		return err
	})
	if len(keys) != 1 || !bytes.Equal(keys[0].KeyId, key.KeyId) || keys[0].Position != key.Position {
		t.Fatalf("the keys after the registration of %x: %+v", key.KeyId, keys)
	}
	if keys := keysAfter("the removal", func() error {
		return device.RevokePresenceKey(ctx, key.KeyId, nil, SidecarActConfirmed, nil)
	}); len(keys) != 0 {
		t.Fatalf("the keys after the removal: %+v", keys)
	}
	// a presence key's registration too, since the person's next act needs the device to know of the key
	var presenceKey *SidecarPresenceKey
	keysAfter("a presence key's registration", func() (err error) {
		presenceKey, err = device.RegisterPresenceKey(ctx, newTestPresenceProvider(t, bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256), SidecarActConfirmed, nil)
		return err
	})
	if live := client.State().LiveKeys(net.sponsorDevice.sidecarId); len(live) != 1 || !bytes.Equal(live[0].GetKeyId(), presenceKey.KeyId) {
		t.Fatalf("the presence keys after the registration of %x: %+v", presenceKey.KeyId, live)
	}

	// a store out of reach: the act landed, and answers within its bound
	device.settings.ActFollowTimeout = time.Millisecond
	if key, err := device.RegisterSshKey(ctx, testSshKeyFile(testSshEd25519PublicKey(t, "late"), "member@laptop"), SidecarActConfirmed, nil); err != nil || key.Position != net.log.Pin().GetVersion() {
		t.Fatalf("an act this device's log does not hold yet: %+v, %v", key, err)
	}
}
