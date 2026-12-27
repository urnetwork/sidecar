// ur keys add-ssh's CLI cases (§16.6's register row; owner decision 821; §2.6): the key is read and shown by its
// fingerprint, an ssh-ed25519 key as resting on a 256-bit curve, and registered only on a yes on the terminal, nothing
// on a no or with no terminal; OpenSSH's ML-DSA-44 with Ed25519 composite, an RSA key under 3,072 bits and a private key
// file are refused before anything is asked or sent; ur keys ls lists the member's SSH keys; and keys.add_ssh is a
// Confirm method. Synthetic keys from fixed seeds and labels.

package cli

import (
	"context"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/urnetwork/sidecar"
)

// A daemon target hosting SSH keys, as a test sets them: a registration reads the file the call carries.
type testUrSshKeysTarget struct {
	testUrPresenceKeysTarget
	sshLock sync.Mutex
	// each registration's file, as the daemon received it
	sshFiles [][]byte
	sshList  []*sidecar.SidecarSshKey
	// a registration is signed, and its post's answer lost
	sshPending bool
}

func (self *testUrSshKeysTarget) sshKeys(network string) ([]*sidecar.SidecarSshKey, error) {
	self.sshLock.Lock()
	defer self.sshLock.Unlock()
	return self.sshList, nil
}

func (self *testUrSshKeysTarget) addSshKey(ctx context.Context, network string, call *sidecar.DaemonCall, publicKeyFile []byte) (*sidecar.SidecarSshKey, error) {
	time.Sleep(self.promptTime)
	key, err := sidecar.ParseSshSigningKey(publicKeyFile)
	if err != nil {
		return nil, err
	}
	self.sshLock.Lock()
	defer self.sshLock.Unlock()
	self.sshFiles = append(self.sshFiles, publicKeyFile)
	registered := &sidecar.SidecarSshKey{
		KeyId: key.KeyId, Alg: key.Alg, Fingerprint: key.Fingerprint, Position: 9, NotAfter: time.UnixMilli(1),
		RestsOn256BitCurve: key.RestsOn256BitCurve(),
	}
	if self.sshPending {
		registered.Position = 0
		return registered, sidecar.ErrSidecarActPending
	}
	self.sshList = append(self.sshList, registered)
	return registered, nil
}

func (self *testUrSshKeysTarget) registered() int {
	self.sshLock.Lock()
	defer self.sshLock.Unlock()
	return len(self.sshFiles)
}

// A public key file of key in a test directory, and its path.
func testUrSshKeyFile(t *testing.T, name string, line string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// A synthetic ssh-ed25519 key line from label.
func testUrSshEd25519Line(t *testing.T, label string) (string, ssh.PublicKey) {
	t.Helper()
	seed := sha256.Sum256([]byte("ur keys add-ssh " + label))
	publicKey, err := ssh.NewPublicKey(ed25519.NewKeyFromSeed(seed[:]).Public())
	if err != nil {
		t.Fatal(err)
	}
	return string(ssh.MarshalAuthorizedKey(publicKey)), publicKey
}

// A synthetic ssh-rsa key line of bitCount bits from label: a modulus no one factored, never used to sign.
func testUrSshRsaLine(t *testing.T, label string, bitCount int) string {
	t.Helper()
	expanded := []byte{}
	for counter := 0; len(expanded) < bitCount/8; counter += 1 {
		block := sha256.Sum256(fmt.Appendf(nil, "ur keys add-ssh rsa %s %d", label, counter))
		expanded = append(expanded, block[:]...)
	}
	modulus := new(big.Int).SetBytes(expanded[:bitCount/8])
	modulus.SetBit(modulus, bitCount-1, 1)
	modulus.SetBit(modulus, 0, 1)
	publicKey, err := ssh.NewPublicKey(&rsa.PublicKey{N: modulus, E: 65537})
	if err != nil {
		t.Fatal(err)
	}
	return string(ssh.MarshalAuthorizedKey(publicKey))
}

// One SSH wire string.
func testUrSshWireString(field []byte) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(field))), field...)
}

// A key that was signed is no failure where its post's answer was lost: ur says that it waits.
func TestKeysAddSshSaysThatASignedKeyWaits(t *testing.T) {
	target := &testUrSshKeysTarget{sshPending: true}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
	line, publicKey := testUrSshEd25519Line(t, "waits")
	code := cli.main(t.Context(), []string{"ur", "keys", "add-ssh", testUrSshKeyFile(t, "id_ed25519.pub", line)})
	if code != urExitOk || !strings.Contains(stdout.String(), ssh.FingerprintSHA256(publicKey)+"; the network has not taken its registration yet") || strings.Contains(stdout.String(), " registered, ") {
		t.Errorf("exit %d: %q, %q", code, stdout.String(), stderr.String())
	}
}

// The person may take longer at the prompt that approves the key than a call takes.
func TestKeysAddSshWaitsForThePersonAtThePrompt(t *testing.T) {
	target := &testUrSshKeysTarget{}
	target.promptTime = 2 * time.Second
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	cli.settings.CallTimeout = time.Second
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
	line, _ := testUrSshEd25519Line(t, "slow")
	code := cli.main(t.Context(), []string{"ur", "keys", "add-ssh", testUrSshKeyFile(t, "id_ed25519.pub", line)})
	if code != urExitOk || target.registered() != 1 || !strings.Contains(stdout.String(), " registered, ") {
		t.Errorf("exit %d, %d registered: %q, %q", code, target.registered(), stdout.String(), stderr.String())
	}
}

// ur keys add-ssh shows the key and registers it on a yes alone, refuses a key §16.6 does not take before asking, and
// ur keys ls lists what registered.
func TestKeysAddSshOnTheTerminal(t *testing.T) {
	target := &testUrSshKeysTarget{}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	ed25519Line, ed25519Key := testUrSshEd25519Line(t, "member")
	ed25519Path := testUrSshKeyFile(t, "id_ed25519.pub", ed25519Line)
	fingerprint := ssh.FingerprintSHA256(ed25519Key)

	if code := cli.main(context.Background(), []string{"ur", "keys", "add-ssh", ed25519Path}); code != urExitFailed || target.registered() != 0 {
		t.Fatalf("no terminal: exit %d, %d registered", code, target.registered())
	}
	if !strings.Contains(stderr.String(), "terminal") {
		t.Errorf("stderr %q", stderr.String())
	}
	tty := &testTty{lines: []string{"n"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(context.Background(), []string{"ur", "keys", "add-ssh", ed25519Path}); code != urExitOk || target.registered() != 0 {
		t.Fatalf("a no: exit %d, %d registered", code, target.registered())
	}
	// the question shows the key by its fingerprint, and that its SSHSIG rests on a 256-bit curve
	if asked := tty.written.String(); !strings.Contains(asked, fingerprint) || !strings.Contains(asked, "256-bit curve") ||
		!strings.Contains(asked, "KEY_ALG_SSH_ED25519") {
		t.Errorf("the question: %q", asked)
	}
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
	if code := cli.main(context.Background(), []string{"ur", "keys", "add-ssh", ed25519Path}); code != urExitOk || target.registered() != 1 {
		t.Fatalf("a yes: exit %d, %d registered", code, target.registered())
	}
	if target.sshFiles[0] == nil || string(target.sshFiles[0]) != ed25519Line {
		t.Errorf("the daemon received %q", target.sshFiles[0])
	}
	keyId := sha256.Sum256(ed25519Key.Marshal())
	if want := fmt.Sprintf("ssh key %x registered, KEY_ALG_SSH_ED25519, %s, its SSHSIG resting on a 256-bit curve\n", keyId, fingerprint); !strings.Contains(stdout.String(), want) {
		t.Errorf("the registration's line: %s", stdout.String())
	}

	// an ssh-rsa key of 3,072 bits registers, and rests on no 256-bit curve
	rsaPath := testUrSshKeyFile(t, "id_rsa.pub", testUrSshRsaLine(t, "member", sidecar.SshRsaMinModulusBitCount))
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"y"}}, nil }
	stdout.Reset()
	if code := cli.main(context.Background(), []string{"ur", "keys", "add-ssh", rsaPath}); code != urExitOk || target.registered() != 2 {
		t.Fatalf("ssh-rsa of 3,072 bits: exit %d, %d registered", code, target.registered())
	}
	if line := stdout.String(); !strings.Contains(line, "KEY_ALG_SSH_RSA") || strings.Contains(line, "256-bit") {
		t.Errorf("the ssh-rsa line: %s", line)
	}

	// ur keys ls lists both, the ssh-ed25519 key as resting on a 256-bit curve
	stdout.Reset()
	if code := cli.main(context.Background(), []string{"ur", "keys", "ls"}); code != urExitOk {
		t.Fatalf("the list: exit %d", code)
	}
	listed := stdout.String()
	if !strings.Contains(listed, fmt.Sprintf("%x  KEY_ALG_SSH_ED25519  %s", keyId, fingerprint)) || strings.Count(listed, "256-bit curve") != 1 ||
		!strings.Contains(listed, "KEY_ALG_SSH_RSA") {
		t.Errorf("the list: %s", listed)
	}

	// refused before anything is asked or sent: the composite, saying Go's crypto/ssh cannot read it, a short RSA key, a
	// private key file, another type
	composite := append(testUrSshWireString([]byte("ssh-mldsa44-ed25519@openssh.com")), testUrSshWireString(make([]byte, 32+1312))...)
	refused := map[string]struct {
		line string
		says string
	}{
		"the composite":         {line: "ssh-mldsa44-ed25519@openssh.com " + base64.StdEncoding.EncodeToString(composite) + " member\n", says: "Go's crypto/ssh cannot read"},
		"ssh-rsa of 2,048 bits": {line: testUrSshRsaLine(t, "short", 2048), says: "2048 bits"},
		"a private key":         {line: "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----\n", says: "never reaches ur"},
		"a security key's":      {line: "sk-ssh-ed25519@openssh.com AAAA member\n", says: "sk-ssh-ed25519"},
	}
	for name, c := range refused {
		tty := &testTty{lines: []string{"y"}}
		cli.openTty = func() (urTty, error) { return tty, nil }
		stderr.Reset()
		path := testUrSshKeyFile(t, "refused.pub", c.line)
		if code := cli.main(context.Background(), []string{"ur", "keys", "add-ssh", path}); code != urExitFailed || target.registered() != 2 {
			t.Errorf("%s: exit %d, %d registered", name, code, target.registered())
		}
		if !strings.Contains(stderr.String(), c.says) || tty.written.Len() != 0 {
			t.Errorf("%s: stderr %q, asked %q", name, stderr.String(), tty.written.String())
		}
	}
	if code := cli.main(context.Background(), []string{"ur", "keys", "add-ssh", filepath.Join(t.TempDir(), "none.pub")}); code != urExitFailed {
		t.Errorf("no such file: exit %d", code)
	}
}

// keys.add_ssh is a Confirm method, so no mcp or hook session, nor an unconfirmed call, reaches it.
func TestKeysSshMethodIsConfirmOnly(t *testing.T) {
	methods := urKeysSshMethods(&testUrSshKeysTarget{})
	if len(methods) != 1 || methods[0].Name != urMethodKeysAddSsh || !methods[0].Confirm {
		t.Fatalf("the methods: %+v", methods)
	}
	if methods := urKeysSshMethods(&testUrPresenceKeysTarget{}); len(methods) != 0 {
		t.Errorf("a target with no SSH keys answers %d methods", len(methods))
	}
}
