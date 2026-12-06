// ur release verify's round trip and refusals (§4.10; owner decision 822). Every key is a throwaway one made here.

package main

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
)

// An RSA key takes a while to make, so the tests share two.
var (
	releaseTestRsaKey      = sync.OnceValue(func() *rsa.PrivateKey { return newReleaseTestRsaKey(4096) })
	releaseTestOtherRsaKey = sync.OnceValue(func() *rsa.PrivateKey { return newReleaseTestRsaKey(4096) })
)

func newReleaseTestRsaKey(bits int) *rsa.PrivateKey {
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		panic(err)
	}
	return key
}

// An armored SSHSIG over message as ssh-keygen -Y sign makes it with an RSA key: sha512, rsa-sha2-512.
func releaseTestSshsig(t *testing.T, key *rsa.PrivateKey, namespace string, message []byte) []byte {
	t.Helper()
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	sshString := func(data []byte) []byte {
		return append(binary.BigEndian.AppendUint32(nil, uint32(len(data))), data...)
	}
	digest := sha512.Sum512(message)
	signed := []byte("SSHSIG")
	for _, field := range [][]byte{[]byte(namespace), nil, []byte("sha512"), digest[:]} {
		signed = append(signed, sshString(field)...)
	}
	signature, err := signer.(ssh.AlgorithmSigner).SignWithAlgorithm(rand.Reader, signed, ssh.KeyAlgoRSASHA512)
	if err != nil {
		t.Fatal(err)
	}
	blob := binary.BigEndian.AppendUint32([]byte("SSHSIG"), 1)
	for _, field := range [][]byte{signer.PublicKey().Marshal(), []byte(namespace), nil, []byte("sha512"), ssh.Marshal(signature)} {
		blob = append(blob, sshString(field)...)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "SSH SIGNATURE", Bytes: blob})
}

func releaseTestRsaLine(t *testing.T, key *rsa.PrivateKey) []byte {
	t.Helper()
	public, err := ssh.NewPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return ssh.MarshalAuthorizedKey(public)
}

func releaseTestMldsaLine(key *mldsa.PrivateKey) []byte {
	return []byte("ml-dsa-87 " + base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()) + " ur-release\n")
}

func releaseTestMldsaSignature(t *testing.T, key *mldsa.PrivateKey, message []byte) []byte {
	t.Helper()
	signature, err := key.Sign(nil, message, &mldsa.Options{Context: "ur-release"})
	if err != nil {
		t.Fatal(err)
	}
	return []byte("ml-dsa-87 ur-release " + base64.StdEncoding.EncodeToString(signature) + "\n")
}

type releaseTestFixture struct {
	directory string
	rsaKey    string
	mldsaKey  string
	sums      []byte
	mldsa     *mldsa.PrivateKey
}

// A signed release of two artifacts, and the two published key files, in temporary directories.
func newReleaseTestFixture(t *testing.T) *releaseTestFixture {
	t.Helper()
	fixture := &releaseTestFixture{directory: t.TempDir()}
	keys := t.TempDir()
	var err error
	if fixture.mldsa, err = mldsa.GenerateKey(mldsa.MLDSA87()); err != nil {
		t.Fatal(err)
	}
	fixture.rsaKey = filepath.Join(keys, "RELEASE-KEY.pub")
	fixture.mldsaKey = filepath.Join(keys, "RELEASE-KEY.mldsa")
	writeReleaseTestFile(t, fixture.rsaKey, releaseTestRsaLine(t, releaseTestRsaKey()))
	writeReleaseTestFile(t, fixture.mldsaKey, releaseTestMldsaLine(fixture.mldsa))
	sums := ""
	for _, name := range []string{"ur-2026.11.6-1234567-linux-amd64.tar.gz", "ur-release.json"} {
		content := []byte("bytes of " + name + "\n")
		writeReleaseTestFile(t, filepath.Join(fixture.directory, name), content)
		sums += releaseTestSum(content) + "  " + name + "\n"
	}
	sums += strings.Repeat("a", 64) + "  ur-2026.11.6-1234567-windows-arm64.zip\n"
	fixture.sums = []byte(sums)
	writeReleaseTestFile(t, filepath.Join(fixture.directory, "SHA256SUMS"), fixture.sums)
	writeReleaseTestFile(t, filepath.Join(fixture.directory, "SHA256SUMS.sig"), releaseTestSshsig(t, releaseTestRsaKey(), "ur-release", fixture.sums))
	writeReleaseTestFile(t, filepath.Join(fixture.directory, "SHA256SUMS.mldsa"), releaseTestMldsaSignature(t, fixture.mldsa, fixture.sums))
	return fixture
}

func releaseTestSum(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

// An ssh-ed25519 authorized_keys line, the release key's form before owner decision 821, built from its wire form.
func releaseTestEd25519Line() []byte {
	wire := ssh.Marshal(struct {
		Name string
		Key  []byte
	}{ssh.KeyAlgoED25519, make([]byte, 32)})
	return []byte(ssh.KeyAlgoED25519 + " " + base64.StdEncoding.EncodeToString(wire) + " ur-release\n")
}

func writeReleaseTestFile(t *testing.T, path string, content []byte) {
	t.Helper()
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (self *releaseTestFixture) verify(t *testing.T, args ...string) (int, string) {
	t.Helper()
	cli, stdout, stderr := newTestUrCli("")
	if args == nil {
		args = []string{"--key=" + self.rsaKey, "--mldsa-key=" + self.mldsaKey}
	}
	code := cli.main(context.Background(), append([]string{"ur", "release", "verify", self.directory}, args...))
	return code, stdout.String() + stderr.String()
}

func TestReleaseVerifyPassesBothSignatures(t *testing.T) {
	fixture := newReleaseTestFixture(t)
	code, output := fixture.verify(t)
	if code != urExitOk {
		t.Fatalf("a release signed by both keys was refused: %d\n%s", code, output)
	}
	for _, want := range []string{
		"RSA-4096 signature good", "ML-DSA-87 signature good", "ur-release.json: good",
		"ur-2026.11.6-1234567-linux-amd64.tar.gz: good", "windows-arm64.zip: not here", "release verified",
	} {
		if !strings.Contains(output, want) {
			t.Errorf("no %q in:\n%s", want, output)
		}
	}
}

// A source build pins neither key, so naming none refuses.
func TestReleaseVerifyRefusesWithNoPinnedKey(t *testing.T) {
	if urReleaseMldsaKeys != "" {
		t.Skip("this build pins a release key")
	}
	fixture := newReleaseTestFixture(t)
	for _, args := range [][]string{{"--key=" + fixture.rsaKey}, {"--mldsa-key=" + fixture.mldsaKey}} {
		if code, output := fixture.verify(t, args...); code != urExitFailed || !strings.Contains(output, "pins no") {
			t.Errorf("%v: %d %s", args, code, output)
		}
	}
}

func TestReleaseVerifyRefusesABadMldsaSignature(t *testing.T) {
	for name, signature := range map[string]func(*releaseTestFixture) []byte{
		"another key": func(fixture *releaseTestFixture) []byte {
			other, err := mldsa.GenerateKey(mldsa.MLDSA87())
			if err != nil {
				t.Fatal(err)
			}
			return releaseTestMldsaSignature(t, other, fixture.sums)
		},
		"another context": func(fixture *releaseTestFixture) []byte {
			raw, err := fixture.mldsa.Sign(nil, fixture.sums, &mldsa.Options{Context: "ur-compute-policy"})
			if err != nil {
				t.Fatal(err)
			}
			return []byte("ml-dsa-87 ur-release " + base64.StdEncoding.EncodeToString(raw) + "\n")
		},
		"other bytes": func(fixture *releaseTestFixture) []byte {
			return releaseTestMldsaSignature(t, fixture.mldsa, append([]byte("x"), fixture.sums...))
		},
		"malformed": func(fixture *releaseTestFixture) []byte { return []byte("ml-dsa-87 ur-release AAAA\n") },
	} {
		t.Run(name, func(t *testing.T) {
			fixture := newReleaseTestFixture(t)
			writeReleaseTestFile(t, filepath.Join(fixture.directory, "SHA256SUMS.mldsa"), signature(fixture))
			code, output := fixture.verify(t)
			if code != urExitFailed || !strings.Contains(output, "SHA256SUMS.sig: good; SHA256SUMS.mldsa: ") || strings.Contains(output, "release verified") {
				t.Fatalf("a bad ML-DSA signature passed: %d\n%s", code, output)
			}
		})
	}
}

func TestReleaseVerifyRefusesABadRsaSignature(t *testing.T) {
	for name, signature := range map[string]func(*releaseTestFixture) []byte{
		"another key": func(fixture *releaseTestFixture) []byte {
			return releaseTestSshsig(t, releaseTestOtherRsaKey(), "ur-release", fixture.sums)
		},
		"another namespace": func(fixture *releaseTestFixture) []byte {
			return releaseTestSshsig(t, releaseTestRsaKey(), "ur-compute-policy", fixture.sums)
		},
	} {
		t.Run(name, func(t *testing.T) {
			fixture := newReleaseTestFixture(t)
			writeReleaseTestFile(t, filepath.Join(fixture.directory, "SHA256SUMS.sig"), signature(fixture))
			code, output := fixture.verify(t)
			if code != urExitFailed || !strings.Contains(output, "SHA256SUMS.mldsa: good") {
				t.Fatalf("a bad RSA signature passed: %d\n%s", code, output)
			}
		})
	}
}

func TestReleaseVerifyRequiresBothSignatures(t *testing.T) {
	for _, missing := range []string{"SHA256SUMS.sig", "SHA256SUMS.mldsa", "SHA256SUMS"} {
		fixture := newReleaseTestFixture(t)
		if err := os.Remove(filepath.Join(fixture.directory, missing)); err != nil {
			t.Fatal(err)
		}
		if code, output := fixture.verify(t); code != urExitFailed {
			t.Errorf("a release without %s passed: %d\n%s", missing, code, output)
		}
	}
}

func TestReleaseVerifyRefusesATamperedSumsOrFile(t *testing.T) {
	fixture := newReleaseTestFixture(t)
	tampered := strings.Replace(string(fixture.sums), strings.Repeat("a", 64), strings.Repeat("b", 64), 1)
	writeReleaseTestFile(t, filepath.Join(fixture.directory, "SHA256SUMS"), []byte(tampered))
	if code, output := fixture.verify(t); code != urExitFailed || !strings.Contains(output, "does not verify") {
		t.Errorf("tampered sums passed: %d\n%s", code, output)
	}

	fixture = newReleaseTestFixture(t)
	writeReleaseTestFile(t, filepath.Join(fixture.directory, "ur-release.json"), []byte("other bytes\n"))
	if code, output := fixture.verify(t); code != urExitFailed || !strings.Contains(output, "ur-release.json does not match its signed sum") {
		t.Errorf("a tampered file passed: %d\n%s", code, output)
	}
}

// The old and replaced key forms: an Ed25519 line (owner decision 77's key), RSA shorter than 4096, an ML-DSA-65 key
// (821's, replaced by 822's ML-DSA-87), two keys in one file, and a placeholder.
func TestReleaseVerifyRefusesOldKeyForms(t *testing.T) {
	fixture := newReleaseTestFixture(t)
	old65, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	rsaLine := releaseTestRsaLine(t, releaseTestRsaKey())
	for name, plant := range map[string]struct {
		flag    string
		content []byte
		want    string
	}{
		"ed25519":         {"--key", releaseTestEd25519Line(), "owner decision 822"},
		"rsa-2048":        {"--key", releaseTestRsaLine(t, newReleaseTestRsaKey(2048)), "not 4096 bits"},
		"two rsa keys":    {"--key", append(append([]byte{}, rsaLine...), rsaLine...), "not one key line"},
		"placeholder":     {"--key", []byte("# the key goes here after the ceremony\n"), "not an authorized_keys line"},
		"ml-dsa-65":       {"--mldsa-key", []byte("ml-dsa-65 " + base64.StdEncoding.EncodeToString(old65.PublicKey().Bytes()) + " ur-release\n"), "owner decision 822"},
		"ml-dsa-65 bytes": {"--mldsa-key", []byte("ml-dsa-87 " + base64.StdEncoding.EncodeToString(old65.PublicKey().Bytes()) + "\n"), "not 2592 bytes"},
		"rsa as ml-dsa":   {"--mldsa-key", rsaLine, "owner decision 822"},
	} {
		path := filepath.Join(t.TempDir(), "key")
		writeReleaseTestFile(t, path, plant.content)
		args := []string{"--key=" + fixture.rsaKey, "--mldsa-key=" + fixture.mldsaKey}
		if plant.flag == "--key" {
			args[0] = "--key=" + path
		} else {
			args[1] = "--mldsa-key=" + path
		}
		if code, output := fixture.verify(t, args...); code != urExitFailed || !strings.Contains(output, plant.want) {
			t.Errorf("%s: %d\n%s", name, code, output)
		}
	}
}

// A signature cmd/ur-sign itself made passes here: the two copies of the line forms agree.
func TestReleaseVerifyTakesUrSignsSignature(t *testing.T) {
	fixture := newReleaseTestFixture(t)
	tools := t.TempDir()
	urSign := filepath.Join(tools, "ur-sign")
	build := exec.Command(filepath.Join(runtime.GOROOT(), "bin", "go"), "build", "-o", urSign, ".")
	build.Dir = filepath.Join("..", "cmd", "ur-sign")
	build.Env = append(os.Environ(), "GOWORK=off", "CGO_ENABLED=0")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building ur-sign: %v\n%s", err, output)
	}
	private := filepath.Join(tools, "release.private")
	public := filepath.Join(tools, "RELEASE-KEY.mldsa")
	signature := filepath.Join(fixture.directory, "SHA256SUMS.mldsa")
	if err := os.Remove(signature); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"keygen", private, public}, {"sign", private, filepath.Join(fixture.directory, "SHA256SUMS"), signature}} {
		if output, err := exec.Command(urSign, args...).CombinedOutput(); err != nil {
			t.Fatalf("ur-sign %v: %v\n%s", args, err, output)
		}
	}
	if code, output := fixture.verify(t, "--key="+fixture.rsaKey, "--mldsa-key="+public); code != urExitOk {
		t.Fatalf("ur-sign's signature was refused: %d\n%s", code, output)
	}
}
