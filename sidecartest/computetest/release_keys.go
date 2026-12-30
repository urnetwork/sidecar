//go:build !js

// computetest.FakeReleasePair (INTEGRATION.md §10.8 item 16; DESIGN §4.10, owner decision 1149): test release keys, each
// pair one Ed25519 and one ML-DSA-87 key as connect's releasesig takes them. A build pins two pairs, today's and a spare,
// and takes a release that either signed.
//
// Every key is drawn from the seed, so a `ur` that pins pair 1 (release_ur.go) trusts what a test signs in another
// process, on another machine or a day later, and no private key is kept in a file. The same seed and number always make
// the same pair. No production build pins one of these: its pins are the key ceremony's.
//
// Safe for concurrent use.

package computetest

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"

	"github.com/urnetwork/connect/releasesig"

	"github.com/urnetwork/sidecar"
)

// Arguments no release takes.
var ErrFakeReleaseArgs = errors.New("computetest: the test release's arguments")

const (
	// The seed every lane's test release keys share, so one build of `ur` serves them all.
	FakeReleaseSeed = "test release"
	// The namespace of the SSH signature that install.sh checks, and its signer's name (an identifier).
	FakeInstallNamespace = "ur-install"
)

// One test release key pair.
type FakeReleasePair struct {
	// 1 for the pair a first build pins.
	Number     int
	Ed25519Key ed25519.PrivateKey
	MldsaKey   *mldsa.PrivateKey

	signer ssh.Signer
}

// The pairs made so far, by seed and number.
var fakeReleasePairs sync.Map

// The pair of number under seed, made on first use and shared from then on. An empty seed takes FakeReleaseSeed.
func NewFakeReleasePair(seed string, number int) (*FakeReleasePair, error) {
	if number < 1 {
		return nil, fmt.Errorf("%w: pair %d", ErrFakeReleaseArgs, number)
	}
	if seed == "" {
		seed = FakeReleaseSeed
	}
	name := fmt.Sprintf("%s pair %d", seed, number)
	made, _ := fakeReleasePairs.LoadOrStore(name, sync.OnceValues(func() (*FakeReleasePair, error) {
		return newFakeReleasePair(name, number)
	}))
	return made.(func() (*FakeReleasePair, error))()
}

func newFakeReleasePair(name string, number int) (*FakeReleasePair, error) {
	key := ed25519.NewKeyFromSeed(fakeBytes(name, "ed25519", ed25519.SeedSize))
	mldsaKey, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), fakeBytes(name, "ml-dsa-87", mldsa.PrivateKeySize))
	if err != nil {
		return nil, err
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		return nil, err
	}
	return &FakeReleasePair{Number: number, Ed25519Key: key, MldsaKey: mldsaKey, signer: signer}, nil
}

// The pair's public keys as every updater of ours holds them, with each of others' beside its own.
func (self *FakeReleasePair) Keys(others ...*FakeReleasePair) releasesig.Keys {
	keys := releasesig.Keys{}
	for _, pair := range append([]*FakeReleasePair{self}, others...) {
		keys.Ed25519 = append(keys.Ed25519, pair.ed25519Public())
		keys.MlDsa87 = append(keys.MlDsa87, pair.MldsaKey.PublicKey())
	}
	return keys
}

func (self *FakeReleasePair) ed25519Public() ed25519.PublicKey {
	return self.Ed25519Key.Public().(ed25519.PublicKey)
}

// The Ed25519 key as RELEASE-KEY.pub publishes it: "ssh-ed25519 <base64> ur-install", no newline.
func (self *FakeReleasePair) PublicLine() string {
	return strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(self.signer.PublicKey())), "\n") + " " + FakeInstallNamespace
}

// The allowed_signers line install.sh pins as release_signer.
func (self *FakeReleasePair) SignerLine() string {
	return FakeInstallNamespace + ` namespaces="` + FakeInstallNamespace + `" ` + strings.TrimSuffix(self.PublicLine(), " "+FakeInstallNamespace)
}

// The Ed25519 key's fingerprint as `ssh-keygen -l` prints it.
func (self *FakeReleasePair) Fingerprint() string {
	return ssh.FingerprintSHA256(self.signer.PublicKey())
}

// message's Ed25519 signature as SHA256SUMS.sig holds it: base64 and a newline.
func (self *FakeReleasePair) SignEd25519(message []byte) []byte {
	return []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(self.Ed25519Key, message)) + "\n")
}

// message's Ed25519 line of SHA256SUMS.sigs.
func (self *FakeReleasePair) ed25519Line(message []byte) releasesig.SigLine {
	return releasesig.SigLine{
		Name: releasesig.Ed25519Name, KeyId: releasesig.KeyId(releasesig.Ed25519Name, self.ed25519Public()), Signature: ed25519.Sign(self.Ed25519Key, message),
	}
}

// message's ML-DSA-87 line of SHA256SUMS.sigs, signed under context.
func (self *FakeReleasePair) mldsaLine(context string, message []byte) (releasesig.SigLine, error) {
	signature, err := self.MldsaKey.SignDeterministic(message, &mldsa.Options{Context: context})
	if err != nil {
		return releasesig.SigLine{}, err
	}
	return releasesig.SigLine{
		Name: releasesig.MlDsa87Name, KeyId: releasesig.KeyId(releasesig.MlDsa87Name, self.MldsaKey.PublicKey().Bytes()), Signature: signature,
	}, nil
}

// message's armored SSH signature by the Ed25519 key, as SHA256SUMS.sshsig holds it for install.sh.
func (self *FakeReleasePair) SignSsh(namespace string, message []byte) ([]byte, error) {
	return sidecar.ComputeSshsigSign(newFakeStream("sshsig", namespace), self.signer, namespace, message)
}
