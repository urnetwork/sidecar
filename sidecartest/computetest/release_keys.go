//go:build !js

// computetest.FakeReleaseKeys (INTEGRATION.md §10.8 item 16; DESIGN §4.10, DESIGN-COMPUTE §45.7, owner decision 1149):
// test release key pairs, each an Ed25519 and an ML-DSA-87 key, which sign SHA256SUMS in the form connect's releasesig
// checks for every updater of ours (FakeRelease.Published).
//
// Every key is drawn from the seed, so a `ur` built with pair 1's public lines (release_ur.go) trusts what a test signs
// in another process, on another machine or a day later, and no private key is kept in a file. The same seed and number
// always make the same pair. No production build pins one of these: its pins are the key ceremony's.
//
// Safe for concurrent use.

package computetest

import (
	"crypto/ed25519"
	"crypto/mldsa"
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
	// The namespace of SHA256SUMS.sshsig, install.sh's own (an identifier).
	FakeInstallNamespace = "ur-install"
)

// One test release key pair.
type FakeReleasePair struct {
	// 1 for the pair a first build pins, 0 for one Mixed made.
	Number     int
	Ed25519Key ed25519.PrivateKey
	MldsaKey   *mldsa.PrivateKey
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
	mldsaKey, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), fakeBytes(name, "ml-dsa-87", mldsa.PrivateKeySize))
	if err != nil {
		return nil, err
	}
	return &FakeReleasePair{Number: number, Ed25519Key: ed25519.NewKeyFromSeed(fakeBytes(name, "ed25519", ed25519.SeedSize)), MldsaKey: mldsaKey}, nil
}

// This pair's Ed25519 key beside other's ML-DSA-87 key, as where one kind's spare signs in place of its lost key.
func (self *FakeReleasePair) Mixed(other *FakeReleasePair) *FakeReleasePair {
	return &FakeReleasePair{Ed25519Key: self.Ed25519Key, MldsaKey: other.MldsaKey}
}

// The pair's public keys as an updater of ours holds the release keys.
func (self *FakeReleasePair) Keys() releasesig.Keys {
	return releasesig.Keys{
		Ed25519: []ed25519.PublicKey{self.Ed25519Key.Public().(ed25519.PublicKey)}, MlDsa87: []*mldsa.PublicKey{self.MldsaKey.PublicKey()},
	}
}

// A signature over message by the Ed25519 key, as a line of SHA256SUMS.sigs.
func (self *FakeReleasePair) ed25519Line(message []byte) releasesig.SigLine {
	public := self.Ed25519Key.Public().(ed25519.PublicKey)
	return releasesig.SigLine{
		Name: releasesig.Ed25519Name, KeyId: releasesig.KeyId(releasesig.Ed25519Name, public), Signature: ed25519.Sign(self.Ed25519Key, message),
	}
}

// The same by the ML-DSA-87 key under context, a release's being releasesig.ReleaseContext.
func (self *FakeReleasePair) mldsaLine(context string, message []byte) (releasesig.SigLine, error) {
	signature, err := self.MldsaKey.SignDeterministic(message, &mldsa.Options{Context: context})
	if err != nil {
		return releasesig.SigLine{}, err
	}
	return releasesig.SigLine{
		Name: releasesig.MlDsa87Name, KeyId: releasesig.KeyId(releasesig.MlDsa87Name, self.MldsaKey.PublicKey().Bytes()), Signature: signature,
	}, nil
}

// message's SHA256SUMS.sshsig by the Ed25519 key, as `ssh-keygen -Y sign -n <namespace>` writes it: what install.sh, which
// runs before there is any ur, verifies under FakeInstallNamespace.
func (self *FakeReleasePair) SignInstall(namespace string, message []byte) ([]byte, error) {
	signer, err := ssh.NewSignerFromKey(self.Ed25519Key)
	if err != nil {
		return nil, err
	}
	return sidecar.ComputeSshsigSign(newFakeStream("sshsig", namespace), signer, namespace, message)
}

// The Ed25519 key as ur.io publishes it, release-key.pub: "ssh-ed25519 <base64>", no comment and no newline.
func (self *FakeReleasePair) InstallKeyLine() (string, error) {
	public, err := ssh.NewPublicKey(self.Ed25519Key.Public())
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(public)), "\n"), nil
}

// That key's fingerprint as `ssh-keygen -l` prints it.
func (self *FakeReleasePair) InstallKeyFingerprint() (string, error) {
	public, err := ssh.NewPublicKey(self.Ed25519Key.Public())
	if err != nil {
		return "", err
	}
	return ssh.FingerprintSHA256(public), nil
}

// The allowed_signers line install.sh pins for that signature.
func (self *FakeReleasePair) InstallSignerLine() (string, error) {
	line, err := self.InstallKeyLine()
	if err != nil {
		return "", err
	}
	return FakeInstallNamespace + ` namespaces="` + FakeInstallNamespace + `" ` + line, nil
}
