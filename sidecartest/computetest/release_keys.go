//go:build !js

// computetest.FakeReleaseKeys (INTEGRATION.md §10.8 item 16; DESIGN §4.10, owner decisions 821 and 822): test release
// key pairs, each one RSA-4096 and one ML-DSA-87 key, numbered from 1 as a build's pins number them, and the key
// statements that carry trust from one pair to the next (DESIGN-COMPUTE §45.7).
//
// Every key is drawn from the seed, so a `ur` built with pair 1's public lines (release_ur.go) trusts what a test signs
// in another process, on another machine or a day later, and no private key is kept in a file. The same seed and number
// always make the same pair. No production build pins one of these: its pins are the key ceremony's.
//
// Safe for concurrent use.

package computetest

import (
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"slices"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"

	"github.com/urnetwork/sidecar"
)

// Arguments no release or key statement takes.
var ErrFakeReleaseArgs = errors.New("computetest: the test release's arguments")

const (
	// The seed every lane's test release keys share, so one build of `ur` serves them all.
	FakeReleaseSeed = "test release"
	// Both signatures' namespace and FIPS 204 context (an identifier).
	FakeReleaseContext = "ur-release"
)

// One test release key pair.
type FakeReleasePair struct {
	// 1 for the pair a first build pins.
	Number   int
	RsaKey   *rsa.PrivateKey
	MldsaKey *mldsa.PrivateKey

	signer ssh.Signer
}

// The pairs made so far, by seed and number: an RSA-4096 key takes most of a second to find.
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
	rsaKey, err := fakeRsa4096Key(newFakeStream(name, "rsa-4096"))
	if err != nil {
		return nil, err
	}
	mldsaKey, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), fakeBytes(name, "ml-dsa-87", mldsa.PrivateKeySize))
	if err != nil {
		return nil, err
	}
	signer, err := ssh.NewSignerFromKey(rsaKey)
	if err != nil {
		return nil, err
	}
	return &FakeReleasePair{Number: number, RsaKey: rsaKey, MldsaKey: mldsaKey, signer: signer}, nil
}

// An RSA-4096 key whose two primes are the first ones past each of two draws of stream.
func fakeRsa4096Key(stream io.Reader) (*rsa.PrivateKey, error) {
	exponent := big.NewInt(65537)
	one := big.NewInt(1)
	primes := []*big.Int{}
	for len(primes) < 2 {
		draw := make([]byte, 256)
		if _, err := io.ReadFull(stream, draw); err != nil {
			return nil, err
		}
		// two top bits set make the product exactly 4096 bits; the low bit makes the draw odd
		draw[0] |= 0xc0
		draw[255] |= 1
		prime := fakeNextPrime(new(big.Int).SetBytes(draw))
		order := new(big.Int).Sub(prime, one)
		if new(big.Int).GCD(nil, nil, exponent, order).Cmp(one) != 0 {
			continue
		}
		primes = append(primes, prime)
	}
	totient := new(big.Int).Mul(new(big.Int).Sub(primes[0], one), new(big.Int).Sub(primes[1], one))
	key := &rsa.PrivateKey{
		PublicKey: rsa.PublicKey{N: new(big.Int).Mul(primes[0], primes[1]), E: int(exponent.Int64())},
		D:         new(big.Int).ModInverse(exponent, totient),
		Primes:    primes,
	}
	key.Precompute()
	if err := key.Validate(); err != nil {
		return nil, err
	}
	if key.N.BitLen() != 4096 {
		return nil, fmt.Errorf("%w: an RSA key of %d bits", ErrFakeReleaseArgs, key.N.BitLen())
	}
	return key, nil
}

// The first prime from start, an odd number, on. Small factors are sieved from start's residues, so few candidates
// reach the slow test.
func fakeNextPrime(start *big.Int) *big.Int {
	factors := []uint64{}
	residues := []uint64{}
	for factor := uint64(3); factor < 1<<14; factor += 2 {
		composite := false
		for _, smaller := range factors {
			if factor < smaller*smaller {
				break
			}
			if factor%smaller == 0 {
				composite = true
				break
			}
		}
		if !composite {
			factors = append(factors, factor)
			residues = append(residues, new(big.Int).Mod(start, new(big.Int).SetUint64(factor)).Uint64())
		}
	}
	for offset := uint64(0); ; offset += 2 {
		divided := false
		for i, factor := range factors {
			if (residues[i]+offset)%factor == 0 {
				divided = true
				break
			}
		}
		if divided {
			continue
		}
		candidate := new(big.Int).Add(start, new(big.Int).SetUint64(offset))
		if candidate.ProbablyPrime(20) {
			return candidate
		}
	}
}

// The RSA key as a build pins it and RELEASE-KEY.pub starts: "ssh-rsa <base64>", no comment and no newline.
func (self *FakeReleasePair) RsaLine() string {
	return strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(self.signer.PublicKey())), "\n")
}

// The ML-DSA-87 key as a build pins it and RELEASE-KEY.mldsa starts: "ml-dsa-87 <base64>".
func (self *FakeReleasePair) MldsaLine() string {
	return "ml-dsa-87 " + base64.StdEncoding.EncodeToString(self.MldsaKey.PublicKey().Bytes())
}

// The allowed_signers line install.sh pins as release_signer.
func (self *FakeReleasePair) SignerLine() string {
	return FakeReleaseContext + ` namespaces="` + FakeReleaseContext + `" ` + self.RsaLine()
}

// The RSA key's fingerprint as `ssh-keygen -l` prints it.
func (self *FakeReleasePair) RsaFingerprint() string {
	return ssh.FingerprintSHA256(self.signer.PublicKey())
}

// The ML-DSA-87 key's fingerprint as `ur-sign fingerprint` prints it.
func (self *FakeReleasePair) MldsaFingerprint() string {
	sum := sha256.Sum256(self.MldsaKey.PublicKey().Bytes())
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// message's armored SSHSIG by the RSA key, as `ssh-keygen -Y sign -n <namespace>` writes it.
func (self *FakeReleasePair) SignRsa(namespace string, message []byte) ([]byte, error) {
	return sidecar.ComputeSshsigSign(newFakeStream("sshsig", namespace), self.signer, namespace, message)
}

// message's signature line by the ML-DSA-87 key under context, as `ur-sign sign` writes it. The line always names
// ur-release, so one under another context fails on its signature and not its form.
func (self *FakeReleasePair) SignMldsa(context string, message []byte) ([]byte, error) {
	signature, err := self.MldsaKey.SignDeterministic(message, &mldsa.Options{Context: context})
	if err != nil {
		return nil, err
	}
	return []byte("ml-dsa-87 " + FakeReleaseContext + " " + base64.StdEncoding.EncodeToString(signature) + "\n"), nil
}

// message's two signatures under ur-release.
func (self *FakeReleasePair) Sign(message []byte) (rsaSignature []byte, mldsaSignature []byte, err error) {
	if rsaSignature, err = self.SignRsa(FakeReleaseContext, message); err != nil {
		return nil, nil, err
	}
	if mldsaSignature, err = self.SignMldsa(FakeReleaseContext, message); err != nil {
		return nil, nil, err
	}
	return rsaSignature, mldsaSignature, nil
}

// One of a key statement's four signatures, by its field (identifiers).
type FakeKeyStatementSignature string

const (
	FakeKeyStatementPreviousRsa   FakeKeyStatementSignature = "previous_rsa"
	FakeKeyStatementPreviousMldsa FakeKeyStatementSignature = "previous_mldsa"
	FakeKeyStatementRsa           FakeKeyStatementSignature = "rsa"
	FakeKeyStatementMldsa         FakeKeyStatementSignature = "mldsa"
)

// All four, for a test that breaks each in turn.
func FakeKeyStatementSignatures() []FakeKeyStatementSignature {
	return []FakeKeyStatementSignature{
		FakeKeyStatementPreviousRsa, FakeKeyStatementPreviousMldsa, FakeKeyStatementRsa, FakeKeyStatementMldsa,
	}
}

// What a key statement says and what is wrong with it.
type FakeKeyStatementArgs struct {
	// The pair announced. Required.
	Pair *FakeReleasePair
	// The pair before it, whose two signatures carry the trust. Required.
	Previous *FakeReleasePair
	// The number it names; 0 is Pair's.
	Number int
	// The signature that is made over other bytes, empty for none.
	Broken FakeKeyStatementSignature
}

// The key statement release-keys-<n>.json's bytes, as build/all/ur/statement.py's rotate writes them.
func NewFakeKeyStatement(args *FakeKeyStatementArgs) ([]byte, error) {
	if args == nil || args.Pair == nil || args.Previous == nil {
		return nil, fmt.Errorf("%w: a key statement names a pair and the one before it", ErrFakeReleaseArgs)
	}
	// a statement made whole would pass for a broken one
	if args.Broken != "" && !slices.Contains(FakeKeyStatementSignatures(), args.Broken) {
		return nil, fmt.Errorf("%w: a key statement has no signature %q", ErrFakeReleaseArgs, args.Broken)
	}
	number := args.Number
	if number == 0 {
		number = args.Pair.Number
	}
	body := []byte(fmt.Sprintf("ur-release-keys %d\n%s\n%s\n", number, args.Pair.RsaLine(), args.Pair.MldsaLine()))
	message := func(signature FakeKeyStatementSignature) []byte {
		if signature == args.Broken {
			return append([]byte("other "), body...)
		}
		return body
	}
	signatures := map[FakeKeyStatementSignature]string{}
	for _, signature := range FakeKeyStatementSignatures() {
		pair := args.Pair
		if signature == FakeKeyStatementPreviousRsa || signature == FakeKeyStatementPreviousMldsa {
			pair = args.Previous
		}
		sign := pair.SignRsa
		if signature == FakeKeyStatementMldsa || signature == FakeKeyStatementPreviousMldsa {
			sign = pair.SignMldsa
		}
		signed, err := sign(FakeReleaseContext, message(signature))
		if err != nil {
			return nil, err
		}
		signatures[signature] = string(signed)
	}
	statement, err := json.MarshalIndent(&struct {
		Number     int                                  `json:"n"`
		Rsa        string                               `json:"rsa"`
		Mldsa      string                               `json:"mldsa"`
		Signatures map[FakeKeyStatementSignature]string `json:"signatures"`
	}{number, args.Pair.RsaLine(), args.Pair.MldsaLine(), signatures}, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(statement, '\n'), nil
}
