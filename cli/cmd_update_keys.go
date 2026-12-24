// The keys a release of ur is checked with (DESIGN-COMPUTE §45.7, D-UPD-2, D-UPD-5; owner decisions 821's answer 6, 822
// and 1149): urReleaseKeys, the one interface ur update and ur release verify ask, and what stands behind it today, the
// pair this build pins and the key statements that carry trust to a newer pair.
//
// Whatever stands behind it, every one of its signatures over SHA256SUMS must verify, and nothing a download says can
// lower that. The keys our apps' updates are signed with sign ur's releases too (owner decision 1149,
// cmd_update_keys_app.go). The pair here is what they replace; newUrUpdateHost's releaseKeys line is what changes.
//
// A pair is one RSA-4096 key and one ML-DSA-87 key, the two offline two-person release keys. A release signed by it
// carries SHA256SUMS.sig, the RSA key's SSH signature, and SHA256SUMS.mldsa, the ML-DSA-87 key's line, both as ur release
// verify's file has them. This build's pair is the one
// ur release verify checks with: attest_policy_root.go's RSA line (sidecar.ComputeReleaseKeys) and
// cmd_release_verify.go's urReleaseMldsaKeys, numbered urReleaseKeyPairNumber. Both are empty in a source build until
// the key ceremony (owner item 6), so every check refuses there: the fail-closed answer, not a fault. The public keys
// ur.io or a release publishes, release-key.pub and release-key.mldsa, are never read.
//
// A new pair is announced by a key statement, release-keys-<n>.json, a file of every release signed by a newer pair than
// the first, read from the same release in order from the number after this build's: n+1, then n+2, until one is absent.
// Each must be signed by both keys of the pair
// before it and by both of its own, so the new keys show they are held; a statement any of the four signatures fails
// stops the check, naming it, and the sums are then trusted only under the newest pair reached. A pair ur reaches no
// other way is never trusted, and nothing of it is kept: each check walks from this build's pair again, so nothing a
// process of the person's could write to their state stands in for a signature.
//
// A statement's form (this file's reading; §45.7 names what it holds, not its bytes), one JSON object:
//
//	{"n": 2, "rsa": "ssh-rsa AAAA...", "mldsa": "ml-dsa-87 <base64>",
//	 "signatures": {"previous_rsa": "<armored SSHSIG>", "previous_mldsa": "ml-dsa-87 ur-release <base64>",
//	                "rsa": "<armored SSHSIG>", "mldsa": "ml-dsa-87 ur-release <base64>"}}
//
// Each of the four signs the same message, the statement's body rebuilt from its parsed keys,
//
//	ur-release-keys <n>\n<the RSA key as ssh-keygen writes it, no comment>\n<ml-dsa-87 <base64>>\n
//
// under namespace and FIPS 204 context ur-release, as the sums are, so ur-sign and `ssh-keygen -Y sign -n ur-release`
// make them; no SHA256SUMS parses as that body, nor that body as SHA256SUMS, since every sums line starts with 64 hex
// digits. Only RSA-4096 and ML-DSA-87 keys are release keys (owner decision 822).

package main

import (
	"context"
	"crypto/mldsa"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/urnetwork/sidecar"
)

// What says that a release of ur is ours: the public keys this build holds, and how their signatures over a release's
// SHA256SUMS are written.
type urReleaseKeys interface {
	// The files a release must carry beside SHA256SUMS, one for each signature or for several.
	signatureNames() []string
	// Nil only when every key's signature over sums verifies, signatures holding each of signatureNames. Its error says
	// refused, and names nothing the files say but their own names: nobody signed them yet. fetch reads another file of
	// the same release.
	verify(ctx context.Context, sums []byte, signatures map[string][]byte, fetch urReleaseFetch) error
	// Its keys' kinds, as the person reads them.
	kinds() []string
}

// Reads a release's file, at most limit bytes of it; false where the release has none.
type urReleaseFetch func(ctx context.Context, name string, limit int64) ([]byte, bool, error)

// Reads a release's SHA256SUMS and its signatures through fetch and verifies every one of keys' signatures, answering
// each listed file's SHA-256 by its name. Nothing the release says is in an error before the signatures verify.
func urReleaseVerifySums(ctx context.Context, settings *urUpdateSettings, keys urReleaseKeys, fetch urReleaseFetch) (map[string]string, error) {
	required := func(name string, limit int64) ([]byte, error) {
		data, found, err := fetch(ctx, name, limit)
		if err != nil {
			return nil, err
		}
		if !found {
			return nil, fmt.Errorf("refused: the release has no %s; its sums and every signature are required", name)
		}
		return data, nil
	}
	sums, err := required(urReleaseSumsName, settings.SumsByteCount)
	if err != nil {
		return nil, err
	}
	signatures := map[string][]byte{}
	for _, name := range keys.signatureNames() {
		if signatures[name], err = required(name, settings.SignatureByteCount); err != nil {
			return nil, err
		}
	}
	if err := keys.verify(ctx, sums, signatures, fetch); err != nil {
		return nil, err
	}
	listed := map[string]string{}
	for index, line := range strings.Split(strings.TrimSuffix(string(sums), "\n"), "\n") {
		match := urReleaseSumLine.FindStringSubmatch(line)
		if match == nil {
			return nil, fmt.Errorf("refused: SHA256SUMS line %d is not shasum -a 256's", index+1)
		}
		if _, ok := listed[match[2]]; ok {
			return nil, fmt.Errorf("refused: SHA256SUMS lists %s twice", match[2])
		}
		listed[match[2]] = match[1]
	}
	return listed, nil
}

// The offline pair's signature files.
const (
	urReleaseRsaSignatureName   = "SHA256SUMS.sig"
	urReleaseMldsaSignatureName = "SHA256SUMS.mldsa"
)

// The two offline two-person keys as urReleaseKeys.
type urOfflineReleaseKeys struct {
	pair *urUpdateKeyPair
	// How many key statements past pair are followed at most, and one's cap. Zero follows none: the person named the
	// keys to check with.
	statementCount     int
	statementByteCount int64
}

// This build's pair, followed by the key statements a release carries; an error in a build that pins none.
func urOfflineReleaseKeysBuiltIn(settings *urUpdateSettings) (urReleaseKeys, error) {
	pair, err := urUpdateBuiltInKeys()
	if err != nil {
		return nil, err
	}
	return newUrOfflineReleaseKeys(pair, settings), nil
}

// pair, followed by the key statements a release carries.
func newUrOfflineReleaseKeys(pair *urUpdateKeyPair, settings *urUpdateSettings) *urOfflineReleaseKeys {
	return &urOfflineReleaseKeys{pair: pair, statementCount: settings.KeyStatementCount, statementByteCount: settings.KeyStatementByteCount}
}

func (self *urOfflineReleaseKeys) signatureNames() []string {
	return []string{urReleaseRsaSignatureName, urReleaseMldsaSignatureName}
}

func (self *urOfflineReleaseKeys) kinds() []string {
	return []string{"RSA-4096", "ML-DSA-87"}
}

// The newest pair the release's key statements reach must have signed sums, with both its keys.
func (self *urOfflineReleaseKeys) verify(ctx context.Context, sums []byte, signatures map[string][]byte, fetch urReleaseFetch) error {
	pair, err := self.reach(ctx, fetch)
	if err != nil {
		return err
	}
	if err := pair.verify(sums, signatures[urReleaseRsaSignatureName], signatures[urReleaseMldsaSignatureName]); err != nil {
		if self.statementCount == 0 {
			return fmt.Errorf("refused: SHA256SUMS is not signed by both keys: %w", err)
		}
		return fmt.Errorf("refused: SHA256SUMS is not signed by both release keys of pair %d, the newest this ur reaches from its own (signed by release keys this ur can't reach from its own, or not by both): %w", pair.number, err)
	}
	return nil
}

// The newest pair reached from this one through the release's key statements, each read in order and verified under the
// pair before it; this one when none follows it. A statement that fails stops the check.
func (self *urOfflineReleaseKeys) reach(ctx context.Context, fetch urReleaseFetch) (*urUpdateKeyPair, error) {
	pair := self.pair
	if self.statementCount == 0 {
		return pair, nil
	}
	for range self.statementCount {
		number := pair.number + 1
		name := urReleaseKeyStatementName(number)
		data, found, err := fetch(ctx, name, self.statementByteCount)
		if err != nil {
			return nil, err
		}
		if !found {
			return pair, nil
		}
		next, err := urUpdateVerifyKeyStatement(data, number, pair)
		if err != nil {
			return nil, fmt.Errorf("refused: the key statement %s: %w", name, err)
		}
		pair = next
	}
	return nil, fmt.Errorf("refused: more than %d key statements follow this build's release keys", self.statementCount)
}

// The number of the pair this build pins, a version number: the first pair is 1, and the key ceremony of a later pair
// writes its number here with its keys.
const urReleaseKeyPairNumber = 1

// The key statement that announces the pair of number, as a release's file.
func urReleaseKeyStatementName(number int) string {
	return fmt.Sprintf("release-keys-%d.json", number)
}

// The first word of a key statement's signed body.
const urReleaseKeysBodyWord = "ur-release-keys"

// A release key pair: the RSA-4096 keys (more than one only while this build's pin rotates) and the ML-DSA-87 key.
type urUpdateKeyPair struct {
	number   int
	rsaKeys  []ssh.PublicKey
	mldsaKey *mldsa.PublicKey
}

// This build's pair, from its pins; an error in a build that pins neither or only one.
func urUpdateBuiltInKeys() (*urUpdateKeyPair, error) {
	rsaKeys := sidecar.ComputeReleaseKeys()
	if len(rsaKeys) == 0 {
		return nil, errors.New("this build pins no RSA release key, so it can check no release (a build from source, before the key ceremony)")
	}
	for _, key := range rsaKeys {
		if err := urReleaseRsaKeyAllowed(key); err != nil {
			return nil, err
		}
	}
	if urReleaseMldsaKeys == "" {
		return nil, errors.New("this build pins no ML-DSA-87 release key, so it can check no release (a build from source, before the key ceremony)")
	}
	mldsaKey, err := urReleaseParseMldsaKey([]byte(urReleaseMldsaKeys))
	if err != nil {
		return nil, fmt.Errorf("this build's ML-DSA-87 release key does not parse: %w", err)
	}
	return &urUpdateKeyPair{number: urReleaseKeyPairNumber, rsaKeys: rsaKeys, mldsaKey: mldsaKey}, nil
}

// Nil only when both of the pair's signatures over message verify: the RSA key's SSHSIG and the ML-DSA-87 line, each
// under ur-release. Both are checked before either answers, so neither alone passes.
func (self *urUpdateKeyPair) verify(message []byte, rsaSignature []byte, mldsaSignature []byte) error {
	rsaErr := sidecar.VerifyComputeReleaseSignature(message, rsaSignature, self.rsaKeys)
	mldsaErr := urReleaseVerifyMldsa(self.mldsaKey, message, mldsaSignature)
	if rsaErr != nil || mldsaErr != nil {
		return fmt.Errorf("RSA-4096: %s; ML-DSA-87: %s", urReleaseResult(rsaErr), urReleaseResult(mldsaErr))
	}
	return nil
}

// One key statement as it is published.
type urUpdateKeyStatement struct {
	Number     int                            `json:"n"`
	Rsa        string                         `json:"rsa"`
	Mldsa      string                         `json:"mldsa"`
	Signatures urUpdateKeyStatementSignatures `json:"signatures"`
}

// Its four signatures, two by the pair before it and two by its own.
type urUpdateKeyStatementSignatures struct {
	PreviousRsa   string `json:"previous_rsa"`
	PreviousMldsa string `json:"previous_mldsa"`
	Rsa           string `json:"rsa"`
	Mldsa         string `json:"mldsa"`
}

// The body each of a statement's signatures signs.
func urUpdateKeyStatementBody(number int, rsaKey ssh.PublicKey, mldsaKey *mldsa.PublicKey) []byte {
	rsaLine := strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(rsaKey)), "\n")
	mldsaLine := urReleaseMldsaType + " " + base64.StdEncoding.EncodeToString(mldsaKey.Bytes())
	return []byte(fmt.Sprintf("%s %d\n%s\n%s\n", urReleaseKeysBodyWord, number, rsaLine, mldsaLine))
}

// The pair data announces, statement number after previous: nil error only when it is one statement of that number,
// both its keys are release keys, and all four signatures verify over its body.
func urUpdateVerifyKeyStatement(data []byte, number int, previous *urUpdateKeyPair) (*urUpdateKeyPair, error) {
	statement := &urUpdateKeyStatement{}
	// nobody signed it yet, so these errors hold none of its words: the update state keeps them
	if err := jsonUnmarshalStrict(data, statement); err != nil {
		return nil, errors.New("it is not a key statement")
	}
	if statement.Number != number {
		return nil, fmt.Errorf("it does not name pair %d", number)
	}
	rsaKey, err := urReleaseParseRsaKey([]byte(statement.Rsa))
	if err != nil {
		return nil, errors.New("its RSA key is not a release key")
	}
	mldsaKey, err := urReleaseParseMldsaKey([]byte(statement.Mldsa))
	if err != nil {
		return nil, errors.New("its ML-DSA-87 key is not a release key")
	}
	body := urUpdateKeyStatementBody(number, rsaKey, mldsaKey)
	if err := previous.verify(body, []byte(statement.Signatures.PreviousRsa), []byte(statement.Signatures.PreviousMldsa)); err != nil {
		return nil, fmt.Errorf("pair %d's signatures over it: %w", previous.number, err)
	}
	next := &urUpdateKeyPair{number: number, rsaKeys: []ssh.PublicKey{rsaKey}, mldsaKey: mldsaKey}
	if err := next.verify(body, []byte(statement.Signatures.Rsa), []byte(statement.Signatures.Mldsa)); err != nil {
		return nil, fmt.Errorf("its own pair's signatures over it: %w", err)
	}
	return next, nil
}
