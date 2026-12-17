// ur update's release keys (DESIGN-COMPUTE §45.7, D-UPD-2, D-UPD-5; owner decisions 821's answer 6 and 822): the pair
// this build pins, and the key statements that carry trust to a newer pair.
//
// A pair is one RSA-4096 key and one ML-DSA-87 key, the two offline two-person release keys. This build's is the one
// ur release verify checks with: attest_policy_root.go's RSA line (sidecar.ComputeReleaseKeys) and
// cmd_release_verify.go's urReleaseMldsaKeys, numbered urReleaseKeyPairNumber. Both are empty in a source build until
// the key ceremony (owner item 6), so every check refuses there: the fail-closed answer, not a fault. The keys ur.io
// publishes, release-key.pub and release-key.mldsa, are never read.
//
// A new pair is announced by a key statement, https://ur.io/app/ur/keys/release-keys-<n>.json, read in order from the
// number after this build's: n+1, then n+2, until one is absent (404). Each must be signed by both keys of the pair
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

// The number of the pair this build pins, a version number: the first pair is 1, and the key ceremony of a later pair
// writes its number here with its keys.
const urReleaseKeyPairNumber = 1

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
	if err := jsonUnmarshalStrict(data, statement); err != nil {
		return nil, fmt.Errorf("it is not a key statement: %w", err)
	}
	if statement.Number != number {
		return nil, fmt.Errorf("it names pair %d, not %d", statement.Number, number)
	}
	rsaKey, err := urReleaseParseRsaKey([]byte(statement.Rsa))
	if err != nil {
		return nil, fmt.Errorf("its RSA key: %w", err)
	}
	mldsaKey, err := urReleaseParseMldsaKey([]byte(statement.Mldsa))
	if err != nil {
		return nil, fmt.Errorf("its ML-DSA-87 key: %w", err)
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

// The newest pair this build reaches through the key statements published now, each read in order and verified under
// the pair before it; this build's own pair when none follows it. A statement that fails stops the check.
func (self *urUpdater) reachKeys(ctx context.Context) (*urUpdateKeyPair, error) {
	pair, err := self.host.releaseKeys()
	if err != nil {
		return nil, err
	}
	for range self.settings.KeyStatementCount {
		number := pair.number + 1
		name := fmt.Sprintf("release-keys-%d.json", number)
		data, found, err := self.fetchOptional(ctx, self.settings.StatementBaseUrl+"/keys/"+name, name, self.settings.KeyStatementByteCount)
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
	return nil, fmt.Errorf("refused: more than %d key statements follow this build's release keys", self.settings.KeyStatementCount)
}

// The self-test's half that reads this build's pins: both must parse.
func urUpdateCheckPins() error {
	_, err := urUpdateBuiltInKeys()
	return err
}
