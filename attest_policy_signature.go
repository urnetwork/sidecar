// SPDX-License-Identifier: MPL-2.0

//go:build !ios_extension && !sidecar_http

// The signature of a compute policy or a freshness ticket (DESIGN-COMPUTE §5.4; owner decisions 1199, 1200 and 1217): an
// Ed25519 and an ML-DSA-87 key, the owner's, which every app release of ours is signed with (connect/releasesig), or the
// build machine's own pair (attest_policy_root.go), sign one statement a sitting, which lists every document of it. A
// policy's is detached as <version>.json.sig, a ticket's is inside its file, both this text:
//
//	ur-compute-policy-signature 1
//	namespace ur-compute-policy
//	signed 2026-12-24T09:00:00Z
//	document <sha256 of salt and document, hex>      one line a document, at least one
//	salt <16 bytes, hex>                             this document's own, not signed
//	urnetwork-signatures 1
//	ed25519 <key id> <signature, base64>
//	ml-dsa-87 <key id> <signature, base64>
//
// The statement is the bytes from the first line through the last document line, and both keys sign exactly those. The
// last three lines are SHA256SUMS.sigs' own format, read by its own code.
//
// One statement for all documents of a sitting: the owner's ML-DSA-87 key is in the release Mac's chip, which asks for a
// confirmation for each signature, and a sitting signs a policy and 35 days of tickets. The salt keeps the list from
// telling what the unreleased tickets are: a ticket's bytes follow from any other ticket of its batch, so a bare hash of
// one would let anyone who holds a released ticket write the later ones, which a revocation must be able to take back.
//
// What keeps it apart from a release's signature, which the owner's keys make under the same ML-DSA label: a
// statement's first line is no line of a SHA256SUMS, no line of it is one that a SHA256SUMS lookup reads (two spaces
// between a hash and a name), and a SHA256SUMS does not begin with a statement's first line. The build machine's keys
// sign under ComputePolicyBuilderContext, and no updater pins them. The namespace line keeps a staging policy from
// passing in production, and the reverse.
//
// Both signers sign with one program, factury/release's compute-policy command, on the release Mac and on the build
// machine, over the statement `sidecarctl compute policy sitting` writes. The signing here, ComputePolicySigningKeys, is
// for tests and sidecartest's fakes, whose keys no build pins.
//
// Everything here is a function of its arguments, so safe for concurrent use.

package sidecar

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/connect/releasesig"
)

// The format's fixed words and sizes.
const (
	computePolicySignatureHeader    = "ur-compute-policy-signature 1"
	computePolicySignatureNamespace = "namespace "
	computePolicySignatureSigned    = "signed "
	computePolicySignatureDocument  = "document "
	computePolicySignatureSalt      = "salt "
	computePolicySaltByteCount      = 16
)

// The text is not a signature of this format.
var errComputePolicySignatureText = errors.New("not a compute policy signature of this format")

// What one sitting signs: the namespace, the time, and the salted hash of each document.
type ComputePolicyStatement struct {
	Namespace string
	// Whole seconds, in UTC.
	SignedAt time.Time
	// SHA-256 of a document's salt and its bytes, in the sitting's order.
	Documents [][sha256.Size]byte
}

// A document of a sitting with the salt its line was made with.
type ComputePolicyStatementDocument struct {
	Document []byte
	Salt     []byte
}

// The statement over documents under namespace at signedAt, and each document's salt, drawn from random. signedAt is
// rounded up to a whole second, so that a policy built in the same second does not end past its lifetime from it.
func NewComputePolicyStatement(random io.Reader, namespace string, signedAt time.Time, documents ...[]byte) (*ComputePolicyStatement, []*ComputePolicyStatementDocument, error) {
	if namespace != ComputePolicyNamespace && namespace != ComputePolicyStagingNamespace {
		return nil, nil, fmt.Errorf("%w: another namespace", errComputePolicySignatureText)
	}
	if len(documents) == 0 {
		return nil, nil, fmt.Errorf("%w: no document", errComputePolicySignatureText)
	}
	seconds := signedAt.UTC().Truncate(time.Second)
	if seconds.Before(signedAt) {
		seconds = seconds.Add(time.Second)
	}
	statement := &ComputePolicyStatement{Namespace: namespace, SignedAt: seconds}
	salted := []*ComputePolicyStatementDocument{}
	for _, document := range documents {
		salt := make([]byte, computePolicySaltByteCount)
		if _, err := io.ReadFull(random, salt); err != nil {
			return nil, nil, fmt.Errorf("a document's salt: %w", err)
		}
		statement.Documents = append(statement.Documents, computePolicyDocumentHash(salt, document))
		salted = append(salted, &ComputePolicyStatementDocument{Document: bytes.Clone(document), Salt: salt})
	}
	return statement, salted, nil
}

// A document line's hash. The salt's fixed length keeps two pairs from having the same input.
func computePolicyDocumentHash(salt []byte, document []byte) [sha256.Size]byte {
	return sha256.Sum256(slices.Concat(salt, document))
}

// The bytes both keys sign.
func (self *ComputePolicyStatement) Bytes() []byte {
	text := &bytes.Buffer{}
	fmt.Fprintf(text, "%s\n%s%s\n%s%s\n", computePolicySignatureHeader,
		computePolicySignatureNamespace, self.Namespace,
		computePolicySignatureSigned, self.SignedAt.UTC().Format(time.RFC3339))
	for _, hash := range self.Documents {
		fmt.Fprintf(text, "%s%s\n", computePolicySignatureDocument, hex.EncodeToString(hash[:]))
	}
	return text.Bytes()
}

// The signature text of the document that salt belongs to: the statement, the salt, and both keys' lines.
func (self *ComputePolicyStatement) Signature(salt []byte, sigLines []releasesig.SigLine) []byte {
	return ComputePolicySignatureText(self.Bytes(), salt, releasesig.RenderSigs(sigLines))
}

// The signature text of the document that salt belongs to, put together from a statement's bytes and the keys' lines
// over them, SHA256SUMS.sigs' form, as the release tool returns them. It checks nothing: ComputePolicyBuilder.Verify
// and VerifyTicket do.
func ComputePolicySignatureText(statement []byte, salt []byte, sigs []byte) []byte {
	return slices.Concat(statement, []byte(computePolicySignatureSalt+hex.EncodeToString(salt)+"\n"), sigs)
}

// A signature text, read.
type computePolicySignature struct {
	statement *ComputePolicyStatement
	// The bytes the keys signed, as read.
	signed   []byte
	salt     []byte
	sigLines []releasesig.SigLine
}

// Reads a signature text strictly: each line as this format writes it, in its order, with nothing before, between or
// after. The caller bounds its size.
func parseComputePolicySignature(text []byte) (*computePolicySignature, error) {
	refuse := func(reason string) (*computePolicySignature, error) {
		return nil, fmt.Errorf("%w: %s", errComputePolicySignatureText, reason)
	}
	saltAt := bytes.Index(text, []byte("\n"+computePolicySignatureSalt))
	if saltAt < 0 {
		return refuse("no salt")
	}
	signed, rest := text[:saltAt+1], string(text[saltAt+1:])
	saltLine, sigs, _ := strings.Cut(rest, "\n")
	salt, err := hex.DecodeString(strings.TrimPrefix(saltLine, computePolicySignatureSalt))
	if err != nil || len(salt) != computePolicySaltByteCount {
		return refuse("its salt")
	}
	sigLines, err := releasesig.ParseSigs([]byte(sigs))
	if err != nil {
		return refuse("its signature lines")
	}
	lines := strings.Split(strings.TrimSuffix(string(signed), "\n"), "\n")
	if len(lines) < 4 || lines[0] != computePolicySignatureHeader {
		return refuse("its first line")
	}
	statement := &ComputePolicyStatement{}
	statement.Namespace = strings.TrimPrefix(lines[1], computePolicySignatureNamespace)
	statement.SignedAt, err = time.Parse(time.RFC3339, strings.TrimPrefix(lines[2], computePolicySignatureSigned))
	if err != nil {
		return refuse("its time")
	}
	for _, line := range lines[3:] {
		hash, err := hex.DecodeString(strings.TrimPrefix(line, computePolicySignatureDocument))
		if err != nil || len(hash) != sha256.Size {
			return refuse("a document line")
		}
		statement.Documents = append(statement.Documents, [sha256.Size]byte(hash))
	}
	// the one spelling: a missing word, an upper case hash, another time zone or a line's extra space is refused here
	if !bytes.Equal(statement.Bytes(), signed) || saltLine != computePolicySignatureSalt+hex.EncodeToString(salt) {
		return refuse("its spelling")
	}
	return &computePolicySignature{statement: statement, signed: bytes.Clone(signed), salt: salt, sigLines: sigLines}, nil
}

// Whether the statement lists document under this signature's salt.
func (self *computePolicySignature) lists(document []byte) bool {
	hash := computePolicyDocumentHash(self.salt, document)
	return slices.ContainsFunc(self.statement.Documents, func(listed [sha256.Size]byte) bool {
		return subtle.ConstantTimeCompare(listed[:], hash[:]) == 1
	})
}

// The ids of the keys of one signer that signed, one of each kind, each empty where that kind has no signature by one
// of them; mldsaContext is the label its ML-DSA-87 signatures cover. A line of an unknown kind or an unknown key is
// skipped, as in a release's own signatures; a line of a known key that does not verify is bad, which refuses whatever
// else is there.
func (self *computePolicySignature) keyIds(keys releasesig.Keys, mldsaContext string) (ed25519KeyId string, mldsaKeyId string, bad bool) {
	for _, line := range self.sigLines {
		switch line.Name {
		case releasesig.Ed25519Name:
			for _, key := range keys.Ed25519 {
				if releasesig.KeyId(line.Name, key) != line.KeyId {
					continue
				}
				if len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, self.signed, line.Signature) {
					return "", "", true
				}
				ed25519KeyId = line.KeyId
			}
		case releasesig.MlDsa87Name:
			for _, key := range keys.MlDsa87 {
				if releasesig.KeyId(line.Name, key.Bytes()) != line.KeyId {
					continue
				}
				if mldsa.Verify(key, self.signed, line.Signature, &mldsa.Options{Context: mldsaContext}) != nil {
					return "", "", true
				}
				mldsaKeyId = line.KeyId
			}
		}
	}
	return ed25519KeyId, mldsaKeyId, false
}

// A pair of signing keys of both kinds, whose public halves a test's verifier pins in place of the owner's or the
// build machine's.
type ComputePolicySigningKeys struct {
	Ed25519 ed25519.PrivateKey
	MlDsa87 *mldsa.PrivateKey
	// The label the ML-DSA-87 signatures cover; empty takes the owner's, releasesig.ReleaseContext.
	MlDsa87Context string
}

// The keys seed makes, the same for the same seed.
func NewComputePolicySigningKeys(seed [sha256.Size]byte) (*ComputePolicySigningKeys, error) {
	mldsaSeed := sha256.Sum256(append([]byte("ml-dsa-87 "), seed[:]...))
	mldsaKey, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), mldsaSeed[:])
	if err != nil {
		return nil, err
	}
	return &ComputePolicySigningKeys{Ed25519: ed25519.NewKeyFromSeed(seed[:]), MlDsa87: mldsaKey}, nil
}

// Both public keys, as a verifier pins them.
func (self *ComputePolicySigningKeys) Public() releasesig.Keys {
	return releasesig.Keys{
		Ed25519: []ed25519.PublicKey{self.Ed25519.Public().(ed25519.PublicKey)},
		MlDsa87: []*mldsa.PublicKey{self.MlDsa87.PublicKey()},
	}
}

// Both keys' lines over message, the same for the same message.
func (self *ComputePolicySigningKeys) SignLines(message []byte) ([]releasesig.SigLine, error) {
	mldsaContext := self.MlDsa87Context
	if mldsaContext == "" {
		mldsaContext = releasesig.ReleaseContext
	}
	mldsaSignature, err := self.MlDsa87.SignDeterministic(message, &mldsa.Options{Context: mldsaContext})
	if err != nil {
		return nil, err
	}
	public := self.Public()
	return []releasesig.SigLine{
		{Name: releasesig.Ed25519Name, KeyId: releasesig.KeyId(releasesig.Ed25519Name, public.Ed25519[0]), Signature: ed25519.Sign(self.Ed25519, message)},
		{Name: releasesig.MlDsa87Name, KeyId: releasesig.KeyId(releasesig.MlDsa87Name, public.MlDsa87[0].Bytes()), Signature: mldsaSignature},
	}, nil
}

// One sitting's signatures, one for each of documents in their order, signed at signedAt under namespace.
func (self *ComputePolicySigningKeys) Sign(random io.Reader, namespace string, signedAt time.Time, documents ...[]byte) ([][]byte, error) {
	statement, salted, err := NewComputePolicyStatement(random, namespace, signedAt, documents...)
	if err != nil {
		return nil, err
	}
	sigLines, err := self.SignLines(statement.Bytes())
	if err != nil {
		return nil, err
	}
	signatures := [][]byte{}
	for _, document := range salted {
		signatures = append(signatures, statement.Signature(document.Salt, sigLines))
	}
	return signatures, nil
}
