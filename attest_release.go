//go:build !ios_extension && !sidecar_http

// An operator's Ed25519, ECDSA or RSA signature over a statement of their own, as `ssh-keygen -Y sign -n ur-release`
// makes it: one SSHSIG by the operator's key itself, a bare key and never a certificate. An operator's clearing of a
// compute stop is signed so (computeservice/chain_stop.go), beside an ML-DSA-87 signature
// (VerifyComputeOperatorSignature, cloud_release.go). No release and no compute policy is: the app releases' keys sign
// those (owner decisions 1149 and 1199). The framing is attest_sshsig.go's.
//
// Everything here is a function of its arguments, so safe for concurrent use.

package sidecar

import (
	"bytes"
	"errors"
	"fmt"
	"slices"

	"golang.org/x/crypto/ssh"
)

// The namespace an operator signs under.
const computeReleaseNamespace = "ur-release"

// The signature formats each key type may sign with: no SHA-1 RSA, no DSA.
var computeReleaseSignatureFormats = map[string][]string{
	ssh.KeyAlgoED25519:    {ssh.KeyAlgoED25519},
	ssh.KeyAlgoSKED25519:  {ssh.KeyAlgoSKED25519},
	ssh.KeyAlgoECDSA256:   {ssh.KeyAlgoECDSA256},
	ssh.KeyAlgoECDSA384:   {ssh.KeyAlgoECDSA384},
	ssh.KeyAlgoECDSA521:   {ssh.KeyAlgoECDSA521},
	ssh.KeyAlgoSKECDSA256: {ssh.KeyAlgoSKECDSA256},
	ssh.KeyAlgoRSA:        {ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512},
}

var (
	// A signature refused; each reason below is wrapped beside it.
	ErrComputeReleaseSignatureRefused = errors.New("operator signature refused")
	// No key was given to check it with.
	ErrComputeReleaseKeyAbsent = errors.New("no operator key exists to check it")
)

// The reasons a signature is refused, each wrapped beside ErrComputeReleaseSignatureRefused.
var (
	// The SSHSIG was made under another namespace: install.sh's, say.
	errComputeReleaseNamespace = errors.New("signed under another namespace than ur-release")
	// The SSHSIG's key is a certificate: the operator's key signs itself, and no key it certified passes for it.
	errComputeReleaseCertified = errors.New("signed by a certified key, not by the operator's key itself")
	// The SSHSIG's key is not one the caller pins.
	errComputeReleaseKey = errors.New("signed by a key that is not the operator's")
	// The signature does not verify over the message, or its algorithm is one its key type may not sign with.
	errComputeReleaseSignature = errors.New("the signature does not verify")
)

// Nil when signature, an armored SSHSIG, signs message's exact bytes under ur-release by one of releaseKeys itself, a
// bare key with a signature format its type may sign with; otherwise an error wrapping
// ErrComputeReleaseSignatureRefused and the reason, ErrComputeReleaseKeyAbsent where releaseKeys is empty. A
// certificate in releaseKeys pins nothing. The caller bounds the sizes it reads, and nothing here repeats the bytes.
func VerifyComputeReleaseSignature(message []byte, signature []byte, releaseKeys []ssh.PublicKey) error {
	refuse := func(reason error) error {
		return fmt.Errorf("%w: %w", ErrComputeReleaseSignatureRefused, reason)
	}
	if len(releaseKeys) == 0 {
		return refuse(ErrComputeReleaseKeyAbsent)
	}
	sshsig, err := computeSshsigParse(signature)
	if err != nil {
		return refuse(errComputeSshsigFormat)
	}
	if sshsig.namespace != computeReleaseNamespace {
		return refuse(errComputeReleaseNamespace)
	}
	if _, certified := sshsig.publicKey.(*ssh.Certificate); certified {
		return refuse(errComputeReleaseCertified)
	}
	signer := sshsig.publicKey.Marshal()
	pinned := slices.ContainsFunc(releaseKeys, func(releaseKey ssh.PublicKey) bool {
		_, certified := releaseKey.(*ssh.Certificate)
		return releaseKey != nil && !certified && bytes.Equal(releaseKey.Marshal(), signer)
	})
	if !pinned {
		return refuse(errComputeReleaseKey)
	}
	if !slices.Contains(computeReleaseSignatureFormats[sshsig.publicKey.Type()], sshsig.signature.Format) {
		return refuse(errComputeReleaseSignature)
	}
	signed, err := computeSshsigSignedData(sshsig.namespace, sshsig.hashAlgorithm, message)
	if err != nil {
		return refuse(errComputeSshsigFormat)
	}
	if err := sshsig.publicKey.Verify(signed, sshsig.signature); err != nil {
		return refuse(errComputeReleaseSignature)
	}
	return nil
}
