//go:build !ios_extension && !sidecar_http

// An operator's own signature (attest_release.go), over testdata/attest/policy/'s SHA256SUMS as any bytes: it verifies,
// and each refusal is its own: no key given, another key, another namespace, a certified key, other bytes and a
// signature that is not an SSHSIG.

package sidecar

import (
	"bytes"
	"errors"
	"testing"

	"golang.org/x/crypto/ssh"
)

// A refusal for want's reason, wrapped beside ErrComputeReleaseSignatureRefused.
func testComputeReleaseWantRefused(t *testing.T, err error, want error) {
	t.Helper()
	if !errors.Is(err, ErrComputeReleaseSignatureRefused) || !errors.Is(err, want) {
		t.Fatalf("got %v; want a refusal for %v", err, want)
	}
}

// signer's signature over message under namespace.
func testComputeReleaseSign(t *testing.T, signer ssh.Signer, namespace string, message []byte) []byte {
	t.Helper()
	signature, err := ComputeSshsigSign(testAttestRandom("sign"), signer, namespace, message)
	if err != nil {
		t.Fatal(err)
	}
	return signature
}

// What the operator's key signed under ur-release verifies against it, beside another key given.
func TestComputeReleaseSignatureVerifies(t *testing.T) {
	operator, other := testAttestOperatorKey(t, "operator"), testAttestOperatorKey(t, "other operator")
	err := VerifyComputeReleaseSignature(testAttestVector(t, "SHA256SUMS"), testAttestVector(t, "SHA256SUMS.operator.sig"),
		[]ssh.PublicKey{other.PublicKey(), operator.PublicKey()})
	if err != nil {
		t.Fatal(err)
	}
}

// With no key given, even a good signature is refused for want of a key.
func TestComputeReleaseSignatureRefusesWithNoKey(t *testing.T) {
	for _, releaseKeys := range [][]ssh.PublicKey{nil, {}} {
		err := VerifyComputeReleaseSignature(testAttestVector(t, "SHA256SUMS"), testAttestVector(t, "SHA256SUMS.operator.sig"), releaseKeys)
		testComputeReleaseWantRefused(t, err, ErrComputeReleaseKeyAbsent)
	}
}

// A signature by another key, by a key the operator's certified, and with the certificate given as the key.
func TestComputeReleaseSignatureRefusesAnotherKey(t *testing.T) {
	operator, other := testAttestOperatorKey(t, "operator"), testAttestOperatorKey(t, "other operator")
	sums, signature := testAttestVector(t, "SHA256SUMS"), testAttestVector(t, "SHA256SUMS.operator.sig")
	testComputeReleaseWantRefused(t, VerifyComputeReleaseSignature(sums, signature, []ssh.PublicKey{other.PublicKey()}), errComputeReleaseKey)

	certificate := &ssh.Certificate{Key: other.PublicKey(), Serial: 1, CertType: ssh.UserCert, KeyId: "test", ValidPrincipals: []string{"test"}, ValidBefore: ssh.CertTimeInfinity}
	if err := certificate.SignCert(testAttestRandom("certificate"), operator); err != nil {
		t.Fatal(err)
	}
	certified, err := ssh.NewCertSigner(certificate, other)
	if err != nil {
		t.Fatal(err)
	}
	err = VerifyComputeReleaseSignature(sums, testComputeReleaseSign(t, certified, computeReleaseNamespace, sums), []ssh.PublicKey{operator.PublicKey()})
	testComputeReleaseWantRefused(t, err, errComputeReleaseCertified)
	err = VerifyComputeReleaseSignature(sums, testComputeReleaseSign(t, other, computeReleaseNamespace, sums), []ssh.PublicKey{certificate})
	testComputeReleaseWantRefused(t, err, errComputeReleaseKey)
}

// The operator's key signing under another namespace, install.sh's or the policy's name.
func TestComputeReleaseSignatureRefusesAnotherNamespace(t *testing.T) {
	operator := testAttestOperatorKey(t, "operator")
	sums := testAttestVector(t, "SHA256SUMS")
	for _, namespace := range []string{"ur-install", ComputePolicyNamespace} {
		err := VerifyComputeReleaseSignature(sums, testComputeReleaseSign(t, operator, namespace, sums), []ssh.PublicKey{operator.PublicKey()})
		testComputeReleaseWantRefused(t, err, errComputeReleaseNamespace)
	}
}

// The good signature over other bytes: the sums with one line changed.
func TestComputeReleaseSignatureRefusesOtherBytes(t *testing.T) {
	sums := testAttestVector(t, "SHA256SUMS")
	tampered := bytes.Replace(sums, []byte("0000"), []byte("1111"), 1)
	err := VerifyComputeReleaseSignature(tampered, testAttestVector(t, "SHA256SUMS.operator.sig"), []ssh.PublicKey{testAttestOperatorKey(t, "operator").PublicKey()})
	testComputeReleaseWantRefused(t, err, errComputeReleaseSignature)
}

// A signature that is no armored SSHSIG, the policy's own form among them.
func TestComputeReleaseSignatureRefusesMalformedSignatures(t *testing.T) {
	good := testAttestVector(t, "SHA256SUMS.operator.sig")
	for _, signature := range [][]byte{
		nil,
		[]byte("not a signature"),
		testAttestVector(t, "policy.json.sig"),
		bytes.Replace(good, []byte("SSH SIGNATURE"), []byte("SSH SIGNATURF"), 1),
		good[:len(good)/2],
	} {
		err := VerifyComputeReleaseSignature(testAttestVector(t, "SHA256SUMS"), signature, []ssh.PublicKey{testAttestOperatorKey(t, "operator").PublicKey()})
		testComputeReleaseWantRefused(t, err, errComputeSshsigFormat)
	}
}
