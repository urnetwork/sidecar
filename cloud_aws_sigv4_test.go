//go:build !ios_extension && !sidecar_http && !sidecar_page

package sidecar

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

// AWS's documented example credentials and the time its Signature Version 4 test suite signs at. They are AWS's
// published test values, not anyone's account.
const (
	cloudAwsTestAccessKeyId     = "AKIDEXAMPLE"
	cloudAwsTestSecretAccessKey = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
)

// 2015-08-30T12:36:00Z, the suite's X-Amz-Date.
var cloudAwsTestSuiteTime = time.Date(2015, time.August, 30, 12, 36, 0, 0, time.UTC)

// One request of AWS's suite and the signature AWS published for it.
type cloudAwsTestVector struct {
	name          string
	method        string
	url           string
	contentType   string
	body          string
	region        string
	service       string
	signedHeaders string
	signature     string
}

// From AWS's Signature Version 4 test suite (aws-sig-v4-test-suite: get-vanilla, get-vanilla-query-order-key-case,
// get-vanilla-empty-query-key, post-vanilla, post-x-www-form-urlencoded) and the IAM ListUsers example of
// https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-create-signed-request.html. No file was fetched
// (the brief allows only Go modules), so they are transcribed; each was recomputed independently with Python's
// hashlib and hmac before it went in (testdata/cloud/aws/README.md).
var cloudAwsTestVectors = []cloudAwsTestVector{
	{
		name: "get-vanilla", method: "GET", url: "https://example.amazonaws.com/", region: "us-east-1",
		service: "service", signedHeaders: "host;x-amz-date",
		signature: "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31",
	},
	{
		name: "get-vanilla-query-order-key-case", method: "GET",
		url: "https://example.amazonaws.com/?Param2=value2&Param1=value1", region: "us-east-1", service: "service",
		signedHeaders: "host;x-amz-date",
		signature:     "b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500",
	},
	{
		name: "get-vanilla-empty-query-key", method: "GET", url: "https://example.amazonaws.com/?Param1=value1",
		region: "us-east-1", service: "service", signedHeaders: "host;x-amz-date",
		signature: "a67d582fa61cc504c4bae71f336f98b97f1ea3c7a6bfe1b6e45aec72011b9aeb",
	},
	{
		name: "post-vanilla", method: "POST", url: "https://example.amazonaws.com/", region: "us-east-1",
		service: "service", signedHeaders: "host;x-amz-date",
		signature: "5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b",
	},
	{
		name: "post-x-www-form-urlencoded", method: "POST", url: "https://example.amazonaws.com/",
		contentType: "application/x-www-form-urlencoded", body: "Param1=value1", region: "us-east-1",
		service: "service", signedHeaders: "content-type;host;x-amz-date",
		signature: "ff11897932ad3f4e8b18135d722051e5ac45fc38421b1da7b9d196a0fe09473a",
	},
	{
		name: "iam-list-users", method: "GET", url: "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08",
		contentType: "application/x-www-form-urlencoded; charset=utf-8", region: "us-east-1", service: "iam",
		signedHeaders: "content-type;host;x-amz-date",
		signature:     "5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7",
	},
}

func TestCloudAwsSigV4Vectors(t *testing.T) {
	credentials := &cloudAwsCredentials{accessKeyId: cloudAwsTestAccessKeyId,
		secretAccessKey: cloudAwsTestSecretAccessKey}
	for _, vector := range cloudAwsTestVectors {
		request, err := http.NewRequest(vector.method, vector.url, strings.NewReader(vector.body))
		if err != nil {
			t.Fatal(err)
		}
		if vector.contentType != "" {
			request.Header.Set("Content-Type", vector.contentType)
		}
		err = cloudAwsSignHmac(request, []byte(vector.body), credentials, vector.region, vector.service,
			cloudAwsTestSuiteTime)
		if err != nil {
			t.Fatalf("%s: %v", vector.name, err)
		}
		want := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/%s/%s/aws4_request, SignedHeaders=%s, "+
			"Signature=%s", vector.region, vector.service, vector.signedHeaders, vector.signature)
		if got := request.Header.Get("Authorization"); got != want {
			t.Errorf("%s:\n got %s\nwant %s", vector.name, got, want)
		}
		if got := request.Header.Get("X-Amz-Date"); got != "20150830T123600Z" {
			t.Errorf("%s: X-Amz-Date %q", vector.name, got)
		}
	}
}

// The published derivation examples: the IAM user guide's for 2012-02-15 and the suite's day.
func TestCloudAwsSigV4SigningKeyVectors(t *testing.T) {
	for _, vector := range []struct {
		day  string
		want string
	}{
		{day: "20120215", want: "f4780e2d9f65fa895f9c67b32ce1baf0b0d8a43505a000a1a9e090d414db404d"},
		{day: "20150830", want: "c4afb1cc5771d871763a393e44b703571b55cc28424d1a5e86da6ed3c154a4b9"},
	} {
		key := cloudAwsSigningKey(cloudAwsTestSecretAccessKey, vector.day, "us-east-1", "iam")
		if got := hex.EncodeToString(key); got != vector.want {
			t.Errorf("%s: %s, want %s", vector.day, got, vector.want)
		}
	}
}

// A session's token travels inside the signature, never beside it, and IAM's example canonical request hashes to the
// value IAM publishes for it.
func TestCloudAwsSigV4SessionTokenIsSigned(t *testing.T) {
	request, err := http.NewRequest("POST", "https://ec2.us-east-2.amazonaws.com/", nil)
	if err != nil {
		t.Fatal(err)
	}
	credentials := &cloudAwsCredentials{accessKeyId: cloudAwsTestAccessKeyId,
		secretAccessKey: cloudAwsTestSecretAccessKey, sessionToken: "synthetic-session-token"}
	if err := cloudAwsSignHmac(request, nil, credentials, "us-east-2", "ec2", cloudAwsTestSuiteTime); err != nil {
		t.Fatal(err)
	}
	if request.Header.Get("X-Amz-Security-Token") != "synthetic-session-token" {
		t.Fatal("the session token was not sent")
	}
	if !strings.Contains(request.Header.Get("Authorization"), "SignedHeaders=host;x-amz-date;x-amz-security-token,") {
		t.Errorf("the session token is outside the signature: %s", request.Header.Get("Authorization"))
	}

	iam, err := http.NewRequest("GET", "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08", nil)
	if err != nil {
		t.Fatal(err)
	}
	iam.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	iam.Header.Set("X-Amz-Date", "20150830T123600Z")
	empty := sha256.Sum256(nil)
	canonical, _, err := cloudAwsCanonicalRequest(iam, hex.EncodeToString(empty[:]))
	if err != nil {
		t.Fatal(err)
	}
	canonicalSum := sha256.Sum256([]byte(canonical))
	if got := hex.EncodeToString(canonicalSum[:]); got != "f536975d06c0309214f805bb90ccff089219ecd68b2577efef23edd43b7e1a59" {
		t.Errorf("IAM's canonical request hashed to %s", got)
	}
}

func TestCloudAwsSigV4RefusesPathsNeedingNormalization(t *testing.T) {
	credentials := &cloudAwsCredentials{accessKeyId: cloudAwsTestAccessKeyId,
		secretAccessKey: cloudAwsTestSecretAccessKey}
	for _, path := range []string{"/a/../b", "/a/./b", "/a//b", "/trustanchor/", "/a%2Fb", "/a b"} {
		request, err := http.NewRequest("GET", "https://rolesanywhere.us-east-2.amazonaws.com"+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		err = cloudAwsSignHmac(request, nil, credentials, "us-east-2", "rolesanywhere", cloudAwsTestSuiteTime)
		if !errors.Is(err, errCloudAwsSign) || request.Header.Get("Authorization") != "" {
			t.Errorf("%s: %v, Authorization %q", path, err, request.Header.Get("Authorization"))
		}
	}
	request, err := http.NewRequest("GET", "https://rolesanywhere.us-east-2.amazonaws.com/trustanchor/abc-123", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := cloudAwsSignHmac(request, nil, credentials, "us-east-2", "rolesanywhere", cloudAwsTestSuiteTime); err != nil {
		t.Errorf("a plain path was refused: %v", err)
	}
}

// A device key and a certificate for it, as the engine's cloud_ca.go issues one: P-256, OU the stack id.
func cloudAwsTestDeviceCertificate(t *testing.T, stackId Id) (*ecdsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), cryptorand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(0).SetBytes(stackId[:8]),
		Subject:               pkix.Name{CommonName: "device.example", OrganizationalUnit: []string{stackId.String()}},
		NotBefore:             cloudAwsTestSuiteTime.Add(-time.Hour),
		NotAfter:              cloudAwsTestSuiteTime.Add(390 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(cryptorand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return key, certificate
}

// Verifies an AWS4-X509-ECDSA-SHA256 request as Roles Anywhere would from what arrives: the certificate in
// X-Amz-X509, the credential's serial number and scope, and the signature over the canonical request rebuilt from
// the headers SignedHeaders names alone. Returns the certificate it verified under.
func cloudAwsTestVerifyX509(request *http.Request, body []byte, region string, now time.Time) (*x509.Certificate, error) {
	der, err := base64.StdEncoding.DecodeString(request.Header.Get("X-Amz-X509"))
	if err != nil {
		return nil, err
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	authorization, found := strings.CutPrefix(request.Header.Get("Authorization"), cloudAwsAlgorithmX509+" ")
	if !found {
		return nil, errors.New("not an x509 signature")
	}
	fields := map[string]string{}
	for _, field := range strings.Split(authorization, ", ") {
		name, value, _ := strings.Cut(field, "=")
		fields[name] = value
	}
	stamp := request.Header.Get("X-Amz-Date")
	signedAt, err := time.Parse(cloudAwsStampLayout, stamp)
	if err != nil || signedAt.Sub(now).Abs() > 5*time.Minute {
		return nil, errors.New("the signature's time is off")
	}
	scope := strings.Join([]string{signedAt.Format(cloudAwsDayLayout), region, "rolesanywhere", "aws4_request"}, "/")
	if fields["Credential"] != certificate.SerialNumber.String()+"/"+scope {
		return nil, errors.New("the credential is not the certificate's")
	}
	headerNames := strings.Split(fields["SignedHeaders"], ";")
	if !slices.IsSorted(headerNames) || !slices.Contains(headerNames, "host") ||
		!slices.Contains(headerNames, "x-amz-date") || !slices.Contains(headerNames, "x-amz-x509") {
		return nil, errors.New("a required header is unsigned")
	}
	var canonicalHeaders strings.Builder
	for _, name := range headerNames {
		value := request.Header.Get(name)
		if name == "host" {
			value = request.Host
			if value == "" {
				value = request.URL.Host
			}
		}
		canonicalHeaders.WriteString(name + ":" + strings.Join(strings.Fields(value), " ") + "\n")
	}
	bodySum := sha256.Sum256(body)
	canonical := strings.Join([]string{request.Method, request.URL.Path, request.URL.RawQuery,
		canonicalHeaders.String(), fields["SignedHeaders"], hex.EncodeToString(bodySum[:])}, "\n")
	canonicalSum := sha256.Sum256([]byte(canonical))
	stringToSign := strings.Join([]string{cloudAwsAlgorithmX509, stamp, scope,
		hex.EncodeToString(canonicalSum[:])}, "\n")
	digest := sha256.Sum256([]byte(stringToSign))
	signature, err := hex.DecodeString(fields["Signature"])
	if err != nil {
		return nil, err
	}
	publicKey, ok := certificate.PublicKey.(*ecdsa.PublicKey)
	if !ok || !ecdsa.VerifyASN1(publicKey, digest[:], signature) {
		return nil, errors.New("the signature does not verify")
	}
	return certificate, nil
}

// A CreateSession request as cloud_aws_credential.go sends one.
func cloudAwsTestSessionRequest(t *testing.T, body []byte) *http.Request {
	t.Helper()
	request, err := http.NewRequest("POST", "https://rolesanywhere.us-east-2.amazonaws.com/sessions",
		bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	return request
}

func TestCloudAwsX509SignRoundTrip(t *testing.T) {
	stackId := NewId()
	key, certificate := cloudAwsTestDeviceCertificate(t, stackId)
	body := []byte(`{"durationSeconds":900}`)
	request := cloudAwsTestSessionRequest(t, body)
	if err := cloudAwsSignX509(request, body, key, certificate, "us-east-2", cloudAwsTestSuiteTime); err != nil {
		t.Fatal(err)
	}
	verified, err := cloudAwsTestVerifyX509(request, body, "us-east-2", cloudAwsTestSuiteTime)
	if err != nil {
		t.Fatalf("the round trip failed: %v", err)
	}
	if !verified.Equal(certificate) {
		t.Fatal("verified under another certificate")
	}
	if !strings.Contains(request.Header.Get("Authorization"),
		"SignedHeaders=content-type;host;x-amz-date;x-amz-x509,") {
		t.Errorf("signed headers: %s", request.Header.Get("Authorization"))
	}

	// each part the signature covers, changed after signing, fails
	for _, change := range []struct {
		name   string
		region string
		body   []byte
		change func(request *http.Request)
	}{
		{name: "body", region: "us-east-2", body: []byte(`{"durationSeconds":43200}`)},
		{name: "region", region: "eu-west-1", body: body},
		{name: "content type", region: "us-east-2", body: body,
			change: func(request *http.Request) { request.Header.Set("Content-Type", "text/plain") }},
		{name: "path", region: "us-east-2", body: body,
			change: func(request *http.Request) { request.URL.Path = "/trustanchors" }},
		{name: "another certificate", region: "us-east-2", body: body, change: func(request *http.Request) {
			_, other := cloudAwsTestDeviceCertificate(t, NewId())
			request.Header.Set("X-Amz-X509", base64.StdEncoding.EncodeToString(other.Raw))
		}},
	} {
		tampered := request.Clone(request.Context())
		if change.change != nil {
			change.change(tampered)
		}
		if _, err := cloudAwsTestVerifyX509(tampered, change.body, change.region, cloudAwsTestSuiteTime); err == nil {
			t.Errorf("a changed %s still verified", change.name)
		}
	}
}

// A signer whose public key is an Ed25519 key, which no AWS4-X509 algorithm names.
type cloudAwsTestEd25519Signer struct {
	key ed25519.PrivateKey
}

// The Ed25519 public key.
func (self cloudAwsTestEd25519Signer) Public() crypto.PublicKey {
	return self.key.Public()
}

// Signs with Ed25519.
func (self cloudAwsTestEd25519Signer) Sign(random io.Reader, digest []byte, options crypto.SignerOpts) ([]byte, error) {
	return self.key.Sign(random, digest, options)
}

func TestCloudAwsX509SignRefusesAnotherKey(t *testing.T) {
	key, certificate := cloudAwsTestDeviceCertificate(t, NewId())
	other, _ := cloudAwsTestDeviceCertificate(t, NewId())
	p384, err := ecdsa.GenerateKey(elliptic.P384(), cryptorand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, edKey, err := ed25519.GenerateKey(cryptorand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, signer := range []crypto.Signer{other, p384, cloudAwsTestEd25519Signer{key: edKey}} {
		request := cloudAwsTestSessionRequest(t, nil)
		err := cloudAwsSignX509(request, nil, signer, certificate, "us-east-2", cloudAwsTestSuiteTime)
		if !errors.Is(err, errCloudAwsSign) || request.Header.Get("Authorization") != "" {
			t.Errorf("%T signed for another key's certificate: %v", signer, err)
		}
	}
	if err := cloudAwsSignX509(cloudAwsTestSessionRequest(t, nil), nil, key, nil, "us-east-2",
		cloudAwsTestSuiteTime); !errors.Is(err, errCloudAwsSign) {
		t.Errorf("signed with no certificate: %v", err)
	}
}
