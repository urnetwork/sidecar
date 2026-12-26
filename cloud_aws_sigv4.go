//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// AWS Signature Version 4, the adapter's own, so it links no AWS SDK (§4.7). Two algorithms sign one canonical
// request:
//
//   - AWS4-HMAC-SHA256 under a Roles Anywhere session's temporary credentials, for EC2's and CloudFormation's Query
//     APIs and Roles Anywhere's trust anchor calls
//     (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-create-signed-request.html);
//   - AWS4-X509-ECDSA-SHA256 under the device's P-256 key, for Roles Anywhere's CreateSession, which is how that key
//     becomes those credentials (https://docs.aws.amazon.com/rolesanywhere/latest/userguide/authentication-sign-process.html):
//     the certificate's DER in X-Amz-X509, its serial number in decimal as the credential, and the hex of an ECDSA
//     signature, ASN.1 DER, over SHA-256 of the string to sign.
//
// The canonical request is the method, the path, the query sorted by its encoded names and values, the headers a
// signature covers (host, content-type and every x-amz-* header the request carries, lowercased, each value trimmed
// with its runs of spaces closed up), their names joined with ";", and the hex SHA-256 of the body. A path that RFC
// 3986 would normalize is refused rather than normalized: the adapter's paths are "/", "/sessions" and Roles
// Anywhere's "/trustanchor/<id>"-style routes, which need none. Signing sets X-Amz-Date, X-Amz-Security-Token where
// the credentials carry one, X-Amz-X509 for the device's certificate, and Authorization; the caller sends the request
// unchanged after it, adding no header a signature covers.

package sidecar

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
)

// The two algorithms' names, and the parts of a credential scope.
const (
	cloudAwsAlgorithmHmac = "AWS4-HMAC-SHA256"
	cloudAwsAlgorithmX509 = "AWS4-X509-ECDSA-SHA256"
	cloudAwsScopeEnd      = "aws4_request"
	cloudAwsStampLayout   = "20060102T150405Z"
	cloudAwsDayLayout     = "20060102"
)

// A Roles Anywhere session's temporary credentials, held in memory alone until expiration, never written, logged or
// sent anywhere but in AWS's own signatures (D-ENC-21, FI-35). Unexported, so no encoder reaches them.
type cloudAwsCredentials struct {
	accessKeyId     string
	secretAccessKey string
	sessionToken    string
	expiration      time.Time
}

// Whether byte c is one RFC 3986 leaves unescaped.
func cloudAwsUnreserved(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '-' || c == '.' || c == '_' ||
		c == '~'
}

// SigV4's URI encoding: every byte but the unreserved as %XX in upper case.
func cloudAwsEscape(text string) string {
	var escaped strings.Builder
	for i := 0; i < len(text); i += 1 {
		if cloudAwsUnreserved(text[i]) {
			escaped.WriteByte(text[i])
		} else {
			fmt.Fprintf(&escaped, "%%%02X", text[i])
		}
	}
	return escaped.String()
}

// The canonical request and its signed header list. Refuses a path a signature would cover only after
// normalization, and a request whose host is unknown.
func cloudAwsCanonicalRequest(request *http.Request, payloadSha256 string) (string, string, error) {
	path := request.URL.Path
	if path == "" {
		path = "/"
	}
	if request.URL.RawPath != "" || path[0] != '/' {
		return "", "", errCloudAwsSign
	}
	if path != "/" {
		for _, segment := range strings.Split(path[1:], "/") {
			// an empty segment, "." or ".." would be normalized away
			if segment == "" || segment == "." || segment == ".." {
				return "", "", errCloudAwsSign
			}
		}
	}
	for i := 0; i < len(path); i += 1 {
		if path[i] != '/' && !cloudAwsUnreserved(path[i]) {
			return "", "", errCloudAwsSign
		}
	}

	queryPairs := []string{}
	for name, values := range request.URL.Query() {
		for _, value := range values {
			queryPairs = append(queryPairs, cloudAwsEscape(name)+"="+cloudAwsEscape(value))
		}
	}
	slices.Sort(queryPairs)

	host := request.Host
	if host == "" {
		host = request.URL.Host
	}
	if host == "" {
		return "", "", errCloudAwsSign
	}
	headerValues := map[string]string{"host": host}
	for name, values := range request.Header {
		lowerName := strings.ToLower(name)
		if lowerName == "host" || lowerName == "authorization" {
			continue
		}
		if lowerName != "content-type" && !strings.HasPrefix(lowerName, "x-amz-") {
			continue
		}
		trimmed := make([]string, 0, len(values))
		for _, value := range values {
			trimmed = append(trimmed, strings.Join(strings.Fields(value), " "))
		}
		headerValues[lowerName] = strings.Join(trimmed, ",")
	}
	headerNames := make([]string, 0, len(headerValues))
	for name := range headerValues {
		headerNames = append(headerNames, name)
	}
	slices.Sort(headerNames)
	var canonicalHeaders strings.Builder
	for _, name := range headerNames {
		canonicalHeaders.WriteString(name + ":" + headerValues[name] + "\n")
	}
	signedHeaders := strings.Join(headerNames, ";")

	canonical := strings.Join([]string{
		request.Method,
		path,
		strings.Join(queryPairs, "&"),
		canonicalHeaders.String(),
		signedHeaders,
		payloadSha256,
	}, "\n")
	return canonical, signedHeaders, nil
}

// The scope a signature names: the day, the region, the service and aws4_request.
func cloudAwsScope(signedAt time.Time, region string, service string) string {
	return strings.Join([]string{signedAt.UTC().Format(cloudAwsDayLayout), region, service, cloudAwsScopeEnd}, "/")
}

// What a signature signs: the algorithm, the time, the scope and the canonical request's hex SHA-256.
func cloudAwsStringToSign(algorithm string, signedAt time.Time, scope string, canonical string) string {
	canonicalSum := sha256.Sum256([]byte(canonical))
	return strings.Join([]string{algorithm, signedAt.UTC().Format(cloudAwsStampLayout), scope,
		hex.EncodeToString(canonicalSum[:])}, "\n")
}

// HMAC-SHA256 of text under key.
func cloudAwsHmac(key []byte, text string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(text))
	return mac.Sum(nil)
}

// The day's signing key for one region and service, derived from the secret access key.
func cloudAwsSigningKey(secretAccessKey string, day string, region string, service string) []byte {
	key := cloudAwsHmac([]byte("AWS4"+secretAccessKey), day)
	key = cloudAwsHmac(key, region)
	key = cloudAwsHmac(key, service)
	return cloudAwsHmac(key, cloudAwsScopeEnd)
}

// Signs request, whose body is payload, under a session's credentials for region and service.
func cloudAwsSignHmac(request *http.Request, payload []byte, credentials *cloudAwsCredentials, region string,
	service string, signedAt time.Time) error {
	if credentials == nil || credentials.accessKeyId == "" || credentials.secretAccessKey == "" || region == "" ||
		service == "" {
		return errCloudAwsSign
	}
	request.Header.Del("Authorization")
	request.Header.Set("X-Amz-Date", signedAt.UTC().Format(cloudAwsStampLayout))
	if credentials.sessionToken != "" {
		request.Header.Set("X-Amz-Security-Token", credentials.sessionToken)
	}
	payloadSum := sha256.Sum256(payload)
	canonical, signedHeaders, err := cloudAwsCanonicalRequest(request, hex.EncodeToString(payloadSum[:]))
	if err != nil {
		return err
	}
	scope := cloudAwsScope(signedAt, region, service)
	key := cloudAwsSigningKey(credentials.secretAccessKey, signedAt.UTC().Format(cloudAwsDayLayout), region, service)
	signature := cloudAwsHmac(key, cloudAwsStringToSign(cloudAwsAlgorithmHmac, signedAt, scope, canonical))
	request.Header.Set("Authorization", fmt.Sprintf("%s Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		cloudAwsAlgorithmHmac, credentials.accessKeyId, scope, signedHeaders, hex.EncodeToString(signature)))
	return nil
}

// Signs a Roles Anywhere request, whose body is payload, with the device's key, whose certificate it presents. The
// key must be the certificate's and P-256, the algorithm's curve and the device key's (§11.3).
func cloudAwsSignX509(request *http.Request, payload []byte, signer crypto.Signer, certificate *x509.Certificate,
	region string, signedAt time.Time) error {
	if signer == nil || certificate == nil || certificate.SerialNumber == nil || region == "" {
		return errCloudAwsSign
	}
	publicKey, ok := signer.Public().(*ecdsa.PublicKey)
	if !ok || publicKey.Curve != elliptic.P256() || !publicKey.Equal(certificate.PublicKey) {
		return errCloudAwsSign
	}
	request.Header.Del("Authorization")
	request.Header.Set("X-Amz-Date", signedAt.UTC().Format(cloudAwsStampLayout))
	request.Header.Set("X-Amz-X509", base64.StdEncoding.EncodeToString(certificate.Raw))
	payloadSum := sha256.Sum256(payload)
	canonical, signedHeaders, err := cloudAwsCanonicalRequest(request, hex.EncodeToString(payloadSum[:]))
	if err != nil {
		return err
	}
	scope := cloudAwsScope(signedAt, region, cloudAwsServiceRolesAnywhere)
	// the message whole, since a browser's key signs no digest (crypto.MessageSigner)
	message := cloudAwsStringToSign(cloudAwsAlgorithmX509, signedAt, scope, canonical)
	signature, err := crypto.SignMessage(signer, cryptorand.Reader, []byte(message), crypto.SHA256)
	if err != nil {
		return fmt.Errorf("%w: %w", errCloudAwsSign, err)
	}
	request.Header.Set("Authorization", fmt.Sprintf("%s Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		cloudAwsAlgorithmX509, certificate.SerialNumber.String(), scope, signedHeaders, hex.EncodeToString(signature)))
	return nil
}
