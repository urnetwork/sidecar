//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// A stack's trust anchors in IAM Roles Anywhere (D-ENC-21; DESIGN-COMPUTE.md §11.3's scope): one per device, its
// source that device's own CA certificate, tagged ur:stack=<stack id>, so the stack's role, which trusts its issuer's
// OU, takes a session signed by that device's key alone. The template makes the creating device's; the kept credential
// creates another device's (with the stack's tag, which the role's aws:RequestTag condition asks), reads one, and
// deletes one, which ends that device's access in the same act (§11.11). The role lists no anchors, so the adapter
// names each by the ARN the stack's resources keep. Each call is Roles Anywhere's JSON API
// (https://docs.aws.amazon.com/rolesanywhere/latest/APIReference/), signed AWS4-HMAC-SHA256 under the stack's session.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// A trust anchor's ARN: its region, its account and its id.
var cloudAwsTrustAnchorArnPattern = &lazyRegexp{
	expression: `^arn:aws:rolesanywhere:([a-z]{2}(?:-[a-z]+)+-[0-9]):([0-9]{12}):trust-anchor/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$`,
}

// A trust anchor as Roles Anywhere answers it: its ARN, whether it is enabled, and the SHA-256 of its one certificate.
type cloudAwsTrustAnchor struct {
	arn               string
	enabled           bool
	certificateSha256 string
}

// Roles Anywhere's answer for one trust anchor.
type cloudAwsTrustAnchorAnswer struct {
	TrustAnchor struct {
		TrustAnchorArn string `json:"trustAnchorArn"`
		Enabled        bool   `json:"enabled"`
		Source         struct {
			SourceType string `json:"sourceType"`
			SourceData struct {
				X509CertificateData string `json:"x509CertificateData"`
			} `json:"sourceData"`
		} `json:"source"`
	} `json:"trustAnchor"`
}

// The anchor answer holds, refused unless it is the anchor named arn (any, where arn is "") with exactly one
// certificate of its own.
func cloudAwsReadTrustAnchor(answer []byte, arn string) (*cloudAwsTrustAnchor, error) {
	decoded := &cloudAwsTrustAnchorAnswer{}
	if err := json.Unmarshal(answer, decoded); err != nil {
		return nil, fmt.Errorf("%w: not a trust anchor", errCloudAwsResponse)
	}
	anchor := decoded.TrustAnchor
	if !cloudAwsTrustAnchorArnPattern.MatchString(anchor.TrustAnchorArn) || (arn != "" && anchor.TrustAnchorArn != arn) ||
		anchor.Source.SourceType != "CERTIFICATE_BUNDLE" {
		return nil, fmt.Errorf("%w: not the trust anchor asked for", errCloudAwsResponse)
	}
	block, rest := pem.Decode([]byte(anchor.Source.SourceData.X509CertificateData))
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, fmt.Errorf("%w: the trust anchor holds not one certificate", errCloudAwsResponse)
	}
	sum := sha256.Sum256(block.Bytes)
	return &cloudAwsTrustAnchor{arn: anchor.TrustAnchorArn, enabled: anchor.Enabled, certificateSha256: hex.EncodeToString(sum[:])}, nil
}

// Calls Roles Anywhere's route at path in region with method, body encoded as JSON where it is not nil, signed under
// the session's credentials.
func cloudAwsRolesAnywhere(ctx context.Context, client *http.Client, settings *cloudAwsConfig,
	credentials *cloudAwsCredentials, region string, method string, path string, body any, now time.Time) ([]byte, error) {
	if credentials == nil || !now.Before(credentials.expiration) {
		return nil, fmt.Errorf("%w: the session has expired", errCloudAwsSign)
	}
	endpoint, err := cloudAwsEndpoint(settings, cloudAwsServiceRolesAnywhere, region)
	if err != nil {
		return nil, err
	}
	payload := []byte{}
	if body != nil {
		if payload, err = json.Marshal(body); err != nil {
			return nil, err
		}
	}
	endpoint.Path = path
	request, err := http.NewRequestWithContext(ctx, method, endpoint.String(), bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if err := cloudAwsSignHmac(request, payload, credentials, region, cloudAwsServiceRolesAnywhere, now); err != nil {
		return nil, err
	}
	return cloudAwsSend(client, settings, request)
}

// The route of the anchor arn names, refused unless it is in region.
func cloudAwsTrustAnchorPath(arn string, region string) (string, error) {
	match := cloudAwsTrustAnchorArnPattern.FindStringSubmatch(arn)
	if match == nil || match[1] != region {
		return "", fmt.Errorf("%w: not a trust anchor of the stack's region", errCloudAwsSettings)
	}
	return "/trustanchor/" + match[3], nil
}

// Creates an enabled trust anchor named name whose source is the device CA caDer, tagged with the stack.
func cloudAwsCreateTrustAnchor(ctx context.Context, client *http.Client, settings *cloudAwsConfig,
	credentials *cloudAwsCredentials, region string, name string, stackId Id, caDer []byte, now time.Time) (*cloudAwsTrustAnchor, error) {
	if name == "" || stackId == (Id{}) || len(caDer) == 0 {
		return nil, errCloudAwsSettings
	}
	certificatePem := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDer}))
	body := map[string]any{
		"name":    name,
		"enabled": true,
		"source": map[string]any{
			"sourceType": "CERTIFICATE_BUNDLE",
			"sourceData": map[string]string{"x509CertificateData": certificatePem},
		},
		"tags": []map[string]string{{"key": cloudAwsStackTag, "value": stackId.String()}},
	}
	answer, err := cloudAwsRolesAnywhere(ctx, client, settings, credentials, region, http.MethodPost, "/trustanchors", body, now)
	if err != nil {
		return nil, err
	}
	anchor, err := cloudAwsReadTrustAnchor(answer, "")
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(caDer)
	if !strings.HasPrefix(anchor.arn, "arn:aws:rolesanywhere:"+region+":") || anchor.certificateSha256 != hex.EncodeToString(sum[:]) {
		return nil, fmt.Errorf("%w: another trust anchor than the one asked for", errCloudAwsResponse)
	}
	return anchor, nil
}

// The trust anchor arn names.
func cloudAwsGetTrustAnchor(ctx context.Context, client *http.Client, settings *cloudAwsConfig,
	credentials *cloudAwsCredentials, region string, arn string, now time.Time) (*cloudAwsTrustAnchor, error) {
	path, err := cloudAwsTrustAnchorPath(arn, region)
	if err != nil {
		return nil, err
	}
	answer, err := cloudAwsRolesAnywhere(ctx, client, settings, credentials, region, http.MethodGet, path, nil, now)
	if err != nil {
		return nil, err
	}
	return cloudAwsReadTrustAnchor(answer, arn)
}

// Deletes the trust anchor arn names, answering it as it was.
func cloudAwsDeleteTrustAnchor(ctx context.Context, client *http.Client, settings *cloudAwsConfig,
	credentials *cloudAwsCredentials, region string, arn string, now time.Time) (*cloudAwsTrustAnchor, error) {
	path, err := cloudAwsTrustAnchorPath(arn, region)
	if err != nil {
		return nil, err
	}
	answer, err := cloudAwsRolesAnywhere(ctx, client, settings, credentials, region, http.MethodDelete, path, nil, now)
	if err != nil {
		return nil, err
	}
	return cloudAwsReadTrustAnchor(answer, arn)
}
